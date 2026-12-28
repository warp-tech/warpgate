//! The RDP side of the hold screen, shown before the target is dialed. It collects what the
//! credential policy still needs: a password that the client did not send, a TOTP or a web
//! approval

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::mpsc::{Sender, UnboundedReceiver};
use warpgate_core::{AuthorizedIdentity, DesktopInput, Scancode, Services};
use warpgate_desktop_auth::{
    Deadline, EntryAction, HoldEvent, HoldFrame, HoldInputSource, HoldPainter as HoldPainterExt,
    InteractiveAuth, hold_while as hold_while_driver, run_hold_screen as run_hold_screen_driver,
};
use warpgate_desktop_ui as ui;

use super::protocol::{Event as ServerEvent, Input as ServerInput};
use crate::us_layout;

/// How often the holding screen repaints (spinner animation cadence).
const HOLD_RENDER_INTERVAL: Duration = Duration::from_millis(100);

/// Show the hold screen until the auth state is accepted. Returns `None` on failure or
/// viewer disconnect. Input events are read from the same channel as the main control
/// loop, so it hands us `&mut events` for the duration.
pub(super) async fn run_hold_screen(
    services: &Services,
    interactive: &InteractiveAuth,
    events: &mut UnboundedReceiver<ServerEvent>,
    server_in_tx: &Sender<ServerInput>,
    screen: &mut ui::Screen,
) -> Result<Option<AuthorizedIdentity>> {
    let mut hold = RdpHold::new(events, server_in_tx, *screen, Resizes::Defer(None));
    let result = run_hold_screen_driver(
        services,
        interactive.state_id,
        interactive.remote_ip,
        &mut hold.input,
        &mut hold.painter,
        Deadline::until_auth_state_expires(),
    )
    .await;
    if matches!(result, Ok(Some(_)))
        && let Resizes::Defer(Some(requested)) = hold.input.resizes
    {
        *hold.screen.lock().unwrap_or_else(PoisonError::into_inner) = requested;
        hold.painter.paint(HoldFrame::Connecting).await?;
    }
    *screen = hold.screen();
    result
}

/// Await `wait` while rendering hold UI, see [hold_while_driver]
pub(super) async fn hold_while<T>(
    wait: impl Future<Output = T>,
    events: &mut UnboundedReceiver<ServerEvent>,
    server_in_tx: &Sender<ServerInput>,
    screen: &mut ui::Screen,
    frame: impl Fn() -> HoldFrame<'static>,
) -> Result<Option<T>> {
    let mut hold = RdpHold::new(events, server_in_tx, *screen, Resizes::Apply);
    let result = hold_while_driver(wait, &mut hold.input, &mut hold.painter, frame).await;
    *screen = hold.screen();
    result
}

struct RdpHold<'a> {
    input: RdpHoldInput<'a>,
    painter: RdpHoldPainter,
    screen: Arc<Mutex<ui::Screen>>,
}

impl<'a> RdpHold<'a> {
    fn new(
        events: &'a mut UnboundedReceiver<ServerEvent>,
        server_in_tx: &Sender<ServerInput>,
        screen: ui::Screen,
        resizes: Resizes,
    ) -> Self {
        let shared = Arc::new(Mutex::new(screen));
        Self {
            input: RdpHoldInput {
                events,
                screen: shared.clone(),
                resizes,
                modifiers: Modifiers::default(),
            },
            painter: RdpHoldPainter {
                inner: HoldPainter::new(screen),
                server_in_tx: server_in_tx.clone(),
                screen: shared.clone(),
            },
            screen: shared,
        }
    }

    /// The size the viewer has settled on so far.
    fn screen(&self) -> ui::Screen {
        *self.screen.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Reads RDP viewer input for the hold screen, mapping scancodes / Unicode keys to entry
/// actions and tracking the viewer's negotiated size.
struct RdpHoldInput<'a> {
    events: &'a mut UnboundedReceiver<ServerEvent>,
    screen: Arc<Mutex<ui::Screen>>,
    resizes: Resizes,
    modifiers: Modifiers,
}

/// What a viewer's resize request does
#[derive(Clone, Copy)]
enum Resizes {
    Apply,
    /// Each resize costs a reactivation and a full-frame encode. A viewer that has not
    /// authenticated gets none. `Some` is its latest request
    Defer(Option<ui::Screen>),
}

impl HoldInputSource for RdpHoldInput<'_> {
    async fn next(&mut self) -> HoldEvent {
        match self.events.recv().await {
            None => HoldEvent::Disconnected,
            Some(ServerEvent::Input(DesktopInput::Key {
                keysym,
                scancode,
                down,
            })) => {
                if let Some(scancode) = scancode {
                    self.modifiers.observe(scancode, down);
                }
                if !down {
                    return HoldEvent::Ignored;
                }
                // A Unicode key is already a character in the viewer's layout. A scancode
                // needs mapping
                keysym
                    .and_then(key_entry_action)
                    .or_else(|| scancode.and_then(|s| scancode_entry_action(s, self.modifiers)))
                    .map_or(HoldEvent::Ignored, HoldEvent::Entry)
            }
            Some(ServerEvent::ResizeRequest { width, height })
                if let Resizes::Defer(requested) = &mut self.resizes =>
            {
                *requested = Some(ui::Screen { width, height });
                HoldEvent::Ignored
            }
            Some(
                ServerEvent::Size { width, height } | ServerEvent::ResizeRequest { width, height },
            ) => {
                *self.screen.lock().unwrap_or_else(PoisonError::into_inner) =
                    ui::Screen { width, height };
                HoldEvent::Repaint
            }
            Some(_) => HoldEvent::Ignored,
        }
    }
}

/// Paints the RDP hold screen: renders the UI to RGB, converts to BGRA and pushes a
/// full-screen frame via the shared [`HoldPainter`].
struct RdpHoldPainter {
    inner: HoldPainter,
    server_in_tx: Sender<ServerInput>,
    screen: Arc<Mutex<ui::Screen>>,
}

impl HoldPainterExt for RdpHoldPainter {
    async fn paint(&mut self, frame: HoldFrame<'_>) -> Result<()> {
        self.inner
            .set_screen(*self.screen.lock().unwrap_or_else(PoisonError::into_inner));
        self.inner
            .paint(&self.server_in_tx, |screen, tick| {
                frame.render(screen, tick)
            })
            .await
    }

    fn render_interval(&self) -> Duration {
        HOLD_RENDER_INTERVAL
    }
}

/// Show the login banner and block until the viewer acknowledges it with any key or click.
/// Returns `false` if the viewer disconnected instead. Like [`run_hold_screen`], it tracks
/// the viewer's negotiated size in `screen` while it holds the event stream.
pub(super) async fn run_banner_screen(
    banner: &str,
    events: &mut UnboundedReceiver<ServerEvent>,
    server_in_tx: &Sender<ServerInput>,
    screen: &mut ui::Screen,
) -> Result<bool> {
    let mut painter = HoldPainter::new(*screen);
    let mut ticker = tokio::time::interval(HOLD_RENDER_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            event = events.recv() => {
                let Some(event) = event else {
                    return Ok(false);
                };
                match event {
                    ServerEvent::Input(DesktopInput::Key { down: true, .. }) => return Ok(true),
                    // Any button press
                    ServerEvent::Input(DesktopInput::Pointer { buttons, .. }) if buttons != 0 => {
                        return Ok(true);
                    }
                    ServerEvent::Size { width, height }
                    | ServerEvent::ResizeRequest { width, height } => {
                        *screen = ui::Screen { width, height };
                        painter.set_screen(*screen);
                    }
                    _ => (),
                }
            },
            _ = ticker.tick() => {
                painter
                    .paint(server_in_tx, |screen, tick| ui::render_banner(screen, tick, banner))
                    .await?;
            },
        }
    }
}

/// Paints the full-screen hold-screen UI to the RDP viewer, owning the spinner tick and
/// keeping the RDP server's desktop in step with the negotiated size. `paint` takes a UI
/// render function (`ui::render_*`) so the prompt and "Connecting" screens go through one
/// code path.
struct HoldPainter {
    tick: u64,
    screen: ui::Screen,
    /// The size the RDP server was last told to run at.
    server_screen: ui::Screen,
}

impl HoldPainter {
    const fn new(screen: ui::Screen) -> Self {
        Self {
            tick: 0,
            screen,
            server_screen: screen,
        }
    }

    const fn set_screen(&mut self, screen: ui::Screen) {
        self.screen = screen;
    }

    /// Render one frame with `render_frame(tick)` (RGB888), convert it to the BGRA the RDP
    /// server expects, and push it as a full-screen frame. Advances the spinner tick.
    ///
    /// A changed size is pushed to the server first, so it never sees a frame larger than
    /// its desktop. Pre-dial there is no target to consult, so a viewer's resize request is
    /// granted as-is (a size the server already runs at is ignored by it). This happens here
    /// rather than where the resize event is read because the input reader is polled inside
    /// the driver's `select!` and can be dropped mid-await, whereas `paint` runs to completion.
    async fn paint(
        &mut self,
        server_in_tx: &Sender<ServerInput>,
        render_frame: impl FnOnce(ui::Screen, u64) -> Vec<u8>,
    ) -> Result<()> {
        if self.screen != self.server_screen {
            Self::send(
                server_in_tx,
                ServerInput::Resize {
                    width: self.screen.width,
                    height: self.screen.height,
                },
            )
            .await?;
            self.server_screen = self.screen;
        }

        let rgb = render_frame(self.screen, self.tick);
        self.tick = self.tick.wrapping_add(1);

        let mut bgra = Vec::with_capacity(rgb.len() / 3 * 4);
        for px in rgb.as_chunks::<3>().0 {
            if let Some(&[r, g, b]) = px.first_chunk::<3>() {
                bgra.extend_from_slice(&[b, g, r, 255]);
            }
        }
        Self::send(
            server_in_tx,
            ServerInput::Frame {
                x: 0,
                y: 0,
                width: self.screen.width,
                height: self.screen.height,
                data: bgra.into(),
            },
        )
        .await
    }

    async fn send(server_in_tx: &Sender<ServerInput>, input: ServerInput) -> Result<()> {
        server_in_tx
            .send(input)
            .await
            .map_err(|_| anyhow!("RDP server channel closed"))
    }
}

/// Shift and Caps Lock state from the viewer's key events. The RDP lock-key sync sent at
/// connect is not passed to the hold screen. Caps Lock counts as off until it is pressed
#[derive(Clone, Copy, Default)]
struct Modifiers {
    shift: bool,
    caps: bool,
}

impl Modifiers {
    const fn observe(&mut self, scancode: Scancode, down: bool) {
        match scancode {
            Scancode {
                code: 0x2a | 0x36,
                extended: false,
            } => self.shift = down,
            Scancode {
                code: 0x3a,
                extended: false,
            } if down => self.caps = !self.caps,
            _ => {}
        }
    }
}

/// Map a PC/AT set-1 scancode to an entry action. mstsc and FreeRDP send these
// ponytail: US layout only. mstsc sends physical key positions. On another layout the viewer
// gets the US character for the key. Upgrade: a map keyed on the client's keyboardLayout in
// Client Core Data
fn scancode_entry_action(scancode: Scancode, modifiers: Modifiers) -> Option<EntryAction> {
    let Scancode { code, extended } = scancode;
    if extended {
        // The nav cluster shares its make codes with the keypad and is told apart only by
        // the E0 prefix, so without this an arrow key would type a digit.
        return match code {
            0x1c => Some(EntryAction::Submit),    // keypad Enter
            0x35 => Some(EntryAction::Char('/')), // keypad divide
            _ => None,
        };
    }
    Some(match code {
        0x0e => EntryAction::Backspace,
        0x1c => EntryAction::Submit,
        _ => EntryAction::Char(keypad_char(code).or_else(|| us_char(code, modifiers))?),
    })
}

/// Keypad digit and operator keys. The Num Lock state is ignored
const fn keypad_char(code: u8) -> Option<char> {
    Some(match code {
        0x52 => '0',
        0x4f => '1',
        0x50 => '2',
        0x51 => '3',
        0x4b => '4',
        0x4c => '5',
        0x4d => '6',
        0x47 => '7',
        0x48 => '8',
        0x49 => '9',
        0x53 => '.',
        0x37 => '*',
        0x4a => '-',
        0x4e => '+',
        _ => return None,
    })
}

/// Main-block keys in the US layout. Caps Lock affects letters only
fn us_char(code: u8, modifiers: Modifiers) -> Option<char> {
    let (plain, shifted) = us_layout::chars(code)?;
    let upper = modifiers.shift ^ (modifiers.caps && plain.is_ascii_alphabetic());
    Some(if upper { shifted } else { plain })
}

/// Map a Unicode keypress to an entry action. Some viewers send these instead of scancodes
fn key_entry_action(keysym: u32) -> Option<EntryAction> {
    Some(match keysym {
        0x08 => EntryAction::Backspace,
        0x0d | 0x0a => EntryAction::Submit, // CR / LF
        _ => EntryAction::Char(char::from_u32(keysym).filter(|c| !c.is_control())?),
    })
}

#[cfg(test)]
mod hold_while_tests {
    use tokio::sync::mpsc::{channel, unbounded_channel};

    use super::*;

    fn pointer() -> ServerEvent {
        ServerEvent::Input(DesktopInput::Pointer {
            x: 1,
            y: 1,
            buttons: 0,
        })
    }

    fn screen() -> ui::Screen {
        ui::Screen {
            width: 800,
            height: 600,
        }
    }

    /// A viewer-side sink for the painted frames, drained so painting never blocks.
    fn viewer() -> Sender<ServerInput> {
        let (tx, mut rx) = channel(16);
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
        tx
    }

    /// The channel is unbounded and the hold lasts as long as an administrator
    /// takes, so anything the viewer sends meanwhile has to be taken off it —
    /// otherwise a client that keeps typing grows the gateway's memory for the
    /// length of the window.
    ///
    /// The hold here never resolves, which is the case that matters: the drain
    /// has to happen *during* the wait, not after it.
    #[tokio::test(start_paused = true)]
    async fn viewer_input_does_not_pile_up_behind_the_hold() {
        let (tx, mut events) = unbounded_channel();
        let mut screen = screen();

        for _ in 0..1000 {
            tx.send(pointer()).unwrap();
        }

        let held = std::future::pending::<()>();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(200),
                hold_while(held, &mut events, &viewer(), &mut screen, || {
                    HoldFrame::Connecting
                }),
            )
            .await
            .is_err(),
            "the hold does not resolve, so the pump should still be waiting",
        );

        assert!(
            events.try_recv().is_err(),
            "every event sent during the hold must have been taken off the channel",
        );
    }

    #[tokio::test]
    async fn only_a_settled_size_repaints() {
        let (tx, mut events) = unbounded_channel();
        let mut input = RdpHoldInput {
            events: &mut events,
            screen: Arc::new(Mutex::new(screen())),
            resizes: Resizes::Defer(None),
            modifiers: Modifiers::default(),
        };
        tx.send(pointer()).unwrap();
        tx.send(ServerEvent::Input(DesktopInput::Key {
            keysym: Some(u32::from('a')),
            scancode: None,
            down: false,
        }))
        .unwrap();
        tx.send(ServerEvent::ResizeRequest {
            width: 4096,
            height: 4096,
        })
        .unwrap();
        tx.send(ServerEvent::Size {
            width: 1024,
            height: 768,
        })
        .unwrap();
        for _ in 0..3 {
            assert!(matches!(input.next().await, HoldEvent::Ignored));
        }
        assert!(matches!(input.next().await, HoldEvent::Repaint));
        assert!(matches!(
            input.resizes,
            Resizes::Defer(Some(ui::Screen {
                width: 4096,
                height: 4096
            }))
        ));
    }

    /// What the hold produced still reaches the caller.
    #[tokio::test]
    async fn the_held_outcome_is_returned() {
        let (_tx, mut events) = unbounded_channel::<ServerEvent>();
        let mut screen = screen();

        assert_eq!(
            hold_while(
                std::future::ready(7),
                &mut events,
                &viewer(),
                &mut screen,
                || HoldFrame::Connecting
            )
            .await
            .unwrap(),
            Some(7),
        );
    }

    /// A viewer can settle a new size mid-hold; the target has to be dialled at
    /// the size actually being shown, not the one negotiated before the wait.
    #[tokio::test]
    async fn a_size_settled_during_the_hold_is_kept() {
        let (tx, mut events) = unbounded_channel();
        let mut screen = screen();

        tx.send(ServerEvent::Size {
            width: 1024,
            height: 768,
        })
        .unwrap();
        tx.send(pointer()).unwrap();
        tx.send(ServerEvent::Size {
            width: 1920,
            height: 1080,
        })
        .unwrap();

        // Resolves only after the queued events have been drained.
        let held = tokio::time::sleep(Duration::from_millis(200));
        hold_while(held, &mut events, &viewer(), &mut screen, || {
            HoldFrame::Connecting
        })
        .await
        .unwrap();

        assert_eq!(screen.width, 1920);
        assert_eq!(screen.height, 1080);
    }

    /// Nothing is left to admit once the viewer is gone, and the caller has to
    /// hear about it: holding on would keep the approval request standing for a
    /// connection that no longer exists.
    #[tokio::test]
    async fn a_departed_viewer_ends_the_hold() {
        let (tx, mut events) = unbounded_channel::<ServerEvent>();
        let mut screen = screen();

        tx.send(pointer()).unwrap();
        drop(tx);

        assert!(
            hold_while(
                std::future::pending::<()>(),
                &mut events,
                &viewer(),
                &mut screen,
                || HoldFrame::Connecting
            )
            .await
            .unwrap()
            .is_none(),
            "the hold must end when the viewer disconnects, not wait out the window",
        );
    }

    /// The frames painted during the hold are the ones that keep the viewer from
    /// freezing on whatever it showed last.
    #[tokio::test]
    async fn the_viewer_is_painted_during_the_hold() {
        let (_tx, mut events) = unbounded_channel::<ServerEvent>();
        let (viewer_tx, mut viewer_rx) = channel(16);
        let mut screen = screen();

        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            hold_while(
                std::future::pending::<()>(),
                &mut events,
                &viewer_tx,
                &mut screen,
                || HoldFrame::Connecting,
            ),
        )
        .await;

        assert!(
            matches!(viewer_rx.try_recv(), Ok(ServerInput::Frame { .. })),
            "a frame must have been pushed to the viewer while the hold ran",
        );
    }
}

#[cfg(test)]
mod entry_input_tests {
    use super::{EntryAction, Modifiers, Scancode, key_entry_action, scancode_entry_action};

    fn ch(action: Option<EntryAction>) -> Option<char> {
        match action {
            Some(EntryAction::Char(c)) => Some(c),
            _ => None,
        }
    }

    fn with(code: u8, shift: bool, caps: bool) -> Option<EntryAction> {
        scancode_entry_action(
            Scancode {
                code,
                extended: false,
            },
            Modifiers { shift, caps },
        )
    }

    fn plain(code: u8) -> Option<EntryAction> {
        with(code, false, false)
    }

    fn e0(code: u8) -> Option<EntryAction> {
        scancode_entry_action(
            Scancode {
                code,
                extended: true,
            },
            Modifiers::default(),
        )
    }

    #[test]
    fn scancode_number_row() {
        // 0x02..=0x0b is the '1'..'0' row. The ends test the offset arithmetic
        assert_eq!(ch(plain(0x02)), Some('1'));
        assert_eq!(ch(plain(0x0a)), Some('9'));
        assert_eq!(ch(plain(0x0b)), Some('0'));
        assert_eq!(ch(with(0x02, true, false)), Some('!'));
        // Caps Lock does not shift non-letters
        assert_eq!(ch(with(0x02, false, true)), Some('1'));
    }

    #[test]
    fn scancode_letters_honour_shift_and_caps() {
        assert_eq!(ch(plain(0x10)), Some('q'));
        assert_eq!(ch(with(0x10, true, false)), Some('Q'));
        assert_eq!(ch(with(0x10, false, true)), Some('Q'));
        assert_eq!(ch(with(0x10, true, true)), Some('q'));
        assert_eq!(ch(plain(0x2c)), Some('z'));
        assert_eq!(ch(plain(0x39)), Some(' '));
    }

    #[test]
    fn scancode_keypad() {
        for (code, expected) in [
            (0x52u8, '0'),
            (0x4f, '1'),
            (0x50, '2'),
            (0x51, '3'),
            (0x4b, '4'),
            (0x4c, '5'),
            (0x4d, '6'),
            (0x47, '7'),
            (0x48, '8'),
            (0x49, '9'),
            (0x53, '.'),
            (0x4e, '+'),
        ] {
            assert_eq!(ch(plain(code)), Some(expected), "scancode {code:#x}");
        }
        assert_eq!(ch(e0(0x35)), Some('/'));
    }

    /// The nav cluster repeats the keypad's make codes under an E0 prefix; pressing an
    /// arrow must not enter a digit.
    #[test]
    fn scancode_nav_cluster_is_not_a_digit() {
        for code in [0x47u8, 0x48, 0x49, 0x4b, 0x4d, 0x4f, 0x50, 0x51, 0x52] {
            assert!(e0(code).is_none(), "extended scancode {code:#x}");
        }
        assert!(matches!(e0(0x1c), Some(EntryAction::Submit))); // numpad Enter
    }

    #[test]
    fn scancode_control_and_unmapped() {
        assert!(matches!(plain(0x0e), Some(EntryAction::Backspace)));
        assert!(matches!(plain(0x1c), Some(EntryAction::Submit)));
        assert!(plain(0x2a).is_none()); // Shift
        assert!(plain(0x3a).is_none()); // Caps Lock
        assert!(plain(0x3b).is_none()); // F1
        assert!(plain(0x00).is_none());
    }

    #[test]
    fn modifiers_follow_the_viewer_keys() {
        let mut m = Modifiers::default();
        let shift = |extended| Scancode {
            code: 0x2a,
            extended,
        };
        m.observe(shift(false), true);
        assert!(m.shift);
        m.observe(shift(false), false);
        assert!(!m.shift);
        let caps = Scancode {
            code: 0x3a,
            extended: false,
        };
        m.observe(caps, true);
        m.observe(caps, false);
        assert!(m.caps, "caps toggles on press only");
        m.observe(caps, true);
        assert!(!m.caps);
    }

    #[test]
    fn keysym_chars_control_and_unmapped() {
        for d in 0..=9u8 {
            let c = char::from(b'0' + d);
            assert_eq!(ch(key_entry_action(u32::from(c))), Some(c));
        }
        assert_eq!(ch(key_entry_action(u32::from('A'))), Some('A'));
        assert_eq!(ch(key_entry_action(u32::from(' '))), Some(' '));
        assert_eq!(ch(key_entry_action(u32::from('ö'))), Some('ö'));
        assert!(matches!(
            key_entry_action(0x08),
            Some(EntryAction::Backspace)
        ));
        assert!(matches!(key_entry_action(0x0d), Some(EntryAction::Submit)));
        assert!(matches!(key_entry_action(0x0a), Some(EntryAction::Submit)));
        assert!(key_entry_action(0x1b).is_none()); // Escape
    }
}

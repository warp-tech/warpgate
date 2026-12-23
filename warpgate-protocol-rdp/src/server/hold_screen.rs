//! Interactive authentication screens rendered to the RDP viewer before the target is
//! connected: a password missing from ClientInfo, or a second factor (TOTP / web approval)
//! required after the password has been accepted.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::mpsc::{Sender, UnboundedReceiver};
use warpgate_core::{AuthorizedIdentity, DesktopInput, Scancode, Services};
use warpgate_desktop_auth::{
    Deadline, HoldEvent, HoldFrame, HoldInputSource, HoldPainter as HoldPainterExt,
    InteractiveAuth, OtpAction, hold_while as hold_while_driver,
    run_hold_screen as run_hold_screen_driver,
};
use warpgate_desktop_ui as ui;

use super::protocol::{Event as ServerEvent, Input as ServerInput};

/// How often the holding screen repaints (spinner animation cadence).
const HOLD_RENDER_INTERVAL: Duration = Duration::from_millis(100);

/// Render a holding screen to the viewer and collect the interactive second factor — a
/// TOTP typed on the viewer's keyboard, or an out-of-band web approval — until the auth
/// state is fully accepted. Returns the authenticated user on success, `None` on failure
/// or viewer disconnect. Input events are read from the same channel as the main control
/// loop, so it hands us `&mut events` for the duration.
pub(super) async fn run_hold_screen(
    services: &Services,
    interactive: &InteractiveAuth,
    events: &mut UnboundedReceiver<ServerEvent>,
    server_in_tx: &Sender<ServerInput>,
    screen: &mut ui::Screen,
) -> Result<Option<AuthorizedIdentity>> {
    let mut hold = RdpHold::new(events, server_in_tx, *screen);
    let result = run_hold_screen_driver(
        services,
        interactive.state_id,
        crate::PROTOCOL_NAME,
        interactive.remote_ip,
        &mut hold.input,
        &mut hold.painter,
        Deadline::until_auth_state_expires(),
    )
    .await;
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
    let mut hold = RdpHold::new(events, server_in_tx, *screen);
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
    ) -> Self {
        let shared = Arc::new(Mutex::new(screen));
        Self {
            input: RdpHoldInput {
                events,
                screen: shared.clone(),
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

/// Reads RDP viewer input for the hold screen, mapping scancodes / Unicode keys to OTP
/// actions and tracking the viewer's negotiated size.
struct RdpHoldInput<'a> {
    events: &'a mut UnboundedReceiver<ServerEvent>,
    screen: Arc<Mutex<ui::Screen>>,
}

impl HoldInputSource for RdpHoldInput<'_> {
    async fn next(&mut self) -> HoldEvent {
        match self.events.recv().await {
            None => HoldEvent::Disconnected,
            Some(ServerEvent::Input(DesktopInput::Key {
                keysym,
                scancode,
                down: true,
            })) => scancode
                .and_then(scancode_otp_action)
                .or_else(|| keysym.and_then(key_otp_action))
                .map_or(HoldEvent::Other, HoldEvent::Otp),
            Some(
                ServerEvent::Size { width, height } | ServerEvent::ResizeRequest { width, height },
            ) => {
                *self.screen.lock().unwrap_or_else(PoisonError::into_inner) =
                    ui::Screen { width, height };
                HoldEvent::Other
            }
            Some(_) => HoldEvent::Other,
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

/// Collect a password that a native viewer did not include in ClientInfo. This is a
/// Warpgate-rendered prompt, not the target's logon screen: no target is connected and no
/// recording exists until the normal authentication flow accepts the returned password.
pub(super) async fn run_password_screen(
    events: &mut UnboundedReceiver<ServerEvent>,
    server_in_tx: &Sender<ServerInput>,
    screen: &mut ui::Screen,
) -> Result<Option<String>> {
    let mut painter = HoldPainter::new(*screen);
    let mut keyboard = PasswordKeyboard::default();
    let mut password = String::new();
    let mut ticker = tokio::time::interval(HOLD_RENDER_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            event = events.recv() => {
                let Some(event) = event else {
                    return Ok(None);
                };
                match event {
                    ServerEvent::Input(DesktopInput::Key {
                        keysym,
                        scancode,
                        down,
                    }) => match keyboard.action(keysym, scancode, down) {
                        Some(PasswordAction::Character(c))
                            if password.chars().count() < MAX_PASSWORD_CHARS =>
                        {
                            password.push(c);
                        }
                        Some(PasswordAction::Backspace) => {
                            password.pop();
                        }
                        Some(PasswordAction::Submit) if !password.is_empty() => {
                            return Ok(Some(password));
                        }
                        Some(PasswordAction::Cancel) => return Ok(None),
                        _ => {}
                    },
                    ServerEvent::Size { width, height }
                    | ServerEvent::ResizeRequest { width, height } => {
                        *screen = ui::Screen { width, height };
                        painter.set_screen(*screen);
                    }
                    _ => {}
                }
            },
            _ = ticker.tick() => {
                painter
                    .paint(server_in_tx, |screen, tick| {
                        ui::render_authentication(
                            screen,
                            tick,
                            &ui::AuthPrompt::Password {
                                entered: password.clone(),
                            },
                        )
                    })
                    .await?;
            },
        }
    }
}

const MAX_PASSWORD_CHARS: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
enum PasswordAction {
    Character(char),
    Backspace,
    Submit,
    Cancel,
}

#[derive(Default)]
struct PasswordKeyboard {
    left_shift: bool,
    right_shift: bool,
    caps_lock: bool,
}

impl PasswordKeyboard {
    fn shift(&self) -> bool {
        self.left_shift || self.right_shift
    }

    fn action(
        &mut self,
        keysym: Option<u32>,
        scancode: Option<Scancode>,
        down: bool,
    ) -> Option<PasswordAction> {
        if let Some(scancode) = scancode {
            match scancode.code {
                0x2a if !scancode.extended => {
                    self.left_shift = down;
                    return None;
                }
                0x36 if !scancode.extended => {
                    self.right_shift = down;
                    return None;
                }
                0x3a if !scancode.extended => {
                    if down {
                        self.caps_lock = !self.caps_lock;
                    }
                    return None;
                }
                _ => {}
            }
        }
        if !down {
            return None;
        }
        if let Some(action) = keysym.and_then(key_password_action) {
            return Some(action);
        }
        let scancode = scancode?;
        match scancode.code {
            0x0e if !scancode.extended => Some(PasswordAction::Backspace),
            0x1c => Some(PasswordAction::Submit),
            0x01 if !scancode.extended => Some(PasswordAction::Cancel),
            _ => scancode_password_char(scancode, self.shift(), self.caps_lock)
                .map(PasswordAction::Character),
        }
    }
}

fn key_password_action(keysym: u32) -> Option<PasswordAction> {
    match keysym {
        0x08 => Some(PasswordAction::Backspace),
        0x0d | 0x0a => Some(PasswordAction::Submit),
        0x1b => Some(PasswordAction::Cancel),
        _ => char::from_u32(keysym)
            .filter(|c| !c.is_control())
            .map(PasswordAction::Character),
    }
}

/// US set-1 fallback for viewers that do not send Unicode keyboard events. Unicode input
/// takes precedence, so a viewer reporting its own layout is not forced through this map.
fn scancode_password_char(scancode: Scancode, shift: bool, caps_lock: bool) -> Option<char> {
    if scancode.extended {
        return None;
    }
    let pair = match scancode.code {
        0x02 => ('1', '!'),
        0x03 => ('2', '@'),
        0x04 => ('3', '#'),
        0x05 => ('4', '$'),
        0x06 => ('5', '%'),
        0x07 => ('6', '^'),
        0x08 => ('7', '&'),
        0x09 => ('8', '*'),
        0x0a => ('9', '('),
        0x0b => ('0', ')'),
        0x0c => ('-', '_'),
        0x0d => ('=', '+'),
        0x10 => ('q', 'Q'),
        0x11 => ('w', 'W'),
        0x12 => ('e', 'E'),
        0x13 => ('r', 'R'),
        0x14 => ('t', 'T'),
        0x15 => ('y', 'Y'),
        0x16 => ('u', 'U'),
        0x17 => ('i', 'I'),
        0x18 => ('o', 'O'),
        0x19 => ('p', 'P'),
        0x1a => ('[', '{'),
        0x1b => (']', '}'),
        0x1e => ('a', 'A'),
        0x1f => ('s', 'S'),
        0x20 => ('d', 'D'),
        0x21 => ('f', 'F'),
        0x22 => ('g', 'G'),
        0x23 => ('h', 'H'),
        0x24 => ('j', 'J'),
        0x25 => ('k', 'K'),
        0x26 => ('l', 'L'),
        0x27 => (';', ':'),
        0x28 => ('\'', '"'),
        0x29 => ('`', '~'),
        0x2b => ('\\', '|'),
        0x2c => ('z', 'Z'),
        0x2d => ('x', 'X'),
        0x2e => ('c', 'C'),
        0x2f => ('v', 'V'),
        0x30 => ('b', 'B'),
        0x31 => ('n', 'N'),
        0x32 => ('m', 'M'),
        0x33 => (',', '<'),
        0x34 => ('.', '>'),
        0x35 => ('/', '?'),
        0x39 => (' ', ' '),
        0x47 => ('7', '7'),
        0x48 => ('8', '8'),
        0x49 => ('9', '9'),
        0x4a => ('-', '-'),
        0x4b => ('4', '4'),
        0x4c => ('5', '5'),
        0x4d => ('6', '6'),
        0x4e => ('+', '+'),
        0x4f => ('1', '1'),
        0x50 => ('2', '2'),
        0x51 => ('3', '3'),
        0x52 => ('0', '0'),
        0x53 => ('.', '.'),
        _ => return None,
    };
    let uppercase = if pair.0.is_ascii_alphabetic() {
        shift != caps_lock
    } else {
        shift
    };
    Some(if uppercase { pair.1 } else { pair.0 })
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

/// Map a PC/AT set-1 scancode (what mstsc/FreeRDP send) to an OTP action.
fn scancode_otp_action(scancode: Scancode) -> Option<OtpAction> {
    let Scancode { code, extended } = scancode;
    // The nav cluster shares its make codes with the keypad and is told apart only by the
    // E0 prefix, so without this an arrow key would type a digit. Numpad Enter is the one
    // extended key that still means something here.
    if extended && code != 0x1c {
        return None;
    }
    Some(match code {
        0x02..=0x0a => OtpAction::Digit(char::from(b'1' + (code - 0x02))), // top row 1..9
        0x0b | 0x52 => OtpAction::Digit('0'),                              // keypad 0
        0x4f => OtpAction::Digit('1'),
        0x50 => OtpAction::Digit('2'),
        0x51 => OtpAction::Digit('3'),
        0x4b => OtpAction::Digit('4'),
        0x4c => OtpAction::Digit('5'),
        0x4d => OtpAction::Digit('6'),
        0x47 => OtpAction::Digit('7'),
        0x48 => OtpAction::Digit('8'),
        0x49 => OtpAction::Digit('9'),
        0x0e => OtpAction::Backspace,
        0x1c => OtpAction::Submit, // Enter (main + keypad)
        _ => return None,
    })
}

/// Map a Unicode keypress (viewers that send `Key` instead of scancodes) to an OTP action.
fn key_otp_action(keysym: u32) -> Option<OtpAction> {
    Some(match keysym {
        0x30..=0x39 => OtpAction::Digit(char::from(u8::try_from(keysym).ok()?)), // '0'..'9'
        0x08 => OtpAction::Backspace,
        0x0d | 0x0a => OtpAction::Submit, // CR / LF
        _ => return None,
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
mod otp_input_tests {
    use super::{OtpAction, Scancode, key_otp_action, scancode_otp_action};

    fn digit(action: Option<OtpAction>) -> Option<char> {
        match action {
            Some(OtpAction::Digit(c)) => Some(c),
            _ => None,
        }
    }

    fn plain(code: u8) -> Option<OtpAction> {
        scancode_otp_action(Scancode {
            code,
            extended: false,
        })
    }

    fn e0(code: u8) -> Option<OtpAction> {
        scancode_otp_action(Scancode {
            code,
            extended: true,
        })
    }

    #[test]
    fn scancode_number_row() {
        // 0x02..=0x0a is the '1'..'9' row (computed, so guard the ends), 0x0b is '0'.
        assert_eq!(digit(plain(0x02)), Some('1'));
        assert_eq!(digit(plain(0x0a)), Some('9'));
        assert_eq!(digit(plain(0x0b)), Some('0'));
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
        ] {
            assert_eq!(digit(plain(code)), Some(expected), "scancode {code:#x}");
        }
    }

    /// The nav cluster repeats the keypad's make codes under an E0 prefix; pressing an
    /// arrow must not enter a digit.
    #[test]
    fn scancode_nav_cluster_is_not_a_digit() {
        for code in [0x47u8, 0x48, 0x49, 0x4b, 0x4d, 0x4f, 0x50, 0x51, 0x52] {
            assert!(e0(code).is_none(), "extended scancode {code:#x}");
        }
        assert!(matches!(e0(0x1c), Some(OtpAction::Submit))); // numpad Enter
    }

    #[test]
    fn scancode_control_and_unmapped() {
        assert!(matches!(plain(0x0e), Some(OtpAction::Backspace)));
        assert!(matches!(plain(0x1c), Some(OtpAction::Submit)));
        assert!(plain(0x3b).is_none()); // F1 — not an OTP key
        assert!(plain(0x00).is_none());
    }

    #[test]
    fn keysym_digits_control_and_unmapped() {
        for d in 0..=9u8 {
            let c = char::from(b'0' + d);
            assert_eq!(digit(key_otp_action(u32::from(c))), Some(c));
        }
        assert!(matches!(key_otp_action(0x08), Some(OtpAction::Backspace)));
        assert!(matches!(key_otp_action(0x0d), Some(OtpAction::Submit)));
        assert!(matches!(key_otp_action(0x0a), Some(OtpAction::Submit)));
        assert!(key_otp_action(u32::from('A')).is_none());
        assert!(key_otp_action(u32::from(' ')).is_none());
    }
}

#[cfg(test)]
mod password_input_tests {
    use tokio::sync::mpsc::{channel, unbounded_channel};

    use super::*;

    fn scan(code: u8) -> Option<Scancode> {
        Some(Scancode {
            code,
            extended: false,
        })
    }

    fn key(keysym: Option<u32>, scancode: Option<Scancode>, down: bool) -> ServerEvent {
        ServerEvent::Input(DesktopInput::Key {
            keysym,
            scancode,
            down,
        })
    }

    #[test]
    fn scancodes_track_shift_caps_lock_and_keypad() {
        let mut keyboard = PasswordKeyboard::default();
        assert_eq!(
            keyboard.action(None, scan(0x1e), true),
            Some(PasswordAction::Character('a'))
        );
        assert_eq!(keyboard.action(None, scan(0x2a), true), None);
        assert_eq!(
            keyboard.action(None, scan(0x1e), true),
            Some(PasswordAction::Character('A'))
        );
        assert_eq!(
            keyboard.action(None, scan(0x02), true),
            Some(PasswordAction::Character('!'))
        );
        assert_eq!(keyboard.action(None, scan(0x2a), false), None);
        assert_eq!(keyboard.action(None, scan(0x3a), true), None);
        assert_eq!(
            keyboard.action(None, scan(0x1e), true),
            Some(PasswordAction::Character('A'))
        );
        assert_eq!(keyboard.action(None, scan(0x3a), false), None);
        assert_eq!(keyboard.action(None, scan(0x3a), true), None);
        assert_eq!(
            keyboard.action(None, scan(0x52), true),
            Some(PasswordAction::Character('0'))
        );
    }

    #[test]
    fn releasing_one_shift_keeps_the_other_shift_active() {
        let mut keyboard = PasswordKeyboard::default();
        assert_eq!(keyboard.action(None, scan(0x2a), true), None);
        assert_eq!(keyboard.action(None, scan(0x36), true), None);
        assert_eq!(keyboard.action(None, scan(0x2a), false), None);
        assert_eq!(
            keyboard.action(None, scan(0x1e), true),
            Some(PasswordAction::Character('A'))
        );
        assert_eq!(keyboard.action(None, scan(0x36), false), None);
        assert_eq!(
            keyboard.action(None, scan(0x1e), true),
            Some(PasswordAction::Character('a'))
        );
    }

    #[test]
    fn unicode_input_preserves_the_viewers_layout() {
        let mut keyboard = PasswordKeyboard::default();
        assert_eq!(
            keyboard.action(Some(u32::from('é')), None, true),
            Some(PasswordAction::Character('é'))
        );
        assert_eq!(
            keyboard.action(Some(0x08), None, true),
            Some(PasswordAction::Backspace)
        );
        assert_eq!(
            keyboard.action(Some(0x0d), None, true),
            Some(PasswordAction::Submit)
        );
        assert_eq!(
            keyboard.action(Some(0x1b), None, true),
            Some(PasswordAction::Cancel)
        );
        assert_eq!(keyboard.action(Some(u32::from('x')), None, false), None);
    }

    #[tokio::test]
    async fn the_password_prompt_returns_the_entered_password() {
        let (tx, mut events) = unbounded_channel();
        let (viewer_tx, _viewer_rx) = channel(16);
        let mut screen = ui::Screen::default();
        tx.send(key(Some(u32::from('s')), None, true)).unwrap();
        tx.send(key(Some(u32::from('é')), None, true)).unwrap();
        tx.send(key(Some(0x08), None, true)).unwrap();
        tx.send(key(Some(u32::from('x')), None, true)).unwrap();
        tx.send(key(Some(0x0d), None, true)).unwrap();

        let password = run_password_screen(&mut events, &viewer_tx, &mut screen)
            .await
            .unwrap();
        assert_eq!(password.as_deref(), Some("sx"));
    }

    #[tokio::test]
    async fn escape_cancels_the_password_prompt() {
        let (tx, mut events) = unbounded_channel();
        let (viewer_tx, _viewer_rx) = channel(16);
        let mut screen = ui::Screen::default();
        tx.send(key(Some(0x1b), None, true)).unwrap();
        assert_eq!(
            run_password_screen(&mut events, &viewer_tx, &mut screen)
                .await
                .unwrap(),
            None
        );
    }
}

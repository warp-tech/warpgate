//! The viewer-facing hold screen: rendered into the VNC framebuffer while connecting to the
//! backend and while collecting the credentials that the policy still needs

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::io::AsyncWrite;
use tokio::sync::{Mutex, mpsc};
use tokio::time::sleep;
use warpgate_common::UserSessionId;
use warpgate_core::{AuthorizedIdentity, Services};
use warpgate_db_entities::Parameters;
use warpgate_desktop_auth::{
    Deadline, EntryAction, HoldEvent, HoldFrame, HoldInputSource, HoldPainter, hold_while,
    run_hold_screen,
};
use warpgate_desktop_ui as ui;

use super::RenderState;
use super::protocol::{ClientEvent, write_server_cut_text};

/// Await `wait` while rendering hold UI, see [hold_while]
pub(super) async fn render_while<W, F>(
    viewer_wr: &mut W,
    events_rx: &mut mpsc::Receiver<ClientEvent>,
    render: &mut RenderState,
    wait: F,
    frame: impl Fn() -> HoldFrame<'static>,
) -> Result<F::Output>
where
    W: AsyncWrite + Unpin + Send,
    F: Future,
{
    let mut hold = VncHold::new(viewer_wr, events_rx, render);
    let result = hold_while(wait, &mut hold.input, &mut hold.painter, frame).await;
    hold.finish(render).await;
    result?.ok_or_else(|| anyhow!("VNC viewer disconnected while held"))
}

/// ui animation frame interval while connecting to the backend
const SPINNER_INTERVAL: Duration = Duration::from_millis(30);

/// Show the login banner, if one is configured, and block until the viewer acknowledges it
/// with any key or pointer button.
pub(super) async fn show_banner<W>(
    viewer_wr: &mut W,
    events_rx: &mut mpsc::Receiver<ClientEvent>,
    render: &mut RenderState,
    services: &Services,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let Some(banner) = Parameters::Entity::get(&services.db)
        .await?
        .banner_text()
        .map(str::to_owned)
    else {
        return Ok(());
    };

    loop {
        tokio::select! {
            event = events_rx.recv(), if !render.reader_done => {
                let Some(event) = event else {
                    render.note_event(None);
                    bail!("VNC viewer disconnected while viewing banner");
                };
                let acknowledged = matches!(
                    event,
                    ClientEvent::Key { down: true, .. }
                        // Any pressed button; a bare move (empty mask) isn't an acknowledgement.
                        | ClientEvent::Pointer { buttons: 1.., .. }
                );
                render.note_event(Some(&event));
                if acknowledged {
                    return Ok(());
                }
            }
            () = sleep(SPINNER_INTERVAL), if render.pending_request => {
                render.paint(viewer_wr, |screen, tick| ui::render_banner(screen, tick, &banner)).await?;
            }
        }
    }
}

/// Show the hold screen until the auth state is accepted
pub(super) async fn collect_additional_credentials<W>(
    viewer_wr: &mut W,
    events_rx: &mut mpsc::Receiver<ClientEvent>,
    render: &mut RenderState,
    services: &Services,
    state_id: UserSessionId,
    remote_ip: IpAddr,
) -> Result<AuthorizedIdentity>
where
    W: AsyncWrite + Unpin + Send,
{
    let mut hold = VncHold::new(viewer_wr, events_rx, render);
    let result = run_hold_screen(
        services,
        state_id,
        remote_ip,
        &mut hold.input,
        &mut hold.painter,
        Deadline::until_auth_state_expires(),
    )
    .await;
    hold.finish(render).await;
    match result? {
        Some(identity) => Ok(identity),
        None => bail!("VNC interactive authentication was not completed"),
    }
}

struct VncHold<'a, W> {
    input: VncHoldInput<'a>,
    painter: VncHoldPainter<'a, W>,
    shared: Arc<Mutex<RenderState>>,
}

impl<'a, W> VncHold<'a, W> {
    fn new(
        viewer_wr: &'a mut W,
        events_rx: &'a mut mpsc::Receiver<ClientEvent>,
        render: &RenderState,
    ) -> Self {
        let shared = Arc::new(Mutex::new(render.clone()));
        Self {
            input: VncHoldInput {
                events_rx,
                render: shared.clone(),
            },
            painter: VncHoldPainter {
                viewer_wr,
                render: shared.clone(),
            },
            shared,
        }
    }

    async fn finish(self, render: &mut RenderState) {
        *render = self.shared.lock().await.clone();
    }
}

/// Reads VNC viewer input for the hold screen, mapping X11 keysyms to entry actions and
/// folding every other message into the shared [`RenderState`] via `note_event`.
struct VncHoldInput<'a> {
    events_rx: &'a mut mpsc::Receiver<ClientEvent>,
    render: Arc<Mutex<RenderState>>,
}

impl HoldInputSource for VncHoldInput<'_> {
    async fn next(&mut self) -> HoldEvent {
        match self.events_rx.recv().await {
            None => {
                self.render.lock().await.note_event(None);
                HoldEvent::Disconnected
            }
            some => {
                let mut render = self.render.lock().await;
                // An incremental request only asks for what changed
                let repaint = match &some {
                    Some(ClientEvent::WantsFrame { incremental }) => {
                        !incremental || render.frame_owed
                    }
                    _ => false,
                };
                match render
                    .note_event(some.as_ref())
                    .and_then(keysym_entry_action)
                {
                    Some(action) => {
                        // Repaint so the typed character shows even though the viewer only
                        // requests frames on its own schedule.
                        render.pending_request = true;
                        HoldEvent::Entry(action)
                    }
                    None if repaint => HoldEvent::Repaint,
                    None => HoldEvent::Ignored,
                }
            }
        }
    }
}

/// Paints the VNC hold screen, gated on an outstanding viewer frame request (VNC is
/// pull-based), and delivers the web-approval URL via server-cut-text.
struct VncHoldPainter<'a, W> {
    viewer_wr: &'a mut W,
    render: Arc<Mutex<RenderState>>,
}

impl<W: AsyncWrite + Unpin + Send> HoldPainter for VncHoldPainter<'_, W> {
    async fn paint(&mut self, frame: HoldFrame<'_>) -> Result<()> {
        let mut render = self.render.lock().await;
        if !render.pending_request {
            render.frame_owed = true;
            return Ok(());
        }
        render
            .paint(self.viewer_wr, |screen, tick| frame.render(screen, tick))
            .await
    }

    async fn present_web_approval_url(&mut self, url: Option<&str>) -> Result<()> {
        if let Some(url) = url {
            write_server_cut_text(self.viewer_wr, url).await.ok();
        }
        Ok(())
    }

    fn render_interval(&self) -> Duration {
        SPINNER_INTERVAL
    }
}

// X11 keysyms accepted in the entry field
const KEYSYM_BACKSPACE: u32 = 0xFF08;
const KEYSYM_RETURN: u32 = 0xFF0D;
const KEYSYM_KP_ENTER: u32 = 0xFF8D;
/// KP_Multiply..=KP_9 are their ASCII character plus [`KEYSYM_KP_OFFSET`]
const KEYSYM_KP_MULTIPLY: u32 = 0xFFAA;
const KEYSYM_KP_9: u32 = 0xFFB9;
const KEYSYM_KP_OFFSET: u32 = 0xFF80;
/// Keysyms for characters beyond Latin-1 are the Unicode code point plus this
const KEYSYM_UNICODE_OFFSET: u32 = 0x0100_0000;

/// Map an X11 keysym to an entry action. Latin-1 keysyms equal their code points
fn keysym_entry_action(keysym: u32) -> Option<EntryAction> {
    Some(match keysym {
        KEYSYM_BACKSPACE => EntryAction::Backspace,
        KEYSYM_RETURN | KEYSYM_KP_ENTER => EntryAction::Submit,
        0x20..=0x7e | 0xa0..=0xff => EntryAction::Char(char::from_u32(keysym)?),
        KEYSYM_KP_MULTIPLY..=KEYSYM_KP_9 => {
            EntryAction::Char(char::from_u32(keysym - KEYSYM_KP_OFFSET)?)
        }
        KEYSYM_UNICODE_OFFSET.. => EntryAction::Char(
            char::from_u32(keysym - KEYSYM_UNICODE_OFFSET).filter(|c| !c.is_control())?,
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod keysym_tests {
    use super::{EntryAction, keysym_entry_action};

    fn ch(keysym: u32) -> Option<char> {
        match keysym_entry_action(keysym) {
            Some(EntryAction::Char(c)) => Some(c),
            _ => None,
        }
    }

    #[test]
    fn latin1_keypad_and_unicode_keysyms() {
        assert_eq!(ch(u32::from('a')), Some('a'));
        assert_eq!(ch(u32::from('7')), Some('7'));
        assert_eq!(ch(0xF6), Some('ö'));
        assert_eq!(ch(0xFFB7), Some('7')); // KP_7
        assert_eq!(ch(0xFFAB), Some('+')); // KP_Add
        assert_eq!(ch(0x0100_0000 | u32::from('€')), Some('€'));
        assert!(matches!(
            keysym_entry_action(0xFF08),
            Some(EntryAction::Backspace)
        ));
        assert!(matches!(
            keysym_entry_action(0xFF8D),
            Some(EntryAction::Submit)
        ));
        assert!(keysym_entry_action(0xFFE1).is_none()); // Shift_L
        assert!(keysym_entry_action(0xFF1B).is_none()); // Escape
    }
}

#[cfg(test)]
mod repaint_tests {
    use super::*;

    #[tokio::test]
    async fn an_incremental_request_repaints_only_an_owed_frame() {
        let (tx, mut events_rx) = mpsc::channel(8);
        let render = Arc::new(Mutex::new(RenderState::new()));
        let mut input = VncHoldInput {
            events_rx: &mut events_rx,
            render: render.clone(),
        };
        let pointer = ClientEvent::Pointer {
            x: 1,
            y: 1,
            buttons: 0,
        };
        tx.send(pointer).await.unwrap();
        tx.send(ClientEvent::WantsFrame { incremental: false })
            .await
            .unwrap();
        tx.send(ClientEvent::WantsFrame { incremental: true })
            .await
            .unwrap();
        assert!(matches!(input.next().await, HoldEvent::Ignored));
        assert!(matches!(input.next().await, HoldEvent::Repaint));
        assert!(matches!(input.next().await, HoldEvent::Ignored));

        render.lock().await.frame_owed = true;
        tx.send(ClientEvent::WantsFrame { incremental: true })
            .await
            .unwrap();
        assert!(matches!(input.next().await, HoldEvent::Repaint));
    }
}

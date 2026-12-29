use core::cell::RefCell;
use core::fmt;
use core::net::{IpAddr, SocketAddr};
#[cfg(feature = "egfx")]
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
#[cfg(feature = "usb")]
use std::collections::HashMap;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use ironrdp_acceptor::{
    Acceptor, AcceptorResult, BeginResult, ConnectionSetupHandler, ConnectorError, ConnectorErrorExt as _,
    CredentialOrigin, CredsspBackend, DesktopSize, NStatusCode, ReceivedCredentials,
};
use ironrdp_async::Framed;
use ironrdp_cliprdr::CliprdrServer;
use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_core::{MonotonicInstant, WriteBuf};
use ironrdp_displaycontrol::pdu::{DisplayControlCapabilities, DisplayControlMonitorLayout};
use ironrdp_displaycontrol::server::DisplayControlServer;
use ironrdp_dvc as dvc;
#[cfg(feature = "usb")]
use ironrdp_dvc::DynamicChannelId;
use ironrdp_error::ResultExt as _;
#[cfg(feature = "usb")]
use ironrdp_pdu::PduError;
use ironrdp_pdu::codecs::rfx::{OperatingMode, Quant};
use ironrdp_pdu::gcc::ChannelName;
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::rdp::capability_sets::{
    BitmapCodecs, CapabilitySet, CmdFlags, Codec, CodecProperty, EntropyBits, GeneralExtraFlags,
    LargePointerSupportFlags, RemoteFxContainer, RfxICapFlags,
};
pub use ironrdp_pdu::rdp::client_info::Credentials;
use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu;
use ironrdp_pdu::window::WindowingOrder;
use ironrdp_pdu::{Action, mcs, nego, rdp};
use ironrdp_rdpdr as rdpdr;
use ironrdp_rdpeai as rdpeai;
use ironrdp_rdpsnd as rdpsnd;
use ironrdp_server_session::{
    AInputHandler, LinkState, MAX_FASTPATH_UPDATE_SIZE, NegotiatedActivation, ServerActiveStage,
    ServerActiveStageBuilder, ServerActiveStageOutput, TimerConfig, encode_disconnect_provider_ultimatum,
};
use ironrdp_svc::{
    ChannelFlags, StaticChannelSet, SvcMessage, SvcProcessor, SvcProcessorMessages, server_encode_svc_messages,
};
use ironrdp_tokio::{FramedRead, FramedWrite, TokioFramed, split_tokio_framed, unsplit_tokio_framed};
use rand::RngCore as _;
use rdpdr::server::{RdpdrServer, RdpdrServerMessage};
use rdpeai::server::{RdpeaiServer, RdpeaiServerMessage};
use rdpsnd::server::{RdpsndDvcServer, RdpsndServer, RdpsndServerMessage, RdpsndTransport};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};
use tracing::{debug, error, info, trace, warn};

use crate::autodetect::AutoDetectHandles;
use crate::clipboard::CliprdrServerFactory;
use crate::display::{DisplayContext, DisplayUpdate, RdpServerDisplay, RdpServerDisplayUpdates};
use crate::echo::{EchoDvcBridge, EchoServerHandle, EchoServerMessage, build_echo_request};
use crate::encoder::{EncoderIter, RemoteFxCodec, UpdateEncoder, UpdateEncoderCodecs};
use crate::error::{ServerError, ServerErrorExt as _, ServerErrorKind, ServerResult};
#[cfg(feature = "egfx")]
use crate::gfx::{EgfxServerMessage, GfxContext, GfxServerFactory};
use crate::handler::{KeyboardEvent, MouseEvent, RdpServerInputHandler};
use crate::heartbeat::HeartbeatConfig;
use crate::multitransport;
use crate::rdpeai::RdpeaiServerFactory;
use crate::rdpei::RdpeiServerFactory;
#[cfg(feature = "usb")]
use crate::urbdrc::{
    DeviceFactory, ServerDeviceIoReq, ServerUsbDevice, UrbdrcDeviceServerMessage, UrbdrcServerMessage,
    UsbControlHandle, UsbDeviceHandle,
};
use crate::{RdpdrServerFactory, SoundServerFactory, builder, capabilities};
#[cfg(feature = "usb")]
use ironrdp_rdpeusb::{InterfaceAlloc, server::UrbdrcControlServer, server::UrbdrcDeviceServer};

/// TCP listen backlog size for the RDP server socket.
const LISTENER_BACKLOG: u32 = 1024;

/// How long [`RdpServer::run`]'s TCP source waits after a failed accept before
/// it reports the failure, so a persistent one (no file descriptors left) is not
/// retried in a tight loop.
const TCP_ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

#[cfg(feature = "egfx")]
fn client_core_frame_ack_limit(capabilities: &[CapabilitySet]) -> Option<NonZeroU32> {
    capabilities.iter().find_map(|capability| match capability {
        CapabilitySet::FrameAcknowledge(capability) => NonZeroU32::new(capability.max_unacknowledged_frame_count),
        _ => None,
    })
}

/// The Fast-Path Update size the client can reassemble, capped by the server's own.
///
/// A client's [MaxRequestSize] is the size of its reassembly buffer, which caps the largest
/// fragmented Fast-Path Update it can take. A client that sends no Multifragment Update
/// Capability Set, or a zero size, leaves the server's in place.
///
/// Neither value is taken below one Fast-Path fragment: an update that size is sent
/// unfragmented and never reaches the reassembly buffer, and a smaller value would only make
/// the encoder cut every frame into tiny tiles, or refuse every update at zero.
///
/// [MaxRequestSize]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/01717954-716a-424d-af35-28fb2b86df89
#[cfg_attr(feature = "__test", visibility::make(pub))]
fn client_max_request_size(server_max_request_size: u32, capabilities: &[CapabilitySet]) -> u32 {
    #[expect(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "try_from is not const; the assertion fails the build if the fragment size outgrows a u32"
    )]
    const ONE_FRAGMENT: u32 = {
        assert!(MAX_FASTPATH_UPDATE_SIZE <= u32::MAX as usize);
        MAX_FASTPATH_UPDATE_SIZE as u32
    };

    let server_max_request_size = server_max_request_size.max(ONE_FRAGMENT);
    capabilities
        .iter()
        .find_map(|capability| match capability {
            CapabilitySet::MultiFragmentUpdate(capability) if capability.max_request_size != 0 => {
                Some(capability.max_request_size)
            }
            _ => None,
        })
        .map_or(server_max_request_size, |client| {
            client.max(ONE_FRAGMENT).min(server_max_request_size)
        })
}

const AUTO_RECONNECT_COOKIE_UPDATE_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// A redraw interval for [`RdpServer::enable_redraw_pacing`]: A client that asks without pause gets about three redraws
/// a second, and a request that waits is answered within a third of a second.
pub const DEFAULT_REDRAW_INTERVAL: Duration = Duration::from_millis(300);

/// How often the server drives [`CliprdrServer::drive_timeouts`].
///
/// The clipboard channel tracks clipboard-data locks, in-flight file contents
/// requests and locked file list snapshots against wall-clock deadlines, but it
/// has no timer of its own: the docs on `drive_timeouts` require the embedder to
/// call it periodically. `ironrdp-client` and `ironrdp-web` already do; without
/// this the server role never sends `Unlock` PDUs, never expires locks and never
/// answers abandoned file contents requests.
///
/// Two of those sweeps reach the backend with no PDU from the peer behind them:
/// a file contents request left pending past the transfer timeout is answered
/// with a synthetic error through [`on_file_contents_response`], and a locked
/// file list snapshot left inactive for that same window is dropped with
/// [`on_unlock`]. Both already run for the client and web roles; a server
/// backend starts seeing them once this timer does.
///
/// [`on_file_contents_response`]: ironrdp_cliprdr::backend::CliprdrBackend::on_file_contents_response
/// [`on_unlock`]: ironrdp_cliprdr::backend::CliprdrBackend::on_unlock
const CLIPRDR_DRIVE_TIMEOUTS_INTERVAL: Duration = Duration::from_secs(5);

/// How long a single [`ironrdp_acceptor::accept_finalize`] pass may take before
/// the connection is dropped.
///
/// A client can complete the whole security handshake — X.224, TLS, and CredSSP
/// where applicable — and then stop producing PDUs, leaving the server blocked
/// on a socket read with no timeout. Because `RdpServer` serves one connection
/// at a time, that connection then holds the server indefinitely: the socket
/// stays ESTABLISHED with both TCP queues empty, and nothing tears it down.
/// This has been observed in the field against a real client, which completed
/// MCS Connect, Erect Domain, Attach User and every channel join and then never
/// sent its Client Info PDU; the connection sat there for 45 minutes.
///
/// Generous on purpose: a healthy finalize is sub-second, and even over a slow
/// mobile link with heavy retransmits the whole pass stays within a few
/// seconds. A false timeout is cheap — the connection is dropped and the client
/// reconnects (immediately, if it holds an auto-reconnect cookie).
const FINALIZE_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on negotiating and authenticating a connection: X.224
/// negotiation, the TLS handshake and CredSSP, everything before
/// `accept_finalize`.
///
/// Every step reads from a peer that has not authenticated yet, so without a
/// bound a client that connects and goes silent holds the connection forever.
/// Under [`ConnectionPolicy::Queue`] that blocks every later client too.
///
/// Generous on purpose: some clients prompt for the password in the middle of
/// this phase, so a person typing is inside it (7-11 s measured with Windows
/// App for macOS), and CredSSP over a slow mobile link has taken 12.5 s. A
/// certificate warning does not hold the phase open: mstsc and Windows App
/// close their connection within about 20 s of showing one and reconnect once
/// the user answers. Preemption candidates keep their own shorter budget,
/// [`CANDIDATE_NEGOTIATION_TIMEOUT`].
///
/// The budget also covers the server's own work in this phase, including a
/// configured credential validator, so a validator that hangs is cut off here
/// too.
///
/// An embedder overrides it with `with_negotiation_timeout` on
/// [`RdpServer::builder`].
///
/// `tests/server/negotiation_timeout.rs` in `ironrdp-testsuite-core` pins this
/// value; change both together.
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(60);

/// The clock a connection loop gives the session, which reads no clock of its own.
///
/// It is tokio's clock, so a test that pauses and advances tokio's time moves the session's timers with it.
/// Its zero is the start of the connection that owns it, not a process-wide moment, so a clock that a test advanced
/// for one connection can't leave another one waiting for a time that has already passed.
/// Only differences are meaningful.
#[derive(Clone, Copy)]
struct SessionClock {
    epoch: tokio::time::Instant,
}

impl SessionClock {
    fn start() -> Self {
        Self {
            epoch: tokio::time::Instant::now(),
        }
    }

    /// The current time on the clock.
    fn now(self) -> MonotonicInstant {
        MonotonicInstant::from_millis(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// When a deadline the session reports falls on tokio's clock.
    fn deadline(self, deadline: MonotonicInstant) -> tokio::time::Instant {
        self.epoch + Duration::from_millis(deadline.as_millis())
    }
}

/// Action to take after a client disconnects.
///
/// Returned by [`ConnectionHandler::on_disconnected`] to control whether
/// the server continues accepting new connections or shuts down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostConnectionAction {
    /// Continue accepting new connections.
    Continue,
    /// Stop the accept loop and return from [`RdpServer::run`] or [`RdpServer::serve`].
    Stop,
}

/// Per-connection metadata captured during connection setup, made available to
/// [`ConnectionHandler::on_connection_info`] once the connection is established.
///
/// This metadata includes fields from the [Info Packet (TS_INFO_PACKET), section 2.2.1.11.1.1],
/// [Client Core Data (TS_UD_CS_CORE), section 2.2.1.3.2],
/// [Extended Info Packet (TS_EXTENDED_INFO_PACKET), section 2.2.1.11.1.1.1],
/// and [Client Monitor Data (TS_UD_CS_MONITOR), section 2.2.1.3.6].
///
/// [Info Packet (TS_INFO_PACKET), section 2.2.1.11.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/732394f5-e2b5-4ac5-8a0a-35345386b0d1
/// [Client Core Data (TS_UD_CS_CORE), section 2.2.1.3.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/00f1da4a-ee9c-421a-852f-c19f92343d73
/// [Extended Info Packet (TS_EXTENDED_INFO_PACKET), section 2.2.1.11.1.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/05ada9e4-a468-494b-8694-eb806a0ecc89
/// [Client Monitor Data (TS_UD_CS_MONITOR), section 2.2.1.3.6]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/a8029f8e-01e1-4f19-af67-bcad5bdef624
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConnectionInfo {
    /// See [`ironrdp_acceptor::AcceptorResult::client_name`].
    pub client_name: String,
    /// See [`ironrdp_acceptor::AcceptorResult::client_version`].
    pub client_version: ironrdp_pdu::gcc::RdpVersion,
    /// See [`ironrdp_acceptor::AcceptorResult::client_build`].
    pub client_build: u32,
    /// The General Capability Set the client sent in its Confirm Active PDU
    /// (MS-RDPBCGR 2.2.7.1.1): its platform (`major_platform_type`,
    /// `minor_platform_type`), protocol version and extra flags. `None` if the
    /// client sent none. Like the fields above, informational: a client can
    /// claim any platform.
    pub client_general_capabilities: Option<rdp::capability_sets::General>,
    /// The client's [Bitmap Capability Set (TS_BITMAP_CAPABILITYSET), section 2.2.7.1.2].
    /// Its `desktop_resize_flag` says whether the client supports a resize by the Deactivation-Reactivation Sequence.
    /// Its `desktop_width` and `desktop_height` are the session's size, which a client may take from the server.
    /// [`Self::client_desktop_size`] is the size the client asked for.
    ///
    /// [Bitmap Capability Set (TS_BITMAP_CAPABILITYSET), section 2.2.7.1.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/76670547-e35c-4b95-a242-5729a21b83f6
    pub client_bitmap_capabilities: Option<rdp::capability_sets::Bitmap>,
    /// See [`ironrdp_acceptor::AcceptorResult::keyboard_layout`].
    pub keyboard_layout: u32,
    /// See [`ironrdp_acceptor::AcceptorResult::keyboard_type`].
    pub keyboard_type: ironrdp_pdu::gcc::KeyboardType,
    /// See [`ironrdp_acceptor::AcceptorResult::keyboard_subtype`].
    pub keyboard_subtype: u32,
    /// See [`ironrdp_acceptor::AcceptorResult::keyboard_functional_keys_count`].
    pub keyboard_functional_keys_count: u32,
    /// See [`ironrdp_acceptor::AcceptorResult::ime_file_name`].
    pub ime_file_name: String,
    /// See [`ironrdp_acceptor::AcceptorResult::desktop_scale_factor`].
    pub desktop_scale_factor: Option<u32>,
    /// See [`ironrdp_acceptor::AcceptorResult::device_scale_factor`].
    pub device_scale_factor: Option<u32>,
    /// See [`ironrdp_acceptor::AcceptorResult::performance_flags`].
    pub performance_flags: rdp::client_info::PerformanceFlags,
    /// See [`ironrdp_acceptor::AcceptorResult::timezone_info`].
    pub timezone_info: Option<rdp::client_info::TimezoneInfo>,
    /// The client came back with an auto-reconnect cookie the server
    /// verified, in place of its credentials.
    pub auto_reconnect: bool,
    /// See [`ironrdp_acceptor::AcceptorResult::client_monitors`].
    /// The server announces this layout only when `with_honor_client_monitor_layout` is enabled on [`RdpServer::builder`].
    pub client_monitors: Vec<ironrdp_pdu::gcc::Monitor>,
    /// See [`ironrdp_acceptor::AcceptorResult::client_desktop_size`].
    /// It doesn't size the session, which [`RdpServerDisplay`] does, along with
    /// `RdpServerBuilder::with_honor_client_desktop_size`.
    pub client_desktop_size: DesktopSize,
    /// See [`ironrdp_acceptor::AcceptorResult::client_monitors_ex`]. Taken from
    /// the GCC [2.2.1.3.10] Client Monitor Extended Data (TS_UD_CS_MONITOR_EX),
    /// and empty when the client sent none or its monitor count differs from
    /// that of `client_monitors`.
    ///
    /// [2.2.1.3.10]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/dfaf8842-c20c-4626-bd3b-8b7d0463bc0f
    pub client_monitors_ex: Vec<ironrdp_pdu::gcc::ExtendedMonitorInfo>,
    /// See [`ironrdp_acceptor::AcceptorResult::routing_token`].
    pub routing_token: Option<String>,
    /// The session the client asked to reconnect to in its GCC Client Cluster Data (MS-RDPBCGR 2.2.1.3.5), as a
    /// client redirected by a Server Redirection PDU does.
    pub redirected_session_id: Option<u32>,
    /// See [`ironrdp_acceptor::AcceptorResult::password_cookie`].
    pub password_cookie: Option<rdp::client_info::PasswordCookie>,
    /// See [`ironrdp_acceptor::AcceptorResult::client_info_flags`].
    /// The server itself doesn't start the rdpsnd channel when they ask for no audio redirection; the rest, such as
    /// whether to offer a microphone, is the embedder's to act on.
    pub client_info_flags: rdp::client_info::ClientInfoFlags,
    /// See [`ironrdp_acceptor::AcceptorResult::alternate_shell`].
    pub alternate_shell: String,
    /// See [`ironrdp_acceptor::AcceptorResult::work_dir`].
    pub work_dir: String,
    /// The peer address supplied by [`IncomingConnection::peer`] is passed to connection hooks.
    /// It is also exposed through [`ConnectionHandler::on_accept`] and [`ConnectionHandler::on_disconnected`].
    /// Under [`ConnectionPolicy::Preempt`], `on_accept` runs for newcomers while a session is live.
    /// Therefore, the latest `on_accept` peer is not always this connection's peer.
    /// `None` is used when no peer is supplied, including direct-stream entry points.
    /// Those entry points are [`RdpServer::run_connection`], [`RdpServer::run_connection_with`], and
    /// [`RdpServer::run_connection_session`].
    pub peer_addr: Option<SocketAddr>,
}

impl ConnectionInfo {
    /// Builds a `ConnectionInfo` directly, for downstream `ConnectionHandler` implementations
    /// that want to exercise [`ConnectionHandler::on_connection_info`] in their own unit tests
    /// without going through a live connection. `#[non_exhaustive]` blocks struct-literal
    /// construction outside this crate, so a constructor is the only way to do that.
    ///
    /// Fields it doesn't take start unset and, being public, can be set on the
    /// result, e.g. `info.desktop_scale_factor = Some(200);` to exercise a 2x client.
    pub fn new(keyboard_layout: u32, keyboard_type: ironrdp_pdu::gcc::KeyboardType, ime_file_name: String) -> Self {
        Self {
            client_name: String::new(),
            client_version: ironrdp_pdu::gcc::RdpVersion(0),
            client_build: 0,
            client_general_capabilities: None,
            client_bitmap_capabilities: None,
            keyboard_layout,
            keyboard_type,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 0,
            ime_file_name,
            desktop_scale_factor: None,
            device_scale_factor: None,
            performance_flags: rdp::client_info::PerformanceFlags::empty(),
            timezone_info: None,
            auto_reconnect: false,
            client_monitors: Vec::new(),
            client_desktop_size: DesktopSize { width: 0, height: 0 },
            client_monitors_ex: Vec::new(),
            routing_token: None,
            redirected_session_id: None,
            password_cookie: None,
            client_info_flags: rdp::client_info::ClientInfoFlags::empty(),
            alternate_shell: String::new(),
            work_dir: String::new(),
            peer_addr: None,
        }
    }
}

/// Hooks for connection lifecycle events.
///
/// Implement this trait to add pre-accept filtering (rate limiting,
/// IP allowlists), observe client settings before capability exchange,
/// inspect established connection metadata, and run post-disconnect logic.
///
/// All methods have default implementations that accept all connections
/// and continue unconditionally.
///
/// [`Self::on_accept`] and [`Self::on_disconnected`] are called only from
/// [`RdpServer::run`]'s accept loop and from [`RdpServer::serve`], which is the
/// same loop over an embedder's own [`ConnectionSource`]. Both take a
/// [`SocketAddr`], so a connection whose source reports no
/// [`peer`](IncomingConnection::peer) (a Unix socket, AF_VSOCK) is passed to
/// neither, and under [`ConnectionPolicy::Preempt`] nothing here gates it before
/// it may negotiate. [`Self::on_connection_info`]
/// is called from every code path that completes connection setup, including
/// [`RdpServer::run_connection`] and [`RdpServer::run_connection_with`], so it
/// is the hook to use for embedders that accept connections and call those
/// directly.
pub trait ConnectionHandler: Send {
    /// Called after `accept()` returns but before `run_connection()`.
    ///
    /// Return `false` to reject the connection (the TCP stream is dropped).
    fn on_accept(&mut self, peer: SocketAddr) -> bool {
        let _ = peer;
        true
    }

    /// Called for a connection that [`Self::on_accept`] accepted, before its CredSSP (NLA) logon.
    ///
    /// Return a status to refuse the logon with it, whatever credentials the client sends.
    /// The client gets the status as the NTSTATUS failure code of [MS-CSSP] 2.2.1, so that it can say why.
    /// For example, mstsc tells the user that the account is locked for
    /// [`NStatusCode::ACCOUNT_LOCKED_OUT`], where a connection that `on_accept` rejects only fails to connect.
    /// Called only under [`RdpServerSecurity::Hybrid`], and only for a connection with an address.
    ///
    /// [MS-CSSP] 2.2.1: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cssp/6aac4dea-08ef-47a6-8747-22ea7f6d8685
    fn logon_refusal(&mut self, peer: SocketAddr) -> Option<NStatusCode> {
        let _ = peer;
        None
    }

    /// Observes client flags from the
    /// [Info Packet (TS_INFO_PACKET), section 2.2.1.11.1.1] before capability exchange.
    ///
    /// These flags do not authenticate the client.
    /// Return an error to stop connection setup.
    /// A callback error closes the transport without sending an access-denied PDU.
    ///
    /// [Info Packet (TS_INFO_PACKET), section 2.2.1.11.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/732394f5-e2b5-4ac5-8a0a-35345386b0d1
    fn on_client_info(&mut self, flags: rdp::client_info::ClientInfoFlags) -> ServerResult<()> {
        let _ = flags;
        Ok(())
    }

    /// Observes settings from the [Info Packet (TS_INFO_PACKET), section 2.2.1.11.1.1],
    /// [Client Core Data (TS_UD_CS_CORE), section 2.2.1.3.2], and
    /// [Extended Info Packet (TS_EXTENDED_INFO_PACKET), section 2.2.1.11.1.1.1] before capability exchange.
    ///
    /// `desktop_size` is the size the acceptor will offer in capability exchange.
    /// By default, it is the display handler's initial size.
    /// With [`RdpServerBuilder::with_honor_client_desktop_size`] enabled, a valid client request from
    /// Client Core Data is adopted after clamping to the configured maximum.
    /// Return an error to stop connection setup.
    /// A callback error closes the transport without sending an access-denied PDU.
    ///
    /// [Info Packet (TS_INFO_PACKET), section 2.2.1.11.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/732394f5-e2b5-4ac5-8a0a-35345386b0d1
    /// [Client Core Data (TS_UD_CS_CORE), section 2.2.1.3.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/00f1da4a-ee9c-421a-852f-c19f92343d73
    /// [Extended Info Packet (TS_EXTENDED_INFO_PACKET), section 2.2.1.11.1.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/05ada9e4-a468-494b-8694-eb806a0ecc89
    #[expect(
        clippy::too_many_arguments,
        reason = "forwards Client Info and GCC/Extended Client Info settings together"
    )]
    fn on_client_session_config(
        &mut self,
        _flags: rdp::client_info::ClientInfoFlags,
        _performance_flags: rdp::client_info::PerformanceFlags,
        _keyboard_layout: u32,
        _keyboard_type: ironrdp_pdu::gcc::KeyboardType,
        _keyboard_subtype: u32,
        _keyboard_functional_keys_count: u32,
        _ime_file_name: &str,
        _desktop_size: DesktopSize,
    ) -> ServerResult<()> {
        Ok(())
    }

    /// Called once per connection, after credential and auto-reconnect
    /// validation succeed and before the session loop starts.
    fn on_connection_info(&mut self, info: &ConnectionInfo) {
        let _ = info;
    }

    /// Reports effective RemoteApp capabilities after each activation, including reactivation.
    /// `None` means the connection did not negotiate RemoteApp.
    /// See MS-RDPERP 2.2.1.1, ["Capability Sets"].
    ///
    /// ["Capability Sets"]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdperp/a399c109-e9db-4819-b2e8-89c4eb9001c0
    fn on_remote_app_capabilities(
        &mut self,
        capabilities: Option<&ironrdp_acceptor::RemoteAppCapabilities>,
    ) -> ServerResult<()> {
        let _ = capabilities;
        Ok(())
    }

    /// Called after `run_connection()` completes (successfully or with error).
    ///
    /// `duration` is the wall-clock time the connection was active.
    /// `error` is `Some` if the connection ended with an error.
    ///
    /// [`RdpServer::serve`] logs such an error at INFO, whatever its cause: a
    /// refused logon, a client that closes the connection, or a server fault.
    /// To alert on the errors that matter to the application, inspect `error`
    /// here. An error that does not end the connection, such as a failed
    /// clipboard event, is logged where it occurs, at its own level.
    fn on_disconnected(
        &mut self,
        peer: SocketAddr,
        duration: Duration,
        error: Option<&ServerError>,
    ) -> PostConnectionAction {
        let _ = (peer, duration, error);
        PostConnectionAction::Continue
    }

    /// Called once per connection when the CredSSP (NLA) exchange ends, with whether the client
    /// authenticated. Only under [`RdpServerSecurity::Hybrid`]: other security modes have no credential
    /// exchange, so no verdict to report; [`Self::on_connection_info`] is the activation edge for every
    /// mode.
    ///
    /// `reason` describes a failure: most often rejected credentials (including a
    /// [`CredentialValidator`] rejection), but also a client that aborted or a transport error during the
    /// exchange. It is a description for logs and audit records, not a stable error code.
    ///
    /// Unlike [`Self::on_connection_info`], this also reports failures, which is what an audit log or a
    /// brute-force counter needs. Under [`ConnectionPolicy::Preempt`] it is also called for a candidate
    /// authenticating while another session is live, so it does not mean the session changed hands.
    /// It is called from the direct entry points ([`RdpServer::run_connection`] and the others) as well
    /// as from [`RdpServer::run`] and [`RdpServer::serve`].
    fn on_authenticated(&mut self, success: bool, reason: Option<&str>) {
        let _ = (success, reason);
    }
}

/// Outcome of a successful [`CredentialValidator::validate`] call.
///
/// A rejection from a working validator is not an error: the validator did
/// its job and decided the credentials do not authenticate. Backend failures
/// (LDAP unreachable, PAM transport broken, database connection lost) are
/// reported via [`CredentialValidationError`] instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialDecision {
    /// Credentials accepted; the connection proceeds.
    Accept,
    /// Credentials rejected; the connection is closed.
    Reject,
}

/// Error returned by a [`CredentialValidator`] when the validator backend
/// itself fails (rather than the credentials being invalid).
///
/// Wraps any [`core::error::Error`] from the backend (LDAP/PAM/DB/etc.) so
/// the trait does not require a particular error library in implementors or
/// consumers.
#[derive(Debug)]
pub struct CredentialValidationError {
    source: Box<dyn core::error::Error + Send + Sync>,
}

impl CredentialValidationError {
    /// Wrap a backend error as a credential-validation failure.
    pub fn new<E>(source: E) -> Self
    where
        E: core::error::Error + Send + Sync + 'static,
    {
        Self {
            source: Box::new(source),
        }
    }
}

impl fmt::Display for CredentialValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("credential validator backend failure")
    }
}

impl core::error::Error for CredentialValidationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&*self.source)
    }
}

/// Server-side credential validator for accepted client credentials.
///
/// Called during connection setup when the acceptor surfaces credentials from
/// either `ClientInfoPdu` or CredSSP delegated TSPasswordCreds. Use the
/// [`CredentialValidator::validate_received`] hook to distinguish unauthenticated
/// ClientInfo credentials from CredSSP-delegated credentials authenticated by the exchange.
///
/// Implement this trait to validate or authorize credentials against external systems
/// (PAM, LDAP, database, etc.). ClientInfo credentials require authentication;
/// CredSSP-delegated credentials may still require server-specific authorization.
/// For blocking backends, wrap the call in
/// `tokio::task::spawn_blocking` to avoid stalling the async runtime.
///
/// # Example
///
/// ```ignore
/// use ironrdp_server::{CredentialDecision, CredentialValidationError, CredentialValidator, Credentials};
///
/// struct StaticValidator {
///     expected_user: String,
///     expected_password: String,
/// }
///
/// #[async_trait::async_trait]
/// impl CredentialValidator for StaticValidator {
///     async fn validate(
///         &self,
///         creds: &Credentials,
///     ) -> Result<CredentialDecision, CredentialValidationError> {
///         if creds.username == self.expected_user && creds.password == self.expected_password {
///             Ok(CredentialDecision::Accept)
///         } else {
///             Ok(CredentialDecision::Reject)
///         }
///     }
/// }
/// ```
#[async_trait::async_trait]
pub trait CredentialValidator: Send + Sync {
    /// Validate or authorize credentials received from the client.
    ///
    /// Return `Ok(CredentialDecision::Accept)` to permit the connection,
    /// `Ok(CredentialDecision::Reject)` to refuse it. Return
    /// `Err(CredentialValidationError::new(_))` only when the validator
    /// itself could not produce a decision (backend system error).
    ///
    /// Implementors backed by blocking systems (PAM, libldap, a synchronous
    /// database driver) should offload the work, for example with
    /// `tokio::task::spawn_blocking`, so the returned future does not stall the
    /// caller's executor. Native-async backends can simply `.await`.
    async fn validate(&self, credentials: &Credentials) -> Result<CredentialDecision, CredentialValidationError>;

    /// Validate credentials with their transport/authentication provenance.
    ///
    /// Existing validators remain source-compatible through the default
    /// implementation. Validators that need different ClientInfo and CredSSP
    /// policies can override this method.
    async fn validate_received(
        &self,
        credentials: &Credentials,
        origin: CredentialOrigin,
    ) -> Result<CredentialDecision, CredentialValidationError> {
        let _ = origin;
        self.validate(credentials).await
    }
}

/// Display/input objects bound after the server authenticates a client.
///
/// Servers with per-user desktop/session isolation can start with placeholder
/// display and input handlers, authenticate the client's credentials, and then
/// replace those placeholders with handlers attached to the authenticated
/// user's session before the RDP client loop starts.
pub struct BoundConnection {
    pub display: Box<dyn RdpServerDisplay>,
    pub input: Box<dyn RdpServerInputHandler>,
}

/// Async post-auth connection binder for identity-bound display and input resources.
///
/// A multi-user server can keep protocol ownership inside IronRDP while keeping
/// account authorization and session lifecycle outside the RDP state machine.
/// It may start with placeholder handlers, authenticate or authorize the received
/// credentials, then use this hook to start or locate the user's session and
/// install the returned handlers before static channels, display updates, or
/// input dispatch begin.
///
/// The binder runs once for the initial acceptance of a TCP connection, after
/// the operational desktop size has been negotiated. `desktop_size` is the
/// exact size the returned display must expose. During Deactivation-Reactivation
/// (for example, a later client resize), the existing bound handlers remain
/// installed and the binder is not called again.
#[async_trait::async_trait]
pub trait ConnectionBinder: Send + Sync {
    async fn bind_connection(
        &self,
        credentials: &Credentials,
        desktop_size: DesktopSize,
    ) -> ServerResult<BoundConnection>;
}

struct BoundDisplaySlot {
    default: Box<dyn RdpServerDisplay>,
    // Async display methods lease the bound display from this slot. The lease
    // restores it on cancellation unless a newer connection binding replaced it.
    bound: Arc<StdMutex<BoundDisplayState>>,
}

#[derive(Default)]
struct BoundDisplayState {
    display: Option<Box<dyn RdpServerDisplay>>,
    generation: Arc<()>,
}

impl BoundDisplayState {
    fn clear(&mut self) {
        self.display.take();
        self.generation = Arc::new(());
    }
}

struct BoundDisplayLease {
    slot: Arc<StdMutex<BoundDisplayState>>,
    display: Option<Box<dyn RdpServerDisplay>>,
    generation: Arc<()>,
}

impl BoundDisplayLease {
    fn take(slot: &Arc<StdMutex<BoundDisplayState>>) -> Option<Self> {
        let mut state = slot.lock().expect("bound display lock poisoned");
        let display = state.display.take()?;
        Some(Self {
            slot: Arc::clone(slot),
            display: Some(display),
            generation: Arc::clone(&state.generation),
        })
    }

    fn display_mut(&mut self) -> &mut dyn RdpServerDisplay {
        self.display
            .as_deref_mut()
            .expect("bound display lease always owns a display")
    }
}

impl Drop for BoundDisplayLease {
    fn drop(&mut self) {
        let mut slot = self.slot.lock().expect("bound display lock poisoned");
        if Arc::ptr_eq(&slot.generation, &self.generation) && slot.display.is_none() {
            slot.display = self.display.take();
        }
    }
}

impl BoundDisplaySlot {
    fn new(default: Box<dyn RdpServerDisplay>, bound: Arc<StdMutex<BoundDisplayState>>) -> Self {
        Self { default, bound }
    }
}

#[async_trait::async_trait]
impl RdpServerDisplay for BoundDisplaySlot {
    async fn size(&mut self) -> DesktopSize {
        if let Some(mut lease) = BoundDisplayLease::take(&self.bound) {
            lease.display_mut().size().await
        } else {
            self.default.size().await
        }
    }

    async fn request_initial_size(&mut self, client_size: DesktopSize) -> DesktopSize {
        if let Some(mut lease) = BoundDisplayLease::take(&self.bound) {
            lease.display_mut().request_initial_size(client_size).await
        } else {
            self.default.request_initial_size(client_size).await
        }
    }

    async fn monitor_count(&mut self) -> u32 {
        if let Some(mut lease) = BoundDisplayLease::take(&self.bound) {
            lease.display_mut().monitor_count().await
        } else {
            self.default.monitor_count().await
        }
    }

    async fn offers_display_control(&mut self) -> bool {
        if let Some(mut lease) = BoundDisplayLease::take(&self.bound) {
            lease.display_mut().offers_display_control().await
        } else {
            self.default.offers_display_control().await
        }
    }

    async fn updates(&mut self, ctx: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        if let Some(mut lease) = BoundDisplayLease::take(&self.bound) {
            lease.display_mut().updates(ctx).await
        } else {
            self.default.updates(ctx).await
        }
    }

    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        let mut bound = self.bound.lock().expect("bound display lock poisoned");
        if let Some(display) = bound.display.as_mut() {
            display.request_layout(layout);
        } else {
            drop(bound);
            self.default.request_layout(layout);
        }
    }

    fn request_redraw(&mut self, area: InclusiveRectangle) {
        let mut bound = self.bound.lock().expect("bound display lock poisoned");
        if let Some(display) = bound.display.as_mut() {
            display.request_redraw(area);
        } else {
            drop(bound);
            self.default.request_redraw(area);
        }
    }
}

struct BoundInputSlot {
    default: Box<dyn RdpServerInputHandler>,
    // Kept parallel to BoundDisplaySlot. The outer tokio::Mutex around
    // RdpServer::handler serializes access before input dispatch reaches this slot.
    bound: Arc<StdMutex<Option<Box<dyn RdpServerInputHandler>>>>,
}

impl BoundInputSlot {
    fn new(
        default: Box<dyn RdpServerInputHandler>,
        bound: Arc<StdMutex<Option<Box<dyn RdpServerInputHandler>>>>,
    ) -> Self {
        Self { default, bound }
    }

    /// Runs `deliver` on the bound handler, or on the default one when none is bound.
    fn dispatch(&mut self, deliver: impl FnOnce(&mut dyn RdpServerInputHandler)) {
        let mut bound = self.bound.lock().expect("bound input lock poisoned");
        if let Some(handler) = bound.as_mut() {
            deliver(handler.as_mut());
        } else {
            drop(bound);
            deliver(self.default.as_mut());
        }
    }
}

impl RdpServerInputHandler for BoundInputSlot {
    fn keyboard(&mut self, event: KeyboardEvent) {
        self.dispatch(|handler| handler.keyboard(event));
    }

    fn mouse(&mut self, event: MouseEvent) {
        self.dispatch(|handler| handler.mouse(event));
    }

    fn advanced_input_opened(&mut self) {
        self.dispatch(|handler| handler.advanced_input_opened());
    }
}

/// A built-in [`CredentialValidator`] that accepts exactly one fixed set of credentials.
///
/// This is the validation-policy equivalent of the acceptor's pre-loaded
/// exact-match: it keeps the common "one known account" case a one-liner while
/// going through the same hook as PAM, LDAP, or database-backed validators.
pub struct ExactMatchCredentialValidator {
    expected: Credentials,
}

impl ExactMatchCredentialValidator {
    /// Build a validator that accepts only `expected` and rejects everything else.
    pub fn new(expected: Credentials) -> Self {
        Self { expected }
    }
}

#[async_trait::async_trait]
impl CredentialValidator for ExactMatchCredentialValidator {
    async fn validate(&self, credentials: &Credentials) -> Result<CredentialDecision, CredentialValidationError> {
        if credentials == &self.expected {
            Ok(CredentialDecision::Accept)
        } else {
            Ok(CredentialDecision::Reject)
        }
    }
}

/// What [`RdpServer::run`] and [`RdpServer::serve`] do with a second connection
/// that arrives while a session is already being served.
///
/// [`RdpServer`] serves one connection at a time, so a second connection
/// accepted while one is live has to go somewhere: left in the OS listen
/// backlog ([`Queue`](ConnectionPolicy::Queue)), closed at once
/// ([`Reject`](ConnectionPolicy::Reject)), or served in place of the running
/// session ([`Preempt`](ConnectionPolicy::Preempt)).
///
/// The default depends on the security mode -- see
/// [`ConnectionPolicy::default_for`]. There is deliberately no
/// mode-independent [`Default`]: whether takeover is safe out of the box is
/// decided by whether the client is authenticated before it could evict
/// anything, and only the security mode knows that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionPolicy {
    /// Leave the extra connection in the OS listen backlog until the running
    /// session ends. The pre-existing behaviour: the second client is not
    /// answered and appears to hang until the first leaves.
    Queue,
    /// Close the extra connection immediately. The running session is never
    /// interrupted; the new client fails fast and can retry rather than
    /// appearing to hang.
    ///
    /// A connection closed this way never reaches
    /// [`ConnectionHandler::on_accept`]: it is dropped before it enters the
    /// handler's lifecycle, just as a connection left in the backlog under
    /// `Queue` is not seen by the handler until it is served. The rejected
    /// peer is logged at `debug` level.
    Reject,
    /// Preempt the running session with a fully-authenticated newcomer: once it
    /// has **completed authentication**, the existing connection is told why it
    /// is going away and dropped, and the newcomer is served in its place.
    /// Suits a server backing a single specific session (e.g. mirroring one
    /// desktop), where a newly connecting client should replace a stale or
    /// abandoned one.
    ///
    /// # Security -- what a candidate must clear, per mode
    ///
    /// Evicting a live session is disruptive, so a candidate runs the FULL
    /// negotiation -- and, under [`RdpServerSecurity::Hybrid`], CredSSP/NLA --
    /// before the live session is touched at all. A candidate that fails at any
    /// step leaves the live session untouched.
    ///
    /// How strong that bar actually is depends entirely on the security mode,
    /// because only `Hybrid` authenticates the *client* before the point a
    /// candidate reaches. **Read this table before selecting this variant:**
    ///
    /// | Security mode | Bar to preempt | Guarantee |
    /// |---|---|---|
    /// | [`Hybrid`](RdpServerSecurity::Hybrid) | CredSSP/NLA succeeds | an unauthenticated peer can never evict |
    /// | [`Tls`](RdpServerSecurity::Tls) | a TLS handshake -- which authenticates the *server* to the client, not the reverse | **none against an unauthenticated peer**: any peer that can reach the port clears it, and a [`CredentialValidator`] does not run until finalization |
    /// | [`None`](RdpServerSecurity::None) | a well-formed X.224 Connection Request | **none**: this mode authenticates nothing |
    ///
    /// So under `Tls` and `None` an unauthenticated peer CAN evict an
    /// authenticated session, repeatedly -- the anti-storm cooldown bars the
    /// victim, never the attacker. A warning is logged at startup in that case.
    /// If you need takeover to be authentication-gated, use `Hybrid`; if you
    /// must select it under another mode, restrict who may attempt one with
    /// [`ConnectionHandler::on_accept`].
    ///
    /// Candidates are additionally gated through
    /// [`ConnectionHandler::on_accept`] *before* they are allowed to
    /// negotiate, so an IP allowlist or rate limiter bounds who may even
    /// attempt a takeover. Up to eight admitted candidates negotiate at once,
    /// each for at most `CANDIDATE_NEGOTIATION_TIMEOUT`, so a candidate that
    /// stalls its handshake holds one of those slots, not the server; while all
    /// are taken, newcomers wait in the listen backlog (see
    /// `MAX_CONCURRENT_CANDIDATES`).
    Preempt,
}

impl ConnectionPolicy {
    /// The policy [`RdpServerBuilder`](crate::RdpServerBuilder) starts from
    /// for a given security mode.
    ///
    /// Takeover is the least-surprising behaviour for the single-session
    /// servers `ironrdp-server` typically backs (one mirroring one desktop): a
    /// newly connecting client should replace a stale or abandoned one, not
    /// hang behind it. But takeover is only *safe* out of the box where the
    /// newcomer is authenticated before it could evict anything, and per the
    /// table on [`Preempt`](ConnectionPolicy::Preempt) that is
    /// [`RdpServerSecurity::Hybrid`] alone -- under `Tls` or `None` any peer
    /// able to complete the handshake clears the bar, and the anti-storm
    /// cooldown bars the victim rather than the attacker. So:
    ///
    /// | Security mode | Default |
    /// |---|---|
    /// | [`Hybrid`](RdpServerSecurity::Hybrid) | [`Preempt`](ConnectionPolicy::Preempt) -- CredSSP/NLA gates every takeover |
    /// | [`Tls`](RdpServerSecurity::Tls), [`None`](RdpServerSecurity::None) | [`Queue`](ConnectionPolicy::Queue) -- the pre-existing behaviour; an unauthenticated takeover is an explicit opt-in |
    ///
    /// Either can be overridden with
    /// [`RdpServerBuilder::with_connection_policy`](crate::RdpServerBuilder::with_connection_policy).
    #[must_use]
    pub fn default_for(security: &RdpServerSecurity) -> Self {
        if authenticates_before_eviction(security) {
            Self::Preempt
        } else {
            Self::Queue
        }
    }
}

#[derive(Clone)]
#[non_exhaustive]
pub struct RdpServerOptions {
    pub addr: SocketAddr,
    pub security: RdpServerSecurity,
    pub codecs: BitmapCodecs,
    pub max_request_size: u32,
    /// RemoteApp capabilities offered to clients that request RAIL.
    /// The embedder supplies the RAIL channel processor and window orders.
    /// See MS-RDPERP 2.2.1.1, ["Capability Sets"].
    ///
    /// ["Capability Sets"]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdperp/a399c109-e9db-4819-b2e8-89c4eb9001c0
    pub remote_app: Option<ironrdp_acceptor::RemoteAppCapabilities>,
    /// When `Some(max)`, each connection's acceptor adopts the desktop size the
    /// client requests in its Client Core Data (instead of the size reported by
    /// the display handler), negotiating that size from the start without a
    /// Deactivation-Reactivation resize. The request is clamped per dimension to
    /// `max` so an untrusted client can't drive the framebuffer/encoder
    /// allocation past that ceiling. `None` (the default) always enforces the
    /// server-provided size. Set via
    /// [`RdpServerBuilder::with_honor_client_desktop_size`](crate::RdpServerBuilder::with_honor_client_desktop_size).
    pub honor_client_desktop_size: Option<DesktopSize>,
    /// Whether to announce the client's monitor layout at initial activation.
    /// Set with `with_honor_client_monitor_layout` on [`RdpServer::builder`].
    pub honor_client_monitor_layout: bool,
    /// What to do with a second connection while a session is being served.
    /// Defaults to [`ConnectionPolicy::default_for`] the selected security
    /// mode. Set via
    /// [`RdpServerBuilder::with_connection_policy`](crate::RdpServerBuilder::with_connection_policy).
    pub connection_policy: ConnectionPolicy,
    /// Quantization values the RemoteFX encoder uses once selected. Defaults
    /// to [`Quant::default`], the same values Windows RDP servers send. Set
    /// via
    /// [`RdpServerBuilder::with_remotefx_quant`](crate::RdpServerBuilder::with_remotefx_quant).
    pub remotefx_quant: Quant,
    /// Preferred RemoteFX entropy coder. If the client's advertised
    /// TS_RFX_ICAP array includes it, the server uses it; otherwise the
    /// server falls back to whichever coder the client offered first.
    /// `None` (the default) always uses whichever coder is offered first,
    /// since [MS-RDPRFX] 3.1.5.1 has the server arbitrarily pick one
    /// supported TS_RFX_ICAP element rather than rank the array as a
    /// preference order. Set via
    /// [`RdpServerBuilder::with_remotefx_entropy_coder`](crate::RdpServerBuilder::with_remotefx_entropy_coder).
    ///
    /// [MS-RDPRFX]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdprfx/
    pub remotefx_entropy_coder: Option<EntropyBits>,
    /// UDP bind address for the sideband multitransport socket, when UDP
    /// multitransport is offered. `None` disables the feature entirely. Set
    /// via [`RdpServerBuilder::with_udp_transport`](crate::RdpServerBuilder::with_udp_transport).
    pub udp_bind_addr: Option<SocketAddr>,
    /// The message limit of a static channel whose processor sets none.
    /// Set with `with_max_static_channel_message_size` on [`RdpServer::builder`].
    pub max_static_channel_message_size: Option<usize>,
    /// The message limit of a dynamic channel whose processor sets none.
    /// Set with `with_max_dynamic_channel_message_size` on [`RdpServer::builder`].
    pub max_dynamic_channel_message_size: Option<usize>,
    /// How long negotiation and authentication may take, or `None` for 60 s.
    /// Set with `with_negotiation_timeout` on [`RdpServer::builder`].
    pub negotiation_timeout: Option<Duration>,
}

impl RdpServerOptions {
    /// Default [MultifragmentUpdate] max reassembly buffer size (8 MB).
    ///
    /// Advertised to the client during capability exchange as the largest
    /// reassembled Fast-Path Update the server can accept.
    /// Values that are too large cause certain clients (notably mstsc)
    /// to reject the connection.
    ///
    /// [MultifragmentUpdate]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/01717954-716a-424d-af35-28fb2b86df89
    pub(crate) const DEFAULT_MAX_REQUEST_SIZE: u32 = 8 * 1024 * 1024;

    fn has_image_remote_fx(&self) -> bool {
        self.codecs
            .0
            .iter()
            .any(|codec| matches!(codec.property, CodecProperty::ImageRemoteFx(_)))
    }

    fn has_remote_fx(&self) -> bool {
        self.codecs
            .0
            .iter()
            .any(|codec| matches!(codec.property, CodecProperty::RemoteFx(_)))
    }

    #[cfg(feature = "qoi")]
    fn has_qoi(&self) -> bool {
        self.codecs
            .0
            .iter()
            .any(|codec| matches!(codec.property, CodecProperty::Qoi))
    }

    #[cfg(feature = "qoiz")]
    fn has_qoiz(&self) -> bool {
        self.codecs
            .0
            .iter()
            .any(|codec| matches!(codec.property, CodecProperty::QoiZ))
    }

    #[cfg(feature = "nscodec")]
    fn has_nscodec(&self) -> bool {
        self.codecs
            .0
            .iter()
            .any(|codec| matches!(codec.property, CodecProperty::NsCodec(_)))
    }

    #[cfg(feature = "nscodec")]
    fn nscodec_color_loss_level(&self) -> Option<u8> {
        self.codecs.0.iter().find_map(|codec| match &codec.property {
            CodecProperty::NsCodec(ns) => Some(ns.color_loss_level),
            _ => None,
        })
    }
}

/// Picks a RemoteFX entropy coder out of the client's advertised TS_RFX_ICAP
/// array. Returns `preferred` if the client offered it, otherwise the first
/// coder the client offered. Returns `None` if `offered` is empty.
pub fn pick_remotefx_entropy_coder(
    preferred: Option<EntropyBits>,
    offered: impl Iterator<Item = EntropyBits>,
) -> Option<EntropyBits> {
    let mut first = None;

    for entropy_bits in offered {
        if first.is_none() {
            first = Some(entropy_bits);
        }

        if preferred == Some(entropy_bits) {
            return Some(entropy_bits);
        }
    }

    first
}

/// The output size of the connection's graphics pipeline, once its capability exchange has finished so it can carry
/// frames and Reset Graphics PDUs; `None` before that or without a pipeline.
#[cfg(feature = "egfx")]
fn graphics_pipeline_output(display: &DisplayContext) -> ServerResult<Option<(u16, u16)>> {
    let Some(gfx_handle) = display.gfx_handle.as_ref() else {
        return Ok(None);
    };
    let server = gfx_handle
        .lock()
        .map_err(|_| ServerError::reason("graphics server", "GfxServerHandle mutex poisoned"))?;
    Ok(server.is_ready().then(|| server.output_dimensions()))
}

/// Without the `egfx` feature, a connection has no graphics pipeline.
#[cfg(not(feature = "egfx"))]
fn graphics_pipeline_output(_display: &DisplayContext) -> ServerResult<Option<(u16, u16)>> {
    Ok(None)
}

/// Picks the RemoteFX codec, its codec id and entropy coder out of the client's
/// [2.2.7.2.10.1.1] Bitmap Codec (TS_BITMAPCODEC) list.
///
/// `CODEC_GUID_IMAGE_REMOTEFX` wins over `CODEC_GUID_REMOTEFX` whatever the order of the
/// client's list, so that the choice, and with it the surface command that carries the data,
/// does not depend on that order. Each codec is a candidate only when the server enables it.
/// Image mode makes every frame self-contained: Windows App's msrdc 1.2.7430, which offers both,
/// disconnects on the second video-mode frame, and decodes image-mode frames as mstsc does.
///
/// The operational mode follows the [2.2.1.1.1.1.1] TS_RFX_ICAP of the picked entropy coder, as [3.1.5.1] Processing
/// the TS_RFX_CLNT_CAPS_CONTAINER Message requires: `CODEC_MODE` means image mode, its absence video mode. When several capabilities list that coder,
/// any one with `CODEC_MODE` makes it image mode, whatever their order: image mode is the one mode every such
/// decoder supports. [2.2.7.2.10.1.1] defines `CODEC_GUID_IMAGE_REMOTEFX` as RemoteFX in image mode, so that codec
/// stays in image mode.
///
/// [2.2.1.1.1.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdprfx/02ff8a2d-ba59-430d-917e-48ee90a6bc76
/// [3.1.5.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdprfx/b253aeab-5120-4b05-8061-7c51e8e9750f
/// [2.2.7.2.10.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/86507fed-a0ee-4242-b802-237534a8f65e
#[cfg_attr(feature = "__test", visibility::make(pub))]
fn pick_remotefx_codec(
    preferred: Option<EntropyBits>,
    codecs: &[Codec],
    remote_fx: bool,
    image_remote_fx: bool,
) -> Option<(EntropyBits, u8, RemoteFxCodec, OperatingMode)> {
    let pick = |wanted: RemoteFxCodec| {
        codecs.iter().find_map(|codec| {
            let caps = match (&codec.property, wanted) {
                (CodecProperty::RemoteFx(RemoteFxContainer::ClientContainer(c)), RemoteFxCodec::RemoteFx)
                | (CodecProperty::ImageRemoteFx(RemoteFxContainer::ClientContainer(c)), RemoteFxCodec::ImageRemoteFx) => {
                    c
                }
                _ => return None,
            };
            let icaps = &caps.caps_data.0.0;
            let entropy_bits = pick_remotefx_entropy_coder(preferred, icaps.iter().map(|icap| icap.entropy_bits))?;
            let image_mode = wanted == RemoteFxCodec::ImageRemoteFx
                || icaps
                    .iter()
                    .any(|icap| icap.entropy_bits == entropy_bits && icap.flags.contains(RfxICapFlags::CODEC_MODE));
            let mode = if image_mode {
                OperatingMode::IMAGE_MODE
            } else {
                OperatingMode::empty()
            };
            Some((entropy_bits, codec.id, wanted, mode))
        })
    };

    [
        (RemoteFxCodec::ImageRemoteFx, image_remote_fx),
        (RemoteFxCodec::RemoteFx, remote_fx),
    ]
    .into_iter()
    .filter(|&(_, enabled)| enabled)
    .find_map(|(codec, _)| pick(codec))
}

/// Picks the TLS config for a client from its ClientHello. An error refuses the client.
pub type TlsConfigSelector = Arc<
    dyn for<'a> Fn(&tokio_rustls::rustls::server::ClientHello<'a>) -> std::pin::Pin<
            Box<dyn Future<Output = std::io::Result<Arc<tokio_rustls::rustls::ServerConfig>>> + Send>,
        >
        + Send
        + Sync,
>;

#[derive(Clone)]
pub enum RdpServerSecurity {
    None,
    Tls(TlsAcceptor),
    /// [`Tls`](Self::Tls) with the config picked per client. Has no single
    /// certificate to reuse, so UDP multitransport is not offered.
    TlsPerClient(TlsConfigSelector),
    /// Used for both hybrid + hybrid-ex.
    Hybrid((TlsAcceptor, Vec<u8>)),
}

impl RdpServerSecurity {
    pub fn flag(&self) -> nego::SecurityProtocol {
        match self {
            RdpServerSecurity::None => nego::SecurityProtocol::empty(),
            RdpServerSecurity::Tls(_) | RdpServerSecurity::TlsPerClient(_) => nego::SecurityProtocol::SSL,
            RdpServerSecurity::Hybrid(_) => nego::SecurityProtocol::HYBRID | nego::SecurityProtocol::HYBRID_EX,
        }
    }

    /// The [`TlsAcceptor`] backing this security mode, if any.
    ///
    /// UDP multitransport reuses this connection's own TLS certificate for
    /// the sideband transport (`TlsAcceptor::config()`), rather than needing
    /// separate cert/key plumbing. `None` under [`RdpServerSecurity::None`],
    /// which has no certificate to reuse and cannot offer multitransport
    /// anyway (Enhanced Security only).
    fn tls_acceptor(&self) -> Option<&TlsAcceptor> {
        match self {
            RdpServerSecurity::None | RdpServerSecurity::TlsPerClient(_) => None,
            RdpServerSecurity::Tls(acceptor) | RdpServerSecurity::Hybrid((acceptor, _)) => Some(acceptor),
        }
    }
}

/// The Display Control capabilities advertised for a display that honors `monitor_count` monitors.
fn display_control_capabilities(monitor_count: u32) -> DisplayControlCapabilities {
    // `DisplayControlCapabilities::new` only rejects `monitor_count > 1024`; 0 passes its
    // validation (0 * 3840 * 2400 does not overflow) but would advertise a server that
    // supports no monitors, so it is folded into the same out-of-range fallback below.
    let monitor_count = if monitor_count == 0 {
        warn!("RdpServerDisplay::monitor_count() returned 0, falling back to 1");
        1
    } else {
        monitor_count
    };
    DisplayControlCapabilities::new(monitor_count, 3840, 2400).unwrap_or_else(|error| {
        warn!(monitor_count, %error, "RdpServerDisplay::monitor_count() out of range, falling back to 1");
        DisplayControlCapabilities::single_monitor()
    })
}

#[cfg(feature = "usb")]
#[derive(Default)]
struct ServerUsbManager {
    comp_iface_alloc: InterfaceAlloc,
    router: HashMap<DynamicChannelId, Arc<ServerUsbDevice>>,
}

/// Selects who performs the TLS handshake for a connection accepted via
/// [`RdpServer::run_connection_with`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum TransportTls {
    /// IronRDP performs the TLS accept on the stream (standard TCP+TLS).
    Managed,
    /// The stream is already past TLS, terminated by a lower layer (e.g. a WSS
    /// terminator). IronRDP skips the TLS handshake. The caller MUST guarantee
    /// the transport is already encrypted; see the preconditions on
    /// [`RdpServer::run_connection_with`].
    AlreadyDone,
}

/// A connection an embedder accepted itself and hands to
/// [`RdpServer::serve`] through a [`ConnectionSource`].
#[derive(Debug)]
#[non_exhaustive]
pub struct IncomingConnection<S> {
    /// The accepted stream. Socket options are the source's to set; see
    /// [`RdpServer::run_connection`].
    pub stream: S,
    /// Who chooses the TLS handshake for this connection; see
    /// [`RdpServer::run_connection_with`].
    pub tls: TransportTls,
    /// The remote address, when the transport has one.
    ///
    /// A connection with an address is gated by [`ConnectionHandler::on_accept`],
    /// reported to [`ConnectionHandler::on_disconnected`], and a peer that was
    /// just replaced by a [`ConnectionPolicy::Preempt`] takeover is kept from
    /// retaking the session at once. A connection without one (a Unix socket,
    /// AF_VSOCK) gets none of those, since each takes a [`SocketAddr`].
    pub peer: Option<SocketAddr>,
    /// The local address the connection arrived on, when the transport has one.
    pub local_addr: Option<SocketAddr>,
    /// A value of the embedder's own, returned by
    /// [`AuthenticatedConnection::tag`] if this connection replaces a session.
    /// A connection can carry more than a [`SocketAddr`] says about it (which
    /// transport, a Unix path, a vsock port), and this lets the embedder find
    /// its record of it again. The server does not look at it.
    pub tag: u64,
}

impl<S> IncomingConnection<S> {
    /// A connection over `stream` whose TLS is handled as `tls` says, from
    /// `peer`, with no local address.
    ///
    /// Pass `None` only for a transport that has no [`SocketAddr`] to report,
    /// since [`Self::peer`] is what gates a connection with
    /// [`ConnectionHandler::on_accept`] and keeps a just-replaced peer from
    /// retaking the session at once.
    ///
    /// Under [`ConnectionPolicy::Preempt`], `None` therefore removes every
    /// server-side gate on a takeover, not only the hooks that take a
    /// [`SocketAddr`]: the connection skips `on_accept` and the re-preempt
    /// cooldown, and the only thing left between it and the live session is
    /// authentication. That is CredSSP under [`RdpServerSecurity::Hybrid`] and
    /// nothing under a mode that does not authenticate. An embedder with such
    /// a transport has to limit who may attempt a takeover itself, before its
    /// [`ConnectionSource`] returns the connection.
    pub fn new(stream: S, tls: TransportTls, peer: Option<SocketAddr>) -> Self {
        Self {
            stream,
            tls,
            peer,
            local_addr: None,
            tag: 0,
        }
    }

    /// Sets [`Self::local_addr`].
    #[must_use]
    pub fn with_local_addr(mut self, local_addr: SocketAddr) -> Self {
        self.local_addr = Some(local_addr);
        self
    }

    /// Sets [`Self::tag`].
    #[must_use]
    pub fn with_tag(mut self, tag: u64) -> Self {
        self.tag = tag;
        self
    }
}

/// A connection that negotiated and authenticated while another session was
/// live, and replaced it. [`RdpServer::serve_connection`] returns it in a
/// [`SessionOutcome`]; serving it next skips negotiation and the accept hooks it
/// already went through.
pub struct AuthenticatedConnection<S> {
    connection: Box<NegotiatedConnection<S>>,
    peer: Option<SocketAddr>,
    tag: u64,
}

impl<S> AuthenticatedConnection<S> {
    /// The remote address the connection came from, as its source reported it.
    pub fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// The [`IncomingConnection::tag`] the source gave the connection.
    pub fn tag(&self) -> u64 {
        self.tag
    }
}

impl<S> fmt::Debug for AuthenticatedConnection<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedConnection")
            .field("peer", &self.peer)
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

/// What [`RdpServer::serve_connection`] serves next.
#[derive(Debug)]
#[non_exhaustive]
pub enum NextConnection<S> {
    /// A connection from a [`ConnectionSource`].
    Incoming(IncomingConnection<S>),
    /// The connection that replaced the previous session.
    Authenticated(AuthenticatedConnection<S>),
}

impl<S> NextConnection<S> {
    /// The remote address of the connection, when it has one.
    pub fn peer(&self) -> Option<SocketAddr> {
        match self {
            Self::Incoming(incoming) => incoming.peer,
            Self::Authenticated(winner) => winner.peer,
        }
    }
}

/// How a session served by [`RdpServer::serve_connection`] ended.
#[derive(Debug)]
#[non_exhaustive]
pub struct SessionOutcome<S> {
    /// How the session ended.
    pub result: ServerResult<()>,
    /// The connection to serve next, when one replaced this session (or
    /// finished negotiating as it ended on its own).
    pub successor: Option<AuthenticatedConnection<S>>,
    /// Whether a [`ServerEvent::Shutdown`] was queued for the session, so the server is to stop serving.
    ///
    /// The session may have ended for another reason before it got to that event, such as an earlier event that
    /// failed or a client that disconnected.
    pub shutdown: bool,
}

/// Where [`RdpServer::serve`] gets its connections.
///
/// [`RdpServer::run`] accepts on one TCP socket it binds itself. An embedder
/// that accepts elsewhere (several transports, a WebSocket terminator, sockets
/// handed over by the service manager) implements this trait and calls
/// [`RdpServer::serve`], so that [`ConnectionPolicy`] applies to its
/// connections exactly as it does to `run`'s: the race between a live session
/// and a newcomer, the authentication that gates a takeover, and the cooldown
/// that keeps an evicted client from retaking the session at once.
#[async_trait::async_trait]
pub trait ConnectionSource: Send {
    /// The stream type every connection from this source has. A source that
    /// accepts more than one kind of stream boxes them into one.
    type Stream: AsyncRead + AsyncWrite + Send + Sync + Unpin;

    /// Waits for the next connection.
    ///
    /// `Ok(None)` means the source is closed and will accept no more; the
    /// server then stops accepting but still finishes a session in progress.
    /// Once it has returned `Ok(None)` it must keep returning `Ok(None)`, since
    /// [`RdpServer::serve_connection`] asks a source again at the start of every
    /// session. An error is logged and accepting goes on, so return it only for a failure
    /// that can pass, and wait a moment first if it may repeat at once, such as
    /// running out of file descriptors.
    ///
    /// The server drops this future whenever a session ends, a connection is
    /// being negotiated or an event arrives, so it MUST be cancel safe: a
    /// connection that was accepted but not yet returned must not be lost.
    /// That rules out vetting a connection asynchronously inside this future,
    /// since a vet in progress is lost when the future is dropped. A source
    /// that needs to vet connections (a TLS probe, a check against another
    /// service) runs the vet in tasks it owns, or keeps the pending connection
    /// in its own state, and lets this method hand over only the results.
    async fn accept(&mut self) -> std::io::Result<Option<IncomingConnection<Self::Stream>>>;
}

/// The TCP socket [`RdpServer::run`] binds, as a [`ConnectionSource`].
struct TcpConnectionSource {
    listener: tokio::net::TcpListener,
}

#[async_trait::async_trait]
impl ConnectionSource for TcpConnectionSource {
    type Stream = TcpStream;

    async fn accept(&mut self) -> std::io::Result<Option<IncomingConnection<TcpStream>>> {
        let (stream, peer) = match self.listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // A failure such as running out of file descriptors repeats on
                // the next call, which would turn the loop into a spin.
                tokio::time::sleep(TCP_ACCEPT_ERROR_BACKOFF).await;
                return Err(error);
            }
        };
        // RDP output is small writes the peer is waiting on: a frame, a pointer
        // update, a channel PDU. Nagle holds the trailing partial segment of
        // each until the previous is acknowledged, which against a peer using
        // delayed acknowledgements is dead time on every one. Not worth
        // refusing a connection over, though.
        if let Err(error) = stream.set_nodelay(true) {
            warn!(?peer, %error, "Failed to set TCP_NODELAY; interactive latency may suffer");
        }
        let mut incoming = IncomingConnection::new(stream, TransportTls::Managed, Some(peer));
        if let Ok(local_addr) = incoming.stream.local_addr() {
            incoming = incoming.with_local_addr(local_addr);
        }
        Ok(Some(incoming))
    }
}

/// RDP Server
///
/// A server is created to listen for connections.
/// After the connection sequence is finalized using the provided security mechanism, the server can:
///  - receive display updates from a [`RdpServerDisplay`] and forward them to the client
///  - receive input events from a client and forward them to an [`RdpServerInputHandler`]
///
/// # Example
///
/// ```
/// use ironrdp_server::{RdpServer, RdpServerInputHandler, RdpServerDisplay, RdpServerDisplayUpdates};
///
///# use ironrdp_server::{DisplayContext, DisplayUpdate, DesktopSize, KeyboardEvent, MouseEvent, ServerResult};
///# use tokio_rustls::TlsAcceptor;
///# struct NoopInputHandler;
///# impl RdpServerInputHandler for NoopInputHandler {
///#     fn keyboard(&mut self, _: KeyboardEvent) {}
///#     fn mouse(&mut self, _: MouseEvent) {}
///# }
///# struct NoopDisplay;
///# #[async_trait::async_trait]
///# impl RdpServerDisplay for NoopDisplay {
///#     async fn size(&mut self) -> DesktopSize {
///#         todo!()
///#     }
///#     async fn updates(&mut self, _: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
///#         todo!()
///#     }
///# }
///# async fn stub() -> ServerResult<()> {
/// fn make_tls_acceptor() -> TlsAcceptor {
///    /* snip */
///#    todo!()
/// }
///
/// fn make_input_handler() -> impl RdpServerInputHandler {
///    /* snip */
///#    NoopInputHandler
/// }
///
/// fn make_display_handler() -> impl RdpServerDisplay {
///    /* snip */
///#    NoopDisplay
/// }
///
/// let tls_acceptor = make_tls_acceptor();
/// let input_handler = make_input_handler();
/// let display_handler = make_display_handler();
///
/// let mut server = RdpServer::builder()
///     .with_addr(([127, 0, 0, 1], 3389))
///     .with_tls(tls_acceptor)
///     .with_input_handler(input_handler)
///     .with_display_handler(display_handler)
///     .build();
///
/// server.run().await;
/// Ok(())
///# }
/// ```
pub struct RdpServer {
    /// INVARIANT: This token identifies this server instance to [`PendingSession`].
    /// [`Self::run_connection_session`] checks it with [`Arc::ptr_eq`].
    pending_session_server_id: Arc<()>,
    opts: RdpServerOptions,
    // FIXME: replace with a channel and poll/process the handler?
    handler: Arc<Mutex<Box<dyn RdpServerInputHandler>>>,
    display: Arc<Mutex<Box<dyn RdpServerDisplay>>>,
    static_channel_factories: Vec<Box<dyn StaticChannelFactory>>,
    dynamic_channel_factories: Vec<Box<dyn DynamicChannelFactory>>,
    // ConnectionBinder installs per-user handlers into these slots. The
    // default handler/display above stay stable for the server lifetime, while
    // the slots are cleared at connection entry and after each connection to
    // avoid cross-user reuse.
    bound_handler: Arc<StdMutex<Option<Box<dyn RdpServerInputHandler>>>>,
    bound_display: Arc<StdMutex<BoundDisplayState>>,
    sound_factory: Option<Box<dyn SoundServerFactory>>,
    cliprdr_factory: Option<Box<dyn CliprdrServerFactory>>,
    rdpei_factory: Option<Box<dyn RdpeiServerFactory>>,
    rdpdr_factory: Option<Box<dyn RdpdrServerFactory>>,
    rdpeai_factory: Option<Box<dyn RdpeaiServerFactory>>,
    echo_handle: EchoServerHandle,
    #[cfg(feature = "egfx")]
    gfx_factory: Option<Box<dyn GfxServerFactory>>,
    #[cfg(feature = "usb")]
    usb_factory: Option<Box<dyn DeviceFactory>>,
    handle: RdpServerHandle,
    ev_sender: mpsc::UnboundedSender<ServerEvent>,
    ev_receiver: Arc<Mutex<mpsc::UnboundedReceiver<ServerEvent>>>,
    staged_events: Vec<ServerEvent>,
    /// Whether the session that [`Self::serve_connection`] is serving read a [`ServerEvent::Shutdown`].
    shutdown_requested: bool,
    creds: Option<Vec<Credentials>>,
    credssp_backend: CredsspBackend,
    credential_validator: Option<Arc<dyn CredentialValidator>>,
    connection_binder: Option<Arc<dyn ConnectionBinder>>,
    pending_authenticated_credentials: Arc<StdMutex<Option<Credentials>>>,
    local_addr: Option<SocketAddr>,
    /// The local address the current client reached. See
    /// [`Self::set_connection_local_addr`].
    connection_local_addr: Option<SocketAddr>,
    /// How long the server waits for the client to close a connection that an error ended: [`ERROR_CLOSE_TIMEOUT`],
    /// unless a test sets it.
    error_close_timeout: Duration,
    /// How long the server waits for the client to close a session that ended without an error: [`CLOSE_TIMEOUT`],
    /// unless a test sets it.
    close_timeout: Duration,
    /// Peer address of the connection served by [`Self::serve_connection`].
    /// Set on connection entry and cleared by [`Self::run_connection_with`] and
    /// [`Self::run_connection_session`]; see [`ConnectionInfo::peer_addr`].
    connection_peer_addr: Option<SocketAddr>,
    /// Whether each connection runs auto-detect; see [`Self::enable_autodetect`].
    autodetect_enabled: bool,
    heartbeat: Option<HeartbeatConfig>,
    /// See [`Self::enable_redraw_pacing`].
    redraw_interval: Option<Duration>,
    /// Shared, not owned outright: under [`ConnectionPolicy::Preempt`] the live
    /// connection (which borrows `self` for the whole race) and a candidate's
    /// `on_accept` must both reach the handler. Reach it only through
    /// [`with_connection_handler`]. The server is `!Send`, so `Rc` costs
    /// embedders nothing.
    connection_handler: Option<SharedConnectionHandler>,
    /// Anti-storm net for [`ConnectionPolicy::Preempt`]: the
    /// peer most recently EVICTED by a takeover, and when it last tried to
    /// come back.
    ///
    /// Telling the loser why it was evicted (see
    /// [`ServerEvent::EvictedByOtherConnection`]) is the real fix for the
    /// eviction loop, but whether a client honours it is client-dependent.
    /// This bounds the damage if one doesn't: a just-evicted peer may not
    /// immediately re-preempt, and each refused attempt RE-ARMS the window, so
    /// an automatic reconnect storm can never win the session back, while a
    /// human who closes the client and reconnects still can. Keyed on source
    /// IP, since the source port changes on every reconnect. Cleared once a
    /// session ends on its own terms rather than being replaced.
    recently_evicted: Option<EvictedPeer>,

    /// Optional Server Auto-Reconnect Cookie (MS-RDPBCGR 2.2.4.2
    /// `ARC_SC_PRIVATE_PACKET`). When `Some`, the server validates a returning
    /// `ARC_CS_PRIVATE_PACKET`, replaces its random after every connection, and
    /// sends hourly updates to the active client. This requires TLS or Hybrid
    /// security, which provides the all-zero client random required for Enhanced
    /// RDP Security. `None` (the default) disables automatic reconnection.
    /// Configure it on the builder
    /// ([`RdpServer::builder`]) via `with_auto_reconnect_cookie`, or after
    /// construction via [`Self::set_auto_reconnect_cookie`].
    auto_reconnect_cookie: Option<rdp::session_info::ServerAutoReconnect>,
    /// The cookie replaced by the current one, accepted until the next rotation.
    ///
    /// A successful socket write does not prove the client received the
    /// replacement. Retaining one previous value lets a client that disconnects
    /// during that window reconnect with the last cookie it knows.
    previous_auto_reconnect_cookie: Option<rdp::session_info::ServerAutoReconnect>,
    /// Tracks whether the current cookie has reached a client. Subsequent
    /// connections and hourly updates replace it with a new random.
    auto_reconnect_sent: bool,
    /// Issue cookies only when asked (`SetAutoReconnectCookie`), or to a
    /// client that came back with a verified one; see
    /// [`Self::set_auto_reconnect_on_request`].
    auto_reconnect_on_request: bool,
    /// Tell the client of its user's logon only when asked (`LogonCompleted`); see
    /// [`Self::set_logon_notification_on_request`].
    logon_notification_on_request: bool,
    /// Whether the client's core Frame Acknowledge capability caps the EGFX
    /// frame window; see [`Self::set_egfx_core_frame_ack_limit`].
    #[cfg(feature = "egfx")]
    egfx_core_frame_ack_limit: bool,
}

/// Cloneable handle for updating the Server Auto-Reconnect Cookie while
/// [`RdpServer::run`] owns the server.
#[derive(Clone)]
pub struct AutoReconnectCookieHandle {
    sender: mpsc::UnboundedSender<ServerEvent>,
}

impl AutoReconnectCookieHandle {
    /// Queue a replacement cookie for the active client or the next connection.
    ///
    /// The change takes effect only after the server handles this event. `None`
    /// then disables auto-reconnect and invalidates every cookie currently held
    /// by the server.
    #[expect(
        clippy::result_large_err,
        reason = "SendError<ServerEvent> hands the whole event back on a closed channel; ServerEvent's size is \
                  driven by its largest per-channel payload (RdpdrServerMessage), not by anything this method does"
    )]
    pub fn set(
        &self,
        cookie: Option<rdp::session_info::ServerAutoReconnect>,
    ) -> Result<(), mpsc::error::SendError<ServerEvent>> {
        self.sender.send(ServerEvent::SetAutoReconnectCookie(cookie))
    }
}

/// Cloneable handle for gracefully disconnecting the active client with a
/// `ServerSetErrorInfo` PDU (MS-RDPBCGR 2.2.5.1) while [`RdpServer::run`]
/// owns the server.
#[derive(Clone)]
pub struct ErrorInfoDisconnectHandle {
    sender: mpsc::UnboundedSender<ServerEvent>,
}

impl ErrorInfoDisconnectHandle {
    /// Send `error` to the client via a `ServerSetErrorInfoPdu`, then close the
    /// connection.
    ///
    /// The disconnect takes effect only after the server handles this event.
    /// Unlike [`ServerEvent::Quit`], the client is told why: it decodes the
    /// PDU and can surface `error` to the user before the connection drops.
    ///
    /// The one exception is a client that did not set
    /// `RNS_UD_CS_SUPPORT_ERRINFO_PDU` in its Client Core Data: MS-RDPBCGR
    /// 3.3.5.7.1 forbids sending it the PDU, so it is disconnected without
    /// the reason.
    ///
    /// Either way the connection ends with a provider-initiated MCS
    /// Disconnect Provider Ultimatum, which tells the client that the server
    /// ended the session and the network did not fail.
    #[expect(
        clippy::result_large_err,
        reason = "SendError<ServerEvent> hands the whole event back on a closed channel; ServerEvent's size is \
                  driven by its largest per-channel payload (RdpdrServerMessage), not by anything this method does"
    )]
    pub fn disconnect(&self, error: ErrorInfo) -> Result<(), mpsc::error::SendError<ServerEvent>> {
        self.sender.send(ServerEvent::Disconnect(error))
    }
}

/// Cloneable handle for redirecting the active client to another server with a Server Redirection PDU
/// (MS-RDPBCGR 2.2.13.3.1) while [`RdpServer::run`] owns the server.
#[derive(Clone)]
pub struct ServerRedirectionHandle {
    sender: mpsc::UnboundedSender<ServerEvent>,
}

impl ServerRedirectionHandle {
    /// Send `redirection` to the client, then close the connection.
    ///
    /// The client reconnects to the target the PDU describes, as it would for an RD Connection Broker.
    #[expect(
        clippy::result_large_err,
        reason = "SendError<ServerEvent> hands the whole event back on a closed channel; ServerEvent's size is \
                  driven by its largest per-channel payload (RdpdrServerMessage), not by anything this method does"
    )]
    pub fn redirect(&self, redirection: ServerRedirectionPdu) -> Result<(), mpsc::error::SendError<ServerEvent>> {
        self.sender.send(ServerEvent::Redirect(Box::new(redirection)))
    }
}

/// Whether a window-order batch reached the transport.
/// See MS-RDPBCGR 2.2.9.1.2.1, ["Fast-Path Update (TS_FP_UPDATE)"].
///
/// ["Fast-Path Update (TS_FP_UPDATE)"]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/a1c4caa8-00ed-45bb-a06e-5177473766d3
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowingOrdersStatus {
    /// All update fragments were accepted by the transport, not necessarily processed by the client.
    Written,
    /// No bytes were written, so the producer may retry on the same connection.
    NotStarted,
}

/// A batch of window orders with transport-write completion.
///
/// Dropping an unstarted batch reports [`WindowingOrdersStatus::NotStarted`].
/// Cancellation or failure after writing starts reports an error; retrying could duplicate orders.
/// Orders follow MS-RDPERP 2.2.1.3, ["Windowing Alternate Secondary Drawing Orders"].
///
/// ["Windowing Alternate Secondary Drawing Orders"]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdperp/2061e8f6-5f39-44a8-ab49-6707e04f60cb
#[derive(Debug)]
pub struct WindowingOrders {
    orders: Vec<WindowingOrder>,
    completion: Option<oneshot::Sender<ServerResult<WindowingOrdersStatus>>>,
    started: bool,
}

impl WindowingOrders {
    /// Creates a batch and a receiver for its transport-write result.
    /// Dropping the receiver before writing starts cancels delivery.
    pub fn new(orders: Vec<WindowingOrder>) -> (Self, oneshot::Receiver<ServerResult<WindowingOrdersStatus>>) {
        let (completion, receiver) = oneshot::channel();
        (
            Self {
                orders,
                completion: Some(completion),
                started: false,
            },
            receiver,
        )
    }

    fn complete(&mut self, result: ServerResult<WindowingOrdersStatus>) {
        if let Some(completion) = self.completion.take() {
            let _ = completion.send(result);
        }
    }
}

impl Drop for WindowingOrders {
    fn drop(&mut self) {
        self.complete(if self.started {
            Err(ServerError::reason("window orders", "transport write did not complete"))
        } else {
            Ok(WindowingOrdersStatus::NotStarted)
        });
    }
}

/// An event an embedder sends to a running [`RdpServer`] through [`RdpServer::event_sender`] or an [`RdpServerHandle`].
///
/// This enum is `#[non_exhaustive]`: A release can add a variant without it being a breaking change, so a `match` on it
/// outside this crate needs a wildcard arm, which also covers a variant added later.
#[non_exhaustive]
pub enum ServerEvent {
    /// Disconnect the active client, or stop serving when no client is connected.
    ///
    /// After it disconnects a client, [`RdpServer::serve`] goes on accepting connections.
    Quit(String),
    /// Disconnect the active client, if any, and stop serving.
    ///
    /// Unlike [`Self::Quit`], [`RdpServer::serve`] and [`RdpServer::run`] return whatever the server was doing when
    /// the event arrived, including when a client disconnected at the same time.
    /// A client that stopped reading is disconnected without waiting for the events queued before this one.
    /// A connection that took the session over as it ended is dropped without
    /// [`ConnectionHandler::on_disconnected`], as when that handler returns [`PostConnectionAction::Stop`].
    Shutdown(String),
    /// End this connection because an authenticated candidate is taking the
    /// session over — a preemption, not a plain quit.
    ///
    /// Unlike [`Self::Quit`], this sends a Server Set Error Info PDU carrying
    /// `ERRINFO_DISCONNECTED_BY_OTHERCONNECTION` (MS-RDPBCGR 2.2.5.1.1 — the
    /// code real Windows RDS uses for a session takeover) before
    /// disconnecting. That distinction is load-bearing rather than cosmetic
    /// whenever a Server Auto-Reconnect Cookie is in play: a client dropped
    /// with no explanation auto-reconnects a second later, re-preempts the
    /// client that replaced it, and the two ping-pong indefinitely. Telling
    /// the loser WHY it was disconnected is what makes it stay away.
    ///
    /// The PDU is only sent to a client that set
    /// `RNS_UD_CS_SUPPORT_ERRINFO_PDU` in its Client Core Data (MS-RDPBCGR
    /// 3.3.5.7.1 forbids it otherwise).
    /// Either way the connection ends with a provider-initiated MCS Disconnect
    /// Provider Ultimatum ([MS-RDPBCGR 3.1.5.1.1]), so a client without the
    /// reason still learns that the server ended the session; FreeRDP 3, which
    /// leaves the flag unset by default, then stays away too.
    /// The anti-storm cooldown on [`RdpServer::run`] covers a client that
    /// reconnects anyway.
    ///
    /// A more general version of the same PDU/mechanism exists as
    /// [`Self::Disconnect`] (upstream, `ErrorInfoDisconnectHandle`) for an
    /// embedder-chosen [`ErrorInfo`]; this variant stays separate because its
    /// reason is fixed (always `DisconnectedByOtherconnection`) and it is
    /// wired specifically to the preemption race, not exposed as a public
    /// handle.
    ///
    /// [MS-RDPBCGR 3.1.5.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/3efcb3f7-8fa5-488b-8388-bf4d32004b8c
    EvictedByOtherConnection,
    /// Disconnect the active client with a `ServerSetErrorInfoPdu` carrying
    /// the given reason and an MCS Disconnect Provider Ultimatum. See
    /// [`ErrorInfoDisconnectHandle::disconnect`].
    Disconnect(ErrorInfo),
    /// End the active connection at the user's request on the server, without reporting an error or logging off.
    ///
    /// Sends `rn-user-requested` as specified in [MS-RDPBCGR 3.1.5.1.1] Sending of MCS Disconnect Provider Ultimatum PDU.
    ///
    /// [MS-RDPBCGR 3.1.5.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/3efcb3f7-8fa5-488b-8388-bf4d32004b8c
    UserRequestedDisconnect,
    /// Redirect the active client with a Server Redirection PDU, then close the connection.
    /// See [`ServerRedirectionHandle::redirect`].
    Redirect(Box<ServerRedirectionPdu>),
    Clipboard(ClipboardMessage),
    /// Signals completion after handling the event, including any transport write.
    ///
    /// Await the receiver before submitting another event to bound queued clipboard data.
    /// The receiver returns an error if dispatch fails or the event is discarded.
    /// Completion also covers events handled without output, such as a refused request or a missing clipboard channel.
    /// It does not confirm that the peer accepted clipboard data.
    ClipboardWithCompletion(ClipboardMessage, oneshot::Sender<()>),
    /// Drives `CLIPRDR` only while `is_current` holds, signaling completion when handled.
    ///
    /// Checked during event dispatch before mutating channel state or writing.
    /// Discarded events drop `completion` without sending.
    ClipboardWithValidity {
        message: ClipboardMessage,
        completion: oneshot::Sender<()>,
        is_current: Box<dyn Fn() -> bool + Send>,
    },
    /// Writes data to an open dynamic channel over the main RDP transport.
    ///
    /// Use [`dvc::encode_dvc_messages`] to fragment complete messages per [MS-RDPEDYC] section 2.2.3.1,
    /// "DVC Data First PDU"; batch revalidation checks only PDU type and channel ID.
    /// Submit only for an active session, bound allocations with `permit`, and await completion before sending again.
    /// `is_current` must identify the producer's connection or processor generation without blocking the connection loop.
    /// The server checks this predicate before channel lookup and immediately before transmission, but cannot establish its correctness.
    /// Unavailable, sideband-migrated, canceled-before-write, and predicate-rejected batches are discarded.
    /// Once transmission starts, producer cancellation does not interrupt the write.
    /// Completion confirms the entire transport write, not acceptance by the peer.
    /// A closed receiver means failure or discard, not permission to retry: some bytes may already have been sent.
    /// See the [dynamic-channel write guidance] for queue bounds and lifetime requirements.
    ///
    /// [MS-RDPEDYC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpedyc/69377767-56a6-4ab8-996b-7758676e9261
    /// [dynamic-channel write guidance]: https://github.com/Devolutions/IronRDP/blob/master/crates/ironrdp-server/README.md#dynamic-channel-writes
    DynamicChannelWithCompletion {
        batch: dvc::DvcMessageBatch,
        completion: oneshot::Sender<()>,
        /// INVARIANT: Retained until the transport write completes or the event is discarded.
        permit: tokio::sync::OwnedSemaphorePermit,
        /// A nonblocking predicate that identifies whether this producer's data is still current.
        is_current: Box<dyn Fn() -> bool + Send>,
    },
    /// Writes one PDU to a joined static channel, splitting it into chunks as needed.
    ///
    /// Fragmented PDUs set `SHOW_PROTOCOL` on every chunk per [MS-RDPBCGR] section 3.1.5.2.1,
    /// "Sending of Virtual Channel PDU", using the [Channel PDU Header].
    /// Unfragmented PDUs do not set it.
    /// There is no flag override or Windows RDPDR compatibility exception in this API.
    /// Do not use it for an endpoint that requires `SHOW_PROTOCOL` to be omitted.
    ///
    /// Submit only for an active session; `run` and `serve` discard channel events while idle.
    /// There is no dispatch deadline; undrained events retain their payloads and permits.
    /// Cancellation does not remove a queued event or release its permit immediately.
    ///
    /// Acquire `permit` from a shared, bounded semaphore before allocating `payload`.
    /// Limit each payload's size; the server does not impose a byte budget.
    /// Dispatch queues the entire PDU on the connection's outbound queue, which is written in order.
    /// Large payloads or slow writes delay session output queued after them until the write finishes or fails.
    /// Await completion before submitting another PDU to bound queued data.
    /// A closed receiver means dispatch failed, the event was discarded, or the channel was not joined.
    /// Failure does not prove that no bytes were sent, so it is not permission to retry.
    /// Completion confirms the transport write, not acceptance by the peer.
    /// The event retains its permit until sent or discarded, even if its producer stops waiting.
    /// The writer checks `is_current` and receiver cancellation again when the PDU's turn to be written comes.
    /// Once transmission begins, producer cancellation does not interrupt the write.
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
    /// [Channel PDU Header]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/f125c65e-6901-43c3-8071-d7d5aaee7ae4
    StaticChannelWithCompletion {
        name: ChannelName,
        payload: Vec<u8>,
        completion: oneshot::Sender<()>,
        /// INVARIANT: Retained until the transport write completes or the event is discarded.
        permit: tokio::sync::OwnedSemaphorePermit,
        /// A nonblocking predicate indicating whether this producer's data is still current.
        /// Shared generation state lets an owner invalidate data without owning the completion receiver.
        /// It runs during dispatch and before transmission; waiting on work needing the connection loop can deadlock.
        is_current: Box<dyn Fn() -> bool + Send>,
    },
    /// Reports whether the client joined a static channel.
    ///
    /// Joins are final once the connection is active.
    /// A closed receiver means the event was discarded.
    StaticChannelJoined(ChannelName, oneshot::Sender<bool>),
    /// Requests a dynamic channel after DRDYNVC negotiation.
    ///
    /// The factory receives the reserved ID so callers can cancel creation with `CloseDynamicChannel`.
    /// Acceptance invokes the processor's `start` method.
    /// A discarded request drops the factory without calling it.
    CreateDynamicChannel(Box<dyn FnOnce(u32) -> Box<dyn dvc::DvcServerProcessor> + Send>),
    /// Releases a dynamic channel and notifies the peer if creation was requested.
    /// Also cancels pending creation; an unknown channel ID has no effect.
    CloseDynamicChannel {
        channel_id: u32,
        /// Nonblocking check of the originating connection or processor lifetime.
        ///
        /// It runs during event dispatch before channel removal; false discards the event.
        /// Keep it valid during pending creation and invalidate it before a replacement can reuse the ID.
        /// Waiting on work needing event dispatch can deadlock.
        is_current: Box<dyn Fn() -> bool + Send>,
    },
    Rdpsnd(RdpsndServerMessage),
    /// Drives `RDPSND` only while `is_current` holds, retaining `permit` until sent or discarded.
    RdpsndWithValidity {
        message: RdpsndServerMessage,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        /// Nonblocking check for the originating connection lifetime.
        ///
        /// Checked before `WAVE_KEEP` counting and during event dispatch before mutating channel state or writing.
        is_current: Box<dyn Fn() -> bool + Send>,
    },
    /// Sends a drive I/O request without reporting its `CompletionId`; [`Self::RdpdrWithCompletionId`] reports it.
    Rdpdr(RdpdrServerMessage),
    /// Sends a drive I/O request and passes the `CompletionId` it is registered under to `registered`.
    ///
    /// `registered` runs on the connection's task after the request is registered and before its PDU is queued, so it
    /// must not block.
    /// That task also hands the client's completions to the [`RdpdrServerBackend`](crate::RdpdrServerBackend), so
    /// whatever `registered` records is in place before the completion that answers the request reaches the backend.
    /// The value identifies the request until a completion carrying it is received, until the client restarts the
    /// initialization sequence, or until the connection ends, after which the next connection gives the same values to
    /// its own requests.
    /// An event that sends nothing drops `registered` without calling it, for example one for a connection without an
    /// RDPDR channel, one the channel refuses because it isn't active, as before the client finishes its initialization
    /// sequence or while it restarts it, one whose request has no encoding, or one discarded between connections.
    /// A request the channel refuses or can't encode doesn't end the connection.
    RdpdrWithCompletionId {
        message: RdpdrServerMessage,
        registered: Box<dyn FnOnce(u32) + Send>,
    },
    Rdpeai(RdpeaiServerMessage),
    /// Drives an AUDIO_INPUT channel only while its originating request remains current.
    RdpeaiWithValidity {
        message: RdpeaiServerMessage,
        /// A nonblocking predicate for the request lifetime.
        ///
        /// Checked during event dispatch before mutating channel state or writing.
        is_current: Box<dyn Fn() -> bool + Send>,
    },
    Echo(EchoServerMessage),
    SetCredentials(Credentials),
    /// Accept any of these credentials from the next connection on; see [`RdpServer::set_credential_list`].
    SetCredentialList(Vec<Credentials>),
    /// Replace or clear the Server Auto-Reconnect Cookie.
    SetAutoReconnectCookie(Option<rdp::session_info::ServerAutoReconnect>),
    /// The user of the current connection has logged on: tell the client, if it has not been told yet.
    ///
    /// See [`RdpServer::set_logon_notification_on_request`].
    LogonCompleted,
    GetLocalAddr(oneshot::Sender<Option<SocketAddr>>),
    /// Writes window orders only after RemoteApp negotiation.
    WindowingOrders(WindowingOrders),
    #[cfg(feature = "egfx")]
    Egfx(EgfxServerMessage),
    /// Trigger an RTT measurement probe (requires auto-detect enabled).
    AutoDetectRttRequest,
    #[cfg(feature = "usb")]
    Usb(UrbdrcServerMessage),
}

/// Creates a fresh static-channel processor for each accepted RDP connection.
///
/// Factories are invoked before the Basic Settings Exchange so their channels
/// participate in GCC static-channel negotiation.
pub trait StaticChannelFactory: Send {
    /// Attaches the connection-local static-channel processor to `acceptor`.
    fn attach(&self, acceptor: &mut Acceptor);
}

/// Extends the built-in dynamic channels with fresh processors for each connection.
///
/// Factories run in registration order before DRDYNVC negotiation.
pub trait DynamicChannelFactory: Send {
    /// Adds processors to the supplied channel set, preserving its existing channels.
    fn attach(&self, channels: dvc::DrdynvcServer) -> dvc::DrdynvcServer;
}

impl fmt::Debug for ServerEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quit(reason) => f.debug_tuple("Quit").field(reason).finish(),
            Self::Shutdown(reason) => f.debug_tuple("Shutdown").field(reason).finish(),
            Self::EvictedByOtherConnection => f.write_str("EvictedByOtherConnection"),
            Self::Disconnect(error) => f.debug_tuple("Disconnect").field(error).finish(),
            Self::UserRequestedDisconnect => f.write_str("UserRequestedDisconnect"),
            Self::Redirect(redirection) => f.debug_tuple("Redirect").field(redirection).finish(),
            Self::Clipboard(..) => f.write_str("Clipboard(..)"),
            Self::ClipboardWithCompletion(..) => f.write_str("ClipboardWithCompletion(..)"),
            Self::ClipboardWithValidity { .. } => f.write_str("ClipboardWithValidity(..)"),
            Self::DynamicChannelWithCompletion { batch, .. } => f
                .debug_tuple("DynamicChannelWithCompletion")
                .field(&batch.channel_id())
                .finish(),
            Self::StaticChannelWithCompletion { name, payload, .. } => f
                .debug_tuple("StaticChannelWithCompletion")
                .field(&name.as_str())
                .field(&payload.len())
                .finish(),
            Self::StaticChannelJoined(name, _) => f.debug_tuple("StaticChannelJoined").field(&name.as_str()).finish(),
            Self::CreateDynamicChannel(_) => f.write_str("CreateDynamicChannel(..)"),
            Self::CloseDynamicChannel { channel_id, .. } => {
                f.debug_tuple("CloseDynamicChannel").field(channel_id).finish()
            }
            Self::Rdpsnd(..) => f.write_str("Rdpsnd(..)"),
            Self::RdpsndWithValidity { .. } => f.write_str("RdpsndWithValidity(..)"),
            Self::Rdpdr(..) => f.write_str("Rdpdr(..)"),
            Self::RdpdrWithCompletionId { .. } => f.write_str("RdpdrWithCompletionId(..)"),
            Self::Rdpeai(..) => f.write_str("Rdpeai(..)"),
            Self::RdpeaiWithValidity { .. } => f.write_str("RdpeaiWithValidity(..)"),
            Self::Echo(..) => f.write_str("Echo(..)"),
            Self::SetCredentials(..) => f.write_str("SetCredentials(..)"),
            Self::SetCredentialList(..) => f.write_str("SetCredentialList(..)"),
            Self::SetAutoReconnectCookie(Some(..)) => f.write_str("SetAutoReconnectCookie(Some(..))"),
            Self::SetAutoReconnectCookie(None) => f.write_str("SetAutoReconnectCookie(None)"),
            Self::LogonCompleted => f.write_str("LogonCompleted"),
            Self::GetLocalAddr(..) => f.write_str("GetLocalAddr(..)"),
            Self::WindowingOrders(request) => f.debug_tuple("WindowingOrders").field(&request.orders.len()).finish(),
            #[cfg(feature = "egfx")]
            Self::Egfx(..) => f.write_str("Egfx(..)"),
            #[cfg(feature = "usb")]
            Self::Usb(..) => f.write_str("Usb(..)"),
            Self::AutoDetectRttRequest => f.write_str("AutoDetectRttRequest"),
        }
    }
}

pub trait ServerEventSender {
    fn set_sender(&mut self, sender: mpsc::UnboundedSender<ServerEvent>);
}

/// Cloneable handle for controlling an [`RdpServer`] from other tasks.
///
/// Requests use the existing [`ServerEvent`] queue and require the server to be driven concurrently.
/// They are processed between connections and during active sessions, not during connection negotiation.
/// Requests fail if the server has been dropped.
#[derive(Debug, Clone)]
pub struct RdpServerHandle {
    sender: mpsc::UnboundedSender<ServerEvent>,
}

impl RdpServerHandle {
    /// Queues [`ServerEvent::Quit`] to disconnect the active client or stop an idle server.
    ///
    /// After an active client disconnects, the listener continues unless its connection handler stops it.
    /// A client that disconnects on its own as the request arrives can leave either outcome, so use
    /// [`Self::shutdown`] to stop the server whatever it is doing.
    /// Success confirms queuing, not completion.
    pub fn quit(&self, reason: impl Into<String>) -> ServerResult<()> {
        self.sender
            .send(ServerEvent::Quit(reason.into()))
            .map_err(|_| ServerError::channel("send server quit event"))
    }

    /// Queues [`ServerEvent::Shutdown`] to disconnect the active client, if any, and stop the server.
    ///
    /// [`RdpServer::run`] and [`RdpServer::serve`] return once the active client, if any, is disconnected, whether
    /// or not a client was connected when the request arrived.
    /// Success confirms queuing, not completion.
    pub fn shutdown(&self, reason: impl Into<String>) -> ServerResult<()> {
        self.sender
            .send(ServerEvent::Shutdown(reason.into()))
            .map_err(|_| ServerError::channel("send server shutdown event"))
    }

    /// Queues credentials for subsequent incoming connections.
    ///
    /// Success confirms queuing, not that the credentials have changed.
    /// Preempting candidates use the credentials captured when the active session began.
    pub fn set_credentials(&self, credentials: Credentials) -> ServerResult<()> {
        self.sender
            .send(ServerEvent::SetCredentials(credentials))
            .map_err(|_| ServerError::channel("send server credentials event"))
    }

    /// Queues [`ServerEvent::LogonCompleted`] to tell the current connection's client that its user has logged on.
    ///
    /// Success confirms queuing, not that the client was notified.
    /// See [`RdpServer::set_logon_notification_on_request`].
    pub fn logon_completed(&self) -> ServerResult<()> {
        self.sender
            .send(ServerEvent::LogonCompleted)
            .map_err(|_| ServerError::channel("send logon completed event"))
    }

    /// Queues a list of accepted credentials for subsequent incoming connections; see [`RdpServer::set_credential_list`].
    ///
    /// Success confirms queuing, not that the credentials have changed.
    pub fn set_credential_list(&self, credentials: Vec<Credentials>) -> ServerResult<()> {
        self.sender
            .send(ServerEvent::SetCredentialList(credentials))
            .map_err(|_| ServerError::channel("send server credentials event"))
    }

    /// Queries the listener address through the server event loop.
    ///
    /// Returns the address bound by [`RdpServer::run`], or `None` if it has never bound a listener.
    /// This does not report addresses owned by an external [`ConnectionSource`].
    /// The query waits for the event loop to reply and fails if the reply is dropped.
    pub async fn local_addr(&self) -> ServerResult<Option<SocketAddr>> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(ServerEvent::GetLocalAddr(tx))
            .map_err(|_| ServerError::channel("send server local address request event"))?;
        rx.await
            .map_err(|error| ServerError::custom("receive server local address", error))
    }
}

impl ServerEvent {
    pub fn create_channel() -> (mpsc::UnboundedSender<Self>, mpsc::UnboundedReceiver<Self>) {
        mpsc::unbounded_channel()
    }
}

/// The in-flight [`negotiate_candidate`] call for one candidate connection,
/// held in the race's pool of up to `MAX_CONCURRENT_CANDIDATES`. Borrows the
/// [`NegotiationContext`] the race built.
type PreemptProbe<'ctx, S> = core::pin::Pin<Box<dyn Future<Output = Option<AuthenticatedConnection<S>>> + 'ctx>>;

/// What resolved first while a session was live, under
/// [`ConnectionPolicy::Preempt`]: the session itself ending, a
/// new inbound connection, or the verdict on one of the [`PreemptProbe`]s
/// being negotiated (by its index in the pool). The race's `select!` yields
/// one of these and must not otherwise mutate the pool, whose futures it
/// still borrows.
enum PreemptRace<S> {
    Ended(ServerResult<()>),
    Accepted(std::io::Result<Option<IncomingConnection<S>>>),
    Probed(usize, Option<AuthenticatedConnection<S>>),
}

/// The first probe in `probes` to finish, with its index. It stays pending
/// while none has finished.
///
/// INVARIANT: pending forever on an empty pool; callers gate on it being
/// non-empty.
fn next_probe<'a, S>(
    probes: &'a mut [PreemptProbe<'_, S>],
) -> impl Future<Output = (usize, Option<AuthenticatedConnection<S>>)> + 'a {
    core::future::poll_fn(move |cx| {
        for (index, probe) in probes.iter_mut().enumerate() {
            if let core::task::Poll::Ready(candidate) = probe.as_mut().poll(cx) {
                return core::task::Poll::Ready((index, candidate));
            }
        }
        core::task::Poll::Pending
    })
}

/// How long a redirected client has to close the connection before the server closes it.
const REDIRECTION_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Why the client loop woke for server events.
enum EventWake {
    /// The output queue is idle, and events are staged or were received into the batch.
    Batch,
    /// The output queue is busy, and this event, other than a shutdown, was received.
    Stalled(ServerEvent),
    /// The output queue is busy, and a [`ServerEvent::Shutdown`] was received, with its reason, or is staged.
    Shutdown(Option<String>),
    /// The event channel closed.
    Closed,
}

/// Why the client loop of an activation ended.
#[derive(Debug, PartialEq)]
enum LoopExit {
    Disconnect,
    /// A Server Redirection PDU was sent: wait for the client to close the connection.
    Redirected,
    /// The client is to run a Deactivation-Reactivation Sequence for a new desktop size.
    DeactivationReactivation {
        desktop_size: DesktopSize,
    },
}

/// A client that finished a Connection Finalization and was admitted, ready for its client loop.
struct Activation {
    result: AcceptorResult,
    /// Whether the client logged on with a verified auto-reconnect cookie.
    is_auto_reconnect: bool,
}

/// Which transport a connection ended up on after [`negotiate_and_authenticate`], carrying the framed stream in the
/// shape the finalize step needs.
enum NegotiatedTransport<S> {
    /// Never upgraded ([`RdpServerSecurity::None`]).
    Continued(TokioFramed<S>),
    /// Upgraded in-band by us ([`TransportTls::Managed`]).
    Tls(Box<TokioFramed<tokio_rustls::server::TlsStream<S>>>),
    /// Already past TLS at a lower layer ([`TransportTls::AlreadyDone`]).
    Offloaded(TokioFramed<S>),
}

/// A freshly built [`Acceptor`], paired with the exact [`RdpServerSecurity`]
/// it was constructed from.
///
/// Negotiation needs both together: [`Acceptor::new`] takes `security.flag()`
/// up front, and the TLS-upgrade step later needs the full `security` value
/// again (for the [`TlsAcceptor`] and, under Hybrid, the CredSSP public key).
/// Threading `security` and `acceptor` as independent parameters — which an
/// earlier revision of this refactor did — turns that pairing into a
/// caller-enforced precondition: nothing stops a future caller from passing
/// an `Acceptor` built from a *different* `RdpServerSecurity`, and the
/// failure mode is a panic on a server connection path
/// (`RdpServerSecurity::None => unreachable!()`, below). The single
/// constructor here makes the pairing a construction-time guarantee instead:
/// there is no way to reach [`Self::negotiate_and_authenticate`] with a
/// mismatched pair, because there is no way to build a `PendingConnection`
/// without going through [`Self::new`], which ties them together atomically.
///
/// Owns a cloned `RdpServerSecurity` rather than borrowing `&self.opts.security`
/// — `RdpServerSecurity` is a cheap `Clone` (its `TlsAcceptor` is an `Arc`
/// underneath) — deliberately: a preempting candidate negotiates through
/// [`negotiate_candidate`] from a [`NegotiationContext`] snapshot, without
/// holding the server at all.
struct PendingConnection {
    security: RdpServerSecurity,
    acceptor: Acceptor,
    credentials_handler: ServerCredentialsHandler,
    /// The embedder's negotiation timeout, or `None` for [`NEGOTIATION_TIMEOUT`].
    negotiation_timeout: Option<Duration>,
}

#[derive(Default)]
struct ServerCredentialsHandler {
    validator: Option<Arc<dyn CredentialValidator>>,
    require_authenticated: bool,
    authenticated_credentials: Option<Credentials>,
    /// The handler told the CredSSP outcome, see [`ConnectionHandler::on_authenticated`].
    auth_observer: Option<SharedConnectionHandler>,
}

#[async_trait::async_trait(?Send)]
impl ConnectionSetupHandler for ServerCredentialsHandler {
    async fn handle_credentials(&mut self, credentials: Option<ReceivedCredentials>) -> Result<(), ConnectorError> {
        let authenticated = resolve_authenticated_credentials(self.validator.clone(), credentials.as_ref())
            .await
            .map_err(|error| ConnectorError::custom("credential validation failed", error))?;
        if self.validator.is_some() && authenticated.is_none() {
            return Err(ConnectorError::general("no credentials available for validation"));
        }
        if self.require_authenticated
            && self.validator.is_none()
            && credentials.as_ref().map(|received| received.origin) != Some(CredentialOrigin::CredSspDelegated)
        {
            return Err(ConnectorError::general(
                "connection binder requires authenticated credentials from a validator or CredSSP",
            ));
        }
        self.authenticated_credentials = authenticated.cloned();
        Ok(())
    }
}

struct BoundConnectionGuard {
    display: Arc<StdMutex<BoundDisplayState>>,
    input: Arc<StdMutex<Option<Box<dyn RdpServerInputHandler>>>>,
    credentials: Arc<StdMutex<Option<Credentials>>>,
}

impl Drop for BoundConnectionGuard {
    fn drop(&mut self) {
        self.display.lock().expect("bound display lock poisoned").clear();
        self.input.lock().expect("bound input lock poisoned").take();
        self.credentials
            .lock()
            .expect("authenticated credentials lock poisoned")
            .take();
    }
}

impl PendingConnection {
    fn new(
        opts: &RdpServerOptions,
        desktop_size: DesktopSize,
        creds: Option<Vec<Credentials>>,
        credentials_handler: ServerCredentialsHandler,
    ) -> Self {
        let capabilities = capabilities::capabilities(opts, desktop_size);
        let mut acceptor = Acceptor::new(opts.security.flag(), desktop_size, capabilities, None);
        if let Some(creds) = creds {
            acceptor.set_credential_list(creds);
        }
        acceptor.set_honor_client_desktop_size(opts.honor_client_desktop_size);
        acceptor.set_honor_client_monitor_layout(opts.honor_client_monitor_layout);
        // Multitransport requires Enhanced Security: `RdpServerSecurity::None`
        // has nothing to authenticate the sideband transport's TLS with, and
        // matches the reference client's own Enhanced-Security-only gate.
        if opts.udp_bind_addr.is_some() && opts.security.tls_acceptor().is_some() {
            // SOFT_SYNC_TCP_TO_UDP is included alongside the transport type
            // itself: Without it, Soft-Sync is never negotiated (MS-RDPEDYC
            // 3.1.5.3 requires both peers to advertise it), and
            // `dispatch_egfx_messages` gates the EGFX-over-tunnel migration
            // on `multitransport_flags` reflecting it.
            acceptor.set_multitransport_offer(Some(
                ironrdp_pdu::gcc::MultiTransportFlags::TRANSPORT_TYPE_UDP_FECR
                    | ironrdp_pdu::gcc::MultiTransportFlags::SOFT_SYNC_TCP_TO_UDP,
            ));
        }
        Self {
            security: opts.security.clone(),
            acceptor,
            credentials_handler,
            negotiation_timeout: None,
        }
    }

    /// Negotiate `stream` and, where the security mode provides it,
    /// AUTHENTICATE it — everything up to (but not including)
    /// `accept_finalize`.
    ///
    /// Consumes `self` rather than taking `&mut self`, so it can be driven
    /// without holding a mutable borrow of the whole server for the
    /// duration — a future caller (a preempting connection negotiating
    /// concurrently with the live one) needs exactly that.
    ///
    /// `Ok(None)` means the TLS handshake failed and was already logged — the
    /// caller should abandon the connection quietly rather than treat it as a
    /// connection error (preserving the pre-existing `return Ok(())` behaviour).
    ///
    /// Bounded by the server's negotiation timeout, [`NEGOTIATION_TIMEOUT`] by default.
    async fn negotiate_and_authenticate<S>(
        self,
        stream: S,
        tls: TransportTls,
    ) -> ServerResult<Option<NegotiatedConnection<S>>>
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
    {
        let timeout = self.negotiation_timeout.unwrap_or(NEGOTIATION_TIMEOUT);
        match tokio::time::timeout(timeout, self.negotiate_and_authenticate_unbounded(stream, tls)).await {
            Ok(result) => result,
            Err(_) => {
                warn!(
                    ?timeout,
                    "Negotiation and authentication did not finish in time, dropping the connection"
                );
                Err(ServerError::io(
                    "timed out negotiating and authenticating the connection",
                    std::io::Error::from(std::io::ErrorKind::TimedOut),
                ))
            }
        }
    }

    async fn negotiate_and_authenticate_unbounded<S>(
        self,
        stream: S,
        tls: TransportTls,
    ) -> ServerResult<Option<NegotiatedConnection<S>>>
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
    {
        let PendingConnection {
            security,
            mut acceptor,
            mut credentials_handler,
            negotiation_timeout: _,
        } = self;
        let security = &security;
        let framed = TokioFramed::new(stream);

        let res = ironrdp_acceptor::accept_begin(framed, &mut acceptor)
            .await
            .map_err_kind("accept_begin failed", ServerErrorKind::Connector)?;

        match res {
            // The only thing that varies between the two modes is who performs
            // the TLS handshake; everything past it is `complete_security_upgrade`.
            BeginResult::ShouldUpgrade(stream) => match tls {
                TransportTls::Managed => {
                    // `RdpServerSecurity::None` can never reach this arm: `Self::new`
                    // built `acceptor` from THIS `security` via `security.flag()`,
                    // which is empty only for `None`, and `accept_begin` yields
                    // `ShouldUpgrade` only when the negotiated flags are non-empty
                    // -- `None` always yields `Continue` instead (the arm below).
                    let accept = match security {
                        RdpServerSecurity::Tls(acceptor) | RdpServerSecurity::Hybrid((acceptor, _)) => {
                            acceptor.accept(stream).await
                        }
                        RdpServerSecurity::TlsPerClient(select) => {
                            match LazyConfigAcceptor::new(tokio_rustls::rustls::server::Acceptor::default(), stream)
                                .await
                            {
                                Ok(start) => {
                                    let config = select(&start.client_hello());
                                    match config.await { Ok(config) => start.into_stream(config).await, Err(e) => Err(e) }
                                }
                                Err(e) => Err(e),
                            }
                        }
                        RdpServerSecurity::None => unreachable!(),
                    };
                    let accept = match accept {
                        Ok(accept) => accept,
                        Err(e) => {
                            warn!("Failed to TLS accept: {}", e);
                            return Ok(None);
                        }
                    };
                    let mut framed = TokioFramed::new(accept);
                    complete_security_upgrade(security, &mut framed, &mut acceptor, &mut credentials_handler).await?;
                    Ok(Some(NegotiatedConnection {
                        transport: NegotiatedTransport::Tls(Box::new(framed)),
                        acceptor,
                        local_addr: None,
                        authenticated_credentials: credentials_handler.authenticated_credentials,
                    }))
                }
                // The stream is already past TLS (terminated at a lower
                // layer, e.g. a WSS terminator); do NOT call
                // tls_acceptor.accept on it.
                TransportTls::AlreadyDone => {
                    let mut framed = TokioFramed::new(stream);
                    complete_security_upgrade(security, &mut framed, &mut acceptor, &mut credentials_handler).await?;
                    Ok(Some(NegotiatedConnection {
                        transport: NegotiatedTransport::Offloaded(framed),
                        acceptor,
                        local_addr: None,
                        authenticated_credentials: credentials_handler.authenticated_credentials,
                    }))
                }
            },

            BeginResult::Continue(framed) => Ok(Some(NegotiatedConnection {
                transport: NegotiatedTransport::Continued(framed),
                acceptor,
                local_addr: None,
                authenticated_credentials: credentials_handler.authenticated_credentials,
            })),
        }
    }
}

/// The result of [`PendingConnection::negotiate_and_authenticate`]: the
/// [`NegotiatedTransport`] it landed on, bundled with the same [`Acceptor`]
/// that negotiated it (rather than the caller tracking the two as separate
/// values, which is how this looked before `PendingConnection` existed).
struct NegotiatedConnection<S> {
    transport: NegotiatedTransport<S>,
    acceptor: Acceptor,
    /// The local address the client reached, when the stream is a socket
    /// the server accepted itself; see [`RdpServer::set_connection_local_addr`].
    local_addr: Option<SocketAddr>,
    authenticated_credentials: Option<Credentials>,
}

/// A negotiated TCP connection whose session has not started.
///
/// Dropping this value closes the connection without attaching session channel backends.
pub struct PendingSession {
    connection: NegotiatedConnection<TcpStream>,
    captured_identity: Option<ironrdp_acceptor::CredsspAuthIdentity>,
    /// INVARIANT: This token identifies the [`RdpServer`] that created this session.
    /// [`RdpServer::run_connection_session`] checks it with [`Arc::ptr_eq`].
    server_id: Arc<()>,
}

impl PendingSession {
    /// Returns an identity delegated through CredSSP, if the handshake received one.
    ///
    /// Credentials supplied only through ClientInfo are not exposed here.
    pub fn captured_identity(&self) -> Option<&ironrdp_acceptor::CredsspAuthIdentity> {
        self.captured_identity.as_ref()
    }
}

/// Projects an acceptor credential result to the identity exposed by [`PendingSession`].
#[cfg_attr(feature = "__test", visibility::make(pub))]
#[cfg_attr(feature = "__test", doc(hidden))]
fn captured_credssp_identity(
    received: Option<&ReceivedCredentials>,
) -> ServerResult<Option<ironrdp_acceptor::CredsspAuthIdentity>> {
    received
        .filter(|received| received.origin == CredentialOrigin::CredSspDelegated)
        .map(|received| {
            let credentials = &received.credentials;
            let username = ironrdp_connector::sspi::Username::new(&credentials.username, credentials.domain.as_deref())
                .map_err(|error| ServerError::custom("invalid delegated username", error))?;
            Ok(ironrdp_acceptor::CredsspAuthIdentity {
                username,
                password: credentials.password.clone().into(),
            })
        })
        .transpose()
}

/// The driver side of a single client connection, from its first activation until it ends.
///
/// Created once the first Connection Finalization completes and dropped when that connection ends, on every path out
/// of it. A Deactivation-Reactivation Sequence keeps it. Nothing stored here can outlive its connection or be
/// observed by the next one, so it needs no manual reset between connections.
struct ConnectionDriver {
    stage: ServerActiveStage,
    /// The clock every reading the session gets comes from, so that its timers and its probes agree.
    clock: SessionClock,
    /// The handles this connection hands to the display backend, cloned at each activation so every call to
    /// [`RdpServerDisplay::updates`] on the same connection gets the same ones.
    display: DisplayContext,
    /// The sideband transport, once established.
    ///
    /// It is not torn down or re-bootstrapped by a Deactivation-Reactivation Sequence (see the acceptor's doc comment
    /// on `MultitransportBootstrapping` regarding reactivation).
    udp_transport: Option<multitransport::UdpTransportHandle>,
    /// The UDP multitransport accept, from the first time the acceptor sends an Initiate Multitransport Request until
    /// it resolves.
    ///
    /// The full RDPEUDP2 + TLS + RDPEMT handshake it drives can take up to `multitransport::UDP_ACCEPT_TIMEOUT`, so it
    /// runs as its own task and an unfinished one outlives a Deactivation-Reactivation Sequence, which does not send
    /// the request again. A client that could not establish the sideband transport answers with a failure Initiate
    /// Multitransport Response, often after finalization has completed; the driver then aborts the task instead of
    /// letting it hold its socket until `multitransport::UDP_ACCEPT_TIMEOUT`.
    pending_udp_accept: Option<task::JoinHandle<Option<multitransport::UdpTransportHandle>>>,
    #[cfg(feature = "usb")]
    usb_man: ServerUsbManager,
    /// Whether this connection has been sent a cookie, which is what makes it
    /// eligible for the hourly update when cookies are on request (see
    /// [`RdpServer::set_auto_reconnect_on_request`]).
    auto_reconnect_issued: bool,
    /// What the logon notification needs from the client, while the client has not been sent one yet but will be
    /// once the embedder signals the logon (see [`RdpServer::set_logon_notification_on_request`]).
    pending_logon_notification: Option<LogonNotificationRequest>,
    /// Whether graphics pipeline messages went out since the encoder was last told, which leaves the desktop it
    /// keeps older than what the client may show.
    pipeline_drew: bool,
}

impl ConnectionDriver {
    fn new(
        stage: ServerActiveStage,
        display: DisplayContext,
        pending_udp_accept: Option<task::JoinHandle<Option<multitransport::UdpTransportHandle>>>,
    ) -> Self {
        Self {
            clock: SessionClock::start(),
            stage,
            display,
            udp_transport: None,
            pending_udp_accept,
            #[cfg(feature = "usb")]
            usb_man: ServerUsbManager::default(),
            auto_reconnect_issued: false,
            pending_logon_notification: None,
            pipeline_drew: false,
        }
    }

    /// A connection running `stage`, with default display handles and no sideband transport.
    #[cfg(any(test, feature = "__test"))]
    fn with_stage(stage: ServerActiveStage) -> Self {
        let display = DisplayContext {
            display_suppressed: Arc::new(AtomicBool::new(false)),
            autodetect: AutoDetectHandles::default(),
            #[cfg(feature = "egfx")]
            gfx_handle: None,
            pointer_cache_size: 0,
            color_pointer_cache_size: 0,
            max_pointer_size: 32,
        };
        Self::new(stage, display, None)
    }

    /// Applies the results of a Deactivation-Reactivation Sequence to the session.
    fn reactivate(&mut self, result: &AcceptorResult, acceptor: &Acceptor) -> ServerResult<()> {
        self.stage.reactivate(negotiated_activation(result, acceptor)?);
        Ok(())
    }

    /// Records that the sideband transport is up.
    fn udp_transport_opened(&mut self, transport: multitransport::UdpTransportHandle) {
        self.udp_transport = Some(transport);
        self.stage.udp_transport_opened();
    }

    /// Records that the sideband transport is gone, so the connection continues TCP-only.
    fn udp_transport_closed(&mut self) -> ServerResult<()> {
        self.udp_transport = None;
        self.stage
            .udp_transport_closed()
            .map_err_kind("close the UDP transport", ServerErrorKind::Session)
    }

    /// Processes a frame received on the main transport, then does what the plugin channels it reached need.
    fn process(&mut self, action: Action, frame: &[u8]) -> ServerResult<Vec<ServerActiveStageOutput>> {
        let mut outputs = self
            .stage
            .process(action, frame, self.clock.now())
            .map_err_kind("process a client frame", ServerErrorKind::Session)?;
        outputs.extend(self.start_deferred_rdpsnd()?);
        Ok(outputs)
    }

    /// Processes the DRDYNVC payload of a Tunnel Data PDU, then does what the plugin channels it reached need.
    fn process_udp_payload(&mut self, payload: &[u8]) -> ServerResult<Vec<ServerActiveStageOutput>> {
        let mut outputs = self
            .stage
            .process_udp_payload(payload)
            .map_err_kind("process a UDP payload", ServerErrorKind::Session)?;
        outputs.extend(self.start_deferred_rdpsnd()?);
        Ok(outputs)
    }

    /// Starts `RDPSND` once the client has declined `AUDIO_PLAYBACK_DVC`, which a `DRDYNVC` PDU can report.
    fn start_deferred_rdpsnd(&mut self) -> ServerResult<Option<ServerActiveStageOutput>> {
        let Some(messages) = self
            .stage
            .get_svc_processor_mut::<RdpsndServer>()
            .and_then(RdpsndServer::start_deferred)
        else {
            return Ok(None);
        };
        let data = self
            .stage
            .process_svc_processor_messages(messages)
            .map_err_kind("start deferred audio output", ServerErrorKind::Session)?;
        Ok(Some(ServerActiveStageOutput::ResponseFrame(data)))
    }

    /// Drives the clipboard channel's time-based cleanup.
    ///
    /// See [`CLIPRDR_DRIVE_TIMEOUTS_INTERVAL`]. A cleanup failure is logged and
    /// swallowed: the sweep is best-effort maintenance, and failing it must not
    /// disconnect an otherwise healthy session.
    fn drive_cliprdr_timeouts(&mut self) -> ServerResult<Option<ServerActiveStageOutput>> {
        let Some(cliprdr) = self.stage.get_svc_processor_mut::<CliprdrServer>() else {
            return Ok(None);
        };

        let messages = match cliprdr.drive_timeouts() {
            Ok(messages) => Vec::<SvcMessage>::from(messages),
            Err(error) => {
                warn!(%error, "Clipboard timeout cleanup failed");
                return Ok(None);
            }
        };

        if messages.is_empty() {
            return Ok(None);
        }

        // Unreachable today: locks and pending requests only accumulate through
        // a joined channel, so an unjoined one yields no messages above. Kept as
        // a non-fatal skip because a best-effort sweep must never end the session.
        if self.stage.get_channel_id_by_type::<CliprdrServer>().is_none() {
            warn!("Clipboard channel not joined, dropping timeout cleanup messages");
            return Ok(None);
        }
        let data = self
            .stage
            .process_svc_processor_messages(SvcProcessorMessages::<CliprdrServer>::new(messages))
            .map_err_kind("drive clipboard timeouts", ServerErrorKind::Session)?;

        Ok(Some(ServerActiveStageOutput::ResponseFrame(data)))
    }

    #[cfg(feature = "usb")]
    fn remove_usb_device(&mut self, dvc_id: DynamicChannelId) {
        let Some(device) = self.usb_man.router.remove(&dvc_id) else {
            trace!(dvc_id, "Closed USB device is absent from request router");
            return;
        };

        // Set the terminal state before failing waiters: a woken PendingRequest
        // must not enqueue CANCEL_REQUEST for a removed DVC. The pending map is
        // shared, so dropping the router entry no longer drops it.
        device.mark_closed();
        let pending_requests = device.drain_pending();
        debug!(
            dvc_id,
            pending_requests, "Removed closed USB device from request router"
        );
    }
}

/// What the client asked for in its logon notification; see [`RdpServer::send_logon_notification`].
#[derive(Debug, Clone, Copy)]
struct LogonNotificationRequest {
    client_info_flags: rdp::client_info::ClientInfoFlags,
    long_credentials: bool,
}

/// What one turn of the client loop asks the driver to do: the session's outputs, in order, then the loop's own state.
struct ConnectionIteration {
    outputs: Vec<ServerActiveStageOutput>,
    state: ControlFlow<LoopExit>,
}

impl ConnectionIteration {
    fn outputs(outputs: Vec<ServerActiveStageOutput>) -> Self {
        Self {
            outputs,
            state: ControlFlow::Continue(()),
        }
    }

    fn state(state: ControlFlow<LoopExit>) -> Self {
        Self {
            outputs: Vec::new(),
            state,
        }
    }
}

/// CredSSP is accepted without a Kerberos config, so no KDC request is made
struct NoNetworkClient;

impl ironrdp_async::NetworkClient for NoNetworkClient {
    async fn send(
        &mut self,
        _request: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!("no KDC is configured"))
    }
}

/// Advance a stream that is now past the security upgrade: mark the acceptor
/// accordingly and, under [`RdpServerSecurity::Hybrid`], run the CredSSP
/// exchange.
///
/// Generic over the stream so both [`TransportTls`] modes can call this one
/// definition of the exchange (the two differ only in what the framed stream
/// wraps) — restoring, not introducing, the single-call-site property the
/// pre-existing `finalize_after_upgrade` already had for the same two arms
/// before this refactor split negotiation out of it. The actual reason this
/// exists as its own function is [`negotiate_and_authenticate`]'s: a future
/// caller (a preempting connection negotiating without holding `&mut self`)
/// needs the CredSSP step available from a plain function it can drive
/// itself, not bundled into a `&mut self` method.
async fn complete_security_upgrade<S>(
    security: &RdpServerSecurity,
    framed: &mut TokioFramed<S>,
    acceptor: &mut Acceptor,
    credentials_handler: &mut ServerCredentialsHandler,
) -> ServerResult<()>
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
{
    acceptor.mark_security_upgrade_as_done();

    if let RdpServerSecurity::Hybrid((_, pub_key)) = security {
        // Generic streams don't expose peer address. Use a neutral
        // placeholder; it's unclear whether CredSSP/NTLM actually
        // uses this value in practice.
        let client_name = "rdp-client".to_owned();

        let result = ironrdp_acceptor::accept_credssp_with(
            framed,
            acceptor,
            &mut NoNetworkClient,
            client_name.into(),
            pub_key.clone(),
            None,
            credentials_handler,
        )
        .await;
        with_connection_handler(credentials_handler.auth_observer.as_ref(), |h| {
            let reason = result.as_ref().err().map(ToString::to_string);
            h.on_authenticated(result.is_ok(), reason.as_deref());
        });
        result.map_err_kind("accept_credssp", ServerErrorKind::Connector)?;
    }

    Ok(())
}

/// How long an evicted session gets to send its
/// `ERRINFO_DISCONNECTED_BY_OTHERCONNECTION` and wind down on its own before
/// it is cancelled outright. Short, because the preempting client is already
/// authenticated and waiting and a half-dead peer must not stall the takeover;
/// exceeding it is not an error, it just degrades to an abrupt drop.
const EVICTION_GRACE: Duration = Duration::from_millis(750);

/// How long the server waits for the client to close a connection that an error ended, whether or not the error sent
/// the client a last PDU.
/// The errors that send one happen before the session streams anything, so the client has little left to read.
/// After an error that sent nothing, only a client that stays connected holds the server, and one that has already gone
/// ends the wait at once.
/// A client that never closes the connection holds the server for this long, so the next client waits too, unless it
/// takes the session over, which waits at most [`EVICTION_GRACE`].
const ERROR_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// How long the server waits for the client to close a session that ended without an error.
/// The client may still be decoding frames sent before the reason and the ultimatum, so this matches
/// [`FINAL_FLUSH_TIMEOUT`].
/// A client that never closes the connection holds the server for this long, so the next client waits too, unless it
/// takes the session over, which waits at most [`EVICTION_GRACE`].
const CLOSE_TIMEOUT: Duration = FINAL_FLUSH_TIMEOUT;

/// How long the client loop, at its end, writes what is still queued (a
/// Deactivate All, a disconnect reason, the rest of a frame). A peer that
/// does not read must not hold the loop until TCP gives up. Longer than
/// `EVICTION_GRACE`, because a resize goes on on the same connection.
#[cfg_attr(feature = "__test", visibility::make(pub))]
const FINAL_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a candidate gets to complete negotiation and authentication before
/// it is abandoned.
///
/// This bound is load-bearing, not a tidiness measure: `negotiate_candidate`
/// blocks on socket reads, so without it a peer that completes the TCP
/// handshake and then sends NOTHING parks the probe forever — which holds a
/// pool slot for the rest of the session (the accept arm closes once
/// [`MAX_CONCURRENT_CANDIDATES`] are in flight) and, once the live session
/// ends, hangs the whole accept loop on the handoff await with no way left to
/// observe [`ServerEvent::Quit`]. Generous enough for
/// TLS + CredSSP over a slow link, which is sub-second on a healthy one.
///
/// Up to [`MAX_CONCURRENT_CANDIDATES`] candidates negotiate at once, so a
/// candidate that stalls its handshake holds one slot for this long, not the
/// whole server.
///
/// `tests/server/negotiation_timeout.rs` in `ironrdp-testsuite-core` pins this
/// value; change both together.
const CANDIDATE_NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

/// How many candidates `run()`'s race negotiates at once under
/// [`ConnectionPolicy::Preempt`].
///
/// With a single slot, a peer that cleared [`ConnectionHandler::on_accept`]
/// and then stalled its handshake (silence after the TCP handshake, or a
/// well-formed X.224 Connection Request and then nothing before TLS) kept
/// every other newcomer in the listen backlog for up to
/// [`CANDIDATE_NEGOTIATION_TIMEOUT`]; a handful of silent sockets, reopened as
/// they timed out, kept the server from negotiating anyone, a legitimate
/// client included. The same applied with no session live, since the first
/// newcomer is then the connection being served and the next one the only
/// candidate.
///
/// With a pool, stalling the server takes this many stalled handshakes at
/// once, each paying a TCP handshake and getting through `on_accept`, which is
/// where a per-address limit belongs (a rate limiter, an allowlist). When the
/// pool is full, newcomers wait in the listen backlog until a slot frees.
/// Each slot costs a pending handshake's buffers.
///
/// The pool bounds what one stalled handshake costs; it doesn't stop a peer
/// that keeps eight open from filling it. Limiting that per address is the
/// embedder's job, in `on_accept`. A connection with no peer address never
/// reaches `on_accept`, so an embedder serving such a transport needs its own
/// limit in front of the server.
const MAX_CONCURRENT_CANDIDATES: usize = 8;

/// How long the accept loop will wait, AFTER the live session has ended, for
/// one of the candidates still mid-negotiation to authenticate.
///
/// One budget for the whole pool, not per candidate: the first candidate to
/// authenticate within it is served next, a candidate that fails doesn't end
/// the wait, and every candidate still negotiating when one wins, or when the
/// budget runs out, is dropped (it can reconnect).
///
/// Deliberately short and separate from [`CANDIDATE_NEGOTIATION_TIMEOUT`]:
/// while this wait is in progress the loop is servicing nothing — no accepts,
/// no [`ServerEvent`]s, not even [`ServerEvent::Quit`] — so it is the window in
/// which an unauthenticated peer can make the server look hung; holding the
/// whole listener for a slow candidate is the worse trade.
const CANDIDATE_HANDOFF_GRACE: Duration = Duration::from_millis(750);

/// How long a just-evicted peer is barred from preempting its way back in —
/// see [`RdpServer::recently_evicted`].
const REPREEMPT_COOLDOWN: Duration = Duration::from_secs(5);

/// Absolute cap on that bar, measured from the eviction itself.
///
/// [`refuse_reconnect_from_evicted`] re-arms its window on every refused
/// attempt, which is what stops an auto-reconnect storm from winning the
/// session back. Left uncapped that also permanently locks out the feature's
/// own headline case — a client whose link dropped, whose stale session is
/// still live, and which is auto-reconnecting to reclaim it. Past this cap the
/// bar lifts even under a continuing storm; by then the evicted peer has had
/// its `ERRINFO_DISCONNECTED_BY_OTHERCONNECTION` (the real fix for the loop),
/// and this heuristic has served its purpose as a backstop.
const REPREEMPT_MAX_LOCKOUT: Duration = Duration::from_secs(30);

/// Does this security mode authenticate the CLIENT before a candidate reaches
/// the point where it could evict the live session?
///
/// Only [`RdpServerSecurity::Hybrid`] does: CredSSP/NLA runs inside
/// [`negotiate_candidate`]. A `Tls` handshake authenticates the *server* to the
/// client, not the reverse, and any peer that can reach the port completes one;
/// `None` authenticates nothing. Under those two, preemption's bar is therefore
/// NOT authentication — see the security section on
/// [`ConnectionPolicy::Preempt`], and the startup warning in
/// [`RdpServer::run`].
fn authenticates_before_eviction(security: &RdpServerSecurity) -> bool {
    matches!(security, RdpServerSecurity::Hybrid(_))
}

/// A peer barred from preempting straight back after being evicted, and when
/// that bar started — see [`refuse_reconnect_from_evicted`].
#[derive(Debug, Clone, Copy)]
struct EvictedPeer {
    ip: IpAddr,
    /// When the eviction happened; bounds the lockout via [`REPREEMPT_MAX_LOCKOUT`].
    evicted_at: Instant,
    /// Most recent refused attempt; re-armed to throttle a reconnect storm.
    last_try: Instant,
}

/// Should this candidate be refused because it is the peer that was just
/// evicted, bouncing straight back to retake the session?
///
/// Each refused attempt RE-ARMS the window, so a client auto-reconnecting on a
/// ~1 s cadence keeps resetting its own cooldown and cannot immediately win the
/// session back, while a human who closes the client and reconnects — a gap
/// beyond `cooldown` — still can.
///
/// The re-arm is bounded by `max_lockout` from the eviction, so a peer that
/// keeps retrying is eventually let back in rather than barred forever. Without
/// that cap this locks out exactly the case the feature exists for: a client
/// whose network dropped, auto-reconnecting to reclaim its own stale session.
///
/// Keyed on source IP, because the source port changes on every reconnect. The
/// cost is that two clients behind one NAT briefly share a bar; the cap bounds
/// how long that lasts.
fn refuse_reconnect_from_evicted(
    recently_evicted: &mut Option<EvictedPeer>,
    peer: IpAddr,
    now: Instant,
    cooldown: Duration,
    max_lockout: Duration,
) -> bool {
    match recently_evicted {
        Some(evicted) if evicted.ip == peer => {
            let within_cooldown = now.duration_since(evicted.last_try) < cooldown;
            let within_cap = now.duration_since(evicted.evicted_at) < max_lockout;
            let refuse = within_cooldown && within_cap;
            if refuse {
                evicted.last_try = now;
            }
            refuse
        }
        _ => false,
    }
}

/// A cheap, cloned snapshot of everything a preempting candidate needs to
/// negotiate, so it can do so WITHOUT `&mut self` and therefore concurrently
/// with the live connection's borrow. Built per race via
/// [`RdpServer::negotiation_context`].
///
/// Deliberately does NOT carry the channel factories: a candidate builds no
/// backends, because it may never be served (see the note in
/// [`negotiate_candidate`]). Only the winner does, in
/// [`RdpServer::serve_negotiated`], from `self`.
struct NegotiationContext {
    opts: RdpServerOptions,
    creds: Option<Vec<Credentials>>,
    credssp_backend: CredsspBackend,
    display: Arc<Mutex<Box<dyn RdpServerDisplay>>>,
    credential_validator: Option<Arc<dyn CredentialValidator>>,
    requires_authenticated_credentials: bool,
    /// Told the candidate's CredSSP outcome, see [`ConnectionHandler::on_authenticated`].
    connection_handler: Option<SharedConnectionHandler>,
    /// Whether a graphics pipeline factory is configured, so the RDP Negotiation Response advertises the pipeline.
    #[cfg(feature = "egfx")]
    offers_graphics_pipeline: bool,
}

/// Negotiate and authenticate a candidate connection against a cloned `ctx`,
/// touching no `&mut self` — which is what lets this run inside
/// [`RdpServer::run`]'s preemption race, concurrently with the live
/// connection.
///
/// Returns `Some` only once the candidate has genuinely earned the session:
/// negotiation completed and, where the security mode provides it,
/// authentication succeeded (see the table on
/// [`ConnectionPolicy::Preempt`]). On any failure — a
/// malformed or non-RDP handshake, TLS rejected, CredSSP rejected — returns
/// `None` and the live session is left completely undisturbed.
async fn negotiate_candidate<S>(
    ctx: &NegotiationContext,
    incoming: IncomingConnection<S>,
) -> Option<AuthenticatedConnection<S>>
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
{
    let IncomingConnection {
        stream,
        tls,
        peer,
        local_addr,
        tag,
    } = incoming;
    let size = ctx.display.lock().await.size().await;
    let mut pending = PendingConnection::new(
        &ctx.opts,
        size,
        ctx.creds.clone(),
        ServerCredentialsHandler {
            validator: ctx.credential_validator.clone(),
            require_authenticated: ctx.requires_authenticated_credentials,
            auth_observer: ctx.connection_handler.clone(),
            ..ServerCredentialsHandler::default()
        },
    );
    refuse_logon_if_asked(&mut pending, ctx.connection_handler.as_ref(), peer);
    pending.acceptor.set_credssp_backend(ctx.credssp_backend);
    #[cfg(feature = "egfx")]
    pending
        .acceptor
        .set_graphics_pipeline_offer(ctx.offers_graphics_pipeline);

    // NOTE: deliberately NO channel attachment here. Building the cliprdr /
    // sound / gfx backends means running user-supplied factories for a peer
    // that has not authenticated yet — a port scan would construct and tear
    // down backends alongside the live session's, and those factories may claim
    // exclusive OS resources (an audio capture device, clipboard ownership).
    // The winner attaches its own channels in `RdpServer::serve_negotiated`,
    // which is still before `accept_finalize` — the acceptor does not consume
    // the static channel set until it processes the MCS Connect Initial, which
    // happens there, not in `accept_begin`.

    match pending.negotiate_and_authenticate(stream, tls).await {
        Ok(Some(mut negotiated)) => {
            debug!(?peer, "candidate authenticated -- eligible to preempt the live session");
            negotiated.local_addr = local_addr;
            Some(AuthenticatedConnection {
                connection: Box::new(negotiated),
                peer,
                tag,
            })
        }
        Ok(None) => {
            debug!(
                ?peer,
                "candidate TLS handshake failed -- not preempting the live session"
            );
            None
        }
        Err(error) => {
            debug!(
                ?peer,
                %error,
                "candidate did not negotiate/authenticate -- not preempting the live session"
            );
            None
        }
    }
}

/// [`negotiate_candidate`] under a hard deadline.
///
/// The negotiation blocks on socket reads from an as-yet-unauthenticated peer,
/// so it MUST NOT be awaited unbounded anywhere in the accept loop: a peer that
/// connects and then says nothing would otherwise stall accepts for the rest of
/// the session and hang the loop outright once the session ended. Timing out is
/// treated exactly like a failed negotiation — the candidate is dropped and the
/// live session is untouched.
async fn negotiate_candidate_bounded<S>(
    ctx: &NegotiationContext,
    incoming: IncomingConnection<S>,
) -> Option<AuthenticatedConnection<S>>
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
{
    let peer = incoming.peer;
    match tokio::time::timeout(CANDIDATE_NEGOTIATION_TIMEOUT, negotiate_candidate(ctx, incoming)).await {
        Ok(candidate) => candidate,
        Err(_) => {
            debug!(
                ?peer,
                timeout = ?CANDIDATE_NEGOTIATION_TIMEOUT,
                "candidate did not finish negotiating in time -- abandoning it, the live session is untouched"
            );
            None
        }
    }
}

impl RdpServer {
    #[expect(
        clippy::too_many_arguments,
        reason = "called via the builder; positional parameters are an internal detail"
    )]
    #[expect(
        clippy::similar_names,
        reason = "rdpei (MS-RDPEI touch/pen) and rdpeai (MS-RDPEAI audio input) are distinct protocols \
                  whose names happen to be textually close; renaming either would be less accurate"
    )]
    pub(crate) fn new(
        opts: RdpServerOptions,
        handler: Box<dyn RdpServerInputHandler>,
        display: Box<dyn RdpServerDisplay>,
        static_channel_factories: Vec<Box<dyn StaticChannelFactory>>,
        dynamic_channel_factories: Vec<Box<dyn DynamicChannelFactory>>,
        mut sound_factory: Option<Box<dyn SoundServerFactory>>,
        mut cliprdr_factory: Option<Box<dyn CliprdrServerFactory>>,
        mut rdpei_factory: Option<Box<dyn RdpeiServerFactory>>,
        mut rdpdr_factory: Option<Box<dyn RdpdrServerFactory>>,
        mut rdpeai_factory: Option<Box<dyn RdpeaiServerFactory>>,
        connection_handler: Option<Box<dyn ConnectionHandler>>,
        #[cfg(feature = "egfx")] mut gfx_factory: Option<Box<dyn GfxServerFactory>>,
        #[cfg(feature = "usb")] usb_factory: Option<Box<dyn DeviceFactory>>,
    ) -> Self {
        let (ev_sender, ev_receiver) = ServerEvent::create_channel();
        if let Some(cliprdr) = cliprdr_factory.as_mut() {
            cliprdr.set_sender(ev_sender.clone());
        }
        if let Some(snd) = sound_factory.as_mut() {
            snd.set_sender(ev_sender.clone());
        }
        if let Some(rdpei) = rdpei_factory.as_mut() {
            rdpei.set_sender(ev_sender.clone());
        }
        if let Some(rdpdr) = rdpdr_factory.as_mut() {
            rdpdr.set_sender(ev_sender.clone());
        }
        if let Some(rdpeai) = rdpeai_factory.as_mut() {
            rdpeai.set_sender(ev_sender.clone());
        }
        #[cfg(feature = "egfx")]
        if let Some(gfx) = gfx_factory.as_mut() {
            gfx.set_sender(ev_sender.clone());
        }
        let bound_handler = Arc::new(StdMutex::new(None));
        let bound_display = Arc::new(StdMutex::new(BoundDisplayState::default()));

        Self {
            pending_session_server_id: Arc::new(()),
            opts,
            handler: Arc::new(Mutex::new(Box::new(BoundInputSlot::new(
                handler,
                Arc::clone(&bound_handler),
            )))),
            display: Arc::new(Mutex::new(Box::new(BoundDisplaySlot::new(
                display,
                Arc::clone(&bound_display),
            )))),
            bound_handler,
            bound_display,
            static_channel_factories,
            dynamic_channel_factories,
            sound_factory,
            cliprdr_factory,
            rdpei_factory,
            rdpdr_factory,
            rdpeai_factory,
            echo_handle: EchoServerHandle::new(ev_sender.clone()),
            #[cfg(feature = "egfx")]
            gfx_factory,
            #[cfg(feature = "usb")]
            usb_factory,
            handle: RdpServerHandle {
                sender: ev_sender.clone(),
            },
            ev_sender,
            ev_receiver: Arc::new(Mutex::new(ev_receiver)),
            staged_events: Vec::new(),
            shutdown_requested: false,
            creds: None,
            credssp_backend: CredsspBackend::default(),
            credential_validator: None,
            connection_binder: None,
            pending_authenticated_credentials: Arc::new(StdMutex::new(None)),
            local_addr: None,
            connection_local_addr: None,
            error_close_timeout: ERROR_CLOSE_TIMEOUT,
            close_timeout: CLOSE_TIMEOUT,
            connection_peer_addr: None,
            autodetect_enabled: false,
            heartbeat: None,
            redraw_interval: None,
            connection_handler: connection_handler.map(|h| Rc::new(RefCell::new(h))),
            recently_evicted: None,
            auto_reconnect_cookie: None,
            previous_auto_reconnect_cookie: None,
            auto_reconnect_sent: false,
            auto_reconnect_on_request: false,
            logon_notification_on_request: false,
            #[cfg(feature = "egfx")]
            egfx_core_frame_ack_limit: false,
        }
    }

    pub fn builder() -> builder::RdpServerBuilder<builder::WantsAddr> {
        builder::RdpServerBuilder::new()
    }

    /// Set or clear the credential validator for accepted client credentials.
    ///
    /// When set, credentials surfaced by the acceptor are validated through
    /// this callback before the session is established. This includes
    /// `SecureSettingsExchange` (`ClientInfoPdu`) credentials and, when
    /// available, CredSSP/Hybrid delegated credentials. If the validator returns
    /// [`CredentialDecision::Reject`] (or a [`CredentialValidationError`]),
    /// the connection is rejected. Passing `None` clears any previously
    /// configured validator.
    ///
    /// A valid Server Auto-Reconnect Cookie bypasses this validator. Applications
    /// that must validate every connection should leave automatic reconnection
    /// disabled.
    ///
    /// Most callers should configure the validator at construction time via
    /// the builder's `with_credential_validator` method
    /// ([`RdpServer::builder`]); this setter exists for dynamic
    /// post-construction reconfiguration.
    pub fn set_credential_validator(&mut self, validator: Option<Arc<dyn CredentialValidator>>) {
        self.credential_validator = validator;
    }

    /// Set or clear the Server Auto-Reconnect Cookie (MS-RDPBCGR 2.2.4.2
    /// `ARC_SC_PRIVATE_PACKET`) handed to the client during logon.
    ///
    /// When set to `Some`, the server sends a Save Session Info PDU carrying the
    /// cookie right after activation. It verifies the returned
    /// `ARC_CS_PRIVATE_PACKET` using the HMAC-MD5 verifier required by
    /// MS-RDPBCGR 5.5, replaces the random after every accepted connection, and
    /// sends an update every hour. Automatic reconnection requires TLS or Hybrid
    /// security, which provides the all-zero client random required for Enhanced
    /// RDP Security. The [`ServerAutoReconnect`] `logon_id` identifies the
    /// session; the server generates replacement randoms with a CSPRNG.
    ///
    /// A server with a connection binder (see [`Self::set_connection_binder`]) sends no cookie, because it refuses
    /// every auto-reconnect attempt, and a cookie set while a binder is set logs a warning saying so.
    ///
    /// With [`Self::set_auto_reconnect_on_request`] the cookie is sent only on
    /// request, and the server regenerates it when the embedder vouches for a
    /// connection instead of after every accepted connection.
    ///
    /// Pass `None` (the default) to send no cookie.
    ///
    /// Most callers should configure this at construction time via the builder
    /// ([`RdpServer::builder`])'s `with_auto_reconnect_cookie`. To replace a
    /// cookie while [`Self::run`] owns the server, use
    /// [`Self::auto_reconnect_cookie_handle`].
    ///
    /// [`ServerAutoReconnect`]: ironrdp_pdu::rdp::session_info::ServerAutoReconnect
    pub fn set_auto_reconnect_cookie(&mut self, cookie: Option<rdp::session_info::ServerAutoReconnect>) {
        if cookie.is_some() && self.connection_binder.is_some() {
            warn!("Auto-reconnect cookie not sent, because a server with a connection binder refuses auto-reconnect");
        }
        self.auto_reconnect_cookie = cookie;
        self.previous_auto_reconnect_cookie = None;
        self.auto_reconnect_sent = false;
    }

    /// Send a cookie only to a connection the embedder vouches for, by
    /// sending [`ServerEvent::SetAutoReconnectCookie`] (through
    /// [`Self::auto_reconnect_cookie_handle`]) once it has authenticated the
    /// user itself, or to a client that returned with a verified cookie.
    ///
    /// For embedders that accept a connection before the user has proved
    /// anything, for instance to draw their own logon screen after a
    /// credential validator hands off: by default the cookie goes to every
    /// connection at activation, and such a connection could present it on
    /// reconnecting and skip that screen.
    ///
    /// The regeneration on connect that MS-RDPBCGR 5.5 describes then happens
    /// when the embedder vouches for a connection: the cookie it sends replaces
    /// the current one and the previous one stops working at once, and a client
    /// that returns with a verified cookie is given a new one. A connection that
    /// is never vouched for changes nothing, so it can neither receive a cookie
    /// nor invalidate the one a legitimate user holds. An embedder that
    /// authenticates a different user must therefore vouch for that connection,
    /// or the previous user's cookie stays valid.
    ///
    /// A vouch belongs to the connection that was current when it was sent. If
    /// that connection is replaced before the server reads the vouch, the vouch
    /// is dropped and the replacement gets no cookie until the embedder vouches
    /// for it.
    ///
    /// A server with a connection binder (see [`Self::set_connection_binder`]) sends no cookie and refuses every
    /// auto-reconnect attempt, because a reconnect can't restore a credential-bound connection safely, so this option
    /// has no effect there.
    pub fn set_auto_reconnect_on_request(&mut self, on_request: bool) {
        self.auto_reconnect_on_request = on_request;
    }

    /// Tell a client that its user has logged on only when the embedder says so, by sending
    /// [`ServerEvent::LogonCompleted`] (through [`RdpServerHandle::logon_completed`]), instead of at activation.
    ///
    /// For embedders that activate a connection before the user has logged on, for instance to draw their own
    /// logon screen: a client such as the Microsoft RDP client reports a completed logon once it gets the
    /// notification, which [MS-RDPBCGR 3.3.5.10.1] sends after the user has logged on.
    ///
    /// Each connection gets at most one notification, and none on a Deactivation-Reactivation Sequence.
    /// Like a vouch for the auto-reconnect cookie (see [`Self::set_auto_reconnect_on_request`]), the signal
    /// belongs to the connection that was current when it was sent: if that connection is replaced before the
    /// server reads it, it is dropped and the replacement is not notified until the embedder signals again.
    /// The signal carries no connection identity: it is dropped by draining the queue at the connection boundary,
    /// before serving the next connection, so a producer must stop signalling for a connection before the next one
    /// starts, or its late signal counts for the next connection.
    ///
    /// [MS-RDPBCGR 3.3.5.10.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/3061e2df-ae7c-41fe-8743-650a9cb70365
    pub fn set_logon_notification_on_request(&mut self, on_request: bool) {
        self.logon_notification_on_request = on_request;
    }

    /// Choose whether the client's `maxUnacknowledgedFrameCount` caps the EGFX
    /// frame window. Off by default.
    ///
    /// The value comes from the [2.2.1.3] Frame Acknowledge Capability Set
    /// (TS_FRAME_ACKNOWLEDGE_CAPABILITYSET), which is defined for surface-command
    /// frames acknowledged with TS_FRAME_ACKNOWLEDGE_PDU. EGFX acknowledges its
    /// frames with its own [2.2.2.13] RDPGFX_FRAME_ACKNOWLEDGE_PDU, and Windows 10
    /// mstsc sends 1, which would allow one EGFX frame per round trip. When on,
    /// the value caps [`GraphicsPipelineServer::set_max_frames_in_flight`] for
    /// each capability exchange, including reactivation.
    ///
    /// [2.2.1.3]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdprfx/e4d498fd-822b-408d-b8b3-1c216f21265b
    /// [2.2.2.13]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegfx/0241e258-77ef-4a58-b426-5039ed6296ce
    /// [`GraphicsPipelineServer::set_max_frames_in_flight`]: ironrdp_egfx::server::GraphicsPipelineServer::set_max_frames_in_flight
    #[cfg(feature = "egfx")]
    pub fn set_egfx_core_frame_ack_limit(&mut self, enabled: bool) {
        self.egfx_core_frame_ack_limit = enabled;
    }

    /// Returns a handle for replacing the cookie while [`Self::run`] owns this
    /// server.
    pub fn auto_reconnect_cookie_handle(&self) -> AutoReconnectCookieHandle {
        AutoReconnectCookieHandle {
            sender: self.ev_sender.clone(),
        }
    }

    /// Returns a handle for gracefully disconnecting the active client with a
    /// `ServerSetErrorInfo` PDU while [`Self::run`] owns this server.
    pub fn error_info_disconnect_handle(&self) -> ErrorInfoDisconnectHandle {
        ErrorInfoDisconnectHandle {
            sender: self.ev_sender.clone(),
        }
    }

    /// Returns a handle for redirecting the active client to another server while [`Self::run`] owns this server.
    pub fn server_redirection_handle(&self) -> ServerRedirectionHandle {
        ServerRedirectionHandle {
            sender: self.ev_sender.clone(),
        }
    }

    fn supports_auto_reconnect(&self) -> bool {
        // A server with a connection binder refuses every auto-reconnect attempt in `begin_activation`, because the
        // acceptor doesn't bind one, so it issues no cookie either.
        // A client that presented a cookie would be refused without being told why if it doesn't advertise error-info
        // support (MS-RDPBCGR 3.3.5.7.1), and would reconnect again at once.
        // Without a cookie its reconnect is an ordinary logon that the binder binds.
        self.connection_binder.is_none()
            && matches!(
                &self.opts.security,
                RdpServerSecurity::Tls(_) | RdpServerSecurity::TlsPerClient(_) | RdpServerSecurity::Hybrid(_)
            )
    }

    /// Whether the acceptor takes a client's auto-reconnect packet as an attempt: when a cookie can match it, or with a
    /// connection binder, which refuses every attempt and tells the client to stop.
    /// Otherwise the acceptor ignores the packet and checks the Client Info credentials, which [MS-RDPBCGR 3.3.5.3.11]
    /// Processing Client Info PDU says to use when logon with the cookie fails.
    /// A held cookie also defers the check for a packet it can never match, such as one from before an eviction
    /// replaced the cookie: the credentials are then checked at activation, after the client's Confirm Active and
    /// before the session starts.
    ///
    /// [MS-RDPBCGR 3.3.5.3.11]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/ef9db6a5-36f4-4613-84b3-97501679d210
    fn takes_auto_reconnect_attempts(&self) -> bool {
        self.connection_binder.is_some()
            || (self.supports_auto_reconnect()
                && (self.auto_reconnect_cookie.is_some() || self.previous_auto_reconnect_cookie.is_some()))
    }

    fn verify_auto_reconnect_cookie(&self, reconnect: &rdp::client_info::ClientAutoReconnect) -> bool {
        if !self.supports_auto_reconnect() {
            return false;
        }

        [&self.auto_reconnect_cookie, &self.previous_auto_reconnect_cookie]
            .into_iter()
            .flatten()
            .any(|cookie| reconnect.verify(cookie))
    }

    fn generate_auto_reconnect_cookie(logon_id: u32) -> rdp::session_info::ServerAutoReconnect {
        let mut random_bits = [0; 16];
        rand::rng().fill_bytes(&mut random_bits);

        rdp::session_info::ServerAutoReconnect { logon_id, random_bits }
    }

    fn next_auto_reconnect_cookie(&self) -> Option<rdp::session_info::ServerAutoReconnect> {
        if !self.supports_auto_reconnect() {
            return None;
        }

        let cookie = self.auto_reconnect_cookie.as_ref()?;

        if self.auto_reconnect_sent {
            Some(Self::generate_auto_reconnect_cookie(cookie.logon_id))
        } else {
            Some(cookie.clone())
        }
    }

    fn commit_auto_reconnect_rotation(&mut self, cookie: rdp::session_info::ServerAutoReconnect) {
        if self.auto_reconnect_sent {
            self.previous_auto_reconnect_cookie = self.auto_reconnect_cookie.replace(cookie);
        } else {
            self.auto_reconnect_cookie = Some(cookie);
        }
        self.auto_reconnect_sent = true;
    }

    /// (vendored, divergence 23) Invalidate whatever ARC cookie belongs to
    /// the session that is about to be EVICTED, without disabling
    /// auto-reconnect for the server going forward.
    ///
    /// MS-RDPBCGR 5.5 requires a session's auto-reconnect cookie to be
    /// invalidated once a different client's session begins. This crate
    /// already demotes the outgoing cookie into `previous_auto_reconnect_
    /// cookie` on every normal rotation (`commit_auto_reconnect_rotation`) --
    /// a network-timing tolerance for the common case of a lost Save Session
    /// Info PDU -- which means an EVICTED peer's cookie stays valid for one
    /// more rotation. Since `verify_auto_reconnect_cookie` accepts either
    /// slot, and a client presenting a valid ARC cookie skips
    /// `credential_validator` (see `begin_activation`), an evicted peer could
    /// silently resume without a real re-authorization check -- and, because
    /// re-authenticating via ARC needs no user interaction, do so reliably
    /// the moment `REPREEMPT_MAX_LOCKOUT` lifts.
    ///
    /// Rotates to a FRESH cookie under the SAME `logon_id` (so the server
    /// keeps issuing cookies to whoever connects next -- a normal rotation
    /// does the same) but with new random bits, which is what actually
    /// invalidates the old one: `ClientAutoReconnect::verify` HMACs against
    /// `random_bits`, not `logon_id` alone. `previous_auto_reconnect_cookie`
    /// is discarded outright here rather than demoted into, since the whole
    /// point is that the evicted party's cookie must not remain valid even
    /// for one more attempt.
    ///
    /// MUST NOT set `auto_reconnect_cookie` to `None`:
    /// `next_auto_reconnect_cookie` treats `None` as "auto-reconnect is not
    /// configured" and stops issuing cookies to EVERY future connection, not
    /// just this one -- silently disabling the feature server-wide for the
    /// rest of the process (see `next_auto_reconnect_cookie`'s early
    /// `self.auto_reconnect_cookie.as_ref()?`). No-op if auto-reconnect isn't
    /// configured at all.
    fn invalidate_auto_reconnect_cookie_on_eviction(&mut self) {
        if let Some(current) = self.auto_reconnect_cookie.as_ref() {
            self.auto_reconnect_cookie = Some(Self::generate_auto_reconnect_cookie(current.logon_id));
        }
        self.previous_auto_reconnect_cookie = None;
    }
    async fn send_auto_reconnect_cookie(
        stage: &ServerActiveStage,
        cookie: rdp::session_info::ServerAutoReconnect,
        writer: &mut impl FramedWrite,
    ) -> ServerResult<()> {
        let pdu = rdp::headers::ShareDataPdu::SaveSessionInfo(rdp::session_info::SaveSessionInfoPdu {
            info_type: rdp::session_info::InfoType::LogonExtended,
            info_data: rdp::session_info::InfoData::LogonExtended(rdp::session_info::LogonInfoExtended {
                present_fields_flags: rdp::session_info::LogonExFlags::AUTO_RECONNECT_COOKIE,
                auto_reconnect: Some(cookie),
                errors_info: None,
            }),
        });
        let data = stage
            .encode_share_data(pdu)
            .map_err_kind("encode the auto-reconnect cookie", ServerErrorKind::Session)?;
        writer
            .write_all(&data)
            .await
            .map_err(|e| ServerError::io("send auto-reconnect cookie", e))?;
        debug!("Sent Server Auto-Reconnect Cookie (Save Session Info PDU)");

        Ok(())
    }

    /// Tells the client that the user has logged on, as [MS-RDPBCGR 3.3.5.10.1] "Sending Save Session Info PDU"
    /// asks after every logon.
    ///
    /// A client that set INFO_LOGONNOTIFY gets the logged-on user and domain, in the long form when it supports
    /// long credentials.
    /// Any other client gets a plain notification, as does one whose user this server does not know or whose user
    /// or domain does not fit the fixed fields of the logon information, rather than a truncated name or a failed
    /// connection.
    /// The session ID it reports is the logon ID of the auto-reconnect cookie, so both name the same session, or 0
    /// when the server holds no cookie.
    ///
    /// Each connection is sent one notification, after its first activation or, on request, once the embedder
    /// signals the logon; a Deactivation-Reactivation Sequence does not log the user on again.
    ///
    /// [MS-RDPBCGR 3.3.5.10.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/3061e2df-ae7c-41fe-8743-650a9cb70365
    async fn send_logon_notification(
        &self,
        stage: &ServerActiveStage,
        writer: &mut impl FramedWrite,
        request: LogonNotificationRequest,
    ) -> ServerResult<()> {
        let LogonNotificationRequest {
            client_info_flags,
            long_credentials,
        } = request;
        use rdp::session_info::{InfoData, InfoType, LogonInfo, LogonInfoVersion1, LogonInfoVersion2};

        let encode = |info_type, info_data| {
            let pdu = rdp::headers::ShareDataPdu::SaveSessionInfo(rdp::session_info::SaveSessionInfoPdu {
                info_type,
                info_data,
            });
            stage
                .encode_share_data(pdu)
                .map_err_kind("encode the logon notification", ServerErrorKind::Session)
        };

        let logon_info = if client_info_flags.contains(rdp::client_info::ClientInfoFlags::LOGON_NOTIFY) {
            self.pending_authenticated_credentials
                .lock()
                .expect("authenticated credentials lock poisoned")
                .as_ref()
                .map(|credentials| LogonInfo {
                    session_id: self.auto_reconnect_cookie.as_ref().map_or(0, |cookie| cookie.logon_id),
                    user_name: credentials.username.clone().into(),
                    domain_name: credentials.domain.clone().unwrap_or_default().into(),
                })
        } else {
            None
        };

        let logon = logon_info.map(|logon_info| {
            if long_credentials {
                // UNTESTED: the Size field ironrdp-pdu writes here is 18, as in the MS-RDPBCGR 4.3.1 example and what
                // Windows Server sends (see FreeRDP's libfreerdp/core/info.c), not the 576 the 2.2.10.1.1.2 layout
                // implies; the Microsoft RDP client accepts it. When changing the encoder, check that a client
                // that set LONG_CREDENTIALS_SUPPORTED still reports the logon.
                (
                    InfoType::LogonLong,
                    InfoData::LogonInfoV2(LogonInfoVersion2 { logon_info }),
                )
            } else {
                (InfoType::Logon, InfoData::LogonInfoV1(LogonInfoVersion1 { logon_info }))
            }
        });
        let plain = || encode(InfoType::PlainNotify, InfoData::PlainNotify).map(|data| (InfoType::PlainNotify, data));
        let (info_type, data) = match logon.map(|(info_type, info_data)| (info_type, encode(info_type, info_data))) {
            Some((info_type, Ok(data))) => (info_type, data),
            Some((_, Err(error))) => {
                debug!(%error, "Logon information does not fit, sending a plain logon notification");
                plain()?
            }
            None => plain()?,
        };

        writer
            .write_all(&data)
            .await
            .map_err(|e| ServerError::io("send logon notification", e))?;
        debug!(?info_type, "Sent logon notification (Save Session Info PDU)");

        Ok(())
    }

    async fn send_next_auto_reconnect_cookie(
        &mut self,
        conn: &mut ConnectionDriver,
        writer: &mut impl FramedWrite,
    ) -> ServerResult<()> {
        let Some(cookie) = self.next_auto_reconnect_cookie() else {
            return Ok(());
        };

        Self::send_auto_reconnect_cookie(&conn.stage, cookie.clone(), writer).await?;
        self.commit_auto_reconnect_rotation(cookie);
        conn.auto_reconnect_issued = true;

        Ok(())
    }

    async fn rotate_auto_reconnect_cookie(
        &mut self,
        conn: &mut ConnectionDriver,
        writer: &mut impl FramedWrite,
    ) -> ServerResult<()> {
        // On request, the hourly update goes only to a connection that was issued a cookie.
        let may_rotate = !self.auto_reconnect_on_request || conn.auto_reconnect_issued;
        if !self.supports_auto_reconnect() || !may_rotate {
            return Ok(());
        }

        let Some(cookie) = self.auto_reconnect_cookie.as_ref() else {
            return Ok(());
        };
        let cookie = Self::generate_auto_reconnect_cookie(cookie.logon_id);

        Self::send_auto_reconnect_cookie(&conn.stage, cookie.clone(), writer).await?;
        self.commit_auto_reconnect_rotation(cookie);

        Ok(())
    }

    async fn update_auto_reconnect_cookie(
        &mut self,
        conn: &mut ConnectionDriver,
        cookie: Option<rdp::session_info::ServerAutoReconnect>,
        writer: &mut impl FramedWrite,
    ) -> ServerResult<()> {
        let Some(cookie) = cookie else {
            self.set_auto_reconnect_cookie(None);
            return Ok(());
        };

        if !self.supports_auto_reconnect() {
            self.set_auto_reconnect_cookie(Some(cookie));
            return Ok(());
        }

        Self::send_auto_reconnect_cookie(&conn.stage, cookie.clone(), writer).await?;
        self.auto_reconnect_cookie = Some(cookie);
        self.previous_auto_reconnect_cookie = None;
        conn.auto_reconnect_issued = true;
        self.auto_reconnect_sent = true;

        Ok(())
    }

    /// Set or clear a post-auth connection binder.
    ///
    /// When set, the binder is called only when authenticated credentials are
    /// available. The returned display/input handlers replace the server
    /// defaults for the accepted connection.
    ///
    /// A client can't auto-reconnect to a bound connection, so with a binder the server sends no auto-reconnect cookie
    /// and refuses a client that presents one.
    pub fn set_connection_binder(&mut self, binder: Option<Arc<dyn ConnectionBinder>>) {
        self.connection_binder = binder;
    }

    fn install_bound_connection(&mut self, bound: BoundConnection) {
        let mut display = self.bound_display.lock().expect("bound display lock poisoned");
        display.clear();
        display.display = Some(bound.display);
        *self.bound_handler.lock().expect("bound input lock poisoned") = Some(bound.input);
    }

    fn clear_bound_connection(&mut self) {
        self.bound_display.lock().expect("bound display lock poisoned").clear();
        self.bound_handler.lock().expect("bound input lock poisoned").take();
        self.pending_authenticated_credentials
            .lock()
            .expect("authenticated credentials lock poisoned")
            .take();
    }

    /// Returns the raw event sender for requests not exposed by [`Self::handle`].
    ///
    /// Prefer the typed handle for quit, credential updates, and listener-address queries.
    pub fn event_sender(&self) -> &mpsc::UnboundedSender<ServerEvent> {
        &self.ev_sender
    }

    /// Returns a runtime handle that can be cloned before running the server.
    ///
    /// Prefer this typed interface for its supported requests; [`Self::event_sender`] exposes the
    /// same queue for other [`ServerEvent`] variants.
    ///
    /// ```no_run
    /// # async fn example(mut server: ironrdp_server::RdpServer) -> ironrdp_server::ServerResult<()> {
    /// let handle = server.handle().clone();
    /// let control = async {
    ///     let _addr = handle.local_addr().await?;
    ///     handle.set_credentials(ironrdp_server::Credentials {
    ///         username: "alice".to_owned(),
    ///         password: "password".to_owned(),
    ///         domain: None,
    ///     })?;
    ///     handle.quit("shutdown requested")
    /// };
    /// tokio::try_join!(server.run(), control)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn handle(&self) -> &RdpServerHandle {
        &self.handle
    }

    /// Returns the shared ECHO server handle for runtime probe requests and RTT measurements.
    pub fn echo_handle(&self) -> &EchoServerHandle {
        &self.echo_handle
    }

    /// Enable protocol-level auto-detect ([MS-RDPBCGR 2.2.14]).
    ///
    /// Auto-detect uses lightweight Share Data PDUs on the IO channel,
    /// separate from the ECHO DVC. It supports bandwidth measurement
    /// in addition to RTT and works even when DVC is unavailable.
    ///
    /// Send probes via [`ServerEvent::AutoDetectRttRequest`]. The display
    /// backend reads the results through [`DisplayContext::autodetect`]. Each connection measures its own network
    /// path, starting from scratch.
    pub fn enable_autodetect(&mut self) {
        self.autodetect_enabled = true;
    }

    /// Enable periodic Server Heartbeat PDUs (MS-RDPBCGR 2.2.16.1).
    ///
    /// Heartbeats ride the MCS message channel, so they are only emitted
    /// when the client requested one AND advertised
    /// `RNS_UD_CS_SUPPORT_HEARTBEAT_PDU` in its early capability flags, and,
    /// per the spec's idle-only SHOULD, only when no other PDU went out
    /// during the previous heartbeat interval.
    pub fn enable_heartbeat(&mut self, config: HeartbeatConfig) {
        self.heartbeat = Some(config);
    }

    /// Spaces the redraws a client asks for by at least `interval`, such as [`DEFAULT_REDRAW_INTERVAL`].
    ///
    /// A client asks for a redraw with a Refresh Rect PDU ([MS-RDPBCGR] 2.2.11.2.1 Refresh Rect PDU Data) or a Suppress
    /// Output PDU ([MS-RDPBCGR] 2.2.11.3.1 Suppress Output PDU Data) that resumes display updates.
    /// Each one has its area encoded and sent again: by the server from the desktop it keeps on a bitmap connection, or
    /// by the display through [`RdpServerDisplay::request_redraw`] otherwise, such as while the graphics pipeline has a
    /// surface.
    /// A client sending requests as fast as it reads the answers would keep either one encoding the desktop.
    /// A request within the interval of the last redraw waits for its end, joined with the others into the rectangle
    /// that bounds them; see [`TimerConfig::redraw_interval`].
    /// Without this call, each request is answered at once.
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
    /// [`TimerConfig::redraw_interval`]: ironrdp_server_session::TimerConfig::redraw_interval
    pub fn enable_redraw_pacing(&mut self, interval: Duration) {
        self.redraw_interval = Some(interval);
    }

    /// Builds this connection's channel backends into `acceptor` and returns the
    /// handles those backends share with the display backend.
    async fn attach_channels(&self, acceptor: &mut Acceptor) -> DisplayContext {
        if let Some(max_message_size) = self.opts.max_static_channel_message_size {
            acceptor.set_max_static_message_size(max_message_size);
        }
        let autodetect_handles = AutoDetectHandles::default();

        if let Some(cliprdr_factory) = self.cliprdr_factory.as_deref() {
            let backend = cliprdr_factory.build_cliprdr_backend();

            let cliprdr = CliprdrServer::new(backend);

            acceptor.attach_static_channel(cliprdr);
        }

        let mut rdpsnd_dvc = None;
        if let Some(factory) = self.sound_factory.as_deref() {
            let backend = factory.build_backend();

            if factory.transport() == RdpsndTransport::Dynamic {
                let (rdpsnd, dvc) = RdpsndServer::new_dynamic(backend);
                acceptor.attach_static_channel(rdpsnd);
                rdpsnd_dvc = Some(dvc);
            } else {
                acceptor.attach_static_channel(RdpsndServer::new(backend));
            }
        }

        if let Some(factory) = self.rdpdr_factory.as_deref() {
            let backend = factory.build_backend();

            acceptor.attach_static_channel(RdpdrServer::new(backend));
        }

        let dvc = dvc::DrdynvcServer::new().with_dynamic_channel(AInputHandler::new());
        let dvc = match rdpsnd_dvc {
            Some(rdpsnd_dvc) => dvc.with_dynamic_channel(rdpsnd_dvc),
            None => dvc,
        };

        // `monitor_count` is only asked when the channel is offered, since its
        // contract is tied to the channel opening. Both queries share one guard,
        // so no other task can interleave between them.
        let display_control_monitors = {
            let mut display = self.display.lock().await;
            if display.offers_display_control().await {
                Some(display.monitor_count().await)
            } else {
                None
            }
        };
        let dvc = if let Some(monitor_count) = display_control_monitors {
            dvc.with_dynamic_channel(DisplayControlServer::new(display_control_capabilities(monitor_count)))
        } else {
            dvc
        };

        let dvc = {
            let echo_handle = self.echo_handle.clone();
            dvc.with_dynamic_channel(EchoDvcBridge::new(echo_handle))
        };

        let dvc = if let Some(factory) = self.rdpei_factory.as_deref() {
            dvc.with_dynamic_channel(factory.build_server())
        } else {
            dvc
        };

        let dvc = if let Some(factory) = self.rdpeai_factory.as_deref() {
            let backend = factory.build_backend();
            dvc.with_dynamic_channel(RdpeaiServer::new(backend))
        } else {
            dvc
        };

        #[cfg(feature = "egfx")]
        let (dvc, gfx_handle) = {
            let mut dvc = dvc;
            let mut gfx_handle = None;
            if let Some(gfx_factory) = self.gfx_factory.as_deref() {
                let gfx_context = GfxContext {
                    autodetect: autodetect_handles.clone(),
                };
                let (processor, handle) = crate::gfx::build_server_and_handle(gfx_factory, gfx_context);
                gfx_handle = Some(handle);
                dvc = dvc.with_dynamic_channel(processor);
            }
            (dvc, gfx_handle)
        };

        #[cfg(feature = "usb")]
        let dvc = {
            let mut dvc = dvc;
            if self.usb_factory.is_some() {
                dvc = dvc.with_dynamic_channel(UrbdrcControlServer::new(Box::new(UsbControlHandle::new(
                    self.ev_sender.clone(),
                ))));
            }
            dvc
        };

        let dvc = self
            .dynamic_channel_factories
            .iter()
            .fold(dvc, |channels, factory| factory.attach(channels));
        let dvc = match self.opts.max_dynamic_channel_message_size {
            Some(max_message_size) => dvc.with_max_message_size(max_message_size),
            None => dvc,
        };
        acceptor.attach_static_channel(dvc);

        for factory in &self.static_channel_factories {
            factory.attach(acceptor);
        }

        DisplayContext {
            display_suppressed: Arc::new(AtomicBool::new(false)),
            autodetect: autodetect_handles,
            #[cfg(feature = "egfx")]
            gfx_handle,
            pointer_cache_size: 0,
            color_pointer_cache_size: 0,
            max_pointer_size: 32,
        }
    }

    /// Drop every event still queued on the server-global channel that
    /// belongs to the SESSION just replaced, keeping only the small set of
    /// lifecycle/control events meant to survive across connections.
    ///
    /// Called before every connection starts negotiating, and immediately
    /// before serving a preemption winner. The channel is shared across every
    /// connection the server ever serves and is read by whichever connection
    /// drains it next -- so any event the outgoing session produced but never
    /// got around to consuming (its OWN eviction notice, a queued clipboard
    /// message, an RDPSND wave, an EGFX frame) would otherwise be delivered to
    /// its replacement. That is at best stale (an audio wave from a session
    /// that no longer exists), at worst a real leak (the previous peer's
    /// clipboard content, handed unprompted to the client that just replaced
    /// it) or a broken connection (an EGFX frame on a dynamic channel the new
    /// client has not opened yet).
    ///
    /// An ALLOWLIST of what to KEEP, not a denylist of `EvictedByOtherConnection`
    /// alone, and deliberately so: this mirrors what `run()`'s own top-level
    /// select already does when NOTHING is being served (only `Quit` /
    /// `GetLocalAddr` / `SetCredentials` / `SetAutoReconnectCookie` are
    /// meaningful there; everything else falls into its `ev => debug!("Unexpected
    /// event")` catch-all and is discarded). A new per-session `ServerEvent`
    /// variant is excluded here by default, instead of silently leaking across
    /// a takeover boundary until someone remembers to add it to a denylist.
    ///
    /// `SetAutoReconnectCookie` carries a cookie across the boundary only when
    /// the embedder is replacing the stored cookie on its own account. With
    /// [`RdpServer::set_auto_reconnect_on_request`] it is a vouch for one
    /// connection, so a vouch the replaced connection never consumed is dropped
    /// here instead of reaching the connection that replaced it. So is
    /// `LogonCompleted`, which always speaks for one connection.
    #[cfg_attr(feature = "__test", visibility::make(pub))]
    async fn discard_stale_session_events(&mut self) {
        let ev_receiver = Arc::clone(&self.ev_receiver);
        let mut ev_receiver = ev_receiver.lock().await;

        // Collect first, re-send after: re-sending during the drain would push
        // events onto the back of the same queue we are draining.
        let mut keep = Vec::new();
        let mut discarded = 0usize;
        let mut filter_event = |event: ServerEvent| {
            let survives = match &event {
                ServerEvent::Quit(_)
                | ServerEvent::Shutdown(_)
                | ServerEvent::GetLocalAddr(_)
                | ServerEvent::SetCredentials(_)
                | ServerEvent::SetCredentialList(_)
                | ServerEvent::SetAutoReconnectCookie(None) => true,
                // On request, a cookie is a vouch that the connection that was
                // current when it was sent has authenticated its user. That
                // connection is gone, and the one replacing it has proved
                // nothing.
                ServerEvent::SetAutoReconnectCookie(Some(_)) => !self.auto_reconnect_on_request,
                _ => false,
            };
            if survives {
                keep.push(event);
            } else {
                discarded += 1;
            }
        };
        for event in self.staged_events.drain(..) {
            filter_event(event);
        }
        while let Ok(event) = ev_receiver.try_recv() {
            filter_event(event);
        }

        if discarded > 0 {
            debug!(
                discarded,
                "dropped per-session events the replaced session never consumed -- they must not reach its replacement"
            );
        }

        for event in keep {
            let _ = self.ev_sender.send(event);
        }
    }

    /// Build the cheap, cloned snapshot a preempting candidate negotiates
    /// against — see [`NegotiationContext`].
    fn negotiation_context(&self) -> NegotiationContext {
        NegotiationContext {
            opts: self.opts.clone(),
            creds: self.creds.clone(),
            credssp_backend: self.credssp_backend,
            display: Arc::clone(&self.display),
            credential_validator: self.credential_validator.clone(),
            requires_authenticated_credentials: self.connection_binder.is_some(),
            connection_handler: self.connection_handler.clone(),
            #[cfg(feature = "egfx")]
            offers_graphics_pipeline: self.gfx_factory.is_some(),
        }
    }

    /// Serve a candidate that already won the preemption race: negotiation and
    /// authentication are done, so it hands off to the same finalization the
    /// normal path uses, which builds its channel backends. From here on, a
    /// preemption winner is indistinguishable from a normally-accepted
    /// connection.
    async fn serve_negotiated<S>(&mut self, candidate: Box<NegotiatedConnection<S>>) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
    {
        self.finalize_negotiated(*candidate).await
    }

    /// Run a single RDP connection over `stream`, performing the
    /// IronRDP-managed TLS handshake on `ShouldUpgrade` (standard TCP+TLS).
    ///
    /// Socket options on `stream` are the caller's to set. In particular RDP
    /// is a stream of small, latency-sensitive writes, so a TCP stream should
    /// have `TCP_NODELAY` set; [`RdpServer::run`] does that for the
    /// connections it accepts itself.
    ///
    /// Equivalent to [`run_connection_with`](Self::run_connection_with) with [`TransportTls::Managed`], including how
    /// it treats events queued before the call and how it closes the connection (see `Queued events` and `Closing the
    /// connection` there).
    pub async fn run_connection<S>(&mut self, stream: S) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
    {
        self.run_connection_with(stream, TransportTls::Managed).await
    }

    /// Run a single RDP connection over `stream`, choosing who performs the TLS
    /// handshake with `tls`.
    ///
    /// Socket options on `stream` are the caller's to set; see
    /// [`run_connection`](Self::run_connection).
    ///
    /// With [`TransportTls::Managed`], IronRDP performs the TLS accept on
    /// `ShouldUpgrade`, exactly as [`run_connection`](Self::run_connection).
    ///
    /// With [`TransportTls::AlreadyDone`], the caller's `stream` has ALREADY
    /// been transport-encrypted at a lower layer that the embedder owns
    /// (typically a WSS terminator in the same process, or a TLS stream the
    /// embedder accepted up front), so IronRDP skips the TLS handshake and
    /// advances the state machine via [`Acceptor::mark_security_upgrade_as_done`].
    /// Everything past the handshake, including the optional Hybrid CredSSP
    /// exchange and finalization, is identical to the managed path.
    ///
    /// # Queued events
    ///
    /// Before negotiation starts, this method drops every event still waiting
    /// on the server-global channel, except `Quit`, `GetLocalAddr`,
    /// `SetCredentials` and `SetAutoReconnectCookie`. What a previous session
    /// queued but never consumed (EGFX frames, RDPSND waves, clipboard
    /// messages) would otherwise be written to this client before its
    /// channels exist. The same applies to anything an embedder queued through
    /// [`event_sender`](Self::event_sender) before calling this method:
    /// queue events for a connection only after this method has started.
    ///
    /// This is a drain, not a barrier: an event that a producer of the previous
    /// session sends after it has run still reaches this connection. The
    /// backends the server built for that session are dropped before this
    /// method returns, but a task the embedder runs with its own
    /// [`event_sender`](Self::event_sender) clone or one of the server's
    /// handles is not, so stop such producers before starting the next
    /// connection.
    ///
    /// # Closing the connection
    ///
    /// When the session ends, or an error ends the connection once the client is accepted, this method shuts the stream
    /// down and then reads and discards what the client still sends until the client closes its side, so the client can
    /// read the server's last PDUs.
    /// It returns when the client closes, or once the wait reaches five seconds at the end of a session or one second
    /// after an error.
    ///
    /// # Use case for [`TransportTls::AlreadyDone`]
    ///
    /// This mode decouples transport encryption from the RDP security-upgrade
    /// step. It is for ironrdp-server endpoints that terminate transport
    /// encryption themselves before the RDP state machine runs — for example a
    /// server that accepts WSS directly, or one fronted by an in-process TLS
    /// terminator — and therefore must not perform a second, inner TLS
    /// handshake when the X.224 negotiation selects `PROTOCOL_SSL`.
    ///
    /// This is distinct from a [RDCleanPath] proxy deployment (e.g.
    /// Devolutions Gateway), where the proxy performs a real TLS handshake with
    /// a *separate* backend RDP server and relays that server's certificate
    /// chain to the client. In that topology the backend server owns its own
    /// TLS and uses [`TransportTls::Managed`]; this mode does not apply to it.
    /// RDCleanPath is relevant here only as one client-side mechanism (see
    /// precondition 2) for telling a client not to expect an inner handshake.
    ///
    /// # Preconditions for [`TransportTls::AlreadyDone`] (caller MUST guarantee)
    ///
    /// 1. The `stream` is already transport-encrypted by another layer
    ///    (WSS, in-process, etc.). Passing a plain TCP stream here exposes
    ///    RDP traffic in plaintext on the wire.
    ///
    /// 2. The connecting client must not expect an inner TLS handshake on this
    ///    stream. Vanilla RDP clients (mstsc, xfreerdp) negotiate TLS from the
    ///    X.224 `selectedProtocol` and have no concept of "TLS already done at a
    ///    lower layer": they will hang or fail, and must use
    ///    [`TransportTls::Managed`]. Arranging for a client to skip the inner
    ///    handshake is the embedder's responsibility; RDCleanPath is one such
    ///    mechanism, but this method does not depend on it.
    ///
    /// 3. If `self.opts.security` is [`RdpServerSecurity::Hybrid`], two things
    ///    must hold. First, the client must support CredSSP over this
    ///    transport; the SPNEGO exchange itself is transport-independent
    ///    (CredSSP carries its own crypto via TSRequest), so it runs the same
    ///    as on the managed path. Second, and less obvious: the CredSSP
    ///    server-public-key confirmation (`pubKeyAuth`, per MS-CSSP) binds to
    ///    the certificate the client validated at the lower transport layer,
    ///    not to anything IronRDP does here. So the public key configured in
    ///    [`RdpServerSecurity::Hybrid`] MUST be the public key of the
    ///    certificate that lower layer (e.g. the WSS terminator) presented to
    ///    the client, otherwise the client's `pubKeyAuth` check fails and
    ///    Hybrid is rejected. This is the embedder's responsibility; it does
    ///    not hold automatically. In practice it means terminating transport
    ///    TLS with the same certificate configured for Hybrid.
    ///
    /// [RDCleanPath]: https://docs.rs/ironrdp-rdcleanpath
    ///
    /// # Wire-level invariant
    ///
    /// This method does NOT alter the X.224 negotiation. The acceptor still
    /// advertises whatever `SecurityProtocol` it was constructed with, and the
    /// connecting client still negotiates as normal. The only behaviour change
    /// under [`TransportTls::AlreadyDone`] is that after the negotiation reaches
    /// the security-upgrade gate, no TLS handshake is performed on the byte
    /// stream, because the caller's stream is already past TLS at a lower layer.
    pub async fn run_connection_with<S>(&mut self, stream: S, tls: TransportTls) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
    {
        // The stream has no address, and `serve_connection` leaves its connection address set.
        self.connection_peer_addr = None;
        // Boxing keeps this future and `run_connection` below `clippy::large_futures`.
        // Callers therefore do not need to store a large future.
        let result = Box::pin(self.run_connection_inner(stream, tls)).await;
        // Given for this connection only; see `set_connection_local_addr`.
        self.connection_local_addr = None;
        result
    }

    /// Completes negotiation and security setup without starting session finalization.
    ///
    /// The returned [`PendingSession`] owns the TCP connection until consumed or dropped.
    /// Fixed server credentials, the validator, and capability settings are snapshotted when this handshake starts.
    /// In `HYBRID_EX`, the validator configured at handshake start runs before early authorization is reported.
    /// Changing the validator later does not revalidate those credentials.
    /// Other modes run the captured validator during [`Self::run_connection_session`] finalization.
    pub async fn run_connection_handshake(&mut self, stream: TcpStream) -> ServerResult<PendingSession> {
        self.connection_local_addr = None;
        let local_addr = stream
            .local_addr()
            .map_err(|error| ServerError::io("get local address", error))?;
        // The embedder accepted this stream itself, so `on_accept` never saw it.
        let pending = self.prepare_pending_connection(None).await;
        let Some(mut connection) = pending
            .negotiate_and_authenticate(stream, TransportTls::Managed)
            .await?
        else {
            return Err(ServerError::reason(
                "TLS handshake failed",
                "TLS negotiation did not complete",
            ));
        };
        connection.local_addr = Some(local_addr);
        let captured_identity = captured_credssp_identity(connection.acceptor.received_credentials())?;

        Ok(PendingSession {
            connection,
            captured_identity,
            server_id: Arc::clone(&self.pending_session_server_id),
        })
    }

    /// Consumes a pending connection and starts RDP finalization and session processing.
    ///
    /// The pending connection must originate from this server instance.
    /// Dropping this future cancels session startup and closes the pending connection.
    pub async fn run_connection_session(&mut self, pending: PendingSession) -> ServerResult<()> {
        if !Arc::ptr_eq(&self.pending_session_server_id, &pending.server_id) {
            return Err(ServerError::reason(
                "pending session",
                "belongs to a different server instance",
            ));
        }
        self.connection_peer_addr = None;
        self.connection_local_addr = None;
        self.discard_stale_session_events().await;
        Box::pin(self.finalize_negotiated(pending.connection)).await
    }

    async fn run_connection_inner<S>(&mut self, stream: S, tls: TransportTls) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Send + Sync + Unpin,
    {
        let pending = self.prepare_pending_connection(self.connection_peer_addr).await;
        let Some(negotiated) = pending.negotiate_and_authenticate(stream, tls).await? else {
            return Ok(());
        };

        self.finalize_negotiated(negotiated).await
    }

    /// `peer` is the address that [`ConnectionHandler::on_accept`] accepted, if any.
    async fn prepare_pending_connection(&mut self, peer: Option<SocketAddr>) -> PendingConnection {
        self.clear_bound_connection();

        // Before negotiation, so nothing the previous session left queued can
        // reach this client ahead of its own channels. See
        // `discard_stale_session_events`.
        self.discard_stale_session_events().await;

        let size = self.display.lock().await.size().await;
        let mut pending = PendingConnection::new(
            &self.opts,
            size,
            self.creds.clone(),
            ServerCredentialsHandler {
                validator: self.credential_validator.clone(),
                require_authenticated: self.connection_binder.is_some(),
                auth_observer: self.connection_handler.clone(),
                ..ServerCredentialsHandler::default()
            },
        );
        pending.negotiation_timeout = self.opts.negotiation_timeout;
        pending.acceptor.set_credssp_backend(self.credssp_backend);
        refuse_logon_if_asked(&mut pending, self.connection_handler.as_ref(), peer);
        // The response that advertises the graphics pipeline goes out before any channel is attached, so only the
        // factory configured here can be known at that point, not a pipeline a `DynamicChannelFactory` adds.
        #[cfg(feature = "egfx")]
        pending.acceptor.set_graphics_pipeline_offer(self.gfx_factory.is_some());
        pending
    }

    /// Finalize a connection that has already negotiated (and, under Hybrid, authenticated) via
    /// [`PendingConnection::negotiate_and_authenticate`].
    /// Every [`NegotiatedTransport`] variant goes through [`Self::finalize_and_shutdown`], which closes the stream once
    /// the client could read the last PDUs.
    async fn finalize_negotiated<S>(&mut self, negotiated: NegotiatedConnection<S>) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Sync + Send + Unpin,
    {
        let NegotiatedConnection {
            transport,
            acceptor,
            local_addr,
            authenticated_credentials,
        } = negotiated;
        self.clear_bound_connection();
        let _binding = BoundConnectionGuard {
            display: Arc::clone(&self.bound_display),
            input: Arc::clone(&self.bound_handler),
            credentials: Arc::clone(&self.pending_authenticated_credentials),
        };
        *self
            .pending_authenticated_credentials
            .lock()
            .expect("authenticated credentials lock poisoned") = authenticated_credentials;
        let local_addr = local_addr.or(self.connection_local_addr);
        match transport {
            // No security upgrade happened, so there is no TLS session, but the client still has to read the last PDUs.
            NegotiatedTransport::Continued(framed) => {
                self.finalize_and_shutdown(local_addr, framed, acceptor, "connection")
                    .await?;
            }
            NegotiatedTransport::Tls(framed) => {
                self.finalize_and_shutdown(local_addr, *framed, acceptor, "TLS connection")
                    .await?;
            }
            NegotiatedTransport::Offloaded(framed) => {
                self.finalize_and_shutdown(local_addr, framed, acceptor, "TLS-offloaded stream")
                    .await?;
            }
        }

        Ok(())
    }

    /// Finalize a stream and close it afterwards, as [`close_after_last_pdu`] does.
    /// Negotiation and authentication happen before this, in [`negotiate_and_authenticate`], which the preemption
    /// candidate path shares.
    async fn finalize_and_shutdown<S>(
        &mut self,
        local_addr: Option<SocketAddr>,
        framed: TokioFramed<S>,
        acceptor: Acceptor,
        shutdown_label: &str,
    ) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Sync + Send + Unpin,
    {
        // No mark_security_upgrade_as_done / CredSSP here: this refactor moved
        // both into `complete_security_upgrade`, called from
        // `PendingConnection::negotiate_and_authenticate` before this function
        // ever runs -- upstream's un-refactored equivalent still does that
        // work at this point, since it has no separate negotiation step.
        let framed = self.accept_finalize(local_addr, framed, acceptor).await?;
        debug!("Shutting down {}", shutdown_label);
        let (inner, _) = framed.into_inner();
        close_after_last_pdu(inner, self.close_timeout).await;

        Ok(())
    }

    /// Bind the configured address and serve RDP connections until
    /// [`ServerEvent::Shutdown`] is received, [`ServerEvent::Quit`] is received
    /// between connections, or the event channel closes.
    pub async fn run(&mut self) -> ServerResult<()> {
        // Create socket with control over options before binding.
        // Using TcpSocket instead of TcpListener::bind() allows setting
        // SO_REUSEADDR and IPv6 dual-stack mode.
        let socket = match self.opts.addr {
            SocketAddr::V4(_) => TcpSocket::new_v4().map_err(|e| ServerError::io("create IPv4 socket", e))?,
            SocketAddr::V6(_) => {
                // IPv6 socket: on Linux, dual-stack is the default
                // (net.ipv6.bindv6only=0), so IPv4 clients connect as
                // IPv4-mapped addresses (::ffff:x.x.x.x). On platforms
                // where IPV6_V6ONLY defaults to 1 (Windows, some BSDs),
                // only IPv6 clients will be accepted and a separate IPv4
                // listener would be needed.
                TcpSocket::new_v6().map_err(|e| ServerError::io("create IPv6 socket", e))?
            }
        };

        // SO_REUSEADDR prevents EADDRINUSE when restarting the server while
        // the previous socket is still in TIME_WAIT. Only set on Unix;
        // on Windows SO_REUSEADDR has different semantics that allow a
        // second process to bind the same port, which is a security risk.
        #[cfg(unix)]
        socket
            .set_reuseaddr(true)
            .map_err(|e| ServerError::io("set SO_REUSEADDR", e))?;

        socket
            .bind(self.opts.addr)
            .map_err(|e| ServerError::io("bind listen address", e))?;

        let listener = socket
            .listen(LISTENER_BACKLOG)
            .map_err(|e| ServerError::io("start listener", e))?;
        let local_addr = listener.local_addr().map_err(|e| ServerError::io("local_addr", e))?;

        debug!("Listening for connections on {local_addr}");
        self.local_addr = Some(local_addr);

        let mut source = TcpConnectionSource { listener };
        self.serve(&mut source).await
    }

    /// Serve RDP connections from `source` until [`ServerEvent::Shutdown`] is
    /// received, [`ServerEvent::Quit`] is received between connections, or the
    /// event channel closes.
    ///
    /// This is [`run`](Self::run) for an embedder that accepts connections
    /// itself: several transports, a WebSocket terminator, sockets handed over
    /// by the service manager. `run` binds one TCP socket and calls this with
    /// it, so everything that depends on [`RdpServerOptions::connection_policy`]
    /// behaves the same here: a second connection that arrives mid-session is
    /// queued, refused, or, under [`ConnectionPolicy::Preempt`], negotiated and
    /// authenticated while the live session carries on, and takes it over only
    /// if it succeeds. [`ConnectionHandler::on_accept`] and
    /// [`ConnectionHandler::on_disconnected`] are called for connections that
    /// have a [`peer`](IncomingConnection::peer).
    ///
    /// Connections are served one at a time, so the close of one, which waits for the client as
    /// [`run_connection_with`](Self::run_connection_with) describes, delays the next, except that under
    /// [`ConnectionPolicy::Preempt`] a client taking the session over waits at most 750 ms.
    ///
    /// An embedder that needs its own loop around the policy (its own hooks, its
    /// own shutdown) calls [`serve_connection`](Self::serve_connection) instead.
    ///
    /// Unlike `run`, this binds no socket, since the source owns them.
    /// [`ServerEvent::GetLocalAddr`] is answered with the address `run` bound
    /// earlier on this server, if it was ever called, and with `None` otherwise.
    pub async fn serve<C>(&mut self, source: &mut C) -> ServerResult<()>
    where
        C: ConnectionSource,
    {
        let mut source_open = true;

        // A candidate that wins a preemption race has ALREADY cleared
        // `on_accept` and fully authenticated by the time it lands here, so it
        // carries a negotiated candidate rather than a raw stream: the next
        // iteration resumes it at finalization, with no second `on_accept`
        // call (that hook is stateful for rate limiters) and no renegotiation.
        let mut pending: Option<AuthenticatedConnection<C::Stream>> = None;

        // Say so out loud: under these modes the bar to evict a live session is
        // NOT authentication, whatever the option's name suggests. Restrict who
        // may even attempt a takeover with `ConnectionHandler::on_accept`.
        if self.opts.connection_policy == ConnectionPolicy::Preempt
            && !authenticates_before_eviction(&self.opts.security)
        {
            warn!(
                "ConnectionPolicy::Preempt is selected under a security mode that does not authenticate the client \
                 before it could evict the live session: any peer able to complete the handshake can take the \
                 session over. Use RdpServerSecurity::Hybrid (CredSSP/NLA) for an authentication-gated takeover, or \
                 gate candidates with ConnectionHandler::on_accept."
            );
        }

        if self.connection_binder.is_some() && self.auto_reconnect_cookie.is_some() {
            warn!(
                "An auto-reconnect cookie is configured with a connection binder, which refuses auto-reconnect, so no \
                 cookie is sent"
            );
        }

        loop {
            let next = match pending.take() {
                Some(winner) => NextConnection::Authenticated(winner),
                None => {
                    if !self.staged_events.is_empty() {
                        self.discard_stale_session_events().await;
                    }
                    let ev_receiver = Arc::clone(&self.ev_receiver);
                    let mut ev_receiver = ev_receiver.lock().await;
                    let accepted = tokio::select! {
                        Some(event) = ev_receiver.recv() => {
                            match event {
                                event @ (ServerEvent::Quit(_) | ServerEvent::Shutdown(_)) => {
                                    debug!(?event, "Stopping the server");
                                    break;
                                }
                                ServerEvent::GetLocalAddr(tx) => {
                                    let _ = tx.send(self.local_addr);
                                }
                                ServerEvent::SetCredentials(creds) => {
                                    self.set_credentials(Some(creds));
                                }
                                ServerEvent::SetCredentialList(creds) => {
                                    self.set_credential_list(creds);
                                }
                                ServerEvent::SetAutoReconnectCookie(cookie) => {
                                    self.set_auto_reconnect_cookie(cookie);
                                }
                                ev => {
                                    debug!("Unexpected event {:?}", ev);
                                }
                            }
                            continue;
                        },
                        accepted = source.accept(), if source_open => {
                            drop(ev_receiver);
                            match accepted {
                                Ok(Some(incoming)) => incoming,
                                Ok(None) => {
                                    debug!("The connection source is closed; no more connections will be accepted");
                                    source_open = false;
                                    continue;
                                }
                                Err(error) => {
                                    warn!(%error, "Accept failed");
                                    continue;
                                }
                            }
                        },
                        else => break,
                    };
                    NextConnection::Incoming(accepted)
                }
            };

            let peer = next.peer();
            debug!(?peer, "Received connection");

            // A `Negotiated` winner already passed `on_accept` as a candidate,
            // inside the race below — its negotiation would not even have
            // started otherwise. Re-running it here would double-count for a
            // stateful handler (a rate limiter's window, an audit record). A
            // connection with no peer address has nothing to pass to the hook.
            let accepted = matches!(next, NextConnection::Authenticated(_))
                || peer
                    .and_then(|peer| with_connection_handler(self.connection_handler.as_ref(), |h| h.on_accept(peer)))
                    .unwrap_or(true);

            if !accepted {
                debug!(?peer, "Connection rejected by handler");
                continue;
            }

            let started = tokio::time::Instant::now();

            let outcome = self.serve_connection(next, source).await;
            let duration = started.elapsed();
            let SessionOutcome {
                result,
                successor,
                shutdown,
            } = outcome;
            pending = successor;

            if let Err(ref error) = result {
                info!(?peer, ?error, "Connection ended");
            }

            if let Some(action) = peer.and_then(|peer| {
                with_connection_handler(self.connection_handler.as_ref(), |h| {
                    h.on_disconnected(peer, duration, result.as_ref().err())
                })
            }) {
                if action == PostConnectionAction::Stop {
                    debug!(?peer, "Handler requested stop after disconnect");
                    break;
                }
            }

            if shutdown {
                // A connection that replaced the session is dropped with it.
                debug!(?peer, "Shutting down after the session");
                break;
            }
        }

        Ok(())
    }

    /// Serve one connection under [`RdpServerOptions::connection_policy`],
    /// accepting from `source` while it lasts, and return when it ends.
    ///
    /// This is the part of [`serve`](Self::serve) that applies the policy, for
    /// an embedder that wants its own accept loop around it: its own hooks, its
    /// own shutdown, work between sessions. Pass a connection from the source
    /// as [`NextConnection::Incoming`]; under [`ConnectionPolicy::Preempt`] the
    /// outcome may carry the connection that replaced it, and that goes to the
    /// next call as [`NextConnection::Authenticated`]. Nothing about it is
    /// negotiated or gated again, so the embedder must not run its own accept
    /// hooks for it a second time.
    ///
    /// A connection passed as `Incoming` is not gated here. [`serve`](Self::serve)
    /// calls [`ConnectionHandler::on_accept`] and
    /// [`ConnectionHandler::on_disconnected`] around this method, and an
    /// embedder with its own loop does the equivalent in it, which is what lets
    /// that gate be asynchronous. Only a newcomer that arrives while a session
    /// runs is gated inside, since the embedder has no other point at which to
    /// do it.
    ///
    /// While the session runs, a newcomer from `source` is, per the policy: left
    /// where it is until the session ends ([`Queue`](ConnectionPolicy::Queue)),
    /// closed ([`Reject`](ConnectionPolicy::Reject)), or negotiated and
    /// authenticated alongside the live session ([`Preempt`](ConnectionPolicy::Preempt)).
    /// Under `Preempt` the newcomer is gated by [`ConnectionHandler::on_accept`]
    /// before it may negotiate. A connection the embedder wants to vet in other
    /// ways, or asynchronously, has to be vetted by the source before
    /// [`ConnectionSource::accept`] returns it, within the cancel safety that
    /// method requires. Only one that gets through, and, under
    /// [`RdpServerSecurity::Hybrid`], completes CredSSP, ends the live session.
    ///
    /// The connection that replaced a session has already ended it, so serve the
    /// [`AuthenticatedConnection`] from the outcome; dropping it unserved
    /// disconnects that client without a session to show for it.
    ///
    /// The events that [`serve`](Self::serve) handles between connections
    /// ([`ServerEvent::Quit`] among them) are not read here, so the embedder's
    /// loop must read them, or stop the server by dropping this future. The live
    /// session reads its own events as it always has, and reports a
    /// [`ServerEvent::Shutdown`] it read in [`SessionOutcome::shutdown`].
    ///
    /// `serve` warns once when `Preempt` is selected under a security mode that
    /// does not authenticate the client before it can evict a session. This
    /// method does not, since it runs once per session; an embedder choosing
    /// `Preempt` outside [`RdpServerSecurity::Hybrid`] is the one who knows that
    /// the only bar to a takeover is then what its source and
    /// [`ConnectionHandler::on_accept`] check.
    /// Nor does it repeat `serve`'s warning that an auto-reconnect cookie configured with a connection binder is never
    /// sent.
    pub async fn serve_connection<C>(
        &mut self,
        connection: NextConnection<C::Stream>,
        source: &mut C,
    ) -> SessionOutcome<C::Stream>
    where
        C: ConnectionSource,
    {
        let peer = connection.peer();
        self.connection_peer_addr = peer;
        // A shutdown read by a session served some other way is not this session's.
        self.shutdown_requested = false;
        match &connection {
            NextConnection::Incoming(incoming) => self.connection_local_addr = incoming.local_addr,
            // The eviction event is queued on the server-global channel but
            // consumed by whichever connection happens to drain it. If the
            // incumbent was too wedged to take it within `EVICTION_GRACE`
            // (very plausibly the case, being wedged is why it was evicted), it
            // is still queued now, and the WINNER's `client_loop` would drain it
            // and disconnect itself, reporting a bogus
            // `ERRINFO_DISCONNECTED_BY_OTHERCONNECTION` to the client that just
            // took the session over. Discard any such leftover before serving
            // it; every other event is put back in order.
            NextConnection::Authenticated(_) => self.discard_stale_session_events().await,
        }
        self.clear_bound_connection();
        let mut source_open = true;

        let (result, successor) = match self.opts.connection_policy {
            ConnectionPolicy::Preempt => {
                // Serve this connection while still accepting: a newcomer that
                // clears `on_accept` AND fully authenticates
                // (`negotiate_candidate`) takes over, instead of queuing behind
                // the live session. Cancelling `conn` runs the same
                // per-connection teardown a client-side disconnect does.
                //
                // `conn` borrows `self` for the whole race, so the candidate's
                // `on_accept` and its negotiation work from clones taken here.
                // The handler is shared, not taken: the live connection's own
                // hooks (`on_connection_info`) must still reach it (#1969).
                let handler = self.connection_handler.clone();
                // UNTESTED: candidates authenticate against the credentials captured here
                // at session entry; a `SetCredentials` handled during the session reaches
                // only connections accepted after it ends. This decides which password can
                // evict a live session, and `RdpServerHandle::set_credentials` documents it.
                // When changing it, update that rustdoc and add a takeover test.
                let ctx = self.negotiation_context();
                let ev_sender = self.ev_sender.clone();
                let mut recently_evicted = self.recently_evicted.take();
                // A candidate that finished negotiating just as the session ended on
                // its own, and so replaced nothing.
                let mut handoff: Option<AuthenticatedConnection<C::Stream>> = None;

                let outcome = {
                    // Uses the anyhow-returning inner method, not the public
                    // `run_connection` (`ServerResult`-returning as of
                    // upstream's typed-error migration, #1242): `conn`'s
                    // declared `Result<()>` (anyhow) must match
                    // `serve_negotiated`'s return type across both match
                    // arms, and `on_disconnected` below still expects
                    // `Option<&anyhow::Error>` -- the same reason upstream's
                    // own accept loop bypasses the public wrapper too.
                    let mut conn: core::pin::Pin<Box<dyn Future<Output = ServerResult<()>> + '_>> = match connection {
                        NextConnection::Incoming(incoming) => {
                            Box::pin(self.run_connection_inner(incoming.stream, incoming.tls))
                        }
                        NextConnection::Authenticated(winner) => Box::pin(self.serve_negotiated(winner.connection)),
                    };
                    // INVARIANT: a probe is removed from `probes` as soon as it
                    // resolves, so a finished future is never polled again.
                    let mut probes: Vec<PreemptProbe<'_, C::Stream>> = Vec::new();

                    loop {
                        // This `select!` must only YIELD — never mutate
                        // `probes`, whose futures it still borrows.
                        let room = probes.len() < MAX_CONCURRENT_CANDIDATES;
                        let probing = !probes.is_empty();
                        let race = tokio::select! {
                            res = &mut conn => PreemptRace::Ended(res),
                            accepted = source.accept(), if room && source_open => PreemptRace::Accepted(accepted),
                            (index, candidate) = next_probe(&mut probes), if probing => {
                                PreemptRace::Probed(index, candidate)
                            }
                        };

                        match race {
                            // The session ended on its own. A candidate still
                            // negotiating is NOT discarded — that would reset a
                            // legitimate client that happened to connect just
                            // as the old session ended; finish it and serve it
                            // next if it authenticates.
                            PreemptRace::Ended(res) => {
                                // BOUNDED: nothing else is being serviced
                                // during this await, so candidates that
                                // are not nearly done are dropped rather
                                // than allowed to stall the listener. The
                                // first to authenticate is served next; an
                                // empty pool resolves at once with none.
                                let first_winner = async {
                                    while !probes.is_empty() {
                                        let (index, candidate) = next_probe(&mut probes).await;
                                        // Upholds the pool's INVARIANT. The removed probe is a
                                        // `#[must_use]` future, hence the explicit drop.
                                        drop(probes.swap_remove(index));
                                        if candidate.is_some() {
                                            return candidate;
                                        }
                                    }
                                    None
                                };
                                handoff = match tokio::time::timeout(CANDIDATE_HANDOFF_GRACE, first_winner).await {
                                    Ok(candidate) => candidate,
                                    Err(_) => {
                                        debug!(
                                            "a candidate was still negotiating when the session ended -- \
                                         dropping it rather than stalling the accept loop; it can reconnect"
                                        );
                                        None
                                    }
                                };
                                break (res, None, recently_evicted);
                            }
                            PreemptRace::Accepted(Ok(Some(next))) => {
                                let next_peer = next.peer;
                                // A peer evicted moments ago may not bounce
                                // straight back and retake the session; each
                                // attempt re-arms the window, so a reconnect
                                // storm can never win. See `recently_evicted`.
                                // A connection without an address cannot be
                                // recognised, so it is never held to this.
                                let bounced_back = next_peer.is_some_and(|addr| {
                                    refuse_reconnect_from_evicted(
                                        &mut recently_evicted,
                                        addr.ip(),
                                        Instant::now(),
                                        REPREEMPT_COOLDOWN,
                                        REPREEMPT_MAX_LOCKOUT,
                                    )
                                });
                                // Gate the candidate through `on_accept` BEFORE
                                // it may negotiate, and so before it can
                                // preempt anything: otherwise a candidate the
                                // rate limiter would reject could still evict
                                // the live session and only be rejected
                                // afterwards, once the damage was done.
                                let candidate_accepted = !bounced_back
                                    && next_peer.is_none_or(|addr| {
                                        with_connection_handler(handler.as_ref(), |h| h.on_accept(addr)).unwrap_or(true)
                                    });

                                if candidate_accepted {
                                    // BOUNDED: see `CANDIDATE_NEGOTIATION_TIMEOUT`.
                                    // An unbounded probe is a remote hang of
                                    // the whole accept loop.
                                    probes.push(Box::pin(negotiate_candidate_bounded(&ctx, next)));
                                } else if bounced_back {
                                    info!(
                                        ?next_peer,
                                        "ignoring a reconnect from the peer just evicted -- it is \
                                     auto-reconnecting into the session that replaced it"
                                    );
                                } else {
                                    debug!(?next_peer, "candidate rejected by handler while a session was live");
                                }
                            }
                            PreemptRace::Accepted(Ok(None)) => {
                                debug!("The connection source is closed; no more connections will be accepted");
                                source_open = false;
                            }
                            PreemptRace::Accepted(Err(error)) => {
                                warn!(%error, "accept failed while a session was live");
                            }
                            PreemptRace::Probed(index, candidate) => {
                                // Upholds the pool's INVARIANT. The removed probe is a
                                // `#[must_use]` future, hence the explicit drop.
                                drop(probes.swap_remove(index));
                                // `negotiate_candidate` already logged the
                                // reason when it declines, so there is nothing
                                // to do in the `None` case.
                                if let Some(winner) = candidate {
                                    info!(
                                        old_peer = ?peer,
                                        new_peer = ?winner.peer,
                                        "an authenticated client connected -- evicting the existing session"
                                    );
                                    let _ = ev_sender.send(ServerEvent::EvictedByOtherConnection);
                                    let now = Instant::now();
                                    recently_evicted = peer.map(|addr| EvictedPeer {
                                        ip: addr.ip(),
                                        evicted_at: now,
                                        last_try: now,
                                    });
                                    // Let the incumbent observe the event and
                                    // put the reason on the wire before it
                                    // goes; bounded, so a wedged peer cannot
                                    // stall the takeover.
                                    match tokio::time::timeout(EVICTION_GRACE, &mut conn).await {
                                        Ok(res) => {
                                            break (res, Some(winner), recently_evicted);
                                        }
                                        Err(_) => {
                                            debug!(old_peer = ?peer, "evicted session did not wind down in time");
                                            break (Ok(()), Some(winner), recently_evicted);
                                        }
                                    }
                                }
                            }
                        }
                    }
                };

                let (result, preempted_by, evicted) = outcome;
                // Only remember an eviction that actually replaced this
                // session; a session that ended on its own terms leaves nobody
                // barred from connecting.
                self.recently_evicted = if preempted_by.is_some() { evicted } else { None };
                if preempted_by.is_some() {
                    // Can't do this INSIDE the race above: `conn` (built from
                    // `self.run_connection`/`self.serve_negotiated`) borrows
                    // `self` mutably for the whole race, so no other &mut self
                    // call is possible there. `self` is free again here, and
                    // the ~750ms EVICTION_GRACE this waited through is
                    // immaterial to what this closes -- a real ARC reconnect
                    // takes far longer than that to occur.
                    self.invalidate_auto_reconnect_cookie_on_eviction();
                }
                let successor = preempted_by.or(handoff);
                (result, successor)
            }
            ConnectionPolicy::Reject => {
                // Serve while still accepting, but close any newcomer
                // instead of racing it (Preempt) or queuing it (Queue): the
                // extra connection fails fast rather than hanging in the
                // backlog (#1483). The session arm is polled first (biased),
                // so a client reconnecting the instant a session ends is
                // taken by the outer loop, not rejected here.
                let result = match connection {
                    NextConnection::Incoming(incoming) => {
                        let mut conn = Box::pin(self.run_connection_inner(incoming.stream, incoming.tls));
                        loop {
                            tokio::select! {
                                biased;
                                res = &mut conn => break res,
                                accepted = source.accept(), if source_open => match accepted {
                                    Ok(Some(extra)) => {
                                        debug!(extra_peer = ?extra.peer, "Session active; rejecting connection");
                                    }
                                    Ok(None) => {
                                        debug!("The connection source is closed; no more connections will be accepted");
                                        source_open = false;
                                    }
                                    Err(error) => warn!(%error, "accept failed while a session was live"),
                                },
                            }
                        }
                    }
                    // Unreachable: Reject never produces a Negotiated candidate.
                    NextConnection::Authenticated(winner) => Box::pin(self.serve_negotiated(winner.connection)).await,
                };
                (result, None)
            }
            ConnectionPolicy::Queue => {
                let result = match connection {
                    // Same anyhow-vs-ServerResult reasoning as the preemption
                    // branch above.
                    NextConnection::Incoming(incoming) => {
                        Box::pin(self.run_connection_inner(incoming.stream, incoming.tls)).await
                    }
                    // Unreachable in practice: `pending` is only ever populated
                    // by the preemption branch above.
                    NextConnection::Authenticated(winner) => Box::pin(self.serve_negotiated(winner.connection)).await,
                };
                (result, None)
            }
        };

        // Neither path above goes through `run_connection_with`, which clears
        // this for embedders.
        self.connection_local_addr = None;

        SessionOutcome {
            result,
            successor,
            shutdown: core::mem::take(&mut self.shutdown_requested),
        }
    }

    async fn dispatch_display_update(
        stage: &ServerActiveStage,
        pipeline_output: Option<(u16, u16)>,
        mut update: DisplayUpdate,
        writer: &mut impl FramedWrite,
        buffer: &mut Vec<u8>,
        mut encoder: UpdateEncoder,
    ) -> ServerResult<(ControlFlow<LoopExit>, UpdateEncoder)> {
        // The pipeline's output takes a new size only when its Reset Graphics PDU for that size is queued.
        if let DisplayUpdate::GraphicsResize(desktop_size) = update
            && pipeline_output != Some((desktop_size.width, desktop_size.height))
        {
            // Nothing on the pipeline tells the client about the new size, so the Demand Active PDU of a reactivation
            // does.
            warn!(
                ?desktop_size,
                ?pipeline_output,
                "Graphics pipeline resize without a ready pipeline at that size; reactivating at the new size instead"
            );
            update = DisplayUpdate::Resize(desktop_size);
        }
        if let DisplayUpdate::Resize(desktop_size) = update {
            debug!(?desktop_size, "Display resize");
            encoder.set_desktop_size(desktop_size);
            let deactivate_all = stage
                .encode_deactivate_all()
                .map_err_kind("encode Deactivate All", ServerErrorKind::Session)?;
            writer
                .write_all(&deactivate_all)
                .await
                .map_err(|e| ServerError::io("write deactivate_all", e))?;
            return Ok((
                ControlFlow::Break(LoopExit::DeactivationReactivation { desktop_size }),
                encoder,
            ));
        }
        if let DisplayUpdate::GraphicsResize(desktop_size) = update {
            debug!(?desktop_size, "Graphics pipeline resize");
            encoder.set_desktop_size(desktop_size);
            // Bitmaps the encoder kept are at the old size: comparing new ones with them would skip the pixels an
            // enlarged desktop exposes, and Refresh Rect would answer with stale pixels.
            encoder.discard_framebuffer();
            return Ok((ControlFlow::Continue(()), encoder));
        }

        Self::write_encoded_updates(writer, buffer, encoder.update(update)).await?;

        Ok((ControlFlow::Continue(()), encoder))
    }

    async fn write_encoded_updates(
        writer: &mut impl FramedWrite,
        buffer: &mut Vec<u8>,
        mut encoder_iter: EncoderIter<'_>,
    ) -> ServerResult<()> {
        loop {
            let Some(fragmenter) = encoder_iter.next().await else {
                break;
            };

            let mut fragmenter = fragmenter?;
            if fragmenter.size_hint() > buffer.len() {
                buffer.resize(fragmenter.size_hint(), 0);
            }

            while let Some(len) = fragmenter.next(buffer) {
                writer
                    .write_all(&buffer[..len])
                    .await
                    .map_err(|e| ServerError::io("failed to write display update", e))?;
            }
        }

        Ok(())
    }

    /// Queues the clipboard PDUs for `message`.
    /// Sends `completion` after they are written, or at once when nothing is queued.
    fn dispatch_clipboard_event(
        stage: &mut ServerActiveStage,
        writer: &mut QueuedWriter<'_>,
        message: ClipboardMessage,
        completion: Option<oneshot::Sender<()>>,
        is_current: impl FnOnce() -> bool,
    ) -> ServerResult<()> {
        if !is_current() {
            return Ok(());
        }
        let complete_now = |completion: Option<oneshot::Sender<()>>| {
            if completion.is_some_and(|completion| completion.send(()).is_err()) {
                trace!("Clipboard producer stopped waiting for dispatch");
            }
        };
        let joined = stage.get_channel_id_by_type::<CliprdrServer>().is_some();
        let Some(cliprdr) = stage.get_svc_processor_mut::<CliprdrServer>().filter(|_| joined) else {
            warn!("No clipboard channel, dropping event");
            complete_now(completion);
            return Ok(());
        };
        let messages = match message {
            ClipboardMessage::SendInitiateCopy(formats) => cliprdr.initiate_copy(&formats),
            ClipboardMessage::SendInitiateFileCopy(files) => cliprdr.initiate_file_copy(files),
            ClipboardMessage::SendFormatData(data) => cliprdr.submit_format_data(data),
            ClipboardMessage::SendInitiatePaste(format) => cliprdr.initiate_paste(format),
            ClipboardMessage::SendFileContentsRequest(request) => cliprdr.request_file_contents(request),
            ClipboardMessage::SendFileContentsResponse(response) => cliprdr.submit_file_contents(response),
            ClipboardMessage::Error(error) => {
                error!(?error, "Handling clipboard event");
                complete_now(completion);
                return Ok(());
            }
        };
        // A refused clipboard request must not disconnect an otherwise healthy session.
        let messages = match messages {
            Ok(messages) => messages,
            Err(error) => {
                error!(?error, "Failed to send clipboard event");
                complete_now(completion);
                return Ok(());
            }
        };
        let data = stage
            .process_svc_processor_messages(messages)
            .map_err_kind("encode a clipboard message", ServerErrorKind::Session)?;
        let queued = match completion {
            Some(completion) => writer.queue_with_completion(data, WriteCompletion::Clipboard(completion)),
            None => writer.queue_pdu(data, None),
        };
        queued.map_err(|error| ServerError::io("write_all", error))
    }

    /// Queues the audio event on the TCP connection.
    /// Returns what has to go over the UDP tunnel instead, when the audio channel moved there.
    fn dispatch_rdpsnd_event(
        stage: &mut ServerActiveStage,
        writer: &mut QueuedWriter<'_>,
        drop_stale_wave: bool,
        message: RdpsndServerMessage,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> ServerResult<Option<TunnelWrite>> {
        // Once negotiated on AUDIO_PLAYBACK_DVC, the stream stays there.
        if stage.get_channel_id_by_type::<dvc::DrdynvcServer>().is_some()
            && let Some(drdynvc) = stage.get_svc_processor_mut::<dvc::DrdynvcServer>()
            && let Some(channel_id) = drdynvc.get_channel_id_by_type::<RdpsndDvcServer>()
            && let Some(mut rdpsnd) = drdynvc.dvc_by_id_mut::<RdpsndDvcServer>(channel_id)
            && rdpsnd.processor().is_ready()
        {
            let rdpsnd = rdpsnd.processor_mut();
            let msgs = match message {
                RdpsndServerMessage::Wave(data, ts) => {
                    if drop_stale_wave {
                        debug!("Dropping stale wave");
                        return Ok(None);
                    }
                    rdpsnd.wave(data, ts)
                }
                RdpsndServerMessage::SetVolume { left, right } => rdpsnd.set_volume(left, right),
                RdpsndServerMessage::Close => rdpsnd.close_pdu(),
                RdpsndServerMessage::Error(error) => {
                    error!(?error, "Handling rdpsnd event");
                    return Ok(None);
                }
            }
            .map_err_kind("failed to send rdpsnd event", ServerErrorKind::Pdu)?;
            let messages =
                dvc::encode_dvc_messages(channel_id, msgs, ChannelFlags::SHOW_PROTOCOL).map_err(ServerError::encode)?;
            // The session routes each Data PDU over the UDP tunnel when Soft-Sync moved this channel there.
            // Otherwise it goes over TCP.
            let outputs = stage
                .encode_dvc_messages(messages)
                .map_err_kind("encode an audio output message", ServerErrorKind::Session)?;
            return Self::queue_dvc_outputs(writer, outputs, permit);
        }

        let Some(rdpsnd) = stage.get_svc_processor_mut::<RdpsndServer>() else {
            warn!("No rdpsnd channel, dropping event");
            return Ok(None);
        };
        let msgs = match message {
            RdpsndServerMessage::Wave(data, ts) => {
                if drop_stale_wave {
                    debug!("Dropping stale wave");
                    return Ok(None);
                }
                // The event channel outlives a single connection, so a
                // wave queued by the previous client's sound handler can
                // be the first event a new connection dispatches, before
                // its own rdpsnd channel has negotiated a format. There is
                // no channel to carry it yet; failing the whole connection
                // over it would turn every audio-enabled disconnect into a
                // failed next connect.
                if !rdpsnd.is_ready() {
                    debug!("Dropping wave: rdpsnd channel not negotiated yet");
                    return Ok(None);
                }
                rdpsnd.wave(data, ts)
            }
            RdpsndServerMessage::SetVolume { left, right } => {
                // Same stale-event case as a wave: set_volume needs the
                // client's format flags, which a new connection does not
                // have until its rdpsnd channel negotiates.
                if !rdpsnd.is_ready() {
                    debug!("Dropping volume change: rdpsnd channel not negotiated yet");
                    return Ok(None);
                }
                rdpsnd.set_volume(left, right)
            }
            RdpsndServerMessage::Close => {
                // Before the exchange opens, a Close would precede the Server Audio Formats and Version PDU, and a
                // client that negotiated on AUDIO_PLAYBACK_DVC, or never joined RDPSND, has no stream here to close.
                if !rdpsnd.is_ready() {
                    debug!("Dropping close: rdpsnd channel not negotiated");
                    return Ok(None);
                }
                rdpsnd.close()
            }
            RdpsndServerMessage::Error(error) => {
                error!(?error, "Handling rdpsnd event");
                return Ok(None);
            }
        }
        .map_err_kind("failed to send rdpsnd event", ServerErrorKind::Pdu)?;
        let data = stage
            .process_svc_processor_messages(msgs)
            .map_err_kind("encode an audio output message", ServerErrorKind::Session)?;
        let queued = match permit {
            Some(permit) => writer.queue_with_completion(data, WriteCompletion::Rdpsnd(permit)),
            None => writer.queue_pdu(data, None),
        };
        queued.map_err(|e| ServerError::io("write_all", e))?;
        Ok(None)
    }

    /// Queues the TCP frames among `outputs` and returns the tunnel writes.
    ///
    /// The flow-control `permit` is released when the last TCP frame is written.
    /// When nothing goes over TCP, it is released once the caller has sent the tunnel writes.
    fn queue_dvc_outputs(
        writer: &mut QueuedWriter<'_>,
        outputs: Vec<ServerActiveStageOutput>,
        mut permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> ServerResult<Option<TunnelWrite>> {
        let last_frame = outputs
            .iter()
            .rposition(|output| matches!(output, ServerActiveStageOutput::ResponseFrame(_)));
        let mut tunnel = Vec::new();
        for (index, output) in outputs.into_iter().enumerate() {
            match output {
                ServerActiveStageOutput::ResponseFrame(data) => {
                    let completion = if Some(index) == last_frame { permit.take() } else { None };
                    let queued = match completion {
                        Some(permit) => writer.queue_with_completion(data, WriteCompletion::Rdpsnd(permit)),
                        None => writer.queue_pdu(data, None),
                    };
                    queued.map_err(|e| ServerError::io("write_all", e))?;
                }
                output @ ServerActiveStageOutput::TunnelData { .. } => tunnel.push(output),
                other => warn!(output = ?core::mem::discriminant(&other), "Unexpected output for a dynamic channel"),
            }
        }
        Ok((!tunnel.is_empty()).then_some(TunnelWrite {
            outputs: tunnel,
            permit,
        }))
    }

    /// Sends what an audio event wrote over the UDP tunnel, then releases the event's flow-control permit.
    async fn send_tunnel_write(
        &mut self,
        conn: &mut ConnectionDriver,
        writer: &mut impl FramedWrite,
        tunnel: TunnelWrite,
    ) -> ServerResult<()> {
        // Only tunnel data reaches here, and none of it ends the connection.
        let ends_connection = self
            .execute_connection_outputs(conn, writer, None, tunnel.outputs)
            .await?;
        debug_assert!(!ends_connection);
        drop(tunnel.permit);
        Ok(())
    }

    /// Queues the drive I/O request `message` describes.
    /// Passes its `CompletionId` to `registered` after registering it and before queuing its PDU.
    fn dispatch_rdpdr_event(
        stage: &mut ServerActiveStage,
        writer: &mut QueuedWriter<'_>,
        message: RdpdrServerMessage,
        registered: Box<dyn FnOnce(u32) + Send>,
    ) -> ServerResult<()> {
        // A request for a client that never joined RDPDR is dropped before it's registered.
        let joined = stage.get_channel_id_by_type::<RdpdrServer>().is_some();
        let Some(rdpdr) = stage.get_svc_processor_mut::<RdpdrServer>().filter(|_| joined) else {
            warn!("No rdpdr channel, dropping event");
            return Ok(());
        };
        // The channel refuses drive I/O while it isn't active, as when the client restarts its initialization sequence
        // after the request was queued, and it can't send a request that has no encoding, such as a Set Information
        // class the protocol doesn't carry. Neither leaves the request registered, and neither ends anything but the
        // request.
        let request = match rdpdr.drive_request(message) {
            Ok(request) => request,
            Err(error) => {
                warn!(%error, "Dropping a drive request that can't be sent");
                return Ok(());
            }
        };
        // UNTESTED: A failure to encode the request's PDUs ends the connection.
        // A request that `drive_request` refuses ends only the request.
        // The channel was found above and `drive_request` has already built the PDUs.
        // Only a request whose encoding is about 4 GiB, past what the Channel PDU Header's length can carry, still fails
        // here, and a test can't reasonably build one.
        // Keeping the failure fatal matters because it leaves the request registered but never sent, so a completion
        // carrying its id would be taken for the answer to a request the client never received.
        // When changing this, keep the failure fatal.
        let data = stage
            .process_svc_processor_messages(SvcProcessorMessages::<RdpdrServer>::new(request.messages))
            .map_err_kind("encode a device redirection message", ServerErrorKind::Session)?;
        // A test pins that `registered` has run before this request's PDU reaches the transport.
        // UNTESTED: The completion for this request reaches the backend only after `registered` has run.
        // Otherwise a completion could reach the backend before the sender has recorded the id it answers.
        // INVARIANT: The client loop processes the client's PDUs on this task and never while it dispatches server
        // events, so no completion is handled between the registration above and the call below.
        // A test that shares this task has no point at which to observe one.
        // That holds only while both run on this task: Check it again if PDU processing or event dispatch moves.
        registered(request.completion_id);
        writer
            .queue_pdu(data, None)
            .map_err(|e| ServerError::io("write_all", e))
    }

    async fn dispatch_rdpeai_event(
        stage: &mut ServerActiveStage,
        writer: &mut impl FramedWrite,
        msg: RdpeaiServerMessage,
    ) -> ServerResult<()> {
        let Some(drdynvc) = stage.get_svc_processor_mut::<dvc::DrdynvcServer>() else {
            warn!("No drdynvc channel, dropping AUDIO_INPUT event");
            return Ok(());
        };
        let channel_id = match &msg {
            RdpeaiServerMessage::OpenOnChannel { channel_id, .. }
            | RdpeaiServerMessage::ChangeFormatOnChannel { channel_id, .. } => Some(*channel_id),
            _ => drdynvc.get_channel_id_by_type::<RdpeaiServer>(),
        };
        let Some(channel_id) = channel_id else {
            warn!("No AUDIO_INPUT dynamic channel, dropping event");
            return Ok(());
        };
        // dvc_by_id_mut already returns None for a channel that isn't yet
        // Opened, and that case is handled just below; a separate
        // is_channel_opened check here would only duplicate it.
        let Some(mut rdpeai) = drdynvc.dvc_by_id_mut::<RdpeaiServer>(channel_id) else {
            warn!("AUDIO_INPUT channel not opened or not found by id, dropping event");
            return Ok(());
        };
        let result = match msg {
            RdpeaiServerMessage::Open {
                frames_per_packet,
                initial_format,
                capture_format,
            }
            | RdpeaiServerMessage::OpenOnChannel {
                frames_per_packet,
                initial_format,
                capture_format,
                ..
            } => rdpeai
                .processor_mut()
                .open(frames_per_packet, initial_format, capture_format),
            RdpeaiServerMessage::ChangeFormat { new_format }
            | RdpeaiServerMessage::ChangeFormatOnChannel { new_format, .. } => {
                rdpeai.processor_mut().change_format(new_format)
            }
            RdpeaiServerMessage::Error(error) => {
                error!(?error, "Handling AUDIO_INPUT event");
                return Ok(());
            }
        };
        // open()/change_format() reject calls that race the channel's current
        // state (e.g. Open before negotiation finishes); that is an expected,
        // recoverable condition per their own doc comments, not a connection
        // fault, so drop-and-warn like every other unavailability in this arm
        // rather than tearing down the session.
        let msgs = match result {
            Ok(msgs) => msgs,
            Err(error) => {
                warn!(%error, "AUDIO_INPUT event rejected by current channel state, dropping");
                return Ok(());
            }
        };
        let dvc_messages =
            dvc::encode_dvc_messages(channel_id, msgs, ChannelFlags::SHOW_PROTOCOL).map_err(ServerError::encode)?;
        let data = encode_drdynvc(stage, dvc_messages)?;
        writer
            .write_all(&data)
            .await
            .map_err(|e| ServerError::io("write_all", e))
    }

    /// The two arms below that carry a disconnect reason send it in a Server Set Error Info PDU only to a client
    /// that opted into one, as MS-RDPBCGR 3.3.5.7.1 requires, and otherwise just disconnect.
    async fn dispatch_server_events(
        &mut self,
        conn: &mut ConnectionDriver,
        events: &mut Vec<ServerEvent>,
        writer: &mut QueuedWriter<'_>,
    ) -> ServerResult<ControlFlow<LoopExit>> {
        // Avoid wave messages queuing up and causing extra delay. When a
        // batch carries more than `WAVE_KEEP` waves, drop the OLDEST ones
        // and keep the most recent — playing stale audio just bakes the
        // latency in permanently, so a one-time dispatch stall (e.g. a video
        // encode holding the server lock) would otherwise become a permanent
        // audio offset.
        //
        // This is still a naive solution; better long-term: compute the
        // actual delay, add IO priority, encode audio, use UDP, etc. 4 frames
        // is roughly low hundreds of ms in regular setups.
        const WAVE_KEEP: usize = 4;
        let remaining_current_waves = |pending: &[ServerEvent]| {
            pending
                .iter()
                .filter(|e| match e {
                    ServerEvent::Rdpsnd(RdpsndServerMessage::Wave(..)) => true,
                    ServerEvent::RdpsndWithValidity {
                        message: RdpsndServerMessage::Wave(..),
                        is_current,
                        ..
                    } => is_current(),
                    _ => false,
                })
                .count()
        };
        // Latched before dispatching, since an event that fails drops the rest of the batch.
        if events.iter().any(|event| matches!(event, ServerEvent::Shutdown(_))) {
            self.shutdown_requested = true;
        }
        let mut pending = core::mem::take(events).into_iter();
        while let Some(event) = pending.next() {
            // Validity-guarded stateful events and audio waves wait for earlier queued writes to finish so a stale
            // event does not mutate channel state or consume a `WAVE_KEEP` slot during a stalled write.
            if 0 < writer.queued_bytes()
                && matches!(
                    &event,
                    ServerEvent::ClipboardWithValidity { .. }
                        | ServerEvent::Rdpsnd(..)
                        | ServerEvent::RdpsndWithValidity { .. }
                        | ServerEvent::RdpeaiWithValidity { .. }
                )
            {
                *events = core::iter::once(event).chain(pending).collect();
                return Ok(ControlFlow::Continue(()));
            }
            trace!(?event, "Dispatching");
            match event {
                ServerEvent::DynamicChannelWithCompletion {
                    batch,
                    completion,
                    permit,
                    is_current,
                } => {
                    let channel_id = batch.channel_id();
                    if completion.is_closed() || !is_current() {
                        trace!(channel_id, "Discarding canceled or stale dynamic channel write");
                        continue;
                    }
                    let batch = match dvc::DvcMessageBatch::try_new(channel_id, batch.into_messages()) {
                        Ok(batch) => batch,
                        Err(error) => {
                            warn!(channel_id, %error, "Invalid dynamic channel data batch, rejecting write");
                            continue;
                        }
                    };
                    if !conn
                        .stage
                        .get_svc_processor_mut::<dvc::DrdynvcServer>()
                        .is_some_and(|drdynvc| {
                            drdynvc.is_channel_opened(channel_id)
                                && drdynvc.tunnel_for_outgoing_channel(channel_id).is_none()
                        })
                    {
                        warn!(
                            channel_id,
                            "Dynamic channel is not open on the main transport, rejecting write"
                        );
                        continue;
                    }
                    if conn.stage.get_channel_id_by_type::<dvc::DrdynvcServer>().is_none() {
                        warn!(channel_id, "No DRDYNVC channel, rejecting dynamic channel write");
                        continue;
                    }
                    let data = encode_drdynvc(&conn.stage, batch.into_messages())?;
                    // The writer future checks `completion` and `is_current`
                    // again right before it writes the PDU, and completes it
                    // after the write.
                    writer
                        .queue_with_completion(
                            data,
                            WriteCompletion::DynamicChannel {
                                channel_id,
                                completion,
                                _permit: permit,
                                is_current,
                            },
                        )
                        .map_err(|error| ServerError::io("write dynamic channel data", error))?;
                }
                ServerEvent::StaticChannelWithCompletion {
                    name,
                    payload,
                    completion,
                    permit,
                    is_current,
                } => {
                    if completion.is_closed() || !is_current() {
                        trace!(channel = ?name.as_str(), "Discarding canceled static channel write");
                        continue;
                    }
                    let Some(channel_id) = conn.stage.get_channel_id_by_name(&name) else {
                        warn!(channel = ?name.as_str(), "Static channel was not joined, rejecting write");
                        continue;
                    };
                    let fragmented = ironrdp_svc::CHANNEL_CHUNK_LENGTH < payload.len();
                    let mut message = SvcMessage::from(payload);
                    if fragmented {
                        message = message.with_flags(ChannelFlags::SHOW_PROTOCOL);
                    }
                    let data = conn
                        .stage
                        .process_svc_messages_by_name(&name, vec![message])
                        .map_err_kind("encode a static channel message", ServerErrorKind::Session)?;
                    // The writer future checks `completion` and `is_current`
                    // again right before it writes the PDU, and completes it
                    // after the write.
                    writer
                        .queue_with_completion(
                            data,
                            WriteCompletion::StaticChannel {
                                channel_id,
                                completion,
                                _permit: permit,
                                is_current,
                            },
                        )
                        .map_err(|error| ServerError::io("write static channel data", error))?;
                }
                ServerEvent::StaticChannelJoined(name, reply) => {
                    let joined = conn.stage.get_channel_id_by_name(&name).is_some();
                    if reply.send(joined).is_err() {
                        trace!(channel = ?name.as_str(), "Static channel query stopped waiting for its answer");
                    }
                }
                ServerEvent::WindowingOrders(mut request) => {
                    if request.completion.as_ref().is_none_or(oneshot::Sender::is_closed) {
                        continue;
                    }
                    let update = match conn
                        .stage
                        .encode_windowing_orders(self.opts.max_request_size, &request.orders)
                        .map_err_kind("encode window orders", ServerErrorKind::Session)
                    {
                        Ok(update) => update,
                        Err(error) => {
                            request.complete(Err(error));
                            continue;
                        }
                    };
                    // All fragments go in one queued PDU, so they stay contiguous on the wire.
                    writer
                        .queue_with_completion(update, WriteCompletion::WindowingOrders(request))
                        .map_err(|error| ServerError::io("write window orders", error))?;
                }
                // For a shutdown, the scan above has latched `shutdown_requested`.
                event @ (ServerEvent::Quit(_) | ServerEvent::Shutdown(_)) => {
                    debug!(?event, "Disconnecting the client");
                    *events = pending.collect();
                    return Ok(ControlFlow::Break(LoopExit::Disconnect));
                }
                // Session takeover: tell the client WHY it is being
                // disconnected before dropping it, so it does not read this as
                // an unexpected drop and auto-reconnect (which ping-pongs
                // against the preempting client — see the variant's docs).
                ServerEvent::EvictedByOtherConnection => {
                    debug!("evicting this connection -- another client took the session over");
                    // Best-effort: if the evicted peer's socket is already
                    // half-dead the write fails, which is fine — it is leaving
                    // either way, and the caller falls back to cancelling it.
                    send_reason_and_ultimatum(
                        &conn.stage,
                        writer,
                        ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::DisconnectedByOtherconnection),
                        "eviction reason",
                    )
                    .await;
                    *events = pending.collect();
                    return Ok(ControlFlow::Break(LoopExit::Disconnect));
                }
                ServerEvent::Disconnect(error) => {
                    debug!(?error, "Got disconnect event");
                    send_reason_and_ultimatum(&conn.stage, writer, error, "disconnect reason").await;
                    *events = pending.collect();
                    return Ok(ControlFlow::Break(LoopExit::Disconnect));
                }
                ServerEvent::UserRequestedDisconnect => {
                    send_disconnect_ultimatum(writer, mcs::DisconnectReason::UserRequested).await;
                    *events = pending.collect();
                    return Ok(ControlFlow::Break(LoopExit::Disconnect));
                }
                ServerEvent::Redirect(redirection) => {
                    debug!(?redirection, "Got redirect event");
                    let data = conn
                        .stage
                        .encode_server_redirection(*redirection)
                        .map_err_kind("encode the server redirection", ServerErrorKind::Session)?;
                    writer
                        .write_all(&data)
                        .await
                        .map_err(|e| ServerError::io("send server redirection", e))?;
                    *events = pending.collect();
                    return Ok(ControlFlow::Break(LoopExit::Redirected));
                }
                ServerEvent::GetLocalAddr(tx) => {
                    let _ = tx.send(self.local_addr);
                }
                ServerEvent::SetCredentials(creds) => {
                    self.set_credentials(Some(creds));
                }
                ServerEvent::SetCredentialList(creds) => {
                    self.set_credential_list(creds);
                }
                ServerEvent::SetAutoReconnectCookie(cookie) => {
                    self.update_auto_reconnect_cookie(conn, cookie, writer).await?;
                }
                ServerEvent::LogonCompleted => {
                    if let Some(request) = conn.pending_logon_notification.take() {
                        self.send_logon_notification(&conn.stage, writer, request).await?;
                    } else {
                        debug!("The client was already told of its logon");
                    }
                }
                ServerEvent::Rdpsnd(message) => {
                    let drop_stale_wave = matches!(&message, RdpsndServerMessage::Wave(..))
                        && WAVE_KEEP <= remaining_current_waves(pending.as_slice());
                    if let Some(tunnel) =
                        Self::dispatch_rdpsnd_event(&mut conn.stage, writer, drop_stale_wave, message, None)?
                    {
                        self.send_tunnel_write(conn, writer, tunnel).await?;
                    }
                }
                ServerEvent::RdpsndWithValidity {
                    message,
                    permit,
                    is_current,
                } => {
                    if !is_current() {
                        trace!("Discarding stale RDPSND event");
                        continue;
                    }
                    let drop_stale_wave = matches!(&message, RdpsndServerMessage::Wave(..))
                        && WAVE_KEEP <= remaining_current_waves(pending.as_slice());
                    if let Some(tunnel) =
                        Self::dispatch_rdpsnd_event(&mut conn.stage, writer, drop_stale_wave, message, permit)?
                    {
                        self.send_tunnel_write(conn, writer, tunnel).await?;
                    }
                }
                ServerEvent::Rdpdr(message) => {
                    Self::dispatch_rdpdr_event(&mut conn.stage, writer, message, Box::new(|_| {}))?;
                }
                ServerEvent::RdpdrWithCompletionId { message, registered } => {
                    Self::dispatch_rdpdr_event(&mut conn.stage, writer, message, registered)?;
                }
                ServerEvent::Rdpeai(msg) => {
                    Self::dispatch_rdpeai_event(&mut conn.stage, writer, msg).await?;
                }
                ServerEvent::RdpeaiWithValidity { message, is_current } => {
                    if !is_current() {
                        trace!("Discarding stale AUDIO_INPUT event");
                        continue;
                    }
                    Self::dispatch_rdpeai_event(&mut conn.stage, writer, message).await?;
                }
                ServerEvent::Clipboard(message) => {
                    Self::dispatch_clipboard_event(&mut conn.stage, writer, message, None, || true)?;
                }
                ServerEvent::ClipboardWithCompletion(message, completion) => {
                    Self::dispatch_clipboard_event(&mut conn.stage, writer, message, Some(completion), || true)?;
                }
                ServerEvent::ClipboardWithValidity {
                    message,
                    completion,
                    is_current,
                } => {
                    Self::dispatch_clipboard_event(&mut conn.stage, writer, message, Some(completion), is_current)?;
                }
                ServerEvent::CreateDynamicChannel(build) => {
                    if conn.stage.get_channel_id_by_type::<dvc::DrdynvcServer>().is_none() {
                        warn!("No DRDYNVC channel, rejecting dynamic channel creation");
                        continue;
                    }
                    let Some(drdynvc) = conn
                        .stage
                        .get_svc_processor_mut::<dvc::DrdynvcServer>()
                        .filter(|dvc| dvc.is_ready())
                    else {
                        warn!("DRDYNVC is not ready, rejecting dynamic channel creation");
                        continue;
                    };
                    let message = drdynvc
                        .create_channel_boxed_with(build)
                        .map_err_kind("create dynamic channel", ServerErrorKind::Pdu)?;
                    let data = encode_drdynvc(&conn.stage, vec![message])?;
                    writer
                        .write_all(&data)
                        .await
                        .map_err(|error| ServerError::io("create dynamic channel", error))?;
                }
                ServerEvent::CloseDynamicChannel { channel_id, is_current } => {
                    if !is_current() {
                        trace!(channel_id, "Discarding stale dynamic channel close");
                        continue;
                    }
                    let joined = conn.stage.get_channel_id_by_type::<dvc::DrdynvcServer>().is_some();
                    let message = conn
                        .stage
                        .get_svc_processor_mut::<dvc::DrdynvcServer>()
                        .and_then(|drdynvc| drdynvc.close_channel(channel_id));
                    let (true, Some(message)) = (joined, message) else {
                        trace!(channel_id, "Dynamic channel is not open, ignoring close");
                        continue;
                    };
                    let data = encode_drdynvc(&conn.stage, vec![message])?;
                    writer
                        .write_all(&data)
                        .await
                        .map_err(|error| ServerError::io("close dynamic channel", error))?;
                }
                ServerEvent::Echo(msg) => match msg {
                    EchoServerMessage::SendRequest { payload } => {
                        let Some(drdynvc) = conn.stage.get_svc_processor_mut::<dvc::DrdynvcServer>() else {
                            warn!("No drdynvc channel, dropping ECHO request");
                            continue;
                        };

                        let Some(echo_channel_id) = drdynvc.get_channel_id_by_type::<EchoDvcBridge>() else {
                            warn!("No ECHO dynamic channel, dropping ECHO request");
                            continue;
                        };

                        if !drdynvc.is_channel_opened(echo_channel_id) {
                            warn!("ECHO dynamic channel not yet opened, dropping ECHO request");
                            continue;
                        }

                        self.echo_handle.on_request_sent(&payload);

                        let request = build_echo_request(payload)?;
                        let messages =
                            dvc::encode_dvc_messages(echo_channel_id, vec![request], ChannelFlags::SHOW_PROTOCOL)
                                .map_err(ServerError::encode)?;

                        if conn.stage.get_channel_id_by_type::<dvc::DrdynvcServer>().is_none() {
                            return Err(ServerError::channel("DRDYNVC channel not found"));
                        }

                        let data = encode_drdynvc(&conn.stage, messages)?;
                        writer
                            .write_all(&data)
                            .await
                            .map_err(|e| ServerError::io("write_all", e))?;
                    }
                },
                #[cfg(feature = "usb")]
                ServerEvent::Usb(msg) => match msg {
                    UrbdrcServerMessage::AddChan => {
                        let create_dvc_msg = {
                            use crate::urbdrc::UsbRedirServer;

                            let Some(usb_factory) = self.usb_factory.as_mut() else {
                                warn!("Missing USB device factory");
                                continue;
                            };
                            let Some(drdynvc) = conn.stage.get_svc_processor_mut::<dvc::DrdynvcServer>() else {
                                warn!("No drdynvc channel, dropping URBDRC request");
                                continue;
                            };

                            let Some(comp_iface) = conn.usb_man.comp_iface_alloc.alloc() else {
                                warn!("Run out of URBDRC interface IDs");
                                continue;
                            };

                            let Some(device_backend) = usb_factory.create_device() else {
                                warn!("Failed to create USB device backend");
                                continue;
                            };

                            drdynvc
                                .create_channel_with(|dvc_id| {
                                    let handle = UsbDeviceHandle::new(self.ev_sender.clone(), dvc_id);
                                    if conn.usb_man.router.insert(dvc_id, handle.device()).is_some() {
                                        warn!(dvc_id = dvc_id, "Replacing USB device pending-request map");
                                    }
                                    Ok::<_, PduError>(
                                        UrbdrcDeviceServer::new(
                                            Box::new(UsbRedirServer::new(device_backend, handle)),
                                            comp_iface,
                                        )
                                        .expect("interface ID allocated by InterfaceAlloc must be valid"),
                                    )
                                })
                                .map_err_kind("create URBDRC device channel", ServerErrorKind::Pdu)?
                        };

                        if conn.stage.get_channel_id_by_type::<dvc::DrdynvcServer>().is_none() {
                            return Err(ServerError::channel("DRDYNVC channel not found"));
                        }
                        let data = encode_drdynvc(&conn.stage, vec![create_dvc_msg])?;

                        writer
                            .write_all(&data)
                            .await
                            .map_err(|e| ServerError::io("write_all", e))?;
                    }
                    UrbdrcServerMessage::Device { dvc_id, dev_msg } => {
                        let Some(device) = conn.usb_man.router.get(&dvc_id).map(Arc::clone) else {
                            warn!(dvc_id, "Missing USB device state");
                            continue;
                        };

                        // Handle checks are an early rejection for callers. This event-loop check
                        // is authoritative because a request may already be queued when retract or
                        // channel close changes the shared lifecycle state.
                        if !device.is_open() {
                            trace!(dvc_id, "Dropping request for closing or closed USB device");
                            continue;
                        }

                        let Some(drdynvc) = conn.stage.get_svc_processor_mut::<dvc::DrdynvcServer>() else {
                            warn!("No drdynvc channel, dropping URBDRC request");
                            continue;
                        };

                        let Some(mut dvc) = drdynvc.dvc_by_id_mut::<UrbdrcDeviceServer>(dvc_id) else {
                            warn!(dvc_id, "USB dynamic channel ID mismatch");
                            continue;
                        };
                        let processor = dvc.processor_mut();

                        let (dvc_msgs, close_dev) = match dev_msg {
                            UrbdrcDeviceServerMessage::QueryDeviceText { text_type, locale_id } => {
                                let text = processor
                                    .query_device_text(text_type, locale_id)
                                    .map_err_kind("query USB device text", ServerErrorKind::Pdu)?;
                                (vec![text], false)
                            }
                            UrbdrcDeviceServerMessage::IoReq { data, tx } => {
                                if tx.is_closed() {
                                    continue;
                                }

                                let request = match data {
                                    ServerDeviceIoReq::IoControl(packet) => processor.io_control(packet),
                                    ServerDeviceIoReq::InternalIoControl(packet) => {
                                        processor.internal_io_control(packet)
                                    }
                                    ServerDeviceIoReq::TransferOut(packet) => processor.transfer_out(packet),
                                    ServerDeviceIoReq::TransferIn(packet) => processor.transfer_in(packet),
                                }
                                .map_err_kind("USB I/O request", ServerErrorKind::Pdu)?;

                                let pending = request
                                    .expects_completion
                                    .then(|| device.register_pending(request.request_id));

                                // Reply before the write so the caller owns cancel-on-drop as early
                                // as possible. A CANCEL_REQUEST it enqueues in response lands in a
                                // later batch, so it cannot overtake this request on the wire.
                                if tx.send(pending).is_err() && request.expects_completion {
                                    trace!(dvc_id, "USB I/O request receiver dropped");
                                    device.forget_pending(request.request_id);
                                    processor.abandon_unsent(request);
                                    (Vec::new(), false)
                                } else {
                                    (vec![request.message], false)
                                }
                            }
                            UrbdrcDeviceServerMessage::Retract(reason) => {
                                let request = processor
                                    .retract_device(reason)
                                    .map_err_kind("retract USB device", ServerErrorKind::Pdu)?;
                                device.mark_retracting();
                                (vec![request], true)
                            }
                            UrbdrcDeviceServerMessage::CancelRequest(request_id) => {
                                if !device.is_pending(request_id) {
                                    trace!(dvc_id, request_id, "USB I/O request is no longer pending");
                                    continue;
                                }

                                let request = processor
                                    .cancel_request(request_id)
                                    .map_err_kind("cancel USB I/O request", ServerErrorKind::Pdu)?;

                                (vec![request], false)
                            }
                        };

                        let mut messages = dvc::encode_dvc_messages(dvc_id, dvc_msgs, ChannelFlags::SHOW_PROTOCOL)
                            .map_err(ServerError::encode)?;

                        if close_dev {
                            let close_message = conn
                                .stage
                                .get_svc_processor_mut::<dvc::DrdynvcServer>()
                                .and_then(|drdynvc| drdynvc.close_channel(dvc_id))
                                .ok_or_else(|| {
                                    ServerError::channel("URBDRC dynamic channel disappeared before close")
                                })?;
                            conn.remove_usb_device(dvc_id);
                            messages.push(close_message);
                        }

                        if conn.stage.get_channel_id_by_type::<dvc::DrdynvcServer>().is_none() {
                            return Err(ServerError::channel("DRDYNVC channel not found"));
                        }

                        let data = encode_drdynvc(&conn.stage, messages)?;
                        writer
                            .write_all(&data)
                            .await
                            .map_err(|e| ServerError::io("write_all", e))?;
                    }
                    UrbdrcServerMessage::DeviceClosed { dvc_id } => {
                        conn.remove_usb_device(dvc_id);
                    }
                },
                #[cfg(feature = "egfx")]
                ServerEvent::Egfx(msg) => match msg {
                    EgfxServerMessage::SendMessages { messages } => {
                        // This event also carries other dynamic channels' messages, which draw nothing, so it only
                        // counts as drawing once the graphics pipeline can draw.
                        conn.pipeline_drew |= graphics_pipeline_output(&conn.display)?.is_some();
                        let egfx_channel_id = conn
                            .stage
                            .get_svc_processor::<dvc::DrdynvcServer>()
                            .and_then(crate::gfx::egfx_channel_id);
                        // The audio playback channel moves onto UDP in the same Soft-Sync request.
                        let audio_channel_id = conn
                            .stage
                            .get_svc_processor::<dvc::DrdynvcServer>()
                            .and_then(|drdynvc| drdynvc.get_channel_id_by_type::<RdpsndDvcServer>());
                        let outputs = conn
                            .stage
                            .encode_egfx_messages_with_udp_channels(
                                egfx_channel_id,
                                audio_channel_id.as_slice(),
                                messages,
                                conn.clock.now(),
                            )
                            .map_err_kind("encode graphics pipeline messages", ServerErrorKind::Session)?;
                        if self.execute_connection_outputs(conn, writer, None, outputs).await? {
                            *events = pending.collect();
                            return Ok(ControlFlow::Break(LoopExit::Disconnect));
                        }
                    }
                },
                ServerEvent::AutoDetectRttRequest => {
                    let outputs = conn
                        .stage
                        .drive_autodetect(conn.clock.now())
                        .map_err_kind("encode auto-detect requests", ServerErrorKind::Session)?;
                    if self.execute_connection_outputs(conn, writer, None, outputs).await? {
                        *events = pending.collect();
                        return Ok(ControlFlow::Break(LoopExit::Disconnect));
                    }
                }
            }
        }

        Ok(ControlFlow::Continue(()))
    }

    async fn client_loop<R, W>(
        &mut self,
        conn: &mut ConnectionDriver,
        reader: &mut Framed<R>,
        writer: &mut Framed<W>,
        encoder: UpdateEncoder,
    ) -> ServerResult<LoopExit>
    where
        R: FramedRead,
        W: FramedWrite,
    {
        // The client loop queues its PDUs here, and `write_queued` puts them
        // on the wire in queue order. The loop never waits for the socket, so
        // it still reads input and frame acks while a large write is in
        // progress.
        let queue = OutboundQueue::default();
        let write_queued = queue.write_queued(writer);
        tokio::pin!(write_queued);
        let state = {
            let client_loop = self.client_loop_queued(conn, reader, &queue, encoder);
            tokio::pin!(client_loop);
            tokio::select! {
                state = &mut client_loop => state,
                // `write_queued` returns `Ok` only after `finish`, which is called below.
                Err(error) = &mut write_queued => return Err(error),
            }
        };
        // The writer writes what is queued (a Deactivate All, a disconnect
        // reason, a reply queued before an error) before the loop ends,
        // within a time limit. At the limit it stops, maybe mid-PDU, so the
        // connection ends. An error end keeps its own error.
        queue.finish();
        match tokio::time::timeout(FINAL_FLUSH_TIMEOUT, &mut write_queued).await {
            Ok(result) => {
                if state.is_ok() {
                    result?;
                } else if let Err(error) = result {
                    debug!(
                        error = format!("{error:#}"),
                        "Final flush after a client loop error failed"
                    );
                }
            }
            Err(_) => {
                warn!(
                    queued_bytes = queue.queued_bytes.get(),
                    "The client did not read the last PDUs in time; ending the connection"
                );
                if state.is_ok() {
                    return Err(ServerError::reason(
                        "client loop",
                        "the client did not read the last PDUs in time",
                    ));
                }
            }
        }

        debug!("End of client loop: {state:?}");
        state
    }

    /// The client loop of [`Self::client_loop`]; it queues its PDUs on `queue`.
    async fn client_loop_queued<R>(
        &mut self,
        conn: &mut ConnectionDriver,
        reader: &mut Framed<R>,
        queue: &OutboundQueue,
        mut encoder: UpdateEncoder,
    ) -> ServerResult<LoopExit>
    where
        R: FramedRead,
    {
        let mut writer = QueuedWriter::new(queue);
        debug!("Starting client loop");
        let display_updates = self.display.lock().await.updates(conn.display.clone()).await;
        let mut display_updates = match display_updates {
            Ok(display_updates) => display_updates,
            Err(error) => {
                if let ServerErrorKind::ErrorInfo(error_info) = *error.kind() {
                    send_reason_and_ultimatum(&conn.stage, &mut writer, error_info, "display error reason").await;
                }
                return Err(error);
            }
        };
        // Replies to client PDUs, also those to UDP tunnel payloads, have a
        // bound in the queue (see `MAX_QUEUED_REPLY_BYTES`).
        let mut reply_writer = writer.for_replies();
        let ev_receiver = Arc::clone(&self.ev_receiver);
        let mut ev_receiver = ev_receiver.lock().await;
        let mut buffer = vec![0u8; 4096];
        let mut events = Vec::with_capacity(100);

        let mut cliprdr_interval = tokio::time::interval(CLIPRDR_DRIVE_TIMEOUTS_INTERVAL);
        cliprdr_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        cliprdr_interval.tick().await;
        // The session owns the heartbeat and cookie timers, and spaces the redraws the client asks for when the pacing
        // is on.
        // Each timer skips the ticks it misses rather than bursting after a stalled write.
        // The heartbeat starts one period from now, and a cookie rotation that is already running keeps its deadline
        // across a Deactivation-Reactivation Sequence.
        let mut timers = TimerConfig::default().with_cookie_rotation(AUTO_RECONNECT_COOKIE_UPDATE_INTERVAL);
        if let Some(heartbeat) = self.heartbeat {
            timers = timers.with_heartbeat(heartbeat);
        }
        if let Some(interval) = self.redraw_interval {
            timers = timers.with_redraw_interval(interval);
        }
        let clock = conn.clock;
        conn.stage
            .start_timers(clock.now(), LinkState::new(queue.writes.get(), true), timers);

        // The pending accept task is only borrowed while waiting.
        // It belongs to the connection, not to this loop: A Deactivation-Reactivation ends the loop without repeating
        // the multitransport bootstrap, so an unfinished accept outlives it and the next loop takes it over.
        // A disconnect drops an unfinished task's handle without aborting it, and its socket can remain bound until
        // UDP_ACCEPT_TIMEOUT.
        loop {
            let accepting_udp = conn.pending_udp_accept.is_some();
            let udp_transport = conn.udp_transport.as_ref();
            let pending_udp_accept = conn.pending_udp_accept.as_mut();
            let queued_bytes = queue.queued_bytes.get();
            // Back-pressure: a client that sends requests and does not read
            // its replies is read no further until they drain. PDUs with no
            // reply (input, frame acks) are still read while a large frame is
            // written.
            let reads_paused = MAX_QUEUED_REPLY_BYTES < queue.queued_reply_bytes.get();
            // Back-pressure: display updates and server events are taken only
            // when what was queued before is on the wire.
            let queue_idle = queued_bytes == 0;
            if queue_idle {
                conn.stage.note_queue_idle(clock.now(), queue.writes.get());
            }
            let timer_deadline = conn.stage.poll_timeout().map(|deadline| clock.deadline(deadline));
            let mut replies = false;
            let result = tokio::select! {
                // Wakes the loop when the queue drains or the replies fall to
                // the bound, so that the branches turned off below run again.
                // A stopped writer (`closed`) ends `client_loop` instead.
                () = queue.wait_until(|queue| {
                    queue.queued_bytes.get() == 0
                        || (reads_paused && queue.queued_reply_bytes.get() <= MAX_QUEUED_REPLY_BYTES)
                }), if !queue_idle && !queue.closed.get() => ConnectionIteration::state(ControlFlow::Continue(())),
                frame = reader.read_pdu(), if !reads_paused => {
                    let (action, bytes) = frame.map_err(|e| ServerError::io("read pdu", e))?;
                    let pdu_len = bytes.len();
                    let dispatch_start = Instant::now();
                    let outputs = conn.process(action, &bytes)?;
                    replies = true;
                    let dispatch_ms = u64::try_from(dispatch_start.elapsed().as_millis()).unwrap_or(u64::MAX);

                    if 50 <= dispatch_ms {
                        tracing::warn!(pdu_len, dispatch_ms, "PDU dispatch stalled");
                    } else {
                        tracing::trace!(pdu_len, dispatch_ms, "Dispatched PDU");
                    }
                    ConnectionIteration::outputs(outputs)
                }
                update = display_updates.next_update(), if queue_idle => {
                    ConnectionIteration::state(match update {
                        Ok(Some(update)) => {
                            // Before the update, so that a whole frame replaces the outdated desktop.
                            if core::mem::take(&mut conn.pipeline_drew) {
                                encoder.mark_framebuffer_outdated();
                            }
                            // Only a graphics resize needs to know, so other updates don't lock the pipeline.
                            let pipeline_output = if matches!(update, DisplayUpdate::GraphicsResize(_)) {
                                graphics_pipeline_output(&conn.display)?
                            } else {
                                None
                            };
                            let (state, enc) = Self::dispatch_display_update(
                                &conn.stage,
                                pipeline_output,
                                update,
                                &mut writer,
                                &mut buffer,
                                encoder,
                            )
                            .await?;
                            encoder = enc;
                            state
                        }
                        Ok(None) => ControlFlow::Break(LoopExit::Disconnect),
                        Err(error) => {
                            warn!(error = format!("{error:#}"), "Next display update failed");
                            ControlFlow::Continue(())
                        }
                    })
                }
                // Server events are dispatched only when what was queued before is on the wire. While writes are
                // stalled they are read one at a time into `staged_events`, so a shutdown, received or staged, is not
                // held behind a client that stopped reading. The final flush timeout then bounds the close.
                wake = async {
                    if !queue_idle {
                        if self.staged_events.iter().any(|event| matches!(event, ServerEvent::Shutdown(_))) {
                            return EventWake::Shutdown(None);
                        }
                        return match ev_receiver.recv().await {
                            Some(ServerEvent::Shutdown(reason)) => EventWake::Shutdown(Some(reason)),
                            Some(event) => EventWake::Stalled(event),
                            None => EventWake::Closed,
                        };
                    }
                    if !self.staged_events.is_empty() || 0 < ev_receiver.recv_many(&mut events, 100).await {
                        EventWake::Batch
                    } else {
                        EventWake::Closed
                    }
                } => {
                    match wake {
                        EventWake::Batch => {
                            self.staged_events.append(&mut events);
                            while let Ok(ev) = ev_receiver.try_recv() {
                                self.staged_events.push(ev);
                            }

                            let batch_size = self.staged_events.len();
                            let dispatch_start = Instant::now();
                            let mut staged = core::mem::take(&mut self.staged_events);
                            let result = self
                                .dispatch_server_events(conn, &mut staged, &mut writer)
                                .await;
                            self.staged_events = staged;
                            let result = result?;
                            let dispatch_ms =
                                u64::try_from(dispatch_start.elapsed().as_millis()).unwrap_or(u64::MAX);

                            if 100 <= dispatch_ms {
                                tracing::warn!(batch_size, dispatch_ms, "Server event batch stalled");
                            } else if 1 < batch_size {
                                tracing::trace!(batch_size, dispatch_ms, "Dispatched server event batch");
                            }
                            ConnectionIteration::state(result)
                        }
                        EventWake::Stalled(event) => {
                            self.staged_events.push(event);
                            ConnectionIteration::state(ControlFlow::Continue(()))
                        }
                        EventWake::Shutdown(reason) => {
                            // The shutdown is consumed, as its dispatch would have consumed it.
                            self.staged_events
                                .retain(|event| !matches!(event, ServerEvent::Shutdown(_)));
                            debug!(queued_bytes, ?reason, "Got shutdown event while writes are stalled");
                            self.shutdown_requested = true;
                            break Ok(LoopExit::Disconnect);
                        }
                        EventWake::Closed => {
                            debug!("Server event channel closed, stopping");
                            break Ok(LoopExit::Disconnect);
                        }
                    }
                }
                () = async {
                    match timer_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => core::future::pending().await,
                    }
                } => {
                    // The session decides what is due: A heartbeat only when the connection was idle, a skipped tick
                    // while a write is queued, the hourly cookie rotation, and a redraw that waited for its interval.
                    let outputs = conn
                        .stage
                        .handle_timeout(clock.now(), LinkState::new(queue.writes.get(), queue_idle))
                        .map_err_kind("run the connection timers", ServerErrorKind::Session)?;
                    ConnectionIteration::outputs(outputs)
                }
                accepted = async move {
                    match pending_udp_accept {
                        Some(handle) => handle.await,
                        None => core::future::pending().await,
                    }
                } => {
                    conn.pending_udp_accept = None;
                    match accepted {
                        Ok(Some(transport)) => {
                            conn.udp_transport_opened(transport);
                        }
                        Ok(None) => {
                            debug!("UDP transport did not come up, continuing TCP-only for the rest of the session");
                        }
                        Err(error) if error.is_cancelled() => {
                            debug!(
                                "UDP transport accept stopped after the client declined, continuing TCP-only for the rest of the session"
                            );
                        }
                        Err(error) => {
                            warn!(%error, "UDP transport accept task panicked, continuing TCP-only for the rest of the session");
                        }
                    }
                    ConnectionIteration::state(ControlFlow::Continue(()))
                }
                message = async move {
                    match udp_transport {
                        Some(transport) => transport.recv().await,
                        None => core::future::pending().await,
                    }
                }, if !accepting_udp && !reads_paused => {
                    let Some(message) = message else {
                        // Without this, the EGFX path would keep routing to the dead transport, silently dropping
                        // every future EGFX batch instead of actually falling back to TCP as the log below claims.
                        conn.udp_transport_closed()?;
                        debug!("UDP transport closed, continuing TCP-only for the rest of the session");
                        continue;
                    };
                    let mut outputs = conn.stage.process_tunnel_sub_headers(clock.now(), &message.sub_headers);
                    if !message.data.is_empty() {
                        replies = true;
                        outputs.extend(conn.process_udp_payload(&message.data)?);
                    }
                    ConnectionIteration::outputs(outputs)
                }
                _ = cliprdr_interval.tick() => {
                    ConnectionIteration::outputs(conn.drive_cliprdr_timeouts()?.into_iter().collect())
                }
            };
            let output_writer = if replies { &mut reply_writer } else { &mut writer };
            if self
                .execute_connection_outputs(conn, output_writer, Some(&mut encoder), result.outputs)
                .await?
            {
                break Ok(LoopExit::Disconnect);
            }
            if let ControlFlow::Break(exit) = result.state {
                break Ok(exit);
            }
        }
    }

    async fn prepare_authenticated_connection(
        &mut self,
        received_credentials: Option<ReceivedCredentials>,
    ) -> Result<(), ConnectorError> {
        let mut handler = ServerCredentialsHandler {
            validator: self.credential_validator.clone(),
            require_authenticated: self.connection_binder.is_some(),
            ..ServerCredentialsHandler::default()
        };
        handler.handle_credentials(received_credentials).await?;
        *self
            .pending_authenticated_credentials
            .lock()
            .expect("authenticated credentials lock poisoned") = handler.authenticated_credentials;
        Ok(())
    }

    /// Checks the client that finished a Connection Finalization and tells the embedder about it, for the first
    /// activation and for each reactivation.
    ///
    /// Returns whether the client logged on with a verified auto-reconnect cookie.
    async fn begin_activation(
        &mut self,
        writer: &mut impl FramedWrite,
        result: &AcceptorResult,
        acceptor: &mut Acceptor,
        #[cfg_attr(
            not(feature = "egfx"),
            expect(
                unused_variables,
                reason = "only the graphics pipeline reads the display context here"
            )
        )]
        display: &DisplayContext,
    ) -> ServerResult<bool> {
        debug!("Client accepted");

        let is_auto_reconnect = {
            // For a client that presented an auto-reconnect cookie, the acceptor keeps its credentials past the
            // result in case the cookie fails.
            // They're taken here whatever the cookie's outcome, and dropped at the end of this block, so the acceptor
            // ends up holding none, as for a connection without a cookie, and neither does this function, which runs
            // the whole session.
            // The result's own copy of the Client Info credentials, which the server doesn't read, stays with it as it
            // does for every connection.
            // UNTESTED: A verified cookie leaves no credentials in the acceptor only because they're taken here, ahead
            // of the match. The fallback tests fail if they aren't taken at all, but no test can see the server's
            // acceptor, so moving the take into the fallback arm would pass them. When changing this, keep the take
            // ahead of the match.
            let received = acceptor.take_received_credentials();
            match result.auto_reconnect.as_ref() {
                None => false,
                Some(_) if self.connection_binder.is_some() => {
                    // The acceptor skips capability-exchange binding for every auto-reconnect attempt, so neither a
                    // verified cookie nor a fallback logon can be bound.
                    warn!("Auto-reconnect cannot restore a credential-bound connection safely");
                    send_access_denied(acceptor, writer).await?;
                    return Err(ServerError::reason(
                        "auto-reconnect validation",
                        "unsupported with a connection binder",
                    ));
                }
                Some(reconnect) if self.verify_auto_reconnect_cookie(reconnect) => {
                    debug!("Auto-reconnect cookie validation accepted");
                    true
                }
                Some(_) => {
                    // MS-RDPBCGR 3.3.5.3.11: "If logon with the cookie fails, the credentials supplied in the Client
                    // Info PDU SHOULD be used".
                    // A cookie issued before the server restarted never verifies, so refusing here locks out every
                    // client that auto-reconnects across a restart.
                    // The connection continues exactly like one that sent no cookie, so the credential validator
                    // decides.
                    // After CredSSP with HYBRID_EX it has already run on the delegated credentials.
                    // Otherwise the acceptor deferred it to the cookie, and it runs now on the credentials it would
                    // have checked without one, the delegated ones under plain HYBRID and the Client Info ones
                    // otherwise.
                    debug!("Auto-reconnect cookie not recognized; continuing with a normal logon");
                    if self
                        .pending_authenticated_credentials
                        .lock()
                        .expect("authenticated credentials lock poisoned")
                        .is_none()
                    {
                        if let Err(error) = self.prepare_authenticated_connection(received).await {
                            warn!(%error, "Normal logon after an unrecognized auto-reconnect cookie failed");
                            send_access_denied(acceptor, writer).await?;
                            return Err(ServerError::reason(
                                "auto-reconnect validation",
                                "cookie rejected and the credentials did not validate",
                            ));
                        }
                    }
                    false
                }
            }
        };

        if result.reactivation {
            debug!("Reactivation reuses the authenticated connection binding");
        } else if !is_auto_reconnect
            && (self.credential_validator.is_some() || self.connection_binder.is_some())
            && self
                .pending_authenticated_credentials
                .lock()
                .expect("authenticated credentials lock poisoned")
                .is_none()
        {
            warn!("Initial acceptance reached activation without prepared credentials");
            send_access_denied(acceptor, writer).await?;
            return Err(ServerError::reason(
                "credential validation",
                "credentials were not prepared before activation",
            ));
        }

        if !result.reactivation {
            let client_general_capabilities = result.capabilities.iter().find_map(|cap| match cap {
                CapabilitySet::General(general) => Some(general.clone()),
                _ => None,
            });
            let client_bitmap_capabilities = result.capabilities.iter().find_map(|cap| match cap {
                CapabilitySet::Bitmap(bitmap) => Some(bitmap.clone()),
                _ => None,
            });
            with_connection_handler(self.connection_handler.as_ref(), |h| {
                h.on_connection_info(&ConnectionInfo {
                    client_name: result.client_name.clone(),
                    client_version: result.client_version,
                    client_build: result.client_build,
                    client_general_capabilities,
                    client_bitmap_capabilities,
                    keyboard_layout: result.keyboard_layout,
                    keyboard_type: result.keyboard_type,
                    keyboard_subtype: result.keyboard_subtype,
                    keyboard_functional_keys_count: result.keyboard_functional_keys_count,
                    ime_file_name: result.ime_file_name.clone(),
                    desktop_scale_factor: result.desktop_scale_factor,
                    device_scale_factor: result.device_scale_factor,
                    performance_flags: result.performance_flags,
                    timezone_info: result.timezone_info.clone(),
                    auto_reconnect: is_auto_reconnect,
                    client_monitors: result.client_monitors.clone(),
                    client_desktop_size: result.client_desktop_size,
                    client_monitors_ex: result.client_monitors_ex.clone(),
                    routing_token: result.routing_token.clone(),
                    redirected_session_id: result
                        .client_cluster_data
                        .as_ref()
                        .filter(|cluster| {
                            cluster
                                .flags
                                .contains(ironrdp_pdu::gcc::RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID)
                        })
                        .map(|cluster| cluster.redirected_session_id),
                    password_cookie: result.password_cookie.clone(),
                    client_info_flags: result.client_info_flags,
                    alternate_shell: result.alternate_shell.clone(),
                    work_dir: result.work_dir.clone(),
                    peer_addr: self.connection_peer_addr,
                });
            });
        }

        #[cfg(feature = "egfx")]
        if let Some(gfx_handle) = display.gfx_handle.as_ref() {
            let mut server = gfx_handle
                .lock()
                .map_err(|_| ServerError::reason("graphics server", "GfxServerHandle mutex poisoned"))?;
            let core_limit = if self.egfx_core_frame_ack_limit {
                client_core_frame_ack_limit(&result.capabilities)
            } else {
                None
            };
            server.set_client_frame_ack_limit(core_limit);
        }
        if let Some(result) = with_connection_handler(self.connection_handler.as_ref(), |handler| {
            handler.on_remote_app_capabilities(acceptor.remote_app_capabilities())
        }) {
            result?;
        }

        Ok(is_auto_reconnect)
    }

    /// Admits the client of the first Connection Finalization and starts its session.
    ///
    /// A refused client gets no channel started.
    /// The static channels are prepared and started before the session takes them over.
    /// What they send on start goes out after the logon notification.
    async fn start_connection(
        &mut self,
        writer: &mut impl FramedWrite,
        mut result: AcceptorResult,
        acceptor: &mut Acceptor,
        #[cfg_attr(
            not(feature = "egfx"),
            expect(
                unused_mut,
                reason = "only the graphics pipeline is withdrawn from the display context"
            )
        )]
        mut display: DisplayContext,
        pending_udp_accept: Option<task::JoinHandle<Option<multitransport::UdpTransportHandle>>>,
    ) -> ServerResult<(ConnectionDriver, Activation)> {
        let is_auto_reconnect = self.begin_activation(writer, &result, acceptor, &display).await?;
        let mut static_channels = result
            .static_channels
            .take()
            .ok_or_else(|| ServerError::reason("first activation", "the acceptor returned no static channels"))?;
        let mut start_frames = Vec::new();

        // A client implementing the graphics pipeline sets RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL in its Client Core Data
        // (MS-RDPEGFX 1.5.1), so a client that didn't set it isn't offered the channel, and the display gets no EGFX
        // server to wait on.
        // The channel is found by the types this crate registers it under, so a GraphicsPipelineServer an embedder
        // wraps in its own dynamic channel processor is still offered.
        // INVARIANT: DRDYNVC hasn't started yet, so the channel is still pending, and closing it only unregisters it
        // without putting anything on the wire.
        // The flags come from the Basic Settings Exchange, which a reactivation doesn't repeat (MS-RDPBCGR 1.3.1.3), so
        // this happens once per connection.
        #[cfg(feature = "egfx")]
        if !result
            .client_early_capability_flags
            .contains(ironrdp_pdu::gcc::ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL)
        {
            display.gfx_handle = None;
            if let Some(drdynvc) = get_svc_processor_mut::<dvc::DrdynvcServer>(&mut static_channels)
                && let Some(channel_id) = crate::gfx::egfx_channel_id(drdynvc)
            {
                let _ = drdynvc.close_channel(channel_id);
                debug!("Not offering the graphics pipeline to a client that didn't advertise it");
            }
        }

        // A client can join the rdpsnd channel although it asked for no audio redirection, as some do for device
        // redirection, so the channel is left joined but never started: no Server Audio Formats PDU goes out, and the
        // sound handler is never asked to start.
        let audio_redirection = audio_redirection_wanted(result.client_info_flags);
        {
            // The dynamic audio channel is withdrawn before it is offered, for the same reason.
            if !audio_redirection {
                if let Some(drdynvc) = get_svc_processor_mut::<dvc::DrdynvcServer>(&mut static_channels)
                    && let Some(channel_id) = drdynvc.get_channel_id_by_type::<RdpsndDvcServer>()
                {
                    let _ = drdynvc.close_channel(channel_id);
                    debug!("Not offering AUDIO_PLAYBACK_DVC: the client asked for no audio redirection");
                }
            } else if static_channels.get_channel_id_by_type::<dvc::DrdynvcServer>().is_none()
                && let Some(rdpsnd) = get_svc_processor_mut::<RdpsndServer>(&mut static_channels)
            {
                rdpsnd.decline_dynamic_channel();
            }
            for (_channel_key, channel, channel_id) in static_channels.iter_by_key_mut() {
                debug!(?channel, ?channel_id, "Start");
                let Some(channel_id) = channel_id else {
                    continue;
                };
                if !audio_redirection && channel.channel_name() == RdpsndServer::NAME {
                    debug!(
                        flags = ?result.client_info_flags,
                        "Not starting rdpsnd: the client asked for no audio redirection"
                    );
                    continue;
                }
                let svc_responses = channel.start().map_err_kind("svc start", ServerErrorKind::Pdu)?;
                start_frames.push(
                    server_encode_svc_messages(svc_responses, channel_id, result.user_channel_id)
                        .map_err(ServerError::encode)?,
                );
            }
        }

        let mut builder = ServerActiveStageBuilder::new(static_channels, result.user_channel_id, result.io_channel_id);
        builder.message_channel_id = result.message_channel_id;
        builder.client_early_capability_flags = result.client_early_capability_flags;
        builder.autodetect = self.autodetect_enabled;
        builder.activation = negotiated_activation(&result, acceptor)?;
        let stage = builder.build();
        let mut conn = ConnectionDriver::new(stage, display, pending_udp_accept);

        // The user logs on once per connection, so a reactivation does not notify the client again.
        // UNTESTED: on request, a reactivation leaves `pending_logon_notification` as it was, so a notification the
        // embedder has not signalled yet is still sent on its later signal. When changing the reactivation path,
        // check that it neither clears nor refills that state.
        {
            let long_credentials = result.capabilities.iter().any(|capability| {
                matches!(
                    capability,
                    CapabilitySet::General(general)
                        if general.extra_flags.contains(GeneralExtraFlags::LONG_CREDENTIALS_SUPPORTED)
                )
            });
            let request = LogonNotificationRequest {
                client_info_flags: result.client_info_flags,
                long_credentials,
            };
            if self.logon_notification_on_request {
                conn.pending_logon_notification = Some(request);
            } else {
                self.send_logon_notification(&conn.stage, writer, request).await?;
            }
        }

        for frame in start_frames {
            writer
                .write_all(&frame)
                .await
                .map_err(|e| ServerError::io("write svc response", e))?;
        }

        Ok((
            conn,
            Activation {
                result,
                is_auto_reconnect,
            },
        ))
    }

    /// Admits the client of a reactivation's Connection Finalization and applies what it negotiated to the session.
    async fn reactivate_connection(
        &mut self,
        conn: &mut ConnectionDriver,
        writer: &mut impl FramedWrite,
        result: AcceptorResult,
        acceptor: &mut Acceptor,
    ) -> ServerResult<Activation> {
        let is_auto_reconnect = self.begin_activation(writer, &result, acceptor, &conn.display).await?;
        conn.reactivate(&result, acceptor)?;
        Ok(Activation {
            result,
            is_auto_reconnect,
        })
    }

    /// Runs one activation of the session: sets up what the client negotiated in it, then runs the client loop until
    /// it ends.
    async fn run_activation<R, W>(
        &mut self,
        conn: &mut ConnectionDriver,
        reader: &mut Framed<R>,
        writer: &mut Framed<W>,
        activation: Activation,
    ) -> ServerResult<LoopExit>
    where
        R: FramedRead,
        W: FramedWrite,
    {
        let Activation {
            result,
            is_auto_reconnect,
        } = activation;
        let mut update_codecs = UpdateEncoderCodecs::new();
        let mut surface_flags = CmdFlags::empty();
        let mut pointer_cache_size: u16 = 0;
        let mut color_pointer_cache_size: u16 = 0;
        // Absence means the client did not send a Large Pointer Capability Set at all,
        // which per MS-RDPBCGR 2.2.7.2.7 leaves the pointer size ceiling at 32x32 (the
        // base Color/New Pointer Update limit with no large-pointer flags set).
        let mut large_pointer_flags = LargePointerSupportFlags::empty();
        let mut omit_bitmap_compression_header = false;
        let max_request_size = client_max_request_size(self.opts.max_request_size, &result.capabilities);
        let reactivation = result.reactivation;
        for c in result.capabilities {
            match c {
                CapabilitySet::General(c) => {
                    omit_bitmap_compression_header =
                        c.extra_flags.contains(GeneralExtraFlags::NO_BITMAP_COMPRESSION_HDR);
                    let fastpath = c.extra_flags.contains(GeneralExtraFlags::FASTPATH_OUTPUT_SUPPORTED);
                    if !fastpath {
                        return Err(ServerError::unsupported("Fastpath output"));
                    }
                }
                CapabilitySet::Bitmap(b) => {
                    if !b.desktop_resize_flag {
                        debug!("Desktop resize is not supported by the client");
                    }

                    let client_size = DesktopSize {
                        width: b.desktop_width,
                        height: b.desktop_height,
                    };
                    if reactivation {
                        // The server chose the desktop size of a Deactivation-Reactivation Sequence in its Demand
                        // Active PDU, and the display already has it. A client such as mstsc confirms the size it
                        // connected at, which must not resize the display back.
                        debug!(?client_size, "Client confirmed reactivation");
                        continue;
                    }
                    let display_size = self.display.lock().await.request_initial_size(client_size).await;

                    // It's problematic when the client didn't resize, as we send bitmap updates that don't fit.
                    // The client will likely drop the connection.
                    if (!b.desktop_resize_flag && client_size != display_size)
                        || client_size.width < display_size.width
                        || client_size.height < display_size.height
                    {
                        // TODO: we may have different behaviour instead, such as clipping or scaling?
                        warn!(?client_size, ?display_size, "Client size differs from the server size");
                    }
                }
                CapabilitySet::SurfaceCommands(c) => {
                    surface_flags = c.flags;
                }
                CapabilitySet::BitmapCodecs(BitmapCodecs(codecs)) => {
                    if let Some(remotefx) = pick_remotefx_codec(
                        self.opts.remotefx_entropy_coder,
                        &codecs,
                        self.opts.has_remote_fx(),
                        self.opts.has_image_remote_fx(),
                    ) {
                        update_codecs.set_remotefx_codec(Some(remotefx));
                        update_codecs.set_remotefx_quant(self.opts.remotefx_quant.clone());
                    }

                    for codec in codecs {
                        match codec.property {
                            #[cfg(feature = "nscodec")]
                            CodecProperty::NsCodec(client_ns) if self.opts.has_nscodec() => {
                                // The client advertises the *maximum* color-loss
                                // level it accepts (MS-RDPNSC 2.2.1); the level
                                // actually used travels in every bitmap stream.
                                // Encode at the lower of the server's and the
                                // client's, so a server asking for level 1 gets
                                // lossless output.
                                let level = self
                                    .opts
                                    .nscodec_color_loss_level()
                                    .map_or(client_ns.color_loss_level, |server| {
                                        server.min(client_ns.color_loss_level)
                                    })
                                    .clamp(1, 7);
                                update_codecs.set_nscodec(Some((codec.id, level)));
                            }
                            CodecProperty::NsCodec(_) => (),
                            #[cfg(feature = "qoi")]
                            CodecProperty::Qoi if self.opts.has_qoi() => {
                                update_codecs.set_qoi(Some(codec.id));
                            }
                            #[cfg(feature = "qoiz")]
                            CodecProperty::QoiZ if self.opts.has_qoiz() => {
                                update_codecs.set_qoiz(Some(codec.id));
                            }
                            _ => (),
                        }
                    }
                }
                CapabilitySet::Pointer(p) => {
                    // MS-RDPBCGR 2.2.7.1.5: pointerCacheSize is the client's advertised cache
                    // size for the New Pointer Update specifically (colorPointerCacheSize is
                    // the separate, always-supported Color Pointer Update cache). A zero or
                    // absent pointerCacheSize means the client did not advertise New Pointer
                    // Update support at all, so `UpdateEncoder` must not emit RGBAPointer, and
                    // must not reference a cache slot via CachedPointer either, since nothing
                    // else in this crate populates that cache via the Color Pointer Update.
                    pointer_cache_size = p.pointer_cache_size;
                    color_pointer_cache_size = p.color_pointer_cache_size;
                }
                CapabilitySet::LargePointer(lp) => {
                    // MS-RDPBCGR 2.2.7.2.7: LARGE_POINTER_FLAG_96x96 raises the Color/New
                    // Pointer Update ceiling from 32x32 to 96x96; LARGE_POINTER_FLAG_384x384
                    // additionally unlocks the dedicated Fast-Path Large Pointer Update, up to
                    // 384x384. `UpdateEncoder` uses these flags to decide which pointer
                    // updates it can send at all, and at what size.
                    large_pointer_flags = lp.flags;
                }
                _ => {}
            }
        }

        if !result.input_events.is_empty() {
            debug!("Handling input event backlog from acceptor sequence");
            self.handle_input_backlog(conn, writer, result.input_events).await?;
        }

        let desktop_size = self.display.lock().await.size().await;
        let mut encoder = UpdateEncoder::new(
            desktop_size,
            surface_flags,
            update_codecs,
            max_request_size,
            pointer_cache_size,
            color_pointer_cache_size,
            large_pointer_flags,
        )?;
        if omit_bitmap_compression_header {
            encoder.omit_bitmap_compression_header();
        }
        conn.display.max_pointer_size = encoder.max_pointer_size();
        conn.display.pointer_cache_size = pointer_cache_size;
        conn.display.color_pointer_cache_size = color_pointer_cache_size;

        // By default every connection gets a cookie at activation. On request, only one that came
        // back with a verified cookie does.
        if !self.auto_reconnect_on_request || is_auto_reconnect {
            self.send_next_auto_reconnect_cookie(conn, writer).await?;
        }

        // A reactivation pass keeps an unfinished accept, so a failure response that arrives after the reactivation
        // still stops it instead of leaving it to hold its socket until `multitransport::UDP_ACCEPT_TIMEOUT`
        // (`a_failure_after_a_reactivation_stops_the_udp_accept` in ironrdp-testsuite-extra).
        conn.pending_udp_accept =
            Self::drop_declined_udp_accept(conn.pending_udp_accept.take(), result.multitransport_response_success);

        self.client_loop(conn, reader, writer, encoder).await
    }

    /// A failure hrResponse (E_ABORT) means the client could not establish
    /// the multitransport connection (MS-RDPBCGR 2.2.15.2), so no UDP
    /// handshake is coming. Stop the accept now instead of holding the
    /// socket until `multitransport::UDP_ACCEPT_TIMEOUT` and then reporting a
    /// timeout. No response at all leaves it running: the client may still be
    /// bringing UDP up.
    fn drop_declined_udp_accept<T>(
        pending_udp_accept: Option<task::JoinHandle<T>>,
        multitransport_response_success: Option<bool>,
    ) -> Option<task::JoinHandle<T>> {
        match pending_udp_accept {
            Some(handle) if multitransport_response_success == Some(false) => {
                handle.abort();
                debug!("Client could not establish the UDP multitransport connection, continuing TCP-only");
                None
            }
            other => other,
        }
    }

    /// Processes the frames the client sent while the acceptor finished the activation, as the client loop would have.
    async fn handle_input_backlog(
        &mut self,
        conn: &mut ConnectionDriver,
        writer: &mut impl FramedWrite,
        frames: Vec<Vec<u8>>,
    ) -> ServerResult<()> {
        for frame in frames {
            match Action::from_fp_output_header(frame[0]) {
                Ok(Action::FastPath) => {
                    let outputs = conn.process(Action::FastPath, &frame)?;
                    self.execute_connection_outputs(conn, writer, None, outputs).await?;
                }

                Ok(Action::X224) => {
                    let _ = self.handle_x224(conn, writer, &frame).await;
                }

                // the frame here is always valid, because otherwise it would
                // have failed during the acceptor loop
                Err(_) => unreachable!(),
            }
        }

        Ok(())
    }

    async fn handle_x224(
        &mut self,
        conn: &mut ConnectionDriver,
        writer: &mut impl FramedWrite,
        frame: &[u8],
    ) -> ServerResult<bool> {
        let outputs = conn.process(Action::X224, frame)?;
        self.execute_connection_outputs(conn, writer, None, outputs).await
    }

    async fn execute_connection_outputs(
        &mut self,
        conn: &mut ConnectionDriver,
        writer: &mut impl FramedWrite,
        mut encoder: Option<&mut UpdateEncoder>,
        outputs: Vec<ServerActiveStageOutput>,
    ) -> ServerResult<bool> {
        for output in outputs {
            match output {
                ServerActiveStageOutput::Redraw(area) => {
                    // Once the graphics pipeline has a surface, the embedder can draw the output or a RemoteApp window
                    // from it at any time, and the server keeps none of those pixels, so only the display can send
                    // them again.
                    #[cfg(feature = "egfx")]
                    let has_surface = match conn.display.gfx_handle.as_ref() {
                        Some(gfx_handle) => gfx_handle
                            .lock()
                            .map_err(|_| ServerError::reason("graphics server", "GfxServerHandle mutex poisoned"))?
                            .surface_ids()
                            .next()
                            .is_some(),
                        None => false,
                    };
                    #[cfg(not(feature = "egfx"))]
                    let has_surface = false;
                    // Only the client loop has an encoder.
                    if let Some(encoder) = encoder.as_deref_mut() {
                        if core::mem::take(&mut conn.pipeline_drew) {
                            encoder.mark_framebuffer_outdated();
                        }
                        if !has_surface && encoder.can_redraw() {
                            Self::write_encoded_updates(writer, &mut Vec::new(), encoder.redraw(&area)).await?;
                            continue;
                        }
                        // What the display sends again mustn't be compared with the kept desktop and filtered out.
                        encoder.discard_framebuffer();
                    }
                    self.display.lock().await.request_redraw(area);
                }
                ServerActiveStageOutput::ResponseFrame(frame) => writer
                    .write_all(&frame)
                    .await
                    .map_err(|e| ServerError::io("write protocol response", e))?,
                ServerActiveStageOutput::TunnelData { sub_headers, data } => {
                    let transport = conn
                        .udp_transport
                        .as_ref()
                        .ok_or_else(|| ServerError::reason("UDP output", "transport unavailable"))?;
                    transport
                        .send_message(ironrdp_rdpeudp_tokio::TunnelMessage { sub_headers, data })
                        .await;
                }
                ServerActiveStageOutput::MultitransportFailed => {
                    if let Some(accept) = conn.pending_udp_accept.as_ref() {
                        accept.abort();
                    }
                }
                ServerActiveStageOutput::Keyboard(event) => {
                    self.handler.lock().await.keyboard(event);
                }
                ServerActiveStageOutput::Mouse(event) => self.handler.lock().await.mouse(event),
                ServerActiveStageOutput::AdvancedInputOpened => self.handler.lock().await.advanced_input_opened(),
                ServerActiveStageOutput::DisplayLayout(layout) => self.display.lock().await.request_layout(layout),
                ServerActiveStageOutput::DisplaySuppressed(suppressed) => {
                    conn.display.display_suppressed.store(suppressed, Ordering::Relaxed);
                }
                ServerActiveStageOutput::AutoDetect(measurement) => conn.display.autodetect.publish(measurement),
                ServerActiveStageOutput::RotateAutoReconnectCookie => {
                    // UNTESTED: that the hourly deadline in the connection loop reaches this arm.
                    // The rotation is sent only under TLS or Hybrid security, which the in-process connection tests
                    // don't run.
                    // Only the session's side of it, when it is due, is tested.
                    // When changing the loop's timer arm, check with a TLS server and tokio's clock paused that a
                    // rotation follows an hour later.
                    self.rotate_auto_reconnect_cookie(conn, writer).await?;
                }
                ServerActiveStageOutput::Disconnect => return Ok(true),
                output => warn!(?output, "Unhandled session output"),
            }
        }
        Ok(false)
    }

    async fn accept_finalize<S>(
        &mut self,
        local_addr: Option<SocketAddr>,
        framed: TokioFramed<S>,
        mut acceptor: Acceptor,
    ) -> ServerResult<TokioFramed<S>>
    where
        S: AsyncRead + AsyncWrite + Sync + Send + Unpin,
    {
        acceptor.set_accept_auto_reconnect(self.takes_auto_reconnect_attempts());
        let display = self.attach_channels(&mut acceptor).await;
        let udp_bind_addr = self
            .opts
            .udp_bind_addr
            .map(|bind| multitransport::sideband_bind_addr(bind, local_addr));
        let tls_config = self
            .opts
            .security
            .tls_acceptor()
            .map(|acceptor| Arc::clone(acceptor.config()));

        let mut pending_udp_accept = None;
        let (mut framed, result) = self
            .finalize(
                framed,
                &mut acceptor,
                udp_bind_addr,
                tls_config.clone(),
                &mut pending_udp_accept,
            )
            .await?;
        let started = self
            .start_connection(&mut framed, result, &mut acceptor, display, pending_udp_accept)
            .await;
        let (mut conn, mut activation) = match started {
            Ok(started) => started,
            Err(error) => return Err(self.close_after_error(framed, error).await),
        };
        loop {
            let (mut reader, mut writer) = split_tokio_framed(framed);
            let exit = self
                .run_activation(&mut conn, &mut reader, &mut writer, activation)
                .await;
            framed = unsplit_tokio_framed(reader, writer);
            let exit = match exit {
                Ok(exit) => exit,
                Err(error) => return Err(self.close_after_error(framed, error).await),
            };
            match exit {
                LoopExit::DeactivationReactivation { desktop_size } => {
                    // The static channels stay with the session: a reactivation does not repeat the channel
                    // connection, so their state carries over, which keeps the session consistent across a client
                    // resize.
                    acceptor = Acceptor::new_deactivation_reactivation(acceptor, desktop_size)
                        .map_err_kind("deactivation-reactivation acceptor", ServerErrorKind::Connector)?;
                    let result;
                    (framed, result) = self
                        .finalize(
                            framed,
                            &mut acceptor,
                            udp_bind_addr,
                            tls_config.clone(),
                            &mut conn.pending_udp_accept,
                        )
                        .await?;
                    let reactivated = self
                        .reactivate_connection(&mut conn, &mut framed, result, &mut acceptor)
                        .await;
                    activation = match reactivated {
                        Ok(activation) => activation,
                        Err(error) => return Err(self.close_after_error(framed, error).await),
                    };
                }
                LoopExit::Disconnect => return Ok(framed),
                LoopExit::Redirected => {
                    // The client terminates the connection once it has processed the Server Redirection PDU
                    // (MS-RDPBCGR 3.2.5.13.1). Closing it first can fail a write the client has in flight before it
                    // reads the PDU, so whatever it still sends is discarded until it disconnects.
                    let _ = Box::pin(tokio::time::timeout(REDIRECTION_CLOSE_TIMEOUT, async {
                        while framed.read_pdu().await.is_ok() {}
                    }))
                    .await;
                    return Ok(framed);
                }
            }
        }
    }

    /// Closes a connection that ends with `error`, and returns the error.
    ///
    /// The server may have sent a last PDU before the error, such as the Set Error Info PDU of a refusal or of a
    /// display error. It closes as on a normal disconnect, and waits for the client to close its side. A client that
    /// has already gone ends the wait at once.
    async fn close_after_error<S>(&self, framed: TokioFramed<S>, error: ServerError) -> ServerError
    where
        S: AsyncRead + AsyncWrite + Sync + Send + Unpin,
    {
        let (inner, _) = framed.into_inner();
        close_after_last_pdu(inner, self.error_close_timeout).await;
        error
    }

    /// Drives one Connection Finalization on `framed`.
    ///
    /// The first time the acceptor sends an Initiate Multitransport Request, this spawns the UDP accept into
    /// `pending_udp_accept` rather than awaiting it: it runs synchronously as part of finalize, and establishing the
    /// sideband transport must never block the RDP handshake finalize itself is driving.
    async fn finalize<S>(
        &mut self,
        framed: TokioFramed<S>,
        acceptor: &mut Acceptor,
        udp_bind_addr: Option<SocketAddr>,
        tls_config: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
        pending_udp_accept: &mut Option<task::JoinHandle<Option<multitransport::UdpTransportHandle>>>,
    ) -> ServerResult<(TokioFramed<S>, AcceptorResult)>
    where
        S: AsyncRead + AsyncWrite + Sync + Send + Unpin,
    {
        // Bounded: see `FINALIZE_TIMEOUT`. The bound belongs on THIS call
        // and not on `accept_finalize` itself or its callers — the loop
        // there also runs `run_activation`, which drives the entire live
        // session, so a timeout hoisted any higher would cap session
        // length. Applying it per pass also gives a
        // deactivation-reactivation its own budget rather than sharing one
        // with the initial handshake.
        //
        // Always the `_with_multitransport` driver rather than branching
        // on whether UDP is configured: when it is not, `acceptor` never
        // has a request to report (`set_multitransport_offer` was never
        // called, see `PendingConnection::new`), so the handler below
        // simply never runs and this is exactly `accept_finalize`'s own
        // behavior.
        let finalize =
            ironrdp_acceptor::accept_finalize_with_handlers(framed, acceptor, self, async |request, _soft_sync| {
                // Defensive only: reached only if the acceptor sent a
                // request despite one of these being unset, which
                // `PendingConnection::new`'s gate should prevent.
                let (Some(udp_bind_addr), Some(tls_config)) = (udp_bind_addr, tls_config.clone()) else {
                    return;
                };
                *pending_udp_accept = Some(task::spawn(async move {
                    multitransport::accept(udp_bind_addr, tls_config, &request).await
                }));
            });
        match tokio::time::timeout(FINALIZE_TIMEOUT, finalize).await {
            Ok(res) => res.map_err_kind("failed to accept client during finalize", ServerErrorKind::Connector),
            Err(_) => {
                warn!(
                    timeout = ?FINALIZE_TIMEOUT,
                    "Client stopped responding during the finalize handshake, dropping the connection"
                );
                Err(ServerError::io(
                    "timed out waiting for the client during finalize",
                    std::io::Error::from(std::io::ErrorKind::TimedOut),
                ))
            }
        }
    }

    pub fn set_credentials(&mut self, creds: Option<Credentials>) {
        debug!(?creds, "Changing credentials");
        self.creds = creds.map(|creds| vec![creds]);
    }

    /// Accept any of `creds` from the next connection on; a running session is not affected.
    ///
    /// CredSSP checks the client's password against the entry with its user name.
    /// ClientInfo credentials must match one of the entries.
    /// Give each user name one entry: with several, CredSSP checks only the first, while a ClientInfo logon matches
    /// any of them.
    /// An empty list accepts no one.
    ///
    /// A [`CredentialValidator`] runs after this check, not instead of it.
    /// To leave ClientInfo logons to the validator alone, use [`Self::set_credentials`] with `None`.
    /// With `CredsspBackend::Windows`, the operating system checks CredSSP logons and the list applies to
    /// ClientInfo logons only.
    pub fn set_credential_list(&mut self, creds: Vec<Credentials>) {
        debug!(count = creds.len(), "Changing credentials");
        self.creds = Some(creds);
    }

    /// Selects the CredSSP authentication provider for subsequent connections.
    ///
    /// Defaults to [`CredsspBackend::Rust`].
    /// This does not change transport security or replace the credential validator.
    pub fn set_credssp_backend(&mut self, backend: CredsspBackend) {
        self.credssp_backend = backend;
    }

    /// Tell the server which local address the next client reached, for
    /// connections driven through [`Self::run_connection`] or
    /// [`Self::run_connection_with`]. [`Self::run`] sets it itself.
    ///
    /// When the UDP transport address (see
    /// [`RdpServerBuilder::with_udp_transport`](crate::RdpServerBuilder::with_udp_transport))
    /// has an unspecified IP, the sideband socket binds to this address
    /// instead. A socket bound to the unspecified address replies from
    /// whichever local address the routing table picks, and on a host with
    /// several addresses (IPv6 temporary addresses, for example) that is not
    /// always the one the client sent to. The client then drops the replies
    /// and the UDP handshake never completes.
    ///
    /// Cleared when the connection ends.
    pub fn set_connection_local_addr(&mut self, addr: Option<SocketAddr>) {
        self.connection_local_addr = addr;
    }

    #[cfg(feature = "__test")]
    #[doc(hidden)]
    pub fn connection_local_addr_for_test(&self) -> Option<SocketAddr> {
        self.connection_local_addr
    }

    /// Sets how long the server waits for the client to close a connection, after an error and at the end of a session
    /// alike.
    #[cfg(feature = "__test")]
    #[doc(hidden)]
    pub fn set_close_timeout_for_test(&mut self, timeout: Duration) {
        self.error_close_timeout = timeout;
        self.close_timeout = timeout;
    }
}

fn validate_bound_display_size(negotiated_size: DesktopSize, bound_size: DesktopSize) -> Result<(), ConnectorError> {
    if bound_size == negotiated_size {
        Ok(())
    } else {
        Err(ConnectorError::reason(
            "bound display dimensions differ from negotiated dimensions",
            format!("negotiated {negotiated_size:?}, bound {bound_size:?}"),
        ))
    }
}

async fn resolve_authenticated_credentials(
    credential_validator: Option<Arc<dyn CredentialValidator>>,
    received_credentials: Option<&ReceivedCredentials>,
) -> ServerResult<Option<&Credentials>> {
    if let Some(received) = received_credentials {
        let creds = &received.credentials;
        if let Some(validator) = credential_validator {
            match validator.validate_received(creds, received.origin).await {
                Ok(CredentialDecision::Accept) => {
                    debug!("Credential validation accepted");
                    Ok(Some(creds))
                }
                Ok(CredentialDecision::Reject) => {
                    warn!("Credential validation rejected");
                    Err(ServerError::reason("credential validation", "rejected by validator"))
                }
                Err(e) => {
                    error!(error = %e, "Credential validator backend error");
                    Err(ServerError::custom("credential validation", e))
                }
            }
        } else {
            Ok(Some(creds))
        }
    } else {
        debug!("Skipping credential validation (no credentials in AcceptorResult)");
        Ok(None)
    }
}

/// The values the activation that produced `result` negotiated, for the connection's session.
fn negotiated_activation(result: &AcceptorResult, acceptor: &Acceptor) -> ServerResult<NegotiatedActivation> {
    let remote_app = acceptor.remote_app_capabilities();
    let mut activation = NegotiatedActivation::default();
    activation.rail = remote_app.map(|remote_app| remote_app.rail.clone());
    activation.window_list = remote_app.map(|remote_app| remote_app.window_list.clone());
    activation.max_graphics_size = client_graphics_limit(&result.capabilities)?;
    activation.soft_sync_negotiated = result
        .multitransport_flags
        .contains(ironrdp_pdu::gcc::MultiTransportFlags::SOFT_SYNC_TCP_TO_UDP);
    activation.multitransport_response_success = result.multitransport_response_success;
    Ok(activation)
}

/// The client's Multifragment Update MaxRequestSize (MS-RDPBCGR 2.2.7.2.6), when it sent one.
fn client_graphics_limit(capabilities: &[CapabilitySet]) -> ServerResult<Option<usize>> {
    capabilities
        .iter()
        .find_map(|capability| match capability {
            CapabilitySet::MultiFragmentUpdate(capability) => Some(usize::try_from(capability.max_request_size)),
            _ => None,
        })
        .transpose()
        .map_err(|error| ServerError::custom("client graphics limit", error))
}

/// Returns the processor of type `T` among `channels`.
fn get_svc_processor_mut<T: SvcProcessor + 'static>(channels: &mut StaticChannelSet) -> Option<&mut T> {
    channels
        .get_by_type_mut::<T>()
        .and_then(|svc| svc.channel_processor_downcast_mut())
}

/// Whether a client's Info Packet flags let its audio be redirected to it, per MS-RDPBCGR [2.2.1.11.1.1] Info Packet
/// (TS_INFO_PACKET): not under INFO_NOAUDIOPLAYBACK, where audio redirection MUST NOT take place, and not under
/// INFO_REMOTECONSOLEAUDIO, which asks for the audio to be played on the server.
///
/// [2.2.1.11.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/732394f5-e2b5-4ac5-8a0a-35345386b0d1
#[cfg_attr(feature = "__test", visibility::make(pub))]
fn audio_redirection_wanted(flags: rdp::client_info::ClientInfoFlags) -> bool {
    !flags.intersects(
        rdp::client_info::ClientInfoFlags::NO_AUDIO_PLAYBACK | rdp::client_info::ClientInfoFlags::REMOTE_CONSOLE_AUDIO,
    )
}

/// Tells the client why the session ends: sends `error_info` in a Set Error Info PDU ([MS-RDPBCGR 2.2.5.1.1]),
/// best-effort. A client that did not set RNS_UD_CS_SUPPORT_ERRINFO_PDU is not sent the PDU ([MS-RDPBCGR 3.3.5.7.1]).
/// `reason` names the reason in the logs.
///
/// [MS-RDPBCGR 2.2.5.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/a21a1bd9-2303-49c1-90ec-3932435c248c
/// [MS-RDPBCGR 3.3.5.7.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/e895ef8f-829a-4166-ad29-7d64d200c136
async fn send_error_info(
    stage: &ServerActiveStage,
    writer: &mut impl FramedWrite,
    error_info: ErrorInfo,
    reason: &str,
) {
    match stage.encode_error_info(error_info) {
        Ok(None) => {
            debug!(
                reason,
                "Client did not opt into Set Error Info PDUs; disconnecting without the reason"
            );
        }
        Ok(Some(bytes)) => {
            if let Err(error) = writer.write_all(&bytes).await {
                debug!(%error, reason, "Could not send the reason; disconnecting anyway");
            }
        }
        Err(error) => {
            warn!(%error, reason, "Could not encode the reason; disconnecting anyway");
        }
    }
}

/// Ends a server-initiated disconnection as [MS-RDPBCGR 1.3.1.4.3] describes, best-effort: `error_info` in a Set Error
/// Info PDU for a client that opted into it (see [`send_error_info`]), then the MCS Disconnect Provider Ultimatum.
/// `reason` names the reason in the logs.
///
/// [MS-RDPBCGR 1.3.1.4.3]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/43ad66ef-67ac-4034-ad70-8fda54eb5115
async fn send_reason_and_ultimatum(
    stage: &ServerActiveStage,
    writer: &mut impl FramedWrite,
    error_info: ErrorInfo,
    reason: &str,
) {
    send_error_info(stage, writer, error_info, reason).await;
    send_disconnect_ultimatum(writer, mcs::DisconnectReason::ProviderInitiated).await;
}

/// Sends the reason for closing the connection, best-effort ([MS-RDPBCGR 3.1.5.1.1] Sending of MCS Disconnect Provider
/// Ultimatum PDU).
///
/// It tells a client that gets no Set Error Info PDU that the server ended the session on purpose.
/// FreeRDP takes a connection that closes without it for a network failure and reconnects.
///
/// [MS-RDPBCGR 3.1.5.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/3efcb3f7-8fa5-488b-8388-bf4d32004b8c
async fn send_disconnect_ultimatum(writer: &mut impl FramedWrite, reason: mcs::DisconnectReason) {
    match encode_disconnect_provider_ultimatum(reason) {
        Ok(bytes) => {
            if let Err(error) = writer.write_all(&bytes).await {
                debug!(%error, "Could not send the Disconnect Provider Ultimatum; disconnecting anyway");
            }
        }
        Err(error) => {
            warn!(%error, "Could not encode the Disconnect Provider Ultimatum; disconnecting anyway");
        }
    }
}

/// Closes a connection that the server ends, so that the client can still read the last PDUs sent on it.
///
/// It shuts the stream down, then reads and discards what the client still sends until the client closes its side or
/// `timeout` passes.
/// A socket closed while the client is still sending answers that data with a reset, and the client's next write
/// fails.
/// FreeRDP takes the failed write for a lost connection, so it never processes the PDUs already waiting to be read, and
/// it reconnects.
async fn close_after_last_pdu<S>(mut stream: S, timeout: Duration)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let deadline = tokio::time::Instant::now() + timeout;
    match tokio::time::timeout_at(deadline, stream.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            debug!(%error, "Shutdown before closing the connection failed");
            return;
        }
        Err(_) => {
            debug!("Shutdown before closing the connection timed out");
            return;
        }
    }
    let mut discarded = [0u8; 1024];
    let drain = async { while matches!(stream.read(&mut discarded).await, Ok(1..)) {} };
    if tokio::time::timeout_at(deadline, drain).await.is_err() {
        debug!("The client did not close the connection in time");
    }
}

/// Encodes DRDYNVC messages, such as those a dynamic channel sends, for the client.
fn encode_drdynvc(stage: &ServerActiveStage, messages: Vec<SvcMessage>) -> ServerResult<Vec<u8>> {
    stage
        .process_svc_processor_messages(SvcProcessorMessages::<dvc::DrdynvcServer>::new(messages))
        .map_err_kind("encode DRDYNVC messages", ServerErrorKind::Session)
}

/// The [`ConnectionHandler`] shared between `run`'s live connection and a
/// [`ConnectionPolicy::Preempt`] candidate.
type SharedConnectionHandler = Rc<RefCell<Box<dyn ConnectionHandler>>>;

/// Refuses the CredSSP logon of `pending` when the handler asks to, see
/// [`ConnectionHandler::logon_refusal`]. The handler is asked only when CredSSP can run.
fn refuse_logon_if_asked(
    pending: &mut PendingConnection,
    handler: Option<&SharedConnectionHandler>,
    peer: Option<SocketAddr>,
) {
    if !matches!(pending.security, RdpServerSecurity::Hybrid(_)) {
        return;
    }
    if let Some(status) = peer.and_then(|peer| with_connection_handler(handler, |h| h.logon_refusal(peer)).flatten()) {
        debug!(?peer, ?status, "Refusing the logon as the handler asked");
        pending.acceptor.refuse_logon(status);
    }
}

/// Call into the shared handler, if one is installed.
///
/// The only way the server reaches the handler. The borrow lives exactly as
/// long as `f`, and `f` is a synchronous closure, so it cannot be held across
/// an `.await` -- the compiler, not a convention, rules out the live
/// connection and a candidate holding it at the same time on this
/// single-threaded server.
fn with_connection_handler<R>(
    handler: Option<&SharedConnectionHandler>,
    f: impl FnOnce(&mut dyn ConnectionHandler) -> R,
) -> Option<R> {
    handler.map(|h| f(h.borrow_mut().as_mut()))
}

/// Refuses the client: The access-denied Set Error Info PDU for a client that opted into it ([MS-RDPBCGR 3.3.5.7.1.1]
/// User Authorization Failures), then the MCS Disconnect Provider Ultimatum, as for a server-side disconnection
/// ([MS-RDPBCGR 1.3.1.4.3] Administrator-Initiated on Server).
///
/// A client without error-info support gets only the ultimatum, which tells it that the server ended the connection on
/// purpose.
/// FreeRDP takes a connection that closes without it for a network failure and reconnects into the same refusal.
///
/// [MS-RDPBCGR 3.3.5.7.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/26043070-85f8-4ee8-8721-d7f013c755ca
/// [MS-RDPBCGR 1.3.1.4.3]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/43ad66ef-67ac-4034-ad70-8fda54eb5115
async fn send_access_denied(acceptor: &Acceptor, writer: &mut impl FramedWrite) -> ServerResult<()> {
    let mut buf = WriteBuf::new();
    let written = acceptor
        .encode_access_denied(&mut buf)
        .map_err_kind("encode access denied", ServerErrorKind::Connector)?;
    if written != 0 {
        writer
            .write_all(&buf[..written])
            .await
            .map_err(|e| ServerError::io("write access denied", e))?;
    }
    send_disconnect_ultimatum(writer, mcs::DisconnectReason::ProviderInitiated).await;
    Ok(())
}

/// Bytes of replies to client PDUs that may wait in the [`OutboundQueue`].
/// Above it the client loop reads no more client PDUs until the queue drains
/// below it, so a client that sends requests and does not read cannot grow
/// the queue without limit.
#[cfg_attr(feature = "__test", visibility::make(pub))]
const MAX_QUEUED_REPLY_BYTES: usize = 1024 * 1024;

/// Outbound PDUs of one client loop, in the order they were queued.
#[derive(Default)]
#[cfg_attr(feature = "__test", visibility::make(pub))]
struct OutboundQueue {
    pending: RefCell<VecDeque<QueuedPdu>>,
    /// Bytes queued and not yet fully written.
    ///
    /// INVARIANT: Equals the sum of the lengths of the PDUs in `pending` and of the PDU being written, so
    /// `write_queued` can subtract a PDU's length once it is done with it.
    queued_bytes: core::cell::Cell<usize>,
    /// The part of `queued_bytes` that replies to client PDUs.
    ///
    /// INVARIANT: As for `queued_bytes`, counting only the PDUs whose `reply` is set.
    queued_reply_bytes: core::cell::Cell<usize>,
    /// Write what is queued, then stop.
    finishing: core::cell::Cell<bool>,
    /// The writer stopped (write error, or finished).
    closed: core::cell::Cell<bool>,
    pushed: tokio::sync::Notify,
    /// A PDU was written.
    written: tokio::sync::Notify,
    /// Count of PDUs written to the transport.
    /// The heartbeat loop compares it across ticks to honor the idle-only SHOULD of MS-RDPBCGR 2.2.16.1,
    /// ["Server Heartbeat PDU"]: a changed count means ordinary traffic already served as the liveness signal.
    ///
    /// ["Server Heartbeat PDU"]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/86db1222-6b5c-4001-9923-6b292e1ccb47
    writes: core::cell::Cell<u64>,
}

struct QueuedPdu {
    bytes: Vec<u8>,
    /// A reply to a client PDU.
    reply: bool,
    completion: Option<WriteCompletion>,
}

/// The producer side of a queued write that completes after the transport write.
enum WriteCompletion {
    /// A [`ServerEvent::StaticChannelWithCompletion`] write.
    StaticChannel {
        channel_id: u16,
        completion: oneshot::Sender<()>,
        /// INVARIANT: Retained until the transport write completes or the PDU is discarded.
        _permit: tokio::sync::OwnedSemaphorePermit,
        is_current: Box<dyn Fn() -> bool + Send>,
    },
    /// A [`ServerEvent::DynamicChannelWithCompletion`] write.
    DynamicChannel {
        channel_id: u32,
        completion: oneshot::Sender<()>,
        /// INVARIANT: Retained until the transport write completes or the PDU is discarded.
        _permit: tokio::sync::OwnedSemaphorePermit,
        is_current: Box<dyn Fn() -> bool + Send>,
    },
    /// A [`ServerEvent::ClipboardWithCompletion`] or [`ServerEvent::ClipboardWithValidity`] write.
    /// Dropping the receiver does not cancel it once queued.
    Clipboard(oneshot::Sender<()>),
    /// A [`ServerEvent::RdpsndWithValidity`] write; retains its permit until written or dropped.
    Rdpsnd(tokio::sync::OwnedSemaphorePermit),
    /// A [`ServerEvent::WindowingOrders`] batch. Dropping it reports
    /// [`WindowingOrdersStatus::NotStarted`] before the write starts, and an
    /// error after.
    WindowingOrders(WindowingOrders),
}

impl WriteCompletion {
    /// The producer no longer wants the PDU.
    fn is_canceled(&self) -> bool {
        match self {
            Self::StaticChannel {
                completion, is_current, ..
            }
            | Self::DynamicChannel {
                completion, is_current, ..
            } => completion.is_closed() || !is_current(),
            Self::Clipboard(_) | Self::Rdpsnd(_) => false,
            Self::WindowingOrders(request) => request.completion.as_ref().is_none_or(oneshot::Sender::is_closed),
        }
    }

    fn start(&mut self) {
        if let Self::WindowingOrders(request) = self {
            request.started = true;
        }
    }

    fn written(self) {
        match self {
            Self::StaticChannel {
                channel_id, completion, ..
            } => {
                if completion.send(()).is_err() {
                    trace!(channel_id, "Static channel producer stopped waiting for dispatch");
                }
            }
            Self::DynamicChannel {
                channel_id, completion, ..
            } => {
                if completion.send(()).is_err() {
                    trace!(channel_id, "Dynamic channel producer stopped waiting for dispatch");
                }
            }
            Self::Clipboard(completion) => {
                if completion.send(()).is_err() {
                    trace!("Clipboard producer stopped waiting for dispatch");
                }
            }
            Self::Rdpsnd(_permit) => {}
            Self::WindowingOrders(mut request) => request.complete(Ok(WindowingOrdersStatus::Written)),
        }
    }
}

impl OutboundQueue {
    fn push(&self, bytes: Vec<u8>, reply: bool, completion: Option<WriteCompletion>) -> std::io::Result<()> {
        if self.closed.get() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "the connection writer stopped",
            ));
        }
        self.queued_bytes.set(self.queued_bytes.get() + bytes.len());
        if reply {
            self.queued_reply_bytes.set(self.queued_reply_bytes.get() + bytes.len());
        }
        self.pending.borrow_mut().push_back(QueuedPdu {
            bytes,
            reply,
            completion,
        });
        self.pushed.notify_one();
        Ok(())
    }

    /// Waits until `done` holds, re-checked after each written PDU, or the
    /// writer stopped.
    async fn wait_until(&self, done: impl Fn(&Self) -> bool) {
        loop {
            let written = self.written.notified();
            if done(self) || self.closed.get() {
                return;
            }
            written.await;
        }
    }

    /// The bytes queued and not yet fully written, and the part of them that replies to client PDUs.
    #[cfg(feature = "__test")]
    pub fn queued_bytes(&self) -> (usize, usize) {
        (self.queued_bytes.get(), self.queued_reply_bytes.get())
    }

    /// Completed transport writes recorded on this queue.
    #[cfg(feature = "__test")]
    pub fn writes(&self) -> u64 {
        self.writes.get()
    }

    /// Lets [`Self::write_queued`] return once the queue is empty.
    #[cfg_attr(feature = "__test", visibility::make(pub))]
    fn finish(&self) {
        self.finishing.set(true);
        self.pushed.notify_one();
    }

    /// Writes queued PDUs in order. Runs until a write fails or, after
    /// [`Self::finish`], the queue is empty. PDUs still queued when it stops
    /// are dropped, which closes their completions and releases their permits.
    #[cfg_attr(feature = "__test", visibility::make(pub))]
    async fn write_queued<W: FramedWrite>(&self, writer: &mut W) -> ServerResult<()> {
        // Stalled writes so far: the first is a warning, the rest go to debug
        // (a slow link stalls on every large frame).
        let mut stalls: u32 = 0;
        let result = loop {
            let pushed = self.pushed.notified();
            let next = self.pending.borrow_mut().pop_front();
            let Some(QueuedPdu {
                bytes,
                reply,
                mut completion,
            }) = next
            else {
                if self.finishing.get() {
                    break Ok(());
                }
                pushed.await;
                continue;
            };
            let len = bytes.len();
            // A write with a completion is checked when its turn to be
            // written comes, after the PDUs queued before it.
            let res = if completion.as_ref().is_some_and(WriteCompletion::is_canceled) {
                trace!(bytes = len, "Discarding canceled write after waiting for the writer");
                Ok(())
            } else {
                if let Some(c) = &mut completion {
                    c.start();
                }
                // INVARIANT: Producer cancellation does not interrupt a partially written RDP frame.
                let write_start = Instant::now();
                let res = writer.write_all(&bytes).await;
                let write_ms = u64::try_from(write_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                // A write that takes this long on a healthy LAN is TCP
                // back-pressure (slow client or link); only the writer waits.
                if 50 <= write_ms {
                    stalls += 1;
                    if stalls == 1 {
                        warn!(
                            bytes = len,
                            write_ms,
                            "Client write stalled, possible TCP back-pressure (more stalls of this connection at debug level)"
                        );
                    } else {
                        debug!(bytes = len, write_ms, stalls, "Client write stalled");
                    }
                } else {
                    trace!(bytes = len, write_ms, "Client write");
                }
                if res.is_ok() {
                    self.writes.set(self.writes.get().wrapping_add(1));
                    if let Some(c) = completion {
                        c.written();
                    }
                }
                res
            };
            self.queued_bytes.set(self.queued_bytes.get() - len);
            if reply {
                self.queued_reply_bytes.set(self.queued_reply_bytes.get() - len);
            }
            self.written.notify_waiters();
            if let Err(e) = res {
                break Err(ServerError::io("write_all", e));
            }
        };
        self.closed.set(true);
        self.pending.borrow_mut().clear();
        self.queued_bytes.set(0);
        self.queued_reply_bytes.set(0);
        self.written.notify_waiters();
        result
    }
}

/// What an event sends over the UDP tunnel, and the flow-control permit to release once it is sent.
struct TunnelWrite {
    outputs: Vec<ServerActiveStageOutput>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// [`FramedWrite`] that queues PDUs on the client loop's [`OutboundQueue`]:
/// `write_all` returns as soon as the bytes are queued.
#[derive(Clone)]
#[cfg_attr(feature = "__test", visibility::make(pub))]
struct QueuedWriter<'a> {
    queue: &'a OutboundQueue,
    /// What this writer queues are replies to client PDUs.
    replies: bool,
}

impl FramedWrite for QueuedWriter<'_> {
    type WriteAllFut<'write>
        = core::future::Ready<std::io::Result<()>>
    where
        Self: 'write;

    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> Self::WriteAllFut<'a> {
        core::future::ready(self.queue_pdu(buf.to_vec(), None))
    }
}

impl<'a> QueuedWriter<'a> {
    #[cfg_attr(feature = "__test", visibility::make(pub))]
    fn new(queue: &'a OutboundQueue) -> Self {
        Self { queue, replies: false }
    }

    fn queued_bytes(&self) -> usize {
        self.queue.queued_bytes.get()
    }

    fn queue_pdu(&mut self, bytes: Vec<u8>, completion: Option<WriteCompletion>) -> std::io::Result<()> {
        self.queue.push(bytes, self.replies, completion)
    }

    /// Queues a PDU that [`OutboundQueue::write_queued`] writes only if its
    /// producer still wants it, and completes after the write. On error the
    /// completion is dropped.
    fn queue_with_completion(&mut self, bytes: Vec<u8>, completion: WriteCompletion) -> std::io::Result<()> {
        self.queue_pdu(bytes, Some(completion))
    }

    /// A clone whose PDUs count as replies to client PDUs.
    #[must_use]
    #[cfg_attr(feature = "__test", visibility::make(pub))]
    fn for_replies(&self) -> Self {
        Self {
            replies: true,
            ..self.clone()
        }
    }
}

/// Queues `events` as the client loop does; [`OutboundQueue::write_queued`] writes them.
#[cfg(feature = "__test")]
pub async fn dispatch_static_channel_events(
    server: &mut RdpServer,
    stage: ServerActiveStage,
    events: &mut Vec<ServerEvent>,
    writer: &mut QueuedWriter<'_>,
) -> ServerResult<ServerActiveStage> {
    let mut conn = ConnectionDriver::with_stage(stage);
    let _ = server.dispatch_server_events(&mut conn, events, writer).await?;
    Ok(conn.stage)
}

/// Dispatches `events` and writes queued PDUs to `transport`, waiting for the queue to drain whenever dispatch defers a
/// validity-guarded event behind an earlier write.
#[cfg(feature = "__test")]
pub async fn drive_static_channel_events(
    server: &mut RdpServer,
    stage: ServerActiveStage,
    events: &mut Vec<ServerEvent>,
    transport: &mut impl FramedWrite,
) -> ServerResult<ServerActiveStage> {
    let mut conn = ConnectionDriver::with_stage(stage);
    let queue = OutboundQueue::default();
    let mut writer = QueuedWriter::new(&queue);
    let write_queued = queue.write_queued(transport);
    tokio::pin!(write_queued);
    {
        let queue_events = async {
            while !events.is_empty() {
                queue.wait_until(|q| q.queued_bytes.get() == 0).await;
                let _ = server.dispatch_server_events(&mut conn, events, &mut writer).await?;
            }
            Ok::<(), ServerError>(())
        };
        tokio::pin!(queue_events);
        tokio::select! {
            res = &mut queue_events => res?,
            Err(error) = &mut write_queued => return Err(error),
        }
    }
    queue.finish();
    write_queued.await?;
    Ok(conn.stage)
}

#[async_trait::async_trait(?Send)]
impl ConnectionSetupHandler for RdpServer {
    async fn handle_client_info(&mut self, flags: rdp::client_info::ClientInfoFlags) -> Result<(), ConnectorError> {
        if let Some(result) = with_connection_handler(self.connection_handler.as_ref(), |handler| {
            handler.on_client_info(flags)
        }) {
            result.map_err(|error| ConnectorError::custom("client info handler failed", error))?;
        }
        Ok(())
    }

    async fn handle_client_session_config(
        &mut self,
        flags: rdp::client_info::ClientInfoFlags,
        performance_flags: rdp::client_info::PerformanceFlags,
        keyboard_layout: u32,
        keyboard_type: ironrdp_pdu::gcc::KeyboardType,
        keyboard_subtype: u32,
        keyboard_functional_keys_count: u32,
        ime_file_name: &str,
        desktop_size: DesktopSize,
    ) -> Result<(), ConnectorError> {
        if let Some(result) = with_connection_handler(self.connection_handler.as_ref(), |handler| {
            handler.on_client_session_config(
                flags,
                performance_flags,
                keyboard_layout,
                keyboard_type,
                keyboard_subtype,
                keyboard_functional_keys_count,
                ime_file_name,
                desktop_size,
            )
        }) {
            result.map_err(|error| ConnectorError::custom("client session config handler failed", error))?;
        }
        Ok(())
    }

    async fn handle_credentials(&mut self, credentials: Option<ReceivedCredentials>) -> Result<(), ConnectorError> {
        self.prepare_authenticated_connection(credentials).await
    }

    async fn prepare_capability_exchange(&mut self, desktop_size: DesktopSize) -> Result<(), ConnectorError> {
        if (self.credential_validator.is_some() || self.connection_binder.is_some())
            && self
                .pending_authenticated_credentials
                .lock()
                .expect("authenticated credentials lock poisoned")
                .is_none()
        {
            return Err(ConnectorError::general(
                "credentials were not prepared before capability exchange",
            ));
        }

        let Some(binder) = self.connection_binder.clone() else {
            return Ok(());
        };
        let credentials = self
            .pending_authenticated_credentials
            .lock()
            .expect("authenticated credentials lock poisoned")
            .clone()
            .ok_or_else(|| ConnectorError::general("no authenticated credentials for connection binding"))?;
        let bound = binder
            .bind_connection(&credentials, desktop_size)
            .await
            .map_err(|error| ConnectorError::custom("connection binder failed", error))?;

        let mut bound_display = bound.display;
        let bound_size = bound_display.size().await;
        validate_bound_display_size(desktop_size, bound_size)?;

        self.install_bound_connection(BoundConnection {
            display: bound_display,
            input: bound.input,
        });
        debug!(?bound_size, "Connection binder installed display/input handlers");
        Ok(())
    }
}

/// A stage on the MCS channels the tests use, with `static_channels` and nothing else negotiated.
#[cfg(test)]
fn test_stage_builder(static_channels: StaticChannelSet) -> ServerActiveStageBuilder {
    ServerActiveStageBuilder::new(static_channels, 1002, 1003)
}

#[cfg(test)]
mod preempt_tests {
    use core::net::Ipv4Addr;

    use ironrdp_core::encode_vec;
    use ironrdp_pdu::mcs::SendDataRequest;
    use ironrdp_pdu::x224::X224;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    fn ctx_with_no_security() -> NegotiationContext {
        struct NoDisplay;
        #[async_trait::async_trait]
        impl RdpServerDisplay for NoDisplay {
            async fn size(&mut self) -> DesktopSize {
                DesktopSize {
                    width: 1024,
                    height: 768,
                }
            }
            async fn updates(&mut self, _: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
                unreachable!("negotiation never asks for updates")
            }
        }

        NegotiationContext {
            opts: RdpServerOptions {
                remote_app: None,
                addr: (Ipv4Addr::LOCALHOST, 0).into(),
                security: RdpServerSecurity::None,
                codecs: BitmapCodecs(Vec::new()),
                max_request_size: 8 * 1024 * 1024,
                honor_client_desktop_size: None,
                honor_client_monitor_layout: false,
                connection_policy: ConnectionPolicy::Preempt,
                remotefx_quant: Quant::default(),
                remotefx_entropy_coder: None,
                udp_bind_addr: None,
                max_static_channel_message_size: None,
                max_dynamic_channel_message_size: None,
                negotiation_timeout: None,
            },
            creds: None,
            credssp_backend: CredsspBackend::default(),
            display: Arc::new(Mutex::new(Box::new(NoDisplay))),
            credential_validator: None,
            requires_authenticated_credentials: false,
            connection_handler: None,
            #[cfg(feature = "egfx")]
            offers_graphics_pipeline: false,
        }
    }

    /// The invariant behind this feature: a connection that never completes a
    /// real RDP negotiation must NOT be treated as an eligible candidate, and
    /// so can never evict a live session. This is the case the earlier
    /// two-byte `03 00` peek got wrong — it accepted anything whose first
    /// bytes merely *looked* like a TPKT header.
    #[tokio::test]
    async fn a_candidate_sending_garbage_never_authenticates() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            // Starts with a plausible TPKT prefix — enough to fool a
            // header peek — but is not a valid X.224 Connection Request.
            stream.write_all(&[0x03, 0x00, 0xff, 0xff, 0x41, 0x41]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let (stream, peer) = listener.accept().await.unwrap();
        let ctx = ctx_with_no_security();
        assert!(
            negotiate_candidate(&ctx, IncomingConnection::new(stream, TransportTls::Managed, Some(peer)))
                .await
                .is_none(),
            "traffic that only looks like RDP must not become an eligible candidate"
        );

        client.await.unwrap();
    }

    /// The other half: a bare connect that sends nothing (a port scan, a
    /// half-open probe) must not qualify either.
    #[tokio::test]
    async fn a_candidate_that_closes_immediately_never_authenticates() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            drop(stream);
        });

        let (stream, peer) = listener.accept().await.unwrap();
        let ctx = ctx_with_no_security();
        assert!(
            negotiate_candidate(&ctx, IncomingConnection::new(stream, TransportTls::Managed, Some(peer)))
                .await
                .is_none(),
            "a connect-and-close must not become an eligible candidate"
        );

        client.await.unwrap();
    }

    /// The anti-storm net: a just-evicted peer may not bounce straight back,
    /// and every refused attempt RE-ARMS the window, so an automatic reconnect
    /// loop cannot immediately outlast it. A peer that goes quiet for the
    /// cooldown (a human closing the client and reconnecting) is let back in.
    #[test]
    fn a_just_evicted_peer_cannot_bounce_back_but_a_quiet_one_can() {
        let cooldown = Duration::from_secs(5);
        let max_lockout = Duration::from_secs(30);
        let evicted: IpAddr = Ipv4Addr::new(192, 168, 4, 46).into();
        let other: IpAddr = Ipv4Addr::new(192, 168, 4, 44).into();

        let t0 = Instant::now();
        let mut state = Some(EvictedPeer {
            ip: evicted,
            evicted_at: t0,
            last_try: t0,
        });

        // An unrelated peer is never affected by someone else's eviction.
        assert!(!refuse_reconnect_from_evicted(
            &mut state,
            other,
            t0 + Duration::from_millis(500),
            cooldown,
            max_lockout,
        ));

        // The evicted peer auto-reconnecting ~1 s later is refused, and each
        // attempt pushes the window out.
        let mut at = t0;
        for _ in 0..5 {
            at += Duration::from_secs(1);
            assert!(
                refuse_reconnect_from_evicted(&mut state, evicted, at, cooldown, max_lockout),
                "an auto-reconnect storm must not immediately win the session back"
            );
        }

        // ...but once it stops hammering for the full cooldown, a deliberate
        // reconnect is allowed through.
        let quiet = at + cooldown + Duration::from_millis(1);
        assert!(
            !refuse_reconnect_from_evicted(&mut state, evicted, quiet, cooldown, max_lockout),
            "a peer that waited out the cooldown must be able to connect again"
        );
    }

    /// The re-arming window MUST NOT lock a peer out forever, or it defeats
    /// the feature's own headline case: a client whose link dropped, whose
    /// stale session is still live, auto-reconnecting to reclaim it. Past
    /// `max_lockout` from the eviction the bar lifts even under a storm that
    /// never pauses.
    #[test]
    fn the_reconnect_bar_lifts_once_the_absolute_cap_passes() {
        let cooldown = Duration::from_secs(5);
        let max_lockout = Duration::from_secs(30);
        let evicted: IpAddr = Ipv4Addr::new(192, 168, 4, 46).into();

        let t0 = Instant::now();
        let mut state = Some(EvictedPeer {
            ip: evicted,
            evicted_at: t0,
            last_try: t0,
        });

        // A relentless 1 s auto-reconnect cadence: refused while inside the
        // cap, even though every attempt re-arms the cooldown...
        let mut at = t0;
        let mut refused_while_capped = 0;
        while at < t0 + max_lockout {
            at += Duration::from_secs(1);
            if at < t0 + max_lockout {
                assert!(
                    refuse_reconnect_from_evicted(&mut state, evicted, at, cooldown, max_lockout),
                    "still inside the cap, so the storm is throttled"
                );
                refused_while_capped += 1;
            }
        }
        assert!(refused_while_capped > 0, "the test must exercise the throttled window");

        // ...and let through the moment the cap passes, WITHOUT the peer ever
        // having paused. Before the cap was added this returned true forever.
        let past_cap = t0 + max_lockout + Duration::from_millis(1);
        assert!(
            !refuse_reconnect_from_evicted(&mut state, evicted, past_cap, cooldown, max_lockout),
            "a peer must not be barred forever just for retrying; that locks out the case the feature exists for"
        );
    }

    /// A silent candidate MUST NOT be able to hang the accept loop.
    ///
    /// `negotiate_candidate` blocks on socket reads from a peer that has not
    /// authenticated. Before `CANDIDATE_NEGOTIATION_TIMEOUT` the probe was
    /// awaited unbounded: a peer that connected and then sent NOTHING parked it
    /// forever, and once the live session ended `run()` blocked on the handoff
    /// await with no `select!` left — no further accepts, no event drain, so
    /// not even `ServerEvent::Quit` could stop the server. An unauthenticated
    /// remote could wedge the listener.
    ///
    /// Drive exactly that: a live session, a silent candidate, then end the
    /// session and require the server to still respond and still shut down.
    #[tokio::test]
    async fn a_declined_multitransport_response_stops_the_udp_accept() {
        let local = task::LocalSet::new();
        local
            .run_until(async {
                let pending = || Some(task::spawn_local(core::future::pending::<()>()));

                let declined = RdpServer::drop_declined_udp_accept(pending(), Some(false));
                assert!(declined.is_none());

                let kept = RdpServer::drop_declined_udp_accept(pending(), None).expect("no response keeps the accept");
                assert!(!kept.is_finished());
                kept.abort();

                let kept =
                    RdpServer::drop_declined_udp_accept(pending(), Some(true)).expect("success keeps the accept");
                assert!(!kept.is_finished());
                kept.abort();

                // The aborted task really stops, so its socket is released.
                let handle = task::spawn_local(core::future::pending::<()>());
                let probe = handle.abort_handle();
                assert!(RdpServer::drop_declined_udp_accept(Some(handle), Some(false)).is_none());
                task::yield_now().await;
                assert!(probe.is_finished());
            })
            .await;
    }

    // oracle: mutant aborting the UDP accept while processing the response, or not when the driver handles the failure.
    #[tokio::test]
    async fn a_late_multitransport_failure_stops_the_pending_udp_accept() {
        use ironrdp_pdu::rdp::multitransport::MultitransportResponsePdu;

        let local = task::LocalSet::new();
        local
            .run_until(async {
                let mut builder = test_stage_builder(StaticChannelSet::new());
                builder.message_channel_id = Some(1008);
                let mut conn = ConnectionDriver::with_stage(builder.build());
                let response = |pdu: &MultitransportResponsePdu| {
                    encode_vec(&X224(SendDataRequest {
                        initiator_id: 1002,
                        channel_id: 1008,
                        user_data: encode_vec(pdu).expect("encode response").into(),
                    }))
                    .expect("encode frame")
                };

                // The failure is reported whether or not an accept is pending.
                let outputs = conn
                    .process(Action::X224, &response(&MultitransportResponsePdu::abort(1)))
                    .unwrap();
                assert!(matches!(
                    outputs.as_slice(),
                    [ServerActiveStageOutput::MultitransportFailed]
                ));

                conn.pending_udp_accept = Some(task::spawn_local(core::future::pending()));
                let accept_finished = |conn: &ConnectionDriver| conn.pending_udp_accept.as_ref().unwrap().is_finished();

                // Success leaves the accept running.
                conn.process(Action::X224, &response(&MultitransportResponsePdu::success(1)))
                    .unwrap();
                task::yield_now().await;
                assert!(!accept_finished(&conn));

                let outputs = conn
                    .process(Action::X224, &response(&MultitransportResponsePdu::abort(1)))
                    .unwrap();
                assert!(matches!(
                    outputs.as_slice(),
                    [ServerActiveStageOutput::MultitransportFailed]
                ));
                assert!(!accept_finished(&conn), "protocol processing must not abort a task");
                let mut server = RdpServer::builder()
                    .with_addr(([127, 0, 0, 1], 0))
                    .with_no_security()
                    .with_no_input()
                    .with_no_display()
                    .build();
                let mut writer = cliprdr_error_tests::CapturingWriter::default();
                server
                    .execute_connection_outputs(&mut conn, &mut writer, None, outputs)
                    .await
                    .unwrap();
                task::yield_now().await;
                let accept = conn
                    .pending_udp_accept
                    .take()
                    .expect("the client loop clears the accept once it resolves");
                assert!(accept.is_finished());
                assert!(
                    accept.await.is_err_and(|error| error.is_cancelled()),
                    "accept was aborted"
                );
            })
            .await;
    }

    #[tokio::test]
    async fn a_silent_candidate_cannot_wedge_the_accept_loop() {
        let local = task::LocalSet::new();
        local
            .run_until(async move {
                let (addr, event_sender, run_task) = spawn_preempt_server().await;

                // Client A: the live session (connect, stay silent).
                let client_a = TcpStream::connect(addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;

                // Client B: the candidate — completes the TCP handshake, then
                // says nothing at all, parking the probe mid-`accept_begin`.
                let _client_b = TcpStream::connect(addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;

                // The live session ends. This is the branch that used to do a
                // bare `probe.await` and never come back.
                drop(client_a);

                // oracle: mutant an unbounded await on a candidate when the
                // session ends wedges the accept loop: neither check passes.
                // The server must still be answering its event channel. With
                // the unbounded await this never resolves.
                let responsive = tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        let (tx, rx) = oneshot::channel();
                        if event_sender.send(ServerEvent::GetLocalAddr(tx)).is_err() {
                            return;
                        }
                        if rx.await.is_ok() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await;
                assert!(
                    responsive.is_ok(),
                    "the accept loop stopped servicing events while a silent candidate was in flight"
                );

                // ...and must still be stoppable.
                let _ = event_sender.send(ServerEvent::Quit("test over".to_owned()));
                let stopped = tokio::time::timeout(Duration::from_secs(3), run_task).await;
                assert!(
                    stopped.is_ok(),
                    "the server ignored Quit -- the accept loop was wedged by an unauthenticated silent peer"
                );
            })
            .await;
    }

    /// A `Preempt` server with no security, running on a local task (call
    /// inside a `LocalSet`): its address, its event sender and the task.
    async fn spawn_preempt_server() -> (SocketAddr, mpsc::UnboundedSender<ServerEvent>, task::JoinHandle<()>) {
        let mut server = RdpServer::builder()
            .with_addr((Ipv4Addr::LOCALHOST, 0))
            .with_no_security()
            .with_no_input()
            .with_no_display()
            .with_connection_policy(ConnectionPolicy::Preempt)
            .build();
        let event_sender = server.event_sender().clone();
        let run_task = task::spawn_local(async move {
            let _ = Box::pin(server.run()).await;
        });
        let addr = loop {
            let (tx, rx) = oneshot::channel();
            let _ = event_sender.send(ServerEvent::GetLocalAddr(tx));
            if let Ok(Some(addr)) = rx.await {
                break addr;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        (addr, event_sender, run_task)
    }

    /// Sends an X.224 Connection Request for standard RDP security, the
    /// protocol `RdpServerSecurity::None` accepts.
    async fn send_connection_request(stream: &mut TcpStream) {
        let cr = nego::ConnectionRequest {
            nego_data: None,
            flags: nego::RequestFlags::empty(),
            protocol: nego::SecurityProtocol::empty(),
            correlation_info: None,
        };
        stream.write_all(&encode_vec(&X224(cr)).unwrap()).await.unwrap();
    }

    /// Whether `stream` gets an X.224 Connection Confirm carrying an RDP
    /// Negotiation Response within `wait`.
    async fn negotiated(stream: &mut TcpStream, wait: Duration) -> bool {
        // oracle: spec MS-RDPBCGR §2.2.1.2 and §2.2.1.2.1: a Connection Confirm
        // with a negotiation response is a TPKT header, an X.224 Connection
        // Confirm and an RDP_NEG_RSP, whose type byte is 0x02 (an
        // RDP_NEG_FAILURE is 0x03).
        const TPKT_HEADER: usize = 4;
        const X224_CONNECTION_CONFIRM: usize = 7;
        const RDP_NEG_RSP: usize = 8;
        const CONFIRM: usize = TPKT_HEADER + X224_CONNECTION_CONFIRM + RDP_NEG_RSP;
        const TYPE_RDP_NEG_RSP: u8 = 0x02;
        let mut confirm = [0u8; CONFIRM];
        match tokio::time::timeout(wait, stream.read_exact(&mut confirm)).await {
            Ok(Ok(_)) => {}
            _ => return false,
        }
        // TPKT: version 3, reserved, then the frame's big-endian length.
        let tpkt_length = u8::try_from(CONFIRM).unwrap();
        assert_eq!(
            confirm[..TPKT_HEADER],
            [0x03, 0x00, 0x00, tpkt_length],
            "not a {CONFIRM}-byte TPKT frame: {confirm:02x?}"
        );
        assert_eq!(
            confirm[TPKT_HEADER + X224_CONNECTION_CONFIRM],
            TYPE_RDP_NEG_RSP,
            "not an RDP_NEG_RSP: {confirm:02x?}"
        );
        true
    }

    /// Under `Preempt`, a candidate that stalls its handshake must not stop
    /// another newcomer from being negotiated (see `MAX_CONCURRENT_CANDIDATES`).
    #[tokio::test]
    async fn a_stalled_candidate_does_not_block_other_candidates() {
        let local = task::LocalSet::new();
        local
            .run_until(async move {
                let (addr, event_sender, run_task) = spawn_preempt_server().await;

                // A holds the connection being served, B a candidate slot;
                // both connect and then say nothing.
                let client_a = TcpStream::connect(addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                let client_b = TcpStream::connect(addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;

                // C negotiates while B is still stalled.
                // oracle: mutant a pool of one (`MAX_CONCURRENT_CANDIDATES = 1`)
                // leaves C in the backlog behind B.
                let mut client_c = TcpStream::connect(addr).await.unwrap();
                send_connection_request(&mut client_c).await;
                assert!(
                    negotiated(&mut client_c, Duration::from_secs(3)).await,
                    "a newcomer was not negotiated while another candidate was stalled"
                );

                // A connection mid-handshake isn't interrupted by Quit, so end
                // the clients' connections first.
                drop((client_a, client_b, client_c));
                let _ = event_sender.send(ServerEvent::Quit("test over".to_owned()));
                assert!(
                    tokio::time::timeout(Duration::from_secs(3), run_task).await.is_ok(),
                    "the server ignored Quit"
                );
            })
            .await;
    }

    /// The pool is bounded: while `MAX_CONCURRENT_CANDIDATES` candidates are
    /// negotiating, a newcomer waits in the listen backlog, and is negotiated
    /// as soon as one of them ends.
    #[tokio::test]
    async fn a_full_pool_holds_newcomers_until_a_slot_frees() {
        let local = task::LocalSet::new();
        local
            .run_until(async move {
                let (addr, event_sender, run_task) = spawn_preempt_server().await;

                let client_a = TcpStream::connect(addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                let mut stalled = Vec::new();
                for _ in 0..MAX_CONCURRENT_CANDIDATES {
                    stalled.push(TcpStream::connect(addr).await.unwrap());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;

                let mut newcomer = TcpStream::connect(addr).await.unwrap();
                send_connection_request(&mut newcomer).await;
                // oracle: mutant an unbounded pool (no `room` gate on accept)
                // negotiates the newcomer at once.
                assert!(
                    !negotiated(&mut newcomer, Duration::from_millis(500)).await,
                    "a newcomer was negotiated with the pool full"
                );

                // One stalled candidate gives up; its slot takes the newcomer.
                drop(stalled.pop());
                assert!(
                    negotiated(&mut newcomer, Duration::from_secs(3)).await,
                    "the newcomer was not negotiated once a slot freed"
                );

                // A connection mid-handshake isn't interrupted by Quit, so end
                // the clients' connections first.
                drop((client_a, stalled, newcomer));
                let _ = event_sender.send(ServerEvent::Quit("test over".to_owned()));
                assert!(
                    tokio::time::timeout(Duration::from_secs(3), run_task).await.is_ok(),
                    "the server ignored Quit"
                );
            })
            .await;
    }

    /// When the session ends while candidates are negotiating, the first one
    /// to *authenticate* within `CANDIDATE_HANDOFF_GRACE` is served next. One
    /// that fails first (here: disconnects) must not end the wait and take
    /// the others down with it.
    #[tokio::test]
    async fn a_failed_candidate_does_not_cost_another_the_handoff() {
        let local = task::LocalSet::new();
        local
            .run_until(async move {
                let (addr, event_sender, run_task) = spawn_preempt_server().await;

                // A is served; B and C are candidates, all silent so far.
                let client_a = TcpStream::connect(addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                let client_b = TcpStream::connect(addr).await.unwrap();
                let mut client_c = TcpStream::connect(addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;

                // The session ends, then B gives up, then C negotiates, all
                // well within the 750 ms handoff grace (the short sleeps only
                // order the three events).
                drop(client_a);
                tokio::time::sleep(Duration::from_millis(25)).await;
                drop(client_b);
                tokio::time::sleep(Duration::from_millis(25)).await;
                send_connection_request(&mut client_c).await;

                // C gets its Connection Confirm and stays connected; had its
                // probe been dropped, the read would end at EOF instead.
                // oracle: mutants dropping the candidates when the session ends,
                // or ending the wait on the first candidate to finish (B), fail
                // here.
                assert!(
                    negotiated(&mut client_c, Duration::from_secs(3)).await,
                    "the candidate that authenticated was dropped at the handoff"
                );

                // A connection mid-handshake isn't interrupted by Quit, so end
                // the clients' connections first.
                drop(client_c);
                let _ = event_sender.send(ServerEvent::Quit("test over".to_owned()));
                assert!(
                    tokio::time::timeout(Duration::from_secs(3), run_task).await.is_ok(),
                    "the server ignored Quit"
                );
            })
            .await;
    }

    /// A `ConnectionHandler` that accepts the first connection and rejects
    /// every one after, recording every peer it was consulted about.
    struct RejectAfterFirst {
        seen: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
        accepted_once: bool,
    }

    impl ConnectionHandler for RejectAfterFirst {
        fn on_accept(&mut self, peer: SocketAddr) -> bool {
            self.seen.lock().unwrap().push(peer);
            !core::mem::replace(&mut self.accepted_once, true)
        }
    }

    /// Drives a real `RdpServer::run()` accept loop over TCP with preemption
    /// on. A candidate must be gated through `ConnectionHandler::on_accept`
    /// *before* it is allowed to negotiate — so a rate limiter or IP allowlist
    /// can stop a takeover, rather than only learning about it after the live
    /// session was already evicted.
    #[tokio::test]
    async fn a_candidate_is_gated_through_on_accept_before_it_can_preempt() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_for_handler = Arc::clone(&seen);

        let local = task::LocalSet::new();
        local
            .run_until(async move {
                let mut server = RdpServer::builder()
                    .with_addr((Ipv4Addr::LOCALHOST, 0))
                    .with_no_security()
                    .with_no_input()
                    .with_no_display()
                    .with_connection_handler(Some(Box::new(RejectAfterFirst {
                        seen: seen_for_handler,
                        accepted_once: false,
                    })))
                    .with_connection_policy(ConnectionPolicy::Preempt)
                    .build();

                let event_sender = server.event_sender().clone();
                let run_task = task::spawn_local(async move {
                    let _ = Box::pin(server.run()).await;
                });

                // Learn the ephemeral port (retrying while `run()` binds).
                let addr = loop {
                    let (tx, rx) = oneshot::channel();
                    let _ = event_sender.send(ServerEvent::GetLocalAddr(tx));
                    if let Ok(Some(addr)) = rx.await {
                        break addr;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                };

                // Client A: connect and go silent. `run_connection` parks
                // reading the first PDU, which is all "a live session" needs
                // to be here.
                let mut client_a = TcpStream::connect(addr).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;

                // Client B: the candidate. The handler rejects it, so it must
                // never reach negotiation, let alone evict client A.
                let mut client_b = TcpStream::connect(addr).await.unwrap();
                client_b.write_all(&[0x03, 0x00]).await.unwrap();

                let mut buf = [0u8; 1];
                let client_b_read = tokio::time::timeout(Duration::from_secs(2), client_b.read(&mut buf)).await;
                assert!(
                    matches!(client_b_read, Ok(Ok(0)) | Ok(Err(_))),
                    "the rejected candidate's connection should be closed, got {client_b_read:?}"
                );

                // Client A is untouched: a read TIMES OUT (no EOF, no data)
                // rather than showing the server dropped it for client B.
                let client_a_still_alive =
                    tokio::time::timeout(Duration::from_millis(300), client_a.read(&mut buf)).await;
                assert!(
                    client_a_still_alive.is_err(),
                    "the live session must survive a rejected preemption attempt, got {client_a_still_alive:?}"
                );

                // The handler was actually consulted about the candidate —
                // the gate ran on B, not merely on A.
                let seen = seen.lock().unwrap().clone();
                assert_eq!(
                    seen.len(),
                    2,
                    "on_accept should have been consulted for both peers: {seen:?}"
                );

                run_task.abort();
            })
            .await;
    }

    /// Regression guard for the blocking review finding: invalidating an
    /// evicted peer's ARC cookie must NOT permanently disable auto-reconnect
    /// for the server. `next_auto_reconnect_cookie` treats
    /// `self.auto_reconnect_cookie == None` as "unconfigured" and stops
    /// issuing cookies to EVERY future connection -- a naive
    /// `self.auto_reconnect_cookie = None` on eviction would have silently
    /// killed the feature server-wide the moment the first eviction ever
    /// happened.
    #[test]
    fn invalidating_the_evicted_peers_cookie_does_not_disable_auto_reconnect() {
        let mut server = RdpServer::builder()
            .with_addr((Ipv4Addr::LOCALHOST, 0))
            .with_no_security()
            .with_no_input()
            .with_no_display()
            .build();

        let seed = RdpServer::generate_auto_reconnect_cookie(4242);
        server.set_auto_reconnect_cookie(Some(seed.clone()));
        // A normal rotation would have run once by the time a real session
        // reaches an eviction; simulate that so `previous_auto_reconnect_
        // cookie` starts populated, which is the slot the fix must ALSO clear.
        server.commit_auto_reconnect_rotation(RdpServer::generate_auto_reconnect_cookie(seed.logon_id));

        server.invalidate_auto_reconnect_cookie_on_eviction();

        let after = server
            .auto_reconnect_cookie
            .as_ref()
            .expect("invalidation must not clear the cookie to None -- that permanently disables auto-reconnect");
        assert_eq!(after.logon_id, seed.logon_id, "the logon_id lineage must be preserved");
        assert_ne!(
            after.random_bits, seed.random_bits,
            "the random bits must actually change, or the evicted peer's OLD cookie would still verify"
        );
        assert!(
            server.previous_auto_reconnect_cookie.is_none(),
            "the outgoing cookie(s) must be discarded, not demoted into previous_ -- demoting would keep an \
             evicted peer's cookie valid for one more attempt, which is exactly the gap this closes"
        );
    }

    /// `discard_stale_session_events` must be an ALLOWLIST of lifecycle
    /// events, not a denylist of `EvictedByOtherConnection` alone -- otherwise
    /// a preemption winner is handed whatever per-session events (audio
    /// waves, clipboard messages, EGFX frames) the session it replaced left
    /// queued but never consumed.
    #[tokio::test]
    async fn stale_session_events_are_dropped_but_lifecycle_events_survive() {
        let mut server = RdpServer::builder()
            .with_addr((Ipv4Addr::LOCALHOST, 0))
            .with_no_security()
            .with_no_input()
            .with_no_display()
            .build();

        let sender = server.event_sender().clone();
        // A representative per-session event that must NOT survive a
        // takeover -- it belonged to the session just replaced.
        let _ = sender.send(ServerEvent::AutoDetectRttRequest);
        // Lifecycle events that MUST survive.
        let _ = sender.send(ServerEvent::Quit("keep me".to_owned()));
        let _ = sender.send(ServerEvent::Shutdown("keep me too".to_owned()));

        server.discard_stale_session_events().await;

        let remaining = {
            let mut rx = server.ev_receiver.lock().await;
            let mut events = Vec::new();
            while let Ok(event) = rx.try_recv() {
                events.push(event);
            }
            events
        };

        assert_eq!(
            remaining.len(),
            2,
            "exactly the lifecycle events should have survived the drain: {remaining:?}"
        );
        assert!(
            matches!(&remaining[0], ServerEvent::Quit(reason) if reason == "keep me"),
            "the Quit should survive, not the discarded per-session event: {remaining:?}"
        );
        assert!(
            matches!(&remaining[1], ServerEvent::Shutdown(reason) if reason == "keep me too"),
            "the Shutdown should survive, so a shutdown that arrives as a session ends still stops the server: \
             {remaining:?}"
        );
    }

    /// Regression guard for the "no happy-path test" review finding, and the
    /// load-bearing claim it's actually worried about: that deferring
    /// `attach_channels` past negotiation (it runs in `accept_finalize`,
    /// which both connection entry paths reach) does NOT silently drop a
    /// preemption winner's channels. That claim rests entirely on
    /// `accept_begin` stopping at `AcceptorState::SecurityUpgrade` -- before
    /// `BasicSettingsWaitInitial` consumes `static_channels` -- for
    /// [`RdpServerSecurity::None`]. If a future `ironrdp-acceptor` change
    /// moved that stop point, a connection would negotiate ZERO static
    /// channels (no clipboard, no sound, no DVC) and every OTHER test in this
    /// module would still pass, since none of them drive a candidate all the
    /// way to `serve_negotiated`.
    ///
    /// Drives a REAL candidate through `negotiate_candidate` (a genuine X.224
    /// Connection Request, matching `RdpServerSecurity::None`'s empty
    /// protocol flags, is enough to reach `BeginResult::Continue` -- no TLS,
    /// no MCS needed) and then `serve_negotiated`, and asserts the sound
    /// factory's backend was actually built. `serve_negotiated` can't finish
    /// without a full MCS/GCC handshake this test doesn't drive, so it's
    /// bounded by a short timeout that is EXPECTED to fire -- the assertion
    /// that matters is the side effect that happens before that point.
    #[tokio::test]
    async fn a_winning_candidate_actually_gets_its_channels_attached() {
        let backend_built = Arc::new(AtomicBool::new(false));

        #[derive(Debug)]
        struct RecordingSoundHandler;
        impl ironrdp_rdpsnd::server::RdpsndServerHandler for RecordingSoundHandler {
            fn get_formats(&self) -> &[ironrdp_rdpsnd::pdu::AudioFormat] {
                &[]
            }
            fn choose_format<'a>(
                &mut self,
                _common: &'a [ironrdp_rdpsnd::server::NegotiatedFormat],
            ) -> Option<&'a ironrdp_rdpsnd::server::NegotiatedFormat> {
                None
            }
            fn start(
                &mut self,
                _format: &ironrdp_rdpsnd::server::NegotiatedFormat,
            ) -> Result<(), Box<dyn ironrdp_rdpsnd::server::RdpsndError>> {
                Ok(())
            }
            fn stop(&mut self) {}
        }

        #[derive(Debug)]
        struct RecordingSoundFactory(Arc<AtomicBool>);
        impl ServerEventSender for RecordingSoundFactory {
            fn set_sender(&mut self, _sender: mpsc::UnboundedSender<ServerEvent>) {}
        }
        impl SoundServerFactory for RecordingSoundFactory {
            fn build_backend(&self) -> Box<dyn ironrdp_rdpsnd::server::RdpsndServerHandler> {
                self.0.store(true, Ordering::SeqCst);
                Box::new(RecordingSoundHandler)
            }
        }

        let local = task::LocalSet::new();
        local
            .run_until(Box::pin(async move {
                let mut server = RdpServer::builder()
                    .with_addr((Ipv4Addr::LOCALHOST, 0))
                    .with_no_security()
                    .with_no_input()
                    .with_no_display()
                    .with_sound_factory(Some(Box::new(RecordingSoundFactory(Arc::clone(&backend_built)))))
                    .build();

                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let addr = listener.local_addr().unwrap();

                let client = tokio::spawn(async move {
                    let mut stream = TcpStream::connect(addr).await.unwrap();
                    let cr = nego::ConnectionRequest {
                        nego_data: None,
                        flags: nego::RequestFlags::empty(),
                        // Matches `RdpServerSecurity::None`'s
                        // `RdpServerSecurity::flag()` exactly -- this is what
                        // makes `accept_begin` reach `BeginResult::Continue`.
                        protocol: nego::SecurityProtocol::empty(),
                        correlation_info: None,
                    };
                    let bytes = encode_vec(&X224(cr)).unwrap();
                    stream.write_all(&bytes).await.unwrap();
                    // Hold the connection open; `serve_negotiated` will try
                    // to read the next (MCS) PDU, which this test never
                    // sends, so the read simply blocks until the test ends.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });

                let (stream, peer) = listener.accept().await.unwrap();
                let candidate = negotiate_candidate(
                    &server.negotiation_context(),
                    IncomingConnection::new(stream, TransportTls::Managed, Some(peer)),
                )
                .await
                .expect("a well-formed X.224 Connection Request under RdpServerSecurity::None must authenticate");

                // Bounded: `serve_negotiated` cannot finish without a full
                // MCS/GCC handshake this test doesn't drive, so timing out is
                // the EXPECTED outcome here -- `attach_channels`'s
                // synchronous side effect (below) already happened before
                // `serve_negotiated` reached its first blocking read.
                let _ = Box::pin(tokio::time::timeout(
                    Duration::from_millis(300),
                    server.serve_negotiated(candidate.connection),
                ))
                .await;

                assert!(
                    backend_built.load(Ordering::SeqCst),
                    "the winning candidate's sound backend was never built -- attach_channels was not called, \
                     meaning this preemption winner would have gotten NO static channels at all"
                );

                client.abort();
            }))
            .await;
    }
}

/// A failing clipboard event must not disconnect the session.
///
/// `dispatch_server_events` used to `?` the result of every `CliprdrServer`
/// call, so a single rejected clipboard message -- a stale file contents
/// request, a capability that was never negotiated, backpressure on pending
/// transfers -- ended `client_loop` and tore down a session whose display,
/// audio and input were healthy.
#[cfg(test)]
mod cliprdr_error_tests {
    use core::any::TypeId;
    use core::net::Ipv4Addr;

    use ironrdp_cliprdr::Cliprdr;
    use ironrdp_cliprdr::backend::CliprdrBackend;
    use ironrdp_cliprdr::pdu::{
        ClipboardFormat, ClipboardGeneralCapabilityFlags, FileContentsFlags, FileContentsRequest, FileContentsResponse,
        FormatDataRequest, FormatDataResponse, LockDataId,
    };
    use ironrdp_core::impl_as_any;

    use super::*;

    #[derive(Debug)]
    struct SilentBackend;

    impl_as_any!(SilentBackend);

    impl CliprdrBackend for SilentBackend {
        fn temporary_directory(&self) -> &str {
            "."
        }

        fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
            ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
        }

        fn on_ready(&mut self) {}
        fn on_request_format_list(&mut self) {}
        fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}
        fn on_remote_copy(&mut self, _: &[ClipboardFormat]) {}
        fn on_format_data_request(&mut self, _: FormatDataRequest) {}
        fn on_format_data_response(&mut self, _: FormatDataResponse<'_>) {}
        fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
        fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
        fn on_lock(&mut self, _: LockDataId) {}
        fn on_unlock(&mut self, _: LockDataId) {}
    }

    #[derive(Default)]
    pub(super) struct CapturingWriter(pub(super) Vec<u8>);

    impl FramedWrite for CapturingWriter {
        type WriteAllFut<'write>
            = core::future::Ready<std::io::Result<()>>
        where
            Self: 'write;

        fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> Self::WriteAllFut<'a> {
            self.0.extend_from_slice(buf);
            core::future::ready(Ok(()))
        }
    }

    /// A clipboard message the channel refuses keeps the session alive.
    // oracle: mutant a refused clipboard message ending the client loop or writing to the transport
    #[tokio::test]
    async fn a_refused_clipboard_message_does_not_end_the_client_loop() {
        let mut server = RdpServer::builder()
            .with_addr((Ipv4Addr::LOCALHOST, 0))
            .with_no_security()
            .with_no_input()
            .with_no_display()
            .build();

        // Left in its initial state, so `require_ready` refuses the request
        // below -- the cheapest reproduction of "the channel said no".
        let cliprdr: CliprdrServer = Cliprdr::new(Box::new(SilentBackend));
        let mut static_channels = StaticChannelSet::new();
        static_channels.insert(cliprdr);
        static_channels.attach_channel_id(TypeId::of::<CliprdrServer>(), 1004);
        let mut builder = test_stage_builder(static_channels);
        builder.client_early_capability_flags = ironrdp_pdu::gcc::ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU;
        let mut conn = ConnectionDriver::with_stage(builder.build());

        let mut events = vec![ServerEvent::Clipboard(ClipboardMessage::SendFileContentsRequest(
            FileContentsRequest {
                stream_id: 1,
                index: 0,
                flags: FileContentsFlags::SIZE,
                position: 0,
                requested_size: 8,
                data_id: None,
            },
        ))];

        let queue = OutboundQueue::default();
        let state = server
            .dispatch_server_events(&mut conn, &mut events, &mut QueuedWriter::new(&queue))
            .await
            .expect("a refused clipboard message must not surface as a session error");
        let mut writer = CapturingWriter::default();
        queue.finish();
        queue.write_queued(&mut writer).await.expect("write queued");

        assert!(
            matches!(state, ControlFlow::Continue(())),
            "the session must keep running after a refused clipboard message, got {state:?}"
        );
        assert!(writer.0.is_empty(), "a refused message has nothing to put on the wire");
    }

    /// A shutdown queued behind an event that fails still stops the server, although the failure drops the rest of
    /// the batch.
    // oracle: mutant shutdown latched only when its own event is dispatched, so a failing event ahead of it drops it
    #[tokio::test]
    async fn a_shutdown_behind_a_failing_event_is_still_reported() {
        let mut server = RdpServer::builder()
            .with_addr((Ipv4Addr::LOCALHOST, 0))
            .with_no_security()
            .with_no_input()
            .with_no_display()
            .build();

        let cliprdr: CliprdrServer = Cliprdr::new(Box::new(SilentBackend));
        let mut static_channels = StaticChannelSet::new();
        static_channels.insert(cliprdr);
        static_channels.attach_channel_id(TypeId::of::<CliprdrServer>(), 1004);
        let mut conn = ConnectionDriver::with_stage(test_stage_builder(static_channels).build());

        let (completion, _completion_rx) = oneshot::channel();
        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .expect("permit");
        let mut events = vec![
            ServerEvent::StaticChannelWithCompletion {
                name: ChannelName::from_static(b"cliprdr\0"),
                payload: vec![0; 8],
                completion,
                permit,
                is_current: Box::new(|| true),
            },
            ServerEvent::Shutdown("stop serving".to_owned()),
        ];

        // A stopped writer refuses the static channel write.
        let queue = OutboundQueue::default();
        queue.closed.set(true);
        let result = server
            .dispatch_server_events(&mut conn, &mut events, &mut QueuedWriter::new(&queue))
            .await;

        assert!(result.is_err(), "the write to a stopped writer must fail");
        assert!(
            server.shutdown_requested,
            "the shutdown behind the failed event must still stop the server"
        );
    }
}

#[cfg(all(test, feature = "egfx"))]
mod frame_ack_limit_tests {
    use super::*;
    use ironrdp_pdu::rdp::capability_sets::FrameAcknowledge;
    #[test]
    fn absent_and_zero_core_limit_are_unconstrained() {
        assert_eq!(client_core_frame_ack_limit(&[]), None);
        assert_eq!(
            client_core_frame_ack_limit(&[CapabilitySet::FrameAcknowledge(FrameAcknowledge {
                max_unacknowledged_frame_count: 0
            })]),
            None
        );
    }
    #[test]
    fn nonzero_core_limit_is_preserved() {
        assert_eq!(
            client_core_frame_ack_limit(&[CapabilitySet::FrameAcknowledge(FrameAcknowledge {
                max_unacknowledged_frame_count: 1
            })])
            .map(NonZeroU32::get),
            Some(1)
        );
    }
}

#[cfg(test)]
mod credential_binding_tests {
    use super::*;

    struct FailingValidator;

    #[async_trait::async_trait]
    impl CredentialValidator for FailingValidator {
        async fn validate(&self, _credentials: &Credentials) -> Result<CredentialDecision, CredentialValidationError> {
            Err(CredentialValidationError::new(std::io::Error::other(
                "backend unavailable",
            )))
        }
    }

    fn creds(username: &str) -> Credentials {
        Credentials {
            username: username.to_owned(),
            password: "secret".to_owned(),
            domain: None,
        }
    }

    #[test]
    fn bound_display_size_must_match_negotiated_size() {
        let negotiated = DesktopSize {
            width: 1280,
            height: 720,
        };
        assert!(validate_bound_display_size(negotiated, negotiated).is_ok());

        let incompatible = DesktopSize {
            width: 1920,
            height: 1080,
        };
        assert!(validate_bound_display_size(negotiated, incompatible).is_err());
    }

    #[tokio::test]
    async fn credential_validator_backend_error_is_preserved() {
        let validator: Arc<dyn CredentialValidator> = Arc::new(FailingValidator);
        let received_credentials = ReceivedCredentials {
            credentials: creds("alice"),
            origin: CredentialOrigin::ClientInfo,
        };

        let error = resolve_authenticated_credentials(Some(validator), Some(&received_credentials))
            .await
            .expect_err("backend failure should be returned");
        let validation_error = core::error::Error::source(&error)
            .expect("validator source should be preserved")
            .downcast_ref::<CredentialValidationError>()
            .expect("credential validation error should remain downcastable");
        let source = core::error::Error::source(validation_error).expect("backend source should be preserved");
        assert_eq!(source.to_string(), "backend unavailable");
    }

    #[tokio::test]
    async fn candidate_credential_validation_does_not_change_the_active_identity() {
        let mut server = RdpServer::builder()
            .with_addr(([127, 0, 0, 1], 0))
            .with_no_security()
            .with_no_input()
            .with_no_display()
            .build();
        server.set_credential_validator(Some(Arc::new(ExactMatchCredentialValidator::new(creds("alice")))));
        *server.pending_authenticated_credentials.lock().unwrap() = Some(creds("bob"));
        let context = server.negotiation_context();
        let mut accepted = ServerCredentialsHandler {
            validator: context.credential_validator.clone(),
            ..ServerCredentialsHandler::default()
        };
        accepted
            .handle_credentials(Some(ReceivedCredentials {
                credentials: creds("alice"),
                origin: CredentialOrigin::CredSspDelegated,
            }))
            .await
            .unwrap();
        assert_eq!(accepted.authenticated_credentials, Some(creds("alice")));

        let mut rejected = ServerCredentialsHandler {
            validator: context.credential_validator,
            ..ServerCredentialsHandler::default()
        };
        assert!(
            rejected
                .handle_credentials(Some(ReceivedCredentials {
                    credentials: creds("mallory"),
                    origin: CredentialOrigin::CredSspDelegated,
                }))
                .await
                .is_err()
        );
        assert!(rejected.authenticated_credentials.is_none());
        assert_eq!(
            *server.pending_authenticated_credentials.lock().unwrap(),
            Some(creds("bob"))
        );
    }
}

#[cfg(test)]
mod tests {
    use core::future::pending;

    use ironrdp_core::{decode, encode_vec, impl_as_any};
    use ironrdp_pdu::PduResult;
    use ironrdp_pdu::x224::X224;
    use ironrdp_svc::SvcServerProcessor;

    use super::*;

    struct AdvancedInputRecorder(Arc<AtomicBool>);

    impl RdpServerInputHandler for AdvancedInputRecorder {
        fn keyboard(&mut self, _event: KeyboardEvent) {}
        fn mouse(&mut self, _event: MouseEvent) {}
        fn advanced_input_opened(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    type BoundInput = Arc<StdMutex<Option<Box<dyn RdpServerInputHandler>>>>;

    /// A `BoundInputSlot` whose default handler records `advanced_input_opened`, with its bound slot and the flag.
    fn recording_input_slot() -> (BoundInputSlot, BoundInput, Arc<AtomicBool>) {
        let default_opened = Arc::new(AtomicBool::new(false));
        let bound = Arc::new(StdMutex::new(None));
        let slot = BoundInputSlot::new(
            Box::new(AdvancedInputRecorder(Arc::clone(&default_opened))),
            Arc::clone(&bound),
        );
        (slot, bound, default_opened)
    }

    // oracle: mutant BoundInputSlot not forwarding advanced_input_opened to its default handler
    #[test]
    fn an_unbound_input_slot_forwards_advanced_input_opened_to_the_default_handler() {
        let (mut slot, _, default_opened) = recording_input_slot();

        slot.advanced_input_opened();

        assert!(default_opened.load(Ordering::Acquire));
    }

    // oracle: mutant BoundInputSlot forwarding advanced_input_opened to the default handler while one is bound
    #[test]
    fn a_bound_input_slot_forwards_advanced_input_opened_to_the_bound_handler() {
        let (mut slot, bound, default_opened) = recording_input_slot();
        let bound_opened = Arc::new(AtomicBool::new(false));
        *bound.lock().expect("bound input lock") = Some(Box::new(AdvancedInputRecorder(Arc::clone(&bound_opened))));

        slot.advanced_input_opened();

        assert!(bound_opened.load(Ordering::Acquire));
        assert!(!default_opened.load(Ordering::Acquire));
    }

    /// A channel backend that owns a resource, released on drop the way
    /// `RdpsndServer` stops its handler.
    #[derive(Debug)]
    struct ResourceChannel(Arc<AtomicBool>);

    impl Drop for ResourceChannel {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    impl_as_any!(ResourceChannel);

    impl SvcProcessor for ResourceChannel {
        fn channel_name(&self) -> ChannelName {
            ChannelName::from_static(b"testchn\0")
        }

        fn process(&mut self, _payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
            Ok(Vec::new())
        }
    }

    impl SvcServerProcessor for ResourceChannel {}

    struct NoopInput;

    impl RdpServerInputHandler for NoopInput {
        fn keyboard(&mut self, _event: KeyboardEvent) {}
        fn mouse(&mut self, _event: MouseEvent) {}
    }

    // oracle: mutant RdpServer dropping ServerActiveStageOutput::AdvancedInputOpened instead of telling the input handler
    #[tokio::test]
    async fn opening_ainput_reaches_the_input_handler() {
        use ironrdp_dvc::pdu::{
            CapabilitiesResponsePdu, CapsVersion, CreateResponsePdu, CreationStatus, DrdynvcClientPdu,
        };

        let opened = Arc::new(AtomicBool::new(false));
        let mut server = RdpServer::builder()
            .with_addr(([127, 0, 0, 1], 0))
            .with_no_security()
            .with_input_handler(AdvancedInputRecorder(Arc::clone(&opened)))
            .with_display_handler(PendingDisplay)
            .build();
        let mut conn = ConnectionDriver::with_stage(stage_with_started_drdynvc(
            dvc::DrdynvcServer::new().with_dynamic_channel(AInputHandler::new()),
        ));

        server_send_drdynvc(
            &mut server,
            &mut conn,
            DrdynvcClientPdu::Capabilities(CapabilitiesResponsePdu::new(CapsVersion::V3)),
        )
        .await;
        let channel_id = conn
            .stage
            .get_svc_processor::<dvc::DrdynvcServer>()
            .unwrap()
            .get_channel_id_by_type::<AInputHandler>()
            .unwrap();
        assert!(!opened.load(Ordering::Acquire));
        server_send_drdynvc(
            &mut server,
            &mut conn,
            DrdynvcClientPdu::Create(CreateResponsePdu::new(channel_id, CreationStatus::OK)),
        )
        .await;

        assert!(opened.load(Ordering::Acquire));
    }

    // oracle: spec MS-RDPEDISP §3.1.5.2 has the server apply each layout; take_monitor_layouts() keeps arrival order.
    #[tokio::test]
    async fn display_control_layouts_reach_the_display_in_order() {
        use ironrdp_displaycontrol::pdu::{DisplayControlPdu, MonitorLayoutEntry};
        use ironrdp_dvc::pdu::{
            CapabilitiesResponsePdu, CapsVersion, CreateResponsePdu, CreationStatus, DataPdu, DrdynvcClientPdu,
            DrdynvcDataPdu,
        };

        struct RecordingDisplay(Arc<StdMutex<Vec<DisplayControlMonitorLayout>>>);

        #[async_trait::async_trait]
        impl RdpServerDisplay for RecordingDisplay {
            async fn size(&mut self) -> DesktopSize {
                DesktopSize {
                    width: 800,
                    height: 600,
                }
            }

            async fn updates(&mut self, _: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
                pending().await
            }

            fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
                self.0.lock().unwrap().push(layout);
            }
        }

        let requested = Arc::new(StdMutex::new(Vec::new()));
        let mut server = RdpServer::builder()
            .with_addr(([127, 0, 0, 1], 0))
            .with_no_security()
            .with_no_input()
            .with_display_handler(RecordingDisplay(Arc::clone(&requested)))
            .build();
        let mut conn = ConnectionDriver::with_stage(stage_with_started_drdynvc(
            dvc::DrdynvcServer::new()
                .with_dynamic_channel(DisplayControlServer::new(DisplayControlCapabilities::single_monitor())),
        ));

        server_send_drdynvc(
            &mut server,
            &mut conn,
            DrdynvcClientPdu::Capabilities(CapabilitiesResponsePdu::new(CapsVersion::V3)),
        )
        .await;
        let channel_id = conn
            .stage
            .get_svc_processor::<dvc::DrdynvcServer>()
            .unwrap()
            .get_channel_id_by_type::<DisplayControlServer>()
            .unwrap();
        server_send_drdynvc(
            &mut server,
            &mut conn,
            DrdynvcClientPdu::Create(CreateResponsePdu::new(channel_id, CreationStatus::OK)),
        )
        .await;

        let layout =
            |width| DisplayControlMonitorLayout::new(&[MonitorLayoutEntry::new_primary(width, 768).unwrap()]).unwrap();
        let (first, second) = (layout(1024), layout(1280));
        for layout in [&first, &second] {
            let data = encode_vec(&DisplayControlPdu::MonitorLayout(layout.clone())).unwrap();
            server_send_drdynvc(
                &mut server,
                &mut conn,
                DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(channel_id, data))),
            )
            .await;
        }

        assert_eq!(*requested.lock().unwrap(), [first, second]);
    }

    // oracle: spec MS-RDPEDISP §2.2.2.1, MaxNumMonitors is the number of monitors the server supports.
    #[test]
    fn display_control_advertises_the_display_monitor_count() {
        for monitor_count in [1, 1024] {
            assert_eq!(
                display_control_capabilities(monitor_count).max_num_monitors(),
                monitor_count
            );
        }
    }

    // oracle: mutant advertising no monitors, or a count DisplayControlCapabilities::new rejects.
    #[test]
    fn display_control_falls_back_to_a_single_monitor() {
        for monitor_count in [0, 1025] {
            assert_eq!(
                display_control_capabilities(monitor_count),
                DisplayControlCapabilities::single_monitor()
            );
        }
    }

    const DRDYNVC_CHANNEL_ID: u16 = 1004;

    /// A stage on which `drdynvc` has started, as it does once the client joins the DRDYNVC channel.
    fn stage_with_started_drdynvc(mut drdynvc: dvc::DrdynvcServer) -> ServerActiveStage {
        drdynvc.start().unwrap();
        let mut static_channels = StaticChannelSet::new();
        static_channels.insert(drdynvc);
        static_channels.attach_channel_id(core::any::TypeId::of::<dvc::DrdynvcServer>(), DRDYNVC_CHANNEL_ID);
        test_stage_builder(static_channels).build()
    }

    /// Hands one client DRDYNVC PDU to `server` the way its connection loop does, and returns whether it disconnects.
    async fn server_send_drdynvc(
        server: &mut RdpServer,
        conn: &mut ConnectionDriver,
        pdu: ironrdp_dvc::pdu::DrdynvcClientPdu,
    ) -> bool {
        let frame =
            ironrdp_svc::client_encode_svc_messages(vec![SvcMessage::from(pdu)], DRDYNVC_CHANNEL_ID, 1002).unwrap();
        let mut writer = cliprdr_error_tests::CapturingWriter::default();
        server.handle_x224(conn, &mut writer, &frame).await.unwrap()
    }

    struct PendingDisplay;

    #[async_trait::async_trait]
    impl RdpServerDisplay for PendingDisplay {
        async fn size(&mut self) -> DesktopSize {
            pending().await
        }

        async fn updates(&mut self, _: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
            pending().await
        }
    }

    struct FixedDisplay(DesktopSize);

    #[async_trait::async_trait]
    impl RdpServerDisplay for FixedDisplay {
        async fn size(&mut self) -> DesktopSize {
            self.0
        }

        async fn updates(&mut self, _: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
            pending().await
        }

        async fn monitor_count(&mut self) -> u32 {
            2
        }
    }

    #[tokio::test]
    async fn cancelling_bound_display_call_restores_authenticated_display() {
        let expected = DesktopSize {
            width: 1280,
            height: 720,
        };
        let bound = Arc::new(StdMutex::new(BoundDisplayState {
            display: Some(Box::new(PendingDisplay)),
            ..BoundDisplayState::default()
        }));
        let mut slot = BoundDisplaySlot::new(Box::new(FixedDisplay(expected)), Arc::clone(&bound));

        assert!(tokio::time::timeout(Duration::ZERO, slot.size()).await.is_err());
        assert!(bound.lock().expect("bound display lock poisoned").display.is_some());
    }

    #[tokio::test]
    async fn bound_display_forwards_monitor_count() {
        let bound = Arc::new(StdMutex::new(BoundDisplayState {
            display: Some(Box::new(FixedDisplay(DesktopSize {
                width: 1280,
                height: 720,
            }))),
            ..BoundDisplayState::default()
        }));
        let mut slot = BoundDisplaySlot::new(Box::new(PendingDisplay), Arc::clone(&bound));
        assert_eq!(slot.monitor_count().await, 2);
        bound.lock().unwrap().clear();
        assert_eq!(slot.monitor_count().await, 1);
    }

    #[tokio::test]
    async fn cancelling_connection_drops_bound_resources_and_credentials() {
        let display = Arc::new(StdMutex::new(BoundDisplayState {
            display: Some(Box::new(PendingDisplay)),
            ..BoundDisplayState::default()
        }));
        let input: Arc<StdMutex<Option<Box<dyn RdpServerInputHandler>>>> =
            Arc::new(StdMutex::new(Some(Box::new(NoopInput))));
        let credentials = Arc::new(StdMutex::new(Some(Credentials {
            username: "alice".to_owned(),
            password: "secret".to_owned(),
            domain: None,
        })));
        let connection = async {
            let _binding = BoundConnectionGuard {
                display: Arc::clone(&display),
                input: Arc::clone(&input),
                credentials: Arc::clone(&credentials),
            };
            pending::<()>().await;
        };
        assert!(tokio::time::timeout(Duration::ZERO, connection).await.is_err());
        assert!(display.lock().unwrap().display.is_none());
        assert!(input.lock().unwrap().is_none());
        assert!(credentials.lock().unwrap().is_none());
    }

    #[test]
    fn a_cleared_connection_cannot_restore_an_old_display_lease() {
        let display = Arc::new(StdMutex::new(BoundDisplayState {
            display: Some(Box::new(PendingDisplay)),
            ..BoundDisplayState::default()
        }));
        let lease = BoundDisplayLease::take(&display).unwrap();
        display.lock().unwrap().clear();
        drop(lease);
        assert!(display.lock().unwrap().display.is_none());
    }

    #[tokio::test]
    async fn run_connection_releases_the_static_channels() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        struct ResourceFactory(Arc<AtomicBool>);
        impl StaticChannelFactory for ResourceFactory {
            fn attach(&self, acceptor: &mut Acceptor) {
                acceptor.attach_static_channel(ResourceChannel(Arc::clone(&self.0)));
            }
        }

        let released = Arc::new(AtomicBool::new(false));
        let mut server = RdpServer::builder()
            .with_addr(([127, 0, 0, 1], 0))
            .with_no_security()
            .with_no_input()
            .with_no_display()
            .with_static_channel_factory(Box::new(ResourceFactory(Arc::clone(&released))))
            .build();

        // The client negotiates and then vanishes, so the connection ends in
        // finalization, after its channel backends were built: the path an
        // embedder's accept loop sees when a client drops mid-handshake.
        let (mut client, server_side) = tokio::io::duplex(4096);
        let client = async move {
            let request = nego::ConnectionRequest {
                nego_data: None,
                flags: nego::RequestFlags::empty(),
                protocol: nego::SecurityProtocol::empty(),
                correlation_info: None,
            };
            let request = encode_vec(&X224(request)).expect("encode connection request");
            client.write_all(&request).await.expect("send connection request");
            let mut confirm = [0u8; 128];
            let read = client.read(&mut confirm).await.expect("read connection confirm");
            let _ = decode::<X224<nego::ConnectionConfirm>>(&confirm[..read]).expect("server answered the negotiation");
        };
        let _ = tokio::join!(server.run_connection(server_side), client);

        assert!(
            released.load(Ordering::Relaxed),
            "the channel backends of a finished connection must be released, not held until the next client"
        );
    }
}

/// The server role must drive [`CliprdrServer::drive_timeouts`] on a timer; see
/// [`CLIPRDR_DRIVE_TIMEOUTS_INTERVAL`].
#[cfg(test)]
mod cliprdr_timeout_tests {
    use core::any::TypeId;
    use core::sync::atomic::AtomicU64;

    use ironrdp_cliprdr::Cliprdr;
    use ironrdp_cliprdr::backend::CliprdrBackend;
    use ironrdp_cliprdr::pdu::{
        Capabilities, ClipboardFormat, ClipboardFormatId, ClipboardFormatName, ClipboardGeneralCapabilityFlags,
        ClipboardPdu, ClipboardProtocolVersion, FileContentsRequest, FileContentsResponse, FormatDataRequest,
        FormatDataResponse, FormatList, LockDataId,
    };
    use ironrdp_core::{Encode as _, WriteCursor, impl_as_any};

    use super::*;

    /// The clipboard channel dates locks from [`CliprdrBackend::now_ms`], so the
    /// test owns the clock rather than sleeping.
    #[derive(Debug)]
    struct ClockBackend(Arc<AtomicU64>);

    impl_as_any!(ClockBackend);

    impl CliprdrBackend for ClockBackend {
        fn temporary_directory(&self) -> &str {
            "."
        }

        fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
            ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
                | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                | ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
        }

        fn on_ready(&mut self) {}
        fn on_request_format_list(&mut self) {}
        fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}
        fn on_remote_copy(&mut self, _: &[ClipboardFormat]) {}
        fn on_format_data_request(&mut self, _: FormatDataRequest) {}
        fn on_format_data_response(&mut self, _: FormatDataResponse<'_>) {}
        fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
        fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
        fn on_lock(&mut self, _: LockDataId) {}
        fn on_unlock(&mut self, _: LockDataId) {}

        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn encode_pdu(pdu: &ClipboardPdu<'_>) -> Vec<u8> {
        let mut buf = vec![0u8; pdu.size()];
        pdu.encode(&mut WriteCursor::new(&mut buf)).unwrap();
        buf
    }

    fn capabilities_buf() -> Vec<u8> {
        encode_pdu(&ClipboardPdu::Capabilities(Capabilities::new(
            ClipboardProtocolVersion::V2,
            ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
                | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                | ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES,
        )))
    }

    fn format_list_buf(formats: &[ClipboardFormat]) -> Vec<u8> {
        encode_pdu(&ClipboardPdu::FormatList(
            FormatList::new_unicode(formats, true).unwrap(),
        ))
    }

    fn file_format_list_buf() -> Vec<u8> {
        format_list_buf(&[ClipboardFormat {
            id: ClipboardFormatId(49171),
            name: Some(ClipboardFormatName::new("FileGroupDescriptorW")),
        }])
    }

    fn text_format_list_buf() -> Vec<u8> {
        format_list_buf(&[ClipboardFormat {
            id: ClipboardFormatId::CF_UNICODETEXT,
            name: None,
        }])
    }

    fn connection_with_cliprdr(clock: &Arc<AtomicU64>) -> ConnectionDriver {
        let cliprdr: CliprdrServer = Cliprdr::with_lock_timeouts(
            Box::new(ClockBackend(Arc::clone(clock))),
            Duration::from_millis(100),
            Duration::from_secs(60 * 60),
        );

        let mut static_channels = StaticChannelSet::new();
        static_channels.insert(cliprdr);
        static_channels.attach_channel_id(TypeId::of::<CliprdrServer>(), 1004);

        ConnectionDriver::with_stage(test_stage_builder(static_channels).build())
    }

    /// An expired lock is released once its inactivity timeout elapses -- but
    /// only because something drove the sweep.
    // oracle: mutant discarding the Unlock PDU the sweep produced, or sending it inside the inactivity window.
    #[test]
    fn an_expired_lock_is_released_when_the_sweep_is_driven() {
        let clock = Arc::new(AtomicU64::new(0));
        let mut conn = connection_with_cliprdr(&clock);

        let cliprdr = conn.stage.get_svc_processor_mut::<CliprdrServer>().unwrap();
        cliprdr.process(&capabilities_buf()).unwrap();
        // Files on the remote clipboard make the channel lock it (2.2.4.1).
        let messages = cliprdr.process(&file_format_list_buf()).unwrap();
        assert!(
            messages.len() >= 2,
            "a file FormatList must answer FormatListResponse AND send LockData, got {} message(s)",
            messages.len()
        );

        // The remote clipboard changes: the lock expires but is deliberately
        // NOT released yet, because downloads from it may still be in flight.
        conn.stage
            .get_svc_processor_mut::<CliprdrServer>()
            .unwrap()
            .process(&text_format_list_buf())
            .unwrap();

        assert!(
            conn.drive_cliprdr_timeouts().unwrap().is_none(),
            "a lock that expired 0ms ago is still inside its inactivity window"
        );

        clock.store(500, Ordering::SeqCst);
        assert!(
            matches!(
                conn.drive_cliprdr_timeouts().unwrap(),
                Some(ServerActiveStageOutput::ResponseFrame(_))
            ),
            "past the inactivity timeout the sweep must emit an Unlock PDU; \
             no output means the server leaks the lock for the rest of the session"
        );
    }

    /// A session without a clipboard channel must not be an error path: the
    /// timer fires for every connection.
    // oracle: mutant failing the sweep on a connection without a clipboard channel.
    #[test]
    fn a_session_without_a_clipboard_channel_sweeps_quietly() {
        let mut conn = ConnectionDriver::with_stage(test_stage_builder(StaticChannelSet::new()).build());

        assert!(conn.drive_cliprdr_timeouts().unwrap().is_none());
    }
}

use core::any::TypeId;
use core::mem;

use ironrdp_connector::sspi::{AuthIdentity, UsernameParts};
use ironrdp_connector::{
    ConnectorError, ConnectorErrorExt as _, ConnectorResult, DesktopSize, MonotonicInstant, Sequence, State, Written,
    encode_x224_packet, general_err, reason_err,
};
use ironrdp_core::{ReadCursor, WriteBuf, decode, decode_cursor};
use ironrdp_pdu as pdu;
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::rdp::client_info::PasswordCookie;
use ironrdp_pdu::x224::X224;
use ironrdp_svc::{MAX_STATIC_CHANNELS, StaticChannelKey, StaticChannelSet, SvcServerProcessor};
use pdu::rdp::capability_sets::CapabilitySet;
use pdu::rdp::client_info::{ClientAutoReconnect, Credentials};
use pdu::rdp::headers::ShareControlPdu;
use pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode, ServerSetErrorInfoPdu};
use pdu::rdp::server_license::{LicensePdu, LicensingErrorMessage};
use pdu::{gcc, mcs, nego, rdp};
use rand::RngCore as _;
use tracing::{debug, warn};

use super::channel_connection::ChannelConnectionSequence;
use super::finalization::FinalizationSequence;
use crate::util::{self, wrap_share_data};

const IO_CHANNEL_ID: u16 = 1003;
// Also the fixed MCS server channel ID (0x03EA) that MS-RDPBCGR 3.3.1.5 defines,
// which is why it doubles as the `initiator` on every server-to-client Send Data
// Indication in this file (License, Demand Active, Initiate Multitransport Request
// per 3.3.5.15.1) rather than the user's own MCS channel ID.
const USER_CHANNEL_ID: u16 = 1002;

/// Server side of the [1.3.1.1] Connection Sequence.
///
/// Once a step fails, or once the connection is accepted, further steps return an error.
/// An accepted acceptor keeps its result for [`Acceptor::get_result`].
///
/// [1.3.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/023f1e69-cfe8-4ee6-9ee0-7e759fb4e4ee
pub struct Acceptor {
    pub(crate) state: AcceptorState,
    security: SecurityProtocol,
    io_channel_id: u16,
    user_channel_id: u16,
    message_channel_id: Option<u16>,
    desktop_size: DesktopSize,
    keyboard_layout: u32,
    keyboard_type: gcc::KeyboardType,
    ime_file_name: String,
    /// The client's MultiTransportChannelData block flags (MS-RDPBCGR
    /// 2.2.1.3.8), when it sent one. `None` when the client did not send the
    /// block at all, distinct from `Some(empty())` (block present, no flags
    /// set): the server's own block MUST be omitted in the former case but
    /// not the latter (2.2.1.4).
    multitransport_flags: Option<gcc::MultiTransportFlags>,
    early_capability_flags: gcc::ClientEarlyCapabilityFlags,
    client_monitors: Vec<gcc::Monitor>,
    routing_token: Option<String>,
    client_cluster_data: Option<gcc::ClientClusterData>,
    password_cookie: Option<PasswordCookie>,
    server_capabilities: Vec<CapabilitySet>,
    static_channels: StaticChannelSet,
    saved_for_reactivation: AcceptorState,
    pub(crate) creds: Option<Credentials>,
    received_credentials: Option<ReceivedCredentials>,
    credentials_handled: bool,
    received_auto_reconnect: Option<ClientAutoReconnect>,
    honor_auto_reconnect: bool,
    reactivation: bool,
    honor_client_desktop_size: Option<DesktopSize>,
    /// UDP multitransport flags to advertise to the client and, if it
    /// reciprocates, to offer. `None` disables the feature entirely: no
    /// Server MultiTransportChannelData block is sent, and no Initiate
    /// Multitransport Request follows. See `set_multitransport_offer()`.
    offer_multitransport: Option<gcc::MultiTransportFlags>,
    /// The flags actually written into the Server MultiTransportChannelData
    /// block during Basic Settings Exchange, or `None` if no block was sent.
    /// Everything after that exchange decides from this snapshot rather than
    /// from `offer_multitransport`, so a later `set_multitransport_offer()`
    /// call cannot send a request, or report a Soft-Sync result, that the
    /// client was never told about.
    advertised_multitransport: Option<gcc::MultiTransportFlags>,
    /// The Initiate Multitransport Request sent to the client, once
    /// `MultitransportBootstrapping` has run. See `multitransport_request()`.
    sent_multitransport_request: Option<rdp::multitransport::MultitransportRequestPdu>,
    /// Source of randomness for the Initiate Multitransport Request's security
    /// cookie and request ID. See `set_multitransport_security_rng()`.
    multitransport_security_rng: Box<dyn MultitransportSecurityRng>,
    /// Whether the Initiate Multitransport Response matching
    /// `sent_multitransport_request` was received, and whether it reported
    /// success. `None` until a matching response arrives. See
    /// [`AcceptorResult::multitransport_response_success`].
    received_multitransport_response: Option<bool>,
}

/// Source of randomness for the security cookie and request ID the acceptor
/// sends in an Initiate Multitransport Request PDU (MS-RDPBCGR 2.2.15.1).
///
/// [`Acceptor::step`] is otherwise a pure function of its inputs and stored
/// state, which is what makes the sans-I/O sequence deterministic and
/// testable by feeding it bytes; reading a global RNG from inside `step`
/// would be a hidden side channel breaking that. Injected instead via
/// [`Acceptor::set_multitransport_security_rng`], defaulting to an OS-backed
/// implementation.
pub trait MultitransportSecurityRng: Send {
    /// Fill `cookie` with random bytes for the security cookie field.
    fn fill_security_cookie(&mut self, cookie: &mut [u8; 16]);
    /// Produce the request ID.
    fn next_request_id(&mut self) -> u32;
}

/// Default [`MultitransportSecurityRng`], backed by the OS RNG via `rand::rng()`.
struct OsMultitransportSecurityRng;

impl MultitransportSecurityRng for OsMultitransportSecurityRng {
    fn fill_security_cookie(&mut self, cookie: &mut [u8; 16]) {
        rand::rng().fill_bytes(cookie);
    }

    fn next_request_id(&mut self) -> u32 {
        rand::rng().next_u32()
    }
}

/// Minimum and maximum desktop dimension honored from a client.
///
/// A desktop dimension in RDP is a `u16`; [MS-RDPBCGR] caps it at 8192, and
/// 200 is a conservative floor. A client-requested dimension outside this
/// range is not honored: the acceptor keeps the server-provided desktop size
/// rather than treating the request as an error.
const MIN_DESKTOP_DIM: u16 = 200;
const MAX_DESKTOP_DIM: u16 = 8192;

/// Returns the client-requested desktop size if both dimensions are within the
/// protocol-legal range, otherwise `None`.
fn validate_desktop_size(width: u16, height: u16) -> Option<DesktopSize> {
    if (MIN_DESKTOP_DIM..=MAX_DESKTOP_DIM).contains(&width) && (MIN_DESKTOP_DIM..=MAX_DESKTOP_DIM).contains(&height) {
        Some(DesktopSize { width, height })
    } else {
        None
    }
}

/// Writes `size` into every Bitmap capability set in `capabilities`.
///
/// The server advertises its desktop size in the Bitmap capability set of the
/// Demand Active PDU; this keeps that advertisement in sync with `size`.
fn set_bitmap_desktop_size(capabilities: &mut [CapabilitySet], size: DesktopSize) {
    for cap in capabilities.iter_mut() {
        if let CapabilitySet::Bitmap(cap) = cap {
            cap.desktop_width = size.width;
            cap.desktop_height = size.height;
        }
    }
}

/// Protocol source and handshake-authentication status of received credentials.
///
/// Servers must not infer this from their configured security mode: the origin
/// records what the acceptor actually received during negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialOrigin {
    /// Received in the ClientInfoPdu (MS-RDPBCGR 2.2.1.11).
    ///
    /// These credentials are client-supplied and have not been authenticated by
    /// the protocol handshake. A server should validate them before using them
    /// to select identity-bound resources.
    ClientInfo,
    /// Delegated TSPasswordCreds decrypted by CredSSP (MS-CSSP).
    ///
    /// CredSSP authenticated the principal during the exchange. A server may
    /// still run authorization policy before starting or selecting a session.
    CredSspDelegated,
}

/// Credentials received by the acceptor together with their protocol origin.
///
/// Keeping both values in one type makes it impossible to expose credentials
/// without the provenance required to interpret their authentication status.
#[derive(Clone, Debug)]
pub struct ReceivedCredentials {
    /// CredSSP UPNs remain intact in `username`, with no `domain`.
    /// Down-level names separate the account name and optional NetBIOS domain.
    pub credentials: Credentials,
    pub origin: CredentialOrigin,
}

#[derive(Debug)]
pub struct AcceptorResult {
    pub static_channels: StaticChannelSet,
    pub capabilities: Vec<CapabilitySet>,
    pub input_events: Vec<Vec<u8>>,
    pub user_channel_id: u16,
    pub io_channel_id: u16,
    /// MCS channel ID of the message channel, present when the client requested
    /// one via Client Message Channel Data (section 2.2.1.3.7).
    ///
    /// Server-initiated PDUs that ride the message channel (network auto-detect
    /// per section 2.2.14, multitransport bootstrap, heartbeat) are sent on this
    /// channel. `None` when the client did not request it.
    pub message_channel_id: Option<u16>,
    pub reactivation: bool,
    /// Keyboard layout identifier (KLID) announced by the client in its GCC
    /// Client Core Data (section 2.2.1.3.2, `keyboardLayout`).
    ///
    /// This is the low word of a Windows locale identifier (e.g. `0x0000_0409`
    /// for US English, `0x0000_040C` for French). `0` when the client did not
    /// announce one. Servers can use it to pick a server-side keyboard layout
    /// matching the client without changing any local input state.
    pub keyboard_layout: u32,
    /// Keyboard type announced by the client in its GCC Client Core Data
    /// (section 2.2.1.3.2, `keyboardType`).
    ///
    /// `KeyboardType(0)` when the client did not announce one (0 is not among the
    /// documented values, so it doubles as "unset" the same way `keyboard_layout`'s
    /// `0` does).
    pub keyboard_type: gcc::KeyboardType,
    /// Input method editor file name announced by the client in its GCC Client Core
    /// Data (section 2.2.1.3.2, `imeFileName`).
    ///
    /// Populated for East Asian IME-based input locales; empty otherwise.
    pub ime_file_name: String,
    /// Early capability flags announced by the client in its GCC Client Core
    /// Data (section 2.2.1.3.2, `earlyCapabilityFlags`).
    ///
    /// Empty when the client did not send the optional field. Servers use it
    /// to gate optional features the client has to opt into, e.g. Server
    /// Heartbeat PDUs (`RNS_UD_CS_SUPPORT_HEARTBEAT_PDU`, section 2.2.16.1).
    pub client_early_capability_flags: gcc::ClientEarlyCapabilityFlags,
    /// The monitors the client announced in its GCC Client Monitor Data
    /// (section 2.2.1.3.6), in the order it sent them, with their positions on
    /// the client's virtual desktop.
    ///
    /// Empty when the client did not send the block, which a client with a
    /// single monitor commonly does not. Servers that can present a variable
    /// number of outputs use it to present as many as the client has.
    ///
    /// This is the client's layout, in the client's coordinates. It does not
    /// change what the acceptor announces back: the Monitor Layout PDU
    /// (section 2.2.12.1, sent when the client supports it) describes the
    /// server's session and still lists one monitor spanning the desktop size,
    /// whatever the server presents.
    pub client_monitors: Vec<gcc::Monitor>,
    /// Multitransport (MS-RDPEMT) capability flags announced by the client in
    /// its GCC `MultiTransportChannelData` block (section 2.2.1.3.8).
    ///
    /// Empty when the client did not send a multitransport block. Servers that
    /// implement UDP multitransport can use it to decide whether to send a
    /// Server Initiate Multitransport Request.
    pub multitransport_flags: gcc::MultiTransportFlags,
    /// Whether the Initiate Multitransport Response matching the sent
    /// request was received during the connection sequence, and whether it
    /// reported success. `None` when no request was sent, or a matching
    /// response never arrived.
    pub multitransport_response_success: Option<bool>,
    /// Credentials received from the client during SecureSettingsExchange.
    ///
    /// Present for TLS-mode connections where the client sends credentials
    /// in the ClientInfoPdu. For CredSSP/Hybrid connections, credentials are
    /// handled before capability exchange and are not exposed here.
    ///
    /// Servers that need to validate credentials (e.g., via PAM or LDAP)
    /// should use a [`ConnectionSetupHandler`](crate::ConnectionSetupHandler).
    pub credentials: Option<Credentials>,
    /// Client Auto-Reconnect Packet received in the Client Info PDU.
    ///
    /// This is present when the client resumes a session using an
    /// `ARC_CS_PRIVATE_PACKET`. The packet has already passed wire-format
    /// validation, but the server must still verify its security verifier
    /// against the reconnect random for the target session.
    pub auto_reconnect: Option<ClientAutoReconnect>,
    /// Routing token the client sent in its X.224 Connection Request (MS-RDPBCGR 2.2.1.1), after the
    /// `Cookie: msts=` prefix.
    ///
    /// A client redirected by a Server Redirection PDU sends the load-balancing information of that PDU here.
    pub routing_token: Option<String>,
    /// GCC Client Cluster Data (MS-RDPBCGR 2.2.1.3.5), when the client sent it.
    ///
    /// It carries the session a redirected client asks to reconnect to.
    pub client_cluster_data: Option<gcc::ClientClusterData>,
    /// Password cookie the client sent in its Client Info PDU instead of a password.
    ///
    /// A client redirected by a Server Redirection PDU passes the cookie of that PDU to the target server.
    pub password_cookie: Option<PasswordCookie>,
}

impl Acceptor {
    pub fn new(
        security: SecurityProtocol,
        desktop_size: DesktopSize,
        capabilities: Vec<CapabilitySet>,
        creds: Option<Credentials>,
    ) -> Self {
        Self {
            security,
            state: AcceptorState::InitiationWaitRequest,
            user_channel_id: USER_CHANNEL_ID,
            io_channel_id: IO_CHANNEL_ID,
            message_channel_id: None,
            desktop_size,
            keyboard_layout: 0,
            keyboard_type: gcc::KeyboardType(0),
            ime_file_name: String::new(),
            multitransport_flags: None,
            early_capability_flags: gcc::ClientEarlyCapabilityFlags::empty(),
            client_monitors: Vec::new(),
            routing_token: None,
            client_cluster_data: None,
            password_cookie: None,
            server_capabilities: capabilities,
            static_channels: StaticChannelSet::new(),
            saved_for_reactivation: Default::default(),
            creds,
            received_credentials: None,
            credentials_handled: false,
            received_auto_reconnect: None,
            honor_auto_reconnect: true,
            reactivation: false,
            honor_client_desktop_size: None,
            offer_multitransport: None,
            advertised_multitransport: None,
            sent_multitransport_request: None,
            multitransport_security_rng: Box::new(OsMultitransportSecurityRng),
            received_multitransport_response: None,
        }
    }

    /// Overrides the source of randomness used for the security cookie and
    /// request ID in an Initiate Multitransport Request PDU. Defaults to an
    /// OS-backed RNG; intended for tests that need deterministic output.
    pub fn set_multitransport_security_rng(&mut self, rng: Box<dyn MultitransportSecurityRng>) {
        self.multitransport_security_rng = rng;
    }

    /// Adopt the desktop size requested by the client in its Client Core Data
    /// instead of the size this acceptor was constructed with, clamped to an
    /// operator-configured maximum.
    ///
    /// The client's requested resolution is only carried in the GCC Client
    /// Core Data of the MCS Connect Initial PDU; the desktop size echoed back
    /// later in the client's Confirm Active is, per [MS-RDPBCGR] 2.2.1.13.2,
    /// the value the client copied from the *server's* Demand Active, so it
    /// cannot be used to discover what the client originally asked for. When
    /// this is enabled, the client's request is first clamped per dimension to
    /// the operator maximum and then validated against the protocol-legal range;
    /// if the clamped size is legal the acceptor negotiates it from the start (it
    /// is written into the server's Bitmap capability set before Demand Active is
    /// sent), avoiding a Deactivation-Reactivation resize round trip.
    ///
    /// Pass `Some(max)` to honor the client's request, clamped per dimension to
    /// `max`: the client can ask for a *smaller* desktop than `max`, but never a
    /// larger one. The desktop size is a client-controlled `u16` bounded only by
    /// the protocol ([200, 8192]); without a ceiling, a client could request
    /// e.g. 8192×8192 and drive the server's framebuffer/encoder allocation off
    /// that untrusted number (~256 MiB per frame buffer). `max` is that ceiling
    /// — set it to what the server is actually willing to render (for instance
    /// the host display's native resolution). Pass `None` to disable honoring
    /// entirely and always enforce the server-provided size.
    ///
    /// `None` is the default, preserving the previous behavior of always
    /// enforcing the server-provided size.
    ///
    /// # Precondition
    ///
    /// Enabling this only makes sense together with a display handler
    /// ([`RdpServerDisplay`]) whose `request_initial_size` actually adopts (or
    /// at least intersects) the size it is given. The acceptor negotiates the
    /// client's size, but the server still builds its framebuffer/encoder from
    /// the size the display handler reports; if that handler ignores the
    /// requested size and returns a fixed, smaller framebuffer, the resulting
    /// mismatch can cause the client to be dropped. With a fixed-size display
    /// handler, leave this disabled.
    ///
    /// [`RdpServerDisplay`]: <https://docs.rs/ironrdp-server/latest/ironrdp_server/trait.RdpServerDisplay.html>
    pub fn set_honor_client_desktop_size(&mut self, max: Option<DesktopSize>) {
        self.honor_client_desktop_size = max;
    }

    /// Whether a Client Auto-Reconnect Packet defers the client's credentials
    /// to the server's check of its verifier. Enabled by default.
    ///
    /// A deferred client goes through capability exchange and finalization
    /// before anything about it has been checked, so a server that holds no
    /// cookie to verify against should disable this: the packet is then
    /// dropped and the credentials are handled as for any other logon.
    pub fn set_honor_auto_reconnect(&mut self, honor: bool) {
        self.honor_auto_reconnect = honor;
    }

    /// Advertise UDP multitransport support (MS-RDPBCGR 2.2.1.4.6) and offer
    /// it to clients that reciprocate.
    ///
    /// Pass `Some(flags)` to send a Server MultiTransportChannelData block
    /// with these flags during Basic Settings Exchange, and, once licensing
    /// completes, an Initiate Multitransport Request for reliable UDP
    /// (`TRANSPORT_TYPE_UDP_FECR`) if `flags` includes it and the client's
    /// own Client MultiTransportChannelData reciprocated. Lossy UDP
    /// (`TRANSPORT_TYPE_UDP_FECL`) is accepted in `flags` for advertisement
    /// purposes but this acceptor never requests it; only the reliable
    /// transport is implemented. Include `SOFT_SYNC_TCP_TO_UDP` to also
    /// support switching dynamic virtual channels from TCP to UDP after the
    /// sideband transport is up; see
    /// [`multitransport_soft_sync_negotiated()`](Self::multitransport_soft_sync_negotiated).
    ///
    /// Offering requires the client to have requested an MCS message
    /// channel (MS-RDPBCGR 2.2.1.3.7): both the request and, when owed, the
    /// client's response travel on it. If the client never requests one, no
    /// request is sent regardless of this setting.
    ///
    /// `None` is the default: no multitransport block is advertised and no
    /// request is ever sent.
    ///
    /// Only a call made before Basic Settings Exchange takes effect. The
    /// flags advertised there are what the later request and
    /// `multitransport_soft_sync_negotiated()` are based on; changing the
    /// offer afterwards does not alter a negotiation already under way.
    ///
    /// This acceptor only bootstraps and sends the request; it does not
    /// itself establish the RDPEUDP2 sideband transport the request
    /// promises. Enabling this without a caller that drives that
    /// establishment (over `multitransport_request()`) makes every
    /// reciprocating client attempt a UDP connection that cannot succeed.
    pub fn set_multitransport_offer(&mut self, flags: Option<gcc::MultiTransportFlags>) {
        self.offer_multitransport = flags;
    }

    /// Returns the Initiate Multitransport Request sent to the client, if
    /// [`MultitransportBootstrapping`](AcceptorState::MultitransportBootstrapping)
    /// has run and decided to offer UDP multitransport.
    ///
    /// The caller should treat a `Some` here as the signal to begin
    /// establishing the sideband UDP transport (RDPEUDP2 + TLS + RDPEMT)
    /// using `request_id` and `security_cookie`, in parallel with (not
    /// blocking) the rest of the acceptor sequence: this acceptor does not
    /// wait for the client's Initiate Multitransport Response before
    /// continuing on to capability negotiation, since MS-RDPBCGR 3.2.5.15.1
    /// only obliges the client to send one when Soft-Sync is negotiated or
    /// the attempt failed, never on a plain successful bootstrap.
    ///
    /// `None` before `MultitransportBootstrapping` has run, or when
    /// multitransport was not offered
    /// ([`set_multitransport_offer()`](Self::set_multitransport_offer)
    /// disabled or the client did not reciprocate). Bootstrapping does not
    /// run again on reactivation, so no new request is sent then, but a
    /// request from before reactivation carries forward and is still
    /// returned here: `CapabilitiesWaitConfirm`'s late-response tolerance
    /// needs it to remain visible across reactivation too.
    pub fn multitransport_request(&self) -> Option<&rdp::multitransport::MultitransportRequestPdu> {
        self.sent_multitransport_request.as_ref()
    }

    /// Whether both peers advertised Soft-Sync support for multitransport.
    ///
    /// `None` before [`multitransport_request()`](Self::multitransport_request)
    /// returns `Some`: no request was sent, so nothing was actually
    /// negotiated regardless of what the GCC flags alone would suggest.
    pub fn multitransport_soft_sync_negotiated(&self) -> Option<bool> {
        self.sent_multitransport_request.as_ref()?;
        Some(
            self.advertised_multitransport
                .is_some_and(|offer| offer.contains(gcc::MultiTransportFlags::SOFT_SYNC_TCP_TO_UDP))
                && self
                    .multitransport_flags
                    .is_some_and(|flags| flags.contains(gcc::MultiTransportFlags::SOFT_SYNC_TCP_TO_UDP)),
        )
    }

    /// Returns `true` if `data` (an MCS SendDataRequest already decoded from
    /// the wire) is on the message channel while a multitransport request is
    /// outstanding AND its payload strictly decodes as an Initiate
    /// Multitransport Response, after logging the response against the
    /// outstanding request (matching request IDs); `false` otherwise, leaving
    /// the caller to handle `data`. MS-RDPBCGR 3.2.5.15.1 gives this response
    /// no fixed position relative to the rest of the handshake: it depends on
    /// when the client resolves its own bootstrapping and whether the
    /// sideband attempt failed, so both `CapabilitiesWaitConfirm` and
    /// `ConnectionFinalization` tolerate it landing wherever it actually
    /// shows up rather than only where `MultitransportBootstrapping`'s own
    /// comment describes as typical.
    ///
    /// The message channel also carries Auto-Detect Response and Heartbeat
    /// PDUs (2.2.1.4.5, 2.2.8.1.1.2.1), so a channel-and-outstanding-request
    /// check alone would misclassify that traffic too; requiring the decode
    /// to actually succeed here lets callers fall through to their own
    /// handling for anything that isn't really a response, mirroring how
    /// `ClientConnectorState::ConnectTimeAutoDetection` demuxes the same
    /// channel client-side.
    fn is_late_multitransport_response(&mut self, data: &mcs::SendDataRequest<'_>) -> bool {
        let Some(sent) = self.sent_multitransport_request.as_ref() else {
            return false;
        };
        if Some(data.channel_id) != self.message_channel_id {
            return false;
        }
        // `decode` alone would accept a valid response followed by trailing
        // bytes. This acceptor advertises ENCRYPTION_LEVEL_NONE, so the
        // response carries the 4-byte Basic Security Header (MS-RDPBCGR
        // 2.2.15.2) and is exactly 12 bytes: anything left over means the
        // payload is something else.
        let mut cursor = ReadCursor::new(data.user_data.as_ref());
        let Ok(response) = decode_cursor::<rdp::multitransport::MultitransportResponsePdu>(&mut cursor) else {
            return false;
        };
        if !cursor.is_empty() {
            return false;
        }
        if response.request_id == sent.request_id {
            debug!(
                request_id = response.request_id,
                success = response.is_success(),
                "Received Initiate Multitransport Response"
            );
            self.received_multitransport_response = Some(response.is_success());
        } else {
            warn!(
                response.request_id,
                expected_request_id = sent.request_id,
                "Initiate Multitransport Response request ID does not match the sent request"
            );
        }
        true
    }

    pub fn new_deactivation_reactivation(
        mut consumed: Acceptor,
        static_channels: StaticChannelSet,
        desktop_size: DesktopSize,
    ) -> ConnectorResult<Self> {
        let AcceptorState::CapabilitiesSendServer {
            early_capability,
            channels,
        } = consumed.saved_for_reactivation
        else {
            return Err(general_err!("invalid acceptor state"));
        };

        set_bitmap_desktop_size(&mut consumed.server_capabilities, desktop_size);
        let state = AcceptorState::CapabilitiesSendServer {
            early_capability,
            channels: channels.clone(),
        };
        let saved_for_reactivation = AcceptorState::CapabilitiesSendServer {
            early_capability,
            channels,
        };
        Ok(Self {
            security: consumed.security,
            state,
            user_channel_id: consumed.user_channel_id,
            io_channel_id: consumed.io_channel_id,
            message_channel_id: consumed.message_channel_id,
            desktop_size,
            keyboard_layout: consumed.keyboard_layout,
            keyboard_type: consumed.keyboard_type,
            ime_file_name: consumed.ime_file_name,
            multitransport_flags: consumed.multitransport_flags,
            early_capability_flags: consumed.early_capability_flags,
            client_monitors: consumed.client_monitors,
            routing_token: consumed.routing_token,
            client_cluster_data: consumed.client_cluster_data,
            password_cookie: consumed.password_cookie,
            server_capabilities: consumed.server_capabilities,
            static_channels,
            saved_for_reactivation,
            creds: consumed.creds,
            received_credentials: consumed.received_credentials,
            credentials_handled: consumed.credentials_handled,
            received_auto_reconnect: consumed.received_auto_reconnect,
            honor_auto_reconnect: consumed.honor_auto_reconnect,
            reactivation: true,
            honor_client_desktop_size: consumed.honor_client_desktop_size,
            offer_multitransport: consumed.offer_multitransport,
            advertised_multitransport: consumed.advertised_multitransport,
            sent_multitransport_request: consumed.sent_multitransport_request,
            multitransport_security_rng: consumed.multitransport_security_rng,
            received_multitransport_response: consumed.received_multitransport_response,
        })
    }

    pub fn attach_static_channel<T>(&mut self, channel: T)
    where
        T: SvcServerProcessor + 'static,
    {
        let channel_name = channel.channel_name();
        let channel_key = StaticChannelKey::Typed(TypeId::of::<T>());
        if self.static_channels.get_by_type::<T>().is_none() && self.static_channels.len() >= MAX_STATIC_CHANNELS {
            warn!(max_channels = MAX_STATIC_CHANNELS, "Static channel limit reached");
            return;
        }
        if let Some((existing_key, _)) = self.static_channels.get_by_channel_name_key(&channel_name)
            && existing_key != channel_key
        {
            warn!(?channel_name, "Static channel name is already registered");
            return;
        }
        self.static_channels.insert(channel);
    }

    /// Attaches a runtime-defined static virtual channel.
    ///
    /// This permits multiple instances of the same processor type, each with its own negotiated
    /// channel name. `false` means the static-channel limit was reached or the name is already
    /// registered.
    pub fn attach_dynamic_static_channel<T>(&mut self, channel: T) -> bool
    where
        T: SvcServerProcessor + 'static,
    {
        let channel_name = channel.channel_name();
        if self.static_channels.len() >= MAX_STATIC_CHANNELS
            || self.static_channels.get_by_channel_name_key(&channel_name).is_some()
        {
            return false;
        }

        self.static_channels.insert_dynamic(channel).is_some()
    }

    pub fn reached_security_upgrade(&self) -> Option<SecurityProtocol> {
        match self.state {
            AcceptorState::SecurityUpgrade { .. } => Some(self.security),
            _ => None,
        }
    }

    /// # Panics
    ///
    /// Panics if state is not [AcceptorState::SecurityUpgrade].
    pub fn mark_security_upgrade_as_done(&mut self) {
        assert!(self.reached_security_upgrade().is_some());
        self.step(&[], None, &mut WriteBuf::new())
            .expect("transition to next state");
        debug_assert!(self.reached_security_upgrade().is_none());
    }

    pub fn should_perform_credssp(&self) -> bool {
        matches!(self.state, AcceptorState::Credssp { .. })
    }

    pub(crate) fn desktop_size(&self) -> DesktopSize {
        self.desktop_size
    }

    pub(crate) fn is_reactivation(&self) -> bool {
        self.reactivation
    }

    /// Whether the client supplied a well-formed Client Auto-Reconnect Packet.
    ///
    /// The server still has to verify its security verifier before accepting
    /// the connection.
    pub(crate) fn is_auto_reconnect_attempt(&self) -> bool {
        self.received_auto_reconnect.is_some()
    }

    pub(crate) fn is_ready_for_capability_exchange(&self) -> bool {
        matches!(self.state, AcceptorState::CapabilitiesSendServer { .. })
    }

    /// Returns credentials received during the current handshake, if any.
    pub(crate) fn received_credentials(&self) -> Option<&ReceivedCredentials> {
        self.received_credentials.as_ref()
    }

    /// Whether credentials need handling after channel joins and ClientInfo.
    pub(crate) fn credentials_need_handling(&self) -> bool {
        matches!(self.state, AcceptorState::LicensingExchange { .. })
            && !self.is_auto_reconnect_attempt()
            && self.received_credentials.is_some()
            && !self.credentials_handled
    }

    pub(crate) fn mark_credentials_handled(&mut self) {
        self.credentials_handled = true;
    }

    fn credentials_for_result(&mut self) -> Option<Credentials> {
        self.received_credentials
            .take()
            .filter(|received| received.origin == CredentialOrigin::ClientInfo)
            .map(|received| received.credentials)
    }

    /// Encodes a Set Error Info PDU for a user authorization failure ([MS-RDPBCGR] section 2.2.5.1.1).
    ///
    /// Returns zero without writing if the client did not advertise error-info support.
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
    pub fn encode_access_denied(&self, output: &mut WriteBuf) -> ConnectorResult<usize> {
        if !self
            .early_capability_flags
            .contains(gcc::ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU)
        {
            debug!("Omitting access-denied PDU because the client did not advertise error-info support");
            return Ok(0);
        }

        let info = wrap_share_data(
            rdp::headers::ShareDataPdu::ServerSetErrorInfo(ServerSetErrorInfoPdu(ErrorInfo::ProtocolIndependentCode(
                ProtocolIndependentCode::ServerInsufficientPrivileges,
            ))),
            0,
        );
        debug!(message = ?info, "Send");
        util::encode_send_data_indication(self.user_channel_id, self.io_channel_id, &info, output)
    }

    /// Stores CredSSP/NLA credentials for the same validation and binding path as TLS ClientInfo credentials.
    pub(crate) fn set_received_credssp_credentials(&mut self, identity: AuthIdentity) {
        let (username, domain) = match identity.username.parts() {
            UsernameParts::UserPrincipalName(parts) => (parts.upn().to_owned(), None),
            UsernameParts::DownLevelLogonName(parts) => (
                parts.account_name().to_owned(),
                parts.netbios_domain().map(str::to_owned),
            ),
        };
        self.received_credentials = Some(ReceivedCredentials {
            credentials: Credentials {
                username,
                password: identity.password.as_ref().clone(),
                domain,
            },
            origin: CredentialOrigin::CredSspDelegated,
        });
        self.credentials_handled = false;
    }

    /// # Panics
    ///
    /// Panics if state is not [AcceptorState::Credssp].
    pub fn mark_credssp_as_done(&mut self) {
        assert!(self.should_perform_credssp());
        let res = self
            .step(&[], None, &mut WriteBuf::new())
            .expect("transition to next state");
        debug_assert!(!self.should_perform_credssp());
        assert_eq!(res, Written::Nothing);
    }

    pub fn get_result(&mut self) -> Option<AcceptorResult> {
        match mem::take(&mut self.state) {
            AcceptorState::Accepted {
                channels: _channels, // TODO: what about ChannelDef?
                client_capabilities,
                input_events,
            } => Some(AcceptorResult {
                static_channels: mem::take(&mut self.static_channels),
                capabilities: client_capabilities,
                input_events,
                user_channel_id: self.user_channel_id,
                io_channel_id: self.io_channel_id,
                message_channel_id: self.message_channel_id,
                keyboard_layout: self.keyboard_layout,
                keyboard_type: self.keyboard_type,
                ime_file_name: self.ime_file_name.clone(),
                multitransport_flags: self
                    .multitransport_flags
                    .unwrap_or_else(gcc::MultiTransportFlags::empty),
                multitransport_response_success: self.received_multitransport_response,
                client_early_capability_flags: self.early_capability_flags,
                client_monitors: self.client_monitors.clone(),
                reactivation: self.reactivation,
                credentials: self.credentials_for_result(),
                auto_reconnect: self.received_auto_reconnect.take(),
                routing_token: self.routing_token.clone(),
                client_cluster_data: self.client_cluster_data.clone(),
                password_cookie: self.password_cookie.clone(),
            }),
            previous_state => {
                self.state = previous_state;
                None
            }
        }
    }
}

#[derive(Default, Debug)]
#[non_exhaustive]
pub enum AcceptorState {
    #[default]
    Consumed,

    InitiationWaitRequest,
    InitiationSendConfirm {
        requested_protocol: SecurityProtocol,
    },
    SecurityUpgrade {
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
    },
    Credssp {
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
    },
    BasicSettingsWaitInitial {
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
    },
    BasicSettingsSendResponse {
        requested_protocol: SecurityProtocol,
        protocol: SecurityProtocol,
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, Option<gcc::ChannelDef>)>,
    },
    ChannelConnection {
        protocol: SecurityProtocol,
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
        connection: ChannelConnectionSequence,
    },
    RdpSecurityCommencement {
        protocol: SecurityProtocol,
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    SecureSettingsExchange {
        protocol: SecurityProtocol,
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    LicensingExchange {
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    /// After licensing, decide whether to offer UDP multitransport
    /// (MS-RDPBCGR 2.2.15.1) and, if so, send the Initiate Multitransport
    /// Request.
    ///
    /// Unlike the client's `MultitransportBootstrapping`, which is purely
    /// reactive (it waits to read whatever the server sends), this state is
    /// where the server actively decides and writes: it is entered with
    /// nothing to read, decides based on the client's advertised
    /// `multitransport_flags` and the offer the server itself advertised
    /// during Basic Settings Exchange, and either sends the request or skips
    /// it, either way moving straight on to `CapabilitiesSendServer` in the
    /// same step.
    ///
    /// There is deliberately no state mirroring the client's
    /// `MultitransportPending`: MS-RDPBCGR 3.2.5.15.1 only obliges the client
    /// to send an Initiate Multitransport Response when Soft-Sync is
    /// negotiated or the sideband attempt failed, so on the common
    /// successful, non-Soft-Sync path no response is ever sent. Blocking
    /// here to read one would stall the handshake forever in exactly that
    /// case. Establishing the actual UDP transport (RDPEUDP2 + TLS + RDPEMT)
    /// is the caller's responsibility, driven out of band from this request:
    /// see [`Acceptor::multitransport_request()`]. Because the client sends
    /// its response, if any, before it ever reads the server's Demand
    /// Active, IronRDP's own client always sends one (if at all) before the
    /// Confirm Active on the wire. That is a client behavior, not a
    /// protocol guarantee 3.2.5.15.1 makes: a conforming third-party client
    /// could just as legitimately send it later, during finalization. Both
    /// `CapabilitiesWaitConfirm` and `ConnectionFinalization` tolerate and
    /// consume it wherever it actually lands, rather than this state
    /// waiting for it.
    MultitransportBootstrapping {
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    CapabilitiesSendServer {
        early_capability: Option<gcc::ClientEarlyCapabilityFlags>,
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    MonitorLayoutSend {
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    CapabilitiesWaitConfirm {
        channels: Vec<(u16, gcc::ChannelDef)>,
    },
    ConnectionFinalization {
        finalization: FinalizationSequence,
        channels: Vec<(u16, gcc::ChannelDef)>,
        client_capabilities: Vec<CapabilitySet>,
    },
    Accepted {
        channels: Vec<(u16, gcc::ChannelDef)>,
        client_capabilities: Vec<CapabilitySet>,
        input_events: Vec<Vec<u8>>,
    },
}

impl State for AcceptorState {
    fn name(&self) -> &'static str {
        match self {
            Self::Consumed => "Consumed",
            Self::InitiationWaitRequest => "InitiationWaitRequest",
            Self::InitiationSendConfirm { .. } => "InitiationSendConfirm",
            Self::SecurityUpgrade { .. } => "SecurityUpgrade",
            Self::Credssp { .. } => "Credssp",
            Self::BasicSettingsWaitInitial { .. } => "BasicSettingsWaitInitial",
            Self::BasicSettingsSendResponse { .. } => "BasicSettingsSendResponse",
            Self::ChannelConnection { .. } => "ChannelConnection",
            Self::RdpSecurityCommencement { .. } => "RdpSecurityCommencement",
            Self::SecureSettingsExchange { .. } => "SecureSettingsExchange",
            Self::LicensingExchange { .. } => "LicensingExchange",
            Self::MultitransportBootstrapping { .. } => "MultitransportBootstrapping",
            Self::CapabilitiesSendServer { .. } => "CapabilitiesSendServer",
            Self::MonitorLayoutSend { .. } => "MonitorLayoutSend",
            Self::CapabilitiesWaitConfirm { .. } => "CapabilitiesWaitConfirm",
            Self::ConnectionFinalization { .. } => "ConnectionFinalization",
            Self::Accepted { .. } => "Connected",
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Sequence for Acceptor {
    fn next_pdu_hint(&self) -> Option<&dyn pdu::PduHint> {
        match &self.state {
            AcceptorState::Consumed => None,
            AcceptorState::InitiationWaitRequest => Some(&pdu::X224_HINT),
            AcceptorState::InitiationSendConfirm { .. } => None,
            AcceptorState::SecurityUpgrade { .. } => None,
            AcceptorState::Credssp { .. } => None,
            AcceptorState::BasicSettingsWaitInitial { .. } => Some(&pdu::X224_HINT),
            AcceptorState::BasicSettingsSendResponse { .. } => None,
            AcceptorState::ChannelConnection { connection, .. } => connection.next_pdu_hint(),
            AcceptorState::RdpSecurityCommencement { .. } => None,
            AcceptorState::SecureSettingsExchange { .. } => Some(&pdu::X224_HINT),
            AcceptorState::LicensingExchange { .. } => None,
            // Nothing to read: this state decides whether to send a request,
            // then moves straight on to CapabilitiesSendServer.
            AcceptorState::MultitransportBootstrapping { .. } => None,
            AcceptorState::CapabilitiesSendServer { .. } => None,
            AcceptorState::MonitorLayoutSend { .. } => None,
            AcceptorState::CapabilitiesWaitConfirm { .. } => Some(&pdu::X224_HINT),
            AcceptorState::ConnectionFinalization { finalization, .. } => finalization.next_pdu_hint(),
            AcceptorState::Accepted { .. } => None,
        }
    }

    fn state(&self) -> &dyn State {
        &self.state
    }

    fn step(
        &mut self,
        input: &[u8],
        received_at: Option<MonotonicInstant>,
        output: &mut WriteBuf,
    ) -> ConnectorResult<Written> {
        let prev_state = mem::take(&mut self.state);

        let (written, next_state) = match prev_state {
            AcceptorState::InitiationWaitRequest => {
                let connection_request = decode::<X224<nego::ConnectionRequest>>(input)
                    .map_err(ConnectorError::decode)
                    .map(|p| p.0)?;

                debug!(message = ?connection_request, "Received");

                self.routing_token = match &connection_request.nego_data {
                    Some(nego::NegoRequestData::RoutingToken(token)) => Some(token.0.clone()),
                    _ => None,
                };

                (
                    Written::Nothing,
                    AcceptorState::InitiationSendConfirm {
                        requested_protocol: connection_request.protocol,
                    },
                )
            }

            AcceptorState::InitiationSendConfirm { requested_protocol } => {
                let protocols = requested_protocol & self.security;
                let protocol = if protocols.intersects(SecurityProtocol::HYBRID_EX) {
                    SecurityProtocol::HYBRID_EX
                } else if protocols.intersects(SecurityProtocol::HYBRID) {
                    SecurityProtocol::HYBRID
                } else if protocols.intersects(SecurityProtocol::SSL) {
                    SecurityProtocol::SSL
                } else if self.security.is_empty() {
                    SecurityProtocol::empty()
                } else {
                    // No common security protocol. Send RDP_NEG_FAILURE so the client
                    // gets a well-formed response instead of a TCP reset (MS-RDPBCGR 2.2.1.2.2).
                    let failure_code = if self.security.intersects(SecurityProtocol::SSL) {
                        nego::FailureCode::SSL_REQUIRED_BY_SERVER
                    } else if self
                        .security
                        .intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX)
                    {
                        nego::FailureCode::HYBRID_REQUIRED_BY_SERVER
                    } else {
                        nego::FailureCode::SSL_REQUIRED_BY_SERVER
                    };

                    let failure = nego::ConnectionConfirm::Failure { code: failure_code };

                    debug!(message = ?failure, "Send");

                    ironrdp_core::encode_buf(&X224(failure), output).map_err(ConnectorError::encode)?;

                    return Err(reason_err!(
                        "security protocol mismatch",
                        "server requires {:?} but client only offered {:?}",
                        self.security,
                        requested_protocol,
                    ));
                };
                let connection_confirm = nego::ConnectionConfirm::Response {
                    flags: nego::ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED,
                    protocol,
                };

                debug!(message = ?connection_confirm, "Send");

                let written =
                    ironrdp_core::encode_buf(&X224(connection_confirm), output).map_err(ConnectorError::encode)?;

                (
                    Written::from_size(written)?,
                    AcceptorState::SecurityUpgrade {
                        requested_protocol,
                        protocol,
                    },
                )
            }

            AcceptorState::SecurityUpgrade {
                requested_protocol,
                protocol,
            } => {
                debug!(?requested_protocol);
                let next_state = if protocol.intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX) {
                    AcceptorState::Credssp {
                        requested_protocol,
                        protocol,
                    }
                } else {
                    AcceptorState::BasicSettingsWaitInitial {
                        requested_protocol,
                        protocol,
                    }
                };
                (Written::Nothing, next_state)
            }

            AcceptorState::Credssp {
                requested_protocol,
                protocol,
            } => (
                Written::Nothing,
                AcceptorState::BasicSettingsWaitInitial {
                    requested_protocol,
                    protocol,
                },
            ),

            AcceptorState::BasicSettingsWaitInitial {
                requested_protocol,
                protocol,
            } => {
                let x224_payload = decode::<X224<pdu::x224::X224Data<'_>>>(input)
                    .map_err(ConnectorError::decode)
                    .map(|p| p.0)?;
                let settings_initial =
                    decode::<mcs::ConnectInitial>(x224_payload.data.as_ref()).map_err(ConnectorError::decode)?;

                debug!(message = ?settings_initial, "Received");

                let gcc_blocks = settings_initial.conference_create_request.into_gcc_blocks();
                let early_capability = gcc_blocks.core.optional_data.early_capability_flags;
                self.early_capability_flags = early_capability.unwrap_or(gcc::ClientEarlyCapabilityFlags::empty());
                let client_wants_message_channel = gcc_blocks.message_channel.is_some();
                self.client_monitors = gcc_blocks.monitor.map_or_else(Vec::new, |data| data.monitors);
                self.client_cluster_data.clone_from(&gcc_blocks.cluster);
                self.keyboard_layout = gcc_blocks.core.keyboard_layout;
                self.keyboard_type = gcc_blocks.core.keyboard_type;
                self.ime_file_name.clone_from(&gcc_blocks.core.ime_file_name);
                self.multitransport_flags = gcc_blocks.multi_transport_channel.as_ref().map(|m| m.flags);

                // Adopt the client's requested desktop size (from its Client
                // Core Data) before Demand Active is sent, so the session is
                // negotiated at that size without a Deactivation-Reactivation
                // resize. The request is clamped to the operator-configured
                // maximum first, so an untrusted client can't drive the
                // framebuffer/encoder allocation past that ceiling. See
                // `set_honor_client_desktop_size`.
                if let Some(max) = self.honor_client_desktop_size {
                    let requested_width = gcc_blocks.core.desktop_width;
                    let requested_height = gcc_blocks.core.desktop_height;
                    let clamped_width = requested_width.min(max.width);
                    let clamped_height = requested_height.min(max.height);
                    if let Some(client_size) = validate_desktop_size(clamped_width, clamped_height) {
                        if client_size != self.desktop_size {
                            debug!(
                                requested = ?DesktopSize { width: requested_width, height: requested_height },
                                max = ?max,
                                adopted = ?client_size,
                                previous = ?self.desktop_size,
                                "Honoring client-requested desktop size (clamped to operator maximum)"
                            );
                            self.desktop_size = client_size;
                            set_bitmap_desktop_size(&mut self.server_capabilities, client_size);
                        }
                    } else {
                        debug!(
                            requested = ?DesktopSize { width: requested_width, height: requested_height },
                            clamped = ?DesktopSize { width: clamped_width, height: clamped_height },
                            max = ?max,
                            "Client-requested desktop size is out of protocol range after clamping to the operator maximum; keeping the server-provided size"
                        );
                    }
                }

                let joined: Vec<_> = gcc_blocks
                    .network
                    .map(|network| {
                        network
                            .channels
                            .into_iter()
                            .map(|c| {
                                self.static_channels
                                    .get_by_channel_name_key(&c.name)
                                    .map(|(key, _)| (key, c))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                #[expect(clippy::arithmetic_side_effects)] // IO channel ID is not big enough for overflowing.
                let channels: Vec<_> = joined
                    .into_iter()
                    .enumerate()
                    .map(|(i, channel)| {
                        let channel_id = u16::try_from(i).expect("always in the range") + self.io_channel_id + 1;
                        if let Some((key, c)) = channel {
                            self.static_channels.attach_channel_id_by_key(key, channel_id);
                            (channel_id, Some(c))
                        } else {
                            (channel_id, None)
                        }
                    })
                    .collect();

                if client_wants_message_channel {
                    // Allocate the message channel ID after the I/O channel and
                    // any static virtual channels. It is advertised in Server
                    // Message Channel Data and joined alongside the others.
                    #[expect(clippy::arithmetic_side_effects)] // IO channel ID is not big enough for overflowing.
                    let channel_id =
                        u16::try_from(channels.len()).expect("always in the range") + self.io_channel_id + 1;
                    self.message_channel_id = Some(channel_id);
                }

                (
                    Written::Nothing,
                    AcceptorState::BasicSettingsSendResponse {
                        requested_protocol,
                        protocol,
                        early_capability,
                        channels,
                    },
                )
            }

            AcceptorState::BasicSettingsSendResponse {
                requested_protocol,
                protocol,
                early_capability,
                channels,
            } => {
                let channel_ids: Vec<u16> = channels.iter().map(|&(i, _)| i).collect();

                let skip_channel_join = early_capability
                    .is_some_and(|client| client.contains(gcc::ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN));

                self.advertised_multitransport = self
                    .message_channel_id
                    .and(self.offer_multitransport)
                    .filter(|_| self.multitransport_flags.is_some());

                let server_blocks = create_gcc_blocks(
                    self.io_channel_id,
                    channel_ids.clone(),
                    requested_protocol,
                    skip_channel_join,
                    self.message_channel_id,
                    self.advertised_multitransport,
                );

                let settings_response = mcs::ConnectResponse {
                    conference_create_response: gcc::ConferenceCreateResponse::new(self.user_channel_id, server_blocks)
                        .map_err(ConnectorError::decode)?,
                    called_connect_id: 1,
                    domain_parameters: mcs::DomainParameters::target(),
                };

                debug!(message = ?settings_response, "Send");

                let written = encode_x224_packet(&settings_response, output)?;
                let channels = channels.into_iter().filter_map(|(i, c)| c.map(|c| (i, c))).collect();

                (
                    Written::from_size(written)?,
                    AcceptorState::ChannelConnection {
                        protocol,
                        early_capability,
                        channels,
                        connection: if skip_channel_join {
                            ChannelConnectionSequence::skip_channel_join(self.user_channel_id)
                        } else {
                            let mut join_channel_ids = channel_ids;
                            join_channel_ids.extend(self.message_channel_id);
                            ChannelConnectionSequence::new(self.user_channel_id, self.io_channel_id, join_channel_ids)
                        },
                    },
                )
            }

            AcceptorState::ChannelConnection {
                protocol,
                early_capability,
                channels,
                mut connection,
            } => {
                let written = connection.step(input, received_at, output)?;
                let state = if connection.is_done() {
                    AcceptorState::RdpSecurityCommencement {
                        protocol,
                        early_capability,
                        channels,
                    }
                } else {
                    AcceptorState::ChannelConnection {
                        protocol,
                        early_capability,
                        channels,
                        connection,
                    }
                };

                (written, state)
            }

            AcceptorState::RdpSecurityCommencement {
                protocol,
                early_capability,
                channels,
                ..
            } => (
                Written::Nothing,
                AcceptorState::SecureSettingsExchange {
                    protocol,
                    early_capability,
                    channels,
                },
            ),

            AcceptorState::SecureSettingsExchange {
                protocol,
                early_capability,
                channels,
            } => {
                let data: X224<mcs::SendDataRequest<'_>> = decode(input).map_err(ConnectorError::decode)?;
                let data = data.0;
                let client_info: rdp::ClientInfoPdu =
                    decode(data.user_data.as_ref()).map_err(ConnectorError::decode)?;

                let auto_reconnect = client_info
                    .client_info
                    .extra_info
                    .optional_data
                    .auto_reconnect()
                    .filter(|_| self.honor_auto_reconnect)
                    .cloned();
                debug!(
                    has_auto_reconnect = auto_reconnect.is_some(),
                    "Received Client Info PDU"
                );
                self.received_auto_reconnect = auto_reconnect;
                self.password_cookie
                    .clone_from(&client_info.client_info.password_cookie);

                if !protocol.intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX) {
                    let creds = client_info.client_info.credentials;

                    if let Some(expected) = &self.creds {
                        if expected != &creds {
                            self.encode_access_denied(output)?;
                            return Err(ConnectorError::general("invalid credentials"));
                        }
                    }

                    // Store credentials for later retrieval via AcceptorResult.
                    self.received_credentials = Some(ReceivedCredentials {
                        credentials: creds,
                        origin: CredentialOrigin::ClientInfo,
                    });
                    self.credentials_handled = false;
                }

                (
                    Written::Nothing,
                    AcceptorState::LicensingExchange {
                        early_capability,
                        channels,
                    },
                )
            }

            AcceptorState::LicensingExchange {
                early_capability,
                channels,
            } => {
                let license: LicensePdu = LicensingErrorMessage::new_valid_client()
                    .map_err(ConnectorError::encode)?
                    .into();

                debug!(message = ?license, "Send");

                let written =
                    util::encode_send_data_indication(self.user_channel_id, self.io_channel_id, &license, output)?;

                // Reactivation (Deactivation-Reactivation Sequence, e.g. a
                // display resize) re-enters capability negotiation directly:
                // the sideband UDP transport, if any, was already bootstrapped
                // once for this connection and is not torn down or re-offered.
                self.saved_for_reactivation = AcceptorState::CapabilitiesSendServer {
                    early_capability,
                    channels: channels.clone(),
                };

                (
                    Written::from_size(written)?,
                    AcceptorState::MultitransportBootstrapping {
                        early_capability,
                        channels,
                    },
                )
            }

            AcceptorState::MultitransportBootstrapping {
                early_capability,
                channels,
            } => {
                let next_state = AcceptorState::CapabilitiesSendServer {
                    early_capability,
                    channels,
                };

                let offer_udp_fecr = self
                    .advertised_multitransport
                    .is_some_and(|offer| offer.contains(gcc::MultiTransportFlags::TRANSPORT_TYPE_UDP_FECR));
                let client_supports_udp_fecr = self
                    .multitransport_flags
                    .is_some_and(|flags| flags.contains(gcc::MultiTransportFlags::TRANSPORT_TYPE_UDP_FECR));
                // 2.2.15.1 requires the request to travel on the MCS message
                // channel. A client can in principle advertise UDP support
                // without also requesting a message channel; rather than
                // failing the whole connection over a mismatch in an optional
                // feature's negotiation, that is treated the same as not
                // offering.
                let message_channel_id = self
                    .message_channel_id
                    .filter(|_| offer_udp_fecr && client_supports_udp_fecr);

                if let Some(message_channel_id) = message_channel_id {
                    let mut security_cookie = [0u8; 16];
                    self.multitransport_security_rng
                        .fill_security_cookie(&mut security_cookie);
                    let request_id = self.multitransport_security_rng.next_request_id();

                    let request = rdp::multitransport::MultitransportRequestPdu {
                        security_header: rdp::headers::BasicSecurityHeader {
                            flags: rdp::headers::BasicSecurityHeaderFlags::TRANSPORT_REQ,
                        },
                        request_id,
                        requested_protocol: rdp::multitransport::RequestedProtocol::UdpFecR,
                        security_cookie,
                    };

                    debug!(message = ?request, "Send");

                    let written =
                        util::encode_send_data_indication(self.user_channel_id, message_channel_id, &request, output)?;

                    self.sent_multitransport_request = Some(request);

                    (Written::from_size(written)?, next_state)
                } else {
                    debug!(
                        offer_udp_fecr,
                        client_supports_udp_fecr, "Not offering UDP multitransport"
                    );
                    (Written::Nothing, next_state)
                }
            }

            AcceptorState::CapabilitiesSendServer {
                early_capability,
                channels,
            } => {
                let demand_active = rdp::headers::ShareControlHeader {
                    share_id: 0,
                    pdu_source: self.io_channel_id,
                    share_control_pdu: ShareControlPdu::ServerDemandActive(rdp::capability_sets::ServerDemandActive {
                        pdu: rdp::capability_sets::DemandActive {
                            source_descriptor: "RDP".into(),
                            capability_sets: self.server_capabilities.clone(),
                        },
                    }),
                };

                debug!(message = ?demand_active, "Send");

                let written = util::encode_send_data_indication(
                    self.user_channel_id,
                    self.io_channel_id,
                    &demand_active,
                    output,
                )?;

                let layout_flag = gcc::ClientEarlyCapabilityFlags::SUPPORT_MONITOR_LAYOUT_PDU;
                let next_state = if early_capability.is_some_and(|c| c.contains(layout_flag)) {
                    AcceptorState::MonitorLayoutSend { channels }
                } else {
                    AcceptorState::CapabilitiesWaitConfirm { channels }
                };

                (Written::from_size(written)?, next_state)
            }

            AcceptorState::MonitorLayoutSend { channels } => {
                let monitor_layout =
                    rdp::headers::ShareDataPdu::MonitorLayout(rdp::finalization_messages::MonitorLayoutPdu {
                        monitors: vec![gcc::Monitor {
                            left: 0,
                            top: 0,
                            right: i32::from(self.desktop_size.width) - 1,
                            bottom: i32::from(self.desktop_size.height) - 1,
                            flags: gcc::MonitorFlags::PRIMARY,
                        }],
                    });

                debug!(message = ?monitor_layout, "Send");

                // MS-RDPBCGR 2.2.12.1: the pduSource field of the Monitor Layout PDU MUST be zero.
                let share_data = wrap_share_data(monitor_layout, 0);

                let written =
                    util::encode_send_data_indication(self.user_channel_id, self.io_channel_id, &share_data, output)?;

                (
                    Written::from_size(written)?,
                    AcceptorState::CapabilitiesWaitConfirm { channels },
                )
            }

            AcceptorState::CapabilitiesWaitConfirm { ref channels } => {
                let message = decode::<X224<mcs::McsMessage<'_>>>(input)
                    .map_err(ConnectorError::decode)
                    .map(|p| p.0);
                let message = match message {
                    Ok(msg) => msg,
                    Err(e) => {
                        if self.reactivation {
                            debug!("Dropping unexpected PDU during reactivation");
                            self.state = prev_state;
                            return Ok(Written::Nothing);
                        } else {
                            return Err(e);
                        }
                    }
                };
                match message {
                    mcs::McsMessage::SendDataRequest(data) => {
                        // An Initiate Multitransport Response can legitimately land
                        // here: it travels on the message channel, and the client
                        // sends it (when it sends one at all) while resolving its
                        // own multitransport bootstrapping, strictly before it
                        // ever reads the Demand Active that leads to Confirm
                        // Active. So it is checked for by channel and a
                        // successful strict decode before assuming the payload is
                        // a Confirm Active, and simply logged and dropped: this
                        // acceptor does not gate on it, per the note on
                        // `AcceptorState::MultitransportBootstrapping`. A decode
                        // failure here means the message-channel traffic isn't a
                        // response at all (Auto-Detect Response, Heartbeat), so it
                        // falls through to the Confirm Active handling below
                        // instead.
                        if self.is_late_multitransport_response(&data) {
                            self.state = prev_state;
                            return Ok(Written::Nothing);
                        }

                        let capabilities_confirm = decode::<rdp::headers::ShareControlHeader>(data.user_data.as_ref())
                            .map_err(ConnectorError::decode);
                        let capabilities_confirm = match capabilities_confirm {
                            Ok(capabilities_confirm) => capabilities_confirm,
                            Err(e) => {
                                if self.reactivation {
                                    debug!("Dropping unexpected PDU during reactivation");
                                    self.state = prev_state;
                                    return Ok(Written::Nothing);
                                } else {
                                    return Err(e);
                                }
                            }
                        };

                        debug!(message = ?capabilities_confirm, "Received");

                        let ShareControlPdu::ClientConfirmActive(confirm) = capabilities_confirm.share_control_pdu
                        else {
                            return Err(ConnectorError::general("expected client confirm active"));
                        };

                        (
                            Written::Nothing,
                            AcceptorState::ConnectionFinalization {
                                channels: channels.clone(),
                                finalization: FinalizationSequence::new(self.user_channel_id, self.io_channel_id),
                                client_capabilities: confirm.pdu.capability_sets,
                            },
                        )
                    }

                    mcs::McsMessage::DisconnectProviderUltimatum(ultimatum) => {
                        return Err(reason_err!("received disconnect ultimatum", "{:?}", ultimatum.reason));
                    }

                    _ => {
                        warn!(?message, "Unexpected MCS message received");

                        (Written::Nothing, prev_state)
                    }
                }
            }

            AcceptorState::ConnectionFinalization {
                mut finalization,
                channels,
                client_capabilities,
            } => {
                // A late Initiate Multitransport Response can land in any
                // finalization sub-state (see `is_late_multitransport_response`);
                // none of FinalizationSequence's own PDU decoders expect it, and
                // depending which sub-state is active it would otherwise be
                // silently swallowed while advancing a state, propagated as a
                // connection-ending decode error, or surfaced to the embedding
                // application as a raw input event. Check for it here, before
                // finalization ever sees the bytes, mirroring
                // `CapabilitiesWaitConfirm`'s handling.
                let is_late_multitransport_response = match decode::<X224<mcs::McsMessage<'_>>>(input) {
                    Ok(X224(mcs::McsMessage::SendDataRequest(data))) => self.is_late_multitransport_response(&data),
                    _ => false,
                };

                if is_late_multitransport_response {
                    (
                        Written::Nothing,
                        AcceptorState::ConnectionFinalization {
                            finalization,
                            channels,
                            client_capabilities,
                        },
                    )
                } else {
                    let written = finalization.step(input, received_at, output)?;

                    let state = if finalization.is_done() {
                        AcceptorState::Accepted {
                            channels,
                            client_capabilities,
                            input_events: finalization.into_input_events(),
                        }
                    } else {
                        AcceptorState::ConnectionFinalization {
                            finalization,
                            channels,
                            client_capabilities,
                        }
                    };

                    (written, state)
                }
            }

            AcceptorState::Consumed => {
                return Err(general_err!(
                    "acceptor state consumed by a failed step or by taking the result"
                ));
            }

            state @ AcceptorState::Accepted { .. } => {
                // The accepted state is put back so that `get_result` still returns the result after a stray step;
                // leaving it consumed would lose a connection the server already accepted.
                self.state = state;
                return Err(general_err!("connection already accepted"));
            }
        };

        self.state = next_state;
        Ok(written)
    }
}

fn create_gcc_blocks(
    io_channel: u16,
    channel_ids: Vec<u16>,
    requested: SecurityProtocol,
    skip_channel_join: bool,
    message_channel_id: Option<u16>,
    offer_multitransport: Option<gcc::MultiTransportFlags>,
) -> gcc::ServerGccBlocks {
    gcc::ServerGccBlocks {
        core: gcc::ServerCoreData {
            version: gcc::RdpVersion::V5_PLUS,
            optional_data: gcc::ServerCoreOptionalData {
                client_requested_protocols: Some(requested),
                early_capability_flags: skip_channel_join
                    .then_some(gcc::ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED),
            },
        },
        security: gcc::ServerSecurityData::no_security(),
        network: gcc::ServerNetworkData {
            channel_ids,
            io_channel,
        },
        message_channel: message_channel_id.map(|id| gcc::ServerMessageChannelData {
            mcs_message_channel_id: id,
        }),
        // Only meaningful alongside a message channel: the request and any
        // response it draws both travel there (MS-RDPBCGR 2.2.15.1, 2.2.15.2).
        // The caller has already filtered the offer to None when
        // the client did not populate its own MultiTransportChannelData
        // block, per 2.2.1.4's requirement that this block be omitted then.
        multi_transport_channel: message_channel_id
            .and(offer_multitransport)
            .map(|flags| gcc::MultiTransportChannelData { flags }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials(username: &str) -> Credentials {
        Credentials {
            username: username.to_owned(),
            password: "secret".to_owned(),
            domain: None,
        }
    }

    #[test]
    fn acceptor_result_exposes_only_client_info_credentials() {
        let mut acceptor = Acceptor::new(
            SecurityProtocol::SSL,
            DesktopSize {
                width: 1024,
                height: 768,
            },
            Vec::new(),
            None,
        );

        acceptor.received_credentials = Some(ReceivedCredentials {
            credentials: credentials("nla-user"),
            origin: CredentialOrigin::CredSspDelegated,
        });
        assert!(acceptor.credentials_for_result().is_none());

        acceptor.received_credentials = Some(ReceivedCredentials {
            credentials: credentials("tls-user"),
            origin: CredentialOrigin::ClientInfo,
        });
        assert_eq!(
            acceptor
                .credentials_for_result()
                .expect("ClientInfo credentials should remain available")
                .username,
            "tls-user"
        );
    }

    #[test]
    fn auto_reconnect_defers_client_info_credentials() {
        let mut acceptor = Acceptor::new(
            SecurityProtocol::SSL,
            DesktopSize {
                width: 1024,
                height: 768,
            },
            Vec::new(),
            None,
        );
        acceptor.received_credentials = Some(ReceivedCredentials {
            credentials: credentials("reconnect-user"),
            origin: CredentialOrigin::ClientInfo,
        });
        acceptor.received_auto_reconnect = Some(ClientAutoReconnect {
            logon_id: 7,
            security_verifier: [0x5A; 16],
        });

        assert!(acceptor.is_auto_reconnect_attempt());
        assert!(!acceptor.credentials_need_handling());
    }

    /// A Client Info PDU with credentials and an Auto-Reconnect Packet.
    fn client_info_with_auto_reconnect() -> Vec<u8> {
        use ironrdp_pdu::rdp::client_info::{
            AddressFamily, ClientInfo, ClientInfoFlags, CompressionType, ExtendedClientInfo,
            ExtendedClientOptionalInfo, PerformanceFlags, TimezoneInfo,
        };
        use ironrdp_pdu::rdp::headers::{BasicSecurityHeader, BasicSecurityHeaderFlags};

        let reconnect = ClientAutoReconnect {
            logon_id: 7,
            security_verifier: [0; 16],
        };
        let client_info = rdp::ClientInfoPdu {
            security_header: BasicSecurityHeader {
                flags: BasicSecurityHeaderFlags::INFO_PKT,
            },
            client_info: ClientInfo {
                credentials: credentials("reconnect-user"),
                password_cookie: None,
                code_page: 0,
                flags: ClientInfoFlags::UNICODE,
                compression_type: CompressionType::K8,
                alternate_shell: String::new(),
                work_dir: String::new(),
                extra_info: ExtendedClientInfo {
                    address_family: AddressFamily::INET,
                    address: String::new(),
                    dir: String::new(),
                    optional_data: ExtendedClientOptionalInfo::builder()
                        .timezone(TimezoneInfo::default())
                        .session_id(0)
                        .performance_flags(PerformanceFlags::empty())
                        .reconnect_cookie(reconnect.to_bytes())
                        .build(),
                },
            },
        };
        let user_data = ironrdp_core::encode_vec(&client_info).expect("encode Client Info");
        ironrdp_core::encode_vec(&X224(mcs::SendDataRequest {
            initiator_id: USER_CHANNEL_ID,
            channel_id: IO_CHANNEL_ID,
            user_data: user_data.into(),
        }))
        .expect("encode Send Data Request")
    }

    fn acceptor_after_client_info(honor_auto_reconnect: bool) -> Acceptor {
        let mut acceptor = Acceptor::new(
            SecurityProtocol::SSL,
            DesktopSize {
                width: 1024,
                height: 768,
            },
            Vec::new(),
            None,
        );
        acceptor.set_honor_auto_reconnect(honor_auto_reconnect);
        acceptor.state = AcceptorState::SecureSettingsExchange {
            protocol: SecurityProtocol::SSL,
            early_capability: None,
            channels: Vec::new(),
        };
        acceptor
            .step(&client_info_with_auto_reconnect(), None, &mut WriteBuf::new())
            .expect("Client Info step");
        acceptor
    }

    #[test]
    fn unhonored_auto_reconnect_leaves_credentials_to_handle() {
        let acceptor = acceptor_after_client_info(true);
        assert!(acceptor.is_auto_reconnect_attempt());
        assert!(!acceptor.credentials_need_handling());

        let acceptor = acceptor_after_client_info(false);
        assert!(!acceptor.is_auto_reconnect_attempt());
        assert!(acceptor.credentials_need_handling());
    }
}

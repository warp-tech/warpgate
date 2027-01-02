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
use pdu::rdp::capability_sets::{CapabilitySet, Rail, RailSupportLevel, WindowList, WindowSupportLevel};
use pdu::rdp::client_info::{ClientAutoReconnect, ClientInfoFlags, Credentials, PerformanceFlags};
use pdu::rdp::headers::ShareControlPdu;
use pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode, ServerSetErrorInfoPdu};
use pdu::rdp::server_license::{LicensePdu, LicensingErrorMessage};
use pdu::{gcc, mcs, nego, rdp};
use rand::RngCore as _;
use secrecy::{ExposeSecret as _, SecretBox};
use tracing::{debug, warn};

use super::channel_connection::ChannelConnectionSequence;
use super::finalization::{FinalizationSequence, InputEventBuffer};
use crate::NStatusCode;
use crate::util::{self, wrap_share_data};

const IO_CHANNEL_ID: u16 = 1003;
// Also the fixed MCS server channel ID (0x03EA) that MS-RDPBCGR 3.3.1.5 defines,
// which is why it doubles as the `initiator` on every server-to-client Send Data
// Indication in this file (License, Demand Active, Initiate Multitransport Request
// per 3.3.5.15.1) rather than the user's own MCS channel ID.
const USER_CHANNEL_ID: u16 = 1002;

#[derive(Clone, Copy, Debug)]
struct CredentialIdentity<'a> {
    username: &'a str,
    domain: Option<&'a str>,
}

fn split_down_level_logon_name(s: &str) -> Option<(&str, &str)> {
    let (domain, username) = s.split_once('\\')?;
    if domain.is_empty() || username.is_empty() {
        return None;
    }
    Some((username, domain))
}

fn split_upn(s: &str) -> Option<(&str, &str)> {
    let (username, domain) = s.rsplit_once('@')?;
    if username.is_empty() || domain.is_empty() {
        return None;
    }
    Some((username, domain))
}

fn credential_identities<'a>(username: &'a str, domain: Option<&'a str>) -> [Option<CredentialIdentity<'a>>; 3] {
    let mut out = [None, None, None];
    out[0] = Some(CredentialIdentity { username, domain });

    if domain.is_none() {
        if let Some((username, domain)) = split_down_level_logon_name(username) {
            out[1] = Some(CredentialIdentity {
                username,
                domain: Some(domain),
            });
        }

        if let Some((username, domain)) = split_upn(username) {
            out[2] = Some(CredentialIdentity {
                username,
                domain: Some(domain),
            });
        }
    }

    out
}

fn credential_identity_equal(a: CredentialIdentity<'_>, b: CredentialIdentity<'_>) -> bool {
    if !a.username.eq_ignore_ascii_case(b.username) {
        return false;
    }

    match (a.domain, b.domain) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

fn credentials_match(expected: &AcceptedCredentials, actual: &Credentials) -> bool {
    if *expected.password.expose_secret() != actual.password {
        return false;
    }

    let expected_ids = credential_identities(&expected.username, expected.domain.as_deref());
    let actual_ids = credential_identities(&actual.username, actual.domain.as_deref());

    for expected_id in expected_ids.into_iter().flatten() {
        for actual_id in actual_ids.into_iter().flatten() {
            if credential_identity_equal(expected_id, actual_id) {
                return true;
            }
        }
    }

    false
}

/// An entry of the accepted credentials, with the password in a [`SecretBox`] that wipes it when the entry drops.
pub(crate) struct AcceptedCredentials {
    pub(crate) username: String,
    pub(crate) domain: Option<String>,
    pub(crate) password: SecretBox<String>,
}

impl From<Credentials> for AcceptedCredentials {
    fn from(mut creds: Credentials) -> Self {
        // Moving the password's buffer, rather than copying it, leaves no copy behind.
        Self {
            username: mem::take(&mut creds.username),
            domain: creds.domain.take(),
            password: SecretBox::new(Box::new(mem::take(&mut creds.password))),
        }
    }
}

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
    client_name: String,
    client_version: gcc::RdpVersion,
    client_build: u32,
    keyboard_layout: u32,
    keyboard_type: gcc::KeyboardType,
    keyboard_subtype: u32,
    keyboard_functional_keys_count: u32,
    ime_file_name: String,
    desktop_scale_factor: Option<u32>,
    device_scale_factor: Option<u32>,
    /// The client's MultiTransportChannelData block flags (MS-RDPBCGR
    /// 2.2.1.3.8), when it sent one. `None` when the client did not send the
    /// block at all, distinct from `Some(empty())` (block present, no flags
    /// set): the server's own block MUST be omitted in the former case but
    /// not the latter (2.2.1.4).
    multitransport_flags: Option<gcc::MultiTransportFlags>,
    early_capability_flags: gcc::ClientEarlyCapabilityFlags,
    client_monitors: Vec<gcc::Monitor>,
    client_desktop_size: DesktopSize,
    client_monitors_ex: Vec<gcc::ExtendedMonitorInfo>,
    routing_token: Option<String>,
    client_cluster_data: Option<gcc::ClientClusterData>,
    password_cookie: Option<PasswordCookie>,
    client_info_flags: Option<ClientInfoFlags>,
    alternate_shell: String,
    work_dir: String,
    performance_flags: PerformanceFlags,
    timezone_info: Option<rdp::client_info::TimezoneInfo>,
    dynamic_time_zone: Option<rdp::client_info::DynamicTimeZone>,
    remote_app_capabilities: Option<RemoteAppCapabilities>,
    server_capabilities: Vec<CapabilitySet>,
    static_channels: StaticChannelSet,
    pending_input_events: InputEventBuffer,
    saved_for_reactivation: AcceptorState,
    /// Accepted credentials.
    /// `None` (nothing configured) leaves ClientInfo credentials unchecked; a list, even an empty one, requires a
    /// match.
    /// CredSSP fails without an entry.
    /// Taken when CredSSP starts or the ClientInfo credentials are checked, so it is dropped once used.
    pub(crate) creds: Option<Vec<AcceptedCredentials>>,
    pub(crate) credssp_backend: crate::CredsspBackend,
    pub(crate) logon_refusal: Option<NStatusCode>,
    received_credentials: Option<ReceivedCredentials>,
    credentials_handled: bool,
    received_auto_reconnect: Option<ClientAutoReconnect>,
    accept_auto_reconnect: bool,
    allow_unverified_credentials: bool,
    reactivation: bool,
    honor_client_desktop_size: Option<DesktopSize>,
    honor_client_monitor_layout: bool,
    /// Whether the RDP Negotiation Response advertises the Graphics Pipeline Extension.
    /// See `set_graphics_pipeline_offer()`.
    offer_graphics_pipeline: bool,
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
    /// Which UDP transport the Initiate Multitransport Request asks for. See
    /// [`Acceptor::set_multitransport_requested_protocol`].
    requested_multitransport_protocol: rdp::multitransport::RequestedProtocol,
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

/// Validates that `monitors` form a well-formed layout matching `desktop`.
///
/// Requires one primary monitor at `(0, 0)` with non-inverted inclusive edges per [MS-RDPBCGR 2.2.1.3.6] "Client Monitor Data (TS_UD_CS_MONITOR)" (and 2.2.1.3.6.1 "Monitor Definition (TS_MONITOR_DEF)").
/// Applies the non-overlap and point-or-edge adjacency rules from [MS-RDPEDISP 3.1.5.2] "Processing DISPLAYCONTROL_MONITOR_LAYOUT_PDU".
/// Rejects layouts whose inclusive bounding rectangle differs from `desktop` or falls outside supported desktop bounds.
///
/// [MS-RDPBCGR 2.2.1.3.6]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/a8029f8e-01e1-4f19-af67-bcad5bdef624
/// [MS-RDPEDISP 3.1.5.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpedisp/32525e02-fc5c-4b82-ae87-88a458444902
fn validate_monitor_layout(desktop: DesktopSize, monitors: &[gcc::Monitor]) -> ConnectorResult<()> {
    let mut primaries = monitors.iter().filter(|m| m.flags.contains(gcc::MonitorFlags::PRIMARY));
    if !matches!(primaries.next(), Some(m) if (m.left, m.top) == (0, 0)) || primaries.next().is_some() {
        return Err(general_err!("monitor layout requires one primary at the origin"));
    }

    // MS-RDPBCGR 2.2.1.3.6.1 uses inclusive signed edges, so widen before subtracting even for invalid layouts.
    let (mut left, mut top, mut right, mut bottom) = (0, 0, 0, 0);
    for (index, monitor) in monitors.iter().enumerate() {
        if monitor.right < monitor.left || monitor.bottom < monitor.top {
            return Err(general_err!("inverted monitor rectangle"));
        }
        left = left.min(monitor.left);
        top = top.min(monitor.top);
        right = right.max(monitor.right);
        bottom = bottom.max(monitor.bottom);

        // Apply the same adjacency rule as live Display Control (MS-RDPEDISP 3.1.5.2), including corner contact.
        let mut adjacent = monitors.len() == 1;
        for (other_index, other) in monitors.iter().enumerate() {
            if index == other_index {
                continue;
            }
            let dx = i64::from(monitor.left.max(other.left)) - i64::from(monitor.right.min(other.right));
            let dy = i64::from(monitor.top.max(other.top)) - i64::from(monitor.bottom.min(other.bottom));
            if dx <= 0 && dy <= 0 {
                return Err(general_err!("overlapping monitors"));
            }
            adjacent |= dx <= 1 && dy <= 1;
        }
        if !adjacent {
            return Err(general_err!("isolated monitor"));
        }
    }

    if validate_desktop_size(desktop.width, desktop.height).is_none()
        || i64::from(right) - i64::from(left) + 1 != i64::from(desktop.width)
        || i64::from(bottom) - i64::from(top) + 1 != i64::from(desktop.height)
    {
        return Err(general_err!("monitor layout does not match a supported desktop size"));
    }
    Ok(())
}

/// The client's `(desktopScaleFactor, deviceScaleFactor)`, or `(None, None)`
/// when the specification says to ignore them. Each field MUST be ignored if
/// it is out of range, if the other field is out of range, or if the other
/// field is absent ([2.2.1.3.2] Client Core Data (TS_UD_CS_CORE)), so the two
/// are valid only together.
///
/// [2.2.1.3.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/00f1da4a-ee9c-421a-852f-c19f92343d73
fn validate_scale_factors(desktop: Option<u32>, device: Option<u32>) -> (Option<u32>, Option<u32>) {
    match (desktop, device) {
        (Some(desktop @ 100..=500), Some(device @ (100 | 140 | 180))) => (Some(desktop), Some(device)),
        _ => (None, None),
    }
}

/// The entries of the client's Client Monitor Extended Data, or none when their
/// count differs from that of `monitors`, the monitors of its Client Monitor
/// Data. The two counts MUST be the same ([2.2.1.3.10] Client Monitor Extended
/// Data (TS_UD_CS_MONITOR_EX)), and an entry can't be matched to its monitor
/// when they are not.
///
/// [2.2.1.3.10]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/dfaf8842-c20c-4626-bd3b-8b7d0463bc0f
fn validate_monitors_ex(
    monitors: &[gcc::Monitor],
    extended: Option<gcc::ClientMonitorExtendedData>,
) -> Vec<gcc::ExtendedMonitorInfo> {
    let Some(extended) = extended.map(|data| data.extended_monitors_info) else {
        return Vec::new();
    };
    if extended.len() == monitors.len() {
        return extended;
    }
    warn!(
        monitors = monitors.len(),
        extended_monitors = extended.len(),
        "Ignoring Client Monitor Extended Data whose monitor count differs from Client Monitor Data"
    );
    Vec::new()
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

/// Remote Programs and Window List capabilities negotiated together for RemoteApp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAppCapabilities {
    pub rail: Rail,
    pub window_list: WindowList,
}

impl RemoteAppCapabilities {
    fn from_capabilities(capabilities: &[CapabilitySet]) -> Option<Self> {
        let rail = capabilities.iter().find_map(|capability| match capability {
            CapabilitySet::Rail(rail) => Some(rail),
            _ => None,
        })?;
        let window_list = capabilities.iter().find_map(|capability| match capability {
            CapabilitySet::WindowList(window) => Some(window),
            _ => None,
        })?;
        if !rail.support_level.contains(RailSupportLevel::SUPPORTED)
            || window_list.support_level == WindowSupportLevel::NotSupported
        {
            return None;
        }
        Some(Self {
            rail: rail.clone(),
            window_list: window_list.clone(),
        })
    }
}

#[derive(Debug)]
pub struct AcceptorResult {
    /// The attached static channels, with the MCS channel IDs the client joined.
    ///
    /// `None` after a Deactivation-Reactivation Sequence, which does not repeat the channel connection, so the
    /// channels of the initial connection stay with the caller.
    pub static_channels: Option<StaticChannelSet>,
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
    /// Computer name announced by the client in its GCC Client Core Data
    /// (section 2.2.1.3.2, `clientName`, at most 15 characters).
    ///
    /// Empty when the client did not announce one. Informational: a client
    /// can send any name.
    pub client_name: String,
    /// RDP version announced by the client in its GCC Client Core Data
    /// (section 2.2.1.3.2, `version`).
    pub client_version: gcc::RdpVersion,
    /// Build number announced by the client in its GCC Client Core Data
    /// (section 2.2.1.3.2, `clientBuild`).
    ///
    /// mstsc sends the Windows build it runs on; other clients send their own
    /// number or a fixed one. Informational: a client can send any value.
    pub client_build: u32,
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
    /// Keyboard subtype announced by the client in its GCC Client Core Data (`keyboardSubType`).
    pub keyboard_subtype: u32,
    /// Number of function keys announced by the client in its GCC Client Core Data (`keyboardFunctionKey`).
    pub keyboard_functional_keys_count: u32,
    /// Input method editor file name announced by the client in its GCC Client Core
    /// Data (section 2.2.1.3.2, `imeFileName`).
    ///
    /// Populated for East Asian IME-based input locales; empty otherwise.
    pub ime_file_name: String,
    /// Desktop shell performance flags requested by the client in its Extended Client Info PDU (`performanceFlags`).
    pub performance_flags: PerformanceFlags,
    /// Client time zone reported in Extended Client Info ([2.2.1.11.1.1.1.1] "Time Zone Information (TS_TIME_ZONE_INFORMATION)"), when present.
    ///
    /// [2.2.1.11.1.1.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/526ed635-d7a9-4d3c-bbe1-4e3fb17585f4
    pub timezone_info: Option<rdp::client_info::TimezoneInfo>,
    /// Client Dynamic DST time zone reported in Extended Client Info ([2.2.1.11.1.1.1] "Extended Info Packet
    /// (TS_EXTENDED_INFO_PACKET)"), when present.
    ///
    /// The acceptor announces `RNS_UD_SC_DYNAMIC_DST_SUPPORTED` to a client that announces
    /// `RNS_UD_CS_SUPPORT_DYNAMIC_TIME_ZONE`, so such a client may send it.
    /// That flag tells the client the server supports Dynamic DST: a server that applies the client's time zone applies
    /// the rules stored under this key name rather than the time zone of the Client Info PDU, and applies no daylight
    /// saving time when `daylight_time_disabled` is set.
    /// The acceptor applies no time zone itself.
    ///
    /// [2.2.1.11.1.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/05ada9e4-a468-494b-8694-eb806a0ecc89
    pub dynamic_time_zone: Option<rdp::client_info::DynamicTimeZone>,
    /// Desktop scale factor announced by the client in its GCC Client Core Data
    /// ([2.2.1.3.2] Client Core Data (TS_UD_CS_CORE), `desktopScaleFactor`): the scale, as a percentage,
    /// the client wants applied to the session's UI, e.g. 200 for a client on a
    /// 2x (Retina) display that is requesting a desktop in physical pixels.
    ///
    /// `None` when the specification says to ignore it: the client did not send
    /// the optional field, sent a value outside 100..=500, or did not send a
    /// valid `device_scale_factor` alongside it. The two are `Some` only together.
    /// Both are read once from the connect-time Client Core Data and kept across
    /// a Deactivation-Reactivation.
    ///
    /// INVARIANT: `desktop_scale_factor.is_some() == device_scale_factor.is_some()`
    ///
    /// [2.2.1.3.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/00f1da4a-ee9c-421a-852f-c19f92343d73
    pub desktop_scale_factor: Option<u32>,
    /// Device scale factor announced by the client in its GCC Client Core Data
    /// ([2.2.1.3.2] Client Core Data (TS_UD_CS_CORE), `deviceScaleFactor`): 100,
    /// 140 or 180 percent.
    ///
    /// `None` when the specification says to ignore it: the client did not send
    /// the optional field, sent any other value, or did not send a valid
    /// `desktop_scale_factor` alongside it. The two are `Some` only together.
    ///
    /// INVARIANT: `desktop_scale_factor.is_some() == device_scale_factor.is_some()`
    ///
    /// [2.2.1.3.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/00f1da4a-ee9c-421a-852f-c19f92343d73
    pub device_scale_factor: Option<u32>,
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
    /// The acceptor announces one monitor spanning the desktop unless
    /// [`Acceptor::set_honor_client_monitor_layout`] is enabled.
    pub client_monitors: Vec<gcc::Monitor>,
    /// The desktop size the client asked for in its GCC Client Core Data ([Client Core Data (TS_UD_CS_CORE),
    /// section 2.2.1.3.2], `desktopWidth` and `desktopHeight`), as sent and neither clamped nor checked against the
    /// protocol's range.
    ///
    /// It is a request.
    /// The session's size is the one the server announces, and some clients echo that size in their Confirm Active.
    ///
    /// [Client Core Data (TS_UD_CS_CORE), section 2.2.1.3.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/00f1da4a-ee9c-421a-852f-c19f92343d73
    pub client_desktop_size: DesktopSize,
    /// The extended attributes of the client's monitors from its GCC
    /// [2.2.1.3.10] Client Monitor Extended Data (TS_UD_CS_MONITOR_EX):
    /// physical size, orientation and scale factors, one entry for each
    /// monitor of `client_monitors`, in the same order.
    /// The entries are as the client sent them: the ranges outside which
    /// [2.2.1.3.10.1] Monitor Attributes (TS_MONITOR_ATTRIBUTES) says a field
    /// is ignored are for the consumer to apply.
    ///
    /// Empty when the client did not send the block, or sent it with another
    /// monitor count than its Client Monitor Data.
    ///
    /// INVARIANT: `client_monitors_ex.is_empty() || client_monitors_ex.len() == client_monitors.len()`
    ///
    /// [2.2.1.3.10]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/dfaf8842-c20c-4626-bd3b-8b7d0463bc0f
    /// [2.2.1.3.10.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/8fb3a83c-f3e2-4a81-8824-8173af03b6bc
    pub client_monitors_ex: Vec<gcc::ExtendedMonitorInfo>,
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
    /// Flags the client sent in the `flags` field of its Info Packet, MS-RDPBCGR [2.2.1.11.1.1] Info Packet
    /// (TS_INFO_PACKET).
    ///
    /// Servers read the client's wishes from them, e.g. whether to redirect audio (`INFO_NOAUDIOPLAYBACK`,
    /// `INFO_REMOTECONSOLEAUDIO`) and whether the client can send its microphone (`INFO_AUDIOCAPTURE`).
    /// Unknown bits are kept as sent.
    /// After a reactivation they are still the flags of the connection's Client Info PDU, since the client doesn't
    /// send it again.
    ///
    /// [2.2.1.11.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/732394f5-e2b5-4ac5-8a0a-35345386b0d1
    pub client_info_flags: ClientInfoFlags,
    /// The program the client asked the session to run instead of the shell, from the `alternateShell` field of its
    /// Info Packet, MS-RDPBCGR [2.2.1.11.1.1] Info Packet (TS_INFO_PACKET).
    ///
    /// Empty when the client asked for none.
    /// A server that runs no such programs may read it as a client preference.
    /// After a reactivation it is still the value of the connection's Client Info PDU.
    ///
    /// [2.2.1.11.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/732394f5-e2b5-4ac5-8a0a-35345386b0d1
    pub alternate_shell: String,
    /// The working directory for [`Self::alternate_shell`], from the `workingDir` field of the client's Info Packet,
    /// MS-RDPBCGR [2.2.1.11.1.1].
    /// Empty when the client sent none.
    ///
    /// [2.2.1.11.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/732394f5-e2b5-4ac5-8a0a-35345386b0d1
    pub work_dir: String,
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
            client_name: String::new(),
            client_version: gcc::RdpVersion(0),
            client_build: 0,
            keyboard_layout: 0,
            keyboard_type: gcc::KeyboardType(0),
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 0,
            ime_file_name: String::new(),
            desktop_scale_factor: None,
            device_scale_factor: None,
            multitransport_flags: None,
            early_capability_flags: gcc::ClientEarlyCapabilityFlags::empty(),
            client_monitors: Vec::new(),
            client_desktop_size: DesktopSize { width: 0, height: 0 },
            client_monitors_ex: Vec::new(),
            routing_token: None,
            client_cluster_data: None,
            password_cookie: None,
            client_info_flags: None,
            alternate_shell: String::new(),
            work_dir: String::new(),
            performance_flags: PerformanceFlags::empty(),
            timezone_info: None,
            dynamic_time_zone: None,
            remote_app_capabilities: None,
            server_capabilities: capabilities,
            static_channels: StaticChannelSet::new(),
            pending_input_events: InputEventBuffer::default(),
            saved_for_reactivation: Default::default(),
            creds: creds.map(|creds| vec![creds.into()]),
            credssp_backend: crate::CredsspBackend::default(),
            logon_refusal: None,
            received_credentials: None,
            credentials_handled: false,
            received_auto_reconnect: None,
            accept_auto_reconnect: true,
            allow_unverified_credentials: false,
            reactivation: false,
            honor_client_desktop_size: None,
            honor_client_monitor_layout: false,
            offer_graphics_pipeline: false,
            offer_multitransport: None,
            advertised_multitransport: None,
            sent_multitransport_request: None,
            multitransport_security_rng: Box::new(OsMultitransportSecurityRng),
            received_multitransport_response: None,
            requested_multitransport_protocol: rdp::multitransport::RequestedProtocol::UdpFecR,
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

    /// Announce the client's monitor layout to clients that support the Monitor Layout PDU.
    /// Enable this before the GCC exchange only if the display implements the requested topology.
    /// By default, or without [Client Monitor Data], the acceptor announces one primary monitor.
    /// A layout must have one primary at the origin, no overlaps, and a neighbor for each additional monitor.
    /// Its bounding rectangle must match the negotiated desktop (200 to 8192 pixels per dimension).
    /// The acceptor rejects the connection if any check fails.
    /// Reactivation omits the optional PDU because the display may have changed since the GCC exchange.
    ///
    /// [Client Monitor Data]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/a8029f8e-01e1-4f19-af67-bcad5bdef624
    pub fn set_honor_client_monitor_layout(&mut self, enabled: bool) {
        self.honor_client_monitor_layout = enabled;
    }

    /// Accept any of `creds`, replacing the credentials given to [`Self::new`].
    ///
    /// CredSSP checks the client's password against the entry with its user name.
    /// ClientInfo credentials must match one of the entries.
    /// Give each user name one entry: with several, CredSSP checks only the first, while a ClientInfo logon matches
    /// any of them.
    /// An empty list accepts no one: CredSSP fails and ClientInfo logons are refused, unless
    /// [`Self::set_allow_unverified_credentials`] hands them to an external validator.
    ///
    /// With `CredsspBackend::Windows`, the operating system checks CredSSP logons and the list applies to
    /// ClientInfo logons only.
    ///
    /// The acceptor wipes the passwords from memory when it drops the list: when CredSSP ends, whether it succeeds or
    /// fails, or once it has checked the ClientInfo credentials.
    pub fn set_credential_list(&mut self, creds: Vec<Credentials>) {
        self.creds = Some(creds.into_iter().map(AcceptedCredentials::from).collect());
    }

    #[cfg(feature = "__test")]
    #[doc(hidden)]
    pub fn __test_holds_credential_list(&self) -> bool {
        self.creds.is_some()
    }

    /// Whether a Client Auto-Reconnect Packet in Client Info (MS-RDPBCGR [2.2.4.3] Client Auto-Reconnect Packet
    /// (ARC_CS_PRIVATE_PACKET)) is taken as an auto-reconnect attempt, which defers the credential check to the server's
    /// cookie check.
    /// A server that holds no cookie turns this off, so such a packet is ignored and the Client Info credentials are
    /// checked as for any login, which is what MS-RDPBCGR [3.3.5.3.11] Processing Client Info PDU asks for when logon
    /// with the cookie fails.
    /// On by default.
    ///
    /// [2.2.4.3]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/2985e8e3-db10-4a92-9fd5-d5e742d2d0f2
    /// [3.3.5.3.11]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/ef9db6a5-36f4-4613-84b3-97501679d210
    pub fn set_accept_auto_reconnect(&mut self, accept: bool) {
        self.accept_auto_reconnect = accept;
    }

    /// Selects the CredSSP authentication provider before negotiation begins.
    pub fn set_credssp_backend(&mut self, backend: crate::CredsspBackend) {
        self.credssp_backend = backend;
    }

    /// Refuses the CredSSP logon with `status` before any credentials are checked.
    ///
    /// The client's first `TSRequest` is answered with `status` in `errorCode` ([MS-CSSP] 2.2.1),
    /// so that it can tell the user why, for example [`NStatusCode::ACCOUNT_LOCKED_OUT`].
    /// A client whose CredSSP version cannot carry `errorCode` is disconnected without it.
    /// Has no effect when the negotiated protocol does not use CredSSP.
    ///
    /// [MS-CSSP] 2.2.1: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cssp/6aac4dea-08ef-47a6-8747-22ea7f6d8685
    pub fn refuse_logon(&mut self, status: NStatusCode) {
        self.logon_refusal = Some(status);
    }

    /// Allows ClientInfo credentials to be validated by an external logon provider.
    pub fn set_allow_unverified_credentials(&mut self, allow: bool) {
        self.allow_unverified_credentials = allow;
    }

    /// Advertise the [MS-RDPEGFX] Graphics Pipeline Extension by setting `DYNVC_GFX_PROTOCOL_SUPPORTED` in the
    /// [\[MS-RDPBCGR\] 2.2.1.2.1] RDP Negotiation Response (RDP_NEG_RSP).
    ///
    /// This only advertises the extension.
    /// The caller still has to register the graphics pipeline's dynamic virtual channel.
    /// Only a call made before the response is sent takes effect.
    ///
    /// `false` is the default.
    ///
    /// [MS-RDPEGFX]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegfx/da5c75f9-cd99-450c-98c4-014a496942b0
    /// [\[MS-RDPBCGR\] 2.2.1.2.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/b2975bdc-6d56-49ee-9c57-f2ff3a0b6817
    pub fn set_graphics_pipeline_offer(&mut self, offered: bool) {
        self.offer_graphics_pipeline = offered;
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

    /// Chooses which UDP transport the Initiate Multitransport Request (MS-RDPBCGR
    /// 2.2.15.1) asks for: reliable (`UdpFecR`, the default) or lossy (`UdpFecL`).
    ///
    /// The request is sent only when [`set_multitransport_offer()`](Self::set_multitransport_offer)
    /// advertised the matching transport flag (`TRANSPORT_TYPE_UDP_FECR` /
    /// `TRANSPORT_TYPE_UDP_FECL`) and the client reciprocated it. Like the offer, only a
    /// call made before `MultitransportBootstrapping` takes effect.
    pub fn set_multitransport_requested_protocol(&mut self, protocol: rdp::multitransport::RequestedProtocol) {
        self.requested_multitransport_protocol = protocol;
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

    pub fn new_deactivation_reactivation(mut consumed: Acceptor, desktop_size: DesktopSize) -> ConnectorResult<Self> {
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
            client_name: consumed.client_name,
            client_version: consumed.client_version,
            client_build: consumed.client_build,
            keyboard_layout: consumed.keyboard_layout,
            keyboard_type: consumed.keyboard_type,
            keyboard_subtype: consumed.keyboard_subtype,
            keyboard_functional_keys_count: consumed.keyboard_functional_keys_count,
            ime_file_name: consumed.ime_file_name,
            desktop_scale_factor: consumed.desktop_scale_factor,
            device_scale_factor: consumed.device_scale_factor,
            multitransport_flags: consumed.multitransport_flags,
            early_capability_flags: consumed.early_capability_flags,
            client_monitors: consumed.client_monitors,
            client_desktop_size: consumed.client_desktop_size,
            client_monitors_ex: consumed.client_monitors_ex,
            routing_token: consumed.routing_token,
            client_cluster_data: consumed.client_cluster_data,
            password_cookie: consumed.password_cookie,
            client_info_flags: consumed.client_info_flags,
            alternate_shell: consumed.alternate_shell,
            work_dir: consumed.work_dir,
            performance_flags: consumed.performance_flags,
            timezone_info: consumed.timezone_info,
            dynamic_time_zone: consumed.dynamic_time_zone,
            remote_app_capabilities: None,
            server_capabilities: consumed.server_capabilities,
            static_channels: StaticChannelSet::new(),
            pending_input_events: InputEventBuffer::default(),
            saved_for_reactivation,
            creds: consumed.creds,
            credssp_backend: consumed.credssp_backend,
            logon_refusal: consumed.logon_refusal,
            received_credentials: consumed.received_credentials,
            credentials_handled: consumed.credentials_handled,
            received_auto_reconnect: consumed.received_auto_reconnect,
            accept_auto_reconnect: consumed.accept_auto_reconnect,
            allow_unverified_credentials: consumed.allow_unverified_credentials,
            reactivation: true,
            honor_client_desktop_size: consumed.honor_client_desktop_size,
            honor_client_monitor_layout: consumed.honor_client_monitor_layout,
            offer_graphics_pipeline: consumed.offer_graphics_pipeline,
            offer_multitransport: consumed.offer_multitransport,
            advertised_multitransport: consumed.advertised_multitransport,
            sent_multitransport_request: consumed.sent_multitransport_request,
            multitransport_security_rng: consumed.multitransport_security_rng,
            received_multitransport_response: consumed.received_multitransport_response,
            requested_multitransport_protocol: consumed.requested_multitransport_protocol,
        })
    }

    /// Bounds the messages of each static channel whose processor sets no limit of its own, in the channels attached so
    /// far and those attached later; see [`StaticChannelSet::set_max_message_size`].
    pub fn set_max_static_message_size(&mut self, max_message_size: usize) {
        self.static_channels.set_max_message_size(max_message_size);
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
    ///
    /// For a client that presented an auto-reconnect cookie they stay available after the result is taken, until
    /// [`take_received_credentials`](Self::take_received_credentials), because the server checks them only if the
    /// cookie fails to verify, as MS-RDPBCGR [3.3.5.3.11] Processing Client Info PDU asks.
    ///
    /// [3.3.5.3.11]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/ef9db6a5-36f4-4613-84b3-97501679d210
    pub fn received_credentials(&self) -> Option<&ReceivedCredentials> {
        self.received_credentials.as_ref()
    }

    /// Takes the credentials [`received_credentials`](Self::received_credentials) returns, leaving none.
    ///
    /// A server takes them when it checks an auto-reconnect cookie, so the acceptor doesn't keep them for the rest of
    /// the connection.
    pub fn take_received_credentials(&mut self) -> Option<ReceivedCredentials> {
        self.received_credentials.take()
    }

    /// Returns the received Client Info flags, preserving them across reactivation.
    pub fn client_info_flags(&self) -> Option<ClientInfoFlags> {
        self.client_info_flags
    }

    /// Returns the received Extended Client Info performance flags.
    pub fn performance_flags(&self) -> PerformanceFlags {
        self.performance_flags
    }

    /// Returns the computer name from the client's GCC Client Core Data.
    pub fn client_name(&self) -> &str {
        &self.client_name
    }

    /// Returns the RDP version from the client's GCC Client Core Data.
    pub fn client_version(&self) -> gcc::RdpVersion {
        self.client_version
    }

    /// Returns the build number from the client's GCC Client Core Data.
    pub fn client_build(&self) -> u32 {
        self.client_build
    }

    /// Returns the client's GCC Client Core Data keyboard layout ID (KLID).
    pub fn keyboard_layout(&self) -> u32 {
        self.keyboard_layout
    }

    /// Returns the client's GCC Client Core Data keyboard type.
    pub fn keyboard_type(&self) -> gcc::KeyboardType {
        self.keyboard_type
    }

    /// Returns the client's GCC Client Core Data keyboard subtype.
    pub fn keyboard_subtype(&self) -> u32 {
        self.keyboard_subtype
    }

    /// Returns the client's GCC Client Core Data function-key count.
    pub fn keyboard_functional_keys_count(&self) -> u32 {
        self.keyboard_functional_keys_count
    }

    /// Returns the client's GCC Client Core Data IME file name.
    pub fn ime_file_name(&self) -> &str {
        &self.ime_file_name
    }

    /// Returns the effective RemoteApp capabilities after Confirm Active.
    pub fn remote_app_capabilities(&self) -> Option<&RemoteAppCapabilities> {
        self.remote_app_capabilities.as_ref()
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
        // An auto-reconnect attempt leaves its credentials to the server, which checks them only if the cookie fails.
        // They stay readable through `received_credentials` until the server takes them.
        let received = if self.is_auto_reconnect_attempt() {
            self.received_credentials.clone()
        } else {
            self.received_credentials.take()
        };
        received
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
        self.store_delegated_credentials(Credentials {
            username,
            password: identity.password.expose_secret().to_owned(),
            domain,
        });
    }

    /// Stores CredSSP-delegated credentials as not yet handled, so the credentials handler still runs for them.
    fn store_delegated_credentials(&mut self, credentials: Credentials) {
        self.received_credentials = Some(ReceivedCredentials {
            credentials,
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

    /// Like [`Self::mark_credssp_as_done`], for a CredSSP exchange the embedder ran itself: `credentials` name the
    /// user it authenticated and become [`Self::received_credentials`], with origin
    /// [`CredentialOrigin::CredSspDelegated`].
    ///
    /// The [2.2.1.11] Client Info PDU of a HYBRID or HYBRID_EX connection leaves them in place, so
    /// [`ConnectionSetupHandler::handle_credentials`](crate::ConnectionSetupHandler::handle_credentials) receives this
    /// user after that PDU.
    /// On an auto-reconnect attempt the acceptor skips the handler, as it does for every origin, and the user stays in
    /// [`Self::received_credentials`] for the server's cookie check.
    ///
    /// [`AcceptorResult::credentials`] holds Client Info credentials only, so it stays `None` for this user. An
    /// embedder that drives the acceptor without a handler reads [`Self::received_credentials`] before it takes the
    /// result.
    ///
    /// # Panics
    ///
    /// Panics if state is not [AcceptorState::Credssp].
    ///
    /// [2.2.1.11]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/772d618e-b7d6-4cd0-b735-fa08af558f9d
    pub fn mark_credssp_as_done_with_credentials(&mut self, credentials: Credentials) {
        self.mark_credssp_as_done();
        self.store_delegated_credentials(credentials);
    }

    pub fn get_result(&mut self) -> Option<AcceptorResult> {
        match mem::take(&mut self.state) {
            AcceptorState::Accepted {
                channels: _channels, // TODO: what about ChannelDef?
                client_capabilities,
                input_events,
            } => Some(AcceptorResult {
                static_channels: (!self.reactivation).then(|| mem::take(&mut self.static_channels)),
                capabilities: client_capabilities,
                input_events,
                user_channel_id: self.user_channel_id,
                io_channel_id: self.io_channel_id,
                message_channel_id: self.message_channel_id,
                client_name: self.client_name.clone(),
                client_version: self.client_version,
                client_build: self.client_build,
                keyboard_layout: self.keyboard_layout,
                keyboard_type: self.keyboard_type,
                keyboard_subtype: self.keyboard_subtype,
                keyboard_functional_keys_count: self.keyboard_functional_keys_count,
                ime_file_name: self.ime_file_name.clone(),
                performance_flags: self.performance_flags,
                timezone_info: self.timezone_info.clone(),
                dynamic_time_zone: self.dynamic_time_zone.clone(),
                desktop_scale_factor: self.desktop_scale_factor,
                device_scale_factor: self.device_scale_factor,
                multitransport_flags: self
                    .multitransport_flags
                    .unwrap_or_else(gcc::MultiTransportFlags::empty),
                multitransport_response_success: self.received_multitransport_response,
                client_early_capability_flags: self.early_capability_flags,
                client_monitors: self.client_monitors.clone(),
                client_desktop_size: self.client_desktop_size,
                client_monitors_ex: self.client_monitors_ex.clone(),
                reactivation: self.reactivation,
                credentials: self.credentials_for_result(),
                auto_reconnect: self.received_auto_reconnect.take(),
                routing_token: self.routing_token.clone(),
                client_cluster_data: self.client_cluster_data.clone(),
                password_cookie: self.password_cookie.clone(),
                client_info_flags: self.client_info_flags.unwrap_or_else(ClientInfoFlags::empty),
                alternate_shell: self.alternate_shell.clone(),
                work_dir: self.work_dir.clone(),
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
            AcceptorState::CapabilitiesWaitConfirm { .. } if self.reactivation => Some(&pdu::RDP_HINT),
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
                let mut flags = nego::ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED;
                if self.offer_graphics_pipeline {
                    flags |= nego::ResponseFlags::DYNVC_GFX_PROTOCOL_SUPPORTED;
                }
                let connection_confirm = nego::ConnectionConfirm::Response { flags, protocol };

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
                self.client_desktop_size = DesktopSize {
                    width: gcc_blocks.core.desktop_width,
                    height: gcc_blocks.core.desktop_height,
                };
                self.client_cluster_data.clone_from(&gcc_blocks.cluster);
                self.client_name.clone_from(&gcc_blocks.core.client_name);
                self.client_version = gcc_blocks.core.version;
                self.client_build = gcc_blocks.core.client_build;
                self.keyboard_layout = gcc_blocks.core.keyboard_layout;
                self.keyboard_type = gcc_blocks.core.keyboard_type;
                self.keyboard_subtype = gcc_blocks.core.keyboard_subtype;
                self.keyboard_functional_keys_count = gcc_blocks.core.keyboard_functional_keys_count;
                self.ime_file_name.clone_from(&gcc_blocks.core.ime_file_name);
                (self.desktop_scale_factor, self.device_scale_factor) = validate_scale_factors(
                    gcc_blocks.core.optional_data.desktop_scale_factor,
                    gcc_blocks.core.optional_data.device_scale_factor,
                );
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

                if let Some(data) = gcc_blocks.monitor {
                    if self.honor_client_monitor_layout {
                        validate_monitor_layout(self.desktop_size, &data.monitors)?;
                    }
                    self.client_monitors = data.monitors;
                }
                self.client_monitors_ex = validate_monitors_ex(&self.client_monitors, gcc_blocks.monitor_extended);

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

                let mut server_early_capability = gcc::ServerEarlyCapabilityFlags::empty();
                server_early_capability.set(
                    gcc::ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED,
                    skip_channel_join,
                );
                // The acceptor only parses the Dynamic DST fields, so it can take them from any client that offers them.
                server_early_capability.set(
                    gcc::ServerEarlyCapabilityFlags::DYNAMIC_DST_SUPPORTED,
                    early_capability.is_some_and(|client| {
                        client.contains(gcc::ClientEarlyCapabilityFlags::SUPPORT_DYNAMIC_TIME_ZONE)
                    }),
                );

                self.advertised_multitransport = self
                    .message_channel_id
                    .and(self.offer_multitransport)
                    .filter(|_| self.multitransport_flags.is_some());

                let server_blocks = create_gcc_blocks(
                    self.io_channel_id,
                    channel_ids.clone(),
                    requested_protocol,
                    server_early_capability,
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
                self.client_info_flags = Some(client_info.client_info.flags);
                self.alternate_shell = client_info.client_info.alternate_shell;
                self.work_dir = client_info.client_info.work_dir;
                self.performance_flags = client_info
                    .client_info
                    .extra_info
                    .optional_data
                    .performance_flags()
                    .unwrap_or_else(PerformanceFlags::empty);
                self.timezone_info = client_info.client_info.extra_info.optional_data.timezone().cloned();
                self.dynamic_time_zone = client_info
                    .client_info
                    .extra_info
                    .optional_data
                    .dynamic_time_zone()
                    .cloned();

                let auto_reconnect = client_info
                    .client_info
                    .extra_info
                    .optional_data
                    .auto_reconnect()
                    .cloned();
                debug!(
                    has_auto_reconnect = auto_reconnect.is_some(),
                    accept_auto_reconnect = self.accept_auto_reconnect,
                    "Received Client Info PDU"
                );
                self.received_auto_reconnect = auto_reconnect.filter(|_| self.accept_auto_reconnect);
                self.password_cookie = client_info.client_info.password_cookie;

                if !protocol.intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX) {
                    let creds = client_info.client_info.credentials;
                    let accepted = self.creds.take();

                    if !self.allow_unverified_credentials
                        && let Some(accepted) = &accepted
                        && !accepted.iter().any(|expected| credentials_match(expected, &creds))
                    {
                        self.encode_access_denied(output)?;
                        return Err(ConnectorError::general("invalid credentials"));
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

                // Gate on the transport actually requested.
                let requested_protocol = self.requested_multitransport_protocol;
                let transport_flag = match requested_protocol {
                    rdp::multitransport::RequestedProtocol::UdpFecR => {
                        gcc::MultiTransportFlags::TRANSPORT_TYPE_UDP_FECR
                    }
                    rdp::multitransport::RequestedProtocol::UdpFecL => {
                        gcc::MultiTransportFlags::TRANSPORT_TYPE_UDP_FECL
                    }
                };
                let offer_transport = self
                    .advertised_multitransport
                    .is_some_and(|offer| offer.contains(transport_flag));
                let client_supports_transport = self
                    .multitransport_flags
                    .is_some_and(|flags| flags.contains(transport_flag));
                // 2.2.15.1 requires the request to travel on the MCS message
                // channel. A client can in principle advertise UDP support
                // without also requesting a message channel; rather than
                // failing the whole connection over a mismatch in an optional
                // feature's negotiation, that is treated the same as not
                // offering.
                let message_channel_id = self
                    .message_channel_id
                    .filter(|_| offer_transport && client_supports_transport);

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
                        requested_protocol,
                        security_cookie,
                    };

                    debug!(message = ?request, "Send");

                    let written =
                        util::encode_send_data_indication(self.user_channel_id, message_channel_id, &request, output)?;

                    self.sent_multitransport_request = Some(request);

                    (Written::from_size(written)?, next_state)
                } else {
                    debug!(
                        ?requested_protocol,
                        offer_transport, client_supports_transport, "Not offering UDP multitransport"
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
                            capability_sets: self
                                .server_capabilities
                                .iter()
                                .filter(|capability| {
                                    !matches!(capability, CapabilitySet::Rail(_) | CapabilitySet::WindowList(_))
                                        || self
                                            .client_info_flags
                                            .is_some_and(|flags| flags.contains(ClientInfoFlags::RAIL))
                                })
                                .cloned()
                                .collect(),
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
                // Display Control may have changed the topology without changing the desktop size.
                let stale_layout = self.reactivation && self.honor_client_monitor_layout;
                let next_state = if !stale_layout && early_capability.is_some_and(|c| c.contains(layout_flag)) {
                    AcceptorState::MonitorLayoutSend { channels }
                } else {
                    AcceptorState::CapabilitiesWaitConfirm { channels }
                };

                (Written::from_size(written)?, next_state)
            }

            AcceptorState::MonitorLayoutSend { channels } => {
                let monitors = if self.honor_client_monitor_layout && !self.client_monitors.is_empty() {
                    self.client_monitors.clone()
                } else {
                    vec![gcc::Monitor {
                        left: 0,
                        top: 0,
                        right: i32::from(self.desktop_size.width) - 1,
                        bottom: i32::from(self.desktop_size.height) - 1,
                        flags: gcc::MonitorFlags::PRIMARY,
                    }]
                };
                let monitor_layout =
                    rdp::headers::ShareDataPdu::MonitorLayout(rdp::finalization_messages::MonitorLayoutPdu {
                        monitors,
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
                if self.reactivation
                    && input.first().is_some_and(|header| {
                        matches!(pdu::Action::from_fp_output_header(*header), Ok(pdu::Action::FastPath))
                    })
                {
                    self.pending_input_events.push(input)?;
                    self.state = prev_state;
                    return Ok(Written::Nothing);
                }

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
                        if self.reactivation && channels.iter().any(|&(channel_id, _)| channel_id == data.channel_id) {
                            self.pending_input_events.push(input)?;
                            self.state = prev_state;
                            return Ok(Written::Nothing);
                        }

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

                        if self.reactivation
                            && data.channel_id == self.io_channel_id
                            && matches!(
                                &capabilities_confirm.share_control_pdu,
                                ShareControlPdu::Data(rdp::headers::ShareDataHeader {
                                    share_data_pdu: rdp::headers::ShareDataPdu::Input(_),
                                    ..
                                })
                            )
                        {
                            self.pending_input_events.push(input)?;
                            self.state = prev_state;
                            return Ok(Written::Nothing);
                        }

                        debug!(message = ?capabilities_confirm, "Received");

                        let ShareControlPdu::ClientConfirmActive(confirm) = capabilities_confirm.share_control_pdu
                        else {
                            return Err(ConnectorError::general("expected client confirm active"));
                        };

                        if self
                            .client_info_flags
                            .is_some_and(|flags| flags.contains(ClientInfoFlags::RAIL))
                            && self.server_capabilities.iter().any(|capability| {
                                matches!(capability, CapabilitySet::Rail(rail)
                                    if rail.support_level.contains(RailSupportLevel::SUPPORTED))
                            })
                        {
                            let server = RemoteAppCapabilities::from_capabilities(&self.server_capabilities)
                                .ok_or_else(|| general_err!("server RemoteApp capabilities are incomplete"))?;
                            let mut client = RemoteAppCapabilities::from_capabilities(&confirm.pdu.capability_sets)
                                .ok_or_else(|| general_err!("client did not confirm RemoteApp capabilities"))?;
                            if !(client.window_list.num_icon_caches <= server.window_list.num_icon_caches
                                && client.window_list.num_icon_cache_entries
                                    <= server.window_list.num_icon_cache_entries)
                            {
                                warn!(
                                    client_caches = client.window_list.num_icon_caches,
                                    client_entries = client.window_list.num_icon_cache_entries,
                                    "Client exceeded RemoteApp icon-cache limits, disabling caching"
                                );
                                client.window_list.num_icon_caches = 0;
                                client.window_list.num_icon_cache_entries = 0;
                            }
                            self.remote_app_capabilities = Some(client);
                        }

                        (
                            Written::Nothing,
                            AcceptorState::ConnectionFinalization {
                                channels: channels.clone(),
                                finalization: FinalizationSequence::new(self.user_channel_id, self.io_channel_id)
                                    .with_input_events(mem::take(&mut self.pending_input_events)),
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
    early_capability: gcc::ServerEarlyCapabilityFlags,
    message_channel_id: Option<u16>,
    offer_multitransport: Option<gcc::MultiTransportFlags>,
) -> gcc::ServerGccBlocks {
    gcc::ServerGccBlocks {
        core: gcc::ServerCoreData {
            version: gcc::RdpVersion::V5_PLUS,
            optional_data: gcc::ServerCoreOptionalData {
                client_requested_protocols: Some(requested),
                early_capability_flags: (!early_capability.is_empty()).then_some(early_capability),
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
}

#![cfg_attr(doc, doc = include_str!("../README.md"))]
#![doc(html_logo_url = "https://cdnweb.devolutions.net/images/projects/devolutions/logos/devolutions-icon-shadow.svg")]

// Floors for dependencies of `sspi`, which it requires too low; see `Cargo.toml`.
#[cfg(feature = "remote-guard")]
use hickory_resolver as _;
#[cfg(not(target_arch = "wasm32"))]
use time as _;

mod macros;

mod channel_connection;
mod connection;
pub mod connection_activation;
mod connection_finalization;
pub mod credssp;
pub mod entra;
mod license_exchange;
mod rdstls;
#[cfg(all(feature = "remote-guard", not(feature = "__test")))]
#[expect(
    unreachable_pub,
    reason = "items are pub for the integration test suite under the __test feature"
)]
mod remote_guard;
#[cfg(all(feature = "remote-guard", feature = "__test"))]
#[doc(hidden)]
pub mod remote_guard;
mod server_name;

use core::any::Any;
use core::fmt;
use std::sync::Arc;

use ironrdp_core::{Encode, WriteBuf, encode_buf, encode_vec};
use ironrdp_pdu::nego::NegoRequestData;
use ironrdp_pdu::rdp::capability_sets::{self, BitmapCodecs};
use ironrdp_pdu::rdp::client_info::{self, DynamicTimeZone, PerformanceFlags, TimezoneInfo};
use ironrdp_pdu::x224::X224;
use ironrdp_pdu::{PduHint, gcc, x224};
pub use sspi;
use zeroize::Zeroize as _;

pub use self::channel_connection::{ChannelConnectionSequence, ChannelConnectionState};
pub use self::connection::{
    ClientConnector, ClientConnectorState, ConnectionOutcome, ConnectionResult, DynamicStaticChannelAttachError,
    MultitransportResult, NetworkCharacteristics, encode_send_data_request,
};
pub use self::connection_finalization::{ConnectionFinalizationSequence, ConnectionFinalizationState};
pub use self::license_exchange::{LicenseExchangeSequence, LicenseExchangeState, LicenseRng};
pub use self::server_name::ServerName;
pub use crate::license_exchange::LicenseCache;

/// Provides user-friendly error messages for RDP negotiation failures
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiationFailure(ironrdp_pdu::nego::FailureCode);

impl NegotiationFailure {
    pub fn code(self) -> ironrdp_pdu::nego::FailureCode {
        self.0
    }
}

impl core::error::Error for NegotiationFailure {}

impl From<ironrdp_pdu::nego::FailureCode> for NegotiationFailure {
    fn from(code: ironrdp_pdu::nego::FailureCode) -> Self {
        Self(code)
    }
}

impl fmt::Display for NegotiationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ironrdp_pdu::nego::FailureCode;

        match self.0 {
            FailureCode::SSL_REQUIRED_BY_SERVER => {
                write!(f, "server requires Enhanced RDP Security with TLS or CredSSP")
            }
            FailureCode::SSL_NOT_ALLOWED_BY_SERVER => {
                write!(f, "server only supports Standard RDP Security")
            }
            FailureCode::SSL_CERT_NOT_ON_SERVER => {
                write!(f, "server lacks valid authentication certificate")
            }
            FailureCode::INCONSISTENT_FLAGS => {
                write!(f, "inconsistent security protocol flags")
            }
            FailureCode::HYBRID_REQUIRED_BY_SERVER => {
                write!(f, "server requires Enhanced RDP Security with CredSSP")
            }
            FailureCode::SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER => {
                write!(
                    f,
                    "server requires Enhanced RDP Security with TLS and client certificate"
                )
            }
            FailureCode::ENTRA_AUTH_REQUIRED_BY_SERVER => {
                write!(
                    f,
                    "server requires Enhanced RDP Security with Microsoft Entra authentication"
                )
            }
            _ => write!(f, "unknown negotiation failure (code: 0x{:08x})", u32::from(self.0)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopSize {
    pub width: u16,
    pub height: u16,
}

#[derive(Debug, Clone)]
pub struct BitmapConfig {
    pub lossy_compression: bool,
    pub color_depth: u32,
    pub codecs: BitmapCodecs,
    /// Advertise MS-RDPEGDI drawing orders and their caches, sized by
    /// [`ClientCacheLimits::DEFAULT`](ironrdp_pdu::orders::ClientCacheLimits::DEFAULT).
    ///
    /// The session must then render them: pass `ConnectionResult::drawing_orders_color_depth`, or the field of the same
    /// name of the finalized reactivation state, to `ActiveStage::set_drawing_orders` in `ironrdp-session`.
    /// Servers that use the graphics pipeline (EGFX) send no orders.
    pub drawing_orders: bool,
}

#[derive(Clone)]
pub struct SmartCardIdentity {
    /// DER-encoded X509 certificate.
    ///
    /// INVARIANT: `Debug` output reports only `certificate.len()`, never raw bytes.
    pub certificate: Vec<u8>,
    /// Smart card reader name
    pub reader_name: String,
    /// Smart card key container name
    pub container_name: String,
    /// Smart card CSP name
    pub csp_name: String,
    pub key: SmartCardKey,
}

/// Where the smart-card private key lives.
#[derive(Clone)]
pub enum SmartCardKey {
    /// DER-encoded RSA 2048-bit private key, signed with by an emulated card.
    /// The buffer is zeroized on drop.
    ///
    /// INVARIANT: `Debug` output reports only the key length, never raw bytes.
    Emulated(Vec<u8>),
    /// A physical card accessed through the platform backend the caller selects, such as
    /// `sspi::SmartCardType::WindowsNative`.
    Device(sspi::SmartCardType),
}

impl fmt::Debug for SmartCardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Emulated(key) => f.debug_struct("Emulated").field("len", &key.len()).finish(),
            Self::Device(backend) => f.debug_tuple("Device").field(backend).finish(),
        }
    }
}

impl Drop for SmartCardKey {
    fn drop(&mut self) {
        if let Self::Emulated(key) = self {
            // UNTESTED: Keep the optimizer-resistant wipe so freed allocations do not retain key bytes.
            // Check that every owned emulated key buffer still reaches this wipe when changing ownership.
            key.zeroize();
        }
    }
}

impl fmt::Debug for SmartCardIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartCardIdentity")
            .field("certificate_len", &self.certificate.len())
            .field("reader_name", &self.reader_name)
            .field("container_name", &self.container_name)
            .field("csp_name", &self.csp_name)
            .field("key", &self.key)
            .finish()
    }
}

#[derive(Clone)]
pub enum Credentials {
    UsernamePassword {
        /// An empty username suppresses the X.224 `mstshash` cookie.
        username: String,
        /// INVARIANT: `Debug` output redacts this field.
        password: String,
    },
    SmartCard {
        /// INVARIANT: `Debug` output redacts this field.
        pin: String,
        config: Option<SmartCardIdentity>,
    },
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UsernamePassword { username, .. } => f
                .debug_struct("Credentials::UsernamePassword")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::SmartCard { config, .. } => f
                .debug_struct("Credentials::SmartCard")
                .field("pin", &"<redacted>")
                .field("config", config)
                .finish(),
        }
    }
}

impl Credentials {
    fn username(&self) -> Option<&str> {
        match self {
            Self::UsernamePassword { username, .. } if !username.is_empty() => Some(username),
            Self::UsernamePassword { .. } => None,
            Self::SmartCard { .. } => None, // Username is ultimately provided by the smart card certificate.
        }
    }

    fn secret(&self) -> &str {
        match self {
            Self::UsernamePassword { password, .. } => password,
            Self::SmartCard { pin, .. } => pin,
        }
    }
}

/// Where the server plays audio, as in the `audiomode` `.rdp` property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AudioPlaybackMode {
    /// Redirect audio to the client (`audiomode:i:0`).
    #[default]
    Client,
    /// Leave audio playing on the server console (`audiomode:i:1`).
    ///
    /// Sets `INFO_REMOTECONSOLEAUDIO` together with `INFO_NOAUDIOPLAYBACK`.
    Server,
    /// Do not play audio anywhere (`audiomode:i:2`). Sets `INFO_NOAUDIOPLAYBACK`.
    Disabled,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// The initial desktop size to request
    pub desktop_size: DesktopSize,
    /// The optional client monitor layout advertised in the GCC Client Monitor Data block.
    ///
    /// When present, [`desktop_size`](Self::desktop_size) must describe the virtual desktop
    /// containing these monitors.
    pub monitor_layout: Option<gcc::ClientMonitorData>,
    /// The initial desktop scale factor to request.
    ///
    /// This becomes the `desktop_scale_factor` in the [`TS_UD_CS_CORE`](gcc::ClientCoreOptionalData) structure.
    pub desktop_scale_factor: u32,
    /// The physical width and height of the desktop, in millimeters.
    ///
    /// These become `desktopPhysicalWidth` and `desktopPhysicalHeight` in the
    /// [`TS_UD_CS_CORE`](gcc::ClientCoreOptionalData) structure. `None` sends zero, which servers ignore.
    pub desktop_physical_size: Option<(u32, u32)>,
    /// The orientation of the desktop.
    ///
    /// This becomes `desktopOrientation` in the [`TS_UD_CS_CORE`](gcc::ClientCoreOptionalData)
    /// structure. `None` derives landscape or portrait from [`desktop_size`](Self::desktop_size).
    pub desktop_orientation: Option<gcc::MonitorOrientation>,
    /// The device scale factor (100, 140 or 180).
    ///
    /// This becomes `deviceScaleFactor` in the [`TS_UD_CS_CORE`](gcc::ClientCoreOptionalData) structure,
    /// which servers only honor alongside a valid [`desktop_scale_factor`](Self::desktop_scale_factor).
    /// `None` sends 100.
    pub device_scale_factor: Option<u32>,
    /// Per-monitor physical size, orientation and scale advertised in the GCC Client Monitor Extended Data block.
    ///
    /// Sent only together with [`monitor_layout`](Self::monitor_layout), with one entry per monitor in the same order.
    /// A layout whose entry count differs from `monitor_layout` is not sent.
    pub monitor_extended_layout: Option<gcc::ClientMonitorExtendedData>,
    /// Whether the client sends relative mouse input ([MS-RDPBCGR] 2.2.8.1.2.2.7).
    ///
    /// This sets `RNS_UD_CS_RELATIVE_MOUSE_INPUT` in the `earlyCapabilityFlags` of the
    /// [`TS_UD_CS_CORE`](gcc::ClientCoreOptionalData) structure and advertises at least RDP 10.12
    /// (`0x00080011`), the lowest version for which servers honor relative mouse support.
    ///
    /// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
    pub relative_mouse_input: bool,
    /// TLS + Graphical login (legacy)
    ///
    /// Also called SSL or TLS security protocol.
    /// The PROTOCOL_SSL flag will be set.
    ///
    /// When this security protocol is negotiated, the RDP server will show a graphical login screen.
    /// For Windows, it means that the login subsystem (winlogon.exe) and the GDI graphics subsystem
    /// will be initiated and the user will authenticate himself using LogonUI.exe, as if
    /// using the physical machine directly.
    ///
    /// This security protocol is being phased out because it’s not great security-wise.
    /// Indeed, the whole RDP connection sequence will be performed, allowing anyone to effectively
    /// open a RDP session session with all static channels joined and active (e.g.: I/O, clipboard,
    /// sound, drive redirection, etc). This exposes a wide attack surface with many impacts on both
    /// the client and the server.
    ///
    /// - Man-in-the-middle (MITM)
    /// - Server-side takeover
    /// - Client-side file stealing
    /// - Client-side takeover
    ///
    /// Recommended reads on this topic:
    ///
    /// - <https://www.gosecure.net/blog/2018/12/19/rdp-man-in-the-middle-smile-youre-on-camera/>
    /// - <https://www.gosecure.net/divi_overlay/mitigating-the-risks-of-remote-desktop-protocols/>
    /// - <https://gosecure.github.io/presentations/2021-08-05_blackhat-usa/BlackHat-USA-21-Arsenal-PyRDP-OlivierBilodeau.pdf>
    /// - <https://gosecure.github.io/presentations/2022-10-06_sector/OlivierBilodeau-Purple_RDP.pdf>
    ///
    /// By setting this option to `false`, it’s possible to effectively enforce usage of NLA on client side.
    pub enable_tls: bool,
    /// TLS + Network Level Authentication (NLA) using CredSSP
    ///
    /// The PROTOCOL_HYBRID and PROTOCOL_HYBRID_EX flags will be set.
    ///
    /// NLA is allowing authentication to be performed before session establishment.
    ///
    /// This option includes the extended CredSSP early user authorization result PDU.
    /// This PDU is used by the server to deny access before any credentials (except for the username)
    /// have been submitted, e.g.: typically if the user does not have the necessary remote access
    /// privileges.
    ///
    /// The attack surface is considerably reduced in comparison to the legacy "TLS" security protocol.
    /// For this reason, it is recommended to set `enable_tls` to `false` when connecting to NLA-capable
    /// computers.
    #[doc(alias("enable_nla", "nla"))]
    pub enable_credssp: bool,
    /// Authenticate over CredSSP without delegating the credentials to the server
    /// (`CredSspMode::CredentialLess`), so the server shows its own sign-in screen.
    pub credssp_credentialless: bool,
    /// Allow Standard RDP Security (`PROTOCOL_RDP`, empty X.224 flags).
    ///
    /// When both [`enable_tls`](Self::enable_tls) and [`enable_credssp`](Self::enable_credssp) are
    /// `false`, this permits an unencrypted connection.
    /// To also offer RC4, call [`ClientConnector::with_rc4_encryption`].
    ///
    /// Defaults should stay `false`. Enable this only for known-local paths that opt in explicitly
    /// (e.g. `Transport::NamedPipe`).
    pub enable_standard_rdp_security: bool,
    pub credentials: Credentials,
    pub domain: Option<String>,
    /// The build number of the client.
    pub client_build: u32,
    /// Name of the client computer
    ///
    /// The name will be truncated to the 15 first characters.
    pub client_name: String,
    pub keyboard_type: gcc::KeyboardType,
    pub keyboard_subtype: u32,
    pub keyboard_functional_keys_count: u32,
    pub keyboard_layout: u32,
    /// Network profile advertised in the Client Core Data GCC block.
    pub connection_type: gcc::ConnectionType,
    pub ime_file_name: String,
    pub bitmap: Option<BitmapConfig>,
    pub dig_product_id: String,
    pub client_dir: String,
    /// Alternate shell to execute on the remote server (e.g., specific application instead of desktop)
    ///
    /// Used by CyberArk PSM for privileged session tokens and remote application scenarios.
    pub alternate_shell: String,
    /// Working directory for the alternate shell
    pub work_dir: String,
    /// Whether the connection uses the RemoteApp/RAIL connection model.
    ///
    /// RemoteApp launch information travels over the `rail` static virtual channel.
    pub remote_application_mode: bool,
    /// RAIL extensions implemented by the client.
    ///
    /// This must include [`capability_sets::RailSupportLevel::SUPPORTED`] when
    /// [`Self::remote_application_mode`] is enabled.
    pub rail_support_level: capability_sets::RailSupportLevel,
    pub platform: capability_sets::MajorPlatformType,
    /// Unique identifier for the computer
    ///
    ///  Each 32-bit integer contains client hardware-specific data helping the server uniquely identify the client.
    pub hardware_id: Option<[u32; 4]>,
    /// Optional data for the x224 connection request.
    ///
    /// Fallbacks to a sensible default depending on the provided credentials:
    ///
    /// - A cookie containing the username for a username/password.
    /// - Nothing for a smart card.
    pub request_data: Option<NegoRequestData>,
    /// If true, the INFO_AUTOLOGON flag is set in the [`ClientInfoPdu`](ironrdp_pdu::rdp::ClientInfoPdu)
    pub autologon: bool,
    /// If true, local audio playback is enabled and `INFO_NOAUDIOPLAYBACK` is left clear
    /// in the [`ClientInfoPdu`](ironrdp_pdu::rdp::ClientInfoPdu).
    ///
    /// Ignored when [`audio_playback_mode`](Self::audio_playback_mode) is set.
    #[deprecated(
        since = "0.13.0",
        note = "set `audio_playback_mode`, which can also express playing on the server"
    )]
    pub enable_audio_playback: bool,
    /// If true, client microphone capture is enabled and `INFO_AUDIOCAPTURE` is set
    /// in the [`ClientInfoPdu`](ironrdp_pdu::rdp::ClientInfoPdu).
    pub enable_audio_capture: bool,
    /// If true, [`ClientInfoFlags::MULTIPLE_AUDIO_DEVICES`](ironrdp_pdu::rdp::client_info::ClientInfoFlags::MULTIPLE_AUDIO_DEVICES)
    /// is set in the [`ClientInfoPdu`](ironrdp_pdu::rdp::ClientInfoPdu), as Windows App 2.0.1747.0 does when its
    /// `RedirectMultipleAudioDevices` setting is on.
    ///
    /// [MS-RDPBCGR 2.2.1.11.1.1 Info Packet (TS_INFO_PACKET)] does not define the bit.
    /// That it tells the server the client redirects several local audio endpoints over the `RDPAUDIO_*` dynamic
    /// channels is inferred from the setting that sets it, as the `ironrdp-rdpaudio` crate's [Overview] records.
    /// The connector only sets the bit: registering those channels is the caller's job, so set it only when the
    /// channels are registered.
    /// `ironrdp-client` sets it from the channels it registers, in place of any value its configuration holds.
    ///
    /// [MS-RDPBCGR 2.2.1.11.1.1 Info Packet (TS_INFO_PACKET)]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/732394f5-e2b5-4ac5-8a0a-35345386b0d1
    /// [Overview]: https://github.com/Devolutions/IronRDP/blob/master/crates/ironrdp-rdpaudio/PROTOCOL.md#overview
    pub redirect_multiple_audio_devices: bool,
    /// Where audio playback goes. When set, this takes precedence over the legacy `enable_audio_playback`.
    ///
    /// `None` derives the mode from `enable_audio_playback`.
    pub audio_playback_mode: Option<AudioPlaybackMode>,
    pub performance_flags: PerformanceFlags,

    pub license_cache: Option<Arc<dyn LicenseCache>>,

    /// Client time zone sent in the Client Info PDU, which a server with time zone redirection applies to the session.
    ///
    /// [`timezone`] builds it from an IANA time zone.
    pub timezone_info: TimezoneInfo,

    /// Windows time zone key name of the client, for servers that support Dynamic DST.
    ///
    /// When set, the connector sets `RNS_UD_CS_SUPPORT_DYNAMIC_TIME_ZONE` in the Client Core Data and, if the server
    /// answers with `RNS_UD_SC_DYNAMIC_DST_SUPPORTED`, sends the key name in the Client Info PDU, as
    /// [\[MS-RDPBCGR\] 2.2.1.11.1.1.1] describes.
    /// Such a server applies the rules it stores under that name rather than those in
    /// [`timezone_info`](Self::timezone_info).
    ///
    /// [\[MS-RDPBCGR\] 2.2.1.11.1.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/05ada9e4-a468-494b-8694-eb806a0ecc89
    pub dynamic_time_zone: Option<DynamicTimeZone>,

    /// Bulk compression type to negotiate with the server.
    ///
    /// When set, the `INFO_COMPRESSION` flag is included in the Client Info PDU
    /// and the specified compression type is advertised. The server may then
    /// send compressed PDUs (FastPath or Share Data) using any compression
    /// algorithm up to and including this level.
    ///
    /// - `None` — no compression (default)
    /// - `Some(K8)` — MPPC with 8 KB history (RDP 4.0)
    /// - `Some(K64)` — MPPC with 64 KB history (RDP 5.0)
    /// - `Some(Rdp6)` — NCRUSH (RDP 6.0)
    /// - `Some(Rdp61)` — XCRUSH (RDP 6.1)
    pub compression_type: Option<client_info::CompressionType>,

    // FIXME(@CBenoit): these are client-only options, not part of the connector.
    pub enable_server_pointer: bool,
    pub pointer_software_rendering: bool,

    /// Flags to advertise in the [`MultiTransportChannelData`] GCC block.
    ///
    /// [\[MS-RDPBCGR\] 2.2.1.3.7]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/861f2bbb-6ca2-4c5a-8c44-0714fa901e70
    /// [`MultiTransportChannelData`]: ironrdp_pdu::gcc::MultiTransportChannelData
    pub multitransport_flags: Option<gcc::MultiTransportFlags>,

    /// Advertise client support for the Remote Desktop Protocol: Graphics Pipeline Extension.
    ///
    /// When `true`, the connector sets `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` in `earlyCapabilityFlags`.
    /// [\[MS-RDPBCGR\] 2.2.1.3.2] defines this Client Core Data flag.
    /// [\[MS-RDPEGFX\] 1.5.1] requires clients to advertise it before using EGFX.
    ///
    /// Enable this only after registering an EGFX-capable [`DvcClientProcessor`].
    /// [`GraphicsPipelineClient`] provides IronRDP's implementation.
    /// Register it with [`DrdynvcClient::with_dynamic_channel`].
    /// Then attach the DRDYNVC client through [`ClientConnector::with_static_channel`].
    /// Advertising the flag without a processor can make a server route graphics to an unhandled channel.
    /// The desktop then remains blank.
    ///
    /// The default is `false`, so EGFX is not advertised.
    ///
    /// [\[MS-RDPBCGR\] 2.2.1.3.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/00f1da4a-ee9c-421a-852f-c19f92343d73
    /// [\[MS-RDPEGFX\] 1.5.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegfx/f75a7d5c-141d-4bbc-8b27-3299378f8ac6
    /// [`DvcClientProcessor`]: https://docs.rs/ironrdp-dvc/latest/ironrdp_dvc/trait.DvcClientProcessor.html
    /// [`DrdynvcClient::with_dynamic_channel`]: https://docs.rs/ironrdp-dvc/latest/ironrdp_dvc/struct.DrdynvcClient.html#method.with_dynamic_channel
    /// [`GraphicsPipelineClient`]: https://docs.rs/ironrdp-egfx/latest/ironrdp_egfx/client/struct.GraphicsPipelineClient.html
    pub support_dyn_vc_gfx_protocol: bool,
    /// The RDP version the client announces in the `version` field of [`TS_UD_CS_CORE`](gcc::ClientCoreData).
    ///
    /// Servers gate some features on it.
    /// Per [\[MS-RDPBCGR\] 2.2.7.1.6], a server may only take relative mouse events
    /// (`INPUT_FLAG_MOUSE_RELATIVE`) from a client announcing RDP 10.12 (0x00080011) or later.
    ///
    /// [`RdpVersion::V5_PLUS`](gcc::RdpVersion::V5_PLUS) keeps the previous behavior.
    /// When [`relative_mouse_input`](Self::relative_mouse_input) is enabled, the announced version is
    /// raised to at least [`RdpVersion::V10_12`](gcc::RdpVersion::V10_12).
    ///
    /// Use [`RdpVersion::V5_PLUS`](gcc::RdpVersion::V5_PLUS) or later: the connector always sends the optional
    /// core data fields (`postBeta2ColorDepth` onward), which RDP 4.0 clients never sent, so announcing
    /// [`RdpVersion::V4`](gcc::RdpVersion::V4) would describe a client that couldn't have sent this block.
    ///
    /// [\[MS-RDPBCGR\] 2.2.7.1.6]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/b3bc76ae-9ee5-454f-b197-ede845ca69cc
    pub rdp_version: gcc::RdpVersion,
}

impl Config {
    /// The effective audio playback mode, falling back to `enable_audio_playback` when unset.
    #[must_use]
    #[expect(
        deprecated,
        reason = "the legacy field still drives the mode when `audio_playback_mode` is unset"
    )]
    pub fn audio_playback_mode(&self) -> AudioPlaybackMode {
        self.audio_playback_mode.unwrap_or(if self.enable_audio_playback {
            AudioPlaybackMode::Client
        } else {
            AudioPlaybackMode::Disabled
        })
    }
}

ironrdp_core::assert_impl!(Config: Send, Sync);

pub trait State: Send + fmt::Debug + 'static {
    fn name(&self) -> &'static str;
    fn is_terminal(&self) -> bool;
    fn as_any(&self) -> &dyn Any;
}

ironrdp_core::assert_obj_safe!(State);

pub fn state_downcast<T: State>(state: &dyn State) -> Option<&T> {
    state.as_any().downcast_ref()
}

pub fn state_is<T: State>(state: &dyn State) -> bool {
    state.as_any().is::<T>()
}

impl State for () {
    fn name(&self) -> &'static str {
        "()"
    }

    fn is_terminal(&self) -> bool {
        true
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Written {
    Nothing,
    Size(core::num::NonZeroUsize),
}

impl Written {
    #[inline]
    pub fn from_size(value: usize) -> ConnectorResult<Self> {
        core::num::NonZeroUsize::new(value)
            .map(Self::Size)
            .ok_or_else(|| ConnectorError::general("invalid written length (can't be zero)"))
    }

    #[inline]
    pub fn is_nothing(self) -> bool {
        matches!(self, Self::Nothing)
    }

    #[inline]
    pub fn size(self) -> Option<usize> {
        if let Self::Size(size) = self {
            Some(size.get())
        } else {
            None
        }
    }
}

/// A point on a monotonic millisecond clock owned by the I/O driver.
///
/// Lives in `ironrdp-core`, shared with `ironrdp-rdpeudp`, and re-exported
/// here. The epoch is arbitrary and carries no meaning; only differences
/// between two instants do. All instants passed to one connector across its
/// lifetime must come from the same clock: comparing instants from two
/// different epochs produces a meaningless delta rather than an error, either
/// saturating to zero or landing on a huge value with no diagnostic.
///
/// The clock deliberately lives outside the sans-I/O sequences, because a
/// sequence reading a clock itself would measure how quickly it drained an
/// already-filled buffer rather than how long the bytes took to arrive. Only
/// the driver that performed the read knows the latter, which is what the
/// `None` in [`Sequence::step`] is for: a driver with no reading to pass on.
/// `ironrdp-blocking` and `ironrdp-async` each stamp with their own
/// driver-owned epoch; the FFI connector, which has no read loop of its own to
/// time, stamps on entry to its `step` binding instead.
pub use ironrdp_core::MonotonicInstant;

pub trait Sequence: Send {
    fn next_pdu_hint(&self) -> Option<&dyn PduHint>;

    fn state(&self) -> &dyn State;

    /// Advances the sequence.
    ///
    /// `received_at` is when `input` arrived on the wire, as observed by the I/O
    /// driver, or `None` from a driver that does not observe arrival times. The
    /// absence of a reading is deliberately not expressible as an instant: a
    /// driver that cannot measure has taken no measurement, which is a different
    /// thing from one that measured no elapsed time, and only the sequence
    /// knows which of the two its reply may be derived from.
    ///
    /// A driver that always passes `None` never opens a connect-time bandwidth
    /// window, so the Bandwidth Measure Results it sends report only the Stop's
    /// own payload against the untimed floor. See `connection::counted_len`'s doc
    /// for why the byte count is measurement-gated rather than reported in full.
    fn step(
        &mut self,
        input: &[u8],
        received_at: Option<MonotonicInstant>,
        output: &mut WriteBuf,
    ) -> ConnectorResult<Written>;

    fn step_no_input(&mut self, output: &mut WriteBuf) -> ConnectorResult<Written> {
        self.step(&[], None, output)
    }
}

ironrdp_core::assert_obj_safe!(Sequence);

pub type ConnectorResult<T> = Result<T, ConnectorError>;

#[non_exhaustive]
#[derive(Debug)]
pub enum ConnectorErrorKind {
    Encode(ironrdp_core::EncodeError),
    Decode(ironrdp_core::DecodeError),
    Credssp(sspi::Error),
    EntraAuth(u32),
    /// The server refused the RDSTLS authentication of a redirected connection.
    Rdstls(ironrdp_pdu::rdp::rdstls::RdstlsResultCode),
    Reason(String),
    AccessDenied,
    General,
    Custom,
    Negotiation(NegotiationFailure),
}

impl fmt::Display for ConnectorErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self {
            ConnectorErrorKind::Encode(_) => write!(f, "encode error"),
            ConnectorErrorKind::Decode(_) => write!(f, "decode error"),
            ConnectorErrorKind::Credssp(_) => write!(f, "CredSSP"),
            ConnectorErrorKind::EntraAuth(code) => write!(f, "Entra authentication failed (HRESULT 0x{code:08x})"),
            ConnectorErrorKind::Rdstls(code) => write!(f, "RDSTLS authentication failed ({code})"),
            ConnectorErrorKind::Reason(description) => write!(f, "reason: {description}"),
            ConnectorErrorKind::AccessDenied => write!(f, "access denied"),
            ConnectorErrorKind::General => write!(f, "general error"),
            ConnectorErrorKind::Custom => write!(f, "custom error"),
            ConnectorErrorKind::Negotiation(failure) => write!(f, "negotiation failure: {failure}"),
        }
    }
}

impl core::error::Error for ConnectorErrorKind {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self {
            ConnectorErrorKind::Encode(e) => Some(e),
            ConnectorErrorKind::Decode(e) => Some(e),
            ConnectorErrorKind::Credssp(e) => Some(e),
            ConnectorErrorKind::EntraAuth(_) => None,
            ConnectorErrorKind::Rdstls(_) => None,
            ConnectorErrorKind::Reason(_) => None,
            ConnectorErrorKind::AccessDenied => None,
            ConnectorErrorKind::Custom => None,
            ConnectorErrorKind::General => None,
            ConnectorErrorKind::Negotiation(failure) => Some(failure),
        }
    }
}

pub type ConnectorError = ironrdp_error::Error<ConnectorErrorKind>;

pub trait ConnectorErrorExt {
    fn encode(error: ironrdp_core::EncodeError) -> Self;
    fn decode(error: ironrdp_core::DecodeError) -> Self;
    fn general(context: &'static str) -> Self;
    fn reason(context: &'static str, reason: impl Into<String>) -> Self;
    fn custom<E>(context: &'static str, e: E) -> Self
    where
        E: core::error::Error + Sync + Send + 'static;
}

impl ConnectorErrorExt for ConnectorError {
    #[track_caller]
    fn encode(error: ironrdp_core::EncodeError) -> Self {
        Self::new("encode error", ConnectorErrorKind::Encode(error))
    }

    #[track_caller]
    fn decode(error: ironrdp_core::DecodeError) -> Self {
        Self::new("decode error", ConnectorErrorKind::Decode(error))
    }

    #[track_caller]
    fn general(context: &'static str) -> Self {
        Self::new(context, ConnectorErrorKind::General)
    }

    #[track_caller]
    fn reason(context: &'static str, reason: impl Into<String>) -> Self {
        Self::new(context, ConnectorErrorKind::Reason(reason.into()))
    }

    #[track_caller]
    fn custom<E>(context: &'static str, e: E) -> Self
    where
        E: core::error::Error + Sync + Send + 'static,
    {
        Self::new(context, ConnectorErrorKind::Custom).with_source(e)
    }
}

pub trait ConnectorResultExt {
    #[must_use]
    fn with_context(self, context: &'static str) -> Self;
    #[must_use]
    fn with_source<E>(self, source: E) -> Self
    where
        E: core::error::Error + Sync + Send + 'static;
}

impl<T> ConnectorResultExt for ConnectorResult<T> {
    fn with_context(self, context: &'static str) -> Self {
        self.map_err(|mut e| {
            e.set_context(context);
            e
        })
    }

    fn with_source<E>(self, source: E) -> Self
    where
        E: core::error::Error + Sync + Send + 'static,
    {
        self.map_err(|e| e.with_source(source))
    }
}

pub fn encode_x224_packet<T>(x224_msg: &T, buf: &mut WriteBuf) -> ConnectorResult<usize>
where
    T: Encode,
{
    let x224_msg_buf = encode_vec(x224_msg).map_err(ConnectorError::encode)?;

    let pdu = x224::X224Data {
        data: std::borrow::Cow::Owned(x224_msg_buf),
    };

    let written = encode_buf(&X224(pdu), buf).map_err(ConnectorError::encode)?;

    Ok(written)
}

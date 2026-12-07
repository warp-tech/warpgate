use std::fmt::{Display, Formatter};

use bytes::Bytes;
use russh::{ChannelId, Preferred, Pty, Sig, cipher};
use serde::{Deserialize, Serialize};
use warpgate_core::sane_terminal_size;

#[derive(Clone, Debug)]
pub struct PtyRequest {
    pub term: String,
    pub col_width: u32,
    pub row_height: u32,
    pub pix_width: u32,
    pub pix_height: u32,
    pub modes: Vec<(Pty, u32)>,
}

impl PtyRequest {
    /// Terminal dimensions as `(cols, rows)`, bounded by
    /// [`sane_terminal_size`] so a client cannot pick an allocation size.
    pub fn screen_size(&self) -> (u16, u16) {
        sane_terminal_size(
            u16::try_from(self.col_width).unwrap_or(u16::MAX),
            u16::try_from(self.row_height).unwrap_or(u16::MAX),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Hash, Eq)]
pub struct ServerChannelId(pub ChannelId);

impl Display for ServerChannelId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Debug)]
pub struct DirectTCPIPParams {
    pub host_to_connect: String,
    pub port_to_connect: u32,
    pub originator_address: String,
    pub originator_port: u32,
}

#[derive(Clone, Debug)]
pub struct ForwardedTcpIpParams {
    pub connected_address: String,
    pub connected_port: u32,
    pub originator_address: String,
    pub originator_port: u32,
}

#[derive(Clone, Debug)]
pub struct ForwardedStreamlocalParams {
    pub socket_path: String,
}

#[derive(Clone, Debug)]
pub struct X11Request {
    pub single_conection: bool,
    pub x11_auth_protocol: String,
    pub x11_auth_cookie: String,
    pub x11_screen_number: u32,
}

#[derive(Clone, Debug)]
pub enum ChannelOperation {
    OpenShell,
    OpenDirectTCPIP(DirectTCPIPParams),
    OpenDirectStreamlocal(String),
    OpenX11(String, u32),
    RequestPty(PtyRequest),
    ResizePty(PtyRequest),
    RequestShell,
    RequestEnv(String, String),
    RequestExec(String),
    RequestX11(X11Request),
    AgentForward,
    RequestSubsystem(String),
    Data(Bytes),
    ExtendedData { data: Bytes, ext: u32 },
    Close,
    Eof,
    Signal(Sig),
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum SshRecordingMetadata {
    #[serde(rename = "ssh-shell")]
    Shell { channel: usize },
    #[serde(rename = "ssh-exec")]
    Exec { channel: usize },
    #[serde(rename = "ssh-direct-tcpip")]
    DirectTcpIp { host: String, port: u16 },
    #[serde(rename = "ssh-direct-socket")]
    DirectSocket { path: String },
    #[serde(rename = "ssh-forwarded-tcpip")]
    ForwardedTcpIp { host: String, port: u16 },
    #[serde(rename = "ssh-forwarded-socket")]
    ForwardedSocket { path: String },
}

/// Post-quantum key exchanges, and only ciphers with 256-bit keys. Grover's
/// algorithm halves the strength of a cipher key, so AES-128 is left with
/// 64 bits
pub(crate) fn post_quantum_only_algorithms() -> Preferred {
    const CIPHERS: &[cipher::Name] = &[
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_256_CTR,
    ];
    Preferred {
        cipher: Preferred::POST_QUANTUM
            .cipher
            .iter()
            .filter(|name| CIPHERS.contains(name))
            .copied()
            .collect(),
        ..Preferred::POST_QUANTUM
    }
}

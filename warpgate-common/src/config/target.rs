use std::borrow::Cow;
use std::collections::HashMap;

use poem_openapi::registry::{MetaSchemaRef, Registry};
use poem_openapi::types::{IsObjectType, ParseError, ParseFromJSON, ParseResult, ToJSON, Type};
use poem_openapi::{Enum, Object, Union};
use rustls::{ClientConfig, RootCertStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use warpgate_tls::{
    RustlsSetupError, ServerVerification, TlsCryptoLevel, TlsMode, add_pem_certificates,
    configure_tls_connector,
};

use super::defaults::{
    _default_empty_string, _default_empty_vec, _default_mysql_port,
    _default_postgres_idle_timeout_str, _default_postgres_port, _default_rdp_port,
    _default_ssh_ca_mount, _default_ssh_port, _default_username, _default_vnc_port,
};
use crate::secrets::{MaybeSecretRef, SecretRef, StoredSecrets};
use crate::{
    PostQuantumPolicy, Protocol, ProviderId, Secret, SshClientKeyId, StoredSecret, TargetGroupId,
    TargetId,
};

macro_rules! openapi_object_via {
    ($domain:ty, $api:ty) => {
        impl Type for $domain {
            const IS_REQUIRED: bool = true;
            type RawValueType = Self;
            type RawElementValueType = Self;

            fn name() -> Cow<'static, str> {
                <$api>::name()
            }

            fn schema_ref() -> MetaSchemaRef {
                <$api>::schema_ref()
            }

            fn register(registry: &mut Registry) {
                <$api>::register(registry);
            }

            fn as_raw_value(&self) -> Option<&Self::RawValueType> {
                Some(self)
            }

            fn raw_element_iter<'a>(
                &'a self,
            ) -> Box<dyn Iterator<Item = &'a Self::RawElementValueType> + 'a> {
                Box::new(std::iter::once(self))
            }
        }

        impl IsObjectType for $domain {}

        impl ParseFromJSON for $domain {
            fn parse_from_json(value: Option<serde_json::Value>) -> ParseResult<Self> {
                <$api>::parse_from_json(value)
                    .map(Into::into)
                    .map_err(ParseError::propagate)
            }
        }

        impl ToJSON for $domain {
            fn to_json(&self) -> Option<serde_json::Value> {
                <$api>::from(self.clone()).to_json()
            }
        }
    };
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct KubernetesTargetCertificateAuth {
    #[schemars(with = "String")]
    pub certificate: Secret<String>,
    pub private_key: MaybeSecretRef,
}

impl Default for KubernetesTargetCertificateAuth {
    fn default() -> Self {
        Self {
            certificate: Secret::new(String::new()),
            private_key: MaybeSecretRef::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(
    from = "SerializedTargetSSHOptions",
    into = "SerializedTargetSSHOptions"
)]
pub struct TargetSSHOptions {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub crypto_level: SshCryptoLevel,
    pub auth: SSHTargetAuth,
    pub jump_host: Option<TargetId>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum SshCryptoLevel {
    /// Adds SHA-1 key exchanges and MACs, CBC ciphers, 3DES, DSA and RSA-SHA1
    #[serde(rename = "allow_legacy")]
    AllowLegacy,
    /// Current secure algorithms
    #[serde(rename = "modern")]
    #[default]
    Modern,
    /// Only post-quantum hybrid key exchanges
    #[serde(rename = "post_quantum_only")]
    PostQuantumOnly,
}

// How `TargetSSHOptions` is read and written everywhere: the admin API, stored
// rows and GitOps resource files. It carries the boolean that `crypto_level`
// superseded, so that all three keep accepting it under one rule. The boolean
// and this struct go away in v0.32.
// Not a doc comment: poem and schemars would copy one into the schemas.
#[derive(Deserialize, Serialize, Object, JsonSchema)]
#[oai(rename = "TargetSSHOptions")]
#[schemars(rename = "TargetSSHOptions")]
struct SerializedTargetSSHOptions {
    host: String,
    #[serde(default = "_default_ssh_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    port: u16,
    // `username` and `auth` are the account a connection signs in as. Stored targets keep them
    // blank: the accounts live in the target's Accounts (`target_accounts`), and a connection
    // fills them in from the account Access Control authorized. The admin API shows the
    // target's primary account here, for API clients written before accounts existed.
    #[serde(default = "_default_username")]
    username: String,
    /// Deprecated, to be removed in v0.32: use `crypto_level`. Ignored when
    /// `crypto_level` is set.
    #[serde(default)]
    #[oai(deprecated)]
    #[schemars(extend("deprecated" = true))]
    allow_insecure_algos: bool,
    // No doc comment: a description wraps the enum reference in allOf, which
    // typescript-fetch misgenerates.
    #[serde(default)]
    crypto_level: Option<SshCryptoLevel>,
    #[serde(default)]
    auth: SSHTargetAuth,
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    jump_host: Option<TargetId>,
}

impl From<SerializedTargetSSHOptions> for TargetSSHOptions {
    fn from(serialized: SerializedTargetSSHOptions) -> Self {
        let from_boolean = if serialized.allow_insecure_algos {
            SshCryptoLevel::AllowLegacy
        } else {
            SshCryptoLevel::Modern
        };
        Self {
            host: serialized.host,
            port: serialized.port,
            username: serialized.username,
            crypto_level: serialized.crypto_level.unwrap_or(from_boolean),
            auth: serialized.auth,
            jump_host: serialized.jump_host,
        }
    }
}

impl From<TargetSSHOptions> for SerializedTargetSSHOptions {
    fn from(options: TargetSSHOptions) -> Self {
        Self {
            host: options.host,
            port: options.port,
            username: options.username,
            allow_insecure_algos: options.crypto_level == SshCryptoLevel::AllowLegacy,
            crypto_level: Some(options.crypto_level),
            auth: options.auth,
            jump_host: options.jump_host,
        }
    }
}

openapi_object_via!(TargetSSHOptions, SerializedTargetSSHOptions);

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum SSHTargetAuth {
    #[serde(rename = "password")]
    Password(SshTargetPasswordAuth),
    #[serde(rename = "publickey")]
    PublicKey(SshTargetPublicKeyAuth),
    #[serde(rename = "certificate")]
    Certificate(SshTargetCertificateAuth),
    #[serde(rename = "iam_role")]
    IamRole(SshTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct SshTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct SshTargetPublicKeyAuth {
    /// Specific stored client key to authenticate with; `None` uses the keys
    /// marked default.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub key_id: Option<SshClientKeyId>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct SshTargetCertificateAuth {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    #[schemars(length(min = 1, max = 64), pattern(r"^[A-Za-z0-9._-]+$"))]
    pub backend: String,

    /// Mount of the SSH secrets engine
    #[serde(default = "_default_ssh_ca_mount")]
    #[oai(
        default = "_default_ssh_ca_mount",
        validator(min_length = 1, max_length = 255, pattern = r"^[A-Za-z0-9_-]+$")
    )]
    #[schemars(length(min = 1, max = 255), pattern(r"^[A-Za-z0-9_-]+$"))]
    pub mount: String,

    /// Signing role
    #[oai(validator(min_length = 1, max_length = 255, pattern = r"^[A-Za-z0-9_-]+$"))]
    #[schemars(length(min = 1, max = 255), pattern(r"^[A-Za-z0-9_-]+$"))]
    pub role: String,
}

impl Default for SshTargetCertificateAuth {
    fn default() -> Self {
        Self {
            backend: String::new(),
            mount: _default_ssh_ca_mount(),
            role: String::new(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct SshTargetIamRoleAuth {}

impl Default for SSHTargetAuth {
    fn default() -> Self {
        Self::PublicKey(SshTargetPublicKeyAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetHTTPOptions {
    #[serde(default = "_default_empty_string")]
    pub url: String,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub headers: HashMap<String, String>,

    #[serde(default)]
    pub external_host: Option<String>,
}

// `#[serde(default)]` sits on the container, not on each field, so that
// `Default` is the single source for both an absent `tls` block and an absent
// key inside a present one. Spelling the two separately is how `verify` came to
// mean `false` for an omitted block and `true` for an empty one. Kept as a plain
// comment: a doc comment here would surface in the OpenAPI schema.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(default)]
pub struct Tls {
    pub mode: TlsMode,
    pub verify: bool,
    pub crypto_level: TlsCryptoLevel,
    /// PEM certificates trusted in addition to the system roots when `verify`
    /// is on
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
}

// The API form of `Tls`. A request may omit `crypto_level`. The field is an `Option` and not
// `#[oai(default)]`: a default wraps the enum reference in `allOf`, which client generators mistype
#[derive(Object)]
#[oai(rename = "Tls")]
struct ApiTls {
    mode: TlsMode,
    verify: bool,
    // To be required in 0.32.
    crypto_level: Option<TlsCryptoLevel>,
    /// PEM certificates trusted in addition to the system roots when `verify`
    /// is on
    #[oai(validator(max_length = 262144))]
    ca: Option<String>,
}

impl From<ApiTls> for Tls {
    fn from(tls: ApiTls) -> Self {
        Self {
            mode: tls.mode,
            verify: tls.verify,
            crypto_level: tls.crypto_level.unwrap_or_default(),
            ca: tls.ca,
        }
    }
}

impl From<Tls> for ApiTls {
    fn from(tls: Tls) -> Self {
        Self {
            mode: tls.mode,
            verify: tls.verify,
            crypto_level: Some(tls.crypto_level),
            ca: tls.ca,
        }
    }
}

openapi_object_via!(Tls, ApiTls);

impl Default for Tls {
    fn default() -> Self {
        Self {
            mode: TlsMode::default(),
            // A target that says nothing about certificate checking is not
            // asking for it to be off.
            verify: true,
            crypto_level: TlsCryptoLevel::default(),
            ca: None,
        }
    }
}

impl Tls {
    pub fn verification(&self) -> ServerVerification<'_> {
        if self.verify {
            ServerVerification::Roots {
                extra_roots: self.ca.as_deref().map(str::as_bytes),
            }
        } else {
            ServerVerification::Skip
        }
    }

    /// Fails if `ca` is set but holds no valid certificate
    pub fn check_ca(&self) -> Result<(), RustlsSetupError> {
        match &self.ca {
            Some(pem) => add_pem_certificates(&mut RootCertStore::empty(), pem.as_bytes()),
            None => Ok(()),
        }
    }

    /// Client config for a TLS connection to the target
    pub fn client_config(&self) -> Result<ClientConfig, RustlsSetupError> {
        configure_tls_connector(self.verification(), self.crypto_level)
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum DatabaseTargetAuth {
    #[serde(rename = "password")]
    Password(DatabaseTargetPasswordAuth),
    #[serde(rename = "iam_role")]
    IamRole(DatabaseTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct DatabaseTargetPasswordAuth {
    #[serde(default)]
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct DatabaseTargetIamRoleAuth {}

impl Default for DatabaseTargetAuth {
    fn default() -> Self {
        Self::Password(DatabaseTargetPasswordAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetMySqlOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_mysql_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub auth: DatabaseTargetAuth,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub default_database_name: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum PostgresProtocolVersion {
    #[serde(rename = "3.0")]
    #[oai(rename = "3.0")]
    V3_0,
    #[default]
    #[serde(rename = "3.2")]
    #[oai(rename = "3.2")]
    V3_2,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetPostgresOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_postgres_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub auth: DatabaseTargetAuth,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default = "_default_postgres_idle_timeout_str")]
    pub idle_timeout: Option<String>,

    #[serde(default)]
    pub default_database_name: Option<String>,

    #[serde(default)]
    pub protocol_version: PostgresProtocolVersion,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetVncOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_vnc_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default)]
    pub auth: VncTargetAuth,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum VncTargetAuth {
    #[serde(rename = "none")]
    None(VncTargetNoneAuth),
    #[serde(rename = "password")]
    Password(VncTargetPasswordAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct VncTargetNoneAuth {}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct VncTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

impl Default for VncTargetAuth {
    fn default() -> Self {
        Self::None(VncTargetNoneAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Enum, Default, JsonSchema)]
pub enum RdpTargetCompression {
    #[default]
    #[serde(rename = "remotefx")]
    #[oai(rename = "remotefx")]
    RemoteFX,
    #[serde(rename = "lossless")]
    #[oai(rename = "lossless")]
    Lossless,
    /// MS-RDPEGFX
    #[serde(rename = "graphics_pipeline")]
    #[oai(rename = "graphics_pipeline")]
    GraphicsPipeline,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetRdpOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_rdp_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    // `username`, `domain` and `auth` are kept for API clients written before target accounts
    // existed: the admin API shows the target's primary account here and saves what is sent
    // into it. Stored targets keep them blank, and connections never read them: an RDP
    // connection signs in as the account Access Control authorized (`rdp_account`).
    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub domain: Option<String>,

    /// Kerberos KDC for network-level authentication: `tcp://dc:88`, `udp://dc:88`
    /// or a KDC proxy `https://` URL. When set, CredSSP negotiates Kerberos (falling
    /// back to NTLM), which accounts barred from NTLM (Protected Users) require.
    /// The target host must then be a name matching its `TERMSRV/` SPN, not an IP.
    /// A post-quantum only crypto level refuses every KDC except an `https://` proxy.
    #[serde(default)]
    #[oai(validator(max_length = 2048, pattern = r"^$|^(tcp|udp|https?)://.+"))]
    #[schemars(length(max = 2048), pattern(r"^$|^(tcp|udp|https?)://.+"))]
    pub kdc_url: Option<String>,

    #[serde(default)]
    pub auth: RdpTargetAuth,

    /// Verify the RDP server's TLS certificate against the system root store.
    /// RDP servers commonly use self-signed certificates, so this is off by default.
    #[serde(default)]
    pub verify_tls: bool,

    #[serde(default)]
    pub compression: RdpTargetCompression,

    /// Show the target's own sign-in screen instead of logging on automatically, for
    /// accounts with a stored credential. That credential still passes network-level
    /// authentication (CredSSP). Accounts signed in with a password the user types always
    /// log on automatically.
    #[serde(default)]
    pub interactive_logon: bool,

    // TLS compatibility/security profile used for the target-facing RDP connection.
    // Kept as a plain comment so OpenAPI emits a direct enum reference. A field
    // description wraps the enum in allOf, which typescript-fetch misgenerates.
    #[serde(default)]
    pub tls_security: RdpTlsSecurity,

    // `None` is `Normal`
    #[serde(default)]
    pub crypto_level: Option<TlsCryptoLevel>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum RdpTlsSecurity {
    /// ~ Windows 2016/10
    #[serde(rename = "tls_1_2")]
    #[default]
    Tls12,
    /// ~ Windows 2012/8
    #[serde(rename = "tls_1_2_with_legacy_ciphers")]
    Tls12WithLegacyCiphers,
    /// ~ Windows 2008/Vista
    #[serde(rename = "tls_1_0_unsafe")]
    Tls10Unsafe,
}

// One kind only since target accounts: the directory-account and assigned-account sign-in
// modes became account kinds (`target_accounts`), and who may use them became Access Control
// assignments. Migration m00098 moved existing targets' settings there.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum RdpTargetAuth {
    #[serde(rename = "password")]
    Password(RdpTargetPasswordAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct RdpTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

/// A password Warpgate keeps for a target account: encrypted at rest, or a reference to a
/// secret in a secret backend (Vault / OpenBao). Never returned once saved.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default)]
pub struct TargetAccountPasswordCredential {
    #[serde(default)]
    pub password: MaybeSecretRef,
}

/// A short-lived credential from the cloud provider (an AWS IAM role); nothing is stored.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default)]
pub struct TargetAccountIamRoleCredential {}

/// What Warpgate signs a target account in with, when it holds the credential itself: a
/// password (stored encrypted, or a secret reference), Warpgate's SSH client keys, a
/// certificate a secret backend signs, or a cloud role. Which ones a protocol takes:
/// [`TargetAccountCredential::supports`].
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum TargetAccountCredential {
    #[serde(rename = "password")]
    Password(TargetAccountPasswordCredential),
    #[serde(rename = "publickey")]
    PublicKey(SshTargetPublicKeyAuth),
    #[serde(rename = "certificate")]
    Certificate(SshTargetCertificateAuth),
    #[serde(rename = "iam_role")]
    IamRole(TargetAccountIamRoleCredential),
}

impl TargetAccountCredential {
    /// The credential's kind, as stored and as the audit log names it.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Password(_) => "password",
            Self::PublicKey(_) => "publickey",
            Self::Certificate(_) => "certificate",
            Self::IamRole(_) => "iam_role",
        }
    }

    /// Whether an account of a target of `protocol` can sign in with this credential.
    pub const fn supports(&self, protocol: Protocol) -> bool {
        matches!(
            (protocol, self),
            (Protocol::Rdp, Self::Password(_))
                | (Protocol::Ssh, _)
                | (
                    Protocol::MySql | Protocol::Postgres,
                    Self::Password(_) | Self::IamRole(_)
                )
        )
    }

    /// The password, for a password credential.
    pub const fn password(&self) -> Option<&MaybeSecretRef> {
        match self {
            Self::Password(credential) => Some(&credential.password),
            Self::PublicKey(_) | Self::Certificate(_) | Self::IamRole(_) => None,
        }
    }

    /// Every secret reference it uses.
    pub fn secret_references(&self) -> Vec<SecretRef> {
        self.password()
            .and_then(MaybeSecretRef::as_reference)
            .cloned()
            .into_iter()
            .collect()
    }

    /// The credential as an SSH target's authentication.
    pub fn to_ssh_auth(&self) -> SSHTargetAuth {
        match self {
            Self::Password(credential) => SSHTargetAuth::Password(SshTargetPasswordAuth {
                password: credential.password.clone(),
            }),
            Self::PublicKey(auth) => SSHTargetAuth::PublicKey(auth.clone()),
            Self::Certificate(auth) => SSHTargetAuth::Certificate(auth.clone()),
            Self::IamRole(_) => SSHTargetAuth::IamRole(SshTargetIamRoleAuth {}),
        }
    }

    /// An SSH target's authentication as an account credential.
    pub fn from_ssh_auth(auth: &SSHTargetAuth) -> Self {
        match auth {
            SSHTargetAuth::Password(auth) => Self::Password(TargetAccountPasswordCredential {
                password: auth.password.clone(),
            }),
            SSHTargetAuth::PublicKey(auth) => Self::PublicKey(auth.clone()),
            SSHTargetAuth::Certificate(auth) => Self::Certificate(auth.clone()),
            SSHTargetAuth::IamRole(_) => Self::IamRole(TargetAccountIamRoleCredential {}),
        }
    }

    /// The credential as a database target's authentication; `None` for SSH-only kinds.
    pub fn to_database_auth(&self) -> Option<DatabaseTargetAuth> {
        match self {
            Self::Password(credential) => {
                Some(DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth {
                    password: credential.password.clone(),
                }))
            }
            Self::IamRole(_) => Some(DatabaseTargetAuth::IamRole(DatabaseTargetIamRoleAuth {})),
            Self::PublicKey(_) | Self::Certificate(_) => None,
        }
    }

    /// A database target's authentication as an account credential.
    pub fn from_database_auth(auth: &DatabaseTargetAuth) -> Self {
        match auth {
            DatabaseTargetAuth::Password(auth) => Self::Password(TargetAccountPasswordCredential {
                password: auth.password.clone(),
            }),
            DatabaseTargetAuth::IamRole(_) => Self::IamRole(TargetAccountIamRoleCredential {}),
        }
    }

    /// Whether this is a password credential with no password in it: what the admin API
    /// sends back for a password it does not show.
    pub fn is_blank_password(&self) -> bool {
        match self {
            Self::Password(credential) => match &credential.password {
                MaybeSecretRef::Inline(secret) => secret.stored_value().is_empty(),
                MaybeSecretRef::Reference(_) => false,
                MaybeSecretRef::Malformed(raw) => raw.is_empty(),
            },
            Self::PublicKey(_) | Self::Certificate(_) | Self::IamRole(_) => false,
        }
    }

    /// An update's credential, with a blank password standing for the stored one: the admin
    /// API never returns a stored password, so a client that did not change it sends it back
    /// blank.
    #[must_use]
    pub fn keeping_stored_password(self, stored: Option<&Self>) -> Self {
        match (self.is_blank_password(), stored) {
            (true, Some(stored @ Self::Password(_))) => stored.clone(),
            _ => self,
        }
    }
}

impl StoredSecrets for TargetAccountCredential {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        match self {
            Self::Password(credential) => {
                let slot = &mut credential.password;
                // Only looks like a reference; it may be a plaintext password
                if let MaybeSecretRef::Malformed(raw) = slot {
                    *slot = MaybeSecretRef::Inline(std::mem::take(raw).into());
                }
                slot.inline_mut().into_iter().collect()
            }
            Self::PublicKey(_) | Self::Certificate(_) | Self::IamRole(_) => vec![],
        }
    }
}

impl Default for RdpTargetAuth {
    fn default() -> Self {
        Self::Password(RdpTargetPasswordAuth {
            password: MaybeSecretRef::default(),
        })
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetKubernetesOptions {
    #[serde(default = "_default_empty_string")]
    pub cluster_url: String,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub auth: KubernetesTargetAuth,

    // What reaches the cluster as `Impersonate-*` headers. Plain comment: a
    // field description wraps the enum in allOf, which typescript-fetch
    // misgenerates.
    #[serde(default)]
    pub impersonation: KubernetesImpersonation,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum KubernetesImpersonation {
    /// Client-supplied impersonation headers are dropped
    #[serde(rename = "off")]
    #[default]
    Off,
    /// Client-supplied impersonation headers are forwarded as-is
    #[serde(rename = "allow_all")]
    AllowAll,
    /// `Impersonate-User` is set to the Warpgate username; client-supplied
    /// impersonation headers are dropped
    #[serde(rename = "warpgate_username")]
    WarpgateUsername,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum KubernetesTargetAuth {
    #[serde(rename = "token")]
    Token(KubernetesTargetTokenAuth),
    #[serde(rename = "certificate")]
    Certificate(KubernetesTargetCertificateAuth),
    #[serde(rename = "iam_role")]
    IamRole(KubernetesTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct KubernetesTargetTokenAuth {
    pub token: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct KubernetesTargetIamRoleAuth {}

impl Default for KubernetesTargetAuth {
    fn default() -> Self {
        Self::Certificate(KubernetesTargetCertificateAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct Target {
    #[serde(default)]
    pub id: TargetId,
    pub name: String,
    pub description: String,
    #[serde(default = "_default_empty_vec")]
    pub allow_roles: Vec<String>,
    #[serde(flatten)]
    pub options: TargetOptions,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub group_id: Option<TargetGroupId>,
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub require_approval: bool,
    pub ticket_max_uses: Option<i16>,
    #[serde(default)]
    pub provider: Option<ProviderId>,
}

// The admin API's request body for creating or updating a target. GitOps
// resource files are parsed through it too, which applies the same validators.
// Not a doc comment: poem would copy one into the OpenAPI schema.
#[derive(Object)]
pub struct TargetDataRequest {
    pub name: String,
    pub description: Option<String>,
    pub options: TargetOptions,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub group_id: Option<TargetGroupId>,
    #[oai(validator(minimum(value = "1")))]
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub require_approval: bool,
    #[oai(validator(minimum(value = "1")))]
    pub ticket_max_uses: Option<i16>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[oai(discriminator_name = "kind", one_of)]
pub enum TargetOptions {
    #[serde(rename = "ssh")]
    Ssh(TargetSSHOptions),
    #[serde(rename = "http")]
    Http(TargetHTTPOptions),
    #[serde(rename = "kubernetes")]
    Kubernetes(TargetKubernetesOptions),
    #[serde(rename = "mysql")]
    MySql(TargetMySqlOptions),
    #[serde(rename = "postgres")]
    Postgres(TargetPostgresOptions),
    #[serde(rename = "vnc")]
    Vnc(TargetVncOptions),
    #[serde(rename = "rdp")]
    Rdp(TargetRdpOptions),
}

impl TargetOptions {
    pub const fn tls(&self) -> Option<&Tls> {
        match self {
            Self::Http(TargetHTTPOptions { tls, .. })
            | Self::Kubernetes(TargetKubernetesOptions { tls, .. })
            | Self::MySql(TargetMySqlOptions { tls, .. })
            | Self::Postgres(TargetPostgresOptions { tls, .. }) => Some(tls),
            Self::Ssh(_) | Self::Rdp(_) | Self::Vnc(_) => None,
        }
    }

    /// Resolve global policy overrides before using these options for a real connection.
    #[must_use]
    pub fn for_connection(mut self, policy: &PostQuantumPolicy) -> Self {
        let required = policy.targets.contains(self.protocol());
        match &mut self {
            Self::Ssh(options) => {
                if required {
                    options.crypto_level = SshCryptoLevel::PostQuantumOnly;
                }
            }
            Self::Http(TargetHTTPOptions { tls, .. })
            | Self::Kubernetes(TargetKubernetesOptions { tls, .. })
            | Self::MySql(TargetMySqlOptions { tls, .. })
            | Self::Postgres(TargetPostgresOptions { tls, .. }) => {
                if required {
                    tls.crypto_level = TlsCryptoLevel::PostQuantumOnly;
                }
                if tls.crypto_level == TlsCryptoLevel::PostQuantumOnly {
                    tls.mode = TlsMode::Required;
                }
            }
            Self::Rdp(options) => {
                if required {
                    options.crypto_level = Some(TlsCryptoLevel::PostQuantumOnly);
                }
                if options.crypto_level == Some(TlsCryptoLevel::PostQuantumOnly) {
                    options.tls_security = RdpTlsSecurity::Tls12;
                }
            }
            Self::Vnc(_) => {}
        }
        self
    }

    /// Every external secret reference among the credentials
    pub fn secret_references(&self) -> Vec<SecretRef> {
        self.clone()
            .secrets_mut()
            .into_iter()
            .filter_map(|s| s.as_reference().cloned())
            .collect()
    }

    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Ssh(_) => Protocol::Ssh,
            Self::Http(_) => Protocol::Http,
            Self::Kubernetes(_) => Protocol::Kubernetes,
            Self::MySql(_) => Protocol::MySql,
            Self::Postgres(_) => Protocol::Postgres,
            Self::Vnc(_) => Protocol::Vnc,
            Self::Rdp(_) => Protocol::Rdp,
        }
    }

    // both used for connection instructions

    pub fn external_host(&self) -> Option<&str> {
        match self {
            Self::Http(options) => options.external_host.as_deref(),
            _ => None,
        }
    }

    pub fn default_database_name(&self) -> Option<&str> {
        match self {
            Self::MySql(options) => options.default_database_name.as_deref(),
            Self::Postgres(options) => options.default_database_name.as_deref(),
            _ => None,
        }
    }
}

/// List refs to all credential slots of a target
pub trait TargetSecrets {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef>;
}

impl TargetSecrets for TargetSSHOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            SSHTargetAuth::Password(auth) => vec![&mut auth.password],
            SSHTargetAuth::PublicKey(_)
            | SSHTargetAuth::Certificate(_)
            | SSHTargetAuth::IamRole(_) => vec![],
        }
    }
}

impl TargetSecrets for TargetHTTPOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        vec![]
    }
}

impl TargetHTTPOptions {
    fn redact_credentials(&mut self) {
        // redact secrets/tokens that might be passed via headers
        self.headers.values_mut().for_each(String::clear);
        // redact auth from the URL
        let Some(mut url) = url::Url::parse(&self.url).ok().filter(url::Url::has_host) else {
            self.url.clear();
            return;
        };
        // Only a URL with credentials is rewritten. `Url` normalizes its
        // output, and the GitOps plan treats every field that redaction
        // changes as a credential.
        if !url.username().is_empty() || url.password().is_some() {
            // Infallible once the URL has a host
            let _ = url.set_username("");
            let _ = url.set_password(None);
            self.url = url.into();
        }
    }
}

impl TargetSecrets for TargetKubernetesOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            KubernetesTargetAuth::Token(auth) => vec![&mut auth.token],
            KubernetesTargetAuth::Certificate(auth) => vec![&mut auth.private_key],
            KubernetesTargetAuth::IamRole(_) => vec![],
        }
    }
}

impl TargetSecrets for DatabaseTargetAuth {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match self {
            Self::Password(auth) => vec![&mut auth.password],
            Self::IamRole(_) => vec![],
        }
    }
}

impl TargetSecrets for TargetMySqlOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        self.auth.secrets_mut()
    }
}

impl TargetSecrets for TargetPostgresOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        self.auth.secrets_mut()
    }
}

impl TargetSecrets for TargetVncOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            VncTargetAuth::Password(auth) => vec![&mut auth.password],
            VncTargetAuth::None(_) => vec![],
        }
    }
}

impl TargetSecrets for TargetRdpOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            RdpTargetAuth::Password(auth) => vec![&mut auth.password],
        }
    }
}

impl TargetSecrets for TargetOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match self {
            Self::Ssh(o) => o.secrets_mut(),
            Self::Http(o) => o.secrets_mut(),
            Self::Kubernetes(o) => o.secrets_mut(),
            Self::MySql(o) => o.secrets_mut(),
            Self::Postgres(o) => o.secrets_mut(),
            Self::Vnc(o) => o.secrets_mut(),
            Self::Rdp(o) => o.secrets_mut(),
        }
    }
}

impl StoredSecrets for TargetOptions {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        self.secrets_mut()
            .into_iter()
            .filter_map(|slot| {
                // Only looks like a reference; it may be a legacy plaintext password
                if let MaybeSecretRef::Malformed(raw) = slot {
                    *slot = MaybeSecretRef::Inline(std::mem::take(raw).into());
                }
                slot.inline_mut()
            })
            .collect()
    }

    fn redact(&mut self) {
        for secret in self.stored_secrets_mut() {
            *secret = StoredSecret::default();
        }
        if let Self::Http(options) = self {
            options.redact_credentials();
        }
    }
}

impl StoredSecrets for Target {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        self.options.stored_secrets_mut()
    }

    fn redact(&mut self) {
        self.options.redact();
    }
}

#[cfg(test)]
mod tests {

    use serde_json::json;

    use super::{
        DatabaseTargetAuth, DatabaseTargetIamRoleAuth, DatabaseTargetPasswordAuth, MaybeSecretRef,
        PostQuantumPolicy, PostgresProtocolVersion, Protocol, RdpTargetCompression, RdpTlsSecurity,
        SSHTargetAuth, SecretRef, SshCryptoLevel, SshTargetCertificateAuth, SshTargetIamRoleAuth,
        SshTargetPasswordAuth, SshTargetPublicKeyAuth, Target, TargetHTTPOptions,
        TargetKubernetesOptions, TargetMySqlOptions, TargetOptions, TargetPostgresOptions,
        TargetRdpOptions, TargetSSHOptions, Tls, TlsCryptoLevel, TlsMode,
    };
    use crate::{PostQuantumTargetProtocol, StoredSecrets};

    const REFERENCE: &str = "secret://vault-prod/secret/db#password";

    fn ssh_options(auth: SSHTargetAuth) -> TargetOptions {
        let mut options: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        options.auth = auth;
        TargetOptions::Ssh(options)
    }

    fn reference() -> MaybeSecretRef {
        SecretRef {
            backend: "vault-prod".into(),
            mount: "secret".into(),
            path: "db".into(),
            field: "password".into(),
        }
        .into()
    }

    fn db_password_auth(password: MaybeSecretRef) -> DatabaseTargetAuth {
        DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password })
    }

    #[test]
    fn password_references_are_collected() {
        let ssh = ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
            password: reference(),
        }));
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth = db_password_auth(reference());
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth = db_password_auth(reference());

        for options in [
            ssh,
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
        ] {
            let refs = options.secret_references();
            assert_eq!(refs.len(), 1);
            assert_eq!(refs[0].to_string(), REFERENCE);
        }
    }

    #[test]
    fn inline_and_non_password_credentials_are_not_references() {
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth = DatabaseTargetAuth::IamRole(DatabaseTargetIamRoleAuth::default());
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth = db_password_auth(MaybeSecretRef::default());
        let cases = [
            ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
                password: MaybeSecretRef::default(),
            })),
            ssh_options(SSHTargetAuth::PublicKey(SshTargetPublicKeyAuth::default())),
            ssh_options(SSHTargetAuth::Certificate(
                SshTargetCertificateAuth::default(),
            )),
            ssh_options(SSHTargetAuth::IamRole(SshTargetIamRoleAuth::default())),
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
            TargetOptions::Http(serde_json::from_str(r#"{"url":"http://x"}"#).unwrap()),
            TargetOptions::Kubernetes(serde_json::from_str("{}").unwrap()),
        ];
        for options in cases {
            assert!(options.secret_references().is_empty());
        }
    }

    /// A reference names where a credential lives; encrypting or blanking it
    /// would hide which backend a target uses from both the UI and the resolver.
    #[test]
    fn references_are_not_stored_secrets() {
        let mut options = ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
            password: reference(),
        }));
        let original = options.clone();

        assert!(options.stored_secrets_mut().is_empty());
        assert!(!options.reencrypt_all().unwrap());
        options.redact();
        assert_eq!(options, original);
    }

    /// These fields stopped being `Option`, and m00087 drops the explicit nulls
    /// left behind rather than translating them. Their defaults therefore have to
    /// keep producing what the old `unwrap_or` did.
    #[test]
    fn an_omitted_field_defaults_to_what_the_option_fell_back_to() {
        let ssh: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        let http: TargetHTTPOptions = serde_json::from_str(r#"{"url":"http://t"}"#).unwrap();
        let mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        let postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        let rdp: TargetRdpOptions = serde_json::from_str("{}").unwrap();

        assert_eq!(ssh.crypto_level, SshCryptoLevel::Modern);
        assert!(http.headers.is_empty());
        assert_eq!(postgres.protocol_version, PostgresProtocolVersion::V3_2);
        assert_eq!(rdp.compression, RdpTargetCompression::RemoteFX);
        assert_eq!(rdp.tls_security, RdpTlsSecurity::Tls12);
        let empty_password = DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth::default());
        assert_eq!(mysql.auth, empty_password);
        assert_eq!(postgres.auth, empty_password);
    }

    fn ssh_from(json: serde_json::Value) -> TargetSSHOptions {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn crypto_level_falls_back_to_the_boolean_it_superseded() {
        use SshCryptoLevel::{AllowLegacy, Modern, PostQuantumOnly};
        let level = |json| ssh_from(json).crypto_level;

        assert_eq!(
            level(json!({"host": "h", "allow_insecure_algos": true})),
            AllowLegacy
        );
        assert_eq!(
            level(json!({"host": "h", "allow_insecure_algos": false})),
            Modern
        );
        assert_eq!(
            level(
                json!({"host": "h", "allow_insecure_algos": true, "crypto_level": "post_quantum_only"})
            ),
            PostQuantumOnly
        );
        assert_eq!(
            level(
                json!({"host": "h", "allow_insecure_algos": false, "crypto_level": "allow_legacy"})
            ),
            AllowLegacy
        );
    }

    /// A node that predates `crypto_level` reads only the boolean, and GitOps
    /// accepts exactly the keys a parsed resource serializes back.
    #[test]
    fn serialized_options_keep_the_boolean_in_step_with_the_level() {
        for (level, name, boolean) in [
            (SshCryptoLevel::AllowLegacy, "allow_legacy", true),
            (SshCryptoLevel::Modern, "modern", false),
            (SshCryptoLevel::PostQuantumOnly, "post_quantum_only", false),
        ] {
            let mut options = ssh_from(json!({"host": "h"}));
            options.crypto_level = level;
            let stored = serde_json::to_value(options).unwrap();
            assert_eq!(stored["crypto_level"], name);
            assert_eq!(stored["allow_insecure_algos"], boolean);
        }
    }

    #[test]
    fn the_api_requires_the_boolean_and_lets_the_level_override_it() {
        use poem_openapi::types::{ParseFromJSON, ToJSON};
        let parse = |json| TargetSSHOptions::parse_from_json(Some(json));
        let auth = json!({"kind": "PublicKey"});
        let base = json!({"host": "h", "port": 22, "username": "u", "auth": auth});
        let with = |extra: serde_json::Value| {
            let mut request = base.clone();
            request
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            request
        };

        assert!(parse(base.clone()).is_err());
        assert!(parse(with(json!({"crypto_level": "PostQuantumOnly"}))).is_err());

        let legacy = parse(with(json!({"allow_insecure_algos": true}))).unwrap();
        assert_eq!(legacy.crypto_level, SshCryptoLevel::AllowLegacy);
        let response = legacy.to_json().unwrap();
        assert_eq!(response["allow_insecure_algos"], true);
        assert_eq!(response["crypto_level"], "AllowLegacy");

        let post_quantum = parse(with(
            json!({"allow_insecure_algos": false, "crypto_level": "PostQuantumOnly"}),
        ))
        .unwrap();
        assert_eq!(post_quantum.crypto_level, SshCryptoLevel::PostQuantumOnly);
        assert_eq!(
            post_quantum.to_json().unwrap()["allow_insecure_algos"],
            false
        );

        let both = with(json!({"allow_insecure_algos": true, "crypto_level": "Modern"}));
        assert_eq!(parse(both).unwrap().crypto_level, SshCryptoLevel::Modern);
    }

    #[test]
    fn tls_crypto_level_is_optional_in_api_requests() {
        use poem_openapi::types::ParseFromJSON;
        use warpgate_tls::TlsCryptoLevel;

        let parse = |json| Tls::parse_from_json(Some(json)).unwrap().crypto_level;
        assert_eq!(
            parse(json!({"mode": "Required", "verify": true})),
            TlsCryptoLevel::Normal
        );
        assert_eq!(
            parse(json!({"mode": "Required", "verify": true, "crypto_level": "PostQuantumOnly"})),
            TlsCryptoLevel::PostQuantumOnly
        );
    }

    #[test]
    fn tls_ca_survives_the_api_form() {
        use poem_openapi::types::{ParseFromJSON, ToJSON};

        let pem = "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n";
        let tls =
            Tls::parse_from_json(Some(json!({"mode": "Required", "verify": true, "ca": pem})))
                .unwrap();
        assert_eq!(tls.ca.as_deref(), Some(pem));
        assert_eq!(tls.to_json().unwrap()["ca"], pem);
    }

    fn default_options(protocol: Protocol) -> TargetOptions {
        let options = |kind: &str, body: serde_json::Value| {
            serde_json::from_value(json!({ kind: body })).unwrap()
        };
        match protocol {
            Protocol::Ssh => options("ssh", json!({"host": "h"})),
            Protocol::Http => options("http", json!({"url": "http://t"})),
            Protocol::Kubernetes => options("kubernetes", json!({"cluster_url": "https://k"})),
            Protocol::MySql => options("mysql", json!({"host": "h"})),
            Protocol::Postgres => options("postgres", json!({"host": "h"})),
            Protocol::Vnc => options("vnc", json!({"host": "h"})),
            Protocol::Rdp => options("rdp", json!({"host": "h"})),
        }
    }

    #[test]
    fn the_target_policy_tightens_exactly_the_protocols_it_can() {
        let everything = PostQuantumPolicy {
            targets: Protocol::all().collect(),
            ..Default::default()
        };
        for protocol in Protocol::all() {
            let stored = default_options(protocol);
            assert_eq!(stored.protocol(), protocol);
            assert_eq!(
                stored.clone().for_connection(&PostQuantumPolicy::default()),
                stored,
                "{protocol}"
            );
            assert_eq!(
                stored.clone().for_connection(&everything) != stored,
                PostQuantumTargetProtocol::of(protocol).is_some(),
                "{protocol}"
            );
        }
    }

    #[test]
    fn post_quantum_only_tls_cannot_be_skipped() {
        let policy = PostQuantumPolicy {
            targets: [Protocol::MySql].into_iter().collect(),
            ..Default::default()
        };
        let TargetOptions::MySql(mysql) = default_options(Protocol::MySql).for_connection(&policy)
        else {
            unreachable!()
        };
        assert_eq!(mysql.tls.crypto_level, TlsCryptoLevel::PostQuantumOnly);
        assert_eq!(mysql.tls.mode, TlsMode::Required);

        let mut own_choice: TargetHTTPOptions =
            serde_json::from_value(json!({"url": "http://t"})).unwrap();
        own_choice.tls.mode = TlsMode::Disabled;
        own_choice.tls.crypto_level = TlsCryptoLevel::PostQuantumOnly;
        let TargetOptions::Http(http) =
            TargetOptions::Http(own_choice).for_connection(&PostQuantumPolicy::default())
        else {
            unreachable!()
        };
        assert_eq!(http.tls.mode, TlsMode::Required);

        let TargetOptions::Ssh(ssh) =
            default_options(Protocol::Ssh).for_connection(&PostQuantumPolicy {
                targets: [Protocol::Ssh].into_iter().collect(),
                ..Default::default()
            })
        else {
            unreachable!()
        };
        assert_eq!(ssh.crypto_level, SshCryptoLevel::PostQuantumOnly);

        let legacy_rdp: TargetOptions = serde_json::from_value(json!({"rdp": {
            "host": "h", "tls_security": "tls_1_0_unsafe", "crypto_level": "post_quantum_only",
        }}))
        .unwrap();
        let TargetOptions::Rdp(rdp) = legacy_rdp.for_connection(&PostQuantumPolicy::default())
        else {
            unreachable!()
        };
        assert_eq!(rdp.tls_security, RdpTlsSecurity::Tls12);
    }

    /// The two ways of saying "nothing specified" — an absent `tls` block and an
    /// empty one — must both resolve to verifying.
    #[test]
    fn every_target_kind_defaults_to_verifying() {
        use serde_json::from_str;

        let http = |json: &str| from_str::<TargetHTTPOptions>(json).unwrap().tls;
        let mysql = |json: &str| from_str::<TargetMySqlOptions>(json).unwrap().tls;
        let postgres = |json: &str| from_str::<TargetPostgresOptions>(json).unwrap().tls;
        let kubernetes = |json: &str| from_str::<TargetKubernetesOptions>(json).unwrap().tls;

        for tls in [
            http(r#"{"url":"http://t"}"#),
            http(r#"{"url":"http://t","tls":{}}"#),
            mysql("{}"),
            mysql(r#"{"tls":{}}"#),
            postgres("{}"),
            postgres(r#"{"tls":{}}"#),
            kubernetes("{}"),
            kubernetes(r#"{"tls":{}}"#),
        ] {
            assert!(tls.verify);
            assert_eq!(tls, Tls::default());
        }
    }

    /// Fails when a protocol gains a credential field that `secrets_mut` does not
    /// list: every sentinel string in the serialized options must be a slot.
    #[test]
    fn every_secret_field_is_a_slot() {
        use std::str::FromStr;

        use super::{
            KubernetesTargetAuth, KubernetesTargetCertificateAuth, KubernetesTargetTokenAuth,
            MaybeSecretRef, RdpTargetAuth, RdpTargetPasswordAuth, SSHTargetAuth,
            SshTargetPasswordAuth, TargetOptions, TargetSecrets, VncTargetAuth,
            VncTargetPasswordAuth,
        };

        fn sentinels(value: &serde_json::Value) -> usize {
            match value {
                serde_json::Value::String(s) => usize::from(s == "s"),
                serde_json::Value::Object(map) => map.values().map(sentinels).sum(),
                serde_json::Value::Array(items) => items.iter().map(sentinels).sum(),
                _ => 0,
            }
        }

        let secret = || MaybeSecretRef::from_str("s").unwrap();
        let mut ssh: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        ssh.auth = SSHTargetAuth::Password(SshTargetPasswordAuth { password: secret() });
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth =
            DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password: secret() });
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth =
            DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password: secret() });
        let mut vnc: super::TargetVncOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        vnc.auth = VncTargetAuth::Password(VncTargetPasswordAuth { password: secret() });
        let mut rdp: TargetRdpOptions = serde_json::from_str("{}").unwrap();
        rdp.auth = RdpTargetAuth::Password(RdpTargetPasswordAuth { password: secret() });
        let mut k8s_token: TargetKubernetesOptions = serde_json::from_str("{}").unwrap();
        k8s_token.auth = KubernetesTargetAuth::Token(KubernetesTargetTokenAuth { token: secret() });
        let mut k8s_cert: TargetKubernetesOptions = serde_json::from_str("{}").unwrap();
        k8s_cert.auth = KubernetesTargetAuth::Certificate(KubernetesTargetCertificateAuth {
            certificate: "c".to_string().into(),
            private_key: secret(),
        });

        for mut options in [
            TargetOptions::Ssh(ssh),
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
            TargetOptions::Vnc(vnc),
            TargetOptions::Rdp(rdp),
            TargetOptions::Kubernetes(k8s_token),
            TargetOptions::Kubernetes(k8s_cert),
            TargetOptions::Http(serde_json::from_str(r#"{"url":"http://t"}"#).unwrap()),
        ] {
            let rendered = serde_json::to_value(&options).unwrap();
            assert_eq!(
                options.secrets_mut().len(),
                sentinels(&rendered),
                "{rendered}"
            );
        }
    }

    /// Session snapshots are stored redacted; everything else about the target has
    /// to survive, since the snapshot is what the session list displays.
    #[test]
    fn redaction_blanks_credentials_and_keeps_the_rest() {
        use std::str::FromStr;

        let mut mysql: TargetMySqlOptions =
            serde_json::from_str(r#"{"host":"db","username":"root"}"#).unwrap();
        mysql.auth = db_password_auth(MaybeSecretRef::from_str("hunter2").unwrap());
        let options = TargetOptions::MySql(mysql);

        let snapshot = serde_json::to_value(options.redacted()).unwrap();

        assert_eq!(snapshot["mysql"]["auth"]["password"], "");
        assert_eq!(snapshot["mysql"]["host"], "db");
        assert_eq!(snapshot["mysql"]["username"], "root");
    }

    const MALFORMED: &str = "secret://not a valid ref";

    fn malformed_options() -> TargetOptions {
        let options: TargetOptions = serde_json::from_value(serde_json::json!({
            "mysql": {"host": "db", "auth": {"kind": "password", "password": MALFORMED}}
        }))
        .unwrap();
        assert!(matches!(
            &options,
            TargetOptions::MySql(mysql)
                if mysql.auth == db_password_auth(MaybeSecretRef::Malformed(MALFORMED.into()))
        ));
        options
    }

    /// A stored string that only looks like a reference may be a legacy
    /// plaintext password.
    #[test]
    fn malformed_reference_is_redacted() {
        let snapshot = serde_json::to_value(malformed_options().redacted()).unwrap();

        assert_eq!(snapshot["mysql"]["auth"]["password"], "", "{snapshot}");
        assert_eq!(snapshot["mysql"]["host"], "db");
    }

    /// An HTTP target's upstream credentials live in its headers and in the
    /// URL's userinfo, not in a secret slot.
    #[test]
    fn redaction_blanks_http_headers_and_url_userinfo() {
        let target: Target = serde_json::from_value(serde_json::json!({
            "name": "web", "description": "", "rate_limit_bytes_per_second": null,
            "group_id": null, "ticket_max_duration_seconds": null,
            "ticket_requests_disabled": false, "ticket_require_approval": false,
            "require_approval": false, "ticket_max_uses": null,
            "http": {
                "url": "https://u:p4ss@upstream.example:8443/base?q=1",
                "headers": {"Authorization": "Bearer s3cr3t-upstream"},
            },
        }))
        .unwrap();

        for snapshot in [
            serde_json::to_value(target.redacted()).unwrap(),
            serde_json::to_value(target.options.redacted()).unwrap(),
        ] {
            let http = snapshot.get("http").unwrap();
            assert_eq!(http["url"], "https://upstream.example:8443/base?q=1");
            assert_eq!(http["headers"]["Authorization"], "", "{snapshot}");
        }
    }

    #[test]
    fn url_redaction_only_touches_userinfo() {
        for (url, redacted) in [
            ("http://upstream/a@b?c=@", "http://upstream/a@b?c=@"),
            ("HTTP://Upstream", "HTTP://Upstream"),
            ("http://a:b@c@upstream", "http://upstream/"),
            ("u:p@upstream/x", ""),
            ("", ""),
        ] {
            let mut options: TargetHTTPOptions = serde_json::from_str("{}").unwrap();
            options.url = url.into();
            let TargetOptions::Http(options) = TargetOptions::Http(options).redacted() else {
                unreachable!()
            };
            assert_eq!(options.url, redacted, "{url}");
        }
    }

    #[test]
    fn malformed_reference_is_a_stored_secret() {
        assert_eq!(malformed_options().stored_secrets_mut().len(), 1);
    }

    /// Stored options from before target accounts still read: the removed account-binding
    /// switch is ignored, not an error (m00098 also strips it).
    #[test]
    fn options_with_the_retired_assignment_switch_still_read() {
        let rdp: TargetRdpOptions =
            serde_json::from_str(r#"{"host":"h","require_account_binding":true}"#).unwrap();
        assert_eq!(rdp.host, "h");
        let ssh: TargetSSHOptions =
            serde_json::from_str(r#"{"host":"h","require_account_binding":true}"#).unwrap();
        assert_eq!(ssh.host, "h");
    }

    mod account_credentials {
        use std::str::FromStr;

        use super::super::{
            DatabaseTargetAuth, MaybeSecretRef, SSHTargetAuth, SshTargetCertificateAuth,
            SshTargetPublicKeyAuth, TargetAccountCredential, TargetAccountIamRoleCredential,
            TargetAccountPasswordCredential,
        };
        use super::{REFERENCE, reference};
        use crate::{Protocol, StoredSecrets};

        fn password(value: &str) -> TargetAccountCredential {
            TargetAccountCredential::Password(TargetAccountPasswordCredential {
                password: MaybeSecretRef::from_str(value).unwrap(),
            })
        }

        /// Stored with the same tags as the targets' own credentials.
        #[test]
        fn stored_with_lowercase_kinds() {
            let stored = serde_json::to_value(password("p")).unwrap();
            assert_eq!(stored["kind"], "password");
            let key = TargetAccountCredential::PublicKey(SshTargetPublicKeyAuth::default());
            assert_eq!(serde_json::to_value(&key).unwrap()["kind"], "publickey");
            let back: TargetAccountCredential =
                serde_json::from_value(serde_json::json!({"kind": "iam_role"})).unwrap();
            assert_eq!(
                back,
                TargetAccountCredential::IamRole(TargetAccountIamRoleCredential {})
            );
        }

        /// A password is the one slot to encrypt; a reference is not one.
        #[test]
        fn only_an_inline_password_is_a_stored_secret() {
            assert_eq!(password("p").stored_secrets_mut().len(), 1);
            let mut by_reference =
                TargetAccountCredential::Password(TargetAccountPasswordCredential {
                    password: reference(),
                });
            assert!(by_reference.stored_secrets_mut().is_empty());
            assert_eq!(by_reference.secret_references()[0].to_string(), REFERENCE);
            assert!(
                TargetAccountCredential::PublicKey(SshTargetPublicKeyAuth::default())
                    .stored_secrets_mut()
                    .is_empty()
            );
        }

        /// 13: redacted, an account keeps no readable password.
        #[test]
        fn redaction_blanks_the_password() {
            let redacted = password("hunter2").redacted();
            assert!(redacted.is_blank_password());
            assert_eq!(
                serde_json::to_value(&redacted).unwrap()["password"],
                "",
                "the password is not returned"
            );
        }

        /// A blank password in an update keeps the stored one; anything else replaces it.
        #[test]
        fn a_blank_password_keeps_the_stored_one() {
            let stored = password("old");
            assert_eq!(password("").keeping_stored_password(Some(&stored)), stored);
            assert_eq!(
                password("new").keeping_stored_password(Some(&stored)),
                password("new")
            );
            let key = TargetAccountCredential::PublicKey(SshTargetPublicKeyAuth::default());
            assert_eq!(key.clone().keeping_stored_password(Some(&stored)), key);
        }

        #[test]
        fn each_protocol_takes_its_own_kinds() {
            let certificate =
                TargetAccountCredential::Certificate(SshTargetCertificateAuth::default());
            let iam = TargetAccountCredential::IamRole(TargetAccountIamRoleCredential {});
            assert!(password("p").supports(Protocol::Rdp));
            assert!(!certificate.supports(Protocol::Rdp));
            assert!(certificate.supports(Protocol::Ssh));
            assert!(iam.supports(Protocol::Postgres));
            assert!(!certificate.supports(Protocol::MySql));
            assert!(!password("p").supports(Protocol::Http));
        }

        #[test]
        fn converts_to_and_from_protocol_auth() {
            let ssh = password("p").to_ssh_auth();
            assert!(matches!(ssh, SSHTargetAuth::Password(_)));
            assert_eq!(TargetAccountCredential::from_ssh_auth(&ssh), password("p"));
            let database = password("p").to_database_auth().unwrap();
            assert!(matches!(database, DatabaseTargetAuth::Password(_)));
            assert_eq!(
                TargetAccountCredential::from_database_auth(&database),
                password("p")
            );
            assert!(
                TargetAccountCredential::PublicKey(SshTargetPublicKeyAuth::default())
                    .to_database_auth()
                    .is_none()
            );
        }
    }
}

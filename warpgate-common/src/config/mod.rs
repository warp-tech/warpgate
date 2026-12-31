mod defaults;
mod specific_target;
mod sso;
mod target;
mod warnings;

use std::ops::Deref;
use std::path::PathBuf;
use std::time::Duration;

use defaults::{
    _default_audit_retention, _default_cookie_max_age, _default_database_url, _default_false,
    _default_http_listen, _default_kubernetes_listen, _default_mysql_advertised_version,
    _default_mysql_listen, _default_postgres_listen, _default_rdp_listen, _default_recordings_path,
    _default_retention, _default_session_max_age, _default_socks_listen, _default_ssh_listen,
    _default_vnc_listen,
};
use poem::http::uri::Authority;
use poem_openapi::{Object, Union};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use specific_target::*;
pub use sso::*;
pub use target::*;
use uuid::Uuid;
pub use warnings::{clear_config_warnings, emit_config_warning, emit_runtime_warning, warnings};
use warpgate_tls::IntoTlsCertificateRelativePaths;

use crate::auth::CredentialKind;
use crate::helpers::hash::hash_password;
use crate::helpers::ipnet::WarpgateIpNet;
use crate::helpers::otp::OtpSecretKey;
use crate::{GlobalParams, ListenEndpoint, ProviderId, RoleId, Secret, UserId};

#[derive(Debug, Clone, PartialEq, Eq, Union)]
#[oai(discriminator_name = "kind", one_of)]
pub enum UserAuthCredential {
    Password(UserPasswordCredential),
    PublicKey(UserPublicKeyCredential),
    Certificate(UserCertificateCredential),
    Totp(UserTotpCredential),
    Sso(UserSsoCredential),
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserPasswordCredential {
    pub hash: Secret<String>,
}

impl UserPasswordCredential {
    pub fn from_password(password: &Secret<String>) -> Self {
        Self {
            hash: Secret::new(hash_password(password.expose_secret())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserPublicKeyCredential {
    pub key: Secret<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserCertificateCredential {
    pub certificate_pem: Secret<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserTotpCredential {
    pub key: OtpSecretKey,
}
#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserSsoCredential {
    pub provider_id: Uuid,
    /// A value of `bootstrap_claim` that identifies the user before the first login
    pub bootstrap_value: Option<String>,
    /// The claim that `bootstrap_value` is a value of
    pub bootstrap_claim: Option<String>,
    /// The IdP's `sub` claim. `None` until the first login
    pub subject: Option<String>,
}

impl UserAuthCredential {
    pub const fn kind(&self) -> CredentialKind {
        match self {
            Self::Password(_) => CredentialKind::Password,
            Self::PublicKey(_) => CredentialKind::PublicKey,
            Self::Certificate(_) => CredentialKind::Certificate,
            Self::Totp(_) => CredentialKind::Totp,
            Self::Sso(_) => CredentialKind::Sso,
        }
    }
}

/// Coerce [] to None
#[allow(clippy::ref_option)] // serde's skip_serializing_if signature
fn credential_entry_is_unset(entry: &Option<Vec<Vec<CredentialKind>>>) -> bool {
    entry.as_ref().is_none_or(Vec::is_empty)
}

fn deserialize_credential_policy_entry<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<Vec<CredentialKind>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Entry {
        Multi(Vec<Vec<CredentialKind>>),
        Single(Vec<CredentialKind>),
    }

    let opt: Option<Entry> = Option::deserialize(deserializer)?;
    Ok(opt.and_then(|entry| match entry {
        Entry::Multi(m) => {
            let filtered: Vec<Vec<CredentialKind>> =
                m.into_iter().filter(|p| !p.is_empty()).collect();
            if filtered.is_empty() {
                None
            } else {
                Some(filtered)
            }
        }
        Entry::Single(s) => {
            if s.is_empty() {
                None
            } else {
                Some(vec![s])
            }
        }
    }))
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct UserRequireCredentialsPolicy {
    #[serde(
        default,
        skip_serializing_if = "credential_entry_is_unset",
        deserialize_with = "deserialize_credential_policy_entry"
    )]
    pub http: Option<Vec<Vec<CredentialKind>>>,
    #[serde(
        default,
        skip_serializing_if = "credential_entry_is_unset",
        deserialize_with = "deserialize_credential_policy_entry"
    )]
    pub kubernetes: Option<Vec<Vec<CredentialKind>>>,
    #[serde(
        default,
        skip_serializing_if = "credential_entry_is_unset",
        deserialize_with = "deserialize_credential_policy_entry"
    )]
    pub ssh: Option<Vec<Vec<CredentialKind>>>,
    #[serde(
        default,
        skip_serializing_if = "credential_entry_is_unset",
        deserialize_with = "deserialize_credential_policy_entry"
    )]
    pub mysql: Option<Vec<Vec<CredentialKind>>>,
    #[serde(
        default,
        skip_serializing_if = "credential_entry_is_unset",
        deserialize_with = "deserialize_credential_policy_entry"
    )]
    pub postgres: Option<Vec<Vec<CredentialKind>>>,
    #[serde(
        default,
        skip_serializing_if = "credential_entry_is_unset",
        deserialize_with = "deserialize_credential_policy_entry"
    )]
    pub vnc: Option<Vec<Vec<CredentialKind>>>,
    #[serde(
        default,
        skip_serializing_if = "credential_entry_is_unset",
        deserialize_with = "deserialize_credential_policy_entry"
    )]
    pub rdp: Option<Vec<Vec<CredentialKind>>>,
    #[serde(
        default,
        skip_serializing_if = "credential_entry_is_unset",
        deserialize_with = "deserialize_credential_policy_entry"
    )]
    pub socks: Option<Vec<Vec<CredentialKind>>>,
}

impl UserRequireCredentialsPolicy {
    #[must_use]
    pub fn upgrade_to_otp(&self, with_existing_credentials: &[UserAuthCredential]) -> Self {
        let mut copy = self.clone();

        let add_totp_to_paths = |paths: &mut Vec<Vec<CredentialKind>>| {
            for path in paths.iter_mut() {
                if !path.contains(&CredentialKind::Totp) {
                    path.push(CredentialKind::Totp);
                }
            }
        };

        if let Some(policy) = &mut copy.http
            && !policy.is_empty()
        {
            add_totp_to_paths(policy);
        } else {
            // Upgrade to OTP only if there is a password credential
            let mut kinds = vec![];
            if with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::Password)
            {
                kinds.push(CredentialKind::Password);
            }
            if !kinds.is_empty() {
                kinds.push(CredentialKind::Totp);
                copy.http = Some(vec![kinds]);
            }
        }

        if let Some(policy) = &mut copy.ssh
            && !policy.is_empty()
        {
            add_totp_to_paths(policy);
        } else {
            // Upgrade to OTP only if there is a password or public key credential
            let has_password = with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::Password);
            let has_pubkey = with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::PublicKey);
            let mut kinds = vec![];
            if has_password {
                kinds.push(CredentialKind::Password);
            } else if has_pubkey {
                kinds.push(CredentialKind::PublicKey);
            }
            if !kinds.is_empty() {
                kinds.push(CredentialKind::Totp);
                copy.ssh = Some(vec![kinds]);
            }
        }
        copy
    }
}

#[derive(Debug, Clone, Object)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub description: String,
    pub credential_policy: Option<UserRequireCredentialsPolicy>,
    pub rate_limit_bytes_per_second: Option<i64>,
    pub ldap_server_id: Option<Uuid>,
    pub allowed_ip_ranges: Option<Vec<WarpgateIpNet>>,
}

#[derive(Debug, Clone, Object)]
pub struct UserDetails {
    pub inner: User,
    pub credentials: Vec<UserAuthCredential>,
    pub roles: Vec<String>,
}

impl Deref for UserDetails {
    type Target = User;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Object)]
pub struct Role {
    pub id: RoleId,
    pub name: String,
    pub description: String,
    pub is_default: bool,
    pub provider: Option<ProviderId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct AdminRole {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub builtin: bool,

    pub targets_create: bool,
    pub targets_edit: bool,
    pub targets_delete: bool,

    pub users_create: bool,
    pub users_edit: bool,
    pub users_delete: bool,

    pub access_roles_create: bool,
    pub access_roles_edit: bool,
    pub access_roles_delete: bool,
    pub access_roles_assign: bool,

    pub sessions_view: bool,
    pub sessions_terminate: bool,
    pub approve_sessions: bool,

    pub recordings_view: bool,

    pub tickets_create: bool,
    pub tickets_delete: bool,

    pub config_edit: bool,

    pub admin_roles_manage: bool,

    pub ticket_requests_manage: bool,

    pub gitops_manage: bool,

    pub ssh_keys_create: bool,
    pub ssh_keys_edit: bool,
    pub ssh_keys_delete: bool,

    pub sso_providers_manage: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema, strum::EnumIter)]
#[serde(rename_all = "snake_case")]
pub enum AdminPermission {
    TargetsCreate,
    TargetsEdit,
    TargetsDelete,
    UsersCreate,
    UsersEdit,
    UsersDelete,
    AccessRolesCreate,
    AccessRolesEdit,
    AccessRolesDelete,
    AccessRolesAssign,
    SessionsView,
    SessionsTerminate,
    ApproveSessions,
    RecordingsView,
    TicketsCreate,
    TicketsDelete,
    ConfigEdit,
    AdminRolesManage,
    TicketRequestsManage,
    GitopsManage,
    SshKeysCreate,
    SshKeysEdit,
    SshKeysDelete,
    SsoProvidersManage,
}

impl AdminRole {
    pub const fn has_permission(&self, perm: AdminPermission) -> bool {
        match perm {
            AdminPermission::TargetsCreate => self.targets_create,
            AdminPermission::TargetsEdit => self.targets_edit,
            AdminPermission::TargetsDelete => self.targets_delete,
            AdminPermission::UsersCreate => self.users_create,
            AdminPermission::UsersEdit => self.users_edit,
            AdminPermission::UsersDelete => self.users_delete,
            AdminPermission::AccessRolesCreate => self.access_roles_create,
            AdminPermission::AccessRolesEdit => self.access_roles_edit,
            AdminPermission::AccessRolesDelete => self.access_roles_delete,
            AdminPermission::AccessRolesAssign => self.access_roles_assign,
            AdminPermission::SessionsView => self.sessions_view,
            AdminPermission::SessionsTerminate => self.sessions_terminate,
            AdminPermission::ApproveSessions => self.approve_sessions,
            AdminPermission::RecordingsView => self.recordings_view,
            AdminPermission::TicketsCreate => self.tickets_create,
            AdminPermission::TicketsDelete => self.tickets_delete,
            AdminPermission::ConfigEdit => self.config_edit,
            AdminPermission::AdminRolesManage => self.admin_roles_manage,
            AdminPermission::TicketRequestsManage => self.ticket_requests_manage,
            AdminPermission::GitopsManage => self.gitops_manage,
            AdminPermission::SshKeysCreate => self.ssh_keys_create,
            AdminPermission::SshKeysEdit => self.ssh_keys_edit,
            AdminPermission::SshKeysDelete => self.ssh_keys_delete,
            AdminPermission::SsoProvidersManage => self.sso_providers_manage,
        }
    }
}

use strum::IntoEnumIterator;

impl AdminPermission {
    /// The bit this permission occupies in an [`AdminPermissionSet`].
    const fn bit(self) -> u32 {
        1 << self as u32
    }
}

/// The set of admin permissions a principal holds, folded from their assigned roles once so
/// every consumer — the endpoint gate, the "is this an admin?" checks, and the UI
/// serialization — reads one value instead of re-deriving the model three different ways.
///
/// An administrator is a principal holding at least one permission: a role that grants nothing
/// confers no admin standing (there is no such thing as a permissionless admin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminPermissionSet(u32);

impl AdminPermissionSet {
    /// No permissions — the principal is not an administrator.
    #[must_use]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Every permission, e.g. for an admin token.
    #[must_use]
    pub fn all() -> Self {
        Self(AdminPermission::iter().fold(0, |bits, perm| bits | perm.bit()))
    }

    /// The union of the permissions granted by `roles`.
    #[must_use]
    pub fn from_roles(roles: impl IntoIterator<Item = AdminRole>) -> Self {
        let mut bits = 0;
        for role in roles {
            for perm in AdminPermission::iter() {
                if role.has_permission(perm) {
                    bits |= perm.bit();
                }
            }
        }
        Self(bits)
    }

    #[must_use]
    pub const fn contains(self, perm: AdminPermission) -> bool {
        self.0 & perm.bit() != 0
    }

    /// Every permission in `other` is also in `self`.
    #[must_use]
    pub const fn is_superset_of(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// Holding any permission at all makes the principal an administrator.
    #[must_use]
    pub const fn is_admin(self) -> bool {
        self.0 != 0
    }
}

#[cfg(test)]
mod admin_permission_set_tests {
    use uuid::Uuid;

    use super::{AdminPermission, AdminPermissionSet, AdminRole};

    fn empty_role() -> AdminRole {
        AdminRole {
            id: Uuid::nil(),
            name: String::new(),
            description: String::new(),
            builtin: false,
            targets_create: false,
            targets_edit: false,
            targets_delete: false,
            users_create: false,
            users_edit: false,
            users_delete: false,
            access_roles_create: false,
            access_roles_edit: false,
            access_roles_delete: false,
            access_roles_assign: false,
            sessions_view: false,
            sessions_terminate: false,
            approve_sessions: false,
            recordings_view: false,
            tickets_create: false,
            tickets_delete: false,
            config_edit: false,
            admin_roles_manage: false,
            ticket_requests_manage: false,
            gitops_manage: false,
            ssh_keys_create: false,
            ssh_keys_edit: false,
            ssh_keys_delete: false,
            sso_providers_manage: false,
        }
    }

    #[test]
    fn empty_is_not_admin() {
        let set = AdminPermissionSet::from_roles([]);
        assert_eq!(set, AdminPermissionSet::none());
        assert!(!set.is_admin());
        assert!(!set.contains(AdminPermission::ConfigEdit));
    }

    #[test]
    fn unions_roles_and_reports_admin() {
        let mut a = empty_role();
        a.targets_create = true;
        let mut b = empty_role();
        b.config_edit = true;
        let set = AdminPermissionSet::from_roles([a, b]);
        assert!(set.is_admin());
        assert!(set.contains(AdminPermission::TargetsCreate));
        assert!(set.contains(AdminPermission::ConfigEdit));
        assert!(!set.contains(AdminPermission::UsersDelete));
    }

    #[test]
    fn superset_requires_every_permission() {
        let mut narrow = empty_role();
        narrow.users_edit = true;
        let mut broad = narrow.clone();
        broad.config_edit = true;
        let narrow = AdminPermissionSet::from_roles([narrow]);
        let broad = AdminPermissionSet::from_roles([broad]);
        assert!(broad.is_superset_of(narrow));
        assert!(!narrow.is_superset_of(broad));
        assert!(narrow.is_superset_of(narrow));
        assert!(narrow.is_superset_of(AdminPermissionSet::none()));
    }

    #[test]
    fn role_granting_nothing_is_not_admin() {
        let set = AdminPermissionSet::from_roles([empty_role()]);
        assert!(!set.is_admin());
        assert_eq!(set, AdminPermissionSet::none());
    }
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq, Copy, JsonSchema, clap::ValueEnum,
)]
pub enum SshHostKeyVerificationMode {
    #[serde(rename = "prompt")]
    #[default]
    Prompt,
    #[serde(rename = "auto_accept")]
    AutoAccept,
    #[serde(rename = "auto_reject")]
    AutoReject,
    #[serde(rename = "ignore")]
    Ignore,
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq, JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SshConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_ssh_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// Legacy directory for the SSH host keys (`host-ed25519`, `host-rsa`).
    /// If set, key files are re-imported into the database, after which the option can be removed from the config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<String>,

    /// Only seeds the `ssh_host_key_verification` parameter when the database
    /// row is first created; the admin UI owns the setting afterwards.
    #[serde(default)]
    pub host_key_verification: Option<SshHostKeyVerificationMode>,

    /// Deprecated: the `ssh_inactivity_timeout_seconds` parameter replaces
    /// it. Only seeds the parameter during the upgrade that adds it.
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>", extend("deprecated" = true))]
    pub inactivity_timeout: Option<Duration>,

    /// Deprecated: the `ssh_keepalive_interval_seconds` parameter replaces
    /// it. Only seeds the parameter during the upgrade that adds it.
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>", extend("deprecated" = true))]
    pub keepalive_interval: Option<Duration>,

    /// Deprecated: the `ssh_target_handshake_timeout_seconds` parameter
    /// replaces it. Only seeds the parameter during the upgrade that adds it.
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>", extend("deprecated" = true))]
    pub target_handshake_timeout: Option<Duration>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_ssh_listen(),
            proxy_protocol: false,
            keys: None,
            host_key_verification: <_>::default(),
            external_port: None,
            external_host: None,
            inactivity_timeout: None,
            keepalive_interval: None,
            target_handshake_timeout: None,
        }
    }
}

impl SshConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }

    pub fn keys_path(&self, params: &GlobalParams) -> PathBuf {
        params
            .paths_relative_to()
            .join(self.keys.as_deref().unwrap_or("./data/keys"))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SniCertificateConfig {
    pub certificate: String,
    pub key: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct HttpConfig {
    #[serde(default = "_default_http_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    /// Other cluster nodes connect directly and are exempt
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    #[serde(default)]
    pub trust_x_forwarded_headers: bool,

    #[serde(default = "_default_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,

    #[serde(default = "_default_cookie_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub cookie_max_age: Duration,

    #[serde(default)]
    pub sni_certificates: Vec<SniCertificateConfig>,

    /// API endpoints allowed when using token auth. Each item is a "<METHOD> <path>".
    /// `<METHOD>` may be `*`. In `<path>`, `*` matches one segment and `**` any number.
    #[serde(default)]
    pub user_api_token_allowed_endpoints: Option<Vec<String>>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: _default_http_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            trust_x_forwarded_headers: false,
            session_max_age: _default_session_max_age(),
            cookie_max_age: _default_cookie_max_age(),
            sni_certificates: vec![],
            user_api_token_allowed_endpoints: None,
        }
    }
}

impl HttpConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

impl IntoTlsCertificateRelativePaths for HttpConfig {
    fn certificate_path(&self) -> PathBuf {
        self.certificate.as_str().into()
    }

    fn key_path(&self) -> PathBuf {
        self.key.as_str().into()
    }
}

impl IntoTlsCertificateRelativePaths for SniCertificateConfig {
    fn certificate_path(&self) -> PathBuf {
        self.certificate.as_str().into()
    }

    fn key_path(&self) -> PathBuf {
        self.key.as_str().into()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct MySqlConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_mysql_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// The server version advertised to clients during the handshake.
    /// We can't auto-match the target's version since the target is only known
    /// after the handshake, but clients use it to pick a protocol dialect.
    #[serde(default = "_default_mysql_advertised_version")]
    pub advertised_version: String,
}

impl Default for MySqlConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_mysql_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            advertised_version: _default_mysql_advertised_version(),
        }
    }
}

impl MySqlConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct KubernetesConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_kubernetes_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    #[serde(default = "_default_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,
}

impl Default for KubernetesConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_kubernetes_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            session_max_age: _default_session_max_age(),
        }
    }
}

impl KubernetesConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct PostgresConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_postgres_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_postgres_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
        }
    }
}

impl PostgresConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct VncConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_vnc_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// Enable Apple-DH (ARD / type 30) auth. It does not support TLS unlike VeNCrypt
    #[serde(default = "_default_false")]
    pub enable_ard_auth: bool,
}

impl Default for VncConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_vnc_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            enable_ard_auth: false,
        }
    }
}

impl VncConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SocksConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_socks_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// Required to listen on anything except a loopback address
    #[serde(default = "_default_false")]
    pub allow_cleartext: bool,
}

impl Default for SocksConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_socks_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            allow_cleartext: false,
        }
    }
}

impl SocksConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub const fn available(&self) -> bool {
        self.enable && (self.allow_cleartext || self.listen.address().ip().is_loopback())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct RdpConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_rdp_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,
}

impl Default for RdpConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_rdp_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
        }
    }
}

impl RdpConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct RecordingsConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_recordings_path")]
    pub path: String,
}

impl Default for RecordingsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            path: _default_recordings_path(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct LogConfig {
    #[serde(default = "_default_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub retention: Duration,

    #[serde(default = "_default_audit_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub audit_retention: Duration,

    #[serde(default)]
    pub send_to: Option<String>,

    #[serde(default)]
    pub format: LogFormat,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            retention: _default_retention(),
            audit_retention: _default_audit_retention(),
            send_to: None,
            format: LogFormat::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct WarpgateConfigStore {
    /// Imported into the database once on upgrade and ignored afterwards
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sso_providers: Vec<SsoProviderConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recordings: Option<RecordingsConfig>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// For SQLite, `sqlite:<directory>`: the database is
    /// `<directory>/db.sqlite3`, relative to the config file's directory.
    /// As in any URL, write `%`, `?` and `#` in the path as `%25`, `%3F` and
    /// `%23`.
    #[serde(default = "_default_database_url")]
    #[schemars(with = "String")]
    pub database_url: Secret<String>,

    #[serde(default)]
    pub ssh: SshConfig,

    #[serde(default)]
    pub http: HttpConfig,

    #[serde(default)]
    pub kubernetes: KubernetesConfig,

    #[serde(default)]
    pub mysql: MySqlConfig,

    #[serde(default)]
    pub postgres: PostgresConfig,

    #[serde(default)]
    pub vnc: VncConfig,

    #[serde(default)]
    pub rdp: RdpConfig,

    #[serde(default)]
    pub socks: SocksConfig,

    #[serde(default)]
    pub log: LogConfig,
}

impl Default for WarpgateConfigStore {
    fn default() -> Self {
        Self {
            sso_providers: vec![],
            recordings: <_>::default(),
            external_host: None,
            database_url: _default_database_url(),
            ssh: <_>::default(),
            http: <_>::default(),
            kubernetes: <_>::default(),
            mysql: <_>::default(),
            postgres: <_>::default(),
            vnc: <_>::default(),
            socks: <_>::default(),
            rdp: <_>::default(),
            log: <_>::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WarpgateConfig {
    pub store: WarpgateConfigStore,
}

/// Ignores anything that does not look like a bare hostname or at least a
/// legacy host:port.
fn bare_host_name(value: &str) -> Option<String> {
    Some(value.parse::<Authority>().ok()?.host().to_owned())
}

impl WarpgateConfig {
    pub fn external_host_name(&self) -> Option<String> {
        bare_host_name(self.store.external_host.as_deref()?)
    }

    /// The host where /@warpgate API access is allowed, here either the HTTP external host or the global external host
    pub fn control_plane_host(&self) -> Option<String> {
        let external_host = self.external_host_name()?;
        Some(
            self.store
                .http
                .external_host
                .as_deref()
                .and_then(bare_host_name)
                .unwrap_or(external_host),
        )
    }

    pub fn validate(&self) {
        let socks = &self.store.socks;
        if socks.enable && !socks.available() {
            emit_config_warning(format!(
                "The SOCKS listener is off: SOCKS is not encrypted, and `socks.listen` is set to the non-loopback address `{}`. Set `socks.allow_cleartext: true` to listen there.",
                socks.listen.address()
            ));
        }

        let Some(ext) = self.store.external_host.as_deref() else {
            return;
        };
        let tip = "`external_host` takes a bare hostname - set the external port via the `http.external_port` instead.";
        match self.external_host_name() {
            None => emit_config_warning(format!(
                "Your `external_host` config option is set to `{ext}`, which is not a hostname and will be ignored. {tip}"
            )),
            Some(host) if host != ext => emit_config_warning(format!(
                "Your `external_host` config option is set to `{ext}` - only `{host}` will be used. {tip}"
            )),
            Some(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CredentialKind, Secret, UserAuthCredential, UserPasswordCredential,
        UserPublicKeyCredential, UserRequireCredentialsPolicy, WarpgateConfig, WarpgateConfigStore,
    };

    #[test]
    fn socks_needs_allow_cleartext_off_loopback() {
        let listens = |socks: serde_json::Value| {
            let store: WarpgateConfigStore =
                serde_json::from_value(serde_json::json!({ "socks": socks })).unwrap();
            store.socks.available()
        };
        let json = |text: &str| serde_json::from_str(text).unwrap();
        assert!(!listens(json("{}")));
        assert!(listens(json(r#"{"enable": true}"#)));
        assert!(listens(json(r#"{"enable": true, "listen": "[::1]:1080"}"#)));
        assert!(!listens(json(
            r#"{"enable": true, "listen": "0.0.0.0:1080"}"#
        )));
        assert!(listens(json(
            r#"{"enable": true, "listen": "0.0.0.0:1080", "allow_cleartext": true}"#
        )));
        assert!(!listens(json(
            r#"{"enable": false, "listen": "0.0.0.0:1080", "allow_cleartext": true}"#
        )));
    }

    #[test]
    fn default_config_store_omits_recordings() {
        let config = serde_json::to_value(WarpgateConfigStore::default()).unwrap();
        let config = config.as_object().unwrap();

        assert!(!config.contains_key("recordings"));
    }

    #[test]
    fn user_require_credentials_policy_serde_backwards_compatible() {
        use super::UserRequireCredentialsPolicy;
        use crate::auth::CredentialKind;

        // Legacy 1D array format
        let legacy_json = r#"{"ssh": ["password", "otp"]}"#;
        let policy: UserRequireCredentialsPolicy = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(
            policy.ssh,
            Some(vec![vec![CredentialKind::Password, CredentialKind::Totp]])
        );

        // New 2D array format
        let multi_json = r#"{"ssh": [["web"], ["password", "otp"], ["publickey"]]}"#;
        let policy: UserRequireCredentialsPolicy = serde_json::from_str(multi_json).unwrap();
        assert_eq!(
            policy.ssh,
            Some(vec![
                vec![CredentialKind::WebUserApproval],
                vec![CredentialKind::Password, CredentialKind::Totp],
                vec![CredentialKind::PublicKey],
            ])
        );

        // Empty array coerces to None
        let empty_json = r#"{"ssh": []}"#;
        let policy: UserRequireCredentialsPolicy = serde_json::from_str(empty_json).unwrap();
        assert_eq!(policy.ssh, None);

        // Roundtrip serialization
        let serialized = serde_json::to_string(&policy).unwrap();
        assert_eq!(serialized, "{}");
    }

    #[test]
    fn external_host_name_keeps_only_a_hostname() {
        let name = |ext: &str| {
            WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: Some(ext.to_owned()),
                    ..Default::default()
                },
            }
            .external_host_name()
        };

        assert_eq!(
            name("warp.example.com").as_deref(),
            Some("warp.example.com")
        );
        assert_eq!(
            name("warp.example.com:8888").as_deref(),
            Some("warp.example.com")
        );
        assert_eq!(name("https://warp.example.com:8888"), None);
        assert_eq!(name("warp.example.com/gateway"), None);
    }

    #[test]
    fn control_plane_host_needs_external_host() {
        let host = |ext: Option<&str>, http_ext: Option<&str>| {
            WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: ext.map(ToOwned::to_owned),
                    http: super::HttpConfig {
                        external_host: http_ext.map(ToOwned::to_owned),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            }
            .control_plane_host()
        };

        assert_eq!(host(None, None), None);
        assert_eq!(host(None, Some("portal.example.com")), None);
        assert_eq!(
            host(Some("example.com"), None).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host(Some("example.com"), Some("portal.example.com:8443")).as_deref(),
            Some("portal.example.com")
        );
    }

    #[test]
    fn upgrade_to_otp_preserves_ssh_pubkey_and_avoids_duplicate_totp() {
        let pubkey_cred = UserAuthCredential::PublicKey(UserPublicKeyCredential {
            key: Secret::new("ssh-ed25519 AAAA".into()),
        });
        let pubkey_only = [pubkey_cred.clone()];
        let upgraded = UserRequireCredentialsPolicy::default().upgrade_to_otp(&pubkey_only);
        assert_eq!(upgraded.http, None);
        assert_eq!(
            upgraded.ssh,
            Some(vec![vec![CredentialKind::PublicKey, CredentialKind::Totp]])
        );

        let password_and_pubkey = [
            UserAuthCredential::Password(UserPasswordCredential {
                hash: Secret::new("hash".into()),
            }),
            pubkey_cred,
        ];
        let upgraded_both =
            UserRequireCredentialsPolicy::default().upgrade_to_otp(&password_and_pubkey);
        assert_eq!(
            upgraded_both.http,
            Some(vec![vec![CredentialKind::Password, CredentialKind::Totp]])
        );
        assert_eq!(
            upgraded_both.ssh,
            Some(vec![vec![CredentialKind::Password, CredentialKind::Totp]])
        );

        let already_upgraded = upgraded_both.upgrade_to_otp(&password_and_pubkey);
        assert_eq!(
            already_upgraded.http,
            Some(vec![vec![CredentialKind::Password, CredentialKind::Totp]])
        );
        assert_eq!(
            already_upgraded.ssh,
            Some(vec![vec![CredentialKind::Password, CredentialKind::Totp]])
        );

        let empty_vecs = UserRequireCredentialsPolicy {
            http: Some(vec![]),
            ssh: Some(vec![]),
            ..Default::default()
        }
        .upgrade_to_otp(&pubkey_only);
        assert_eq!(empty_vecs.http, Some(vec![]));
        assert_eq!(
            empty_vecs.ssh,
            Some(vec![vec![CredentialKind::PublicKey, CredentialKind::Totp]])
        );
    }
}

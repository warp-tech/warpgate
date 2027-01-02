use std::collections::HashMap;

use data_encoding::HEXLOWER;
use data_url::DataUrl;
use poem_openapi::{Enum, Object, Union};
use sea_orm::entity::prelude::*;
use sea_orm::{FromJsonQueryResult, QuerySelect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_aws::S3StorageConfig;
use warpgate_azure::AzureBlobConfig;
use warpgate_common::auth::CredentialKind;
use warpgate_common::{
    MaybeSecretRef, PasswordPolicy, PostQuantumPolicy, PostQuantumService, Protocol, ProtocolSet,
    ServiceSet, SshHostKeyKind, StoredSecret, StoredSecrets, UserAuthCredential,
    UserRequireCredentialsPolicy,
};

#[derive(Debug, PartialEq, Eq, Serialize, Clone, Copy, Enum, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(32))")]
pub enum TargetClickAction {
    #[sea_orm(string_value = "Connect")]
    Connect,
    #[sea_orm(string_value = "ShowInstructions")]
    ShowInstructions,
}

/// How the portal decides whether targets open in a new browser tab.
#[derive(Debug, PartialEq, Eq, Serialize, Clone, Copy, Enum, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(32))")]
pub enum OpenTargetsInNewTabMode {
    /// Use a new tab by default, but allow each browser to override it.
    #[sea_orm(string_value = "DefaultOn")]
    DefaultOn,
    /// Use the current tab by default, but allow each browser to override it.
    #[sea_orm(string_value = "DefaultOff")]
    DefaultOff,
    /// Always use a new tab and don't allow browser overrides.
    #[sea_orm(string_value = "ForcedOn")]
    ForcedOn,
    /// Always use the current tab and don't allow browser overrides.
    #[sea_orm(string_value = "ForcedOff")]
    ForcedOff,
}

/// How the password login form is presented on the gateway login page.
#[derive(Debug, PartialEq, Eq, Serialize, Clone, Copy, Enum, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(32))")]
pub enum PasswordLoginMode {
    /// Password form shown alongside other methods.
    #[sea_orm(string_value = "Enabled")]
    Enabled,
    /// Password form hidden behind a "Password login" link.
    #[sea_orm(string_value = "Minimized")]
    Minimized,
    /// Password login not offered and rejected by the server.
    #[sea_orm(string_value = "Disabled")]
    Disabled,
}

#[derive(
    Debug, Default, PartialEq, Eq, Serialize, Clone, Copy, Enum, EnumIter, DeriveActiveEnum,
)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(32))")]
pub enum MfaEnforcement {
    #[default]
    #[sea_orm(string_value = "Off")]
    Off,
    /// Web users without TOTP get enrolled, other protocols do not require it
    #[sea_orm(string_value = "Enroll")]
    Enroll,
    /// Above + all protocols require MFA
    #[sea_orm(string_value = "Require")]
    Require,
}

/// What to do when a target's SSH host key isn't in the known hosts list.
#[derive(
    Debug, Default, PartialEq, Eq, Serialize, Clone, Copy, Enum, EnumIter, DeriveActiveEnum,
)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(32))")]
pub enum SshHostKeyVerificationMode {
    /// Ask the user to trust the key, then remember it.
    #[default]
    #[sea_orm(string_value = "Prompt")]
    Prompt,
    /// Trust and remember the key without asking.
    #[sea_orm(string_value = "AutoAccept")]
    AutoAccept,
    /// Refuse to connect to hosts with unknown keys.
    #[sea_orm(string_value = "AutoReject")]
    AutoReject,
    /// Don't check or remember host keys at all - no protection against MITM,
    /// but tolerates hosts that rotate their keys.
    #[sea_orm(string_value = "Ignore")]
    Ignore,
}

impl From<warpgate_common::SshHostKeyVerificationMode> for SshHostKeyVerificationMode {
    fn from(mode: warpgate_common::SshHostKeyVerificationMode) -> Self {
        use warpgate_common::SshHostKeyVerificationMode as C;
        match mode {
            C::Prompt => Self::Prompt,
            C::AutoAccept => Self::AutoAccept,
            C::AutoReject => Self::AutoReject,
            C::Ignore => Self::Ignore,
        }
    }
}

/// Whether the instance reports anonymous usage analytics, and at which
/// payload level. `Undecided` triggers the one-time opt-in prompt in the admin
/// UI; the instance never reports until the choice is made.
#[derive(Debug, PartialEq, Eq, Serialize, Clone, Copy, Enum, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(32))")]
pub enum AnalyticsConsent {
    /// No choice made yet — prompt the admin and report nothing.
    #[sea_orm(string_value = "Undecided")]
    Undecided,
    /// Analytics disabled.
    #[sea_orm(string_value = "Off")]
    Off,
    /// Analytics enabled.
    #[sea_orm(string_value = "On")]
    On,
}

/// Where session recordings are stored, and everything that backend needs.
/// Serves as both the stored (serde) and admin-API (poem-openapi)
/// representation, so only valid field combinations can exist (e.g. no S3
/// settings while on disk).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum RecordingsStorageConfig {
    Disk(RecordingsDiskConfig),
    S3(S3StorageConfig),
    Azure(AzureBlobConfig),
}

impl StoredSecrets for RecordingsStorageConfig {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        match self {
            Self::Disk(_) => vec![],
            Self::S3(s3) => s3.credentials.stored_secret_mut().into_iter().collect(),
            Self::Azure(azure) => azure.credentials.stored_secret_mut().into_iter().collect(),
        }
    }
}

impl RecordingsStorageConfig {
    #[must_use]
    pub fn for_connection(mut self, policy: &PostQuantumPolicy) -> Self {
        // force recordings through warpgate if any related PQ policy is active
        // since we can't guarantee PQ via presigned URLs
        let restricted = policy.clients.contains(Protocol::Http)
            || policy
                .services
                .contains(PostQuantumService::RecordingStorage);
        match &mut self {
            Self::Disk(_) => {}
            Self::S3(s3) => s3.serve_through_warpgate |= restricted,
            Self::Azure(azure) => azure.serve_through_warpgate |= restricted,
        }
        self
    }
}

impl Default for RecordingsStorageConfig {
    fn default() -> Self {
        Self::Disk(RecordingsDiskConfig {
            path: "./data/recordings".into(),
        })
    }
}

/// The config-file settings that have since moved into the database,
/// published by the process before migrations run so that the migrations can
/// copy them over.
#[derive(Default)]
pub struct ConfigMigrationValues {
    pub recordings_enable: bool,
    pub recordings_path: String,
    pub ssh_host_key_verification: Option<SshHostKeyVerificationMode>,
    pub ssh_inactivity_timeout: Option<std::time::Duration>,
    pub ssh_keepalive_interval: Option<std::time::Duration>,
    pub ssh_target_handshake_timeout: Option<std::time::Duration>,
    pub sso_providers: Vec<warpgate_common::SsoProviderConfig>,
}

impl ConfigMigrationValues {
    pub fn from_config(config: &warpgate_common::WarpgateConfig) -> Self {
        let recordings = config.store.recordings.clone().unwrap_or_default();
        Self {
            recordings_enable: recordings.enable,
            recordings_path: recordings.path,
            ssh_host_key_verification: config.store.ssh.host_key_verification.map(Into::into),
            ssh_inactivity_timeout: config.store.ssh.inactivity_timeout,
            ssh_keepalive_interval: config.store.ssh.keepalive_interval,
            ssh_target_handshake_timeout: config.store.ssh.target_handshake_timeout,
            sso_providers: config.store.sso_providers.clone(),
        }
    }
}

static CONFIG_MIGRATION_VALUES: std::sync::OnceLock<ConfigMigrationValues> =
    std::sync::OnceLock::new();

pub fn set_config_migration_values(values: ConfigMigrationValues) {
    let _ = CONFIG_MIGRATION_VALUES.set(values);
}

pub fn get_config_migration_values() -> &'static ConfigMigrationValues {
    #[allow(clippy::expect_used, reason = "must be set before migrations run")]
    CONFIG_MIGRATION_VALUES
        .get()
        .expect("recordings migration values must be set before migrations run")
}

/// The API rejects values below one second
fn duration_from_seconds(seconds: i32) -> std::time::Duration {
    std::time::Duration::from_secs(seconds.max(1).unsigned_abs().into())
}

pub struct LogoImage {
    pub content_type: String,
    pub bytes: Vec<u8>,
}

impl LogoImage {
    pub fn from_data_url(data_url: &str) -> Option<Self> {
        let url = DataUrl::process(data_url).ok()?;
        if url.mime_type().type_ != "image" {
            return None;
        }
        let (bytes, _fragment) = url.decode_to_vec().ok()?;
        Some(Self {
            content_type: url.mime_type().to_string(),
            bytes,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct RecordingsDiskConfig {
    pub path: String,
}

/// Where the GitOps provider reads resource files from. Serves as both the
/// stored and the admin-API representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union, FromJsonQueryResult)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum GitopsSource {
    Directory(GitopsDirectorySource),
    Git(GitopsGitSource),
}

/// A directory on the node, such as a mounted ConfigMap or git-sync volume.
/// In a cluster every node must see the same files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct GitopsDirectorySource {
    #[oai(validator(min_length = 1, max_length = 4096))]
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct GitopsGitSource {
    /// `https://` URL without credentials; `file://` is for tests
    #[oai(validator(max_length = 2048, pattern = r"^(https|file)://[^@/]*(/.*)?$"))]
    pub url: String,
    /// Branch, tag, full ref name or commit
    #[oai(validator(min_length = 1, max_length = 255))]
    pub reference: String,
    /// Optional. Without it, a password or token is sent as user `git`. With
    /// neither, the connection is anonymous.
    #[oai(validator(min_length = 1, max_length = 255))]
    pub username: Option<String>,
    /// Password or access token, inline or a `secret://` reference. The admin
    /// API returns an inline value empty, and an empty one on update keeps the
    /// stored value while the URL stays the same
    #[serde(default)]
    #[oai(default)]
    pub password: MaybeSecretRef,
    /// Directory inside the repository that holds the files; the root if unset.
    /// Relative, and no segment starts with a dot, so it can't leave the checkout.
    #[oai(validator(max_length = 4096, pattern = r"^[^/\\.][^/\\]*(/[^/\\.][^/\\]*)*$"))]
    pub path: Option<String>,
}

impl GitopsSource {
    /// The source as shown in history and logs: never carries credentials
    pub fn describe(&self) -> String {
        match self {
            Self::Directory(dir) => dir.path.clone(),
            Self::Git(git) => match &git.path {
                Some(path) => format!("{}@{} ({path})", git.url, git.reference),
                None => format!("{}@{}", git.url, git.reference),
            },
        }
    }
}

impl StoredSecrets for GitopsSource {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        match self {
            Self::Directory(_) => vec![],
            Self::Git(git) => git.password.stored_secrets_mut(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "parameters")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub allow_own_credential_management: bool,
    pub rate_limit_bytes_per_second: Option<i64>,
    #[sea_orm(column_type = "Text")]
    pub ca_certificate_pem: String,
    #[sea_orm(column_type = "Text")]
    pub ca_private_key_pem: String,
    pub ssh_client_auth_publickey: bool,
    pub ssh_client_auth_password: bool,
    pub ssh_client_auth_keyboard_interactive: bool,
    pub ssh_host_key_verification: SshHostKeyVerificationMode,
    pub ssh_post_quantum_host_key_enabled: bool,
    pub desktop_password_prompt_enabled: bool,
    pub password_login_mode: PasswordLoginMode,
    pub mfa_enforcement: MfaEnforcement,
    pub mfa_policy_exempt_sso_users: bool,
    pub ticket_self_service_enabled: bool,
    pub ticket_auto_approve_existing_access: bool,
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_max_uses: Option<i16>,
    pub ticket_require_description: bool,
    pub ticket_request_show_all_targets: bool,
    pub target_click_action: TargetClickAction,
    pub open_targets_in_new_tab: OpenTargetsInNewTabMode,
    pub show_session_menu: bool,
    pub password_policy_min_length: i32,
    pub password_policy_require_uppercase: bool,
    pub password_policy_require_lowercase: bool,
    pub password_policy_require_digits: bool,
    pub password_policy_require_special: bool,
    pub max_api_token_duration_seconds: Option<i64>,
    pub record_scp: bool,
    /// Whether keystrokes are kept in desktop session recordings.
    pub record_desktop_keyboard_input: bool,
    /// Frame rate limit for desktop session recordings (1-30)
    pub desktop_recording_frame_rate: i16,
    pub tutorial_dismissed: bool,
    pub login_protection_enabled: bool,
    pub login_protection_retention_seconds: i32,
    pub lp_ip_max_attempts: i32,
    pub lp_ip_time_window_seconds: i32,
    pub lp_ip_base_block_duration_seconds: i32,
    pub lp_ip_block_duration_multiplier: f64,
    pub lp_ip_max_block_duration_seconds: i32,
    pub lp_ip_cooldown_reset_seconds: i32,
    pub lp_user_max_attempts: i32,
    pub lp_user_time_window_seconds: i32,
    pub lp_user_auto_unlock: bool,
    pub lp_user_lockout_duration_seconds: i32,
    pub lp_user_exempt_admins: bool,
    /// Per listener, on each node
    pub lp_preauth_max_connections: i32,
    pub lp_preauth_max_connections_per_source: i32,
    pub lp_preauth_timeout_seconds: i32,
    pub ssh_inactivity_timeout_seconds: i32,
    /// `None` sends no keepalives
    pub ssh_keepalive_interval_seconds: Option<i32>,
    /// `None` waits for the target indefinitely
    pub ssh_target_handshake_timeout_seconds: Option<i32>,
    #[sea_orm(column_type = "Text")]
    pub banner: String,
    pub web_clients_enabled: bool,
    #[sea_orm(column_type = "Json")]
    pub post_quantum_only_clients: ProtocolSet,
    #[sea_orm(column_type = "Json")]
    pub post_quantum_only_targets: ProtocolSet,
    #[sea_orm(column_type = "Json")]
    pub post_quantum_only_services: ServiceSet,
    pub analytics_consent: AnalyticsConsent,
    pub analytics_normal: bool,
    pub analytics_instance_id: String,
    pub instance_created_at: OffsetDateTime,
    pub web_auth_max_age_seconds: Option<i64>,
    pub web_approval_grace_period_seconds: Option<i64>,
    /// How long a session held for administrator approval waits before being
    /// auto-rejected. Unset (or zero) falls back to the AuthState timeout
    pub admin_approval_timeout_seconds: Option<i64>,
    /// How long an administrator's approval is remembered for a later
    /// identical connection. Unset (or zero) disables remembering.
    pub admin_approval_grace_period_seconds: Option<i64>,
    pub recordings_enable: bool,
    /// Serialized [`RecordingsStorageConfig`].
    #[sea_orm(column_type = "Text")]
    pub recordings_storage: String,
    /// Serialized [`UserRequireCredentialsPolicy`]
    #[sea_orm(column_type = "Text")]
    pub default_credential_policy: String,

    #[sea_orm(column_type = "Text", nullable)]
    pub encryption_key_fp: Option<String>,
    /// Fingerprint of the previous key while a rotation is going on
    #[sea_orm(column_type = "Text", nullable)]
    pub retiring_key_fp: Option<String>,
    #[sea_orm(column_type = "Text")]
    pub ssh_host_key_ed25519: StoredSecret,
    #[sea_orm(column_type = "Text")]
    pub ssh_host_key_rsa: StoredSecret,
    #[sea_orm(column_type = "Text")]
    pub ssh_host_key_mldsa44_ed25519: StoredSecret,
    #[sea_orm(column_type = "Text")]
    pub logo: Option<String>, // data URI
    /// Where the GitOps provider syncs from; `None` turns syncing off
    #[sea_orm(column_type = "Json", nullable)]
    pub gitops_source: Option<GitopsSource>,
    /// How often the source is synced; `None` syncs only on request and,
    /// with `gitops_sync_on_startup`, at startup
    pub gitops_sync_interval_seconds: Option<i64>,
    /// Whether the source is synced when Warpgate starts
    pub gitops_sync_on_startup: bool,
    /// Authenticates push webhooks from the repository host
    #[sea_orm(column_type = "Text", nullable)]
    pub gitops_webhook_secret: Option<StoredSecret>,
    /// Whether a sync deletes managed resources that are gone from the source
    pub gitops_prune: bool,
}

impl Column {
    pub const fn ssh_host_key(kind: SshHostKeyKind) -> Self {
        match kind {
            SshHostKeyKind::Ed25519 => Self::SshHostKeyEd25519,
            SshHostKeyKind::Rsa => Self::SshHostKeyRsa,
            SshHostKeyKind::MlDsa44Ed25519 => Self::SshHostKeyMldsa44Ed25519,
        }
    }
}

impl Model {
    pub fn post_quantum_policy(&self) -> PostQuantumPolicy {
        PostQuantumPolicy {
            clients: self.post_quantum_only_clients.clone(),
            targets: self.post_quantum_only_targets.clone(),
            services: self.post_quantum_only_services.clone(),
        }
    }

    pub const fn ssh_host_key(&self, kind: SshHostKeyKind) -> &StoredSecret {
        match kind {
            SshHostKeyKind::Ed25519 => &self.ssh_host_key_ed25519,
            SshHostKeyKind::Rsa => &self.ssh_host_key_rsa,
            SshHostKeyKind::MlDsa44Ed25519 => &self.ssh_host_key_mldsa44_ed25519,
        }
    }

    /// The parsed storage config. Errors (rather than falling back) if the stored
    /// value can't be deserialized, so a corrupt config surfaces instead of
    /// silently reverting to disk.
    pub fn recordings_storage_config(&self) -> Result<RecordingsStorageConfig, serde_json::Error> {
        serde_json::from_str(&self.recordings_storage)
    }

    /// The login banner shown to connecting clients, or `None` when it's blank.
    pub fn ssh_inactivity_timeout(&self) -> std::time::Duration {
        duration_from_seconds(self.ssh_inactivity_timeout_seconds)
    }

    pub fn ssh_keepalive_interval(&self) -> Option<std::time::Duration> {
        self.ssh_keepalive_interval_seconds
            .map(duration_from_seconds)
    }

    pub fn ssh_target_handshake_timeout(&self) -> Option<std::time::Duration> {
        self.ssh_target_handshake_timeout_seconds
            .map(duration_from_seconds)
    }

    pub fn banner_text(&self) -> Option<&str> {
        Some(self.banner.trim()).filter(|text| !text.is_empty())
    }

    /// Content hash of the stored logo, `None` when unset. Keys the logo URL, so
    /// a changed logo gets a URL no browser has cached yet.
    pub fn logo_etag(&self) -> Option<String> {
        self.logo_data_url()
            .map(|data_url| HEXLOWER.encode(&Sha256::digest(data_url.as_bytes())))
    }

    fn logo_data_url(&self) -> Option<&str> {
        self.logo.as_deref().filter(|data_url| !data_url.is_empty())
    }

    /// The stored logo decoded from its data URL. `None` when unset or (after a
    /// warning) when the stored value isn't an image data URL.
    pub fn logo_image(&self) -> Option<LogoImage> {
        let image = LogoImage::from_data_url(self.logo_data_url()?);
        if image.is_none() {
            tracing::warn!("the stored logo is not an image data URL, ignoring it");
        }
        image
    }
}

impl ActiveModelBehavior for ActiveModel {}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl Model {
    pub const fn mfa_enforcement_for_login(&self, via_sso: bool) -> MfaEnforcement {
        if self.mfa_policy_exempt_sso_users && via_sso {
            MfaEnforcement::Off
        } else {
            self.mfa_enforcement
        }
    }

    pub const fn mfa_required_factor(
        &self,
        protocol: Protocol,
        via_sso: bool,
        has_totp: bool,
    ) -> Option<CredentialKind> {
        match (self.mfa_enforcement_for_login(via_sso), protocol) {
            (MfaEnforcement::Off, _) => None,
            (_, Protocol::Http) => {
                if has_totp {
                    Some(CredentialKind::Totp)
                } else {
                    // users without TOTP can still log in and will get enrolled
                    None
                }
            }
            (MfaEnforcement::Enroll, _) => None,
            // Protocols that can prompt for an OTP
            (MfaEnforcement::Require, Protocol::Ssh | Protocol::Rdp | Protocol::Vnc) => {
                Some(if has_totp {
                    CredentialKind::Totp
                } else {
                    CredentialKind::WebUserApproval
                })
            }
            // Protocols that can't prompt for an OTP
            (
                MfaEnforcement::Require,
                Protocol::MySql | Protocol::Postgres | Protocol::Kubernetes | Protocol::Socks,
            ) => Some(CredentialKind::WebUserApproval),
        }
    }

    pub fn mfa_required_factors(
        &self,
        credentials: &[UserAuthCredential],
        via_sso: bool,
    ) -> HashMap<Protocol, CredentialKind> {
        let has_totp = credentials
            .iter()
            .any(|c| c.kind() == CredentialKind::Totp);
        Protocol::all()
            .filter_map(|protocol| {
                self.mfa_required_factor(protocol, via_sso, has_totp)
                    .map(|factor| (protocol, factor))
            })
            .collect()
    }

    pub fn password_policy(&self) -> PasswordPolicy {
        PasswordPolicy {
            min_length: self.password_policy_min_length.max(0) as u32,
            require_uppercase: self.password_policy_require_uppercase,
            require_lowercase: self.password_policy_require_lowercase,
            require_digits: self.password_policy_require_digits,
            require_special: self.password_policy_require_special,
        }
    }

    pub fn default_credential_policy(&self) -> serde_json::Result<UserRequireCredentialsPolicy> {
        serde_json::from_str(&self.default_credential_policy)
    }
}

impl Entity {
    /// The single parameters row. Migration m00027 creates it and the later
    /// migrations fill it in, so it exists on every migrated database.
    pub async fn get(db: &DatabaseConnection) -> Result<Model, DbErr> {
        Self::find().one(db).await?.ok_or_else(missing_row)
    }

    /// Reads only the policy columns, for frequent readers. The full row
    /// includes the logo and the host keys
    pub async fn post_quantum_policy(db: &DatabaseConnection) -> Result<PostQuantumPolicy, DbErr> {
        let (clients, targets, services) = Self::find()
            .select_only()
            .column(Column::PostQuantumOnlyClients)
            .column(Column::PostQuantumOnlyTargets)
            .column(Column::PostQuantumOnlyServices)
            .into_tuple()
            .one(db)
            .await?
            .ok_or_else(missing_row)?;
        Ok(PostQuantumPolicy {
            clients,
            targets,
            services,
        })
    }
}

fn missing_row() -> DbErr {
    DbErr::RecordNotFound("the parameters row is missing; run the database migrations".into())
}

#[cfg(test)]
mod tests {
    use warpgate_common::{Secret, UserSsoCredential, UserTotpCredential};

    use super::*;

    fn totp_credential() -> UserAuthCredential {
        UserAuthCredential::Totp(UserTotpCredential {
            key: Secret::new(vec![]),
        })
    }

    fn sso_credential() -> UserAuthCredential {
        UserAuthCredential::Sso(UserSsoCredential {
            provider_id: uuid::Uuid::nil(),
            bootstrap_value: Some("user@example.com".into()),
            bootstrap_claim: Some("email".into()),
            subject: None,
        })
    }

    #[test]
    fn either_switch_streams_recordings_through_warpgate() {
        let s3 = || {
            RecordingsStorageConfig::S3(S3StorageConfig {
                bucket: "recordings".into(),
                region: "eu-west-1".into(),
                endpoint: None,
                path_style: false,
                prefix: String::new(),
                credentials: warpgate_aws::S3Credentials::Auto(warpgate_aws::AutoCredentials {}),
                scratch_path: None,
                serve_through_warpgate: false,
            })
        };
        let streams = |policy: PostQuantumPolicy| match s3().for_connection(&policy) {
            RecordingsStorageConfig::S3(s3) => s3.serve_through_warpgate,
            _ => unreachable!(),
        };

        assert!(!streams(PostQuantumPolicy::default()));
        assert!(streams(PostQuantumPolicy {
            clients: [Protocol::Http].into_iter().collect(),
            ..Default::default()
        }));
        assert!(streams(PostQuantumPolicy {
            services: [PostQuantumService::RecordingStorage].into_iter().collect(),
            ..Default::default()
        }));
        assert!(!streams(PostQuantumPolicy {
            clients: [Protocol::Ssh].into_iter().collect(),
            ..Default::default()
        }));
    }

    fn parameters(mode: MfaEnforcement, exempt_sso: bool) -> Model {
        Model {
            mfa_enforcement: mode,
            mfa_policy_exempt_sso_users: exempt_sso,
            ..parameters_defaults()
        }
    }

    fn parameters_defaults() -> Model {
        Model {
            id: Uuid::nil(),
            allow_own_credential_management: true,
            rate_limit_bytes_per_second: None,
            ca_certificate_pem: "".into(),
            ca_private_key_pem: "".into(),
            ssh_client_auth_publickey: true,
            ssh_client_auth_password: true,
            ssh_client_auth_keyboard_interactive: true,
            ssh_host_key_verification: SshHostKeyVerificationMode::Prompt,
            ssh_post_quantum_host_key_enabled: true,
            desktop_password_prompt_enabled: false,
            password_login_mode: PasswordLoginMode::Enabled,
            mfa_enforcement: MfaEnforcement::Off,
            mfa_policy_exempt_sso_users: false,
            ticket_self_service_enabled: false,
            ticket_auto_approve_existing_access: true,
            ticket_max_duration_seconds: None,
            ticket_max_uses: None,
            ticket_require_description: false,
            ticket_request_show_all_targets: false,
            target_click_action: TargetClickAction::Connect,
            open_targets_in_new_tab: OpenTargetsInNewTabMode::DefaultOn,
            show_session_menu: true,
            password_policy_min_length: 0,
            password_policy_require_uppercase: false,
            password_policy_require_lowercase: false,
            password_policy_require_digits: false,
            password_policy_require_special: false,
            max_api_token_duration_seconds: None,
            record_scp: true,
            record_desktop_keyboard_input: true,
            desktop_recording_frame_rate: 30,
            admin_approval_timeout_seconds: None,
            admin_approval_grace_period_seconds: None,
            tutorial_dismissed: false,
            login_protection_enabled: false,
            login_protection_retention_seconds: 0,
            lp_ip_max_attempts: 0,
            lp_ip_time_window_seconds: 0,
            lp_ip_base_block_duration_seconds: 0,
            lp_ip_block_duration_multiplier: 0.0,
            lp_ip_max_block_duration_seconds: 0,
            lp_ip_cooldown_reset_seconds: 0,
            lp_user_max_attempts: 0,
            lp_user_time_window_seconds: 0,
            lp_user_auto_unlock: false,
            lp_user_lockout_duration_seconds: 0,
            lp_user_exempt_admins: false,
            lp_preauth_max_connections: 0,
            lp_preauth_max_connections_per_source: 0,
            lp_preauth_timeout_seconds: 0,
            ssh_inactivity_timeout_seconds: 300,
            ssh_keepalive_interval_seconds: None,
            ssh_target_handshake_timeout_seconds: Some(30),
            banner: "".into(),
            web_clients_enabled: true,
            post_quantum_only_clients: ProtocolSet::default(),
            post_quantum_only_targets: ProtocolSet::default(),
            post_quantum_only_services: ServiceSet::default(),
            analytics_consent: AnalyticsConsent::Undecided,
            analytics_normal: false,
            analytics_instance_id: "".into(),
            instance_created_at: OffsetDateTime::UNIX_EPOCH,
            web_auth_max_age_seconds: None,
            web_approval_grace_period_seconds: None,
            recordings_enable: false,
            recordings_storage: "".into(),
            default_credential_policy: "{}".into(),
            encryption_key_fp: None,
            retiring_key_fp: None,
            ssh_host_key_ed25519: StoredSecret::default(),
            ssh_host_key_rsa: StoredSecret::default(),
            ssh_host_key_mldsa44_ed25519: StoredSecret::default(),
            logo: None,
            gitops_source: None,
            gitops_sync_interval_seconds: None,
            gitops_sync_on_startup: true,
            gitops_webhook_secret: None,
            gitops_prune: false,
        }
    }

    #[test]
    fn mfa_required_factors_off_is_empty() {
        let params = parameters(MfaEnforcement::Off, false);
        assert!(params.mfa_required_factors(&[totp_credential()], false).is_empty());
    }

    #[test]
    fn mfa_required_factors_exempts_only_sso_logins() {
        let credentials = [sso_credential(), totp_credential()];

        let params = parameters(MfaEnforcement::Require, true);
        assert!(params.mfa_required_factors(&credentials, true).is_empty());
        assert!(!params.mfa_required_factors(&credentials, false).is_empty());

        let params = parameters(MfaEnforcement::Require, false);
        assert!(!params.mfa_required_factors(&credentials, true).is_empty());
    }

    #[test]
    fn mfa_required_factors_enroll_only_binds_http_for_enrolled_users() {
        let params = parameters(MfaEnforcement::Enroll, false);

        // Unenrolled users must be able to log in to reach the setup flow
        assert!(params.mfa_required_factors(&[], false).is_empty());

        let factors = params.mfa_required_factors(&[totp_credential()], false);
        assert_eq!(factors.len(), 1);
        assert_eq!(factors.get(&Protocol::Http), Some(&CredentialKind::Totp));
    }

    #[test]
    fn mfa_required_factors_require_covers_all_protocols() {
        let params = parameters(MfaEnforcement::Require, false);

        let factors = params.mfa_required_factors(&[totp_credential()], false);
        for protocol in Protocol::all() {
            assert!(factors.contains_key(&protocol), "{protocol}");
        }
        assert_eq!(factors.get(&Protocol::Http), Some(&CredentialKind::Totp));
        assert_eq!(factors.get(&Protocol::Ssh), Some(&CredentialKind::Totp));
        assert_eq!(factors.get(&Protocol::Rdp), Some(&CredentialKind::Totp));
        assert_eq!(factors.get(&Protocol::Vnc), Some(&CredentialKind::Totp));
        for protocol in [
            Protocol::MySql,
            Protocol::Postgres,
            Protocol::Kubernetes,
            Protocol::Socks,
        ] {
            assert_eq!(
                factors.get(&protocol),
                Some(&CredentialKind::WebUserApproval)
            );
        }

        // No OTP: HTTP lets the user in to enroll; every other protocol
        // requires a factor, with web approval standing in for the missing OTP
        let factors = params.mfa_required_factors(&[], false);
        assert_eq!(factors.get(&Protocol::Http), None);
        for protocol in Protocol::all().filter(|p| *p != Protocol::Http) {
            assert_eq!(
                factors.get(&protocol),
                Some(&CredentialKind::WebUserApproval),
                "{protocol}"
            );
        }
    }

    #[test]
    fn logo_round_trips_through_data_url() {
        let mut params = parameters_defaults();
        assert_eq!(params.logo_etag(), None);
        assert!(params.logo_image().is_none());

        params.logo = Some("data:image/png;base64,iVBORw0KGgo=".into());
        let image = params.logo_image().unwrap();
        assert_eq!(image.content_type, "image/png");
        assert_eq!(image.bytes, b"\x89PNG\r\n\x1a\n");
        let etag = params.logo_etag().unwrap();

        params.logo = Some("data:image/gif;base64,R0lGODlh".into());
        assert_ne!(params.logo_etag().unwrap(), etag);

        // Browsers tolerate missing padding and non-zero trailing bits.
        for lenient in [
            "data:image/png;base64,iVBORw0KGgo",
            "data:image/png;base64,iVBORw0KGgp=",
        ] {
            params.logo = Some(lenient.into());
            assert_eq!(params.logo_image().unwrap().bytes, b"\x89PNG\r\n\x1a\n");
        }

        for invalid in [
            "not a data url",
            "data:text/html;base64,PHNjcmlwdC8+",
            "data:image/png;base64,iVBORw0KGgoAB",
        ] {
            params.logo = Some(invalid.into());
            assert!(params.logo_image().is_none(), "{invalid}");
        }
    }

    #[test]
    fn s3_config_without_scratch_path_still_loads() {
        let config: RecordingsStorageConfig = serde_json::from_value(serde_json::json!({
            "kind": "S3",
            "bucket": "b",
            "region": "us-east-1",
            "endpoint": null,
            "path_style": false,
            "prefix": "",
            "credentials": {"mode": "Auto"},
        }))
        .unwrap();
        let RecordingsStorageConfig::S3(s3) = config else {
            panic!("expected S3");
        };
        assert_eq!(s3.scratch_path, None);
    }
}

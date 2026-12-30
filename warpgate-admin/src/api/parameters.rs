use poem::Request;
use poem_openapi::param::Query;
use poem_openapi::payload::Json;
use poem_openapi::types::{ParseError, ParseFromJSON, ParseResult};
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::ActiveValue::NotSet;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, EntityTrait, IdenStatic, IntoActiveModel, Iterable, Set,
};
use serde::Serialize;
use serde_json::Value;
use warpgate_aws::S3Storage;
use warpgate_azure::AzureBlobStorage;
use warpgate_common::{
    AdminPermission, PasswordPolicy, PostQuantumPolicy, PostQuantumService,
    PostQuantumTargetProtocol, Protocol, StoredSecret, StoredSecrets, UserRequireCredentialsPolicy,
    WarpgateError,
};
use warpgate_common_http::{TlsConnectionInfo, tls_connection_info};
use warpgate_core::resources::audit::{self, Audited, ComparableValues, RowKind, Subject};
use warpgate_db_entities::Parameters;
use warpgate_db_entities::Parameters::{GitopsSource, RecordingsStorageConfig};

use super::AdminContext;
use super::limited_json::LimitedJson;

pub struct Api;

fn would_lock_out_itself(
    current: &PostQuantumPolicy,
    requested_clients: Option<&[Protocol]>,
    connection: Option<&TlsConnectionInfo>,
) -> bool {
    let newly_required = requested_clients
        .is_some_and(|protocols| protocols.contains(&Protocol::Http))
        && !current.clients.contains(Protocol::Http);
    newly_required && !connection.is_some_and(|connection| connection.post_quantum)
}

/// correctly deserialize Option<Option<>> (x?: T|null)
#[allow(clippy::option_option)]
fn parse_nullable<T: ParseFromJSON>(value: Option<Value>) -> ParseResult<Option<Option<T>>> {
    Ok(match value {
        None => None,
        Some(Value::Null) => Some(None),
        Some(value) => Some(Some(
            T::parse_from_json(Some(value)).map_err(ParseError::propagate)?,
        )),
    })
}

/// Every field not cleared here is part of the secret's destination, so
/// changing a newly added field requires the secret until it is cleared here
fn secret_destination(config: &RecordingsStorageConfig) -> RecordingsStorageConfig {
    let mut config = config.redacted();
    match &mut config {
        RecordingsStorageConfig::Disk(_) => {}
        RecordingsStorageConfig::S3(s3) => {
            s3.prefix.clear();
            s3.scratch_path = None;
            s3.serve_through_warpgate = false;
        }
        RecordingsStorageConfig::Azure(azure) => {
            azure.prefix.clear();
            azure.scratch_path = None;
            azure.serve_through_warpgate = false;
        }
    }
    config
}

/// An empty incoming secret keeps the one already stored (the UI never sees it,
/// so it round-trips the redacted value unless the admin types a new one).
/// A changed destination requires the secret. Otherwise a caller could send
/// the stored one to their own endpoint
fn merge_secret(
    mut incoming: RecordingsStorageConfig,
    current: &RecordingsStorageConfig,
) -> Result<RecordingsStorageConfig, WarpgateError> {
    if !incoming
        .stored_secrets_mut()
        .iter()
        .any(|secret| secret.is_blank())
    {
        return Ok(incoming);
    }
    if secret_destination(&incoming) != secret_destination(current) {
        return Err(WarpgateError::InvalidRequest(
            "The secret is required when changing where recordings are stored or which credentials are used"
                .into(),
        ));
    }
    let mut current = current.clone();
    for (secret, stored) in incoming
        .stored_secrets_mut()
        .into_iter()
        .zip(current.stored_secrets_mut())
    {
        if secret.is_blank() {
            *secret = stored.clone();
        }
    }
    Ok(incoming)
}

/// An empty inline password keeps the stored one while the URL is unchanged.
/// The browser never receives the password, and a stored token must not be
/// sent to a different host.
fn merge_git_password(mut incoming: GitopsSource, current: Option<&GitopsSource>) -> GitopsSource {
    if let GitopsSource::Git(git) = &mut incoming
        && git.password.is_blank()
        && let Some(GitopsSource::Git(current)) = current
        && current.url == git.url
    {
        git.password = current.password.clone();
    }
    incoming
}

/// The serialized config as it goes into the parameters row, secrets encrypted.
fn storage_to_save(
    incoming: RecordingsStorageConfig,
    current: &RecordingsStorageConfig,
) -> Result<String, WarpgateError> {
    let mut config = merge_secret(incoming, current)?;
    config.encrypt_all()?;
    Ok(serde_json::to_string(&config)?)
}

#[derive(Serialize, Object)]
struct ParameterValues {
    pub allow_own_credential_management: bool,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub ssh_client_auth_publickey: bool,
    pub ssh_client_auth_password: bool,
    pub ssh_client_auth_keyboard_interactive: bool,
    pub ssh_host_key_verification: Parameters::SshHostKeyVerificationMode,
    pub ssh_post_quantum_host_key_enabled: bool,
    pub desktop_password_prompt_enabled: bool,
    pub ssh_inactivity_timeout_seconds: i32,
    pub ssh_keepalive_interval_seconds: Option<i32>,
    pub ssh_target_handshake_timeout_seconds: Option<i32>,
    pub password_login_mode: Parameters::PasswordLoginMode,
    pub mfa_enforcement: Parameters::MfaEnforcement,
    pub mfa_policy_exempt_sso_users: bool,
    pub default_credential_policy: UserRequireCredentialsPolicy,
    pub ticket_self_service_enabled: bool,
    pub ticket_auto_approve_existing_access: bool,
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_max_uses: Option<i16>,
    pub ticket_require_description: bool,
    pub ticket_request_show_all_targets: bool,
    pub target_click_action: Parameters::TargetClickAction,
    pub open_targets_in_new_tab: Parameters::OpenTargetsInNewTabMode,
    pub show_session_menu: bool,
    pub password_policy: PasswordPolicy,
    pub max_api_token_duration_seconds: Option<i64>,
    pub record_scp: bool,
    pub record_desktop_keyboard_input: bool,
    pub desktop_recording_frame_rate: i16,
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
    pub lp_preauth_max_connections: i32,
    pub lp_preauth_max_connections_per_source: i32,
    pub lp_preauth_timeout_seconds: i32,
    pub banner: String,
    pub web_clients_enabled: bool,
    /// Protocols whose clients must use a post-quantum key exchange
    pub post_quantum_only_clients: Vec<Protocol>,
    /// Protocols whose targets must be reached with a post-quantum key exchange
    pub post_quantum_only_targets: Vec<PostQuantumTargetProtocol>,
    /// Services that Warpgate must reach with a post-quantum key exchange
    pub post_quantum_only_services: Vec<PostQuantumService>,
    pub logo_etag: Option<String>,
    pub web_auth_max_age_seconds: Option<i64>,
    pub web_approval_grace_period_seconds: Option<i64>,
    // None = AuthStateStore's TIMEOUT
    pub admin_approval_timeout_seconds: Option<i64>,
    pub admin_approval_grace_period_seconds: Option<i64>,
    pub analytics_consent: Parameters::AnalyticsConsent,
    pub analytics_normal: bool,
    pub recordings_enable: bool,
    pub recordings_storage: RecordingsStorageConfig,
    pub gitops_source: Option<GitopsSource>,
    pub gitops_sync_interval_seconds: Option<i64>,
    pub gitops_sync_on_startup: bool,
    pub gitops_webhook_secret_set: bool,
    /// Whether the Git source has a stored password or token. `gitops_source`
    /// is redacted and can't show it.
    pub gitops_git_password_set: bool,
    pub gitops_prune: bool,
}

impl ParameterValues {
    /// Credentials are as stored. Call [`StoredSecrets::redact`] before
    /// returning the result
    fn stored(parameters: &Parameters::Model) -> Result<Self, WarpgateError> {
        let post_quantum_policy = parameters.post_quantum_policy();
        Ok(Self {
            allow_own_credential_management: parameters.allow_own_credential_management,
            rate_limit_bytes_per_second: parameters.rate_limit_bytes_per_second.map(|x| x as u32),
            ssh_client_auth_publickey: parameters.ssh_client_auth_publickey,
            ssh_client_auth_password: parameters.ssh_client_auth_password,
            ssh_client_auth_keyboard_interactive: parameters.ssh_client_auth_keyboard_interactive,
            ssh_host_key_verification: parameters.ssh_host_key_verification,
            ssh_post_quantum_host_key_enabled: parameters.ssh_post_quantum_host_key_enabled,
            desktop_password_prompt_enabled: parameters.desktop_password_prompt_enabled,
            ssh_inactivity_timeout_seconds: parameters.ssh_inactivity_timeout_seconds,
            ssh_keepalive_interval_seconds: parameters.ssh_keepalive_interval_seconds,
            ssh_target_handshake_timeout_seconds: parameters.ssh_target_handshake_timeout_seconds,
            password_login_mode: parameters.password_login_mode,
            mfa_enforcement: parameters.mfa_enforcement,
            mfa_policy_exempt_sso_users: parameters.mfa_policy_exempt_sso_users,
            default_credential_policy: parameters.default_credential_policy()?,
            ticket_self_service_enabled: parameters.ticket_self_service_enabled,
            ticket_auto_approve_existing_access: parameters.ticket_auto_approve_existing_access,
            ticket_max_duration_seconds: parameters.ticket_max_duration_seconds,
            ticket_max_uses: parameters.ticket_max_uses,
            ticket_require_description: parameters.ticket_require_description,
            ticket_request_show_all_targets: parameters.ticket_request_show_all_targets,
            target_click_action: parameters.target_click_action,
            open_targets_in_new_tab: parameters.open_targets_in_new_tab,
            show_session_menu: parameters.show_session_menu,
            password_policy: parameters.password_policy(),
            max_api_token_duration_seconds: parameters.max_api_token_duration_seconds,
            record_scp: parameters.record_scp,
            record_desktop_keyboard_input: parameters.record_desktop_keyboard_input,
            desktop_recording_frame_rate: parameters.desktop_recording_frame_rate,
            login_protection_enabled: parameters.login_protection_enabled,
            login_protection_retention_seconds: parameters.login_protection_retention_seconds,
            lp_ip_max_attempts: parameters.lp_ip_max_attempts,
            lp_ip_time_window_seconds: parameters.lp_ip_time_window_seconds,
            lp_ip_base_block_duration_seconds: parameters.lp_ip_base_block_duration_seconds,
            lp_ip_block_duration_multiplier: parameters.lp_ip_block_duration_multiplier,
            lp_ip_max_block_duration_seconds: parameters.lp_ip_max_block_duration_seconds,
            lp_ip_cooldown_reset_seconds: parameters.lp_ip_cooldown_reset_seconds,
            lp_user_max_attempts: parameters.lp_user_max_attempts,
            lp_user_time_window_seconds: parameters.lp_user_time_window_seconds,
            lp_user_auto_unlock: parameters.lp_user_auto_unlock,
            lp_user_lockout_duration_seconds: parameters.lp_user_lockout_duration_seconds,
            lp_user_exempt_admins: parameters.lp_user_exempt_admins,
            lp_preauth_max_connections: parameters.lp_preauth_max_connections,
            lp_preauth_max_connections_per_source: parameters.lp_preauth_max_connections_per_source,
            lp_preauth_timeout_seconds: parameters.lp_preauth_timeout_seconds,
            banner: parameters.banner.clone(),
            logo_etag: parameters.logo_etag(),
            web_clients_enabled: parameters.web_clients_enabled,
            post_quantum_only_clients: post_quantum_policy.clients.iter().collect(),
            post_quantum_only_targets: post_quantum_policy
                .targets
                .iter()
                .filter_map(PostQuantumTargetProtocol::of)
                .collect(),
            post_quantum_only_services: post_quantum_policy.services.iter().collect(),
            web_auth_max_age_seconds: parameters.web_auth_max_age_seconds,
            web_approval_grace_period_seconds: parameters.web_approval_grace_period_seconds,
            admin_approval_timeout_seconds: parameters.admin_approval_timeout_seconds,
            admin_approval_grace_period_seconds: parameters.admin_approval_grace_period_seconds,
            analytics_consent: parameters.analytics_consent,
            analytics_normal: parameters.analytics_normal,
            recordings_enable: parameters.recordings_enable,
            recordings_storage: parameters.recordings_storage_config()?,
            gitops_git_password_set: matches!(
                &parameters.gitops_source,
                Some(GitopsSource::Git(git)) if git.password.as_inline().is_some_and(|p| !p.is_blank())
            ),
            gitops_source: parameters.gitops_source.clone(),
            gitops_sync_interval_seconds: parameters.gitops_sync_interval_seconds,
            gitops_sync_on_startup: parameters.gitops_sync_on_startup,
            gitops_webhook_secret_set: parameters.gitops_webhook_secret.is_some(),
            gitops_prune: parameters.gitops_prune,
        })
    }
}

impl StoredSecrets for ParameterValues {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        let mut secrets = self.recordings_storage.stored_secrets_mut();
        if let Some(source) = &mut self.gitops_source {
            secrets.extend(source.stored_secrets_mut());
        }
        secrets
    }
}

/// The API view plus the webhook secret, which the API never returns
#[derive(Serialize)]
struct AuditedParameters {
    #[serde(flatten)]
    values: ParameterValues,
    gitops_webhook_secret: Option<StoredSecret>,
}

struct Audit<'a>(&'a Parameters::Model);

impl Audited for Audit<'_> {
    fn subject(&self) -> Subject {
        Subject::Row(RowKind::Parameters, self.0.id)
    }

    fn name(&self) -> String {
        String::new()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        _db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let stored = AuditedParameters {
            values: ParameterValues::stored(self.0)?,
            gitops_webhook_secret: self.0.gitops_webhook_secret.clone(),
        };
        let mut redacted = AuditedParameters {
            values: ParameterValues::stored(self.0)?,
            gitops_webhook_secret: None,
        };
        redacted.values.redact();
        audit::columns(&stored, &redacted)
    }
}

#[derive(Serialize, Object)]
#[allow(clippy::option_option)]
struct ParameterUpdate {
    pub allow_own_credential_management: Option<bool>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub rate_limit_bytes_per_second: Option<Option<u32>>,
    pub ssh_client_auth_publickey: Option<bool>,
    pub ssh_client_auth_password: Option<bool>,
    pub ssh_client_auth_keyboard_interactive: Option<bool>,
    pub ssh_host_key_verification: Option<Parameters::SshHostKeyVerificationMode>,
    pub ssh_post_quantum_host_key_enabled: Option<bool>,
    pub desktop_password_prompt_enabled: Option<bool>,
    #[oai(validator(minimum(value = "1")))]
    pub ssh_inactivity_timeout_seconds: Option<i32>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub ssh_keepalive_interval_seconds: Option<Option<i32>>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub ssh_target_handshake_timeout_seconds: Option<Option<i32>>,
    pub password_login_mode: Option<Parameters::PasswordLoginMode>,
    pub mfa_enforcement: Option<Parameters::MfaEnforcement>,
    pub mfa_policy_exempt_sso_users: Option<bool>,
    pub default_credential_policy: Option<UserRequireCredentialsPolicy>,
    pub ticket_self_service_enabled: Option<bool>,
    pub ticket_auto_approve_existing_access: Option<bool>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub ticket_max_duration_seconds: Option<Option<i64>>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub ticket_max_uses: Option<Option<i16>>,
    pub ticket_require_description: Option<bool>,
    pub ticket_request_show_all_targets: Option<bool>,
    pub target_click_action: Option<Parameters::TargetClickAction>,
    pub open_targets_in_new_tab: Option<Parameters::OpenTargetsInNewTabMode>,
    pub show_session_menu: Option<bool>,
    pub password_policy: Option<PasswordPolicy>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub max_api_token_duration_seconds: Option<Option<i64>>,
    pub record_scp: Option<bool>,
    pub record_desktop_keyboard_input: Option<bool>,
    #[oai(validator(minimum(value = "1"), maximum(value = "30")))]
    pub desktop_recording_frame_rate: Option<i16>,
    pub login_protection_enabled: Option<bool>,
    #[oai(validator(minimum(value = "1")))]
    pub login_protection_retention_seconds: Option<i32>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_ip_max_attempts: Option<i32>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_ip_time_window_seconds: Option<i32>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_ip_base_block_duration_seconds: Option<i32>,
    #[oai(validator(minimum(value = "1.0")))]
    pub lp_ip_block_duration_multiplier: Option<f64>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_ip_max_block_duration_seconds: Option<i32>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_ip_cooldown_reset_seconds: Option<i32>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_user_max_attempts: Option<i32>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_user_time_window_seconds: Option<i32>,
    pub lp_user_auto_unlock: Option<bool>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_user_lockout_duration_seconds: Option<i32>,
    pub lp_user_exempt_admins: Option<bool>,
    #[oai(validator(minimum(value = "1"), maximum(value = "100000")))]
    pub lp_preauth_max_connections: Option<i32>,
    #[oai(validator(minimum(value = "1"), maximum(value = "100000")))]
    pub lp_preauth_max_connections_per_source: Option<i32>,
    #[oai(validator(minimum(value = "1")))]
    pub lp_preauth_timeout_seconds: Option<i32>,
    pub banner: Option<String>,
    pub web_clients_enabled: Option<bool>,
    pub post_quantum_only_clients: Option<Vec<Protocol>>,
    pub post_quantum_only_targets: Option<Vec<PostQuantumTargetProtocol>>,
    pub post_quantum_only_services: Option<Vec<PostQuantumService>>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub web_auth_max_age_seconds: Option<Option<i64>>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub web_approval_grace_period_seconds: Option<Option<i64>>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub admin_approval_timeout_seconds: Option<Option<i64>>,
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub admin_approval_grace_period_seconds: Option<Option<i64>>,
    pub analytics_consent: Option<Parameters::AnalyticsConsent>,
    pub analytics_normal: Option<bool>,
    pub recordings_enable: Option<bool>,
    pub recordings_storage: Option<RecordingsStorageConfig>,
    #[oai(deserialize_with = "parse_nullable")]
    pub gitops_source: Option<Option<GitopsSource>>,
    /// Checked every 15 seconds; `null` syncs at startup and on request only
    #[oai(deserialize_with = "parse_nullable", validator(minimum(value = "1")))]
    pub gitops_sync_interval_seconds: Option<Option<i64>>,
    pub gitops_sync_on_startup: Option<bool>,
    /// Authenticates pushes to `/@warpgate/api/gitops/webhook`, sent as
    /// `X-Hub-Signature-256` or `X-Gitlab-Token`. Write-only; `null` turns the
    /// webhook off
    #[oai(
        deserialize_with = "parse_nullable",
        validator(min_length = 16, max_length = 255)
    )]
    pub gitops_webhook_secret: Option<Option<String>>,
    pub gitops_prune: Option<bool>,
}

/// Fits the longest `logo` a [`LogoUpdate`] accepts, with room for JSON
/// escaping of its slashes.
const LOGO_BODY_LIMIT: usize = 5 * 1024 * 1024;

#[derive(Object)]
struct LogoUpdate {
    /// Only browser-renderable image data URLs are stored: the value is served
    /// to every visitor as an image, so nothing else must ever end up in it.
    /// The size cap is mirrored in the Parameters UI.
    #[oai(validator(
        max_length = 4_194_304,
        pattern = r"^data:image/(png|jpeg|gif|webp|svg\+xml);base64,[A-Za-z0-9+/]+={0,2}$"
    ))]
    logo: String,
}

/// `None` removes the logo.
async fn store_logo(admin: &AdminContext, logo: Option<String>) -> Result<(), WarpgateError> {
    let db = &admin.services().db;
    let before = Parameters::Entity::get(db).await?;
    Parameters::Entity::update_many()
        .col_expr(Parameters::Column::Logo, Expr::value(logo))
        .exec(db)
        .await?;
    let after = Parameters::Entity::get(db).await?;
    audit::updated(db, admin.changed_by(), &Audit(&before), &Audit(&after)).await;
    Ok(())
}

#[derive(Serialize, Object)]
struct AnalyticsPreview {
    /// The target URL the report would be POSTed to.
    url: String,
    /// Pretty-printed JSON request body that would be sent.
    payload: String,
}

#[derive(ApiResponse)]
enum GetParametersResponse {
    #[oai(status = 200)]
    Ok(Json<ParameterValues>),
}

#[derive(ApiResponse)]
enum GetAnalyticsPreviewResponse {
    #[oai(status = 200)]
    Ok(Json<AnalyticsPreview>),
}

#[derive(ApiResponse)]
enum UpdateParametersResponse {
    #[oai(status = 201)]
    Done,
}

#[derive(ApiResponse)]
enum DeleteLogoResponse {
    #[oai(status = 204)]
    Deleted,
}

#[derive(Serialize, Object)]
struct TestRecordingsStorageResult {
    /// Whether the backend accepted a write/delete round-trip.
    success: bool,
    /// The failure message when `success` is false.
    error: Option<String>,
}

#[derive(ApiResponse)]
enum TestRecordingsStorageResponse {
    #[oai(status = 200)]
    Ok(Json<TestRecordingsStorageResult>),
}

#[OpenApi]
impl Api {
    #[oai(path = "/parameters", method = "get", operation_id = "get_parameters")]
    async fn api_get(&self, admin: AdminContext) -> Result<GetParametersResponse, WarpgateError> {
        let mut values = ParameterValues::stored(admin.parameters().await?)?;
        values.redact();
        Ok(GetParametersResponse::Ok(Json(values)))
    }

    #[oai(
        path = "/parameters/analytics-preview",
        method = "get",
        operation_id = "get_analytics_preview"
    )]
    async fn api_analytics_preview(
        &self,
        admin: AdminContext,
        normal: Query<bool>,
    ) -> Result<GetAnalyticsPreviewResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let (url, payload) =
            warpgate_core::analytics::preview(&admin.services().db, normal.0).await?;

        Ok(GetAnalyticsPreviewResponse::Ok(Json(AnalyticsPreview {
            url,
            payload: serde_json::to_string_pretty(&payload)?,
        })))
    }

    #[oai(
        path = "/parameters",
        method = "put",
        operation_id = "update_parameters"
    )]
    async fn api_update_parameters(
        &self,
        admin: AdminContext,
        req: &Request,
        body: Json<ParameterUpdate>,
    ) -> Result<UpdateParametersResponse, WarpgateError> {
        admin
            .require(AdminPermission::GitopsManage)
            .or_else(|_| admin.require(AdminPermission::ConfigEdit))?;

        let services = admin.services();
        let db = &services.db;
        let current = admin.parameters().await?.clone();
        let storage = match &body.recordings_storage {
            Some(incoming) => Some(storage_to_save(
                incoming.clone(),
                &current.recordings_storage_config()?,
            )?),
            None => None,
        };
        let gitops_source = match body.gitops_source.clone() {
            Some(Some(incoming)) => {
                let mut source = merge_git_password(incoming, current.gitops_source.as_ref());
                source.encrypt_all()?;
                Set(Some(source))
            }
            Some(None) => Set(None),
            None => NotSet,
        };
        let gitops_webhook_secret = match body.gitops_webhook_secret.clone() {
            Some(Some(secret)) => Set(Some(StoredSecret::encrypted(secret)?)),
            Some(None) => Set(None),
            None => NotSet,
        };
        let mut parameters = current.clone().into_active_model();

        parameters.allow_own_credential_management =
            body.allow_own_credential_management.map_or(NotSet, Set);
        parameters.rate_limit_bytes_per_second = body
            .rate_limit_bytes_per_second
            .map_or(NotSet, |v| Set(v.map(i64::from)));
        parameters.ssh_client_auth_publickey = body.ssh_client_auth_publickey.map_or(NotSet, Set);
        parameters.ssh_client_auth_password = body.ssh_client_auth_password.map_or(NotSet, Set);
        parameters.ssh_client_auth_keyboard_interactive = body
            .ssh_client_auth_keyboard_interactive
            .map_or(NotSet, Set);
        parameters.ssh_host_key_verification = body.ssh_host_key_verification.map_or(NotSet, Set);
        parameters.ssh_post_quantum_host_key_enabled =
            body.ssh_post_quantum_host_key_enabled.map_or(NotSet, Set);
        parameters.desktop_password_prompt_enabled =
            body.desktop_password_prompt_enabled.map_or(NotSet, Set);
        parameters.ssh_inactivity_timeout_seconds =
            body.ssh_inactivity_timeout_seconds.map_or(NotSet, Set);
        parameters.ssh_keepalive_interval_seconds =
            body.ssh_keepalive_interval_seconds.map_or(NotSet, Set);
        parameters.ssh_target_handshake_timeout_seconds = body
            .ssh_target_handshake_timeout_seconds
            .map_or(NotSet, Set);
        parameters.password_login_mode = body.password_login_mode.map_or(NotSet, Set);
        parameters.mfa_enforcement = body.mfa_enforcement.map_or(NotSet, Set);
        parameters.mfa_policy_exempt_sso_users =
            body.mfa_policy_exempt_sso_users.map_or(NotSet, Set);
        parameters.default_credential_policy = match &body.default_credential_policy {
            Some(policy) => Set(serde_json::to_string(policy)?),
            None => NotSet,
        };
        parameters.ticket_self_service_enabled =
            body.ticket_self_service_enabled.map_or(NotSet, Set);
        parameters.ticket_auto_approve_existing_access =
            body.ticket_auto_approve_existing_access.map_or(NotSet, Set);
        parameters.ticket_max_duration_seconds =
            body.ticket_max_duration_seconds.map_or(NotSet, Set);
        parameters.ticket_max_uses = body.ticket_max_uses.map_or(NotSet, Set);
        parameters.ticket_require_description = body.ticket_require_description.map_or(NotSet, Set);
        parameters.ticket_request_show_all_targets =
            body.ticket_request_show_all_targets.map_or(NotSet, Set);
        parameters.target_click_action = body.target_click_action.map_or(NotSet, Set);
        parameters.open_targets_in_new_tab = body.open_targets_in_new_tab.map_or(NotSet, Set);
        parameters.show_session_menu = body.show_session_menu.map_or(NotSet, Set);
        parameters.max_api_token_duration_seconds =
            body.max_api_token_duration_seconds.map_or(NotSet, Set);
        parameters.record_scp = body.record_scp.map_or(NotSet, Set);
        parameters.record_desktop_keyboard_input =
            body.record_desktop_keyboard_input.map_or(NotSet, Set);
        parameters.desktop_recording_frame_rate =
            body.desktop_recording_frame_rate.map_or(NotSet, Set);

        #[allow(clippy::cast_possible_wrap)]
        if let Some(ref policy) = body.password_policy {
            parameters.password_policy_min_length = Set(policy.min_length as i32);
            parameters.password_policy_require_uppercase = Set(policy.require_uppercase);
            parameters.password_policy_require_lowercase = Set(policy.require_lowercase);
            parameters.password_policy_require_digits = Set(policy.require_digits);
            parameters.password_policy_require_special = Set(policy.require_special);
        }

        parameters.login_protection_enabled = body.login_protection_enabled.map_or(NotSet, Set);
        parameters.login_protection_retention_seconds =
            body.login_protection_retention_seconds.map_or(NotSet, Set);
        parameters.lp_ip_max_attempts = body.lp_ip_max_attempts.map_or(NotSet, Set);
        parameters.lp_ip_time_window_seconds = body.lp_ip_time_window_seconds.map_or(NotSet, Set);
        parameters.lp_ip_base_block_duration_seconds =
            body.lp_ip_base_block_duration_seconds.map_or(NotSet, Set);
        parameters.lp_ip_block_duration_multiplier =
            body.lp_ip_block_duration_multiplier.map_or(NotSet, Set);
        parameters.lp_ip_max_block_duration_seconds =
            body.lp_ip_max_block_duration_seconds.map_or(NotSet, Set);
        parameters.lp_ip_cooldown_reset_seconds =
            body.lp_ip_cooldown_reset_seconds.map_or(NotSet, Set);
        parameters.lp_user_max_attempts = body.lp_user_max_attempts.map_or(NotSet, Set);
        parameters.lp_user_time_window_seconds =
            body.lp_user_time_window_seconds.map_or(NotSet, Set);
        parameters.lp_user_auto_unlock = body.lp_user_auto_unlock.map_or(NotSet, Set);
        parameters.lp_user_lockout_duration_seconds =
            body.lp_user_lockout_duration_seconds.map_or(NotSet, Set);
        parameters.lp_user_exempt_admins = body.lp_user_exempt_admins.map_or(NotSet, Set);
        parameters.lp_preauth_max_connections = body.lp_preauth_max_connections.map_or(NotSet, Set);
        parameters.lp_preauth_max_connections_per_source = body
            .lp_preauth_max_connections_per_source
            .map_or(NotSet, Set);
        parameters.lp_preauth_timeout_seconds = body.lp_preauth_timeout_seconds.map_or(NotSet, Set);
        parameters.banner = body.banner.clone().map_or(NotSet, Set);
        parameters.web_clients_enabled = body.web_clients_enabled.map_or(NotSet, Set);
        parameters.post_quantum_only_clients = body
            .post_quantum_only_clients
            .as_ref()
            .map_or(NotSet, |protocols| Set(protocols.iter().copied().collect()));
        parameters.post_quantum_only_targets = body
            .post_quantum_only_targets
            .as_ref()
            .map_or(NotSet, |protocols| {
                Set(protocols.iter().copied().map(Protocol::from).collect())
            });
        parameters.post_quantum_only_services = body
            .post_quantum_only_services
            .as_ref()
            .map_or(NotSet, |services| Set(services.iter().copied().collect()));
        parameters.web_auth_max_age_seconds = body.web_auth_max_age_seconds.map_or(NotSet, Set);
        parameters.web_approval_grace_period_seconds =
            body.web_approval_grace_period_seconds.map_or(NotSet, Set);
        parameters.admin_approval_timeout_seconds =
            body.admin_approval_timeout_seconds.map_or(NotSet, Set);
        parameters.admin_approval_grace_period_seconds =
            body.admin_approval_grace_period_seconds.map_or(NotSet, Set);
        parameters.analytics_consent = body.analytics_consent.map_or(NotSet, Set);
        parameters.analytics_normal = body.analytics_normal.map_or(NotSet, Set);

        parameters.recordings_enable = body.recordings_enable.map_or(NotSet, Set);
        parameters.recordings_storage = storage.map_or(NotSet, Set);
        parameters.gitops_source = gitops_source;
        parameters.gitops_sync_interval_seconds =
            body.gitops_sync_interval_seconds.map_or(NotSet, Set);
        parameters.gitops_sync_on_startup = body.gitops_sync_on_startup.map_or(NotSet, Set);
        parameters.gitops_webhook_secret = gitops_webhook_secret;
        parameters.gitops_prune = body.gitops_prune.map_or(NotSet, Set);

        // A `gitops_*` parameter decides what a sync applies or when it runs
        for column in Parameters::Column::iter() {
            if parameters.get(column).is_set() {
                admin.require(if column.as_str().starts_with("gitops_") {
                    AdminPermission::GitopsManage
                } else {
                    AdminPermission::ConfigEdit
                })?;
            }
        }

        if would_lock_out_itself(
            &current.post_quantum_policy(),
            body.post_quantum_only_clients.as_deref(),
            tls_connection_info(req),
        ) {
            return Err(WarpgateError::InvalidRequest(
                "this connection has no post-quantum key exchange and enabling the policy would lock it out"
                    .into(),
            ));
        }

        if body.password_login_mode == Some(Parameters::PasswordLoginMode::Disabled)
            && current.password_login_mode != Parameters::PasswordLoginMode::Disabled
            && warpgate_core::sso_providers::list_enabled(db)
                .await?
                .is_empty()
        {
            return Err(WarpgateError::InvalidRequest(
                "Password login cannot be disabled without an enabled SSO provider".into(),
            ));
        }

        let updated = Parameters::Entity::update(parameters).exec(db).await?;
        audit::updated(db, admin.changed_by(), &Audit(&current), &Audit(&updated)).await;

        warpgate_core::rate_limiting::apply_new_rate_limits(
            &services.rate_limiter_registry,
            &services.state,
        )
        .await?;
        services.invalidate_cached_parameters().await;

        Ok(UpdateParametersResponse::Done)
    }

    /// Replaces the Warpgate logo in the web UI. `GET /@warpgate/api/logo`
    /// serves it.
    #[oai(path = "/parameters/logo", method = "put", operation_id = "set_logo")]
    async fn api_set_logo(
        &self,
        admin: AdminContext,
        body: LimitedJson<LogoUpdate, LOGO_BODY_LIMIT>,
    ) -> Result<UpdateParametersResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let LimitedJson(LogoUpdate { logo }) = body;
        if Parameters::LogoImage::from_data_url(&logo).is_none() {
            return Err(WarpgateError::InvalidRequest(
                "logo is not a valid image data URL".into(),
            ));
        }
        store_logo(&admin, Some(logo)).await?;
        Ok(UpdateParametersResponse::Done)
    }

    #[oai(
        path = "/parameters/logo",
        method = "delete",
        operation_id = "delete_logo"
    )]
    async fn api_delete_logo(
        &self,
        admin: AdminContext,
    ) -> Result<DeleteLogoResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        store_logo(&admin, None).await?;
        Ok(DeleteLogoResponse::Deleted)
    }

    #[oai(
        path = "/parameters/recordings-storage/test",
        method = "post",
        operation_id = "test_recordings_storage"
    )]
    async fn api_test_recordings_storage(
        &self,
        admin: AdminContext,
        body: Json<RecordingsStorageConfig>,
    ) -> Result<TestRecordingsStorageResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let current = admin.parameters().await?;
        // The UI never receives the stored secret, so fill it back in before testing.
        let config = merge_secret(body.0, &current.recordings_storage_config()?)?;

        let crypto_level = current
            .post_quantum_policy()
            .service_level(PostQuantumService::RecordingStorage);
        let error = match config {
            RecordingsStorageConfig::S3(s3) => match S3Storage::new(&s3, crypto_level).await {
                Ok(storage) => storage.test().await.err().map(|e| e.to_string()),
                Err(e) => Some(e.to_string()),
            },
            RecordingsStorageConfig::Azure(azure) => {
                match AzureBlobStorage::new(&azure, crypto_level) {
                    Ok(storage) => storage.test().await.err().map(|e| e.to_string()),
                    Err(e) => Some(e.to_string()),
                }
            }
            // Disk is always reachable; nothing to test.
            RecordingsStorageConfig::Disk(_) => None,
        };

        Ok(TestRecordingsStorageResponse::Ok(Json(
            TestRecordingsStorageResult {
                success: error.is_none(),
                error,
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use poem_openapi::types::ParseFromJSON;
    use sea_orm::Database;
    use serde_json::json;
    use warpgate_aws::{S3Credentials, S3StorageConfig, StaticCredentials};
    use warpgate_azure::{AzureBlobConfig, AzureCredentials, ServicePrincipalCredentials};
    use warpgate_common::StoredSecrets;
    use warpgate_common::encryption::{env_keyring, is_envelope};
    use warpgate_db_entities::Parameters::{
        ConfigMigrationValues, GitopsSource, set_config_migration_values,
    };
    use warpgate_db_migrations::migrate_database;

    use super::{
        Audit, Audited, LogoUpdate, ParameterUpdate, Parameters, RecordingsStorageConfig,
        merge_git_password, merge_secret, storage_to_save,
    };

    #[test]
    fn requiring_post_quantum_http_clients_is_refused_only_where_it_locks_the_caller_out() {
        use warpgate_common::{PostQuantumPolicy, Protocol};
        use warpgate_common_http::TlsConnectionInfo;

        use super::would_lock_out_itself;

        let connection = |post_quantum| TlsConnectionInfo {
            version: "TLS 1.3".into(),
            key_exchange: Some("X25519".into()),
            post_quantum,
        };
        let (classical, post_quantum) = (connection(false), connection(true));
        let off = PostQuantumPolicy::default();
        let on = PostQuantumPolicy {
            clients: [Protocol::Http].into_iter().collect(),
            ..Default::default()
        };
        let http: &[Protocol] = &[Protocol::Http];
        let ssh: &[Protocol] = &[Protocol::Ssh];

        // (stored, requested clients, request's connection) -> refused
        let cases = [
            (&off, Some(http), Some(&classical), true),
            (&off, Some(http), None, true),
            (&off, Some(http), Some(&post_quantum), false),
            // Re-sending a stored list adds no requirement
            (&on, Some(http), Some(&classical), false),
            (&off, Some(ssh), Some(&classical), false),
            (&off, None, Some(&classical), false),
            (&on, Some(&[]), Some(&classical), false),
        ];
        for (stored, requested, connection, refused) in cases {
            assert_eq!(
                would_lock_out_itself(stored, requested, connection),
                refused,
                "{stored:?} {requested:?} {connection:?}"
            );
        }
    }

    fn git(url: &str, password: &str) -> GitopsSource {
        let update = ParameterUpdate::parse_from_json(Some(json!({ "gitops_source": {
            "kind": "Git", "url": url, "reference": "main", "username": "ci", "password": password,
        }})));
        match update.map(|update| update.gitops_source) {
            Ok(Some(Some(source))) => source,
            Ok(other) => panic!("{other:?}"),
            Err(error) => panic!("{}", error.into_message()),
        }
    }

    fn password(source: GitopsSource) -> String {
        let GitopsSource::Git(mut git) = source else {
            panic!()
        };
        git.password.inline_mut().unwrap().stored_value().to_owned()
    }

    #[tokio::test]
    async fn a_git_source_that_appears_or_goes_is_logged_without_its_credentials() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let unset = Parameters::Entity::get(&db).await.unwrap();
        let set = Parameters::Model {
            gitops_source: Some(git("https://git.example.com/a", "hunter2-token")),
            gitops_webhook_secret: Some(String::from("hunter2-hook").into()),
            ..unset.clone()
        };
        let unset = Audit(&unset).compared(&db).await.unwrap();
        let set = Audit(&set).compared(&db).await.unwrap();

        for fields in [unset.changes_to(&set), set.changes_to(&unset)] {
            let fields = format!("{fields:?}");
            assert!(fields.contains("git.example.com"), "{fields}");
            assert_eq!(fields.matches("Credential").count(), 2, "{fields}");
            assert!(!fields.contains("hunter2"), "{fields}");
        }
    }

    #[test]
    fn a_blank_git_password_is_kept_only_for_the_same_url() {
        let stored = merge_git_password(git("https://git.example.com/a", "token"), None);
        let kept = merge_git_password(git("https://git.example.com/a", ""), Some(&stored));
        assert_eq!(password(kept), "token");
        let elsewhere = merge_git_password(git("https://evil.example.com/a", ""), Some(&stored));
        assert_eq!(password(elsewhere), "");
    }

    #[test]
    fn gitops_fields_are_validated() {
        for invalid in [
            json!({ "gitops_source": { "kind": "Git", "url": "https://user:pw@git.example.com/a", "reference": "main" } }),
            json!({ "gitops_source": { "kind": "Git", "url": "http://git.example.com/a", "reference": "main" } }),
            json!({ "gitops_source": { "kind": "Git", "url": "https://git.example.com/a", "reference": "main", "path": "../etc" } }),
            json!({ "gitops_source": { "kind": "Git", "url": "https://git.example.com/a", "reference": "main", "path": "/etc" } }),
            json!({ "gitops_sync_interval_seconds": 0 }),
            json!({ "gitops_webhook_secret": "short" }),
        ] {
            assert!(
                ParameterUpdate::parse_from_json(Some(invalid.clone())).is_err(),
                "{invalid}"
            );
        }
        assert!(
            ParameterUpdate::parse_from_json(Some(json!({
                "gitops_source": { "kind": "Git", "url": "https://git.example.com/a", "reference": "main", "path": "deploy/warpgate" },
                "gitops_sync_interval_seconds": null,
                "gitops_webhook_secret": null,
            })))
            .is_ok()
        );
    }

    fn s3_with_secret(secret: Option<&str>) -> RecordingsStorageConfig {
        RecordingsStorageConfig::S3(S3StorageConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            endpoint: None,
            path_style: false,
            prefix: String::new(),
            credentials: S3Credentials::Static(StaticCredentials {
                access_key_id: "AKIA".into(),
                secret_access_key: secret.map(|s| s.to_owned().into()),
            }),
            scratch_path: None,
            serve_through_warpgate: false,
        })
    }

    fn secret_of(config: &RecordingsStorageConfig) -> String {
        let mut config = config.clone();
        config.stored_secrets_mut()[0].stored_value().to_owned()
    }

    fn azure_with_secret(secret: &str) -> RecordingsStorageConfig {
        RecordingsStorageConfig::Azure(AzureBlobConfig {
            account: "acct".into(),
            container: "recordings".into(),
            endpoint: None,
            prefix: String::new(),
            scratch_path: None,
            serve_through_warpgate: true,
            credentials: AzureCredentials::ServicePrincipal(ServicePrincipalCredentials {
                tenant_id: "tenant".into(),
                client_id: "client".into(),
                client_secret: secret.to_owned().into(),
            }),
        })
    }

    #[test]
    fn stored_secrets_never_leave_the_server() {
        assert_eq!(secret_of(&azure_with_secret("real-secret").redacted()), "");
        assert_eq!(
            secret_of(&s3_with_secret(Some("real-secret")).redacted()),
            ""
        );
    }

    fn merged_secret(
        incoming: RecordingsStorageConfig,
        current: &RecordingsStorageConfig,
    ) -> Option<String> {
        merge_secret(incoming, current).ok().as_ref().map(secret_of)
    }

    fn s3(edit: impl FnOnce(&mut S3StorageConfig)) -> RecordingsStorageConfig {
        let mut config = s3_with_secret(None);
        if let RecordingsStorageConfig::S3(s3) = &mut config {
            edit(s3);
        }
        config
    }

    fn azure(edit: impl FnOnce(&mut AzureBlobConfig)) -> RecordingsStorageConfig {
        let mut config = azure_with_secret("");
        if let RecordingsStorageConfig::Azure(azure) = &mut config {
            edit(azure);
        }
        config
    }

    /// The form posts back what it was given, so an untouched secret arrives
    /// blank (or, from older clients, absent) and has to be restored rather
    /// than saved over the stored one.
    #[test]
    fn a_blank_secret_keeps_the_stored_one() {
        let stored = Some("real-secret".to_owned());
        assert_eq!(
            merged_secret(azure_with_secret(""), &azure_with_secret("real-secret")),
            stored
        );
        for incoming in [None, Some("")] {
            assert_eq!(
                merged_secret(
                    s3_with_secret(incoming),
                    &s3_with_secret(Some("real-secret"))
                ),
                stored
            );
        }
    }

    #[test]
    fn a_supplied_secret_replaces_the_stored_one() {
        assert_eq!(
            merged_secret(
                azure_with_secret("new-secret"),
                &azure_with_secret("old-secret")
            ),
            Some("new-secret".into())
        );
        assert_eq!(
            merged_secret(
                azure_with_secret("new-secret"),
                &s3_with_secret(Some("s3-secret"))
            ),
            Some("new-secret".into())
        );
    }

    #[test]
    fn a_stored_secret_does_not_follow_a_change_of_destination() {
        let stored_s3 = s3_with_secret(Some("real-secret"));
        let stored_azure = azure_with_secret("real-secret");

        for incoming in [
            s3(|c| c.endpoint = Some("https://elsewhere.example".into())),
            s3(|c| c.bucket = "other".into()),
            s3(|c| c.region = "eu-west-1".into()),
            s3(|c| c.path_style = true),
            s3(|c| {
                c.credentials = S3Credentials::Static(StaticCredentials {
                    access_key_id: "OTHER".into(),
                    secret_access_key: None,
                });
            }),
            azure_with_secret(""),
        ] {
            assert_eq!(
                merged_secret(incoming.clone(), &stored_s3),
                None,
                "{incoming:?}"
            );
        }

        for incoming in [
            azure(|c| c.endpoint = Some("https://elsewhere.example".into())),
            azure(|c| c.account = "otheracct".into()),
            azure(|c| c.container = "other".into()),
            azure(|c| {
                c.credentials = AzureCredentials::ServicePrincipal(ServicePrincipalCredentials {
                    tenant_id: "tenant".into(),
                    client_id: "other-client".into(),
                    client_secret: String::new().into(),
                });
            }),
            s3_with_secret(None),
        ] {
            assert_eq!(
                merged_secret(incoming.clone(), &stored_azure),
                None,
                "{incoming:?}"
            );
        }
    }

    #[test]
    fn a_stored_secret_survives_settings_that_do_not_move_it() {
        let stored = Some("real-secret".to_owned());
        for incoming in [
            s3(|c| c.prefix = "recordings/".into()),
            s3(|c| c.scratch_path = Some("/var/tmp/scratch".into())),
            s3(|c| c.serve_through_warpgate = true),
        ] {
            assert_eq!(
                merged_secret(incoming, &s3_with_secret(Some("real-secret"))),
                stored
            );
        }
        for incoming in [
            azure(|c| c.prefix = "recordings/".into()),
            azure(|c| c.scratch_path = Some("/var/tmp/scratch".into())),
            azure(|c| c.serve_through_warpgate = false),
        ] {
            assert_eq!(
                merged_secret(incoming, &azure_with_secret("real-secret")),
                stored
            );
        }
    }

    #[test]
    fn a_saved_secret_is_encrypted_at_rest() {
        // SAFETY: no other test in this binary reads the keyring, and this runs
        // before the keyring is first initialised from the environment.
        unsafe {
            std::env::set_var(
                "WARPGATE_ENCRYPTION_KEY",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            );
        }
        assert!(env_keyring().primary().is_some());

        for config in [
            azure_with_secret("real-secret"),
            s3_with_secret(Some("real-secret")),
        ] {
            let saved = storage_to_save(config, &RecordingsStorageConfig::default()).unwrap();
            assert!(!saved.contains("real-secret"));

            let mut loaded: RecordingsStorageConfig = serde_json::from_str(&saved).unwrap();
            let secret = loaded.stored_secrets_mut()[0].clone();
            assert!(is_envelope(secret.stored_value()));
            assert_eq!(secret.reveal().unwrap().expose_secret(), "real-secret");
        }
    }

    fn parse(value: serde_json::Value) -> ParameterUpdate {
        match ParameterUpdate::parse_from_json(Some(value)) {
            Ok(v) => v,
            Err(e) => panic!("{}", e.into_message()),
        }
    }

    #[test]
    fn nullable_fields_distinguish_absent_from_null() {
        let absent = parse(json!({}));
        assert_eq!(absent.rate_limit_bytes_per_second, None);
        assert_eq!(absent.web_approval_grace_period_seconds, None);

        let null = parse(json!({
            "rate_limit_bytes_per_second": null,
            "web_approval_grace_period_seconds": null,
        }));
        assert_eq!(null.rate_limit_bytes_per_second, Some(None));
        assert_eq!(null.web_approval_grace_period_seconds, Some(None));

        let set = parse(json!({
            "rate_limit_bytes_per_second": 1024,
            "web_approval_grace_period_seconds": 3600,
        }));
        assert_eq!(set.rate_limit_bytes_per_second, Some(Some(1024)));
        assert_eq!(set.web_approval_grace_period_seconds, Some(Some(3600)));
    }

    #[test]
    fn logo_accepts_only_image_data_urls() {
        for body in [
            json!({ "logo": "data:image/png;base64,iVBORw0KGgo=" }),
            json!({ "logo": "data:image/svg+xml;base64,PHN2Zy8+" }),
        ] {
            assert!(
                LogoUpdate::parse_from_json(Some(body.clone())).is_ok(),
                "{body} was rejected"
            );
        }
        for body in [
            json!({ "logo": null }),
            json!({ "logo": "" }),
            json!({ "logo": "https://example.com/logo.png" }),
            json!({ "logo": "data:text/html;base64,PHNjcmlwdC8+" }),
            json!({ "logo": "data:image/png;base64,not base64!" }),
        ] {
            assert!(
                LogoUpdate::parse_from_json(Some(body.clone())).is_err(),
                "{body} was accepted"
            );
        }
    }

    #[test]
    fn negative_values_are_rejected() {
        for body in [
            json!({ "ticket_max_uses": -1 }),
            json!({ "ticket_max_duration_seconds": 0 }),
            json!({ "lp_ip_max_attempts": -5 }),
            json!({ "lp_ip_block_duration_multiplier": 0.5 }),
            json!({ "lp_preauth_max_connections_per_source": 0 }),
            json!({ "lp_preauth_timeout_seconds": -1 }),
            json!({ "ssh_inactivity_timeout_seconds": 0 }),
            json!({ "ssh_keepalive_interval_seconds": 0 }),
            json!({ "ssh_target_handshake_timeout_seconds": 0 }),
        ] {
            assert!(
                ParameterUpdate::parse_from_json(Some(body.clone())).is_err(),
                "{body} was accepted"
            );
        }
    }
}

use anyhow::Context;
use poem::Request;
use poem::session::Session;
use poem::web::Data;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{EntityTrait, IntoActiveModel, Set};
use serde::Serialize;
use warpgate_common::version::warpgate_version;
use warpgate_common::{AdminPermission, AdminPermissionSet, warnings};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::ext::construct_external_url;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
};
use warpgate_core::ConfigProvider;
use warpgate_core::resources::sync::{REQUEST_SOURCE, latest_outcome};
use warpgate_db_entities::ProviderSync::SyncStatus;
use warpgate_db_entities::{LdapServer, Parameters};

use crate::api::common::local_logout_disabled;
use crate::common::{SessionExt, is_user_admin};

pub struct Api;

#[derive(Serialize, Object)]
pub struct PortsInfo {
    ssh: Option<u16>,
    http: Option<u16>,
    mysql: Option<u16>,
    postgres: Option<u16>,
    kubernetes: Option<u16>,
    vnc: Option<u16>,
    rdp: Option<u16>,
    socks: Option<u16>,
}

#[derive(Serialize, Object)]
pub struct ExternalHostsInfo {
    ssh: Option<String>,
    http: Option<String>,
    mysql: Option<String>,
    postgres: Option<String>,
    kubernetes: Option<String>,
    vnc: Option<String>,
    rdp: Option<String>,
    socks: Option<String>,
}

#[derive(Serialize, Object, Debug)]
pub struct SetupState {
    has_targets: bool,
    has_users: bool,
    tutorial_dismissed: bool,
}

impl SetupState {
    pub const fn completed(&self) -> bool {
        self.tutorial_dismissed
    }
}

#[derive(Serialize, Object, Default)]
pub struct AdminPermissions {
    targets_create: bool,
    targets_edit: bool,
    targets_delete: bool,

    users_create: bool,
    users_edit: bool,
    users_delete: bool,

    access_roles_create: bool,
    access_roles_edit: bool,
    access_roles_delete: bool,
    access_roles_assign: bool,

    sessions_view: bool,
    sessions_terminate: bool,
    approve_sessions: bool,

    recordings_view: bool,

    tickets_create: bool,
    tickets_delete: bool,

    config_edit: bool,
    admin_roles_manage: bool,
    ticket_requests_manage: bool,

    gitops_manage: bool,

    ssh_keys_create: bool,
    ssh_keys_edit: bool,
    ssh_keys_delete: bool,

    sso_providers_manage: bool,
}

impl From<AdminPermissionSet> for AdminPermissions {
    fn from(set: AdminPermissionSet) -> Self {
        Self {
            targets_create: set.contains(AdminPermission::TargetsCreate),
            targets_edit: set.contains(AdminPermission::TargetsEdit),
            targets_delete: set.contains(AdminPermission::TargetsDelete),
            users_create: set.contains(AdminPermission::UsersCreate),
            users_edit: set.contains(AdminPermission::UsersEdit),
            users_delete: set.contains(AdminPermission::UsersDelete),
            access_roles_create: set.contains(AdminPermission::AccessRolesCreate),
            access_roles_edit: set.contains(AdminPermission::AccessRolesEdit),
            access_roles_delete: set.contains(AdminPermission::AccessRolesDelete),
            access_roles_assign: set.contains(AdminPermission::AccessRolesAssign),
            sessions_view: set.contains(AdminPermission::SessionsView),
            sessions_terminate: set.contains(AdminPermission::SessionsTerminate),
            approve_sessions: set.contains(AdminPermission::ApproveSessions),
            recordings_view: set.contains(AdminPermission::RecordingsView),
            tickets_create: set.contains(AdminPermission::TicketsCreate),
            tickets_delete: set.contains(AdminPermission::TicketsDelete),
            config_edit: set.contains(AdminPermission::ConfigEdit),
            admin_roles_manage: set.contains(AdminPermission::AdminRolesManage),
            ticket_requests_manage: set.contains(AdminPermission::TicketRequestsManage),
            gitops_manage: set.contains(AdminPermission::GitopsManage),
            ssh_keys_create: set.contains(AdminPermission::SshKeysCreate),
            ssh_keys_edit: set.contains(AdminPermission::SshKeysEdit),
            ssh_keys_delete: set.contains(AdminPermission::SshKeysDelete),
            sso_providers_manage: set.contains(AdminPermission::SsoProvidersManage),
        }
    }
}

/// The latest GitOps sync
#[derive(Serialize, Object)]
pub struct GitopsSyncInfo {
    status: SyncStatus,
    started_at: time::OffsetDateTime,
    error: Option<String>,
}

#[derive(Serialize, Object)]
pub struct Info {
    version: Option<String>,
    username: Option<String>,
    selected_target: Option<String>,
    external_host: Option<String>,
    external_hosts: Option<ExternalHostsInfo>,
    control_plane_host: Option<String>,
    ports: PortsInfo,
    password_login_mode: Parameters::PasswordLoginMode,
    authorized_via_ticket: bool,
    authorized_via_sso_with_single_logout: bool,
    local_logout_disabled: bool,
    own_credential_management_allowed: bool,
    ticket_self_service_enabled: bool,
    ticket_max_duration_seconds: Option<i64>,
    ticket_max_uses: Option<i16>,
    ticket_require_description: bool,
    ticket_request_show_all_targets: bool,
    target_click_action: Parameters::TargetClickAction,
    open_targets_in_new_tab: Parameters::OpenTargetsInNewTabMode,
    max_api_token_duration_seconds: Option<i64>,
    web_clients_enabled: bool,
    has_ldap: bool,
    needs_mfa_setup: bool,
    otp_setup_enforced: bool,
    setup_state: Option<SetupState>,
    admin_permissions: Option<AdminPermissions>,
    running_on_ec2: Option<bool>,
    should_prompt_analytics: bool,
    /// Login banner, shown to unauthenticated visitors too. Empty when unset.
    banner: String,
    show_session_menu: bool,
    logo_etag: Option<String>,
    config_warnings: Option<Vec<String>>,
    /// For admins
    ssh_inactivity_timeout_seconds: Option<i32>,
    /// For admins, while a GitOps source is configured or files are pushed
    /// through the API
    gitops_sync: Option<GitopsSyncInfo>,
}

#[derive(ApiResponse)]
enum InstanceInfoResponse {
    #[oai(status = 200)]
    Ok(Json<Info>),
}

#[derive(ApiResponse)]
enum DismissTutorialResponse {
    #[oai(status = 201)]
    Done,
    #[oai(status = 403)]
    Forbidden,
}

#[OpenApi]
impl Api {
    #[oai(path = "/info", method = "get", operation_id = "get_info")]
    async fn api_get_info(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        auth_ctx: Option<Data<&AuthenticatedRequestContext>>,
    ) -> poem::Result<InstanceInfoResponse> {
        let config = ctx.services().config.lock().await;
        let external_host = construct_external_url(Some(req), &config, None)
            .await
            .ok()
            .as_ref()
            .and_then(url::Url::host)
            .map(|x| x.to_string());

        let parameters = ctx.parameters().await?;

        let setup_state = {
            let (users, targets) = {
                let p = &ctx.services().config_provider;
                let users = p.list_users().await?;
                let targets = p.list_targets().await?;
                (users, targets)
            };
            let user_is_admin = if let Some(ctx) = &auth_ctx {
                is_user_admin(ctx).await?
            } else {
                false
            };
            if user_is_admin {
                let state = SetupState {
                    has_targets: !targets.is_empty(),
                    has_users: users.len() > 1,
                    tutorial_dismissed: parameters.tutorial_dismissed,
                };
                if state.completed() { None } else { Some(state) }
            } else {
                None
            }
        };

        let live_user_id = auth_ctx.as_ref().and_then(|auth_ctx| match &auth_ctx.auth {
            RequestAuthorization::Session(SessionAuthorization::User { user_id, .. }) => {
                Some(*user_id)
            }
            _ => None,
        });
        let (needs_mfa_setup, otp_setup_enforced) = match live_user_id {
            Some(user_id) if parameters.mfa_enforcement != Parameters::MfaEnforcement::Off => {
                let enforced = ctx
                    .services()
                    .effective_mfa_enforcement(parameters, user_id)
                    .await?
                    != Parameters::MfaEnforcement::Off;
                let needs_setup = enforced
                    && ctx
                        .services()
                        .mfa_setup_required(parameters, user_id)
                        .await?;
                (needs_setup, enforced)
            }
            _ => (false, false),
        };

        let has_ldap = LdapServer::Entity::find()
            .one(&ctx.services().db)
            .await
            .context("loading LDAP servers")?
            .is_some();

        let fallback_host = external_host.clone();

        let protocol_external_hosts = if auth_ctx.is_some() {
            Some(ExternalHostsInfo {
                ssh: config
                    .store
                    .ssh
                    .external_host
                    .clone()
                    .or_else(|| fallback_host.clone()),
                http: config
                    .store
                    .http
                    .external_host
                    .clone()
                    .or_else(|| fallback_host.clone()),
                mysql: config
                    .store
                    .mysql
                    .external_host
                    .clone()
                    .or_else(|| fallback_host.clone()),
                postgres: config
                    .store
                    .postgres
                    .external_host
                    .clone()
                    .or_else(|| fallback_host.clone()),
                kubernetes: config
                    .store
                    .kubernetes
                    .external_host
                    .clone()
                    .or_else(|| fallback_host.clone()),
                vnc: config
                    .store
                    .vnc
                    .external_host
                    .clone()
                    .or_else(|| fallback_host.clone()),
                rdp: config
                    .store
                    .rdp
                    .external_host
                    .clone()
                    .or_else(|| fallback_host.clone()),
                socks: config
                    .store
                    .socks
                    .external_host
                    .clone()
                    .or_else(|| fallback_host.clone()),
            })
        } else {
            None
        };

        // Admin permissions for the UI, from the one shared loader (only if authenticated).
        let permission_set = match &auth_ctx {
            Some(ctx) => Some(warpgate_admin::api::admin_permission_set(ctx).await?),
            None => None,
        };
        let admin_permissions = permission_set.map(AdminPermissions::from);

        // Without a source, only syncs pushed through the API count: an old
        // failure from a source since removed would never clear
        let gitops_sync = if permission_set.is_some_and(AdminPermissionSet::is_admin) {
            latest_outcome(&ctx.services().db)
                .await
                .context("loading the latest GitOps sync")?
                .filter(|sync| parameters.gitops_source.is_some() || sync.source == REQUEST_SOURCE)
                .map(|sync| GitopsSyncInfo {
                    status: sync.status,
                    started_at: sync.started_at,
                    error: sync.error,
                })
        } else {
            None
        };

        let can_edit_config = admin_permissions.as_ref().is_some_and(|p| p.config_edit);
        let ssh_inactivity_timeout_seconds = admin_permissions
            .is_some()
            .then_some(parameters.ssh_inactivity_timeout_seconds);

        let should_prompt_analytics = {
            let instance_older_than_a_week = time::OffsetDateTime::now_utc()
                - parameters.instance_created_at
                >= time::Duration::weeks(1);

            can_edit_config
                && parameters.analytics_consent == Parameters::AnalyticsConsent::Undecided
                && setup_state.is_none()
                && instance_older_than_a_week
        };

        Ok(InstanceInfoResponse::Ok(Json(Info {
            version: auth_ctx.is_some().then(|| warpgate_version().to_string()),
            username: auth_ctx
                .as_ref()
                .and_then(|auth_ctx| auth_ctx.auth.username().map(ToString::to_string)),
            selected_target: session.get_target_name(),
            external_host,
            password_login_mode: parameters.password_login_mode,
            authorized_via_ticket: matches!(
                session.get_auth(),
                Some(SessionAuthorization::Ticket { .. })
            ),
            authorized_via_sso_with_single_logout: session
                .get_sso_login_state()
                .is_some_and(|state| state.supports_single_logout),
            local_logout_disabled: local_logout_disabled(session, &ctx.services().db).await?,
            external_hosts: protocol_external_hosts,
            ports: if auth_ctx.is_some() {
                PortsInfo {
                    ssh: if config.store.ssh.enable {
                        Some(config.store.ssh.external_port())
                    } else {
                        None
                    },
                    http: Some(config.store.http.external_port()),
                    mysql: if config.store.mysql.enable {
                        Some(config.store.mysql.external_port())
                    } else {
                        None
                    },
                    postgres: if config.store.postgres.enable {
                        Some(config.store.postgres.external_port())
                    } else {
                        None
                    },
                    kubernetes: if config.store.kubernetes.enable {
                        Some(config.store.kubernetes.external_port())
                    } else {
                        None
                    },
                    vnc: if config.store.vnc.enable {
                        Some(config.store.vnc.external_port())
                    } else {
                        None
                    },
                    rdp: if config.store.rdp.enable {
                        Some(config.store.rdp.external_port())
                    } else {
                        None
                    },
                    socks: config
                        .store
                        .socks
                        .available()
                        .then(|| config.store.socks.external_port()),
                }
            } else {
                PortsInfo {
                    ssh: None,
                    http: None,
                    mysql: None,
                    postgres: None,
                    kubernetes: None,
                    vnc: None,
                    rdp: None,
                    socks: None,
                }
            },
            control_plane_host: config
                .control_plane_host()
                .or_else(|| fallback_host.clone()),
            own_credential_management_allowed: parameters.allow_own_credential_management,
            ticket_self_service_enabled: parameters.ticket_self_service_enabled,
            ticket_max_duration_seconds: parameters.ticket_max_duration_seconds,
            ticket_max_uses: parameters.ticket_max_uses,
            ticket_require_description: parameters.ticket_require_description,
            ticket_request_show_all_targets: parameters.ticket_request_show_all_targets,
            target_click_action: parameters.target_click_action,
            open_targets_in_new_tab: parameters.open_targets_in_new_tab,
            max_api_token_duration_seconds: parameters.max_api_token_duration_seconds,
            web_clients_enabled: parameters.web_clients_enabled,
            needs_mfa_setup,
            otp_setup_enforced,
            setup_state,
            has_ldap: auth_ctx.is_some() && has_ldap,
            admin_permissions,
            running_on_ec2: if auth_ctx.is_some() {
                Some(warpgate_aws::check_ec2().await)
            } else {
                None
            },
            should_prompt_analytics,
            banner: parameters.banner.clone(),
            logo_etag: parameters.logo_etag(),
            show_session_menu: parameters.show_session_menu,
            config_warnings: can_edit_config.then(warnings),
            ssh_inactivity_timeout_seconds,
            gitops_sync,
        })))
    }

    #[oai(
        path = "/dismiss-tutorial",
        method = "post",
        operation_id = "dismiss_tutorial"
    )]
    async fn api_dismiss_tutorial(
        &self,
        ctx: Data<&UnauthenticatedRequestContext>,
        auth_ctx: Option<Data<&AuthenticatedRequestContext>>,
    ) -> poem::Result<DismissTutorialResponse> {
        // Dismissing the tutorial writes a global parameter, so gate it on `ConfigEdit`
        // specifically rather than "any admin role".
        let can_dismiss = if let Some(ctx) = &auth_ctx {
            warpgate_admin::api::admin_permission_set(ctx)
                .await
                .map_err(poem::error::InternalServerError)?
                .contains(AdminPermission::ConfigEdit)
        } else {
            false
        };

        if !can_dismiss {
            return Ok(DismissTutorialResponse::Forbidden);
        }

        let db = &ctx.services().db;
        let mut parameters = ctx.parameters().await?.clone().into_active_model();
        parameters.tutorial_dismissed = Set(true);
        Parameters::Entity::update(parameters)
            .exec(db)
            .await
            .context("updating parameters")?;

        Ok(DismissTutorialResponse::Done)
    }
}

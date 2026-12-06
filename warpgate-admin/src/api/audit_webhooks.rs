//! Destinations for generic JSON audit delivery. No network IO occurs here.
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, EntityTrait, QueryOrder, Set};
use serde::Serialize;
use uuid::Uuid;
use warpgate_common::{AdminPermission, WarpgateError};
use warpgate_db_entities::AuditWebhook;

use super::AdminContext;
#[derive(Object, Serialize)]
#[oai(rename = "AuditWebhook")]
pub struct AuditWebhookModel {
    pub id: Uuid,
    pub enabled: bool,
    pub events: Vec<String>,
    pub url: String,
    pub has_secret: bool,
}
impl From<AuditWebhook::Model> for AuditWebhookModel {
    fn from(model: AuditWebhook::Model) -> Self {
        Self {
            id: model.id,
            enabled: model.enabled,
            events: model.events.0,
            url: model.url,
            has_secret: model.secret.is_some_and(|s| !s.is_empty()),
        }
    }
}
#[derive(Object)]
pub struct CreateAuditWebhookRequest {
    /// Required HTTP(S) URL, at most 8192 bytes. No userinfo or fragment.
    pub url: String,
    /// Write-only HMAC secret, at most 4096 bytes. Empty means no signature.
    #[oai(write_only)]
    pub secret: Option<String>,
    pub enabled: Option<bool>,
    /// Exact versioned `_type` names; [] means all events, including future types.
    /// At most 256 nonempty names of 256 bytes, without whitespace or controls.
    pub events: Option<Vec<String>>,
}
#[derive(Object)]
pub struct UpdateAuditWebhookRequest {
    /// Omitted keeps the URL; empty is invalid. Same validation as create.
    pub url: Option<String>,
    /// Omitted keeps the secret, empty removes it, nonempty replaces it.
    #[oai(write_only)]
    pub secret: Option<String>,
    pub enabled: Option<bool>,
    /// Omitted keeps the filters; [] means all events. Same rules as create.
    pub events: Option<Vec<String>>,
}

fn validate(
    url: Option<&str>,
    secret: Option<&str>,
    events: Option<&[String]>,
) -> Result<(), WarpgateError> {
    if let Some(url) = url {
        let error = || WarpgateError::InvalidRequest("Invalid webhook URL".into());
        // Never propagate parser errors: a destination URL can itself contain credentials.
        let parsed = reqwest::Url::parse(url).map_err(|_| error())?;
        if url.len() > 8192
            || !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(error());
        }
    }
    if secret.is_some_and(|s| s.len() > 4096) {
        return Err(WarpgateError::InvalidRequest(
            "Webhook secret exceeds 4096 bytes".into(),
        ));
    }
    if events.is_some_and(|events| {
        events.len() > 256
            || events.iter().any(|e| {
                e.is_empty()
                    || e.len() > 256
                    || e.chars().any(|c| c.is_whitespace() || c.is_control())
            })
    }) {
        return Err(WarpgateError::InvalidRequest(
            "Webhook events require at most 256 nonempty names of at most 256 bytes without whitespace or controls".into(),
        ));
    }
    Ok(())
}
#[derive(ApiResponse)]
enum DetailResponse {
    #[oai(status = 200)]
    Ok(Json<AuditWebhookModel>),
    #[oai(status = 404)]
    NotFound,
}
#[derive(ApiResponse)]
enum CreateResponse {
    #[oai(status = 201)]
    Created(Json<AuditWebhookModel>),
}
#[derive(ApiResponse)]
enum DeleteResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}
pub struct ListApi;
#[OpenApi]
impl ListApi {
    #[oai(
        path = "/audit-webhooks",
        method = "get",
        operation_id = "get_audit_webhooks"
    )]
    async fn list(
        &self,
        admin: AdminContext,
    ) -> Result<Json<Vec<AuditWebhookModel>>, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let models = AuditWebhook::Entity::find()
            .order_by_asc(AuditWebhook::Column::Id)
            .all(&admin.services().db)
            .await?;
        Ok(Json(models.into_iter().map(Into::into).collect()))
    }

    #[oai(
        path = "/audit-webhooks",
        method = "post",
        operation_id = "create_audit_webhook"
    )]
    async fn create(
        &self,
        admin: AdminContext,
        Json(body): Json<CreateAuditWebhookRequest>,
    ) -> Result<CreateResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        validate(
            Some(&body.url),
            body.secret.as_deref(),
            body.events.as_deref(),
        )?;
        let model = AuditWebhook::ActiveModel {
            id: Set(Uuid::new_v4()),
            url: Set(body.url),
            secret: Set(body.secret.filter(|s| !s.is_empty())),
            enabled: Set(body.enabled.unwrap_or(true)),
            events: Set(AuditWebhook::EventTypes(body.events.unwrap_or_default())),
        }
        .insert(&admin.services().db)
        .await?;
        Ok(CreateResponse::Created(Json(model.into())))
    }
}
pub struct DetailApi;
#[OpenApi]
impl DetailApi {
    #[oai(
        path = "/audit-webhooks/:id",
        method = "get",
        operation_id = "get_audit_webhook"
    )]
    async fn get(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<DetailResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        match AuditWebhook::Entity::find_by_id(id)
            .one(&admin.services().db)
            .await?
        {
            Some(model) => Ok(DetailResponse::Ok(Json(model.into()))),
            None => Ok(DetailResponse::NotFound),
        }
    }

    /// Partial update: omitted fields retain their stored values.
    #[oai(
        path = "/audit-webhooks/:id",
        method = "put",
        operation_id = "update_audit_webhook"
    )]
    async fn update(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
        Json(body): Json<UpdateAuditWebhookRequest>,
    ) -> Result<DetailResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;
        let Some(existing) = AuditWebhook::Entity::find_by_id(id).one(db).await? else {
            return Ok(DetailResponse::NotFound);
        };
        validate(
            body.url.as_deref(),
            body.secret.as_deref(),
            body.events.as_deref(),
        )?;
        let mut model: AuditWebhook::ActiveModel = existing.into();
        if let Some(url) = body.url {
            model.url = Set(url);
        }
        if let Some(secret) = body.secret {
            model.secret = Set((!secret.is_empty()).then_some(secret));
        }
        if let Some(enabled) = body.enabled {
            model.enabled = Set(enabled);
        }
        if let Some(events) = body.events {
            model.events = Set(AuditWebhook::EventTypes(events));
        }
        let model = model.update(db).await?;
        Ok(DetailResponse::Ok(Json(model.into())))
    }

    #[oai(
        path = "/audit-webhooks/:id",
        method = "delete",
        operation_id = "delete_audit_webhook"
    )]
    async fn delete(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<DeleteResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let deleted = AuditWebhook::Entity::delete_by_id(id)
            .exec(&admin.services().db)
            .await?;
        Ok(if deleted.rows_affected == 0 {
            DeleteResponse::NotFound
        } else {
            DeleteResponse::Deleted
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use poem::{Endpoint, EndpointExt, IntoEndpoint, IntoResponse, Request};
    use poem_openapi::OpenApiService;
    use serde_json::{Value, json};
    use tokio::sync::Mutex;
    use warpgate_common::{GlobalParams, UserId, WarpgateConfig, WarpgateConfigStore};
    use warpgate_common_http::RequestAuthorization;
    use warpgate_common_http::auth::UnauthenticatedRequestContext;
    use warpgate_core::cluster::Cluster;
    use warpgate_core::login_protection::LoginProtectionService;
    use warpgate_core::rate_limiting::RateLimiterRegistry;
    use warpgate_core::recordings::SessionRecordings;
    use warpgate_core::{
        ApprovalRequestSink, AuthStateStore, DatabaseConfigProvider, SecretBackendRegistry,
        Services, State,
    };
    use warpgate_db_entities::{AdminRole, User, UserAdminRoleAssignment};

    use super::*;

    const URL: &str = "https://receiver.invalid/private-path?token=private-query";
    const BASE: &str = "/audit-webhooks";
    const OTHER_URL: &str = "https://other.invalid/new";
    const REPLACEMENT: &str = "replacement-key";
    const SECRET: &str = "private-hmac-key";

    // Exercise OpenAPI parsing, authorization, handlers and actual DB writes.
    async fn req(ep: &impl Endpoint, method: &str, path: &str, body: Value, status: u16) -> Value {
        let req = Request::builder()
            .method(method.parse().unwrap())
            .uri(path.parse().unwrap())
            .header("Content-Type", "application/json")
            .header("X-Warpgate-Token", "test")
            .body(body.to_string());
        let response = match ep.call(req).await {
            Ok(response) => response.into_response(),
            Err(error) => error.into_response(),
        };
        assert_eq!(response.status().as_u16(), status, "{method} {path}");
        let text = response.into_body().into_string().await.unwrap();
        if (200..300).contains(&status) {
            assert!(!text.contains(SECRET) && !text.contains(REPLACEMENT));
            assert!(!text.contains("\"secret\":"));
        }
        if text.is_empty() || status >= 400 {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap()
        }
    }

    #[tokio::test]
    async fn handlers_crud_validation_and_permissions() {
        // Use SQLite directly without starting production background jobs.
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_entities::Parameters::set_config_migration_values(Default::default());
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let params = GlobalParams::new(dir.join("warpgate.yaml"), false).unwrap();
        let cluster = Arc::new(Cluster::new(db.clone(), 8888).await.unwrap());
        let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let services = Services {
            recordings: Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id)),
            config: Arc::new(Mutex::new(WarpgateConfig {
                store: WarpgateConfigStore::default(),
            })),
            state: State::new(&db, &rate_limiter_registry, cluster.node_id),
            config_provider: Arc::new(DatabaseConfigProvider::new(&db).into()),
            auth_state_store: Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
                db: db.clone(),
                cluster: cluster.clone(),
            }))),
            admin_token: Arc::new(None),
            login_protection: Arc::new(LoginProtectionService::new(db.clone()).await.unwrap()),
            listener_status: Default::default(),
            secret_backends: Arc::new(SecretBackendRegistry::new(db.clone())),
            global_params: Arc::new(params),
            cluster,
            rate_limiter_registry,
            db,
        };
        let ctx = UnauthenticatedRequestContext::new(services.clone()).await;
        let ep = OpenApiService::new((ListApi, DetailApi), "test", "1")
            .into_endpoint()
            .data(ctx.to_authenticated(RequestAuthorization::AdminToken));
        let body = json!({"url": URL, "secret": SECRET});
        let created = req(&ep, "POST", BASE, body, 201).await;
        let id: Uuid = created["id"].as_str().unwrap().parse().unwrap();
        let path = format!("/audit-webhooks/{id}");
        assert_eq!(
            created,
            json!({"id": id, "url": URL, "has_secret": true, "enabled": true, "events": []})
        );
        let stored = || async {
            AuditWebhook::Entity::find_by_id(id)
                .one(&services.db)
                .await
                .unwrap()
                .unwrap()
        };
        let original = stored().await;
        assert_eq!(original.secret.as_deref(), Some(SECRET));
        assert_eq!(req(&ep, "GET", &path, json!(null), 200).await, created);
        assert_eq!(
            req(&ep, "GET", BASE, json!(null), 200).await,
            json!([created])
        );
        for mut body in [
            json!({"url": ""}),
            json!({"url": "invalid"}),
            json!({"url": "ftp://receiver.invalid"}),
            json!({"url": "https:///"}),
            json!({"url": "https://user@receiver.invalid"}),
            json!({"url": "https://:password@receiver.invalid"}),
            json!({"url": "https://receiver.invalid/#fragment"}),
            json!({"url": format!("https://receiver.invalid/{}", "a".repeat(8192))}),
            json!({"secret": "s".repeat(4097)}),
            json!({"events": [""]}),
            json!({"events": [" "]}),
            json!({"events": ["Event1\n"]}),
            json!({"events": ["a".repeat(257)]}),
            json!({"events": vec!["a"; 257]}),
        ] {
            req(&ep, "PUT", &path, body.clone(), 400).await;
            body.as_object_mut()
                .unwrap()
                .entry("url")
                .or_insert(json!(URL));
            req(&ep, "POST", BASE, body, 400).await;
            assert_eq!(stored().await, original);
        }
        let events = json!([
            "UserAuthenticated1",
            "TargetSessionStarted1",
            "FutureEvent2"
        ]);
        let body = json!({"enabled": false, "events": events});
        req(&ep, "PUT", &path, body, 200).await;
        for (body, url, secret) in [
            (json!({}), URL, Some(SECRET)),
            (json!({"url": OTHER_URL}), OTHER_URL, Some(SECRET)),
            (
                json!({"url": URL, "secret": REPLACEMENT}),
                URL,
                Some(REPLACEMENT),
            ),
            (json!({"secret": ""}), URL, None),
            (json!({"secret": SECRET}), URL, Some(SECRET)),
        ] {
            let response = req(&ep, "PUT", &path, body, 200).await;
            assert_eq!(
                response,
                json!({"id": id, "url": url, "has_secret": secret.is_some(), "enabled": false, "events": events})
            );
            let model = stored().await;
            assert_eq!(
                (model.url.as_str(), model.secret.as_deref(), model.enabled),
                (url, secret, false)
            );
            assert_eq!(json!(model.events.0), events);
        }
        let body = json!({"enabled": true, "events": []});
        req(&ep, "PUT", &path, body, 200).await;
        assert_eq!(stored().await, original);
        // A real admin principal with other admin permissions but no ConfigEdit.
        let user_id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(user_id),
            username: Set("webhook-reader".into()),
            credential_policy: Set(json!({})),
            description: Set(String::new()),
            allowed_ip_ranges: Set(json!(null)),
            ..Default::default()
        }
        .insert(&services.db)
        .await
        .unwrap();
        let mut role: AdminRole::ActiveModel = AdminRole::Entity::find()
            .one(&services.db)
            .await
            .unwrap()
            .unwrap()
            .into();
        let role_id = Uuid::new_v4();
        role.id = Set(role_id);
        role.name = Set("webhook-no-config".into());
        role.builtin = Set(false);
        role.config_edit = Set(false);
        role.sessions_view = Set(true);
        role.insert(&services.db).await.unwrap();
        UserAdminRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            admin_role_id: Set(role_id),
        }
        .insert(&services.db)
        .await
        .unwrap();
        let denied = OpenApiService::new((ListApi, DetailApi), "test", "1")
            .into_endpoint()
            .data(ctx.to_authenticated(RequestAuthorization::UserToken {
                user_id,
                username: "webhook-reader".into(),
            }));
        for (method, target, body) in [
            ("GET", BASE, json!(null)),
            ("GET", path.as_str(), json!(null)),
            ("POST", BASE, json!({"url": URL})),
            ("PUT", path.as_str(), json!({"enabled": false})),
            ("DELETE", path.as_str(), json!(null)),
        ] {
            req(&denied, method, target, body, 403).await;
        }
        assert_eq!(stored().await, original);
        req(&ep, "DELETE", &path, json!(null), 204).await;
        for method in ["GET", "PUT", "DELETE"] {
            req(&ep, method, &path, json!({}), 404).await;
        }
        assert_eq!(req(&ep, "GET", BASE, json!(null), 200).await, json!([]));
        // Exact byte/count limits are accepted, including multibyte values.
        for body in [
            json!({"url": "http://[::1]:1/hook"}),
            json!({"url": "http://[::1]:1/hook", "secret": "", "enabled": false, "events": ["FutureEvent2"]}),
            json!({"url": format!("https://receiver.invalid/{}", "a".repeat(8192 - 25)), "secret": "é".repeat(2048), "events": vec!["é".repeat(128); 256]}),
        ] {
            let created = req(&ep, "POST", BASE, body.clone(), 201).await;
            assert_eq!(
                created,
                json!({
                    "id": created["id"], "url": body["url"],
                    "events": body.get("events").cloned().unwrap_or(json!([])),
                    "enabled": body.get("enabled").cloned().unwrap_or(json!(true)),
                    "has_secret": !body["secret"].as_str().unwrap_or_default().is_empty()
                })
            );
        }
    }
}

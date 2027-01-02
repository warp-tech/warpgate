use std::collections::HashMap;
use std::fmt::Display;
use std::str::FromStr;

use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi, Union};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, EntityTrait, ModelTrait, Set,
    TryIntoModel,
};
use serde::Serialize;
use uuid::Uuid;
use warpgate_common::secrets::{validate_backend_name, validate_tag_filter};
use warpgate_common::{
    AdminPermission, BackendItem, BackendType, Health, ItemVersion, Listing, SSHTargetAuth,
    SecretBackendAuth, SecretError, SecretRef, SecretResolver as _, StoredSecret, StoredSecrets,
    TargetOptions, WarpgateError, natural_cmp,
};
use warpgate_core::resources::audit::{self, Audited, ComparableValues, RowKind, Subject};
use warpgate_db_entities::{SecretBackend, SshClientKey, SsoProvider, Target};

use super::AdminContext;
use crate::api::common::is_unique_violation;

#[derive(Serialize, Object)]
#[oai(rename = "SecretBackend")]
pub struct SecretBackendModel {
    pub id: Uuid,
    pub name: String,
    pub backend_type: BackendType,
    pub address: String,
    pub namespace: Option<String>,
    pub auth: SecretBackendAuth,
    pub tls_skip_verify: bool,
    pub allowed_paths: Vec<String>,
    pub allowed_tags: Vec<String>,
}

impl From<SecretBackend::Model> for SecretBackendModel {
    fn from(model: SecretBackend::Model) -> Self {
        Self {
            allowed_paths: model.allowed_paths(),
            allowed_tags: model.allowed_tags(),
            auth: model.auth.redacted(),
            id: model.id,
            name: model.name,
            backend_type: model.backend_type,
            address: model.address,
            namespace: model.namespace,
            tls_skip_verify: model.tls_skip_verify,
        }
    }
}

/// The audit log compares the fields of `SecretBackendModel`, with the stored
/// `auth` secret as a credential
struct Audit<'a>(&'a SecretBackend::Model);

impl Audited for Audit<'_> {
    fn subject(&self) -> Subject {
        Subject::Row(RowKind::SecretBackend, self.0.id)
    }

    fn name(&self) -> String {
        self.0.name.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        _db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let redacted = SecretBackendModel::from(self.0.clone());
        let stored = SecretBackendModel {
            auth: self.0.auth.clone(),
            ..self.0.clone().into()
        };
        audit::columns(&stored, &redacted)
    }
}

#[derive(Object)]
#[oai(rename = "SecretBackendSummary")]
pub struct SecretBackendSummary {
    pub id: Uuid,
    pub name: String,
    pub backend_type: BackendType,
}

impl From<SecretBackend::Model> for SecretBackendSummary {
    fn from(model: SecretBackend::Model) -> Self {
        Self {
            id: model.id,
            name: model.name,
            backend_type: model.backend_type,
        }
    }
}

#[derive(Object)]
pub struct SecretBackendRequest {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    pub name: String,
    pub backend_type: BackendType,
    #[oai(validator(min_length = 1, max_length = 2048))]
    pub address: String,
    #[oai(validator(min_length = 1, max_length = 255))]
    pub namespace: Option<String>,
    pub auth: SecretBackendAuth,
    #[oai(default)]
    pub tls_skip_verify: bool,
    /// Allowed path prefixes, matched on whole segments: `mount/path` for KV secrets,
    /// `mount/sign/role` for SSH signing, an exact name for Azure Key Vault. Empty
    /// allows any
    #[oai(default, validator(max_items = 256, max_length = 1024))]
    pub allowed_paths: Vec<String>,
    /// Tags that allow items in addition to `allowed_paths`: `key=value` for an exact
    /// tag, `key` for any value. These are Azure Key Vault tags or the custom metadata
    /// of a KV v2 entry
    #[oai(default, validator(max_items = 256, max_length = 1024))]
    pub allowed_tags: Vec<String>,
}

const NOT_AUTHORISED: &str =
    "Reachable, but not authorised to list. Only items it is granted individually can be read.";

#[derive(Object)]
pub struct CheckHealthResponse {
    pub error: Option<String>,
    /// The credentials work but may not list anything
    pub warning: Option<String>,
}

#[derive(Object)]
pub struct SecretBackendTestRequest {
    /// The saved backend that is being edited. Its login secret replaces a blank one if
    /// the address is unchanged
    pub id: Option<Uuid>,
    pub backend: SecretBackendRequest,
}

#[derive(Object)]
pub struct ListingResponse {
    pub items: Vec<BackendItem>,
    /// More items exist than are listed
    pub truncated: bool,
    /// Parts of the backend that Warpgate has no permission to list
    pub skipped: Vec<String>,
    /// Why the backend could not be listed
    pub error: Option<String>,
}

impl From<Result<Listing, SecretError>> for ListingResponse {
    fn from(result: Result<Listing, SecretError>) -> Self {
        match result {
            Ok(listing) => Self {
                items: listing.items,
                truncated: listing.truncated,
                skipped: listing.skipped,
                error: None,
            },
            Err(e) => Self {
                items: vec![],
                truncated: false,
                skipped: vec![],
                error: Some(e.to_string()),
            },
        }
    }
}

#[derive(Object)]
pub struct ItemDetailsResponse {
    pub versions: Vec<ItemVersion>,
    pub fields: Vec<String>,
    pub error: Option<String>,
}

#[derive(ApiResponse)]
enum ListingApiResponse {
    #[oai(status = 200)]
    Ok(Json<ListingResponse>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum ItemDetailsApiResponse {
    #[oai(status = 200)]
    Ok(Json<ItemDetailsResponse>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(Object)]
pub struct TestResolveRequest {
    #[oai(validator(max_length = 1024))]
    pub reference: String,
}

#[derive(Object)]
pub struct SecretReferenceUsageTarget {
    pub id: warpgate_common::TargetId,
    pub name: String,
}

#[derive(Object)]
pub struct SecretReferenceUsageSshClientKey {
    pub id: warpgate_common::SshClientKeyId,
    pub label: String,
}

#[derive(Object)]
pub struct SecretReferenceUsageSsoProvider {
    pub id: Uuid,
    pub name: String,
}

#[derive(Union)]
#[oai(discriminator_name = "kind", one_of)]
pub enum SecretReferenceUsageInstance {
    Target(SecretReferenceUsageTarget),
    SshClientKey(SecretReferenceUsageSshClientKey),
    SsoProvider(SecretReferenceUsageSsoProvider),
}

impl Display for SecretReferenceUsageInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Target(target) => write!(f, "target '{}'", target.name),
            Self::SshClientKey(key) => write!(f, "SSH client key '{}'", key.label),
            Self::SsoProvider(provider) => write!(f, "SSO provider '{}'", provider.name),
        }
    }
}

#[derive(Object)]
pub struct SecretReferenceUsage {
    pub reference: String,
    pub backend: String,
    pub usages: Vec<SecretReferenceUsageInstance>,
}

#[derive(ApiResponse)]
enum GetSecretBackendsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SecretBackendModel>>),
}

#[derive(ApiResponse)]
enum GetSecretBackendsSummaryResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SecretBackendSummary>>),
}

#[derive(ApiResponse)]
enum GetSecretBackendResponse {
    #[oai(status = 200)]
    Ok(Json<Box<SecretBackendModel>>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum CreateSecretBackendResponse {
    #[oai(status = 201)]
    Created(Json<SecretBackendModel>),
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum UpdateSecretBackendResponse {
    #[oai(status = 200)]
    Ok(Json<SecretBackendModel>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum DeleteSecretBackendResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum CheckHealthApiResponse {
    #[oai(status = 200)]
    Ok(Json<CheckHealthResponse>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum TestResolveApiResponse {
    /// The reference resolved; the value itself is never returned
    #[oai(status = 204)]
    Resolved,
    #[oai(status = 400)]
    BadRequest(Json<String>),
    /// The path is outside the backend's allowed prefixes
    #[oai(status = 403)]
    Forbidden(Json<String>),
    /// No such backend, secret or field
    #[oai(status = 404)]
    NotFound(Json<String>),
    /// The backend could not be reached or refused the request
    #[oai(status = 502)]
    BadGateway(Json<String>),
}

impl From<SecretError> for TestResolveApiResponse {
    fn from(error: SecretError) -> Self {
        let message = Json(error.to_string());
        match error {
            SecretError::InvalidRef(_)
            | SecretError::InvalidBackendName(_)
            | SecretError::InvalidSshSigningRequest(_) => Self::BadRequest(message),
            SecretError::PathNotAllowed { .. } => Self::Forbidden(message),
            SecretError::BackendNotConfigured { .. } | SecretError::NotFound { .. } => {
                Self::NotFound(message)
            }
            SecretError::Backend(_) | SecretError::SshSigning { .. } => Self::BadGateway(message),
        }
    }
}

#[derive(ApiResponse)]
enum GetSecretReferenceUsageResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SecretReferenceUsage>>),
    #[oai(status = 404)]
    NotFound,
}

const NAME_TAKEN: &str = "A secret backend with this name already exists";

/// Whether a stored login secret may be sent to the server in `body`
fn same_destination(existing: &SecretBackend::Model, body: &SecretBackendRequest) -> bool {
    // Every field is listed so that a new one does not compile until it
    // is either compared or ignored here
    let SecretBackend::Model {
        address,
        namespace,
        auth,
        tls_skip_verify,
        id: _,
        name: _,
        backend_type: _,
        allowed_paths: _,
        allowed_tags: _,
    } = existing;
    *address == body.address
        && *namespace == body.namespace
        && auth.redacted() == body.auth.redacted()
        && (*tls_skip_verify || !body.tls_skip_verify)
}

fn update_active_model(
    model: &mut SecretBackend::ActiveModel,
    body: &SecretBackendRequest,
    existing: Option<&SecretBackend::Model>,
) -> Result<(), WarpgateError> {
    validate_backend_name(&body.name)?;
    for entry in &body.allowed_tags {
        validate_tag_filter(entry).map_err(WarpgateError::InvalidRequest)?;
    }
    if existing.is_some_and(|e| !e.backend_type.is_compatible_with(body.backend_type)) {
        return Err(WarpgateError::InvalidRequest(
            "A backend cannot be changed between Vault / OpenBao and Azure Key Vault".into(),
        ));
    }
    if body.auth.connection(body.backend_type).is_none() {
        return Err(WarpgateError::InvalidRequest(
            "This authentication method does not apply to this backend type".into(),
        ));
    }
    if body.backend_type == BackendType::AzureKeyVault
        && (body.namespace.is_some() || body.tls_skip_verify)
    {
        return Err(WarpgateError::InvalidRequest(
            "Azure Key Vault backends take no namespace and always verify TLS".into(),
        ));
    }

    // A blank login secret keeps the stored one. A caller must not be able to
    // redirect it to another server or to an unverified connection
    let stored = existing.and_then(|existing| existing.auth.secret());
    let same_destination = existing.is_some_and(|existing| same_destination(existing, body));

    let mut auth = body.auth.clone();
    if let Some(provided_secret) = auth.secret_mut() {
        let provided_value = provided_secret.stored_value();
        *provided_secret = if !provided_value.is_empty() {
            StoredSecret::encrypted(provided_value.to_owned())?
        } else if let Some(stored) = stored.filter(|_| same_destination) {
            stored.clone()
        } else {
            return Err(WarpgateError::InvalidRequest(
                if stored.is_some() {
                    "The login secret is required when changing the address, namespace or authentication settings, or disabling TLS verification"
                } else {
                    "The login secret is required for this authentication method"
                }
                .into(),
            ));
        };
    }

    model.name = Set(body.name.clone());
    model.backend_type = Set(body.backend_type);
    model.address = Set(body.address.clone());
    model.namespace = Set(body.namespace.clone());
    model.auth = Set(auth);
    model.tls_skip_verify = Set(body.tls_skip_verify);
    model.allowed_paths = Set(body.allowed_paths.join("\n"));
    model.allowed_tags = Set(body.allowed_tags.join("\n"));
    Ok(())
}

/// A blank login secret is taken from the saved backend
fn draft_backend(
    draft: &SecretBackendRequest,
    existing: Option<&SecretBackend::Model>,
) -> Result<SecretBackend::Model, WarpgateError> {
    // Managed identity and service account tokens do not come from the form. A draft
    // could send one to any address
    if draft.auth.secret().is_none() && !existing.is_some_and(|e| same_destination(e, draft)) {
        return Err(WarpgateError::InvalidRequest(
            "Save this backend before previewing it: it signs in with an identity of Warpgate's own, which is only sent to the saved address"
                .into(),
        ));
    }
    let mut model = SecretBackend::ActiveModel {
        id: Set(Uuid::nil()),
        ..Default::default()
    };
    update_active_model(&mut model, draft, existing)?;
    Ok(model.try_into_model()?)
}

fn check_signing_still_possible(
    updated: &SecretBackend::Model,
    certificate_targets: &[SecretReferenceUsageInstance],
) -> Result<(), WarpgateError> {
    if updated.refuses_signing() && !certificate_targets.is_empty() {
        return Err(WarpgateError::InvalidRequest(format!(
            "SSH signing roles have no tags, so an allowed path is needed (such as ssh/sign/role) for: {}",
            certificate_targets
                .into_iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    Ok(())
}

#[derive(Default)]
struct BackendUsage {
    references: HashMap<SecretRef, Vec<SecretReferenceUsageInstance>>,
    /// SSH targets that log in with certificates from this backend
    certificate_targets: Vec<SecretReferenceUsageInstance>,
}

impl BackendUsage {
    fn is_empty(&self) -> bool {
        self.references.is_empty() && self.certificate_targets.is_empty()
    }

    fn in_use_message(&self) -> String {
        format!(
            "This secret backend is used by {}",
            self.references
                .values()
                .flatten()
                .chain(&self.certificate_targets)
                .into_iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

async fn usage_of_backend(
    db: &DatabaseConnection,
    backend_name: &str,
) -> Result<BackendUsage, WarpgateError> {
    let mut usage = BackendUsage::default();
    let mut add = |reference: SecretRef, user: SecretReferenceUsageInstance| {
        if reference.backend == backend_name {
            usage.references.entry(reference).or_default().push(user);
        }
    };

    for target in Target::Entity::find().all(db).await? {
        let Ok(target) = warpgate_common::Target::try_from(target) else {
            continue;
        };
        let user = || {
            SecretReferenceUsageInstance::Target(SecretReferenceUsageTarget {
                id: target.id,
                name: target.name.clone(),
            })
        };
        for reference in target.options.secret_references() {
            add(reference, user());
        }
        if let TargetOptions::Ssh(ssh) = &target.options
            && let SSHTargetAuth::Certificate(auth) = &ssh.auth
            && auth.backend == backend_name
        {
            usage.certificate_targets.push(user());
        }
    }
    for key in SshClientKey::Entity::find().all(db).await? {
        if let Some(reference) = key.secret_key.as_reference() {
            add(
                reference.clone(),
                SecretReferenceUsageInstance::SshClientKey(SecretReferenceUsageSshClientKey {
                    id: key.id,
                    label: key.label,
                }),
            );
        }
    }
    for provider in SsoProvider::Entity::find().all(db).await? {
        for reference in provider.config.provider.secret_references() {
            add(
                reference,
                SecretReferenceUsageInstance::SsoProvider(SecretReferenceUsageSsoProvider {
                    id: provider.id,
                    name: provider.name.clone(),
                }),
            );
        }
    }
    Ok(usage)
}

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(
        path = "/secret-backends",
        method = "get",
        operation_id = "get_secret_backends"
    )]
    async fn api_get_secret_backends(
        &self,
        admin: AdminContext,
    ) -> Result<GetSecretBackendsResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let mut backends = SecretBackend::Entity::find()
            .all(&admin.services().db)
            .await?;
        backends.sort_by(|a, b| natural_cmp(&a.name, &b.name));
        Ok(GetSecretBackendsResponse::Ok(Json(
            backends.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/secret-backends/summary",
        method = "get",
        operation_id = "get_secret_backends_summary"
    )]
    async fn api_get_secret_backends_summary(
        &self,
        admin: AdminContext,
    ) -> Result<GetSecretBackendsSummaryResponse, WarpgateError> {
        let mut backends = SecretBackend::Entity::find()
            .all(&admin.services().db)
            .await?;
        backends.sort_by(|a, b| natural_cmp(&a.name, &b.name));
        Ok(GetSecretBackendsSummaryResponse::Ok(Json(
            backends.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/secret-backends",
        method = "post",
        operation_id = "create_secret_backend"
    )]
    async fn api_create_secret_backend(
        &self,
        admin: AdminContext,
        body: Json<SecretBackendRequest>,
    ) -> Result<CreateSecretBackendResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;

        let mut model = SecretBackend::ActiveModel {
            id: Set(Uuid::new_v4()),
            ..Default::default()
        };
        update_active_model(&mut model, &body, None)?;
        match model.insert(db).await {
            Ok(model) => {
                audit::created(db, admin.changed_by(), &Audit(&model)).await;
                Ok(CreateSecretBackendResponse::Created(Json(model.into())))
            }
            Err(e) if is_unique_violation(&e) => Ok(CreateSecretBackendResponse::Conflict(Json(
                NAME_TAKEN.into(),
            ))),
            Err(e) => Err(e.into()),
        }
    }

    #[oai(
        path = "/secret-backends/:id",
        method = "get",
        operation_id = "get_secret_backend"
    )]
    async fn api_get_secret_backend(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<GetSecretBackendResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;

        let Some(backend) = SecretBackend::Entity::find_by_id(id)
            .one(&admin.services().db)
            .await?
        else {
            return Ok(GetSecretBackendResponse::NotFound);
        };
        Ok(GetSecretBackendResponse::Ok(Json(Box::new(backend.into()))))
    }

    #[oai(
        path = "/secret-backends/:id",
        method = "put",
        operation_id = "update_secret_backend"
    )]
    async fn api_update_secret_backend(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
        body: Json<SecretBackendRequest>,
    ) -> Result<UpdateSecretBackendResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;

        let Some(existing) = SecretBackend::Entity::find_by_id(id).one(db).await? else {
            return Ok(UpdateSecretBackendResponse::NotFound);
        };
        let usage = usage_of_backend(db, &existing.name).await?;
        if existing.name != body.name && !usage.is_empty() {
            return Ok(UpdateSecretBackendResponse::Conflict(Json(
                usage.in_use_message(),
            )));
        }

        let mut model: SecretBackend::ActiveModel = existing.clone().into();
        update_active_model(&mut model, &body, Some(&existing))?;
        check_signing_still_possible(&model.clone().try_into_model()?, &usage.certificate_targets)?;
        match model.update(db).await {
            Ok(model) => {
                audit::updated(db, admin.changed_by(), &Audit(&existing), &Audit(&model)).await;
                Ok(UpdateSecretBackendResponse::Ok(Json(model.into())))
            }
            Err(e) if is_unique_violation(&e) => Ok(UpdateSecretBackendResponse::Conflict(Json(
                NAME_TAKEN.into(),
            ))),
            Err(e) => Err(e.into()),
        }
    }

    #[oai(
        path = "/secret-backends/:id",
        method = "delete",
        operation_id = "delete_secret_backend"
    )]
    async fn api_delete_secret_backend(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<DeleteSecretBackendResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let db = &admin.services().db;

        let Some(model) = SecretBackend::Entity::find_by_id(id).one(db).await? else {
            return Ok(DeleteSecretBackendResponse::NotFound);
        };
        let usage = usage_of_backend(db, &model.name).await?;
        if !usage.is_empty() {
            return Ok(DeleteSecretBackendResponse::Conflict(Json(
                usage.in_use_message(),
            )));
        }
        model.clone().delete(db).await?;
        audit::deleted(admin.changed_by(), &Audit(&model));
        Ok(DeleteSecretBackendResponse::Deleted)
    }

    #[oai(
        path = "/secret-backends/:id/health",
        method = "post",
        operation_id = "check_secret_backend_health"
    )]
    async fn api_check_backend_health(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<CheckHealthApiResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let services = admin.services();

        let Some(model) = SecretBackend::Entity::find_by_id(id)
            .one(&services.db)
            .await?
        else {
            return Ok(CheckHealthApiResponse::NotFound);
        };

        let (error, warning) = match services.secret_backends.health_of(&model.name).await {
            Ok(Health::Healthy) => (None, None),
            Ok(Health::NotAuthorised) => (None, Some(NOT_AUTHORISED.to_owned())),
            Err(e) => (Some(e.to_string()), None),
        };
        Ok(CheckHealthApiResponse::Ok(Json(CheckHealthResponse {
            error,
            warning,
        })))
    }

    /// Lists the items of an unsaved configuration, without secret values
    #[oai(
        path = "/secret-backends/test",
        method = "post",
        operation_id = "test_secret_backend"
    )]
    async fn api_test_secret_backend(
        &self,
        admin: AdminContext,
        body: Json<SecretBackendTestRequest>,
    ) -> Result<ListingApiResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let services = admin.services();

        let existing = match body.id {
            Some(id) => {
                let Some(model) = SecretBackend::Entity::find_by_id(id)
                    .one(&services.db)
                    .await?
                else {
                    return Ok(ListingApiResponse::NotFound);
                };
                Some(model)
            }
            None => None,
        };
        let draft = draft_backend(&body.backend, existing.as_ref())?;
        Ok(ListingApiResponse::Ok(Json(
            services.secret_backends.preview(&draft).await.into(),
        )))
    }

    /// Lists the enabled items that the filters allow, without secret values
    #[oai(
        path = "/secret-backends/:id/items",
        method = "get",
        operation_id = "list_secret_backend_items"
    )]
    async fn api_list_secret_backend_items(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<ListingApiResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;
        let services = admin.services();

        let Some(model) = SecretBackend::Entity::find_by_id(id)
            .one(&services.db)
            .await?
        else {
            return Ok(ListingApiResponse::NotFound);
        };
        Ok(ListingApiResponse::Ok(Json(
            services.secret_backends.list_of(&model.name).await.into(),
        )))
    }

    /// Lists the versions of a secret. With `fields`, also lists the keys of its JSON
    /// value
    #[oai(
        path = "/secret-backends/:id/item-details",
        method = "get",
        operation_id = "get_secret_backend_item_details"
    )]
    async fn api_get_secret_backend_item_details(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
        #[oai(validator(min_length = 1, max_length = 1024))] Query(name): Query<String>,
        /// Azure Key Vault only. The version to read `fields` from, the newest by
        /// default
        #[oai(validator(max_length = 64, pattern = r"^[A-Za-z0-9]+$"))]
        Query(version): Query<Option<String>>,
        Query(fields): Query<Option<bool>>,
    ) -> Result<ItemDetailsApiResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;
        let services = admin.services();

        let Some(model) = SecretBackend::Entity::find_by_id(id)
            .one(&services.db)
            .await?
        else {
            return Ok(ItemDetailsApiResponse::NotFound);
        };
        let details = services
            .secret_backends
            .details_of(
                &model.name,
                &name,
                version.as_deref(),
                fields.unwrap_or(false),
            )
            .await;
        Ok(ItemDetailsApiResponse::Ok(Json(match details {
            Ok(details) => ItemDetailsResponse {
                versions: details.versions,
                fields: details.fields,
                error: None,
            },
            Err(e) => ItemDetailsResponse {
                versions: vec![],
                fields: vec![],
                error: Some(e.to_string()),
            },
        })))
    }

    #[oai(
        path = "/secret-backends/resolve-test",
        method = "post",
        operation_id = "test_secret_resolve"
    )]
    async fn api_test_secret_resolve(
        &self,
        admin: AdminContext,
        body: Json<TestResolveRequest>,
    ) -> Result<TestResolveApiResponse, WarpgateError> {
        // Currently Target.svelte and Parameters.svelte are the only views where it's used
        admin.require(AdminPermission::TargetsEdit)?;

        let secret_ref = match SecretRef::from_str(&body.reference) {
            Ok(r) => r,
            Err(e) => return Ok(e.into()),
        };
        Ok(
            match admin.services().secret_backends.resolve(&secret_ref).await {
                Ok(_) => TestResolveApiResponse::Resolved,
                Err(e) => e.into(),
            },
        )
    }

    #[oai(
        path = "/secret-backends/:id/usage",
        method = "get",
        operation_id = "get_secret_reference_usage"
    )]
    async fn api_get_secret_reference_usage(
        &self,
        Path(id): Path<Uuid>,
        admin: AdminContext,
    ) -> Result<GetSecretReferenceUsageResponse, WarpgateError> {
        // Currently Target.svelte and Parameters.svelte are the only views where it's used
        admin.require(AdminPermission::TargetsEdit)?;
        let services = admin.services();

        let Some(model) = SecretBackend::Entity::find_by_id(id)
            .one(&services.db)
            .await?
        else {
            return Ok(GetSecretReferenceUsageResponse::NotFound);
        };

        let mut usage: Vec<SecretReferenceUsage> = usage_of_backend(&services.db, &model.name)
            .await?
            .references
            .into_iter()
            .map(|(reference, usages)| SecretReferenceUsage {
                backend: model.name.clone(),
                reference: reference.to_string(),
                usages,
            })
            .collect();

        usage.sort_by(|a, b| a.reference.cmp(&b.reference));
        Ok(GetSecretReferenceUsageResponse::Ok(Json(usage)))
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::ActiveValue;
    use uuid::Uuid;
    use warpgate_common::secrets::{
        BackendType, SecretBackendAuth, VaultAppRoleAuth, VaultTokenAuth,
    };
    use warpgate_common::{
        AzureCredentials, AzureKeyVaultAuth, VaultKubernetesAuth, WarpgateError,
    };
    use warpgate_db_entities::SecretBackend;

    use super::{
        SecretBackendRequest, SecretReferenceUsageInstance, SecretReferenceUsageTarget,
        check_signing_still_possible, draft_backend, update_active_model,
    };

    fn stored() -> SecretBackend::Model {
        SecretBackend::Model {
            id: Uuid::nil(),
            name: "vault".into(),
            backend_type: BackendType::Vault,
            address: "https://vault.example".into(),
            namespace: None,
            auth: token("stored-token"),
            tls_skip_verify: false,
            allowed_paths: String::new(),
            allowed_tags: String::new(),
        }
    }

    fn token(token: &str) -> SecretBackendAuth {
        SecretBackendAuth::Token(VaultTokenAuth {
            token: token.to_owned().into(),
        })
    }

    /// Updates `stored` with a blank token and `edit` applied. Returns the
    /// saved token, or `None` if the update is refused
    fn update(
        stored: &SecretBackend::Model,
        edit: impl FnOnce(&mut SecretBackendRequest),
    ) -> Option<String> {
        let mut body = SecretBackendRequest {
            name: stored.name.clone(),
            backend_type: stored.backend_type,
            address: stored.address.clone(),
            namespace: stored.namespace.clone(),
            auth: token(""),
            tls_skip_verify: stored.tls_skip_verify,
            allowed_paths: vec![],
            allowed_tags: vec![],
        };
        edit(&mut body);
        let mut model = SecretBackend::ActiveModel::default();
        update_active_model(&mut model, &body, Some(stored)).ok()?;
        let ActiveValue::Set(auth) = model.auth else {
            return None;
        };
        auth.secret().map(|s| s.stored_value().to_owned())
    }

    #[test]
    fn a_blank_login_secret_keeps_the_stored_one() {
        let kept = Some("stored-token".to_owned());
        assert_eq!(update(&stored(), |_| {}), kept);
        assert_eq!(update(&stored(), |b| b.name = "renamed".into()), kept);
        assert_eq!(
            update(&stored(), |b| b.allowed_paths = vec!["kv/a".into()]),
            kept
        );
        assert_eq!(
            update(&stored(), |b| b.allowed_tags = vec!["team=a".into()]),
            kept
        );

        let unverified = SecretBackend::Model {
            tls_skip_verify: true,
            ..stored()
        };
        assert_eq!(update(&unverified, |b| b.tls_skip_verify = false), kept);
    }

    #[test]
    fn a_stored_login_secret_does_not_follow_a_change_of_destination() {
        assert_eq!(
            update(&stored(), |b| b.address =
                "https://elsewhere.example".into()),
            None
        );
        assert_eq!(
            update(&stored(), |b| b.namespace = Some("other".into())),
            None
        );
        assert_eq!(update(&stored(), |b| b.tls_skip_verify = true), None);
    }

    #[test]
    fn a_stored_login_secret_does_not_follow_a_change_of_auth_settings() {
        let approle = |mount: Option<&str>, secret_id: &str| {
            SecretBackendAuth::AppRole(VaultAppRoleAuth {
                role_id: "role".into(),
                secret_id: secret_id.to_owned().into(),
                mount: mount.map(Into::into),
            })
        };
        let stored = SecretBackend::Model {
            auth: approle(None, "stored-secret-id"),
            ..stored()
        };
        assert_eq!(
            update(&stored, |b| b.auth = approle(None, "")),
            Some("stored-secret-id".into())
        );
        assert_eq!(
            update(&stored, |b| b.auth = approle(Some("other"), "")),
            None
        );
        assert_eq!(update(&stored, |_| {}), None);
    }

    fn request(backend_type: BackendType, auth: SecretBackendAuth) -> SecretBackendRequest {
        SecretBackendRequest {
            name: "b".into(),
            backend_type,
            address: "https://v.vault.azure.net".into(),
            namespace: None,
            auth,
            tls_skip_verify: false,
            allowed_paths: vec![],
            allowed_tags: vec![],
        }
    }

    fn azure() -> SecretBackendAuth {
        SecretBackendAuth::Azure(AzureKeyVaultAuth {
            credentials: AzureCredentials::ManagedIdentity(Default::default()),
        })
    }

    fn kubernetes() -> SecretBackendAuth {
        SecretBackendAuth::Kubernetes(VaultKubernetesAuth {
            role: "r".into(),
            mount: None,
        })
    }

    fn apply(body: &SecretBackendRequest) -> Result<(), WarpgateError> {
        update_active_model(&mut Default::default(), body, None)
    }

    #[test]
    fn auth_method_must_match_the_backend_type() {
        assert!(apply(&request(BackendType::AzureKeyVault, azure())).is_ok());
        assert!(apply(&request(BackendType::Vault, kubernetes())).is_ok());
        assert!(apply(&request(BackendType::Vault, azure())).is_err());
        assert!(apply(&request(BackendType::AzureKeyVault, kubernetes())).is_err());
    }

    #[test]
    fn the_type_only_changes_between_vault_and_openbao() {
        let change = |from: SecretBackendRequest, to: SecretBackendRequest| {
            let saved = SecretBackend::Model {
                backend_type: from.backend_type,
                auth: from.auth,
                ..stored()
            };
            update_active_model(&mut Default::default(), &to, Some(&saved)).is_ok()
        };
        let vault = || request(BackendType::Vault, kubernetes());
        let openbao = || request(BackendType::OpenBao, kubernetes());
        let key_vault = || request(BackendType::AzureKeyVault, azure());
        assert!(change(vault(), openbao()));
        assert!(change(openbao(), vault()));
        assert!(change(key_vault(), key_vault()));
        assert!(!change(vault(), key_vault()));
        assert!(!change(key_vault(), openbao()));
    }

    #[test]
    fn key_vault_takes_no_namespace_or_tls_skip() {
        let mut body = request(BackendType::AzureKeyVault, azure());
        body.namespace = Some("ns".into());
        assert!(apply(&body).is_err());
        let mut body = request(BackendType::AzureKeyVault, azure());
        body.tls_skip_verify = true;
        assert!(apply(&body).is_err());
    }

    #[test]
    fn tag_filters_are_validated_and_stored_one_per_line() {
        let mut body = request(BackendType::Vault, kubernetes());
        body.allowed_tags = vec!["team=a".into(), "shared".into()];
        let mut model = SecretBackend::ActiveModel::default();
        update_active_model(&mut model, &body, None).unwrap();
        assert_eq!(
            model.allowed_tags,
            ActiveValue::Set("team=a\nshared".into())
        );

        body.allowed_tags = vec!["=a".into()];
        assert!(apply(&body).is_err());
    }

    #[test]
    fn tags_alone_cannot_sign_with_vault() {
        let used = [SecretReferenceUsageInstance::Target(
            SecretReferenceUsageTarget {
                id: Default::default(),
                name: "deploy".into(),
            },
        )];
        let mut updated = stored();
        updated.allowed_tags = "team=a".into();
        assert!(check_signing_still_possible(&updated, &used).is_err());
        // No signing targets, a prefix for the role, or a Key Vault backend
        assert!(check_signing_still_possible(&updated, &[]).is_ok());
        updated.allowed_paths = "ssh/sign/deploy".into();
        assert!(check_signing_still_possible(&updated, &used).is_ok());
        updated.allowed_paths = String::new();
        updated.backend_type = BackendType::AzureKeyVault;
        assert!(check_signing_still_possible(&updated, &used).is_ok());
    }

    fn draft(auth: SecretBackendAuth, address: &str) -> SecretBackendRequest {
        SecretBackendRequest {
            name: "vault".into(),
            backend_type: BackendType::Vault,
            address: address.into(),
            namespace: None,
            auth,
            tls_skip_verify: false,
            allowed_paths: vec!["kv/a".into()],
            allowed_tags: vec![],
        }
    }

    fn preview_token(
        draft: &SecretBackendRequest,
        existing: Option<&SecretBackend::Model>,
    ) -> Option<String> {
        match draft_backend(draft, existing).ok()?.auth {
            SecretBackendAuth::Token(t) => Some(t.token.stored_value().to_owned()),
            _ => None,
        }
    }

    #[test]
    fn a_preview_reuses_the_stored_secret_like_saving_does() {
        let saved = stored();
        let same = draft(token(""), &saved.address);
        assert_eq!(
            preview_token(&same, Some(&saved)),
            Some("stored-token".into())
        );
        // A stored secret is only sent to the saved address
        let moved = draft(token(""), "https://elsewhere.example");
        assert_eq!(preview_token(&moved, Some(&saved)), None);
        assert_eq!(preview_token(&same, None), None);
        let typed = draft(token("typed"), "https://elsewhere.example");
        assert!(preview_token(&typed, Some(&saved)).is_some_and(|t| t != "stored-token"));
    }

    #[test]
    fn a_preview_does_not_send_warpgates_own_identity_to_a_new_address() {
        let saved = SecretBackend::Model {
            auth: kubernetes(),
            ..stored()
        };
        let preview_of = |address: &str, existing: Option<&SecretBackend::Model>| {
            draft_backend(&draft(kubernetes(), address), existing).is_ok()
        };
        assert!(preview_of(&saved.address, Some(&saved)));
        assert!(!preview_of("https://elsewhere.example", Some(&saved)));
        assert!(!preview_of(&saved.address, None));
        // A managed identity has the same restriction
        let azure_draft = SecretBackendRequest {
            backend_type: BackendType::AzureKeyVault,
            ..draft(azure(), "https://kv.vault.azure.net")
        };
        assert!(draft_backend(&azure_draft, None).is_err());
    }
}

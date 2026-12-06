use std::collections::HashSet;
use std::net::IpAddr;
use std::ops::Deref;

use warpgate_common::{TargetId, UserId};

mod db;
mod sso_user;

pub use db::DatabaseConfigProvider;
use enum_dispatch::enum_dispatch;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
pub use sso_user::resolve_and_map_sso_user;
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthState, AuthStateUserInfo, CredentialKind, CredentialPolicy,
    StoredCredential,
};
use warpgate_common::helpers::hash::hash_secret;
use warpgate_common::{
    Protocol, Secret, SpecificTarget, Target, TargetOptions, TargetOptionsVariant, User,
    WarpgateError,
};
use warpgate_db_entities as e;
use warpgate_sso::SsoProviderConfig;

use crate::login_protection::LoginProtectionService;

#[enum_dispatch]
pub enum ConfigProviderEnum {
    Database(DatabaseConfigProvider),
}

#[enum_dispatch(ConfigProviderEnum)]
#[allow(async_fn_in_trait)]
pub trait ConfigProvider {
    async fn list_users(&self) -> Result<Vec<User>, WarpgateError>;

    async fn list_targets(&self) -> Result<Vec<Target>, WarpgateError>;

    async fn get_target_by_name(&self, name: &str) -> Result<Option<Target>, WarpgateError>;

    async fn get_target_by_id(&self, id: TargetId) -> Result<Option<Target>, WarpgateError>;

    async fn get_target_by_hostname(&self, hostname: &str)
    -> Result<Option<Target>, WarpgateError>;

    async fn validate_credential(
        &self,
        username: &str,
        client_credential: &AuthCredential,
    ) -> Result<Option<StoredCredential>, WarpgateError>;

    async fn validate_public_key_offer(
        &self,
        username: &str,
        kind: &russh::keys::Algorithm,
        public_key_bytes: &[u8],
    ) -> Result<bool, WarpgateError>;

    async fn username_for_sso_credential(
        &self,
        client_credential: &AuthCredential,
        preferred_username: Option<String>,
        sso_config: SsoProviderConfig,
    ) -> Result<Option<String>, WarpgateError>;

    async fn apply_sso_role_mappings(
        &self,
        username: &str,
        managed_role_names: Option<Vec<String>>,
        active_role_names: Vec<String>,
    ) -> Result<(), WarpgateError>;

    /// Similar to `apply_sso_role_mappings` but operates on *admin* roles.
    async fn apply_sso_admin_role_mappings(
        &self,
        username: &str,
        managed_admin_role_names: Option<Vec<String>>,
        active_admin_role_names: Vec<String>,
    ) -> Result<(), WarpgateError>;

    async fn get_credential_policy(
        &self,
        username: &str,
        supported_credential_types: &[CredentialKind],
    ) -> Result<Option<Box<dyn CredentialPolicy + Sync + Send>>, WarpgateError>;

    /// The missing factor for a protected target, based only on verified evidence.
    async fn target_mfa_required_factor(
        &self,
        verified: &HashSet<CredentialKind>,
    ) -> Result<Option<CredentialKind>, WarpgateError>;

    async fn authorize_target(&self, username: &str, target: &str) -> Result<bool, WarpgateError>;

    async fn authorize_target_by_id(
        &self,
        user_id: UserId,
        target_id: TargetId,
    ) -> Result<bool, WarpgateError>;

    /// IDs of all targets the user is authorized for, in a single query.
    async fn authorized_target_ids(
        &self,
        user_id: UserId,
    ) -> Result<HashSet<TargetId>, WarpgateError>;

    async fn update_public_key_last_used(
        &self,
        credential: Option<AuthCredential>,
    ) -> Result<(), WarpgateError>;

    async fn validate_api_token(
        &self,
        token: &str,
    ) -> Result<Option<ValidatedApiToken>, WarpgateError>;
}

pub struct ValidatedApiToken {
    pub id: Uuid,
    pub user: User,
}

/// Proof that a user authenticated for a given protocol, and so may be handed to
/// [`authorize_for_target`]. Every constructor corresponds to a real
/// authentication path, so a new protocol can't authorize a target by building an
/// [`AuthStateUserInfo`] out of thin air — it has to route through one of these.
#[derive(Clone)]
pub struct AuthorizedIdentity {
    user_info: AuthStateUserInfo,
    protocol: Protocol,
    verified_credential_kinds: HashSet<CredentialKind>,
}

impl AuthorizedIdentity {
    /// From an [`AuthState`] that has reached [`AuthResult::Accepted`] — i.e. the
    /// per-protocol credential policy was satisfied. `None` otherwise, so the
    /// gate can't be reached with an unsatisfied state.
    pub fn from_auth_state(state: &AuthState) -> Option<Self> {
        match state.verify() {
            AuthResult::Accepted { user_info } => Some(Self {
                user_info,
                protocol: state.protocol(),
                verified_credential_kinds: state.valid_credential_kinds(),
            }),
            AuthResult::Need(_) | AuthResult::Rejected => None,
        }
    }

    /// For a request already authenticated somewhere else:
    /// * [FullUserAuthorization::identity] - hTTP cookie session or API token
    /// * Kubernetes credential check
    ///
    /// Everything else must use [Self::from_auth_state]
    pub fn for_authenticated_session(user_info: AuthStateUserInfo, protocol: Protocol) -> Self {
        Self {
            user_info,
            protocol,
            verified_credential_kinds: HashSet::new(),
        }
    }

    /// Restores server-side session evidence recorded from an accepted AuthState.
    #[must_use]
    pub fn with_session_factors(mut self, factors: HashSet<CredentialKind>) -> Self {
        self.verified_credential_kinds = factors;
        self
    }

    pub const fn user_info(&self) -> &AuthStateUserInfo {
        &self.user_info
    }

    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }
}

impl std::ops::Deref for AuthorizedIdentity {
    type Target = AuthStateUserInfo;

    fn deref(&self) -> &Self::Target {
        &self.user_info
    }
}

/// Proof that a user is authorized for a specific target (but not necessarily allowed to connect yet pending approval, see [ApprovedTarget]).
pub struct TargetAuthorization<O = TargetOptions> {
    user_info: AuthStateUserInfo,
    target: SpecificTarget<O>,
    protocol: Protocol,
    ticket_id: Option<Uuid>,
}

impl TargetAuthorization {
    #[cfg(test)]
    pub(crate) fn for_test(
        user_info: AuthStateUserInfo,
        target: Target,
        protocol: Protocol,
    ) -> Self {
        Self {
            user_info,
            target: SpecificTarget::any(target),
            protocol,
            ticket_id: None,
        }
    }

    pub fn for_ticket_session(
        user_info: AuthStateUserInfo,
        target: Target,
        ticket_id: Option<Uuid>,
        protocol: Protocol,
    ) -> Result<Self, WarpgateError> {
        // A ticket, including a restored ticket session, carries no MFA evidence.
        if target.require_mfa {
            return Err(WarpgateError::TargetMfaRequired(CredentialKind::Totp));
        }
        Ok(Self {
            user_info,
            target: SpecificTarget::any(target),
            protocol,
            ticket_id,
        })
    }

    pub fn narrow<O: TargetOptionsVariant>(self) -> Result<TargetAuthorization<O>, WarpgateError> {
        if O::PROTOCOL != self.protocol {
            return Err(WarpgateError::InvalidTarget);
        }
        Ok(TargetAuthorization {
            user_info: self.user_info,
            target: self.target.narrow()?,
            protocol: self.protocol,
            ticket_id: self.ticket_id,
        })
    }
}

impl<O> TargetAuthorization<O> {
    pub const fn user_info(&self) -> &AuthStateUserInfo {
        &self.user_info
    }

    /// The target this authorization was granted for. Carrying it means a dial
    /// site never has to re-resolve — and so can't resolve a *different* one.
    pub fn target(&self) -> &Target {
        &self.target
    }

    pub const fn specific_target(&self) -> &SpecificTarget<O> {
        &self.target
    }

    pub const fn options(&self) -> &O {
        self.target.options()
    }

    /// The protocol the authorizing authentication ran under.
    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The ticket this authorization came from, if any.
    pub const fn ticket_id(&self) -> Option<Uuid> {
        self.ticket_id
    }
}

impl ApprovedTarget {
    /// Narrows the capability to one protocol's options variant. The admission
    /// is unchanged — only the type gets more precise.
    pub fn narrow<O: TargetOptionsVariant>(self) -> Result<ApprovedTarget<O>, WarpgateError> {
        Ok(ApprovedTarget(self.0.narrow()?))
    }
}

/// Proof that user is both authorized for a target and has approval, if needed. This is the final pre-connection green light. Not cloneable because one instance = one connection
pub struct ApprovedTarget<O = TargetOptions>(TargetAuthorization<O>);

impl<O> std::fmt::Debug for ApprovedTarget<O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovedTarget")
            .field("target", &self.0.target().name)
            .field("user", &self.0.user_info().username)
            .finish()
    }
}

impl<O> ApprovedTarget<O> {
    pub(crate) const fn new(authorization: TargetAuthorization<O>) -> Self {
        Self(authorization)
    }

    pub fn into_parts(self) -> (AuthStateUserInfo, SpecificTarget<O>) {
        (self.0.user_info, self.0.target)
    }
}

impl<O> Deref for ApprovedTarget<O> {
    type Target = TargetAuthorization<O>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Checks whether the user may access the target; `Ok(None)` means not
/// authorized.
///
/// Takes the resolved [`Target`] rather than a name so the authorization and the
/// subsequent connection are provably about the same row.
pub async fn authorize_for_target<C: ConfigProvider + ?Sized>(
    config_provider: &C,
    identity: &AuthorizedIdentity,
    target: Target,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    // Check roles first so a missing factor does not reveal an inaccessible target.
    if !config_provider
        .authorize_target_by_id(identity.user_info.id, target.id)
        .await?
    {
        return Ok(None);
    }
    if target.require_mfa
        && let Some(factor) = config_provider
            .target_mfa_required_factor(&identity.verified_credential_kinds)
            .await?
    {
        return Err(WarpgateError::TargetMfaRequired(factor));
    }
    Ok(Some(TargetAuthorization {
        user_info: identity.user_info.clone(),
        target: SpecificTarget::any(target),
        protocol: identity.protocol,
        ticket_id: None,
    }))
}

/// Resolves the target by name and checks authorization. A target that
/// doesn't exist and one the user may not reach are the same `None` here, so
/// a caller can't be used as a target-existence oracle.
pub async fn authorize_for_target_by_name<C: ConfigProvider + ?Sized>(
    config_provider: &C,
    identity: &AuthorizedIdentity,
    target_name: &str,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    match config_provider.get_target_by_name(target_name).await? {
        Some(target) => authorize_for_target(config_provider, identity, target).await,
        None => Ok(None),
    }
}

pub async fn authorize_and_spend_ticket(
    db: &DatabaseConnection,
    login_protection: &LoginProtectionService,
    secret: &Secret<String>,
    remote_ip: Option<IpAddr>,
    protocol: Protocol,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    match validate_ticket(db, login_protection, secret, remote_ip, protocol).await? {
        Some(ticket) => ticket.spend(db).await,
        None => Ok(None),
    }
}

/// A valid ticket credential, which has not yet consumed a use. This can identify
/// requests joining an existing session even after its final use was consumed.
/// Only `spend` can turn it into authorization for a new session.
pub struct ValidatedTicket {
    authorization: TargetAuthorization,
    id: Uuid,
}

impl ValidatedTicket {
    pub const fn id(&self) -> Uuid {
        self.id
    }

    pub const fn user_info(&self) -> &AuthStateUserInfo {
        self.authorization.user_info()
    }

    pub fn target(&self) -> &Target {
        self.authorization.target()
    }

    /// For joining a session this ticket already opened, so no use is spent.
    /// `validate_ticket` has already re-checked expiry and revocation.
    pub fn join(self) -> TargetAuthorization {
        self.authorization
    }

    pub async fn spend(
        self,
        db: &DatabaseConnection,
    ) -> Result<Option<TargetAuthorization>, WarpgateError> {
        match e::Ticket::spend_use(db, self.id).await {
            Ok(()) => Ok(Some(self.authorization)),
            Err(WarpgateError::InvalidTicket(_)) => {
                warn!(ticket_id = %self.id, "Ticket is revoked or used up");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

pub async fn validate_ticket(
    db: &DatabaseConnection,
    login_protection: &LoginProtectionService,
    secret: &Secret<String>,
    remote_ip: Option<IpAddr>,
    protocol: Protocol,
) -> Result<Option<ValidatedTicket>, WarpgateError> {
    // Spending a ticket is a login, so a blocked IP can't do it either. Checked ahead of the
    // lookup so a blocked caller can't use this as a ticket-existence oracle.
    if let Some(ip) = remote_ip
        && login_protection.check_ip_blocked(&ip).await?.is_some()
    {
        warn!("Ticket presented from a blocked IP: {ip}");
        return Ok(None);
    }

    let ticket = {
        e::Ticket::Entity::find()
            .filter(e::Ticket::Column::SecretHash.eq(hash_secret(secret.expose_secret())))
            .one(db)
            .await?
    };
    if let Some(ticket) = ticket {
        if let Some(datetime) = ticket.expiry
            && datetime < OffsetDateTime::now_utc()
        {
            warn!("Ticket has expired: {}", &ticket.id);
            return Ok(None);
        }

        let Some(ticket_user) = e::User::Entity::find_by_id(ticket.user_id).one(db).await? else {
            return Err(WarpgateError::UserNotFound(ticket.user_id.to_string()));
        };
        let user = User::try_from(ticket_user)?;

        // A ticket is only as good as its user, and this path mints authorization
        // directly, bypassing the auth state store where interactive logins are
        // vetted. A denied user returns the missing-ticket shape, preserving the
        // no-existence-oracle property.
        if !crate::auth_state_store::vet_credential_bearer(login_protection, &user, remote_ip)
            .await?
        {
            return Ok(None);
        }

        let Some(ticket_target) = e::Target::Entity::find_by_id(ticket.target_id)
            .one(db)
            .await?
        else {
            warn!("Ticket target not found: {}", &ticket.target_id);
            return Ok(None);
        };

        let target = Target::try_from(ticket_target)?;

        if target.options.protocol() != protocol {
            warn!(
                "Ticket {} is for a {:?} target, presented over {:?}",
                &ticket.id,
                target.options.protocol(),
                protocol
            );
            return Ok(None);
        }

        // A ticket binds user↔target directly and mints the proof without a
        // role check, unless role access was the only reason it was issued.
        if ticket.origin == e::Ticket::TicketOrigin::RoleAccess
            && !db::has_role_access(db, user.id, target.id).await?
        {
            warn!(
                "Ticket {} needs role access to its target, which its user no longer has",
                &ticket.id
            );
            return Ok(None);
        }

        Ok(Some(ValidatedTicket {
            id: ticket.id,
            authorization: TargetAuthorization::for_ticket_session(
                (&user).into(),
                target,
                Some(ticket.id),
                protocol,
            )?,
        }))
    } else {
        warn!("Ticket not found");
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::broadcast;
    use warpgate_common::auth::CredentialPolicyResponse;
    use warpgate_common::{TargetHTTPOptions, TargetSSHOptions, Tls, UserSessionId};

    use super::*;

    fn http_target() -> Target {
        Target {
            id: TargetId(Uuid::new_v4()),
            name: "web".into(),
            description: String::new(),
            allow_roles: vec![],
            options: TargetOptions::Http(TargetHTTPOptions {
                url: "http://target".into(),
                tls: Tls::default(),
                headers: Default::default(),
                external_host: None,
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            require_mfa: false,
            ticket_max_uses: None,
            provider: None,
        }
    }

    #[test]
    fn specific_narrows_only_matching_kind_and_protocol() {
        let user = AuthStateUserInfo {
            id: UserId(Uuid::new_v4()),
            username: "alice".into(),
        };

        let narrowed = TargetAuthorization::for_test(user.clone(), http_target(), Protocol::Http)
            .narrow::<TargetHTTPOptions>();
        assert!(narrowed.is_ok_and(|a| a.options().url == "http://target"));

        let wrong_kind = TargetAuthorization::for_test(user.clone(), http_target(), Protocol::Http)
            .narrow::<TargetSSHOptions>();
        assert!(wrong_kind.is_err());

        let wrong_protocol = TargetAuthorization::for_test(user, http_target(), Protocol::Ssh)
            .narrow::<TargetHTTPOptions>();
        assert!(wrong_protocol.is_err());
    }

    /// A migrated database holding one user, one HTTP target and one ticket for
    /// it, so the ticket tests differ only in what they set up differently.
    #[cfg(feature = "sqlite")]
    async fn ticket_fixture(
        require_approval: bool,
        uses_left: Option<i16>,
    ) -> (
        DatabaseConnection,
        LoginProtectionService,
        Target,
        Uuid,
        Secret<String>,
    ) {
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, Database};
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        let login_protection = LoginProtectionService::new(db.clone()).await.unwrap();

        let target = http_target();
        let user_id = UserId(Uuid::new_v4());
        e::User::ActiveModel {
            id: Set(user_id),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        e::Target::ActiveModel {
            id: Set(target.id),
            name: Set(target.name.clone()),
            description: Set(String::new()),
            kind: Set(e::Target::TargetKind::Http),
            options: Set(serde_json::to_value(&target.options).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(require_approval),
            require_mfa: Set(false),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let ticket_id = Uuid::new_v4();
        e::Ticket::ActiveModel {
            id: Set(ticket_id),
            secret_hash: Set(hash_secret("t1cket")),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target.id),
            uses_left: Set(uses_left),
            origin: Set(e::Ticket::TicketOrigin::AdminIssued),
            expiry: Set(None),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();

        (
            db,
            login_protection,
            target,
            ticket_id,
            Secret::new("t1cket".to_string()),
        )
    }

    /// A ticket's spend is atomic with its authorization, gated target or not:
    /// an exhausted ticket establishes nothing, and a live one is down a use
    /// the moment the session exists — the administrator gate refunds through
    /// the question's row if it turns the session away.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_gated_targets_ticket_spends_at_authorization() {
        let (db, login_protection, _target, _ticket_id, secret) =
            ticket_fixture(true, Some(0)).await;

        let authorization =
            authorize_and_spend_ticket(&db, &login_protection, &secret, None, Protocol::Http)
                .await
                .unwrap();
        assert!(authorization.is_none());

        let (db, login_protection, _target, ticket_id, secret) =
            ticket_fixture(true, Some(1)).await;
        assert!(
            authorize_and_spend_ticket(&db, &login_protection, &secret, None, Protocol::Http)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            e::Ticket::Entity::find_by_id(ticket_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .uses_left,
            Some(0),
        );
    }

    /// Two presentations of a 1-use ticket race on the spend; only one may be
    /// authorized, however they interleave.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_ticket_spend_is_atomic_with_its_authorization() {
        let (db, login_protection, target, ticket_id, secret) =
            ticket_fixture(false, Some(1)).await;

        let first = validate_ticket(&db, &login_protection, &secret, None, Protocol::Http)
            .await
            .unwrap()
            .unwrap();
        let second = validate_ticket(&db, &login_protection, &secret, None, Protocol::Http)
            .await
            .unwrap()
            .unwrap();
        let (first, second) = tokio::join!(first.spend(&db), second.spend(&db));
        let authorizations: Vec<_> = [first.unwrap(), second.unwrap()]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(authorizations.len(), 1);
        // The ticket travels with the authorization so the target session it
        // opens can record which ticket opened it.
        assert!(
            authorizations
                .iter()
                .all(|authorization| authorization.target().id == target.id
                    && authorization.ticket_id() == Some(ticket_id))
        );

        let second =
            authorize_and_spend_ticket(&db, &login_protection, &secret, None, Protocol::Http)
                .await
                .unwrap();
        assert!(second.is_none());

        assert_eq!(
            e::Ticket::Entity::find_by_id(ticket_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .uses_left,
            Some(0)
        );
    }

    /// An auto-approved ticket works only while an active role assignment
    /// grants its user the target.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_role_bound_ticket_is_refused_without_role_access() {
        use sea_orm::ActiveValue::Set;
        use sea_orm::sea_query::Expr;
        use warpgate_common::RoleId;

        let (db, login_protection, target, ticket_id, secret) = ticket_fixture(false, None).await;
        let validate = || validate_ticket(&db, &login_protection, &secret, None, Protocol::Http);
        let user_id = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .user_id;

        e::Ticket::Entity::update_many()
            .col_expr(
                e::Ticket::Column::Origin,
                Expr::value(e::Ticket::TicketOrigin::RoleAccess),
            )
            .exec(&db)
            .await
            .unwrap();
        assert!(validate().await.unwrap().is_none());

        let role_id = RoleId(Uuid::new_v4());
        e::Role::Entity::insert(e::Role::ActiveModel {
            id: Set(role_id),
            name: Set("ops".into()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        e::TargetRoleAssignment::Entity::insert(e::TargetRoleAssignment::ActiveModel {
            target_id: Set(target.id),
            role_id: Set(role_id),
        })
        .exec(&db)
        .await
        .unwrap();
        e::UserRoleAssignment::Entity::insert(e::UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            granted_at: Set(None),
            expires_at: Set(None),
            revoked_at: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        assert!(validate().await.unwrap().is_some());

        e::UserRoleAssignment::Entity::update_many()
            .col_expr(
                e::UserRoleAssignment::Column::RevokedAt,
                Expr::value(Some(OffsetDateTime::now_utc())),
            )
            .exec(&db)
            .await
            .unwrap();
        assert!(validate().await.unwrap().is_none());
    }

    #[cfg(feature = "sqlite")]
    async fn grant_target_role(
        db: &DatabaseConnection,
        user_id: UserId,
        target_id: TargetId,
    ) -> Result<(), WarpgateError> {
        use sea_orm::Set;
        let role_id = warpgate_common::RoleId(Uuid::new_v4());
        e::Role::Entity::insert(e::Role::ActiveModel {
            id: Set(role_id),
            name: Set("target-mfa-test".into()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        })
        .exec(db)
        .await?;
        e::TargetRoleAssignment::Entity::insert(e::TargetRoleAssignment::ActiveModel {
            target_id: Set(target_id),
            role_id: Set(role_id),
        })
        .exec(db)
        .await?;
        e::UserRoleAssignment::Entity::insert(e::UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            granted_at: Set(None),
            expires_at: Set(None),
            revoked_at: Set(None),
        })
        .exec(db)
        .await?;
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    async fn identity_with_factors(
        user: AuthStateUserInfo,
        factors: &[warpgate_common::auth::StoredCredentialKind],
    ) -> Result<AuthorizedIdentity, WarpgateError> {
        use warpgate_common::auth::{AnySingleCredentialPolicy, StoredCredentialFingerprint};
        let (tx, _rx) = broadcast::channel(1);
        let mut state = AuthState::new(
            UserSessionId(Uuid::new_v4()),
            None,
            user,
            Protocol::Http,
            String::new(),
            Box::new(AnySingleCredentialPolicy {
                supported_credential_types: [
                    CredentialKind::Password,
                    CredentialKind::Sso,
                    CredentialKind::Totp,
                ]
                .into_iter()
                .collect(),
            }),
            tx,
        );
        assert!(AuthorizedIdentity::from_auth_state(&state).is_none());
        for &kind in factors {
            // The auth backend's validated stored kind, never the client's claimed kind.
            let stored = StoredCredential::new(
                kind,
                Uuid::new_v4(),
                StoredCredentialFingerprint::of_stored_verifier(b"verified"),
            );
            let outcome = state
                .submit_credential(
                    AuthCredential::Password(Secret::new("test".into())),
                    move |_, _| async move { Ok(Some(stored)) },
                )
                .await?;
            assert!(outcome.is_valid());
        }
        // Approval, including remembered approval, adds no TOTP or SSO evidence.
        state.add_web_user_approval();
        AuthorizedIdentity::from_auth_state(&state).ok_or(WarpgateError::InvalidCredentialType)
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn target_mfa_enforced_on_real_authorization_and_target_selection()
    -> Result<(), WarpgateError> {
        use e::Parameters::MfaEnforcement;
        use sea_orm::Set;
        use sea_orm::sea_query::Expr;
        use warpgate_common::auth::StoredCredentialKind as K;
        let (db, _, mut target, ticket_id, _) = ticket_fixture(false, None).await;
        let ticket = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await?
            .ok_or(WarpgateError::InvalidTicket(ticket_id))?;
        let user = AuthStateUserInfo {
            id: ticket.user_id,
            username: "alice".into(),
        };
        // Registration alone must never exempt a password-only login.
        e::SsoCredential::Entity::insert(e::SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            provider: Set(None),
            email: Set(Some("alice@example.com".into())),
            subject: Set(None),
        })
        .exec(&db)
        .await?;
        let provider = DatabaseConfigProvider::new(&db);
        let password = identity_with_factors(user.clone(), &[K::Password]).await?;
        target.require_mfa = true;
        assert!(
            authorize_for_target(&provider, &password, target.clone())
                .await?
                .is_none()
        );
        assert!(
            authorize_for_target_by_name(&provider, &password, "missing")
                .await?
                .is_none()
        );
        grant_target_role(&db, user.id, target.id).await?;
        let totp = identity_with_factors(user.clone(), &[K::Password, K::Totp]).await?;
        let sso = identity_with_factors(user.clone(), &[K::Sso]).await?;
        // Old sessions and API tokens use this same constructor without MFA evidence.
        let session = AuthorizedIdentity::for_authenticated_session(user, Protocol::Http);
        // A target's requirement applies even with global MFA switched off.
        e::Parameters::Entity::update_many()
            .col_expr(
                e::Parameters::Column::MfaEnforcement,
                Expr::value(MfaEnforcement::Off),
            )
            .exec(&db)
            .await?;
        target.require_mfa = false;
        for identity in [&password, &session] {
            assert!(
                authorize_for_target(&provider, identity, target.clone())
                    .await?
                    .is_some()
            );
        }
        target.require_mfa = true;
        for identity in [&password, &session] {
            assert!(matches!(
                authorize_for_target(&provider, identity, target.clone()).await,
                Err(WarpgateError::TargetMfaRequired(CredentialKind::Totp))
            ));
        }
        assert!(
            authorize_for_target(&provider, &totp, target.clone())
                .await?
                .is_some()
        );
        for exempt in [false, true] {
            e::Parameters::Entity::update_many()
                .col_expr(
                    e::Parameters::Column::MfaPolicyExemptSsoUsers,
                    Expr::value(exempt),
                )
                .exec(&db)
                .await?;
            // A registered SSO credential never exempts a password-only login,
            // including when the exemption for verified SSO is enabled.
            assert!(matches!(
                authorize_for_target(&provider, &password, target.clone()).await,
                Err(WarpgateError::TargetMfaRequired(CredentialKind::Totp))
            ));
            let result = authorize_for_target(&provider, &sso, target.clone()).await;
            if exempt {
                assert!(result?.is_some());
            } else {
                assert!(matches!(result, Err(WarpgateError::TargetMfaRequired(_))));
            }
        }
        // The name adapter must run the same enforcement on the resolved row.
        e::Target::Entity::update_many()
            .col_expr(e::Target::Column::RequireMfa, Expr::value(true))
            .exec(&db)
            .await?;
        assert!(matches!(
            authorize_for_target_by_name(&provider, &password, &target.name).await,
            Err(WarpgateError::TargetMfaRequired(_))
        ));
        assert!(
            authorize_for_target_by_name(&provider, &totp, &target.name)
                .await?
                .is_some()
        );
        // Even a verified second factor never grants missing role access.
        e::UserRoleAssignment::Entity::delete_many()
            .exec(&db)
            .await?;
        assert!(
            authorize_for_target_by_name(&provider, &totp, &target.name)
                .await?
                .is_none()
        );
        assert!(
            authorize_for_target_by_name(&provider, &password, &target.name)
                .await?
                .is_none()
        );
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn tickets_and_restored_ticket_sessions_cannot_bypass_target_mfa()
    -> Result<(), WarpgateError> {
        use sea_orm::sea_query::Expr;
        let (db, protection, mut target, ticket_id, secret) = ticket_fixture(false, Some(1)).await;
        let ticket = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await?
            .ok_or(WarpgateError::InvalidTicket(ticket_id))?;
        let user = AuthStateUserInfo {
            id: ticket.user_id,
            username: "alice".into(),
        };
        assert!(
            TargetAuthorization::for_ticket_session(
                user.clone(),
                target.clone(),
                Some(ticket_id),
                Protocol::Http
            )
            .is_ok()
        );
        target.require_mfa = true;
        assert!(matches!(
            TargetAuthorization::for_ticket_session(user, target, Some(ticket_id), Protocol::Http),
            Err(WarpgateError::TargetMfaRequired(_))
        ));
        e::Target::Entity::update_many()
            .col_expr(e::Target::Column::RequireMfa, Expr::value(true))
            .exec(&db)
            .await?;
        // Neither join nor spend obtains authorization, and no use is consumed.
        assert!(matches!(
            validate_ticket(&db, &protection, &secret, None, Protocol::Http).await,
            Err(WarpgateError::TargetMfaRequired(_))
        ));
        assert!(matches!(
            authorize_and_spend_ticket(&db, &protection, &secret, None, Protocol::Http).await,
            Err(WarpgateError::TargetMfaRequired(_))
        ));
        let remaining = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await?
            .ok_or(WarpgateError::InvalidTicket(ticket_id))?;
        assert_eq!(remaining.uses_left, Some(1));
        Ok(())
    }

    struct FixedPolicy(bool);
    impl CredentialPolicy for FixedPolicy {
        fn is_sufficient(
            &self,
            _p: Protocol,
            _c: &HashSet<CredentialKind>,
        ) -> CredentialPolicyResponse {
            if self.0 {
                CredentialPolicyResponse::Ok
            } else {
                CredentialPolicyResponse::Need([CredentialKind::Password].into_iter().collect())
            }
        }
    }

    fn auth_state(satisfied: bool) -> AuthState {
        let (tx, _rx) = broadcast::channel(1);
        AuthState::new(
            UserSessionId(Uuid::new_v4()),
            None,
            AuthStateUserInfo {
                id: UserId(Uuid::nil()),
                username: "alice".into(),
            },
            Protocol::Kubernetes,
            String::new(),
            Box::new(FixedPolicy(satisfied)),
            tx,
        )
    }

    #[test]
    fn identity_minted_only_from_accepted_state() {
        // Accepted → a sealed identity carrying the state's protocol and user.
        let accepted = AuthorizedIdentity::from_auth_state(&auth_state(true))
            .expect("an accepted state yields an identity");
        assert_eq!(accepted.protocol(), Protocol::Kubernetes);
        assert_eq!(accepted.user_info().username, "alice");

        // An unsatisfied policy yields no identity, so `authorize_for_target`
        // can't be reached from a state that never passed the policy.
        assert!(AuthorizedIdentity::from_auth_state(&auth_state(false)).is_none());
    }
}

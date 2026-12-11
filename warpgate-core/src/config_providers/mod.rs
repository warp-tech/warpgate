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
    FromTargetOptions, PostQuantumPolicy, Protocol, Secret, SpecificTarget, Target, TargetOptions,
    TargetOptionsVariant, User, WarpgateError,
};
use warpgate_db_entities as e;
use warpgate_sso::SsoProviderConfig;

use crate::access_control::AccountRequest;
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
            }),
            AuthResult::Need(_) | AuthResult::Rejected => None,
        }
    }

    /// For a request already authenticated somewhere else:
    /// * [FullUserAuthorization::identity] - hTTP cookie session or API token
    /// * Kubernetes credential check
    ///
    /// Everything else must use [Self::from_auth_state]
    pub const fn for_authenticated_session(
        user_info: AuthStateUserInfo,
        protocol: Protocol,
    ) -> Self {
        Self {
            user_info,
            protocol,
        }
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

/// Converts a stored target into the target that a session connects to.
/// Every target that reaches a protocol client must pass through here,
/// because this applies the post-quantum policy
pub fn connectable_target(
    model: e::Target::Model,
    policy: &PostQuantumPolicy,
) -> Result<Target, WarpgateError> {
    let mut target = Target::try_from(model)?;
    target.options = target.options.for_connection(policy);
    Ok(target)
}

/// Proof that a user is authorized for a specific target (but not necessarily allowed to connect yet pending approval, see [ApprovedTarget]).
///
/// Authorized means Access Control lets the user reach the target ([`crate::access_control`]).
/// Which account the connection signs in as is decided when it is made, from
/// [`Self::account_request`] (what the client asked for, if anything), among the user's own.
pub struct TargetAuthorization<O = TargetOptions> {
    user_info: AuthStateUserInfo,
    target: SpecificTarget<O>,
    protocol: Protocol,
    ticket_id: Option<Uuid>,
    account_request: Option<AccountRequest>,
}

impl TargetAuthorization {
    pub fn new(
        user_info: AuthStateUserInfo,
        target: Target,
        protocol: Protocol,
        ticket_id: Option<Uuid>,
    ) -> Self {
        Self {
            user_info,
            target: SpecificTarget::new(target),
            protocol,
            ticket_id,
            account_request: None,
        }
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
            account_request: self.account_request,
        })
    }
}

impl<O> TargetAuthorization<O> {
    /// The account the client asks to connect as. Only a request: it is looked up among the
    /// user's own usable accounts on the target when the connection is made, and refused
    /// otherwise, so any caller may set it.
    #[must_use]
    pub fn with_account_request(mut self, request: Option<AccountRequest>) -> Self {
        self.account_request = request;
        self
    }

    /// See [`Self::with_account_request`].
    pub const fn account_request(&self) -> Option<&AccountRequest> {
        self.account_request.as_ref()
    }
}

impl<O: TargetOptionsVariant> TargetAuthorization<O> {
    /// Fill the connection's options in (with the account Access Control authorized).
    /// Crate-only: no protocol can change what it was authorized for.
    pub(crate) fn with_target_options(
        mut self,
        change: impl FnOnce(&mut TargetOptions),
    ) -> Result<Self, WarpgateError> {
        self.target = self.target.with_options(change)?;
        Ok(self)
    }
}

impl<O: TargetOptionsVariant> ApprovedTarget<O> {
    pub(crate) fn with_target_options(
        self,
        change: impl FnOnce(&mut TargetOptions),
    ) -> Result<Self, WarpgateError> {
        Ok(Self(self.0.with_target_options(change)?))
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

impl<O: FromTargetOptions> ApprovedTarget<O> {
    /// See [`TargetOptions::for_connection`]
    pub(crate) fn for_connection(
        mut self,
        policy: &PostQuantumPolicy,
    ) -> Result<Self, WarpgateError> {
        self.0.target = self.0.target.for_connection(policy)?;
        Ok(self)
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
    Ok(config_provider
        .authorize_target_by_id(identity.user_info.id, target.id)
        .await?
        .then(|| {
            TargetAuthorization::new(identity.user_info.clone(), target, identity.protocol, None)
        }))
}

/// Resolves the target by name and checks authorization. A target that
/// doesn't exist and one the user may not reach are the same `None` here, so
/// a caller can't be used as a target-existence oracle.
///
/// The name may also carry the account to sign in as: `TARGET:ACCOUNT` or `TARGET#ACCOUNT`
/// (native SSH and database clients, whose username is `user:TARGET:ACCOUNT`). A target
/// whose own name matches the whole string wins.
pub async fn authorize_for_target_by_name<C: ConfigProvider + ?Sized>(
    config_provider: &C,
    identity: &AuthorizedIdentity,
    target_name: &str,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    if let Some(target) = config_provider.get_target_by_name(target_name).await? {
        return authorize_for_target(config_provider, identity, target).await;
    }
    let Some((name, account)) = crate::access_control::split_account_selector(target_name) else {
        return Ok(None);
    };
    match config_provider.get_target_by_name(name).await? {
        Some(target) => Ok(authorize_for_target(config_provider, identity, target)
            .await?
            .map(|authorization| {
                authorization
                    .with_account_request(Some(AccountRequest::Name(account.trim().to_owned())))
            })),
        None => Ok(None),
    }
}

pub async fn authorize_and_spend_ticket(
    db: &DatabaseConnection,
    login_protection: &LoginProtectionService,
    secret: &Secret<String>,
    remote_ip: Option<IpAddr>,
    protocol: Protocol,
    policy: &PostQuantumPolicy,
) -> Result<Option<TargetAuthorization>, WarpgateError> {
    match validate_ticket(db, login_protection, secret, remote_ip, protocol, policy).await? {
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
    policy: &PostQuantumPolicy,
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

        let target = connectable_target(ticket_target, policy)?;

        if target.options.protocol() != protocol {
            warn!(
                "Ticket {} is for a {:?} target, presented over {:?}",
                &ticket.id,
                target.options.protocol(),
                protocol
            );
            return Ok(None);
        }

        // A ticket binds user↔target directly, so it mints the proof without an
        // Access Control assignment — that's what makes it a ticket: an
        // administrator's explicit, audited, use- and time-limited grant. The account
        // it connects as is still decided by `access_control` (the user's own
        // assignment there, else the target's primary account). The exception is a
        // ticket issued only because its user already had that access: it stops
        // working when the access does.
        if ticket.origin == e::Ticket::TicketOrigin::RoleAccess
            && !crate::access_control::has_access(db, user.id.0, target.id.0).await?
        {
            warn!(
                "Ticket {} needs access to its target, which its user no longer has",
                &ticket.id
            );
            return Ok(None);
        }
        Ok(Some(ValidatedTicket {
            id: ticket.id,
            authorization: TargetAuthorization::new(
                (&user).into(),
                target,
                protocol,
                Some(ticket.id),
            ),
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

        let narrowed = TargetAuthorization::new(user.clone(), http_target(), Protocol::Http, None)
            .narrow::<TargetHTTPOptions>();
        assert!(narrowed.is_ok_and(|a| a.options().url == "http://target"));

        let wrong_kind =
            TargetAuthorization::new(user.clone(), http_target(), Protocol::Http, None)
                .narrow::<TargetSSHOptions>();
        assert!(wrong_kind.is_err());

        let wrong_protocol = TargetAuthorization::new(user, http_target(), Protocol::Ssh, None)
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

        let authorization = authorize_and_spend_ticket(
            &db,
            &login_protection,
            &secret,
            None,
            Protocol::Http,
            &PostQuantumPolicy::default(),
        )
        .await
        .unwrap();
        assert!(authorization.is_none());

        let (db, login_protection, _target, ticket_id, secret) =
            ticket_fixture(true, Some(1)).await;
        assert!(
            authorize_and_spend_ticket(
                &db,
                &login_protection,
                &secret,
                None,
                Protocol::Http,
                &PostQuantumPolicy::default()
            )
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

        let first = validate_ticket(
            &db,
            &login_protection,
            &secret,
            None,
            Protocol::Http,
            &PostQuantumPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap();
        let second = validate_ticket(
            &db,
            &login_protection,
            &secret,
            None,
            Protocol::Http,
            &PostQuantumPolicy::default(),
        )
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

        let second = authorize_and_spend_ticket(
            &db,
            &login_protection,
            &secret,
            None,
            Protocol::Http,
            &PostQuantumPolicy::default(),
        )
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
        let policy = PostQuantumPolicy::default();
        let validate = || {
            validate_ticket(
                &db,
                &login_protection,
                &secret,
                None,
                Protocol::Http,
                &policy,
            )
        };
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
            None,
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

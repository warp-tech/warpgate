use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use data_encoding::BASE64;
use sea_orm::sea_query::{Expr, ExprTrait, Func, IntoIden, Query};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseConnection,
    EntityTrait, ModelTrait, QueryFilter, QueryOrder, Set,
};
use time::OffsetDateTime;
use tracing::{debug, error, info, warn};
use uuid::Uuid;
use warpgate_common::auth::{
    AnySingleCredentialPolicy, AuthCredential, CredentialKind, CredentialPolicy,
    MfaEnforcementPolicy, MultipleCombinationsCredentialPolicy, PerProtocolCredentialPolicy,
    SsoIdentity,
    StoredCredential, StoredCredentialFingerprint, StoredCredentialKind,
};
use warpgate_common::helpers::hash::{hash_secret, verify_password_hash};
use warpgate_common::helpers::otp::verify_totp;
use warpgate_common::{
    PostQuantumPolicy, PostQuantumService, Protocol, Target, TargetId, User, UserAuthCredential,
    UserId, UserPublicKeyCredential, UserRequireCredentialsPolicy, UserSsoCredential,
    WarpgateError,
};
use warpgate_db_entities as entities;
use warpgate_db_entities::UserRoleAssignment::GroupNames;
use warpgate_sso::SsoProviderConfig;

use super::{ConfigProvider, ValidatedApiToken, connectable_target};
use crate::CachedParameter;

pub struct DatabaseConfigProvider {
    db: DatabaseConnection,
    post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
}

/// Joins active (non-revoked, non-expired) user role assignments to target
/// role assignments; callers add the authorization predicates and selection.
fn active_role_assignment_query() -> sea_orm::sea_query::SelectStatement {
    Query::select()
        .from(entities::UserRoleAssignment::Entity)
        .inner_join(
            entities::TargetRoleAssignment::Entity,
            Expr::col((
                entities::UserRoleAssignment::Entity,
                entities::UserRoleAssignment::Column::RoleId,
            ))
            .equals((
                entities::TargetRoleAssignment::Entity,
                entities::TargetRoleAssignment::Column::RoleId,
            )),
        )
        .cond_where(entities::UserRoleAssignment::Entity::active_condition(
            entities::UserRoleAssignment::Entity.into_iden(),
        ))
        .to_owned()
}

/// SQL `EXISTS`-style check for a query built with [`Query::select`].
trait SelectExists {
    /// Whether the query matches at least one row; selects a constant instead
    /// of any column data.
    async fn exists(&mut self, db: &DatabaseConnection) -> Result<bool, WarpgateError>;
}

impl SelectExists for sea_orm::sea_query::SelectStatement {
    async fn exists(&mut self, db: &DatabaseConnection) -> Result<bool, WarpgateError> {
        self.expr(Expr::val(1)).limit(1);
        Ok(db.query_one(&*self).await?.is_some())
    }
}

/// Whether an active role assignment grants the user the target.
pub(super) async fn has_role_access(
    db: &DatabaseConnection,
    user_id: UserId,
    target_id: TargetId,
) -> Result<bool, WarpgateError> {
    active_role_assignment_query()
        .and_where(
            Expr::col((
                entities::UserRoleAssignment::Entity,
                entities::UserRoleAssignment::Column::UserId,
            ))
            .eq(user_id),
        )
        .and_where(
            Expr::col((
                entities::TargetRoleAssignment::Entity,
                entities::TargetRoleAssignment::Column::TargetId,
            ))
            .eq(target_id),
        )
        .exists(db)
        .await
}

/// What one reconcile did, for the caller's log line.
struct SshKeySync {
    unchanged: usize,
    added: usize,
    removed: usize,
}

fn desired_ldap_ssh_keys(
    ldap_user: Option<&warpgate_ldap::LdapUser>,
) -> Result<HashSet<String>, WarpgateError> {
    // Normalised so a key that differs only by its comment is the same key
    let mut desired = HashSet::new();
    // Deleted/moved user should have their LDAP-backed keys removed asap
    for ssh_key in ldap_user.into_iter().flat_map(|u| &u.ssh_public_keys) {
        let ssh_key = ssh_key.trim();
        if ssh_key.is_empty() {
            continue;
        }
        if let Ok(mut key) = russh::keys::PublicKey::from_openssh(ssh_key) {
            key.set_comment("");
            desired.insert(key.to_openssh().map_err(russh::keys::Error::from)?);
        } else {
            warn!("Invalid SSH key from LDAP: {}", ssh_key);
        }
    }
    Ok(desired)
}

/// LDAP keys need reconcillation because key IDs are used for approval bypass matching
async fn reconcile_ldap_ssh_keys(
    db: &DatabaseConnection,
    user_id: UserId,
    desired: HashSet<String>,
) -> Result<SshKeySync, WarpgateError> {
    let existing = entities::PublicKeyCredential::Entity::find()
        .filter(entities::PublicKeyCredential::Column::UserId.eq(user_id))
        .all(db)
        .await?;

    let mut present = HashSet::new();
    let mut withdrawn = vec![];
    for row in existing {
        if desired.contains(&row.openssh_public_key) {
            present.insert(row.openssh_public_key);
        } else {
            withdrawn.push(row.id);
        }
    }

    let removed = withdrawn.len();
    if !withdrawn.is_empty() {
        entities::PublicKeyCredential::Entity::delete_many()
            .filter(entities::PublicKeyCredential::Column::Id.is_in(withdrawn))
            .exec(db)
            .await?;
    }

    let mut added = 0;
    for openssh_key in desired.difference(&present) {
        entities::PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            date_added: Set(Some(OffsetDateTime::now_utc())),
            last_used: Set(None),
            label: Set("Public key synchronized from LDAP".to_string()),
            ..entities::PublicKeyCredential::ActiveModel::from(UserPublicKeyCredential {
                key: openssh_key.clone().into(),
            })
        }
        .insert(db)
        .await?;
        added += 1;
    }

    Ok(SshKeySync {
        unchanged: present.len(),
        added,
        removed,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LdapKeySync {
    Always,
    OnMiss,
}

async fn stored_public_key(
    db: &DatabaseConnection,
    user: &entities::User::Model,
    openssh_public_key: &str,
) -> Result<Option<StoredCredential>, WarpgateError> {
    Ok(user
        .find_related(entities::PublicKeyCredential::Entity)
        .order_by_asc(entities::PublicKeyCredential::Column::Id)
        .all(db)
        .await?
        .into_iter()
        .find(|c| c.openssh_public_key == openssh_public_key)
        .map(|c| {
            StoredCredential::new(
                StoredCredentialKind::PublicKey,
                c.id,
                StoredCredentialFingerprint::of_stored_verifier(c.openssh_public_key.as_bytes()),
            )
        }))
}

impl DatabaseConfigProvider {
    pub fn new(
        db: &DatabaseConnection,
        post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
    ) -> Self {
        Self {
            db: db.clone(),
            post_quantum_policy,
        }
    }

    #[cfg(test)]
    pub(crate) fn without_policy(db: &DatabaseConnection) -> Self {
        Self::new(
            db,
            Arc::new(CachedParameter::new(db.clone(), |_| {
                Box::pin(async { Ok(PostQuantumPolicy::default()) })
            })),
        )
    }

    /// Apply the PQ policy to targets and return their Target::for_connection
    async fn connectable<C: FromIterator<Target>>(
        &self,
        targets: impl IntoIterator<Item = entities::Target::Model>,
    ) -> Result<C, WarpgateError> {
        let policy = self.post_quantum_policy.get().await?;
        targets
            .into_iter()
            .map(|target| connectable_target(target, &policy))
            .collect()
    }

    async fn ldap_crypto_level(&self) -> Result<warpgate_tls::TlsCryptoLevel, WarpgateError> {
        Ok(self
            .post_quantum_policy
            .get()
            .await?
            .service_level(PostQuantumService::Ldap))
    }

    async fn sync_ldap_ssh_keys(
        &self,
        db: &DatabaseConnection,
        user_id: UserId,
        ldap_server_id: Uuid,
        ldap_object_uuid: &Uuid,
    ) -> Result<(), WarpgateError> {
        // Fetch LDAP server config
        let ldap_server = entities::LdapServer::Entity::find_by_id(ldap_server_id)
            .one(db)
            .await?
            .ok_or_else(|| {
                warpgate_ldap::LdapError::InvalidConfiguration("LDAP server not found".to_string())
            })?;

        if !ldap_server.enabled {
            debug!(
                "LDAP server {} is disabled, skipping SSH key sync",
                ldap_server.name
            );
            return Ok(());
        }

        let ldap_config = ldap_server.ldap_config(self.ldap_crypto_level().await?)?;

        // Find user in LDAP by object UUID
        let ldap_user = warpgate_ldap::find_user_by_uuid(&ldap_config, ldap_object_uuid).await?;

        if ldap_user.is_none() {
            warn!(
                "LDAP user with UUID {} not found in server {}, withdrawing its SSH keys",
                ldap_object_uuid, ldap_server.name
            );
        }

        let SshKeySync {
            unchanged,
            added,
            removed,
        } = reconcile_ldap_ssh_keys(db, user_id, desired_ldap_ssh_keys(ldap_user.as_ref())?)
            .await?;

        info!(
            "Synced SSH keys from LDAP for {ldap_object_uuid}: {unchanged} unchanged, {added} added, {removed} removed",
        );

        Ok(())
    }

    async fn user_for_login(
        &self,
        username: &str,
    ) -> Result<Option<entities::User::Model>, WarpgateError> {
        let user_model = entities::User::Entity::find_by_username(username)
            .one(&self.db)
            .await?;
        if user_model.is_none() {
            error!("Selected user not found: {}", username);
        }
        Ok(user_model)
    }

    async fn match_public_key(
        &self,
        user_model: &entities::User::Model,
        kind: &russh::keys::Algorithm,
        public_key_bytes: &[u8],
        key_sync: LdapKeySync,
    ) -> Result<Option<StoredCredential>, WarpgateError> {
        let db = &self.db;
        let openssh_public_key = format!("{kind} {}", BASE64.encode(public_key_bytes));
        debug!(
            username = &user_model.username[..],
            "Client key: {openssh_public_key}"
        );

        let ldap_link = user_model.ldap_server_id.zip(user_model.ldap_object_uuid);
        let mut matched = if ldap_link.is_some() && key_sync == LdapKeySync::Always {
            None
        } else {
            stored_public_key(db, user_model, &openssh_public_key).await?
        };
        if matched.is_none()
            && let Some((ldap_server_id, ldap_object_uuid)) = ldap_link
        {
            if let Err(e) = self
                .sync_ldap_ssh_keys(db, user_model.id, ldap_server_id, &ldap_object_uuid)
                .await
            {
                warn!(
                    "Failed to sync SSH keys from LDAP for user {}: {}",
                    user_model.username, e
                );
            }
            matched = stored_public_key(db, user_model, &openssh_public_key).await?;
        }
        Ok(matched)
    }

    async fn maybe_autocreate_sso_user(
        &self,
        db: &DatabaseConnection,
        credential: UserSsoCredential,
        preferred_username: String,
        default_credential_policy: Option<serde_json::Value>,
    ) -> Result<Option<String>, WarpgateError> {
        // Check for LDAP servers with auto-linking enabled
        let ldap_servers: Vec<entities::LdapServer::Model> = entities::LdapServer::Entity::find()
            .filter(entities::LdapServer::Column::Enabled.eq(true))
            .filter(entities::LdapServer::Column::AutoLinkSsoUsers.eq(true))
            .all(db)
            .await?;

        let mut ldap_server_id = None;
        let mut ldap_object_uuid = None;

        let crypto_level = self.ldap_crypto_level().await?;
        for ldap_server in ldap_servers {
            let ldap_config = ldap_server.ldap_config(crypto_level).map_err(|e| {
                warn!(
                    "Failed to parse LDAP config for server {}: {}",
                    ldap_server.name, e
                );
                e
            })?;

            match warpgate_ldap::find_user_by_username(&ldap_config, &preferred_username).await {
                Ok(Some(ldap_user)) => {
                    info!(
                        "Found LDAP user for username {}: {:?}",
                        preferred_username, ldap_user.username
                    );
                    ldap_server_id = Some(ldap_server.id);
                    ldap_object_uuid = Some(ldap_user.object_uuid);
                    break;
                }
                Ok(None) => {
                    debug!(
                        "No LDAP user found with username {} in server {}",
                        preferred_username, ldap_server.name
                    );
                }
                Err(e) => {
                    warn!(
                        "Error searching for LDAP user in {}: {}",
                        ldap_server.name, e
                    );
                }
            }
        }

        let existing_user = entities::User::Entity::find_by_username(&preferred_username)
            .one(db)
            .await?;

        if existing_user.is_some() {
            error!(
                "Cannot auto-create SSO user with username {preferred_username} because it already exists and does not have a matching SSO credential."
            );
            return Err(WarpgateError::NameTaken);
        }

        let default_credential_policy = if let Some(x) = default_credential_policy {
            x
        } else {
            let parameters = entities::Parameters::Entity::get(db).await?;
            serde_json::to_value(parameters.default_credential_policy()?)?
        };

        let user = entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(preferred_username.clone()),
            description: Set("".into()),
            credential_policy: Set(default_credential_policy),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(ldap_server_id),
            ldap_object_uuid: Set(ldap_object_uuid),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await?;

        let default_roles = entities::Role::Entity::grant_default_roles(db, user.id).await?;

        entities::SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            ..credential.into()
        }
        .insert(db)
        .await?;

        if ldap_server_id.is_some() {
            info!(
                "Auto-created SSO user {} and linked to LDAP account",
                preferred_username
            );
        } else {
            info!(
                "Auto-created SSO user {} (no LDAP link)",
                preferred_username
            );
        }

        if !default_roles.is_empty() {
            info!(
                "Assigned default role(s) to auto-created SSO user {}: {:?}",
                preferred_username,
                default_roles
                    .iter()
                    .map(|role| &role.name)
                    .collect::<Vec<_>>()
            );
        }

        Ok(Some(preferred_username))
    }
}

/// Role names in SSO mappings ignore case on every database. A MySQL
/// collation would ignore it in a query while Postgres and SQLite would not
fn role_key(name: &str) -> String {
    name.to_lowercase()
}

/// Roles that SSO role sync manages: those in `names`, or all roles when `None`
fn managed_roles<R>(
    roles: Vec<R>,
    names: Option<Vec<String>>,
    name: impl Fn(&R) -> &str,
    kind: &str,
) -> Vec<R> {
    let Some(names) = names else {
        return roles;
    };
    let existing: HashSet<String> = roles.iter().map(|role| role_key(name(role))).collect();
    for missing in names.iter().filter(|n| !existing.contains(&role_key(n))) {
        warn!("SSO {kind} mapping references non-existent {kind} {missing:?}, skipping");
    }
    let wanted: HashSet<String> = names.iter().map(|n| role_key(n)).collect();
    roles
        .into_iter()
        .filter(|role| wanted.contains(&role_key(name(role))))
        .collect()
}

/// Stores the `sub` of an e-mail-matched login, so the provider can switch to
/// `match_by: subject` without entering every user's subject by hand
async fn record_sso_subject(
    db: &DatabaseConnection,
    cred: &entities::SsoCredential::Model,
    provider: &str,
    subject: &str,
) -> Result<(), WarpgateError> {
    use entities::SsoCredential::{Column, Entity};
    // A `sub` is unique per issuer only
    if cred.provider.as_deref() != Some(provider) {
        return Ok(());
    }
    match &cred.subject {
        Some(stored) if stored == subject => Ok(()),
        Some(stored) => {
            warn!(
                credential = %cred.id,
                "SSO login by e-mail has subject {subject}, but the credential has {stored}"
            );
            Ok(())
        }
        None => match Entity::update_many()
            .col_expr(Column::Subject, Expr::value(subject))
            .filter(Column::Id.eq(cred.id))
            .filter(Column::Subject.is_null())
            .exec(db)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if crate::db::is_unique_violation(&e) => {
                warn!(
                    credential = %cred.id,
                    "Not recording SSO subject {subject}: another credential at {provider} has it"
                );
                Ok(())
            }
            Err(e) => Err(e.into()),
        },
    }
}

impl ConfigProvider for DatabaseConfigProvider {
    async fn list_users(&self) -> Result<Vec<User>, WarpgateError> {
        let db = &self.db;

        let users = entities::User::Entity::find()
            .order_by_asc(entities::User::Column::Username)
            .all(db)
            .await?;

        let users: Result<Vec<User>, _> = users.into_iter().map(TryInto::try_into).collect();

        users
    }

    async fn list_targets(&self) -> Result<Vec<Target>, WarpgateError> {
        let db = &self.db;

        let targets = entities::Target::Entity::find()
            .order_by_asc(entities::Target::Column::Name)
            .all(db)
            .await?;

        self.connectable(targets).await
    }

    async fn get_target_by_name(&self, name: &str) -> Result<Option<Target>, WarpgateError> {
        let db = &self.db;

        let target = entities::Target::Entity::find()
            .filter(entities::Target::Column::Name.eq(name))
            .one(db)
            .await?;

        Ok(self.connectable::<Vec<_>>(target).await?.pop())
    }

    async fn get_target_by_id(&self, id: TargetId) -> Result<Option<Target>, WarpgateError> {
        let target = entities::Target::Entity::find_by_id(id)
            .one(&self.db)
            .await?;
        Ok(self.connectable::<Vec<_>>(target).await?.pop())
    }

    async fn get_target_by_hostname(
        &self,
        hostname: &str,
    ) -> Result<Option<Target>, WarpgateError> {
        let db = &self.db;

        let hostname_query = match db.get_database_backend() {
            DatabaseBackend::MySql => {
                Expr::cust("JSON_UNQUOTE(JSON_EXTRACT(options, '$.http.external_host'))")
            }
            DatabaseBackend::Postgres => Expr::cust(r"options->'http'->>'external_host'"),
            DatabaseBackend::Sqlite => Expr::cust(r"json_extract(options, '$.http.external_host')"),
            backend => {
                return Err(sea_orm::DbErr::Custom(format!(
                    "unsupported database backend: {backend:?}"
                ))
                .into());
            }
        };

        let target = entities::Target::Entity::find()
            .filter(hostname_query.eq(hostname))
            .one(db)
            .await?;

        Ok(self.connectable::<Vec<_>>(target).await?.pop())
    }

    async fn get_credential_policy(
        &self,
        username: &str,
        supported_credential_types: &[CredentialKind],
    ) -> Result<Option<Box<dyn CredentialPolicy + Sync + Send>>, WarpgateError> {
        let db = &self.db;

        let user_model = entities::User::Entity::find_by_username(username)
            .one(db)
            .await?;

        let Some(user_model) = user_model else {
            error!("Selected user not found: {}", username);
            return Ok(None);
        };

        let user = user_model.load_details(db).await?;

        let mut available_credential_types = user
            .credentials
            .iter()
            .map(UserAuthCredential::kind)
            .collect::<HashSet<_>>();
        available_credential_types.insert(CredentialKind::WebUserApproval);

        let supported_credential_types = supported_credential_types
            .iter()
            .copied()
            .collect::<HashSet<_>>()
            .intersection(&available_credential_types)
            .copied()
            .collect::<HashSet<_>>();

        // "Any single credential" policy should not include WebUserApproval
        // if other authentication methods are available because it could lead to user confusion
        let default_policy = Box::new(AnySingleCredentialPolicy {
            supported_credential_types: if supported_credential_types.len() > 1 {
                supported_credential_types
                    .iter()
                    .copied()
                    .filter(|x| x != &CredentialKind::WebUserApproval)
                    .collect()
            } else {
                supported_credential_types.clone()
            },
        }) as Box<dyn CredentialPolicy + Sync + Send>;

        let policy = if let Some(req) = user.credential_policy.clone() {
            let mut policy = PerProtocolCredentialPolicy {
                default: default_policy,
                protocols: HashMap::new(),
            };

            // Only HTTP performs an SSO exchange inline; no other protocol can
            // carry one on the wire, so there a required `Sso` is satisfied by
            // the in-browser approval flow instead. Keyed off the protocol
            // rather than a per-entry flag so the rule has one statement.
            let make_policy = |protocol: Protocol, required: Vec<Vec<CredentialKind>>| {
                let paths = required
                    .into_iter()
                    .map(|path| {
                        path.into_iter()
                            .map(|kind| match (kind, protocol) {
                                (CredentialKind::Sso, Protocol::Http) => CredentialKind::Sso,
                                (CredentialKind::Sso, _) => CredentialKind::WebUserApproval,
                                (kind, _) => kind,
                            })
                            .collect()
                    })
                    .collect();
                Box::new(MultipleCombinationsCredentialPolicy {
                    supported_credential_types: supported_credential_types.clone(),
                    paths,
                }) as Box<dyn CredentialPolicy + Sync + Send>
            };

            // Full destructuring so a new per-protocol config field can't be
            // silently left out of the policy map.
            let UserRequireCredentialsPolicy {
                http,
                kubernetes,
                ssh,
                mysql,
                postgres,
                vnc,
                rdp,
            } = req;

            for (protocol, required) in [
                (Protocol::Http, http),
                (Protocol::Kubernetes, kubernetes),
                (Protocol::Ssh, ssh),
                (Protocol::MySql, mysql),
                (Protocol::Postgres, postgres),
                (Protocol::Vnc, vnc),
                (Protocol::Rdp, rdp),
            ] {
                if let Some(required) = required {
                    policy
                        .protocols
                        .insert(protocol, make_policy(protocol, required));
                }
            }

            Box::new(policy) as Box<dyn CredentialPolicy + Sync + Send>
        } else {
            default_policy
        };

        let parameters = entities::Parameters::Entity::get(db).await?;
        let mfa_factors = parameters.mfa_required_factors(&user.credentials);
        if mfa_factors.is_empty() {
            Ok(Some(policy))
        } else {
            Ok(Some(Box::new(MfaEnforcementPolicy {
                inner: policy,
                required: mfa_factors,
            })))
        }
    }

    async fn username_for_sso_credential(
        &self,
        client_credential: &AuthCredential,
        preferred_username: Option<String>,
        sso_config: SsoProviderConfig,
    ) -> Result<Option<String>, WarpgateError> {
        let db = &self.db;

        let AuthCredential::Sso {
            provider: client_provider,
            identity,
        } = client_credential
        else {
            return Ok(None);
        };

        let cred = entities::SsoCredential::Entity::find()
            .filter(entities::SsoCredential::Entity::matching(
                client_provider,
                identity,
            ))
            .order_by_asc(entities::SsoCredential::Column::Id)
            .one(db)
            .await?;

        if let Some(cred) = cred {
            if let SsoIdentity::Email { subject, .. } = identity {
                record_sso_subject(db, &cred, client_provider, subject).await?;
            }
            let user = cred.find_related(entities::User::Entity).one(db).await?;

            if let Some(user) = user {
                return Ok(Some(user.username));
            }
        }

        if sso_config.auto_create_users {
            let Some(preferred_username) = preferred_username else {
                error!("The OIDC server did not provide a preferred_username claim for this user");
                return Ok(None);
            };
            return self
                .maybe_autocreate_sso_user(
                    db,
                    UserSsoCredential {
                        email: identity.email().map(str::to_owned),
                        provider: Some(client_provider.clone()),
                        subject: Some(identity.subject().to_owned()),
                    },
                    preferred_username,
                    sso_config.default_credential_policy.clone(),
                )
                .await;
        }

        Ok(None)
    }

    async fn validate_credential(
        &self,
        username: &str,
        client_credential: &AuthCredential,
    ) -> Result<Option<StoredCredential>, WarpgateError> {
        let db = &self.db;

        let Some(user_model) = self.user_for_login(username).await? else {
            return Ok(None);
        };

        let matched: Option<StoredCredential> = match client_credential {
            AuthCredential::PublicKey {
                kind,
                public_key_bytes,
            } => {
                self.match_public_key(&user_model, kind, public_key_bytes, LdapKeySync::Always)
                    .await?
            }

            AuthCredential::Password(client_password) => user_model
                .find_related(entities::PasswordCredential::Entity)
                .order_by_asc(entities::PasswordCredential::Column::Id)
                .all(db)
                .await?
                .into_iter()
                .find(|c| {
                    verify_password_hash(client_password.expose_secret(), &c.argon_hash)
                        .unwrap_or_else(|e| {
                            error!(
                                username = &user_model.username[..],
                                "Error verifying password hash: {e}"
                            );
                            false
                        })
                })
                .map(|c| {
                    StoredCredential::new(
                        StoredCredentialKind::Password,
                        c.id,
                        // Fingerprint the hash, not the password
                        StoredCredentialFingerprint::of_stored_verifier(c.argon_hash.as_bytes()),
                    )
                }),

            AuthCredential::Otp(client_otp) => user_model
                .find_related(entities::OtpCredential::Entity)
                .order_by_asc(entities::OtpCredential::Column::Id)
                .all(db)
                .await?
                .into_iter()
                .find(|c| verify_totp(client_otp.expose_secret(), &c.secret_key.clone().into()))
                .map(|c| {
                    StoredCredential::new(
                        StoredCredentialKind::Totp,
                        c.id,
                        StoredCredentialFingerprint::of_stored_verifier(&c.secret_key),
                    )
                }),

            AuthCredential::Sso {
                provider: client_provider,
                identity,
            } => user_model
                .find_related(entities::SsoCredential::Entity)
                .filter(entities::SsoCredential::Entity::matching(
                    client_provider,
                    identity,
                ))
                .order_by_asc(entities::SsoCredential::Column::Id)
                .one(db)
                .await?
                .map(|c| {
                    StoredCredential::new(
                        StoredCredentialKind::Sso,
                        c.id,
                        // The stored row, so nothing the client supplied reaches
                        // the approval rows.
                        StoredCredentialFingerprint::of_stored_verifier(
                            &c.as_fingerprintable_bytes(identity),
                        ),
                    )
                }),

            _ => return Err(WarpgateError::InvalidCredentialType),
        };

        Ok(matched)
    }

    async fn validate_public_key_offer(
        &self,
        username: &str,
        kind: &russh::keys::Algorithm,
        public_key_bytes: &[u8],
    ) -> Result<bool, WarpgateError> {
        let Some(user_model) = self.user_for_login(username).await? else {
            return Ok(false);
        };
        Ok(self
            .match_public_key(&user_model, kind, public_key_bytes, LdapKeySync::OnMiss)
            .await?
            .is_some())
    }

    async fn authorize_target(
        &self,
        username: &str,
        target_name: &str,
    ) -> Result<bool, WarpgateError> {
        let authorized = active_role_assignment_query()
            .inner_join(
                entities::User::Entity,
                Expr::col((
                    entities::UserRoleAssignment::Entity,
                    entities::UserRoleAssignment::Column::UserId,
                ))
                .equals((entities::User::Entity, entities::User::Column::Id)),
            )
            .inner_join(
                entities::Target::Entity,
                Expr::col((
                    entities::TargetRoleAssignment::Entity,
                    entities::TargetRoleAssignment::Column::TargetId,
                ))
                .equals((entities::Target::Entity, entities::Target::Column::Id)),
            )
            .and_where(
                Expr::expr(Func::lower(Expr::col((
                    entities::User::Entity,
                    entities::User::Column::Username,
                ))))
                .eq(username.to_lowercase()),
            )
            .and_where(
                Expr::col((entities::Target::Entity, entities::Target::Column::Name))
                    .eq(target_name),
            )
            .exists(&self.db)
            .await?;

        if !authorized {
            // Cold path: distinguish a missing user/target from missing role
            // grants for diagnosability.
            if entities::User::Entity::find_by_username(username)
                .one(&self.db)
                .await?
                .is_none()
            {
                error!("Selected user not found: {username}");
            } else if entities::Target::Entity::find()
                .filter(entities::Target::Column::Name.eq(target_name))
                .one(&self.db)
                .await?
                .is_none()
            {
                warn!("Selected target not found: {target_name}");
            }
        }

        Ok(authorized)
    }

    async fn authorize_target_by_id(
        &self,
        user_id: UserId,
        target_id: TargetId,
    ) -> Result<bool, WarpgateError> {
        has_role_access(&self.db, user_id, target_id).await
    }

    async fn authorized_target_ids(
        &self,
        user_id: UserId,
    ) -> Result<HashSet<TargetId>, WarpgateError> {
        let query = active_role_assignment_query()
            .column((
                entities::TargetRoleAssignment::Entity,
                entities::TargetRoleAssignment::Column::TargetId,
            ))
            .distinct()
            .and_where(
                Expr::col((
                    entities::UserRoleAssignment::Entity,
                    entities::UserRoleAssignment::Column::UserId,
                ))
                .eq(user_id),
            )
            .to_owned();

        self.db
            .query_all(&query)
            .await?
            .iter()
            .map(|row| row.try_get_by_index(0))
            .collect::<Result<HashSet<TargetId>, _>>()
            .map_err(Into::into)
    }

    async fn apply_sso_role_mappings(
        &self,
        username: &str,
        managed_role_names: Option<Vec<String>>,
        granted: HashMap<String, BTreeSet<String>>,
    ) -> Result<(), WarpgateError> {
        let db = &self.db;
        let user = entities::User::Entity::find_by_username(username)
            .one(db)
            .await?
            .ok_or_else(|| WarpgateError::UserNotFound(username.into()))?;
        let mut granted_by_key: HashMap<String, BTreeSet<String>> = HashMap::new();
        for (role, groups) in granted {
            granted_by_key
                .entry(role_key(&role))
                .or_default()
                .extend(groups);
        }
        let roles = managed_roles(
            entities::Role::Entity::find().all(db).await?,
            managed_role_names,
            |role| &role.name,
            "role",
        );
        let mut assignments: HashMap<_, _> = entities::UserRoleAssignment::Entity::find_active()
            .filter(entities::UserRoleAssignment::Column::UserId.eq(user.id))
            .all(db)
            .await?
            .into_iter()
            .map(|assignment| (assignment.role_id, assignment))
            .collect();

        for role in roles {
            let role_name = &role.name;
            match (
                assignments.remove(&role.id),
                granted_by_key.get(&role_key(role_name)),
            ) {
                (assignment, Some(groups)) => {
                    let assignment = match assignment {
                        Some(assignment) => assignment,
                        None => {
                            info!("Adding role {role_name} for user {username} (from SSO)");
                            entities::UserRoleAssignment::Entity::idempotent_grant(
                                db, user.id, role.id, None,
                            )
                            .await?
                        }
                    };
                    // An OIDC bearer login runs on every Kubernetes request.
                    // Unchanged groups must not cost a write
                    if let Some(model) = assignment.with_sso_groups(GroupNames(groups.clone())) {
                        model.update(db).await?;
                    }
                }
                (Some(assignment), None) => {
                    info!("Removing role {role_name} for user {username} (from SSO)");
                    assignment.revoked().update(db).await?;
                }
                (None, None) => (),
            }
        }

        Ok(())
    }

    async fn apply_sso_admin_role_mappings(
        &self,
        username: &str,
        managed_admin_role_names: Option<Vec<String>>,
        assigned_admin_role_names: Vec<String>,
    ) -> Result<(), WarpgateError> {
        let db = &self.db;
        let user = entities::User::Entity::find_by_username(username)
            .one(db)
            .await?
            .ok_or_else(|| WarpgateError::UserNotFound(username.into()))?;

        let assigned: HashSet<String> = assigned_admin_role_names
            .iter()
            .map(|n| role_key(n))
            .collect();
        let roles = managed_roles(
            entities::AdminRole::Entity::find().all(db).await?,
            managed_admin_role_names,
            |role| &role.name,
            "admin role",
        );
        let mut assignments: HashMap<_, _> = entities::UserAdminRoleAssignment::Entity::find()
            .filter(entities::UserAdminRoleAssignment::Column::UserId.eq(user.id))
            .all(db)
            .await?
            .into_iter()
            .map(|assignment| (assignment.admin_role_id, assignment))
            .collect();

        for role in roles {
            let role_name = &role.name;
            match (
                assignments.remove(&role.id),
                assigned.contains(&role_key(role_name)),
            ) {
                (None, true) => {
                    info!("Adding admin role {role_name} for user {username} (from SSO)");
                    entities::UserAdminRoleAssignment::ActiveModel {
                        user_id: Set(user.id),
                        admin_role_id: Set(role.id),
                    }
                    .insert(db)
                    .await?;
                }
                (Some(assignment), false) => {
                    info!("Removing admin role {role_name} for user {username} (from SSO)");
                    assignment.delete(db).await?;
                }
                _ => (),
            }
        }

        Ok(())
    }

    async fn update_public_key_last_used(
        &self,
        credential: Option<AuthCredential>,
    ) -> Result<(), WarpgateError> {
        let db = &self.db;

        let Some(AuthCredential::PublicKey {
            kind,
            public_key_bytes,
        }) = credential
        else {
            error!("Invalid or missing public key credential");
            return Err(WarpgateError::InvalidCredentialType);
        };

        // Encode public key and match it against the database
        let base64_bytes = data_encoding::BASE64.encode(&public_key_bytes);
        let openssh_public_key = format!("{kind} {base64_bytes}");

        debug!(
            "Attempting to update last_used for public key: {}",
            openssh_public_key
        );

        // Find the public key credential
        let public_key_credential = entities::PublicKeyCredential::Entity::find()
            .filter(
                entities::PublicKeyCredential::Column::OpensshPublicKey
                    .eq(openssh_public_key.clone()),
            )
            .one(db)
            .await?;

        let Some(public_key_credential) = public_key_credential else {
            warn!(
                "Public key not found in the database: {}",
                openssh_public_key
            );
            return Ok(()); // Gracefully return if the key is not found
        };

        // Update the `last_used` (last used) timestamp
        let mut active_model: entities::PublicKeyCredential::ActiveModel =
            public_key_credential.into();
        active_model.last_used = Set(Some(OffsetDateTime::now_utc()));

        active_model.update(db).await.map_err(|e| {
            error!("Failed to update last_used for public key: {:?}", e);
            WarpgateError::DatabaseError(e)
        })?;

        Ok(())
    }

    async fn validate_api_token(
        &self,
        token: &str,
    ) -> Result<Option<ValidatedApiToken>, WarpgateError> {
        let db = &self.db;
        let Some(api_token) = entities::ApiToken::Entity::find()
            .filter(
                entities::ApiToken::Column::SecretHash
                    .eq(hash_secret(token))
                    .and(entities::ApiToken::Column::Expiry.gt(OffsetDateTime::now_utc())),
            )
            .one(db)
            .await?
        else {
            return Ok(None);
        };

        let Some(user) = api_token
            .find_related(entities::User::Entity)
            .one(db)
            .await?
        else {
            return Err(WarpgateError::InconsistentState(
                "No user matching the API token".into(),
            ));
        };

        Ok(Some(ValidatedApiToken {
            id: api_token.id,
            user: user.try_into()?,
        }))
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::collections::BTreeMap;

    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database};
    use warpgate_common::RoleId;
    use warpgate_common::auth::{CredentialPolicyResponse, StoredCredentials};
    use warpgate_common::helpers::hash::hash_password;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    async fn user_with_password(db: &DatabaseConnection, username: &str, password: &str) {
        let user = entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!(null)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();

        entities::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            argon_hash: Set(hash_password(password)),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn user_with_key(db: &DatabaseConnection, key: &str) -> (UserId, Uuid) {
        let user = entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set("ldap-user".to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!(null)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();

        let credential = entities::PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            label: Set("from LDAP".to_owned()),
            date_added: Set(Some(OffsetDateTime::UNIX_EPOCH)),
            last_used: Set(Some(OffsetDateTime::UNIX_EPOCH)),
            openssh_public_key: Set(key.to_owned()),
        }
        .insert(db)
        .await
        .unwrap();

        (user.id, credential.id)
    }

    /// The sync runs on *every* public-key login. Replacing the rows wholesale
    /// would give a key a new id each time — and the id is what a remembered
    /// approval is keyed on — as well as resetting when the key was added and
    /// wiping when it was last used.
    #[tokio::test]
    async fn re_syncing_leaves_an_unchanged_key_alone() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let (user_id, credential_id) = user_with_key(&db, "ssh-ed25519 AAAAkept").await;

        let sync = reconcile_ldap_ssh_keys(
            &db,
            user_id,
            [
                "ssh-ed25519 AAAAkept".to_owned(),
                "ssh-ed25519 AAAAnew".to_owned(),
            ]
            .into_iter()
            .collect(),
        )
        .await
        .unwrap();
        assert_eq!((sync.unchanged, sync.added, sync.removed), (1, 1, 0));

        let kept = entities::PublicKeyCredential::Entity::find_by_id(credential_id)
            .one(&db)
            .await
            .unwrap()
            .expect("the unchanged key must keep its row, and so its identity");
        assert_eq!(kept.openssh_public_key, "ssh-ed25519 AAAAkept");
        assert_eq!(kept.date_added, Some(OffsetDateTime::UNIX_EPOCH));
        assert_eq!(
            kept.last_used,
            Some(OffsetDateTime::UNIX_EPOCH),
            "a re-sync must not forget when the key was last used",
        );
    }

    /// The other half: LDAP is the authority, so a key it stops listing goes.
    #[tokio::test]
    async fn re_syncing_removes_a_withdrawn_key() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let (user_id, credential_id) = user_with_key(&db, "ssh-ed25519 AAAAold").await;

        let sync = reconcile_ldap_ssh_keys(&db, user_id, HashSet::new())
            .await
            .unwrap();
        assert_eq!((sync.unchanged, sync.added, sync.removed), (0, 0, 1));
        assert!(
            entities::PublicKeyCredential::Entity::find_by_id(credential_id)
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// Deprovisioning in the directory must withdraw the keys it granted.
    #[test]
    fn a_missing_ldap_user_has_no_desired_keys() {
        assert!(desired_ldap_ssh_keys(None).unwrap().is_empty());
    }

    async fn user_named(db: &DatabaseConnection, username: &str) -> UserId {
        entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!(null)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap()
        .id
    }

    async fn add_key(db: &DatabaseConnection, user_id: UserId, key: &str) -> Uuid {
        entities::PublicKeyCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            label: Set(String::new()),
            date_added: Set(None),
            last_used: Set(None),
            openssh_public_key: Set(key.to_owned()),
        }
        .insert(db)
        .await
        .unwrap()
        .id
    }

    /// What production actually compares: the digest the approval row carries,
    /// not the struct. A field missing from the encoding is invisible to `==`.
    fn identity_digest(credential: StoredCredential) -> String {
        StoredCredentials::new(vec![credential]).digest()
    }

    fn offered_key(key: &str) -> AuthCredential {
        let (kind, base64) = key.split_once(' ').unwrap();
        AuthCredential::PublicKey {
            kind: kind.parse().unwrap(),
            public_key_bytes: BASE64.decode(base64.as_bytes()).unwrap().into(),
        }
    }

    #[tokio::test]
    async fn a_loaded_target_is_held_to_the_post_quantum_policy() {
        use warpgate_common::{SshCryptoLevel, TargetOptions};
        use warpgate_tls::TlsCryptoLevel;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let add_target = async |name: &str, kind, options| {
            entities::Target::ActiveModel {
                id: Set(TargetId(Uuid::new_v4())),
                name: Set(name.into()),
                description: Set(String::new()),
                kind: Set(kind),
                options: Set(options),
                rate_limit_bytes_per_second: Set(None),
                group_id: Set(None),
                ticket_max_duration_seconds: Set(None),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                ticket_max_uses: Set(None),
                require_approval: Set(false),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap()
            .id
        };
        let id = add_target(
            "legacy-box",
            entities::Target::TargetKind::Ssh,
            serde_json::json!({"ssh": {"host": "h"}}),
        )
        .await;

        let policy = Arc::new(std::sync::Mutex::new(PostQuantumPolicy::default()));
        let provider = DatabaseConfigProvider::new(
            &db,
            Arc::new(CachedParameter::every(
                std::time::Duration::ZERO,
                db.clone(),
                {
                    let policy = policy.clone();
                    move |_| {
                        let policy = policy.lock().unwrap().clone();
                        Box::pin(async move { Ok(policy) })
                    }
                },
            )),
        );
        let level = |target: Option<Target>| match target.unwrap().options {
            TargetOptions::Ssh(options) => options.crypto_level,
            other => panic!("{other:?}"),
        };

        assert_eq!(
            level(provider.get_target_by_id(id).await.unwrap()),
            SshCryptoLevel::Modern
        );

        *policy.lock().unwrap() = PostQuantumPolicy {
            targets: [Protocol::Ssh].into_iter().collect(),
            ..Default::default()
        };
        assert_eq!(
            level(provider.get_target_by_id(id).await.unwrap()),
            SshCryptoLevel::PostQuantumOnly
        );
        assert_eq!(
            level(provider.get_target_by_name("legacy-box").await.unwrap()),
            SshCryptoLevel::PostQuantumOnly
        );
        assert_eq!(
            level(provider.list_targets().await.unwrap().pop()),
            SshCryptoLevel::PostQuantumOnly
        );

        add_target(
            "app",
            entities::Target::TargetKind::Http,
            serde_json::json!({
                "http": {"url": "http://app.internal", "external_host": "app.example.com"},
            }),
        )
        .await;
        *policy.lock().unwrap() = PostQuantumPolicy {
            targets: [Protocol::Http].into_iter().collect(),
            ..Default::default()
        };
        let by_hostname = provider
            .get_target_by_hostname("app.example.com")
            .await
            .unwrap();
        match by_hostname.unwrap().options {
            TargetOptions::Http(options) => {
                assert_eq!(options.tls.crypto_level, TlsCryptoLevel::PostQuantumOnly);
            }
            other => panic!("{other:?}"),
        }
    }

    /// Two users may enrol the very same public key. Keyed on the material
    /// alone they would be one credential, and an approval remembered for one
    /// would be matched by the other.
    #[tokio::test]
    async fn one_key_enrolled_twice_is_two_credentials() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKp8kMhTHrJRfKPQD5vJ3vRZ0F3sZbXQ0m5vZ8xJvVQe";
        let alice = user_named(&db, "alice").await;
        let bob = user_named(&db, "bob").await;
        add_key(&db, alice, key).await;
        add_key(&db, bob, key).await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let offered = offered_key(key);
        let for_alice = provider
            .validate_credential("alice", &offered)
            .await
            .unwrap();
        let for_bob = provider.validate_credential("bob", &offered).await.unwrap();

        let for_alice = for_alice.expect("alice's key is accepted");
        let for_bob = for_bob.expect("bob's key is accepted");
        assert_ne!(
            identity_digest(for_alice),
            identity_digest(for_bob),
            "the same key in two rows is two credentials",
        );
    }

    /// The admin endpoint replaces a key's material while keeping its row, so
    /// the id alone cannot notice a rotation — an approval remembered for the
    /// old key would carry over to whatever replaced it.
    #[tokio::test]
    async fn replacing_a_keys_material_in_place_changes_its_identity() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let old =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKp8kMhTHrJRfKPQD5vJ3vRZ0F3sZbXQ0m5vZ8xJvVQe";
        let new =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB2vQ8kZ0F3sZbXQ0m5vZ8xJvVQeKp8kMhTHrJRfKPQD";
        let user_id = user_named(&db, "alice").await;
        let credential_id = add_key(&db, user_id, old).await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let before = provider
            .validate_credential("alice", &offered_key(old))
            .await
            .unwrap()
            .expect("the enrolled key is accepted");

        // Exactly what `PUT .../public-keys/:id` does: same row, new material.
        entities::PublicKeyCredential::ActiveModel {
            id: Set(credential_id),
            openssh_public_key: Set(new.to_owned()),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();

        let after = provider
            .validate_credential("alice", &offered_key(new))
            .await
            .unwrap()
            .expect("the replacement is accepted");

        assert_ne!(
            identity_digest(before),
            identity_digest(after),
            "a rotated key must not inherit the old key's remembered approvals",
        );
    }

    /// Re-hashing a password produces a different Argon2 string for the very
    /// same password. The identity must follow that stored string, so it
    /// changes — which is the only assertion that can tell a verifier taken
    /// from the stored side from one taken from the client's submission.
    ///
    /// It matters because the submitted password must never be digested into
    /// an approval row: that would place a cheap second representation of a
    /// live password beside the Argon2 hash meant to protect it.
    #[tokio::test]
    async fn rehashing_a_password_changes_its_identity() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        user_with_password(&db, "alice", "same-password").await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let submitted = AuthCredential::Password("same-password".to_string().into());
        let before = provider
            .validate_credential("alice", &submitted)
            .await
            .unwrap()
            .expect("the password is accepted");

        // Same row, same password, freshly hashed — so only the stored string
        // differs.
        let stored = entities::PasswordCredential::Entity::find()
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        entities::PasswordCredential::ActiveModel {
            id: Set(stored.id),
            argon_hash: Set(hash_password("same-password")),
            ..Default::default()
        }
        .update(&db)
        .await
        .unwrap();

        let after = provider
            .validate_credential("alice", &submitted)
            .await
            .unwrap()
            .expect("the password is still accepted");

        assert_ne!(
            identity_digest(before),
            identity_digest(after),
            "the identity must follow the stored hash, not the submitted password",
        );
    }

    /// The fingerprint an accepted password produces must follow the *stored*
    /// credential, not the password itself.
    ///
    /// Two accounts sharing a password are two different stored rows, so they
    /// must not share an identity.
    ///
    /// Note this alone does *not* prove the identity avoids the submitted
    /// password — the two rows differ by id whatever the verifier is derived
    /// from. `rehashing_a_password_changes_its_identity` is what pins that.
    #[tokio::test]
    async fn a_password_is_identified_by_its_stored_row() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        user_with_password(&db, "alice", "same-password").await;
        user_with_password(&db, "bob", "same-password").await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let submitted = AuthCredential::Password("same-password".to_string().into());

        let alice = provider
            .validate_credential("alice", &submitted)
            .await
            .unwrap()
            .expect("the password should be accepted");
        let bob = provider
            .validate_credential("bob", &submitted)
            .await
            .unwrap()
            .expect("the password should be accepted");

        assert_ne!(
            identity_digest(alice),
            identity_digest(bob),
            "one password must not identify two stored credentials",
        );
        assert_eq!(
            alice,
            provider
                .validate_credential("alice", &submitted)
                .await
                .unwrap()
                .unwrap(),
            "the same stored credential must stay recognisable, or no approval could be remembered",
        );
        assert_eq!(
            provider
                .validate_credential(
                    "alice",
                    &AuthCredential::Password("wrong".to_string().into())
                )
                .await
                .unwrap(),
            None,
        );
    }

    async fn sso_db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    async fn user_with_sso(
        db: &DatabaseConnection,
        username: &str,
        provider: Option<&str>,
        email: &str,
        subject: Option<&str>,
    ) -> Result<entities::SsoCredential::Model, sea_orm::DbErr> {
        let user = entities::User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.to_owned()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!(null)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        entities::SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            provider: Set(provider.map(str::to_owned)),
            email: Set(Some(email.to_owned())),
            subject: Set(subject.map(str::to_owned)),
        }
        .insert(db)
        .await
    }

    fn by_email(provider: &str, email: &str, subject: &str) -> AuthCredential {
        AuthCredential::Sso {
            provider: provider.to_owned(),
            identity: SsoIdentity::Email {
                email: email.to_owned(),
                subject: subject.to_owned(),
            },
        }
    }

    fn by_subject(provider: &str, subject: &str) -> AuthCredential {
        AuthCredential::Sso {
            provider: provider.to_owned(),
            identity: SsoIdentity::Subject {
                subject: subject.to_owned(),
                email: None,
            },
        }
    }

    async fn lookup(db: &DatabaseConnection, login: &AuthCredential) -> Option<String> {
        let config = serde_json::from_value(serde_json::json!({
            "name": "keycloak",
            "provider": {
                "type": "custom",
                "client_id": "warpgate",
                "client_secret": "secret",
                "issuer_url": "https://id.example",
                "scopes": ["openid"],
            },
        }))
        .unwrap();
        DatabaseConfigProvider::without_policy(db)
            .username_for_sso_credential(login, None, config)
            .await
            .unwrap()
    }

    async fn assert_lookups(db: &DatabaseConnection, cases: &[(AuthCredential, Option<&str>)]) {
        for (login, expected) in cases {
            assert_eq!(lookup(db, login).await.as_deref(), *expected, "{login:?}");
        }
    }

    #[test]
    fn match_by_defaults_to_email() {
        let cfg: SsoProviderConfig = serde_json::from_value(serde_json::json!({
            "name": "keycloak",
            "provider": { "type": "custom", "client_id": "w", "client_secret": "s", "issuer_url": "https://id.example", "scopes": ["openid"] },
        }))
        .unwrap();
        assert_eq!(cfg.match_by, warpgate_sso::SsoMatchBy::Email);
    }

    #[tokio::test]
    async fn sso_match_by_email_ignores_the_subject() {
        let db = sso_db().await;
        user_with_sso(
            &db,
            "alice",
            Some("keycloak"),
            "alice@example",
            Some("sub-alice"),
        )
        .await
        .unwrap();
        user_with_sso(&db, "bob", None, "bob@example", None)
            .await
            .unwrap();

        assert_lookups(
            &db,
            &[
                (
                    by_email("keycloak", "alice@example", "another-sub"),
                    Some("alice"),
                ),
                (by_email("keycloak", "alice@new.example", "sub-alice"), None),
                (by_email("keycloak", "bob@example", "sub-bob"), Some("bob")),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn sso_match_by_subject_uses_only_provider_and_subject() {
        let db = sso_db().await;
        user_with_sso(
            &db,
            "alice",
            Some("keycloak"),
            "alice@example",
            Some("sub-alice"),
        )
        .await
        .unwrap();
        user_with_sso(&db, "carol", None, "carol@example", Some("sub-carol"))
            .await
            .unwrap();

        assert_lookups(
            &db,
            &[
                (by_subject("keycloak", "sub-alice"), Some("alice")),
                (by_subject("keycloak", "someone-else"), None),
                (by_subject("other-idp", "sub-alice"), None),
                (by_subject("keycloak", "sub-carol"), None),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn sso_email_login_records_the_subject() {
        let db = sso_db().await;
        user_with_sso(&db, "alice", Some("keycloak"), "alice@example", None)
            .await
            .unwrap();
        user_with_sso(&db, "bob", None, "bob@example", None)
            .await
            .unwrap();

        assert_lookups(
            &db,
            &[
                (
                    by_email("keycloak", "alice@example", "sub-alice"),
                    Some("alice"),
                ),
                (by_subject("keycloak", "sub-alice"), Some("alice")),
                (by_email("keycloak", "bob@example", "sub-bob"), Some("bob")),
                (by_subject("keycloak", "sub-bob"), None),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn sso_subject_is_unique_per_provider() {
        let db = sso_db().await;
        for (user, provider) in [
            ("a", Some("keycloak")),
            ("b", Some("other")),
            ("c", None),
            ("d", None),
        ] {
            user_with_sso(&db, user, provider, "", Some("sub"))
                .await
                .unwrap();
        }
        let err = user_with_sso(&db, "e", Some("keycloak"), "", Some("sub"))
            .await
            .unwrap_err();
        assert!(crate::db::is_unique_violation(&err), "{err:?}");
    }

    #[tokio::test]
    async fn sso_validate_credential_follows_match_by() {
        let db = sso_db().await;
        user_with_sso(
            &db,
            "alice",
            Some("keycloak"),
            "alice@example",
            Some("sub-alice"),
        )
        .await
        .unwrap();
        let provider = DatabaseConfigProvider::without_policy(&db);
        for (login, valid) in [
            (by_subject("keycloak", "sub-alice"), true),
            (by_subject("keycloak", "other"), false),
            (by_email("keycloak", "alice@example", "other"), true),
            (
                by_email("keycloak", "alice@new.example", "sub-alice"),
                false,
            ),
        ] {
            let result = provider.validate_credential("alice", &login).await.unwrap();
            assert_eq!(result.is_some(), valid, "{login:?}");
        }
    }

    #[tokio::test]
    async fn default_postgres_policy_offers_web_approval_only_without_a_password() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        user_named(&db, "sso-only").await;
        user_with_password(&db, "has-password", "password").await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        for (username, expected) in [
            ("sso-only", CredentialKind::WebUserApproval),
            ("has-password", CredentialKind::Password),
        ] {
            let policy = provider
                .get_credential_policy(
                    username,
                    &[CredentialKind::Password, CredentialKind::WebUserApproval],
                )
                .await
                .unwrap()
                .expect("the user must have a credential policy");

            let CredentialPolicyResponse::Need(needed) =
                policy.is_sufficient(Protocol::Postgres, &HashSet::new())
            else {
                panic!("expected Need for {username}");
            };
            assert_eq!(needed, [expected].into_iter().collect(), "user: {username}");
        }
    }

    async fn role_named(db: &DatabaseConnection, name: &str) -> RoleId {
        entities::Role::ActiveModel {
            id: Set(RoleId(Uuid::new_v4())),
            name: Set(name.to_owned()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        }
        .insert(db)
        .await
        .unwrap()
        .id
    }

    fn role_groups<C, G>(roles: &[(&str, &[&str])]) -> C
    where
        C: FromIterator<(String, G)>,
        G: FromIterator<String>,
    {
        roles
            .iter()
            .map(|(role, groups)| {
                let groups = groups.iter().map(|group| (*group).to_owned()).collect();
                ((*role).to_owned(), groups)
            })
            .collect()
    }

    #[test]
    fn managed_roles_ignore_case() {
        let roles = || {
            ["wg-dev", "WG-Prod", "wg-other"]
                .map(str::to_owned)
                .to_vec()
        };
        let names = |names: &[&str]| Some(names.iter().map(|n| (*n).to_owned()).collect());

        assert_eq!(managed_roles(roles(), None, |r| r, "role"), roles());
        assert_eq!(
            managed_roles(
                roles(),
                names(&["wg-dev", "wg-prod", "missing"]),
                |r| r,
                "role"
            ),
            ["wg-dev", "WG-Prod"]
        );
    }

    /// Kubernetes impersonation sends these groups to the cluster. They must
    /// not outlive the assignment that an SSO login recorded them on
    #[tokio::test]
    async fn sso_groups_live_and_die_with_the_assignment() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let user_id = user_named(&db, "dev").await;
        let mut roles = HashMap::new();
        for role in ["wg-dev", "wg-everyone", "by-hand", "wg-prod"] {
            roles.insert(role, role_named(&db, role).await);
        }
        let grant_by_hand = async |role: &str| {
            entities::UserRoleAssignment::Entity::idempotent_grant(&db, user_id, roles[role], None)
                .await
                .unwrap();
        };
        grant_by_hand("by-hand").await;

        let provider = DatabaseConfigProvider::without_policy(&db);
        let login = async |granted: &[(&str, &[&str])]| {
            let managed = ["wg-dev", "wg-everyone", "wg-prod"].map(str::to_owned);
            provider
                .apply_sso_role_mappings("dev", Some(managed.into()), role_groups(granted))
                .await
                .unwrap();
        };
        let active = async || {
            entities::UserRoleAssignment::Entity::active_roles_with_sso_groups(&db, user_id)
                .await
                .unwrap()
                .into_iter()
                .map(|(role, groups)| (role, groups.into_iter().collect::<Vec<_>>()))
                .collect::<BTreeMap<_, _>>()
        };
        let expected = role_groups::<BTreeMap<_, Vec<_>>, _>;

        login(&[
            ("wg-dev", &["eng-dev"]),
            ("wg-everyone", &[]),
            ("wg-prod", &["sre", "eng-prod"]),
        ])
        .await;
        assert_eq!(
            active().await,
            expected(&[
                ("by-hand", &[]),
                ("wg-dev", &["eng-dev"]),
                ("wg-everyone", &[]),
                ("wg-prod", &["eng-prod", "sre"]),
            ])
        );

        // The next login replaces the groups. A role that it no longer grants
        // is revoked with its groups
        login(&[("wg-dev", &["eng-platform"])]).await;
        assert_eq!(
            active().await,
            expected(&[("by-hand", &[]), ("wg-dev", &["eng-platform"])])
        );

        // An expired assignment keeps its groups but is not active. Granting
        // the role back by hand drops them
        login(&[("wg-dev", &["eng-platform"]), ("wg-prod", &["sre"])]).await;
        let assignment =
            entities::UserRoleAssignment::Entity::find_by_id((user_id, roles["wg-prod"]))
                .one(&db)
                .await
                .unwrap()
                .unwrap();
        let mut expired: entities::UserRoleAssignment::ActiveModel = assignment.into();
        expired.expires_at = Set(Some(OffsetDateTime::now_utc() - time::Duration::seconds(1)));
        assert!(expired.update(&db).await.unwrap().sso_groups.is_some());
        assert!(!active().await.contains_key("wg-prod"));
        grant_by_hand("wg-prod").await;
        assert_eq!(active().await["wg-prod"], Vec::<String>::new());
    }
}

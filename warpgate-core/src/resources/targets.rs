use std::collections::HashMap;

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, ModelTrait, QueryFilter,
    Set, TransactionSession, TransactionTrait,
};
use uuid::Uuid;
pub use warpgate_common::TargetDataRequest;
use warpgate_common::{
    RoleId, RowId, SSHTargetAuth, SshClientKeyId, StoredSecrets, Target as TargetConfig,
    TargetGroupId, TargetId, TargetOptions, WarpgateError,
};
use warpgate_db_entities::{
    AccessAssignment, AccessGroupExclusion, AccessGroupGrant, AccessMigrationReview, KnownHost,
    Role, SshClientKey, Target, TargetAccount, TargetGroup, TargetRoleAssignment, TargetSession,
    Ticket, TicketRequest, begin_write,
};
use warpgate_resources::{
    Comparable, ComparableValues, OptionReferences, ResourceKind, Row, TargetSpec,
};

use super::audit::{Audited, ChangedBy, Subject, Unaudited};
use super::{
    Actor, AdmittedSessions, OwnedEntity, ResourceError, check_name, name_taken, names_of,
};
use crate::access_control::{protocol_of, uses_accounts};
use crate::logging::AuditEvent;

impl OwnedEntity for Target::Entity {
    type Id = TargetId;
    const KIND: ResourceKind = ResourceKind::Target;
    const ID: Self::Column = Target::Column::Id;
    const NAME: Self::Column = Target::Column::Name;
    const PROVIDER: Self::Column = Target::Column::Provider;
}

/// What a target's settings are stored as: encrypted, and with no account in them (those
/// live in its Accounts, see [`super::target_accounts`]).
fn serialize_options_for_storage(
    mut options: TargetOptions,
) -> Result<serde_json::Value, WarpgateError> {
    super::target_accounts::strip_account_fields(&mut options);
    options.encrypt_all()?;
    Ok(serde_json::to_value(options)?)
}

fn set_data(
    model: &mut Target::ActiveModel,
    data: &TargetDataRequest,
) -> Result<(), ResourceError> {
    if let Some(tls) = data.options.tls() {
        tls.check_ca().map_err(ResourceError::InvalidTlsCa)?;
    }
    model.name = Set(data.name.clone());
    model.description = Set(data.description.clone().unwrap_or_default());
    model.options = Set(serialize_options_for_storage(data.options.clone())?);
    model.rate_limit_bytes_per_second = Set(data.rate_limit_bytes_per_second.map(i64::from));
    model.group_id = Set(data.group_id);
    model.ticket_max_duration_seconds = Set(data.ticket_max_duration_seconds);
    model.ticket_requests_disabled = Set(data.ticket_requests_disabled);
    model.ticket_require_approval = Set(data.ticket_require_approval);
    model.require_approval = Set(data.require_approval);
    model.ticket_max_uses = Set(data.ticket_max_uses);
    Ok(())
}

/// Names of the rows that targets reference by ID
#[derive(Default)]
pub(super) struct Names {
    pub(super) groups: HashMap<TargetGroupId, String>,
    pub(super) keys: HashMap<SshClientKeyId, String>,
    pub(super) targets: HashMap<TargetId, String>,
}

impl Names {
    /// Loads only the names that `targets` reference
    pub(super) async fn referenced_by<C: ConnectionTrait>(
        db: &C,
        targets: &[&TargetConfig],
    ) -> Result<Self, DbErr> {
        let (mut groups, mut keys, mut jump_hosts) = (vec![], vec![], vec![]);
        for target in targets {
            groups.extend(target.group_id);
            if let TargetOptions::Ssh(ssh) = &target.options {
                jump_hosts.extend(ssh.jump_host);
                if let SSHTargetAuth::PublicKey(auth) = &ssh.auth {
                    keys.extend(auth.key_id);
                }
            }
        }

        Ok(Self {
            groups: names_of::<TargetGroup::Entity, _>(db, groups).await?,
            keys: names_of::<SshClientKey::Entity, _>(db, keys).await?,
            targets: names_of::<Target::Entity, _>(db, jump_hosts).await?,
        })
    }
}

pub(super) fn row(mut target: TargetConfig, roles: Vec<String>, names: &Names) -> Row<TargetSpec> {
    let mut references = OptionReferences::default();
    if let TargetOptions::Ssh(ssh) = &mut target.options {
        // A deleted jump host keeps its ID as the name. No row is called
        // that, so a plan refuses the target.
        references.jump_host = ssh.jump_host.take().map(|id| {
            let name = names.targets.get(&id).cloned();
            name.unwrap_or_else(|| id.to_string())
        });
        if let SSHTargetAuth::PublicKey(auth) = &mut ssh.auth {
            // A deleted key is treated as no key. A connection falls back
            // to the default keys in the same way.
            references.client_key = auth
                .key_id
                .take()
                .and_then(|id| names.keys.get(&id).cloned());
        }
    }
    Row {
        id: target.id.uuid(),
        name: target.name,
        provider: target.provider,
        live: TargetSpec {
            description: target.description,
            group: target
                .group_id
                .and_then(|id| names.groups.get(&id).cloned()),
            roles,
            options: target.options,
            rate_limit_bytes_per_second: target.rate_limit_bytes_per_second,
            ticket_max_duration_seconds: target.ticket_max_duration_seconds,
            ticket_requests_disabled: target.ticket_requests_disabled,
            ticket_require_approval: target.ticket_require_approval,
            require_approval: target.require_approval,
            ticket_max_uses: target.ticket_max_uses,
            references,
        },
    }
}

impl Audited for Target::Model {
    fn subject(&self) -> Subject {
        Subject::of::<Target::Entity>(self.id)
    }

    fn name(&self) -> String {
        self.name.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let target = TargetConfig::try_from(self.clone())?;
        let names = Names::referenced_by(db, &[&target]).await?;
        // A role assignment has a log entry of its own
        Ok(row(target, vec![], &names).live.compared()?)
    }
}

/// Create a target. An account its settings name (as API clients written before target
/// accounts, and GitOps resource files, send one) becomes its primary account; it grants
/// nobody anything. Callers that need the two writes together pass a transaction.
pub async fn create<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    data: &TargetDataRequest,
) -> Result<Unaudited<Target::Model>, ResourceError> {
    check_name(&data.name)?;
    let mut model = Target::ActiveModel {
        id: Set(TargetId(Uuid::new_v4())),
        kind: Set((&data.options).into()),
        provider: Set(actor.provider_id()),
        ..Default::default()
    };
    set_data(&mut model, data)?;
    let target = model.insert(db).await.map_err(name_taken)?;
    super::target_accounts::sync_primary(db, &target, &data.options, None).await?;
    Ok(Unaudited::created(target))
}

/// Update a target. As on [`create`], an account its settings name updates its primary
/// account; the Warpgate UI sends them blank and manages accounts on their own.
pub async fn update<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
    data: &TargetDataRequest,
) -> Result<Unaudited<Target::Model>, ResourceError> {
    check_name(&data.name)?;
    let before = Target::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(before.provider)?;
    if before.kind != (&data.options).into() {
        return Err(ResourceError::ProtocolChange);
    }

    let mut model: Target::ActiveModel = before.clone().into();
    set_data(&mut model, data)?;
    let after = model.update(db).await.map_err(name_taken)?;
    super::target_accounts::sync_primary(db, &after, &data.options, None).await?;
    Ok(Unaudited::updated(before, after))
}

pub async fn delete<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
) -> Result<(Unaudited<Target::Model>, AdmittedSessions), ResourceError> {
    let txn = begin_write(db).await?;
    let target = Target::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(target.provider)?;

    TargetRoleAssignment::Entity::delete_many()
        .filter(TargetRoleAssignment::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    // Access Control: everything that named the target or its accounts goes with it.
    AccessGroupExclusion::Entity::delete_many()
        .filter(AccessGroupExclusion::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;
    AccessGroupGrant::Entity::delete_many()
        .filter(AccessGroupGrant::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;
    AccessAssignment::Entity::delete_many()
        .filter(AccessAssignment::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;
    AccessMigrationReview::Entity::delete_many()
        .filter(AccessMigrationReview::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;
    TargetAccount::Entity::delete_many()
        .filter(TargetAccount::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    TicketRequest::Entity::delete_many()
        .filter(TicketRequest::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    let admitted = TargetSession::open_user_sessions_admitted_by_tickets(
        &txn,
        Ticket::Column::TargetId.eq(target.id),
    )
    .await?;
    Ticket::Entity::delete_many()
        .filter(Ticket::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    let options = serde_json::from_value::<TargetOptions>(target.options.clone())
        .map_err(WarpgateError::from)?;
    if let TargetOptions::Ssh(ssh_options) = &options {
        KnownHost::Entity::delete_many()
            .filter(KnownHost::Column::Host.eq(&ssh_options.host))
            .filter(KnownHost::Column::Port.eq(i32::from(ssh_options.port)))
            .exec(&txn)
            .await?;
    }

    target.clone().delete(&txn).await?;
    txn.commit().await?;
    Ok((Unaudited::deleted(target), AdmittedSessions(admitted)))
}

/// Logged with [`RoleAssignmentChange::audit`]
#[derive(Debug)]
#[must_use]
pub struct RoleAssignmentChange {
    pub(super) target: Target::Model,
    pub(super) role: Role::Model,
    pub(super) added: bool,
    /// The access group grants made or removed with it, which is what actually changes who
    /// may connect.
    pub grants: Vec<AccessGroupGrant::Model>,
}

impl RoleAssignmentChange {
    pub fn audit(&self, by: ChangedBy) {
        AuditEvent::TargetRoleChanged {
            added: self.added,
            target_id: self.target.id,
            target_name: self.target.name.clone(),
            role_id: self.role.id,
            role_name: self.role.name.clone(),
            by,
        }
        .emit();
    }
}

/// The rows of an assignment that `actor` may change. Role assignments have
/// no owner column, so the target's owner decides
async fn assignment_rows<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<(Target::Model, Role::Model), ResourceError> {
    let target = Target::Entity::find_by_id(target_id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(target.provider)?;
    let role = Role::Entity::find_by_id(role_id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    Ok((target, role))
}

/// The legacy "allow a role on a target" (the roles API and GitOps), translated into Access
/// Control: the group of that role is granted the target's primary account (or, on a protocol
/// with no accounts, the target). A target with accounts and no primary one refuses, rather
/// than pick an account that could widen access.
pub async fn add_role<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<RoleAssignmentChange, ResourceError> {
    let (target, role) = assignment_rows(db, actor, target_id, role_id).await?;
    let account_id = if uses_accounts(protocol_of(target.kind)) {
        let primary = TargetAccount::Entity::find()
            .filter(TargetAccount::Column::TargetId.eq(target_id.0))
            .filter(TargetAccount::Column::IsPrimary.eq(true))
            .one(db)
            .await?
            .ok_or(ResourceError::NoPrimaryAccount)?;
        Some(primary.id)
    } else {
        None
    };
    let grant =
        super::access_groups::add_grant_on(db, role_id.0, target_id.0, account_id, None).await?;
    Ok(RoleAssignmentChange {
        target,
        role,
        added: true,
        grants: vec![grant],
    })
}

/// The legacy "disallow a role on a target": every grant of the group on the target is
/// removed (with its members' exclusions).
pub async fn remove_role<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<RoleAssignmentChange, ResourceError> {
    let (target, role) = assignment_rows(db, actor, target_id, role_id).await?;
    let grants = AccessGroupGrant::Entity::find()
        .filter(AccessGroupGrant::Column::RoleId.eq(role_id.0))
        .filter(AccessGroupGrant::Column::TargetId.eq(target_id.0))
        .all(db)
        .await?;
    let legacy = TargetRoleAssignment::Entity::delete_by_id((target_id, role_id))
        .exec(db)
        .await?;
    if grants.is_empty() && legacy.rows_affected == 0 {
        return Err(ResourceError::NotFound);
    }
    for grant in &grants {
        super::access_groups::remove_grant_on(db, grant.id).await?;
    }
    Ok(RoleAssignmentChange {
        target,
        role,
        added: false,
        grants,
    })
}

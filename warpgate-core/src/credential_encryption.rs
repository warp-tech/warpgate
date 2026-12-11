/// The credential (re)encryption state machinery
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, DbErr, EntityTrait,
    PrimaryKeyTrait, QueryFilter, QuerySelect, Set, TryGetableMany,
};
use tracing::{error, info, warn};
use warpgate_common::encryption::{Keyring, env_keyring};
use warpgate_common::{
    SshHostKeyKind, StoredSecrets, TargetAccountCredential, TargetOptions, WarpgateError,
    emit_runtime_warning,
};
use warpgate_db_entities::Parameters::RecordingsStorageConfig;
use warpgate_db_entities::{
    Parameters, SecretBackend, SshClientKey, Target, TargetAccount, begin_write,
};

use crate::cluster::alive_nodes;

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum BackfillOutcome {
    /// Nothing left for us to do for now (with the keys we have) - either all done or missing the key(s)
    Settled,
    /// Holding up since not all nodes have the new key yet, retry later
    AwaitingCluster,
}

/// Local state vs cluster state
enum Position {
    /// local key == cluster current key
    InSync,
    /// Cluster key is different -> we do not have the latest key yet
    Behind,
}

/// Bring stored credentials in line with the configured encryption key
pub async fn backfill_credential_encryption(
    db: &DatabaseConnection,
) -> Result<BackfillOutcome, WarpgateError> {
    let ring = env_keyring();
    let position = advance_key_state(db, ring).await?;

    let undecryptable = probe_undecryptable(db).await?;
    report_undecryptable(&undecryptable, ring);

    if matches!(position, Position::Behind) {
        // Can't do anything with these keys
        return Ok(BackfillOutcome::Settled);
    }

    let Some(current_fp) = ring.primary().map(|k| k.fingerprint().to_owned()) else {
        // No key, nothing to do
        return Ok(BackfillOutcome::Settled);
    };

    // Check for running nodes that do not have the latest keys yet
    let stragglers = alive_nodes(db)
        .await?
        .into_iter()
        .filter(|n| n.encryption_key_fingerprint.as_deref() != Some(current_fp.as_str()))
        .count();
    if stragglers > 0 {
        info!(
            "Delaying credential encryption: {stragglers} cluster node(s) do not have the current encryption key yet"
        );
        // See you later
        return Ok(BackfillOutcome::AwaitingCluster);
    }

    let rewritten = rewrite_all(db).await?;
    if rewritten > 0 {
        info!("(Re)encrypted {rewritten} credential(s) with the latest key");
    }

    // At this point key rotation is done
    if undecryptable.is_empty() {
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::RetiringKeyFp,
                Expr::value(Option::<String>::None),
            )
            .filter(Parameters::Column::EncryptionKeyFp.eq(current_fp))
            .filter(Parameters::Column::RetiringKeyFp.is_not_null())
            .exec(db)
            .await?;
    }

    Ok(BackfillOutcome::Settled)
}

/// Progress through key state machine
///
/// Given a new key C,
///
/// encryption_key_fp = A
/// retiring_key_fp = B
///
/// becomes
///
/// encryption_key_fp = C
/// retiring_key_fp = A
async fn advance_key_state(
    db: &DatabaseConnection,
    ring: &Keyring,
) -> Result<Position, WarpgateError> {
    loop {
        let params = Parameters::Entity::get(db).await?;
        let current = params.encryption_key_fp;

        let Some(own) = ring.primary().map(|k| k.fingerprint()) else {
            return Ok(match current {
                None => Position::InSync,
                Some(current_fp) => {
                    emit_runtime_warning(format!(
                        "The cluster encrypts credentials with key {current_fp}, but WARPGATE_ENCRYPTION_KEY is not set on this node, so stored credentials cannot be used here."
                    ));
                    Position::Behind
                }
            });
        };

        match current.as_deref() {
            Some(current_fp) if current_fp == own => return Ok(Position::InSync),
            Some(current_fp) if !ring.contains(current_fp) => {
                emit_runtime_warning(format!(
                    "This node's encryption key ({own}) is not the cluster's current encryption key ({current_fp}). Stored credentials cannot be used on this node until its WARPGATE_ENCRYPTION_KEY is updated."
                ));
                return Ok(Position::Behind);
            }
            // cluster has no key yet or its current key is being retired
            _ => {}
        }

        if cas_key_state(db, current.as_deref(), own).await? {
            if let Some(retiring) = &current {
                info!("Rotating the cluster encryption key: {retiring} -> {own}");
            } else {
                info!("Cluster encryption key set to {own}");
            }
            return Ok(Position::InSync);
        }

        // Another node has advanced the state first, recheck
    }
}

/// UPDATE parameters SET current = own, retiring = current WHERE current = <current>
async fn cas_key_state(
    db: &DatabaseConnection,
    current: Option<&str>,
    own: &str,
) -> Result<bool, WarpgateError> {
    let guard = match current {
        Some(fp) => Parameters::Column::EncryptionKeyFp.eq(fp),
        None => Parameters::Column::EncryptionKeyFp.is_null(),
    };
    let result = Parameters::Entity::update_many()
        .col_expr(
            Parameters::Column::EncryptionKeyFp,
            Expr::value(Some(own.to_owned())),
        )
        .col_expr(Parameters::Column::RetiringKeyFp, Expr::value(current))
        .filter(guard)
        .exec(db)
        .await?;

    // true when this node has won the race
    Ok(result.rows_affected > 0)
}

fn parsed_options(target: &Target::Model) -> Option<TargetOptions> {
    serde_json::from_value(target.options.clone())
        .map_err(|error| warn!(target = %target.name, %error, "Skipping a target with unreadable options"))
        .ok()
}

fn parsed_account_credential(account: &TargetAccount::Model) -> Option<TargetAccountCredential> {
    account
        .credential()
        .map_err(|error| warn!(account = %account.id, %error, "Skipping a target account with an unreadable credential"))
        .ok()
        .flatten()
}

fn parsed_recordings_storage(parameters: &Parameters::Model) -> Option<RecordingsStorageConfig> {
    parameters
        .recordings_storage_config()
        .map_err(|error| warn!(%error, "Skipping unreadable recordings storage settings"))
        .ok()
}

/// Display names of the rows whose credentials cannot be decrypted
async fn probe_undecryptable(db: &DatabaseConnection) -> Result<Vec<String>, WarpgateError> {
    let mut undecryptable = vec![];

    for target in Target::Entity::find().all(db).await? {
        if parsed_options(&target).is_some_and(|mut options| !options.all_decryptable()) {
            undecryptable.push(format!("target `{}`", target.name));
        }
    }

    for account in TargetAccount::Entity::find().all(db).await? {
        if parsed_account_credential(&account)
            .is_some_and(|mut credential| !credential.all_decryptable())
        {
            undecryptable.push(format!("target account `{}`", account.display_name()));
        }
    }

    for key in SshClientKey::Entity::find().all(db).await? {
        if !key.secret_key.clone().all_decryptable() {
            undecryptable.push(format!("SSH client key `{}`", key.label));
        }
    }

    for backend in SecretBackend::Entity::find().all(db).await? {
        if !backend.auth.clone().all_decryptable() {
            undecryptable.push(format!("secret backend `{}`", backend.name));
        }
    }

    let parameters = Parameters::Entity::get(db).await?;
    for kind in SshHostKeyKind::ALL {
        if parameters.ssh_host_key(kind).reveal().is_err() {
            undecryptable.push(format!("SSH host key ({kind:?})"));
        }
    }
    if let Some(mut source) = parameters.gitops_source.clone()
        && !source.all_decryptable()
    {
        undecryptable.push("GitOps source password".into());
    }
    if let Some(secret) = &parameters.gitops_webhook_secret
        && secret.reveal().is_err()
    {
        undecryptable.push("GitOps webhook secret".into());
    }
    if parsed_recordings_storage(&parameters).is_some_and(|mut config| !config.all_decryptable()) {
        undecryptable.push("recordings storage".into());
    }

    Ok(undecryptable)
}

fn report_undecryptable(undecryptable: &[String], ring: &Keyring) {
    if undecryptable.is_empty() {
        return;
    }
    let list = undecryptable.join(", ");
    let count = undecryptable.len();
    error!("Could not decrypt stored credentials for: {list}");
    emit_runtime_warning(match ring.primary() {
        Some(key) => format!(
            "{count} stored credential(s) were encrypted with a key other than the current `WARPGATE_ENCRYPTION_KEY` ({}) and cannot be used: {list}",
            key.fingerprint(),
        ),
        None => format!(
            "{count} stored credential(s) are encrypted, but `WARPGATE_ENCRYPTION_KEY` is not set, so those targets cannot be connected to: {list}"
        ),
    });
}

type RowId<E> = <<E as EntityTrait>::PrimaryKey as PrimaryKeyTrait>::ValueType;

async fn row_ids<E: EntityTrait>(
    db: &DatabaseConnection,
    id: E::Column,
) -> Result<Vec<RowId<E>>, DbErr>
where
    RowId<E>: TryGetableMany,
{
    E::find()
        .select_only()
        .column(id)
        .into_tuple()
        .all(db)
        .await
}

/// Reads a row under `FOR UPDATE`. The returned transaction holds the lock.
/// `None` means the row is gone. The lock makes the rewrite start from the
/// row's latest state: an earlier read would overwrite an admin edit or a
/// GitOps apply made during the pass.
async fn lock_row<E>(
    db: &DatabaseConnection,
    id: RowId<E>,
) -> Result<Option<(DatabaseTransaction, E::Model)>, DbErr>
where
    E: EntityTrait,
{
    let txn = begin_write(db).await?;
    let row = E::find_by_id(id).lock_exclusive().one(&txn).await?;
    Ok(row.map(|row| (txn, row)))
}

async fn rewrite_all(db: &DatabaseConnection) -> Result<usize, WarpgateError> {
    let mut rewritten = 0;

    for id in row_ids::<Target::Entity>(db, Target::Column::Id).await? {
        let Some((txn, target)) = lock_row::<Target::Entity>(db, id).await? else {
            continue;
        };
        let Some(mut options) = parsed_options(&target) else {
            continue;
        };
        if matches!(options.reencrypt_all(), Ok(true)) {
            let mut model: Target::ActiveModel = target.into();
            model.options = Set(serde_json::to_value(options)?);
            model.update(&txn).await?;
            txn.commit().await?;
            rewritten += 1;
        }
    }

    for id in row_ids::<TargetAccount::Entity>(db, TargetAccount::Column::Id).await? {
        let Some((txn, account)) = lock_row::<TargetAccount::Entity>(db, id).await? else {
            continue;
        };
        let Some(mut credential) = parsed_account_credential(&account) else {
            continue;
        };
        if matches!(credential.reencrypt_all(), Ok(true)) {
            let mut model: TargetAccount::ActiveModel = account.into();
            model.credential = Set(Some(serde_json::to_value(credential)?));
            model.update(&txn).await?;
            txn.commit().await?;
            rewritten += 1;
        }
    }

    for id in row_ids::<SshClientKey::Entity>(db, SshClientKey::Column::Id).await? {
        let Some((txn, key)) = lock_row::<SshClientKey::Entity>(db, id).await? else {
            continue;
        };
        let mut secret_key = key.secret_key.clone();
        if matches!(secret_key.reencrypt_all(), Ok(true)) {
            let mut model: SshClientKey::ActiveModel = key.into();
            model.secret_key = Set(secret_key);
            model.update(&txn).await?;
            txn.commit().await?;
            rewritten += 1;
        }
    }

    for backend in SecretBackend::Entity::find().all(db).await? {
        let mut auth = backend.auth.clone();
        if matches!(auth.reencrypt_all(), Ok(true)) {
            let mut model: SecretBackend::ActiveModel = backend.into();
            model.auth = Set(auth);
            rewritten += update_unless_deleted(model.update(db).await)?;
        }
    }

    let parameters = Parameters::Entity::get(db).await?;
    let mut model = Parameters::ActiveModel {
        id: Set(parameters.id),
        ..Default::default()
    };
    let mut changed = false;
    for kind in SshHostKeyKind::ALL {
        let mut key = parameters.ssh_host_key(kind).clone();
        if matches!(key.reencrypt_all(), Ok(true)) {
            model.set(Parameters::Column::ssh_host_key(kind), key.into());
            changed = true;
        }
    }
    if let Some(mut source) = parameters.gitops_source.clone()
        && matches!(source.reencrypt_all(), Ok(true))
    {
        model.gitops_source = Set(Some(source));
        changed = true;
    }
    if let Some(mut secret) = parameters.gitops_webhook_secret.clone()
        && matches!(secret.reencrypt_all(), Ok(true))
    {
        model.gitops_webhook_secret = Set(Some(secret));
        changed = true;
    }
    if let Some(mut config) = parsed_recordings_storage(&parameters)
        && matches!(config.reencrypt_all(), Ok(true))
    {
        model.recordings_storage = Set(serde_json::to_string(&config)?);
        changed = true;
    }
    if changed {
        rewritten += update_unless_deleted(model.update(db).await)?;
    }

    Ok(rewritten)
}

fn update_unless_deleted<M>(result: Result<M, DbErr>) -> Result<usize, WarpgateError> {
    match result {
        Ok(_) => Ok(1),
        Err(DbErr::RecordNotUpdated) => Ok(0),
        Err(e) => Err(e.into()),
    }
}

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sea_orm::sea_query::{ExprTrait, IntoCondition};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, EntityTrait,
    PaginatorTrait, QueryFilter, SelectExt, Set,
};
use time::OffsetDateTime;
use tracing::{debug, info, warn};
use uuid::Uuid;
use warpgate_common::helpers::net::{PreAuthLimits, PreAuthPolicy};
use warpgate_common::{LoginRefusal, Protocol, WarpgateError};
use warpgate_db_entities::{
    FailedLoginAttempt, IpBlock, Parameters, User, UserAdminRoleAssignment, UserLockout,
    begin_write,
};

use super::cache::{IpBlockInfo, LoginProtectionCache, UserLockInfo, lockout_active};
use crate::CachedParameter;
use crate::cluster::{Cluster, ClusterNotification};

/// IP rate-limiting thresholds, read from the `parameters` table. All durations
/// are stored as seconds.
#[derive(Clone, Debug)]
struct IpRateLimitConfig {
    max_attempts: u32,
    time_window_seconds: u32,
    base_block_duration_seconds: u32,
    block_duration_multiplier: f32,
    max_block_duration_seconds: u32,
    cooldown_reset_seconds: u32,
}

/// User-lockout thresholds, read from the `parameters` table. All durations are
/// stored as seconds.
#[derive(Clone, Debug)]
struct UserLockoutConfig {
    max_attempts: u32,
    time_window_seconds: u32,
    auto_unlock: bool,
    lockout_duration_seconds: u32,
    /// When set, users holding an admin role are never locked out (so an
    /// attacker can't lock an admin out by spamming their username).
    exempt_admins: bool,
}

/// Snapshot of login-protection settings, read fresh from the DB per call.
#[derive(Clone, Debug)]
struct LoginProtectionConfig {
    enabled: bool,
    retention_seconds: u32,
    ip_rate_limit: IpRateLimitConfig,
    user_lockout: UserLockoutConfig,
}

/// Information about a failed login attempt.
#[derive(Clone, Debug)]
struct FailedAttemptInfo {
    username: String,
    remote_ip: IpAddr,
    protocol: Protocol,
    credential_type: String,
}

/// Security status for the admin dashboard.
#[derive(Clone, Debug)]
pub struct SecurityStatus {
    pub blocked_ip_count: u64,
    pub locked_user_count: u64,
    pub failed_attempts_last_hour: u64,
    pub failed_attempts_last_24h: u64,
}

/// Statistics from a cleanup run.
#[derive(Clone, Debug)]
#[allow(clippy::struct_field_names)]
pub struct CleanupStats {
    pub expired_blocks_removed: u64,
    pub expired_lockouts_removed: u64,
    pub old_attempts_removed: u64,
}

/// Central service for login protection logic.
///
/// Thresholds are **never cached** — every method reads `Parameters` from the
/// DB directly, matching the pattern used by every other warpgate parameter
/// (ssh_client_auth_*, ticket_*, record_scp, …). An admin saving new settings
/// takes effect on the very next login attempt with no restart.
///
/// The accept path is the exception. Every accepted connection reads
/// [`PreAuthParameters`] through a [`CachedParameter`].
///
/// Active blocks/lockouts are mirrored in an in-memory [`LoginProtectionCache`]
/// for the read path; the cache is warmed on startup and updated incrementally
/// as blocks/lockouts are created or cleared.
pub struct LoginProtectionService {
    db: DatabaseConnection,
    cache: LoginProtectionCache,
    cluster: Option<Arc<Cluster>>,
    pre_auth: CachedParameter<PreAuthParameters>,
}

#[derive(Clone, Copy)]
struct PreAuthParameters {
    limits: PreAuthLimits,
    login_protection_enabled: bool,
}

impl PreAuthParameters {
    fn from_params(params: &Parameters::Model) -> Self {
        // A zero would refuse every connection
        let at_least_one = |value: i32| Ord::max(u32::try_from(value).unwrap_or(0), 1);
        Self {
            limits: PreAuthLimits {
                slots: at_least_one(params.lp_preauth_max_connections) as usize,
                slots_per_source: at_least_one(params.lp_preauth_max_connections_per_source)
                    as usize,
                timeout: Duration::from_secs(
                    at_least_one(params.lp_preauth_timeout_seconds).into(),
                ),
            },
            login_protection_enabled: params.login_protection_enabled,
        }
    }
}

impl LoginProtectionService {
    /// Build a [`LoginProtectionConfig`] from a `Parameters` DB row.
    const fn config_from_params(params: &Parameters::Model) -> LoginProtectionConfig {
        LoginProtectionConfig {
            enabled: params.login_protection_enabled,
            retention_seconds: params.login_protection_retention_seconds as u32,
            ip_rate_limit: IpRateLimitConfig {
                max_attempts: params.lp_ip_max_attempts as u32,
                time_window_seconds: params.lp_ip_time_window_seconds as u32,
                base_block_duration_seconds: params.lp_ip_base_block_duration_seconds as u32,
                block_duration_multiplier: params.lp_ip_block_duration_multiplier as f32,
                max_block_duration_seconds: params.lp_ip_max_block_duration_seconds as u32,
                cooldown_reset_seconds: params.lp_ip_cooldown_reset_seconds as u32,
            },
            user_lockout: UserLockoutConfig {
                max_attempts: params.lp_user_max_attempts as u32,
                time_window_seconds: params.lp_user_time_window_seconds as u32,
                auto_unlock: params.lp_user_auto_unlock,
                lockout_duration_seconds: params.lp_user_lockout_duration_seconds as u32,
                exempt_admins: params.lp_user_exempt_admins,
            },
        }
    }

    /// Read the current config from the DB.
    async fn read_config(db: &DatabaseConnection) -> Result<LoginProtectionConfig, WarpgateError> {
        Ok(Self::config_from_params(
            &Parameters::Entity::get(db).await?,
        ))
    }

    /// Admin status of `username`: `None` if no such user exists, otherwise
    /// `Some(is_admin)`. Used to keep account lockout limited to real, non-admin
    /// accounts — locking a non-existent username is pointless, and admins must
    /// never be lockable by an attacker spamming their username.
    async fn user_admin_status<C: ConnectionTrait>(
        db: &C,
        username: &str,
    ) -> Result<Option<bool>, WarpgateError> {
        let Some(user) = User::Entity::find()
            .filter(User::Entity::username_eq_ci(username))
            .one(db)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(
            UserAdminRoleAssignment::Entity::find()
                .filter(UserAdminRoleAssignment::Column::UserId.eq(user.id))
                .exists(db)
                .await?,
        ))
    }

    /// Create the service and warm the cache from DB state.
    pub async fn new(db: DatabaseConnection) -> Result<Self, WarpgateError> {
        let cache = LoginProtectionCache::new();
        {
            let db_conn = &db;
            if Self::read_config(db_conn).await?.enabled {
                cache.load_from_db(db_conn).await?;
            }
        }
        Ok(Self {
            pre_auth: CachedParameter::new(db.clone(), |db| {
                Box::pin(async move {
                    Ok(PreAuthParameters::from_params(
                        &Parameters::Entity::get(db).await?,
                    ))
                })
            }),
            db,
            cache,
            cluster: None,
        })
    }

    #[must_use]
    pub fn with_cluster(mut self, cluster: Arc<Cluster>) -> Self {
        self.cluster = Some(cluster);
        self
    }

    pub async fn invalidate_ip_block_cache(&self, ip: &IpAddr) {
        self.cache.unblock_ip(&ip.to_canonical()).await;
    }

    pub async fn invalidate_user_lockout_cache(&self, username: &str) {
        self.cache.unlock_user(username).await;
    }

    pub async fn reload_cache(&self) -> Result<(), WarpgateError> {
        if Self::read_config(&self.db).await?.enabled {
            self.cache.load_from_db(&self.db).await?;
        }
        Ok(())
    }

    /// Check whether `ip` is currently blocked.
    pub async fn check_ip_blocked(
        &self,
        ip: &IpAddr,
    ) -> Result<Option<IpBlockInfo>, WarpgateError> {
        let ip = &ip.to_canonical();
        let db = &self.db;
        if !Self::read_config(db).await?.enabled {
            return Ok(None);
        }

        if let Some(info) = self.cache.is_ip_blocked(ip).await {
            debug!(ip = %ip, expires_at = %info.expires_at, "IP is blocked (from cache)");
            return Ok(Some(info));
        }

        let now = OffsetDateTime::now_utc();
        let block = IpBlock::Entity::find()
            .filter(IpBlock::Column::IpAddress.eq(ip.to_string()))
            .filter(IpBlock::Column::ExpiresAt.gt(now))
            .one(db)
            .await?;

        let Some(block) = block else {
            return Ok(None);
        };
        let info = IpBlockInfo {
            ip_address: *ip,
            blocked_at: block.blocked_at,
            expires_at: block.expires_at,
            block_count: block.block_count,
            reason: block.reason,
        };
        self.cache.block_ip(*ip, info.clone()).await;
        debug!(ip = %ip, expires_at = %info.expires_at, "IP is blocked (from DB)");
        Ok(Some(info))
    }

    /// Decides whether login protection refuses a login. A refused login is
    /// not evaluated and is not counted as a failed attempt. Counting it would
    /// lengthen the block that caused the refusal
    pub async fn ensure_login_allowed(
        &self,
        ip: Option<IpAddr>,
        username: &str,
    ) -> Result<(), WarpgateError> {
        if let Some(ip) = ip
            && self.check_ip_blocked(&ip).await?.is_some()
        {
            warn!(%ip, "Login from a blocked IP");
            return Err(WarpgateError::LoginRefused(LoginRefusal::IpBlocked));
        }
        if self.check_user_locked(username).await?.is_some() {
            warn!(%username, "Login for a locked user");
            return Err(WarpgateError::LoginRefused(LoginRefusal::UserLocked));
        }
        Ok(())
    }

    /// Check whether `username` is currently locked. When admin exemption is
    /// enabled, admins are never reported as locked.
    pub async fn check_user_locked(
        &self,
        username: &str,
    ) -> Result<Option<UserLockInfo>, WarpgateError> {
        let db = &self.db;
        let config = Self::read_config(db).await?;
        if !config.enabled {
            return Ok(None);
        }

        let info = if let Some(info) = self.cache.is_user_locked(username).await {
            Some(info)
        } else {
            let now = OffsetDateTime::now_utc();
            let lockout = UserLockout::Entity::find()
                .filter(UserLockout::Entity::username_eq_ci(username))
                .one(db)
                .await?
                .filter(|l| lockout_active(l.expires_at, now));
            match lockout {
                Some(lockout) => {
                    let info = UserLockInfo {
                        username: lockout.username,
                        locked_at: lockout.locked_at,
                        expires_at: lockout.expires_at,
                        reason: lockout.reason,
                    };
                    self.cache
                        .lock_user(username.to_string(), info.clone())
                        .await;
                    Some(info)
                }
                None => None,
            }
        };

        // When exemption is enabled, never report an admin as locked.
        if info.is_some()
            && config.user_lockout.exempt_admins
            && Self::user_admin_status(db, username).await? == Some(true)
        {
            return Ok(None);
        }

        if info.is_some() {
            debug!(username = %username, "User is locked");
        }
        Ok(info)
    }

    /// Counts a failed login toward the IP block and the user lockout. An
    /// error is logged and not returned. The caller denies the login either way
    pub async fn note_failed_login(
        &self,
        remote_ip: IpAddr,
        username: &str,
        protocol: Protocol,
        credential_type: &str,
    ) {
        let attempt = FailedAttemptInfo {
            username: username.to_owned(),
            remote_ip,
            protocol,
            credential_type: credential_type.to_owned(),
        };
        if let Err(error) = self.record_failed_attempt(attempt).await {
            warn!(%error, ip = %remote_ip, "Could not record a failed login");
        }
    }

    /// Record a failed login attempt; may trigger an IP block or user lockout.
    async fn record_failed_attempt(&self, attempt: FailedAttemptInfo) -> Result<(), WarpgateError> {
        let remote_ip = attempt.remote_ip.to_canonical();
        let db = &self.db;
        let config = Self::read_config(db).await?;
        if !config.enabled {
            return Ok(());
        }

        let txn = begin_write(db).await?;
        let now = OffsetDateTime::now_utc();

        FailedLoginAttempt::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set(attempt.username.clone()),
            remote_ip: Set(remote_ip.to_string()),
            protocol: Set(attempt.protocol.name().to_owned()),
            credential_type: Set(attempt.credential_type.clone()),
            timestamp: Set(now),
        }
        .insert(&txn)
        .await?;

        let ip_window_start =
            now - time::Duration::seconds(i64::from(config.ip_rate_limit.time_window_seconds));
        let ip_count = FailedLoginAttempt::Entity::find()
            .filter(FailedLoginAttempt::Column::RemoteIp.eq(remote_ip.to_string()))
            .filter(FailedLoginAttempt::Column::Timestamp.gte(ip_window_start))
            .count(&txn)
            .await?;
        let new_block = if ip_count >= u64::from(config.ip_rate_limit.max_attempts) {
            Some(Self::create_or_update_ip_block(&txn, &remote_ip, now, &config).await?)
        } else {
            None
        };

        let user_window_start =
            now - time::Duration::seconds(i64::from(config.user_lockout.time_window_seconds));
        let user_count = FailedLoginAttempt::Entity::find()
            .filter(FailedLoginAttempt::Entity::username_eq_ci(
                &attempt.username,
            ))
            .filter(FailedLoginAttempt::Column::Timestamp.gte(user_window_start))
            .count(&txn)
            .await?;
        // Lock real accounts over the threshold; skip non-existent usernames and
        // (unless exemption is disabled) admins.
        let new_lock = if user_count >= u64::from(config.user_lockout.max_attempts) {
            match Self::user_admin_status(&txn, &attempt.username).await? {
                None => None,
                Some(true) if config.user_lockout.exempt_admins => None,
                Some(_) => {
                    Self::create_user_lockout(
                        &txn,
                        &attempt.username,
                        user_count as i32,
                        now,
                        &config,
                    )
                    .await?
                }
            }
        } else {
            None
        };

        txn.commit().await?;

        // Reflect the new state in the cache without a full reload.
        if let Some(info) = new_block {
            self.cache.block_ip(remote_ip, info).await;
        }
        if let Some(info) = new_lock {
            self.cache.lock_user(attempt.username.clone(), info).await;
        }

        info!(
            ip = %remote_ip,
            username = %attempt.username,
            protocol = %attempt.protocol,
            ip_attempt_count = ip_count,
            user_attempt_count = user_count,
            "Recorded failed login attempt"
        );

        Ok(())
    }

    async fn create_or_update_ip_block<C: ConnectionTrait>(
        db: &C,
        ip: &IpAddr,
        now: OffsetDateTime,
        config: &LoginProtectionConfig,
    ) -> Result<IpBlockInfo, WarpgateError> {
        let ip_str = ip.to_string();
        let existing = IpBlock::Entity::find()
            .filter(IpBlock::Column::IpAddress.eq(&ip_str))
            .one(db)
            .await?;

        // Escalate the block count unless the IP has been quiet long enough.
        let cooldown =
            time::Duration::seconds(i64::from(config.ip_rate_limit.cooldown_reset_seconds));
        let block_count = match &existing {
            Some(e) if now - e.last_attempt_at <= cooldown => e.block_count + 1,
            _ => 1,
        };

        let block_duration = calculate_block_duration(block_count as u32, &config.ip_rate_limit);
        let expires_at =
            now + time::Duration::try_from(block_duration).unwrap_or(time::Duration::ZERO);
        let reason = format!(
            "Exceeded {} failed login attempts (block #{block_count})",
            config.ip_rate_limit.max_attempts
        );

        let model = IpBlock::ActiveModel {
            id: Set(existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id)),
            ip_address: Set(ip_str),
            block_count: Set(block_count),
            blocked_at: Set(now),
            expires_at: Set(expires_at),
            reason: Set(reason.clone()),
            last_attempt_at: Set(now),
        };
        if existing.is_some() {
            IpBlock::Entity::update(model).exec(db).await?;
        } else {
            model.insert(db).await?;
        }

        info!(
            ip = %ip,
            block_count,
            duration_minutes = block_duration.as_secs() / 60,
            expires_at = %expires_at,
            "IP blocked"
        );

        Ok(IpBlockInfo {
            ip_address: *ip,
            blocked_at: now,
            expires_at,
            block_count,
            reason,
        })
    }

    async fn create_user_lockout<C: ConnectionTrait>(
        db: &C,
        username: &str,
        failed_count: i32,
        now: OffsetDateTime,
        config: &LoginProtectionConfig,
    ) -> Result<Option<UserLockInfo>, WarpgateError> {
        // An expired row lingers until `cleanup_expired` and gets overwritten
        // in place, since `username` is unique.
        let existing = UserLockout::Entity::find()
            .filter(UserLockout::Entity::username_eq_ci(username))
            .one(db)
            .await?;
        if existing
            .as_ref()
            .is_some_and(|l| lockout_active(l.expires_at, now))
        {
            return Ok(None);
        }

        let expires_at = config.user_lockout.auto_unlock.then(|| {
            now + time::Duration::seconds(i64::from(config.user_lockout.lockout_duration_seconds))
        });
        let reason = format!(
            "Exceeded {} failed login attempts",
            config.user_lockout.max_attempts
        );

        let model = UserLockout::ActiveModel {
            id: Set(existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id)),
            username: Set(username.to_string()),
            locked_at: Set(now),
            expires_at: Set(expires_at),
            reason: Set(reason.clone()),
            failed_attempt_count: Set(failed_count),
        };
        if existing.is_some() {
            UserLockout::Entity::update(model).exec(db).await?;
        } else {
            model.insert(db).await?;
        }

        info!(
            username = %username,
            auto_unlock = config.user_lockout.auto_unlock,
            expires_at = ?expires_at,
            "User account locked"
        );

        Ok(Some(UserLockInfo {
            username: username.to_string(),
            locked_at: now,
            expires_at,
            reason,
        }))
    }

    /// Clear recorded failed attempts after a successful login, so a user who
    /// fumbled their password a few times isn't progressively penalised.
    pub async fn clear_failed_attempts(
        &self,
        ip: &IpAddr,
        username: &str,
    ) -> Result<(), WarpgateError> {
        let ip = &ip.to_canonical();
        let db = &self.db;
        if !Self::read_config(db).await?.enabled {
            return Ok(());
        }

        FailedLoginAttempt::Entity::delete_many()
            .filter(
                Condition::all()
                    .add(FailedLoginAttempt::Column::RemoteIp.eq(ip.to_string()))
                    .add(FailedLoginAttempt::Entity::username_eq_ci(username).into_condition()),
            )
            .exec(db)
            .await?;

        debug!(ip = %ip, username = %username, "Cleared failed attempts after successful login");
        Ok(())
    }

    /// Admin: unblock an IP and clear its attempt history.
    pub async fn unblock_ip(&self, ip: &IpAddr) -> Result<(), WarpgateError> {
        let db = &self.db;
        // Stored rows may hold the ::ffff:-mapped form of a v4 address.
        let forms = [ip.to_string(), ip.to_canonical().to_string()];
        IpBlock::Entity::delete_many()
            .filter(IpBlock::Column::IpAddress.is_in(forms.clone()))
            .exec(db)
            .await?;
        FailedLoginAttempt::Entity::delete_many()
            .filter(FailedLoginAttempt::Column::RemoteIp.is_in(forms))
            .exec(db)
            .await?;

        let canonical = ip.to_canonical();
        self.cache.unblock_ip(&canonical).await;
        if let Some(cluster) = &self.cluster {
            cluster
                .notify_global(ClusterNotification::LoginProtectionIpUnblocked { ip: canonical });
        }
        info!(ip = %ip, "IP unblocked by admin");
        Ok(())
    }

    /// Admin: unlock a user account and clear its attempt history.
    pub async fn unlock_user(&self, username: &str) -> Result<(), WarpgateError> {
        let db = &self.db;
        UserLockout::Entity::delete_many()
            .filter(UserLockout::Entity::username_eq_ci(username))
            .exec(db)
            .await?;
        FailedLoginAttempt::Entity::delete_many()
            .filter(FailedLoginAttempt::Entity::username_eq_ci(username))
            .exec(db)
            .await?;

        self.cache.unlock_user(username).await;
        if let Some(cluster) = &self.cluster {
            cluster.notify_global(ClusterNotification::LoginProtectionUserUnlocked {
                username: username.to_string(),
            });
        }
        info!(username = %username, "User unlocked by admin");
        Ok(())
    }

    /// Security status for the admin dashboard.
    pub async fn get_security_status(&self) -> Result<SecurityStatus, WarpgateError> {
        let db = &self.db;
        let now = OffsetDateTime::now_utc();

        let blocked_ip_count = IpBlock::Entity::find()
            .filter(IpBlock::Column::ExpiresAt.gt(now))
            .count(db)
            .await?;

        let locked_user_count = UserLockout::Entity::find()
            .filter(
                UserLockout::Column::ExpiresAt
                    .is_null()
                    .or(UserLockout::Column::ExpiresAt.gt(now)),
            )
            .count(db)
            .await?;

        let failed_attempts_last_hour = FailedLoginAttempt::Entity::find()
            .filter(FailedLoginAttempt::Column::Timestamp.gte(now - time::Duration::hours(1)))
            .count(db)
            .await?;

        let failed_attempts_last_24h = FailedLoginAttempt::Entity::find()
            .filter(FailedLoginAttempt::Column::Timestamp.gte(now - time::Duration::hours(24)))
            .count(db)
            .await?;

        Ok(SecurityStatus {
            blocked_ip_count,
            locked_user_count,
            failed_attempts_last_hour,
            failed_attempts_last_24h,
        })
    }

    /// List all currently blocked IPs.
    pub async fn list_blocked_ips(&self) -> Result<Vec<IpBlockInfo>, WarpgateError> {
        let db = &self.db;
        let now = OffsetDateTime::now_utc();
        let blocks = IpBlock::Entity::find()
            .filter(IpBlock::Column::ExpiresAt.gt(now))
            .all(db)
            .await?;

        Ok(blocks
            .into_iter()
            .filter_map(|block| {
                let ip = block.ip_address.parse::<IpAddr>().ok()?;
                Some(IpBlockInfo {
                    ip_address: ip,
                    blocked_at: block.blocked_at,
                    expires_at: block.expires_at,
                    block_count: block.block_count,
                    reason: block.reason,
                })
            })
            .collect())
    }

    /// List all currently locked users.
    pub async fn list_locked_users(&self) -> Result<Vec<UserLockInfo>, WarpgateError> {
        let db = &self.db;
        let now = OffsetDateTime::now_utc();
        let lockouts = UserLockout::Entity::find()
            .filter(
                UserLockout::Column::ExpiresAt
                    .is_null()
                    .or(UserLockout::Column::ExpiresAt.gt(now)),
            )
            .all(db)
            .await?;

        Ok(lockouts
            .into_iter()
            .map(|l| UserLockInfo {
                username: l.username,
                locked_at: l.locked_at,
                expires_at: l.expires_at,
                reason: l.reason,
            })
            .collect())
    }

    /// Background cleanup: remove expired blocks, lockouts, and old attempts.
    /// Reads the enabled flag from the DB so it honours runtime config changes.
    pub async fn cleanup_expired(&self) -> Result<CleanupStats, WarpgateError> {
        let db = &self.db;
        let config = Self::read_config(db).await?;
        if !config.enabled {
            return Ok(CleanupStats {
                expired_blocks_removed: 0,
                expired_lockouts_removed: 0,
                old_attempts_removed: 0,
            });
        }

        let now = OffsetDateTime::now_utc();

        let expired_blocks = IpBlock::Entity::delete_many()
            .filter(IpBlock::Column::ExpiresAt.lt(now))
            .exec(db)
            .await?;

        let expired_lockouts = UserLockout::Entity::delete_many()
            .filter(UserLockout::Column::ExpiresAt.is_not_null())
            .filter(UserLockout::Column::ExpiresAt.lt(now))
            .exec(db)
            .await?;

        let retention_cutoff = now - time::Duration::seconds(i64::from(config.retention_seconds));
        let old_attempts = FailedLoginAttempt::Entity::delete_many()
            .filter(FailedLoginAttempt::Column::Timestamp.lt(retention_cutoff))
            .exec(db)
            .await?;

        self.cache.clear_expired().await;

        let stats = CleanupStats {
            expired_blocks_removed: expired_blocks.rows_affected,
            expired_lockouts_removed: expired_lockouts.rows_affected,
            old_attempts_removed: old_attempts.rows_affected,
        };

        if stats.expired_blocks_removed > 0
            || stats.expired_lockouts_removed > 0
            || stats.old_attempts_removed > 0
        {
            info!(
                expired_blocks = stats.expired_blocks_removed,
                expired_lockouts = stats.expired_lockouts_removed,
                old_attempts = stats.old_attempts_removed,
                "Login protection cleanup completed"
            );
        }

        Ok(stats)
    }
}

/// Block duration with exponential backoff:
/// `base * multiplier^(block_count - 1)`, capped at the configured maximum.
fn calculate_block_duration(block_count: u32, config: &IpRateLimitConfig) -> Duration {
    let base_secs = u64::from(config.base_block_duration_seconds);
    let max_secs = u64::from(config.max_block_duration_seconds);
    let factor = config
        .block_duration_multiplier
        .powi(block_count.saturating_sub(1).cast_signed());
    #[allow(clippy::cast_precision_loss)]
    let duration_secs = (base_secs as f32 * factor) as u64;
    Duration::from_secs(std::cmp::min(duration_secs, max_secs))
}

#[async_trait]
impl PreAuthPolicy for LoginProtectionService {
    async fn limits(&self) -> Result<PreAuthLimits, WarpgateError> {
        Ok(self.pre_auth.get().await?.limits)
    }

    /// Consults only this node's cache, so that a connection flood costs no
    /// queries. A block made on another node is enforced at the login,
    /// through [`Self::ensure_login_allowed`]
    async fn is_blocked(&self, ip: IpAddr) -> Result<bool, WarpgateError> {
        if !self.pre_auth.get().await?.login_protection_enabled {
            return Ok(false);
        }
        Ok(self.cache.is_ip_blocked(&ip.to_canonical()).await.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_config() -> IpRateLimitConfig {
        IpRateLimitConfig {
            max_attempts: 5,
            time_window_seconds: 900,
            base_block_duration_seconds: 1800,
            block_duration_multiplier: 2.0,
            max_block_duration_seconds: 86400,
            cooldown_reset_seconds: 86400,
        }
    }

    #[test]
    fn test_calculate_block_duration_first_block() {
        assert_eq!(
            calculate_block_duration(1, &default_config()).as_secs(),
            1800
        );
    }

    #[test]
    fn test_calculate_block_duration_doubles_per_block() {
        for (block_count, expected) in [(2, 3600), (3, 7200), (5, 28800)] {
            assert_eq!(
                calculate_block_duration(block_count, &default_config()).as_secs(),
                expected,
                "block_count {block_count}"
            );
        }
    }

    #[test]
    fn test_calculate_block_duration_capped_at_max() {
        assert_eq!(
            calculate_block_duration(10, &default_config()).as_secs(),
            86400
        );
    }

    #[test]
    fn test_calculate_block_duration_with_different_multiplier() {
        let mut config = default_config();
        config.block_duration_multiplier = 1.5;
        assert_eq!(calculate_block_duration(3, &config).as_secs(), 4050);
    }

    #[test]
    fn test_calculate_block_duration_zero_block_count() {
        assert_eq!(
            calculate_block_duration(0, &default_config()).as_secs(),
            1800
        );
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod db_tests {
    use sea_orm::{ActiveModelTrait, Database, IntoActiveModel, Set};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    async fn service(ip_max_attempts: i32) -> LoginProtectionService {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let mut params = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        params.login_protection_enabled = Set(true);
        params.lp_ip_max_attempts = Set(ip_max_attempts);
        params.lp_user_max_attempts = Set(100);
        params.update(&db).await.unwrap();
        LoginProtectionService::new(db).await.unwrap()
    }

    async fn fail(lp: &LoginProtectionService, ip: &str, username: &str) {
        lp.record_failed_attempt(FailedAttemptInfo {
            username: username.into(),
            remote_ip: ip.parse().unwrap(),
            protocol: Protocol::Http,
            credential_type: "password".into(),
        })
        .await
        .unwrap();
    }

    async fn blocked(lp: &LoginProtectionService, ip: &str) -> bool {
        lp.check_ip_blocked(&ip.parse().unwrap())
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn pre_auth_limits_come_from_the_parameters() {
        let limits = service(2).await.limits().await.unwrap();
        assert_eq!(
            (limits.slots, limits.slots_per_source, limits.timeout),
            (256, 32, Duration::from_secs(120))
        );
    }

    #[tokio::test]
    async fn a_blocked_ip_is_refused_and_others_are_not() {
        let lp = service(2).await;
        let allowed =
            |ip: &'static str| lp.ensure_login_allowed(Some(ip.parse().unwrap()), "victim");
        assert!(allowed("10.0.0.1").await.is_ok());

        fail(&lp, "10.0.0.1", "victim").await;
        fail(&lp, "10.0.0.1", "victim").await;
        assert!(matches!(
            allowed("10.0.0.1").await,
            Err(WarpgateError::LoginRefused(LoginRefusal::IpBlocked))
        ));
        assert!(allowed("10.0.0.2").await.is_ok());
    }

    #[tokio::test]
    async fn other_users_login_keeps_ip_counter() {
        let lp = service(3).await;
        fail(&lp, "10.0.0.1", "victim").await;
        fail(&lp, "10.0.0.1", "victim").await;
        lp.clear_failed_attempts(&"10.0.0.1".parse().unwrap(), "attacker")
            .await
            .unwrap();
        fail(&lp, "10.0.0.1", "victim").await;
        assert!(blocked(&lp, "10.0.0.1").await);
    }

    #[tokio::test]
    async fn mapped_and_plain_v4_share_one_counter() {
        let lp = service(3).await;
        fail(&lp, "::ffff:10.0.0.1", "victim").await;
        fail(&lp, "::ffff:10.0.0.1", "victim").await;
        fail(&lp, "10.0.0.1", "victim").await;
        assert!(blocked(&lp, "10.0.0.1").await);
        assert!(blocked(&lp, "::ffff:10.0.0.1").await);

        lp.unblock_ip(&"::ffff:10.0.0.1".parse().unwrap())
            .await
            .unwrap();
        assert!(!blocked(&lp, "10.0.0.1").await);
    }

    #[tokio::test]
    async fn cache_invalidation_and_reload_clear_stale_entries() {
        let lp = service(1).await;
        let ip: IpAddr = "10.0.0.2".parse().unwrap();
        let future = OffsetDateTime::now_utc() + time::Duration::hours(1);

        lp.cache
            .block_ip(
                ip,
                IpBlockInfo {
                    ip_address: ip,
                    blocked_at: OffsetDateTime::now_utc(),
                    expires_at: future,
                    block_count: 1,
                    reason: "test".into(),
                },
            )
            .await;
        lp.cache
            .lock_user(
                "alice".into(),
                UserLockInfo {
                    username: "alice".into(),
                    locked_at: OffsetDateTime::now_utc(),
                    expires_at: None,
                    reason: "test".into(),
                },
            )
            .await;

        assert!(blocked(&lp, "10.0.0.2").await);
        assert!(lp.check_user_locked("alice").await.unwrap().is_some());

        lp.invalidate_ip_block_cache(&"::ffff:10.0.0.2".parse().unwrap())
            .await;
        lp.invalidate_user_lockout_cache("ALICE").await;

        assert!(!blocked(&lp, "10.0.0.2").await);
        assert!(lp.check_user_locked("alice").await.unwrap().is_none());

        lp.cache
            .lock_user(
                "bob".into(),
                UserLockInfo {
                    username: "bob".into(),
                    locked_at: OffsetDateTime::now_utc(),
                    expires_at: None,
                    reason: "test".into(),
                },
            )
            .await;
        assert!(lp.check_user_locked("bob").await.unwrap().is_some());

        lp.reload_cache().await.unwrap();
        assert!(lp.check_user_locked("bob").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn expired_lockout_is_replaced_on_relock() {
        let lp = service(100).await;
        let mut config = LoginProtectionService::read_config(&lp.db).await.unwrap();
        config.user_lockout.auto_unlock = true;
        config.user_lockout.lockout_duration_seconds = 60;
        let lock = |username: &'static str, now| {
            LoginProtectionService::create_user_lockout(&lp.db, username, 5, now, &config)
        };

        let t0 = OffsetDateTime::now_utc();
        assert!(lock("Victim", t0).await.unwrap().is_some());
        assert!(
            lock("Victim", t0 + time::Duration::seconds(30))
                .await
                .unwrap()
                .is_none()
        );

        // Auto-unlocked but not yet purged by cleanup_expired.
        let t1 = t0 + time::Duration::seconds(61);
        let relock = lock("victim", t1).await.unwrap().unwrap();
        assert_eq!(relock.expires_at, Some(t1 + time::Duration::seconds(60)));
        assert_eq!(UserLockout::Entity::find().count(&lp.db).await.unwrap(), 1);
        assert!(lp.check_user_locked("VICTIM").await.unwrap().is_some());
    }
}

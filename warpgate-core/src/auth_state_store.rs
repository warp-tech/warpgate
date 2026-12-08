use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use sea_orm::DatabaseConnection;
use tokio::sync::{Mutex, Notify, broadcast};
use tokio::time::Instant as ReconnectInstant;
use tracing::error;
use warpgate_common::auth::{AuthResult, AuthState, CredentialKind, CredentialPolicy};
use warpgate_common::helpers::ipnet::WarpgateIpNet;
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{Protocol, TargetId, User, UserId, UserSessionId, WarpgateError};

use crate::cluster::{Cluster, ClusterNotification};
use crate::login_protection::{FailedAttemptInfo, LoginProtectionService};
use crate::{ConfigProvider, ConfigProviderEnum};

#[allow(clippy::unwrap_used)]
pub static TIMEOUT: LazyLock<Duration> = LazyLock::new(|| Duration::from_mins(10));

/// If the address is an IPv4-mapped IPv6 address (e.g. `::ffff:192.168.1.1`),
/// extract the inner IPv4 address. Otherwise return as-is.
const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

/// Whether `remote_ip` is permitted by the user's `allowed_ip_ranges`.
///
/// An unset or empty range list, or an unknown remote IP, counts as
/// unrestricted. Both the interactive auth path and the ticket path decide IP
/// access through this, so the two can't drift.
pub fn ip_allowed(
    allowed_ip_ranges: Option<&Vec<WarpgateIpNet>>,
    remote_ip: Option<IpAddr>,
) -> bool {
    let Some(ranges) = allowed_ip_ranges else {
        return true;
    };
    if ranges.is_empty() {
        return true;
    }
    let Some(raw_ip) = remote_ip else {
        return true;
    };
    let ip = normalize_ip(raw_ip);
    ranges.iter().any(|network| network.contains(&ip))
}

/// Checks whether the given IP is allowed by the user's `allowed_ip_ranges` setting.
/// Returns `Ok(())` if access is allowed, or an appropriate `WarpgateError` if denied.
pub fn check_ip_allowed(
    allowed_ip_ranges: Option<&Vec<WarpgateIpNet>>,
    remote_ip: Option<IpAddr>,
    username: &str,
) -> Result<(), WarpgateError> {
    if ip_allowed(allowed_ip_ranges, remote_ip) {
        return Ok(());
    }
    // `ip_allowed` only denies when a remote IP is present and outside the ranges.
    let ip_str = remote_ip.map_or_else(String::new, |ip| normalize_ip(ip).to_string());
    tracing::warn!(
        "Access denied for IP '{ip_str}' (not in any allowed range for user '{username}')"
    );
    Err(WarpgateError::IpAddrNotAllowed(ip_str, username.into()))
}

/// Vets a user resolved from a non-interactive credential — a ticket, an API
/// token, a Kubernetes transport credential — against the account-status checks
/// an interactive login goes through: account lockout and the user's IP
/// allow-list. Callers check the source IP against login protection ahead of
/// their credential lookup, so that a blocked caller can't use it as an
/// existence oracle.
///
/// `Ok(false)` means denied; callers report that as an invalid credential, so a
/// denial is indistinguishable from a bad credential.
pub async fn vet_credential_bearer(
    login_protection: &LoginProtectionService,
    user: &User,
    remote_ip: Option<IpAddr>,
) -> Result<bool, WarpgateError> {
    if login_protection
        .check_user_locked(&user.username)
        .await?
        .is_some()
    {
        tracing::warn!("Credential presented for a locked user: {}", user.username);
        return Ok(false);
    }
    Ok(check_ip_allowed(user.allowed_ip_ranges.as_ref(), remote_ip, &user.username).is_ok())
}

/// Record a failed attempt for an unknown username so that username
/// enumeration counts toward IP blocking, just like a wrong password would.
///
/// `credential_type` is `None` for contexts that must not be penalised —
/// notably SSH public-key offers, which legitimately fail as clients try
/// each agent key in turn — in which case nothing is recorded.
async fn record_unknown_user_attempt(
    login_protection: &LoginProtectionService,
    username: &str,
    protocol: Protocol,
    remote_ip: Option<IpAddr>,
    credential_type: Option<&str>,
) {
    let (Some(remote_ip), Some(credential_type)) = (remote_ip, credential_type) else {
        return;
    };
    let _ = login_protection
        .record_failed_attempt(FailedAttemptInfo {
            username: username.to_string(),
            remote_ip,
            protocol,
            credential_type: credential_type.to_string(),
        })
        .await;
}

/// Waits until the auth state reaches a terminal result (accepted or
/// rejected), or [`TIMEOUT`] elapses (treated as rejection).
///
/// Subscribing and checking happen under a single state lock, and state
/// changes are only broadcast while that same lock is held — so a transition
/// cannot slip between the check and the subscription.
pub async fn wait_for_auth_completion(state_arc: &Arc<Mutex<AuthState>>) -> AuthResult {
    wait_for_auth_completion_within(state_arc, *TIMEOUT).await
}

async fn wait_for_auth_completion_within(
    state_arc: &Arc<Mutex<AuthState>>,
    timeout: Duration,
) -> AuthResult {
    let mut rx = {
        let state = state_arc.lock().await;
        match state.verify() {
            result @ (AuthResult::Accepted { .. } | AuthResult::Rejected) => return result,
            AuthResult::Need(_) => state.subscribe(),
        }
    };
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Ok(result @ (AuthResult::Accepted { .. } | AuthResult::Rejected)) => return result,
                Ok(AuthResult::Need(_)) => (),
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let result = state_arc.lock().await.verify();
                    if !matches!(result, AuthResult::Need(_)) {
                        return result;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return AuthResult::Rejected,
            }
        }
    })
    .await
    .unwrap_or(AuthResult::Rejected)
}

#[derive(Clone)]
pub struct ApprovalRequestSink {
    pub db: DatabaseConnection,
    pub cluster: Arc<Cluster>,
}

/// A MySQL-only continuation, separate from reusable remembered approvals.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MySqlReconnectKey(UserId, TargetId, String, IpAddr);

impl MySqlReconnectKey {
    pub(crate) fn new(user: UserId, target_id: TargetId, target: &str, ip: IpAddr) -> Self {
        Self(user, target_id, target.to_owned(), normalize_ip(ip))
    }
}

pub struct MySqlReconnect {
    pub(crate) state: Arc<Mutex<AuthState>>,
    pub(crate) password_verified: bool,
    pending_deadline: ReconnectInstant,
    approved_deadline: Option<ReconnectInstant>,
    finished: Arc<Notify>,
}

impl MySqlReconnect {
    /// Pending lasts at most TIMEOUT; first observing Accepted under this lock
    /// starts a separate TIMEOUT reconnect window (also checked without vacuum).
    pub(crate) async fn available(&mut self) -> bool {
        if !matches!(
            self.state.lock().await.verify(),
            AuthResult::Accepted { .. }
        ) {
            return false;
        }
        if self.approved_deadline.is_none() && ReconnectInstant::now() >= self.pending_deadline {
            return false;
        }
        let deadline = self
            .approved_deadline
            .get_or_insert_with(|| ReconnectInstant::now() + *TIMEOUT);
        ReconnectInstant::now() < *deadline
    }

    pub(crate) fn consume(&mut self) {
        // An expired approved deadline also marks one-shot consumption.
        self.approved_deadline = Some(ReconnectInstant::now());
        self.finished.notify_one();
    }
}

pub struct AuthStateStore {
    store: HashMap<UserSessionId, (Arc<Mutex<AuthState>>, Instant)>,
    request_sink: Option<ApprovalRequestSink>,
    mysql_reconnects: HashMap<MySqlReconnectKey, (UserSessionId, Arc<Mutex<MySqlReconnect>>)>,
}

impl AuthStateStore {
    pub fn new(request_sink: ApprovalRequestSink) -> Self {
        Self {
            store: HashMap::new(),
            mysql_reconnects: HashMap::new(),
            request_sink: Some(request_sink),
        }
    }

    #[cfg(test)]
    pub(crate) fn without_request_recording() -> Self {
        Self {
            store: HashMap::new(),
            mysql_reconnects: HashMap::new(),
            request_sink: None,
        }
    }

    pub(crate) fn mysql_reconnect(
        &self,
        key: &MySqlReconnectKey,
    ) -> Option<Arc<Mutex<MySqlReconnect>>> {
        self.mysql_reconnects
            .get(key)
            .map(|(_, entry)| entry.clone())
    }

    /// Keep the original session addressable after the first socket closes.
    /// The task owns the handle, never Services or a strong store reference,
    /// and is bounded by the pending timeout plus one reconnect window.
    pub async fn retain_mysql_reconnect(
        store: &Arc<Mutex<Self>>,
        state: Arc<Mutex<AuthState>>,
        target_id: TargetId,
        password_verified: bool,
        handle: Arc<Mutex<crate::WarpgateServerHandle>>,
    ) -> bool {
        let (key, session_id) = {
            let state = state.lock().await;
            if state.protocol() != Protocol::MySql {
                return false;
            }
            let Some(ip) = state.remote_ip() else {
                return false;
            };
            (
                MySqlReconnectKey::new(state.user_info().id, target_id, state.target_name(), ip),
                *state.session_id(),
            )
        };
        let mut locked = store.lock().await;
        let pending_remaining = locked
            .store
            .get(&session_id)
            .map_or(Duration::ZERO, |(_, started)| {
                TIMEOUT.saturating_sub(started.elapsed())
            });
        let pending_deadline = ReconnectInstant::now() + pending_remaining;
        let finished = Arc::new(Notify::new());
        let entry = Arc::new(Mutex::new(MySqlReconnect {
            state: state.clone(),
            password_verified,
            pending_deadline,
            approved_deadline: None,
            finished: finished.clone(),
        }));
        // Never replace a live continuation for another socket using the same key.
        if locked.mysql_reconnects.contains_key(&key) || pending_remaining.is_zero() {
            return false;
        }
        locked
            .mysql_reconnects
            .insert(key.clone(), (session_id, entry.clone()));
        drop(locked);
        let store = Arc::downgrade(store);
        tokio::spawn(async move {
            // The outer deadline also bounds waiting for a reconnect that
            // currently holds the grant lock while checking its admin gate.
            let _ = tokio::time::timeout_at(pending_deadline + *TIMEOUT, async {
                if matches!(
                    tokio::time::timeout_at(pending_deadline, wait_for_auth_completion(&state))
                        .await,
                    Ok(AuthResult::Accepted { .. })
                ) {
                    let deadline = {
                        let mut entry = entry.lock().await;
                        if entry.available().await {
                            entry.approved_deadline
                        } else {
                            None
                        }
                    };
                    if let Some(deadline) = deadline {
                        tokio::select! {
                            () = finished.notified() => {},
                            () = tokio::time::sleep_until(deadline) => {},
                        }
                    }
                }
            })
            .await;
            if let Some(store) = store.upgrade() {
                let mut store = store.lock().await;
                if store
                    .mysql_reconnects
                    .get(&key)
                    .is_some_and(|(_, current)| Arc::ptr_eq(current, &entry))
                {
                    store.mysql_reconnects.remove(&key);
                }
                store.remove_if_same(&session_id, &state);
            }
            drop(handle);
        });
        true
    }

    pub fn contains_key(&self, id: &UserSessionId) -> bool {
        self.store.contains_key(id)
    }

    /// Returns cloned `Arc` handles to every stored [`AuthState`].
    ///
    /// This only clones the handles and never locks the inner states, so the
    /// store lock is held for the shortest possible time. Callers can then
    /// inspect each state (which requires locking it) *after* releasing the
    /// store lock, avoiding lock convoys on the store under concurrent logins.
    pub fn snapshot_states(&self) -> Vec<Arc<Mutex<AuthState>>> {
        self.store.values().map(|auth| auth.0.clone()).collect()
    }

    pub fn get(&self, id: &UserSessionId) -> Option<Arc<Mutex<AuthState>>> {
        self.store.get(id).map(|x| x.0.clone())
    }

    /// Resolves the user record and credential policy for an authentication
    /// attempt.
    ///
    /// This performs the config-provider database lookups (`list_users`,
    /// `get_credential_policy`) and the IP-range check **without** holding the
    /// [`AuthStateStore`] lock. Callers must run this before locking the store
    /// and pass the result to [`AuthStateStore::create`], so that concurrent
    /// logins don't serialise on the store lock while doing database I/O.
    pub(crate) async fn resolve_user_and_policy(
        config_provider: &Arc<ConfigProviderEnum>,
        login_protection: &LoginProtectionService,
        username: &str,
        protocol: Protocol,
        supported_credential_types: &[CredentialKind],
        remote_ip: Option<IpAddr>,
        rate_limit_credential_type: Option<&str>,
    ) -> Result<(User, Box<dyn CredentialPolicy + Sync + Send>), WarpgateError> {
        let Some(user) = config_provider
            .list_users()
            .await?
            .iter()
            .find(|u| username_eq_ci(&u.username, username))
            .cloned()
        else {
            record_unknown_user_attempt(
                login_protection,
                username,
                protocol,
                remote_ip,
                rate_limit_credential_type,
            )
            .await;
            return Err(WarpgateError::UserNotFound(username.into()));
        };

        check_ip_allowed(user.allowed_ip_ranges.as_ref(), remote_ip, username)?;

        // Enabling the MySQL continuation must not turn a default policy with
        // no usable password into an implicit browser-only login.
        let supported_credential_types = if protocol == Protocol::MySql
            && user
                .credential_policy
                .as_ref()
                .and_then(|policy| policy.mysql.as_ref())
                .is_none()
        {
            &[CredentialKind::Password][..]
        } else {
            supported_credential_types
        };
        let policy = config_provider
            .get_credential_policy(username, supported_credential_types)
            .await?;
        let Some(policy) = policy else {
            record_unknown_user_attempt(
                login_protection,
                username,
                protocol,
                remote_ip,
                rate_limit_credential_type,
            )
            .await;
            return Err(WarpgateError::UserNotFound(username.into()));
        };

        Ok((user, policy))
    }

    /// Creates and stores a new [`AuthState`] from an already-resolved user and
    /// credential policy (see [`AuthStateStore::resolve_user_and_policy`]).
    ///
    /// This is deliberately synchronous and does no database I/O, so the store
    /// lock is only held for the in-memory insert.
    ///
    /// A session holds at most one auth state, keyed by its session id, so a new
    /// attempt on the same session (a different username or target) supersedes
    /// the previous one. Anything already waiting on the old state holds its
    /// `Arc` and still observes its outcome; it just stops being reachable by
    /// session id.
    pub(crate) fn create(
        &mut self,
        session_id: &UserSessionId,
        user: &User,
        protocol: Protocol,
        target_name: &str,
        policy: Box<dyn CredentialPolicy + Sync + Send>,
        remote_ip: Option<IpAddr>,
    ) -> Arc<Mutex<AuthState>> {
        // The auth state is identified by its session id, so a cross-node web
        // approval can resolve the owning node straight from the `user_sessions`
        // table (which records `node_id`).
        let id = *session_id;

        // Small backlog so subscribers that briefly fall behind still see the
        // terminal transition
        let (state_change_tx, mut state_change_rx) = broadcast::channel(8);

        let state = AuthState::new(
            id,
            remote_ip,
            user.into(),
            protocol,
            target_name.to_string(),
            policy,
            state_change_tx,
        );
        let state_arc = Arc::new(Mutex::new(state));
        self.store.insert(id, (state_arc.clone(), Instant::now()));

        let request_sink = self.request_sink.clone();
        let user_id = user.id;

        // avoid keeping the state alive
        let watched = Arc::downgrade(&state_arc);

        tokio::spawn(async move {
            while let Ok(AuthResult::Need(result)) = state_change_rx.recv().await {
                if !result.contains(&CredentialKind::WebUserApproval) {
                    continue;
                }
                let Some(watched) = watched.upgrade() else {
                    break;
                };

                let Some(sink) = &request_sink else {
                    continue;
                };

                // bypass before advertising
                match if protocol == Protocol::MySql {
                    Ok(false)
                } else {
                    crate::approvals::try_web_approval_bypass(&sink.db, &sink.cluster, &watched)
                        .await
                } {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(error) => error!(%error, "Failed to check for a remembered web approval"),
                }

                match crate::approvals::advertise_user_request(
                    &sink.db,
                    sink.cluster.node_id,
                    &watched,
                )
                .await
                {
                    Ok(true) => sink
                        .cluster
                        .notify_global(ClusterNotification::WebAuthRequested {
                            session_id: id,
                            user_id,
                        }),
                    Ok(false) => {}
                    Err(error) => error!(%error, "Failed to record a session approval request"),
                }
            }
        });

        state_arc
    }

    /// Drops a session's auth state, so a cancelled login stops being reachable
    /// by session id.
    pub fn remove(&mut self, session_id: &UserSessionId) {
        self.store.remove(session_id);
    }

    /// Drops a session's auth state only if it is still `state`: a concurrent
    /// attempt may have superseded it, and the newer attempt must not be torn
    /// down by the older one's cleanup.
    pub fn remove_if_same(&mut self, session_id: &UserSessionId, state: &Arc<Mutex<AuthState>>) {
        if self
            .get(session_id)
            .is_some_and(|current| Arc::ptr_eq(&current, state))
        {
            self.store.remove(session_id);
        }
    }

    pub fn vacuum(&mut self) {
        let retained: HashSet<_> = self.mysql_reconnects.values().map(|(id, _)| *id).collect();
        self.store
            .retain(|id, (_, started_at)| retained.contains(id) || started_at.elapsed() < *TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::str::FromStr;

    use ipnet::IpNet;
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common::auth::{AuthStateUserInfo, CredentialPolicyResponse};

    use super::*;

    struct RequireWebApproval;

    impl CredentialPolicy for RequireWebApproval {
        fn is_sufficient(
            &self,
            _protocol: Protocol,
            valid_credentials: &HashSet<CredentialKind>,
        ) -> CredentialPolicyResponse {
            if valid_credentials.contains(&CredentialKind::WebUserApproval) {
                CredentialPolicyResponse::Ok
            } else {
                CredentialPolicyResponse::Need(
                    [CredentialKind::WebUserApproval].into_iter().collect(),
                )
            }
        }
    }

    fn interactive_state() -> Arc<Mutex<AuthState>> {
        Arc::new(Mutex::new(AuthState::new(
            UserSessionId(Uuid::new_v4()),
            None,
            AuthStateUserInfo {
                id: UserId(Uuid::new_v4()),
                username: "alice".into(),
            },
            Protocol::Ssh,
            "target".into(),
            Box::new(RequireWebApproval),
            broadcast::channel(8).0,
        )))
    }

    fn test_user() -> User {
        User {
            id: UserId(Uuid::new_v4()),
            username: "alice".into(),
            description: String::new(),
            credential_policy: None,
            rate_limit_bytes_per_second: None,
            ldap_server_id: None,
            allowed_ip_ranges: None,
        }
    }

    fn create_for(
        store: &mut AuthStateStore,
        user: &User,
        session_id: &UserSessionId,
    ) -> Arc<Mutex<AuthState>> {
        store.create(
            session_id,
            user,
            Protocol::Ssh,
            "target",
            Box::new(RequireWebApproval),
            None,
        )
    }

    // Cross-node web-approval routing keys on this: an auth state is identified
    // by its session id, so the owning node resolves from `user_sessions`.
    #[tokio::test]
    async fn a_new_attempt_supersedes_the_session_s_previous_state() {
        let mut store = AuthStateStore::without_request_recording();
        let user = test_user();
        let session_id = UserSessionId(Uuid::new_v4());

        let first = create_for(&mut store, &user, &session_id);
        let second = create_for(&mut store, &user, &session_id);

        assert!(!Arc::ptr_eq(&second, &first));
        assert!(Arc::ptr_eq(&store.get(&session_id).unwrap(), &second));

        // The superseded attempt's cleanup must not tear down the newer one.
        store.remove_if_same(&session_id, &first);
        assert!(store.contains_key(&session_id));

        store.remove_if_same(&session_id, &second);
        assert!(!store.contains_key(&session_id));
    }

    #[tokio::test]
    async fn wait_returns_immediately_when_already_terminal() {
        let state = interactive_state();
        state.lock().await.reject();
        assert!(matches!(
            wait_for_auth_completion(&state).await,
            AuthResult::Rejected
        ));
    }

    #[tokio::test]
    async fn wait_resolves_on_approval() {
        let state = interactive_state();
        let waiter = {
            let state = state.clone();
            tokio::spawn(async move { wait_for_auth_completion(&state).await })
        };
        tokio::task::yield_now().await;
        let _ = state.lock().await.add_web_user_approval();
        assert!(matches!(waiter.await.unwrap(), AuthResult::Accepted { .. }));
    }

    #[tokio::test]
    async fn wait_resolves_on_rejection() {
        let state = interactive_state();
        let waiter = {
            let state = state.clone();
            tokio::spawn(async move { wait_for_auth_completion(&state).await })
        };
        tokio::task::yield_now().await;
        state.lock().await.reject();
        assert!(matches!(waiter.await.unwrap(), AuthResult::Rejected));
    }

    #[tokio::test]
    async fn wait_times_out_to_rejected() {
        let state = interactive_state();
        assert!(matches!(
            wait_for_auth_completion_within(&state, Duration::from_millis(50)).await,
            AuthResult::Rejected
        ));
    }

    #[tokio::test]
    async fn mysql_reconnect_checks_deadlines_without_vacuum() {
        let state = interactive_state();
        let _ = state.lock().await.add_web_user_approval();
        let now = ReconnectInstant::now();
        let mut grant = MySqlReconnect {
            state,
            password_verified: false,
            pending_deadline: now - Duration::from_secs(1),
            approved_deadline: None,
            finished: Arc::new(Notify::new()),
        };
        // A late decision must not turn an expired pending request into a grant.
        assert!(!grant.available().await);
        grant.pending_deadline = now + Duration::from_secs(1);
        assert!(grant.available().await);
        // Acceptance starts a full new window, independent of pending expiry.
        assert!(
            grant
                .approved_deadline
                .is_some_and(|deadline| deadline >= now + *TIMEOUT)
        );
        grant.pending_deadline = now - Duration::from_secs(1);
        assert!(grant.available().await);
        grant.approved_deadline = Some(now - Duration::from_secs(1));
        assert!(!grant.available().await);
        grant.approved_deadline = Some(now + *TIMEOUT);
        assert!(grant.available().await);
        grant.consume();
        assert!(!grant.available().await);
    }

    #[test]
    fn ip_allowed_no_restriction() {
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        assert!(check_ip_allowed(None, Some(ip), "user").is_ok());
    }

    #[test]
    fn ip_allowed_no_remote_ip() {
        let range = Some(vec![IpNet::from_str("10.0.0.0/8").unwrap().into()]);
        assert!(check_ip_allowed(range.as_ref(), None, "user").is_ok());
    }

    #[test]
    fn ip_allowed_within_range() {
        let range = Some(vec![IpNet::from_str("192.168.1.0/24").unwrap().into()]);
        let ip: IpAddr = "192.168.1.42".parse().unwrap();
        assert!(check_ip_allowed(range.as_ref(), Some(ip), "user").is_ok());
    }

    #[test]
    fn ip_denied_outside_range() {
        let range = Some(vec![IpNet::from_str("192.168.1.0/24").unwrap().into()]);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let err = check_ip_allowed(range.as_ref(), Some(ip), "testuser").unwrap_err();
        assert!(
            matches!(err, WarpgateError::IpAddrNotAllowed(addr, user) if addr == "10.0.0.1" && user == "testuser")
        );
    }

    #[test]
    fn ip_allowed_empty_ranges_treated_as_no_restriction() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(check_ip_allowed(Some(&vec![]), Some(ip), "user").is_ok());
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_range() {
        let range = Some(vec![IpNet::from_str("192.168.1.0/24").unwrap().into()]);
        // ::ffff:192.168.1.42 is the IPv4-mapped IPv6 form of 192.168.1.42
        let ip: IpAddr = "::ffff:192.168.1.42".parse().unwrap();
        assert!(check_ip_allowed(range.as_ref(), Some(ip), "user").is_ok());
    }

    #[test]
    fn ipv4_mapped_ipv6_denied_outside_ipv4_range() {
        let range = Some(vec![IpNet::from_str("192.168.1.0/24").unwrap().into()]);
        let ip: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert!(check_ip_allowed(range.as_ref(), Some(ip), "user").is_err());
    }
}

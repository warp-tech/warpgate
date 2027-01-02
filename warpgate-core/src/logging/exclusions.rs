use std::collections::HashSet;
use std::sync::{LazyLock, RwLock};

/// `log.exclude_users` of the live config. A global because the logging layers
/// are built before the config can reach them and the config is reloaded
/// while they run.
static EXCLUDED: LazyLock<RwLock<HashSet<String>>> = LazyLock::new(|| RwLock::new(HashSet::new()));

pub fn set_excluded_users(users: &[String]) {
    if let Ok(mut excluded) = EXCLUDED.write() {
        *excluded = users.iter().cloned().collect();
    }
}

/// Whether the user's sessions and actions are left out of the logs
pub fn is_excluded_user(username: &str) -> bool {
    EXCLUDED
        .read()
        .is_ok_and(|excluded| excluded.contains(username))
}

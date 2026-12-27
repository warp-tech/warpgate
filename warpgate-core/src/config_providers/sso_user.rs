use std::collections::{BTreeSet, HashMap};

use tracing::debug;
use warpgate_common::auth::{AuthCredential, SsoIdentityError};
use warpgate_common::{RoleMappings, SsoProviderConfig, WarpgateError};
use warpgate_sso::SsoLoginResponse;

use crate::ConfigProvider;

/// Resolve the Warpgate username for a verified SSO response (creating the user
/// if `auto_create_users` is set), then apply role and admin-role mappings.
/// Returns `None` when no user matches and auto-create is disabled.
pub async fn resolve_and_map_sso_user<C: ConfigProvider + Send + ?Sized>(
    cp: &C,
    provider_config: &SsoProviderConfig,
    response: &SsoLoginResponse,
) -> Result<Option<String>, WarpgateError> {
    let identity = match response.identity(provider_config.match_by) {
        Ok(identity) => identity,
        Err(SsoIdentityError::EmailNotVerified) => {
            tracing::warn!("Rejecting SSO user with explicitly unverified email");
            return Ok(None);
        }
        Err(SsoIdentityError::NoEmail) => return Ok(None),
    };
    let cred = AuthCredential::Sso {
        provider: provider_config.name.clone(),
        identity,
    };

    let Some(username) = cp
        .username_for_sso_credential(
            &cred,
            response.preferred_username.clone(),
            provider_config.clone(),
        )
        .await?
    else {
        return Ok(None);
    };

    let mappings = &provider_config.role_mappings;
    if let Some(remote_groups) = &response.access_roles {
        let managed_role_names = managed_role_names(mappings.as_ref());
        let granted = granted_roles(mappings.as_ref(), remote_groups);

        debug!(
            "SSO role mappings for {username}: granted={granted:?}, managed={managed_role_names:?}"
        );
        cp.apply_sso_role_mappings(&username, managed_role_names, granted)
            .await?;
    }

    if let Some(remote_admins) = response.admin_roles.clone() {
        let admin_map = &provider_config.admin_role_mappings;
        let managed_admin_names = managed_role_names(admin_map.as_ref());

        let active_admin_names: Vec<String> = remote_admins
            .iter()
            .flat_map(|group| roles_for_group(admin_map.as_ref(), group))
            .collect();

        debug!(
            "SSO admin role mappings for {username}: active={active_admin_names:?}, managed={managed_admin_names:?}"
        );
        cp.apply_sso_admin_role_mappings(&username, managed_admin_names, active_admin_names)
            .await?;
    }

    Ok(Some(username))
}

/// Effect of a login on the user's roles and admin roles. `None` leaves
/// them unchanged
#[derive(Debug, Default)]
pub struct SsoRolePreview {
    pub roles: Option<Vec<String>>,
    pub admin_roles: Option<Vec<String>>,
    /// A login would remove roles that are not listed
    pub manages_all_roles: bool,
    pub manages_all_admin_roles: bool,
}

pub fn preview_sso_roles(
    provider_config: &SsoProviderConfig,
    response: &SsoLoginResponse,
) -> SsoRolePreview {
    let sorted = |mut names: Vec<String>| {
        names.sort();
        names.dedup();
        names
    };
    let mappings = &provider_config.role_mappings;
    let admin_mappings = &provider_config.admin_role_mappings;
    SsoRolePreview {
        roles: response.access_roles.as_ref().map(|groups| {
            sorted(
                granted_roles(mappings.as_ref(), groups)
                    .into_keys()
                    .collect(),
            )
        }),
        admin_roles: response.admin_roles.as_ref().map(|groups| {
            sorted(
                groups
                    .iter()
                    .flat_map(|group| roles_for_group(admin_mappings.as_ref(), group))
                    .collect(),
            )
        }),
        manages_all_roles: mappings.is_none(),
        manages_all_admin_roles: admin_mappings.is_none(),
    }
}

/// Roles that SSO role sync grants and revokes. `None` means all roles
fn managed_role_names(mappings: Option<&RoleMappings>) -> Option<Vec<String>> {
    mappings.map(|m| m.values().flatten().cloned().collect())
}

/// Roles that a provider group maps to. Without mappings, a group maps to the
/// role of the same name
fn roles_for_group(mappings: Option<&RoleMappings>, group: &str) -> Vec<String> {
    match mappings {
        Some(mappings) => mappings.get(group).cloned().unwrap_or_default(),
        None => vec![group.to_owned()],
    }
}

/// Roles granted to a member of `remote_groups`, each with the groups that
/// map to it
fn granted_roles(
    mappings: Option<&RoleMappings>,
    remote_groups: &[String],
) -> HashMap<String, BTreeSet<String>> {
    let mut granted: HashMap<String, BTreeSet<String>> = HashMap::new();
    // The wildcard means "member of any group". Its roles come without a
    // group
    if !remote_groups.is_empty()
        && let Some(any_group) = mappings.and_then(|m| m.get("*"))
    {
        for role in any_group {
            granted.entry(role.clone()).or_default();
        }
    }
    for group in remote_groups {
        for role in roles_for_group(mappings, group) {
            let groups = granted.entry(role).or_default();
            // A group called `*` matches the wildcard key. It is not a group
            // to impersonate
            if group != "*" {
                groups.insert(group.clone());
            }
        }
    }
    granted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groups(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn granted_roles_keep_the_groups_behind_them() {
        let mappings: RoleMappings = serde_json::from_value(serde_json::json!({
            "eng-dev": ["wg-dev"],
            "eng-platform": ["wg-dev", "wg-prod"],
            "eng-unused": ["wg-unused"],
            "*": ["wg-everyone", "wg-dev"],
        }))
        .unwrap();
        let reported = groups(&["eng-dev", "eng-platform", "unmapped"]);

        let granted = granted_roles(Some(&mappings), &reported);
        let of = |role: &str| granted[role].iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(granted.len(), 3);
        assert_eq!(of("wg-dev"), ["eng-dev", "eng-platform"]);
        assert_eq!(of("wg-prod"), ["eng-platform"]);
        assert!(of("wg-everyone").is_empty());

        assert!(granted_roles(Some(&mappings), &[]).is_empty());

        let granted = granted_roles(Some(&mappings), &groups(&["*"]));
        assert!(granted.values().all(BTreeSet::is_empty));

        // Without mappings, a group maps to the role of the same name
        let granted = granted_roles(None, &reported);
        assert_eq!(granted.len(), 3);
        assert_eq!(granted["unmapped"], BTreeSet::from(["unmapped".to_owned()]));
    }
}

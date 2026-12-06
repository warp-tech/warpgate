use http::{HeaderMap, HeaderValue};
use sea_orm::{ActiveModelTrait, ConnectionTrait, Database, DbBackend, Schema, Set};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use warpgate_common::RoleId;

use super::*;

fn spoofed_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    for name in [
        "impersonate-user",
        "impersonate-group",
        "impersonate-uid",
        "impersonate-extra-scopes",
    ] {
        headers.append(name, HeaderValue::from_static("spoofed"));
    }
    headers
}

#[tokio::test]
async fn active_target_roles_become_separate_groups() -> anyhow::Result<()> {
    let db = Database::connect("sqlite::memory:").await?;
    // Only the three tables queried by impersonation are needed here.
    db.execute_unprepared("PRAGMA foreign_keys = OFF").await?;
    let schema = Schema::new(DbBackend::Sqlite);
    for table in [
        schema.create_table_from_entity(Role::Entity),
        schema.create_table_from_entity(UserRoleAssignment::Entity),
        schema.create_table_from_entity(TargetRoleAssignment::Entity),
    ] {
        db.execute(&table).await?;
    }
    let user = UserId(Uuid::new_v4());
    let other_user = UserId(Uuid::new_v4());
    let target = TargetId(Uuid::new_v4());
    let other_target = TargetId(Uuid::new_v4());
    let now = OffsetDateTime::now_utc();
    let mut grants = Vec::new();
    for (name, assignee, linked_target, expires_at, revoked_at) in [
        ("developers", user, target, None, None),
        ("équipe", user, target, Some(now + Duration::days(1)), None),
        ("expired", user, target, Some(now - Duration::days(1)), None),
        ("revoked", user, target, None, Some(now)),
        ("other-user", other_user, target, None, None),
        ("other-target", user, other_target, None, None),
    ] {
        let role = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(role),
            name: Set(name.to_owned()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        }
        .insert(&db)
        .await?;
        let grant = UserRoleAssignment::ActiveModel {
            user_id: Set(assignee),
            role_id: Set(role),
            granted_at: Set(Some(now)),
            expires_at: Set(expires_at),
            revoked_at: Set(revoked_at),
        }
        .insert(&db)
        .await?;
        if assignee == user && linked_target == target && grant.active() {
            grants.push(grant);
        }
        TargetRoleAssignment::ActiveModel {
            target_id: Set(linked_target),
            role_id: Set(role),
        }
        .insert(&db)
        .await?;
    }
    let client = spoofed_headers();
    let mode = KubernetesImpersonation::WarpgateUsernameAndRoles;
    let headers = request_impersonation_headers(&db, mode, &client, user, "józef", target).await?;
    assert_eq!(
        headers.get("impersonate-user").map(HeaderValue::as_bytes),
        Some("józef".as_bytes())
    );
    let mut groups: Vec<_> = headers
        .get_all("impersonate-group")
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    groups.sort_unstable();
    assert_eq!(groups, vec!["developers".as_bytes(), "équipe".as_bytes()]);
    assert_eq!(headers.len(), 3);
    assert!(forwardable_request_headers(&client).is_empty());

    // The same identity and target must see changes after correlation.
    for grant in grants {
        let perpetual = grant.expires_at.is_none();
        let mut grant: UserRoleAssignment::ActiveModel = grant.into();
        if perpetual {
            grant.revoked_at = Set(Some(now));
        } else {
            grant.expires_at = Set(Some(now - Duration::seconds(1)));
        }
        grant.update(&db).await?;
    }
    for (user, target) in [(user, target), (other_user, other_target)] {
        let headers =
            request_impersonation_headers(&db, mode, &client, user, "alice", target).await?;
        assert_eq!(headers.len(), 1);
        assert_eq!(
            headers.get("impersonate-user"),
            Some(&HeaderValue::from_static("alice"))
        );
        assert!(!headers.contains_key("impersonate-group"));
    }

    // Invalid database role names must fail the production request path.
    let invalid_role = RoleId(Uuid::new_v4());
    Role::ActiveModel {
        id: Set(invalid_role),
        name: Set("bad\r\ngroup".into()),
        description: Set(String::new()),
        is_default: Set(false),
        provider: Set(None),
    }
    .insert(&db)
    .await?;
    UserRoleAssignment::ActiveModel {
        user_id: Set(user),
        role_id: Set(invalid_role),
        granted_at: Set(Some(now)),
        expires_at: Set(None),
        revoked_at: Set(None),
    }
    .insert(&db)
    .await?;
    TargetRoleAssignment::ActiveModel {
        target_id: Set(target),
        role_id: Set(invalid_role),
    }
    .insert(&db)
    .await?;
    assert!(
        request_impersonation_headers(&db, mode, &client, user, "alice", target)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn modes_and_header_validation() -> anyhow::Result<()> {
    // No tables: old modes must not query roles.
    let db = Database::connect("sqlite::memory:").await?;
    let user = UserId(Uuid::new_v4());
    let target = TargetId(Uuid::new_v4());
    let client = spoofed_headers();
    for mode in [
        KubernetesImpersonation::Off,
        KubernetesImpersonation::AllowAll,
        KubernetesImpersonation::WarpgateUsername,
    ] {
        let headers =
            request_impersonation_headers(&db, mode, &client, user, "alice", target).await?;
        match mode {
            KubernetesImpersonation::Off => assert!(headers.is_empty()),
            KubernetesImpersonation::AllowAll => assert_eq!(headers, client),
            KubernetesImpersonation::WarpgateUsername => {
                assert_eq!(headers.len(), 1);
                assert_eq!(
                    headers.get("impersonate-user"),
                    Some(&HeaderValue::from_static("alice"))
                );
            }
            KubernetesImpersonation::WarpgateUsernameAndRoles => assert_eq!(headers.len(), 1),
        }
    }
    for mode in [
        KubernetesImpersonation::WarpgateUsername,
        KubernetesImpersonation::WarpgateUsernameAndRoles,
    ] {
        for invalid in ["bad\rname", "bad\nname"] {
            assert!(upstream_impersonation_headers(mode, &client, invalid, &[]).is_err());
            if mode == KubernetesImpersonation::WarpgateUsernameAndRoles {
                assert!(
                    upstream_impersonation_headers(mode, &client, "alice", &[invalid.into()])
                        .is_err()
                );
            }
        }
    }
    Ok(())
}

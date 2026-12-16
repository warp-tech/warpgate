//! Writes the rows no provider manages as resource files, for moving an
//! existing installation into GitOps.

use std::fmt::Write;

use sea_orm::ConnectionTrait;
use warpgate_common::version::{repository_file_url, warpgate_version};
use warpgate_common::{ProviderId, WarpgateError};
use warpgate_gitops::emit::to_yaml;
use warpgate_gitops::plan::{Prune, format_errors, plan};
use warpgate_gitops::types::{ApiVersion, Manifest, Metadata, Resource};
use warpgate_resources::{ResourceKind, Row};

use super::reconcile::load_current;
use crate::consts::BUILTIN_ADMIN_ROLE_NAME;

/// One YAML stream of every unmanaged row, in the order they apply. Each
/// sets `adopt_existing`, so syncing the file takes the rows over.
/// Inline credentials are written as stored: encrypted with this
/// installation's key, or in plain text without encryption.
///
/// A row that a sync would refuse is left out and listed in a comment at the
/// top. One refused resource fails the whole sync.
pub async fn unmanaged<C: ConnectionTrait>(db: &C) -> Result<String, WarpgateError> {
    let current = load_current(db).await?;
    let mut resources = Vec::new();
    resources.extend(manifests(&current.groups, Resource::TargetGroup));
    resources.extend(
        manifests(&current.roles, Resource::Role)
            // A GitOps-owned admin role would lock admins out of editing it.
            // Files can still grant it.
            .filter(|role| role.metadata().name != BUILTIN_ADMIN_ROLE_NAME),
    );
    resources.extend(manifests(&current.ssh_client_keys, Resource::SshClientKey));
    resources.extend(manifests(&current.targets, Resource::Target));

    let plan = plan(ProviderId::GITOPS, &resources, &current, Prune::Off);
    resources.retain(|resource| {
        !plan.changes.iter().any(|change| {
            change.is_error()
                && change.kind() == ResourceKind::from(resource)
                && change.name() == resource.metadata().name
        })
    });

    let mut out = format!(
        "# Exported in version {version}\n",
        version = warpgate_version(),
    );
    if plan.has_errors() {
        out.push_str("#\n# Left out, because a sync would refuse them:\n");
        for refused in format_errors(&plan).lines() {
            // writing to a String cannot fail
            let _ = writeln!(out, "#   {refused}");
        }
    }
    out.push('\n');
    out.push_str(&to_yaml(&resources));

    let schema_tag = format!(
        "\n\n---\n# yaml-language-server: $schema={url}\n\n",
        url = repository_file_url("gitops-schema.json"),
    );
    out = out.replace("\n---\n", &schema_tag);
    Ok(out)
}

fn manifests<S: Clone>(
    rows: &[Row<S>],
    resource: impl Fn(Manifest<S>) -> Resource,
) -> impl Iterator<Item = Resource> {
    rows.iter()
        .filter(|row| row.provider.is_none())
        .map(move |row| {
            resource(Manifest {
                api_version: ApiVersion::V1,
                metadata: Metadata {
                    name: row.name.clone(),
                    adopt_existing: true,
                },
                spec: row.live.clone(),
            })
        })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::DatabaseConnection;
    use serde_json::json;
    use uuid::Uuid;
    use warpgate_common::{SshHostKeyKind, StoredSecret, Tags};
    use warpgate_db_entities::ProviderSync::PlanAction;
    use warpgate_gitops::plan::Change;
    use warpgate_gitops::validate::check_files;

    use super::*;
    use crate::resources::roles::RoleDataRequest;
    use crate::resources::ssh_client_keys::{KeyMaterial, SshClientKeyDataRequest};
    use crate::resources::tests::{db, target};
    use crate::resources::{Actor, roles, ssh_client_keys, targets};

    async fn planned(db: &DatabaseConnection, yaml: String) -> Vec<PlanAction> {
        let files = [("export.yaml".into(), yaml)];
        let resources = check_files(&files).unwrap().resources;
        let current = load_current(db).await.unwrap();
        plan(ProviderId::GITOPS, &resources, &current, Prune::Off)
            .changes
            .iter()
            .map(|change| change.action())
            .collect()
    }

    #[tokio::test]
    async fn exported_rows_plan_as_adoptions() {
        let db = db().await;
        for name in ["ops", BUILTIN_ADMIN_ROLE_NAME] {
            roles::create(
                &db,
                Actor::Admin,
                &RoleDataRequest {
                    name: name.into(),
                    description: None,
                    is_default: None,
                    tags: Some(Tags::parse(["env:prod", "pci"]).unwrap()),
                },
            )
            .await
            .unwrap()
            .skip_audit();
        }

        let yaml = unmanaged(&db).await.unwrap();
        assert!(yaml.contains("# yaml-language-server: $schema="));
        assert!(yaml.contains("env: prod"), "{yaml}");
        assert_eq!(planned(&db, yaml).await, [PlanAction::Adopt]);
    }

    #[tokio::test]
    async fn a_row_that_a_sync_would_refuse_is_left_out() {
        let db = db().await;
        let gone = Uuid::new_v4();
        for (name, ssh) in [
            ("stranded", json!({"host": "h", "jump_host": gone})),
            (
                "keyless",
                json!({"host": "h", "auth": {"kind": "publickey", "key_id": gone}}),
            ),
        ] {
            targets::create(&db, Actor::Admin, &target(name, json!({ "ssh": ssh })))
                .await
                .unwrap()
                .skip_audit();
        }

        let yaml = unmanaged(&db).await.unwrap();
        let refused = format!("#   blocked Target stranded: unknown Target `{gone}`\n");
        assert!(yaml.contains(&refused), "{yaml}");
        assert!(!yaml.contains("key_id"), "{yaml}");
        assert_eq!(planned(&db, yaml).await, [PlanAction::Adopt]);
    }

    #[tokio::test]
    async fn a_row_with_an_unreadable_credential_is_left_out() {
        let db = db().await;
        // Well-formed, encrypted with a key no test environment has
        let foreign = format!("wgenc:v1:deadbeef:{}", "A".repeat(40));
        for (name, password) in [("lost", foreign.as_str()), ("kept", "hunter2")] {
            let ssh = json!({"host": "h", "auth": {"kind": "password", "password": password}});
            targets::create(&db, Actor::Admin, &target(name, json!({ "ssh": ssh })))
                .await
                .unwrap()
                .skip_audit();
        }

        let yaml = unmanaged(&db).await.unwrap();
        assert!(yaml.contains("#   blocked Target lost: "), "{yaml}");
        assert!(!yaml.contains(&foreign), "{yaml}");
        assert_eq!(planned(&db, yaml).await, [PlanAction::Adopt]);
    }

    #[tokio::test]
    async fn credentials_are_exported_as_stored_and_adopt_unchanged() {
        let db = db().await;
        let ssh = json!({"host": "h", "auth": {"kind": "password", "password": "hunter2"}});
        targets::create(&db, Actor::Admin, &target("pw", json!({ "ssh": ssh })))
            .await
            .unwrap()
            .skip_audit();
        let openssh_key = SshHostKeyKind::Ed25519.generate_openssh().unwrap();
        let key = russh::keys::decode_secret_key(&openssh_key, None).unwrap();
        ssh_client_keys::create(
            &db,
            Actor::Admin,
            &SshClientKeyDataRequest {
                label: "deploy".into(),
                is_default: true,
            },
            KeyMaterial::inline(&key).unwrap(),
        )
        .await
        .unwrap()
        .skip_audit();

        let yaml = unmanaged(&db).await.unwrap();
        // Tests run with and without `WARPGATE_ENCRYPTION_KEY`
        let encrypting = StoredSecret::encrypted("x".into()).unwrap().stored_value() != "x";
        assert_eq!(yaml.contains("hunter2"), !encrypting, "{yaml}");
        assert_eq!(yaml.contains("PRIVATE KEY"), !encrypting, "{yaml}");

        let files = [("export.yaml".into(), yaml)];
        let resources = check_files(&files).unwrap().resources;
        let current = load_current(&db).await.unwrap();
        let plan = plan(ProviderId::GITOPS, &resources, &current, Prune::Off);
        assert_eq!(plan.changes.len(), 2, "{plan:?}");
        for change in &plan.changes {
            assert!(
                matches!(change, Change::Adopt { fields, .. } if fields.is_empty()),
                "{change:?}"
            );
        }
    }
}

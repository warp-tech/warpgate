use anyhow::Result;
use dialoguer::theme::ColorfulTheme;
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use tracing::info;
use uuid::Uuid;
use warpgate_common::auth::CredentialKind;
use warpgate_common::{
    GlobalParams, Secret, User as UserConfig, UserPasswordCredential, natural_cmp,
};
use warpgate_core::Services;
use warpgate_db_entities::{PasswordCredential, User};

use crate::commands::common::assert_interactive_terminal;
use crate::config::load_config;

pub async fn command(params: &GlobalParams, username: Option<&String>) -> Result<()> {
    assert_interactive_terminal();

    let config = load_config(params, true)?;
    let services = Services::new(config.clone(), None, params.clone()).await?;
    let keys_path = config.store.ssh.keys_path(params);
    warpgate_protocol_ssh::ensure_host_keys(&services.db, &keys_path).await?;
    warpgate_protocol_ssh::ensure_client_keys(&services.db, &keys_path).await?;

    let theme = ColorfulTheme::default();
    let db = &services.db;

    let mut users = User::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(std::convert::TryInto::try_into)
        .collect::<Result<Vec<UserConfig>, _>>()?;
    users.sort_by(|a, b| natural_cmp(&a.username, &b.username));
    let user = match username {
        Some(username) => users
            .iter_mut()
            .find(|x| x.username.to_lowercase() == username.to_lowercase())
            .ok_or_else(|| anyhow::anyhow!("User not found"))?,
        None => {
            let usernames = users
                .iter()
                .map(|user| user.username.as_str())
                .collect::<Vec<_>>();
            let selected_index = dialoguer::Select::with_theme(&theme)
                .with_prompt("Select a user to recover access for")
                .items(&usernames)
                .default(0)
                .interact()?;
            #[allow(clippy::indexing_slicing)]
            &mut users[selected_index]
        }
    };

    let password = Secret::new(
        dialoguer::Password::with_theme(&theme)
            .with_prompt(format!("New password for {}", user.username))
            .interact()?,
    );

    if !dialoguer::Confirm::with_theme(&theme)
            .default(true)
            .with_prompt("This tool will add a new password for the user and set their HTTP auth policy to only require a password. Continue?")
            .interact()? {
                std::process::exit(0);
            }

    PasswordCredential::ActiveModel {
        user_id: Set(user.id),
        id: Set(Uuid::new_v4()),
        ..UserPasswordCredential::from_password(&password).into()
    }
    .insert(db)
    .await?;

    user.credential_policy
        .get_or_insert_with(Default::default)
        .http = Some(vec![vec![CredentialKind::Password]]);

    User::ActiveModel {
        id: Set(user.id),
        credential_policy: Set(serde_json::to_value(Some(&user.credential_policy))?),
        ..Default::default()
    }
    .update(db)
    .await?;

    info!("All done. You can now log in");

    Ok(())
}

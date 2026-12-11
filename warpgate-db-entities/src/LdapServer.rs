use poem_openapi::Object;
use sea_orm::entity::prelude::*;
use serde::Serialize;
use uuid::Uuid;
use warpgate_tls::{TlsCryptoLevel, TlsMode};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "ldap_servers")]
#[oai(rename = "LdapServer")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub name: String,
    pub host: String,
    pub port: i32,
    pub bind_dn: String,
    pub bind_password: String,
    pub user_filter: String,
    pub base_dns: serde_json::Value,
    pub tls_mode: String,
    pub tls_verify: bool,
    pub enabled: bool,
    pub auto_link_sso_users: bool,
    #[sea_orm(column_type = "Text")]
    pub description: String,
    pub username_attribute: String,
    #[sea_orm(column_type = "Text")]
    pub ssh_key_attribute: String,
    pub uuid_attribute: String,
    /// Linked users sign in with their directory password, checked by
    /// binding to this server; their local password credentials are not
    /// consulted. See [`crate::User::Model::ldap_password_server`].
    pub authenticate_users: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    pub fn ldap_config(
        &self,
        crypto_level: TlsCryptoLevel,
    ) -> Result<warpgate_ldap::LdapConfig, serde_json::Error> {
        let base_dns: Vec<String> = serde_json::from_value(self.base_dns.clone())?;

        Ok(warpgate_ldap::LdapConfig {
            host: self.host.clone(),
            port: self.port as u16,
            bind_dn: self.bind_dn.clone(),
            bind_password: self.bind_password.clone(),
            tls: warpgate_ldap::LdapTls::new(TlsMode::from(self.tls_mode.as_str()), crypto_level),
            tls_verify: self.tls_verify,
            base_dns,
            user_filter: self.user_filter.clone(),
            username_attribute: self
                .username_attribute
                .as_str()
                .parse()
                .unwrap_or(warpgate_ldap::LdapUsernameAttribute::Cn),
            ssh_key_attribute: self.ssh_key_attribute.clone(),
            uuid_attribute: if self.uuid_attribute.is_empty() {
                None
            } else {
                Some(self.uuid_attribute.clone())
            },
        })
    }
}

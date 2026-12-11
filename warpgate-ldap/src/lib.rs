mod auth;
mod connection;
mod error;
mod queries;
mod types;

pub use auth::authenticate_user;
pub use connection::{connect, discover_base_dns, test_connection};
pub use error::{LdapError, Result};
pub use queries::{find_user_by_username, find_user_by_uuid, list_users};
pub use types::{
    LdapAuthOutcome, LdapBindRejection, LdapConfig, LdapTls, LdapUser, LdapUsernameAttribute,
};

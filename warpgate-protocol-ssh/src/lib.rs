mod authzen_admission;
pub use authzen_admission::allows_browser_clients as ssh_authzen_allows_browser_clients;
mod channel_audit;
mod client;
mod command_detector;
mod common;
mod keys;
pub mod known_hosts;
mod server;
use std::fmt::Debug;

use anyhow::Result;
pub use channel_audit::ChannelAudit;
pub use client::*;
pub use common::*;
use futures::future::BoxFuture;
pub use keys::*;
pub use server::bind_server;
use warpgate_common::{ListenEndpoint, Protocol, emit_runtime_warning};
use warpgate_core::{ProtocolServer, Services};
use warpgate_tls::TlsCertificateAndPrivateKey;

pub const PROTOCOL_NAME: Protocol = Protocol::Ssh;

#[derive(Clone)]
pub struct SSHProtocolServer {
    services: Services,
}

impl SSHProtocolServer {
    pub async fn new(services: &Services) -> Result<Self> {
        let config = services.config.lock().await;
        let keys_path = config.store.ssh.keys_path(&services.global_params);
        if any_host_key_files_present(&keys_path) {
            emit_runtime_warning(format!(
                "SSH host keys are still read from {} and imported into the database. Remove the `ssh.keys` config option and delete the key files to complete the migration; in the future Warpgate will stop reading these files.",
                keys_path.display()
            ));
        } else if config.store.ssh.keys.is_some() {
            emit_runtime_warning(format!(
                "`ssh.keys` points to {} but holds no host keys; the database keys are used. Remove this option from the config.",
                keys_path.display()
            ));
        }
        Ok(Self {
            services: services.clone(),
        })
    }
}

impl ProtocolServer for SSHProtocolServer {
    async fn bind(
        self,
        address: ListenEndpoint,
        proxy_protocol: bool,
        _tls: Vec<TlsCertificateAndPrivateKey>,
    ) -> Result<BoxFuture<'static, Result<()>>> {
        bind_server(self.services, address, proxy_protocol).await
    }

    fn name(&self) -> &'static str {
        "SSH"
    }
}

impl Debug for SSHProtocolServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SSHProtocolServer").finish()
    }
}

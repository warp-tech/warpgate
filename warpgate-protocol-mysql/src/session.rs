use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tracing::{error, info, info_span, trace, warn};
use url::Url;
use warpgate_common::auth::{AuthSelector, redacted_selector};
use warpgate_common::helpers::rng::get_crypto_rng;
use warpgate_common::{
    PostQuantumService, Protocol, Secret, TargetMySqlOptions, UserSessionId, WarpgateError,
};
use warpgate_common_http::ext::construct_external_url;
use warpgate_core::{
    AdmittedTarget, ApprovedTarget, AuthOkPermit, DbAuthTransport, Services, WarpgateServerHandle,
    run_db_authorization,
};
use warpgate_database_protocols::io::{BufExt, Decode};
use warpgate_database_protocols::mysql::protocol::Capabilities;
use warpgate_database_protocols::mysql::protocol::auth::AuthPlugin;
use warpgate_database_protocols::mysql::protocol::connect::{
    AuthSwitchRequest, Handshake, HandshakeResponse,
};
use warpgate_database_protocols::mysql::protocol::response::{ErrPacket, OkPacket, Status};
use warpgate_database_protocols::mysql::protocol::text::Query;
use warpgate_tls::{PostQuantumPreferringServerConfig, ServerTlsStream};

use crate::client::{ConnectionOptions, MySqlClient};
use crate::error::MySqlError;
use crate::relay::{Relayed, ResponseRelay};
use crate::stream::MySqlStream;

pub struct MySqlSession<S: AsyncRead + AsyncWrite + Send + Unpin> {
    stream: MySqlStream<S, ServerTlsStream<S>>,
    capabilities: Capabilities,
    challenge: [u8; 20],
    username: Option<String>,
    database: Option<String>,
    tls_config: PostQuantumPreferringServerConfig,
    server_handle: Arc<Mutex<WarpgateServerHandle>>,
    id: UserSessionId,
    services: Services,
    remote_address: SocketAddr,
    /// MySQL carries the password in the handshake, so the shared auth flow can
    /// only be handed it — never prompted for it a second time.
    handshake_password: Option<Secret<String>>,
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> DbAuthTransport for MySqlSession<S> {
    type Error = MySqlError;

    const PROTOCOL: Protocol = crate::common::PROTOCOL_NAME;
    const SUPPORTS_WEB_APPROVAL: bool = false;

    /// The password arrived in the handshake. There is no second prompt in the
    /// MySQL protocol, so a repeat request denies the login.
    async fn prompt_password(&mut self) -> Result<Option<Secret<String>>, MySqlError> {
        Ok(self.handshake_password.take())
    }

    async fn send_auth_ok(&mut self, _permit: AuthOkPermit) -> Result<(), MySqlError> {
        self.stream.push(
            &OkPacket {
                affected_rows: 0,
                last_insert_id: 0,
                status: Status::empty(),
                warnings: 0,
            },
            (),
        )?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn external_url(&mut self) -> Result<Url, MySqlError> {
        Ok(construct_external_url(None, &*self.services.config.lock().await, None).await?)
    }

    /// The MySQL connection phase has no packet for showing the user a link, so
    /// a policy requiring web approval can't be satisfied over MySQL.
    async fn send_web_approval_prompt(
        &mut self,
        _url: &Url,
        _identification_string: &str,
    ) -> Result<bool, MySqlError> {
        warn!("Web user approval is not supported over MySQL");
        Ok(false)
    }

    async fn send_denied(&mut self) -> Result<(), MySqlError> {
        self.send_access_denied().await
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> MySqlSession<S> {
    pub async fn new(
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        services: Services,
        stream: S,
        tls_config: PostQuantumPreferringServerConfig,
        remote_address: SocketAddr,
    ) -> Self {
        let id = server_handle.lock().await.user_session_id();
        Self {
            services,
            stream: MySqlStream::new(stream),
            // The target is only picked after this handshake is already on the
            // wire, so it can turn out to lack capabilities offered here.
            // [`ResponseRelay`] rewrites its responses into this framing.
            capabilities: Capabilities::PROTOCOL_41
                | Capabilities::PLUGIN_AUTH
                | Capabilities::FOUND_ROWS
                | Capabilities::LONG_FLAG
                | Capabilities::NO_SCHEMA
                | Capabilities::PLUGIN_AUTH_LENENC_DATA
                | Capabilities::CONNECT_WITH_DB
                | Capabilities::SESSION_TRACK
                | Capabilities::IGNORE_SPACE
                | Capabilities::INTERACTIVE
                | Capabilities::TRANSACTIONS
                | Capabilities::DEPRECATE_EOF
                | Capabilities::SECURE_CONNECTION
                | Capabilities::SSL,
            challenge: get_crypto_rng().random(),
            tls_config,
            username: None,
            database: None,
            server_handle,
            id,
            remote_address,
            handshake_password: None,
        }
    }

    pub fn make_logging_span(&self) -> tracing::Span {
        let client_ip = self.remote_address.ip().to_string();
        if let Some(ref username) = self.username {
            info_span!("MySQL", session=%self.id, session_username=%username, %client_ip)
        } else {
            info_span!("MySQL", session=%self.id, %client_ip)
        }
    }

    pub async fn run(mut self) -> Result<(), MySqlError> {
        let mut challenge_1 = BytesMut::from(&self.challenge[..]);
        let challenge_2 = challenge_1.split_off(8);
        let challenge_chain = challenge_1.freeze().chain(challenge_2.freeze());

        let advertised_version = {
            let config = self.services.config.lock().await;
            config.store.mysql.advertised_version.clone()
        };

        let handshake = Handshake {
            protocol_version: 10,
            server_version: advertised_version,
            connection_id: 1,
            auth_plugin_data: challenge_chain,
            server_capabilities: self.capabilities,
            server_default_collation: 45,
            status: Status::empty(),
            auth_plugin: Some(AuthPlugin::MySqlNativePassword),
        };
        self.stream.push(&handshake, ())?;
        self.stream.flush().await?;

        let resp = loop {
            let Some(payload) = self.stream.recv().await? else {
                return Err(MySqlError::Eof);
            };
            let resp = HandshakeResponse::decode_with(payload, &mut self.capabilities)
                .map_err(MySqlError::decode)?;

            // `resp` carries the raw username (possibly a ticket secret) and the
            // auth response (cleartext under mysql_clear_password), so only the
            // harmless fields are traced.
            trace!(database=?resp.database, auth_plugin=?resp.auth_plugin, "Handshake response");
            info!(capabilities=?self.capabilities, username=%redacted_selector(&resp.username), "User handshake");

            if self.capabilities.contains(Capabilities::SSL) {
                if self.stream.is_tls() {
                    break resp;
                }
                self.stream = self.stream.upgrade(self.tls_config.clone()).await?;
                continue;
            }
            self.send_error(1002, "Warpgate requires TLS - please enable it in your client: add `--ssl` on the CLI or add `?sslMode=PREFERRED` to your database URI").await?;
            return Err(MySqlError::TlsNotSupportedByClient);
        };

        if resp.auth_plugin == Some(AuthPlugin::MySqlClearPassword)
            && let Some(mut response) = resp.auth_response.clone()
        {
            let password = Secret::new(response.get_str_nul()?);
            return self.run_authorization(resp, password).await;
        }

        let req = AuthSwitchRequest {
            plugin: AuthPlugin::MySqlClearPassword,
            data: Bytes::new(),
        };
        self.stream.push(&req, ())?;

        // self.push(&RawBytes::<
        self.stream.flush().await?;

        let Some(response) = &self.stream.recv().await? else {
            return Err(MySqlError::Eof);
        };
        let password = Secret::new(response.clone().get_str_nul()?);
        self.run_authorization(resp, password).await
    }

    async fn send_error(&mut self, code: u16, message: &str) -> Result<(), MySqlError> {
        self.stream.push(
            &ErrPacket {
                error_code: code,
                error_message: message.to_owned(),
                sql_state: None,
            },
            (),
        )?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn send_access_denied(&mut self) -> Result<(), MySqlError> {
        self.send_error(1, "Warpgate access denied").await
    }

    pub async fn run_authorization(
        mut self,
        handshake: HandshakeResponse,
        password: Secret<String>,
    ) -> Result<(), MySqlError> {
        let selector: AuthSelector = handshake.username.deref().into();
        let remote_ip = self.remote_address.ip();
        let session_id = self.server_handle.lock().await.user_session_id();

        self.handshake_password = Some(password);

        let services = self.services.clone();
        let Some(approved) =
            run_db_authorization(&mut self, &services, session_id, selector, remote_ip).await?
        else {
            return Ok(());
        };

        self.run_authorized(handshake, approved).await
    }

    async fn run_authorized(
        mut self,
        handshake: HandshakeResponse,
        approved: ApprovedTarget,
    ) -> Result<(), MySqlError> {
        let Ok(approved) = approved.narrow::<TargetMySqlOptions>() else {
            warn!("Selected target is not a MySQL target");
            self.stream.push(
                &ErrPacket {
                    error_code: 1,
                    error_message: "Warpgate access denied".to_owned(),
                    sql_state: None,
                },
                (),
            )?;
            self.stream.flush().await?;
            return Ok(());
        };

        let admitted = self
            .server_handle
            .lock()
            .await
            .register_approved_target_session(approved)
            .await?;

        // The database account is the one Access Control authorized for the user (the only
        // one, or the one named after the target: `user#target#account`), decided now.
        let admitted =
            match warpgate_core::access_control::admit_account(&self.services.db, admitted).await {
                Ok((admitted, _)) => admitted,
                Err(error) => {
                    warn!(%error, "No account to sign in to the target with");
                    let message = match &error {
                        WarpgateError::InvalidRequest(message) => message.clone(),
                        _ => "Warpgate access denied".to_owned(),
                    };
                    self.send_error(1045, &message).await?;
                    return Ok(());
                }
            };

        self.run_authorized_inner(handshake, admitted).await
    }

    async fn run_authorized_inner(
        mut self,
        handshake: HandshakeResponse,
        admitted: AdmittedTarget<TargetMySqlOptions>,
    ) -> Result<(), MySqlError> {
        self.database = handshake.database.clone();
        self.username = Some(redacted_selector(&handshake.username).to_owned());
        if let Some(ref database) = handshake.database {
            info!("Selected database: {database}");
        }

        let mut client = match MySqlClient::connect(
            admitted,
            ConnectionOptions {
                collation: handshake.collation,
                database: handshake.database,
                max_packet_size: handshake.max_packet_size,
                capabilities: self.capabilities,
            },
            &*self.services.secret_backends,
            self.services
                .service_crypto_level(PostQuantumService::Aws)
                .await?,
        )
        .await
        {
            Err(error) => {
                error!(%error, "Target connection failed");
                self.send_error(1045, "Access denied").await?;
                Err(error)
            }
            x => x,
        }?;

        // The handshake's max_packet_size is forwarded to the target; the
        // proxy's own codecs must honor it too, in both directions, or a
        // >4 MiB row/statement/BLOB would abort the session.
        self.stream.set_max_packet_size(handshake.max_packet_size);
        client.stream.set_max_packet_size(handshake.max_packet_size);

        loop {
            self.stream.reset_sequence_id();
            client.stream.reset_sequence_id();
            let Some(payload) = self.stream.recv().await? else {
                break;
            };
            trace!(?payload, "server got packet");

            let com = payload.first();

            // COM_QUERY
            if com == Some(&0x03) {
                let query = Query::decode(payload)?;
                info!(query=%query.0, "SQL");

                client.stream.push(&query, ())?;
                client.stream.flush().await?;

                let relay = ResponseRelay::result_set(self.capabilities, client.capabilities);
                self.relay_response(&mut client, relay).await?;
            // COM_QUIT
            } else if com == Some(&0x01) {
                break;
            // COM_INIT_DB
            } else if com == Some(&0x02) {
                let mut buf = payload.clone();
                buf.advance(1);
                let db = buf.get_str(buf.len())?;
                self.database = Some(db.clone());
                info!("Selected database: {db}");
                client.stream.push(&&payload[..], ())?;
                client.stream.flush().await?;
                let relay = ResponseRelay::single(self.capabilities, client.capabilities);
                self.relay_response(&mut client, relay).await?;
            // COM_FIELD_LIST, COM_PING, COM_RESET_CONNECTION
            } else if com == Some(&0x04) || com == Some(&0x0e) || com == Some(&0x1f) {
                client.stream.push(&&payload[..], ())?;
                client.stream.flush().await?;
                let relay = ResponseRelay::single(self.capabilities, client.capabilities);
                self.relay_response(&mut client, relay).await?;
            } else if let Some(com) = com {
                warn!("Unknown packet type {com}");
                self.send_error(1047, "Not implemented").await?;
            } else {
                break;
            }
        }

        Ok(())
    }

    /// Forwards one target response to the client, packet by packet, until the
    /// relay says it's complete.
    async fn relay_response(
        &mut self,
        client: &mut MySqlClient,
        mut relay: ResponseRelay,
    ) -> Result<(), MySqlError> {
        loop {
            let Some(response) = client.stream.recv().await? else {
                return Err(MySqlError::Eof);
            };
            trace!(?response, "client got packet");

            let (relayed, complete) = relay.next(&response)?;
            match relayed {
                Relayed::Verbatim => self.stream.push(&&response[..], ())?,
                Relayed::Rewritten(ref packet) => self.stream.push(&&packet[..], ())?,
                Relayed::Dropped => (),
            }
            self.stream.flush().await?;

            if complete {
                break;
            }
        }
        Ok(())
    }
}

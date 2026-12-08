use std::sync::Arc;

use bytes::Bytes;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, PublicKey};
use sha1::Sha1;
use tokio::net::TcpStream;
use tracing::{debug, info};
use warpgate_common::helpers::rng::get_crypto_rng;
use warpgate_common::{SecretResolver, TargetMySqlOptions, WarpgateError};
use warpgate_core::{AdmittedTarget, DATABASE_TARGET_CONNECT_TIMEOUT};
use warpgate_database_protocols::io::Decode;
use warpgate_database_protocols::mysql::protocol::Capabilities;
use warpgate_database_protocols::mysql::protocol::auth::AuthPlugin;
use warpgate_database_protocols::mysql::protocol::connect::{
    AuthSwitchRequest, AuthSwitchResponse, Handshake, HandshakeResponse, SslRequest,
};
use warpgate_database_protocols::mysql::protocol::response::ErrPacket;
use warpgate_tls::{ClientTlsStream, TlsCryptoLevel, TlsMode, configure_tls_connector};

use crate::common::{compute_auth_challenge_response, compute_sha2_auth_challenge_response};
use crate::error::MySqlError;
use crate::stream::MySqlStream;

pub struct MySqlClient {
    pub stream: MySqlStream<TcpStream, ClientTlsStream<TcpStream>>,
    /// Negotiated with the target. A subset of what the client negotiated with
    /// us, except for `SSL`, which is settled per target connection and says
    /// nothing about the client's.
    pub capabilities: Capabilities,
}

pub struct ConnectionOptions {
    pub collation: u8,
    pub database: Option<String>,
    pub max_packet_size: u32,
    pub capabilities: Capabilities,
}

impl MySqlClient {
    pub async fn connect(
        approved: AdmittedTarget<TargetMySqlOptions>,
        options: ConnectionOptions,
        secrets: &dyn SecretResolver,
        aws_crypto_level: TlsCryptoLevel,
    ) -> Result<Self, MySqlError> {
        tokio::time::timeout(
            DATABASE_TARGET_CONNECT_TIMEOUT,
            Self::connect_unbounded(approved, options, secrets, aws_crypto_level),
        )
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }

    async fn connect_unbounded(
        approved: AdmittedTarget<TargetMySqlOptions>,
        mut options: ConnectionOptions,
        secrets: &dyn SecretResolver,
        aws_crypto_level: TlsCryptoLevel,
    ) -> Result<Self, MySqlError> {
        let target = approved.specific_target().options().clone();
        let stream = TcpStream::connect((target.host.clone(), target.port)).await?;
        stream.set_nodelay(true)?;

        let mut stream = MySqlStream::new(stream);

        options.capabilities.remove(Capabilities::SSL);
        if target.tls.mode != TlsMode::Disabled {
            options.capabilities |= Capabilities::SSL;
        }

        let Some(payload) = stream.recv().await? else {
            return Err(MySqlError::Eof);
        };
        let handshake = Handshake::decode(payload)?;

        options.capabilities &= handshake.server_capabilities;
        if target.tls.mode == TlsMode::Required && !options.capabilities.contains(Capabilities::SSL)
        {
            return Err(MySqlError::TlsNotSupported);
        }

        info!(capabilities=?options.capabilities, "Target handshake");

        if options.capabilities.contains(Capabilities::SSL) && target.tls.mode != TlsMode::Disabled
        {
            let accept_invalid_certs = !target.tls.verify;
            let accept_invalid_hostname = false; // ca + hostname verification
            let client_config = Arc::new(configure_tls_connector(
                accept_invalid_certs,
                accept_invalid_hostname,
                None,
                target.tls.crypto_level,
            )?);
            let req = SslRequest {
                collation: options.collation,
                max_packet_size: options.max_packet_size,
            };
            stream.push(&req, options.capabilities)?;
            stream.flush().await?;
            stream = stream
                .upgrade((
                    target
                        .host
                        .clone()
                        .try_into()
                        .map_err(|_| MySqlError::InvalidDomainName)?,
                    client_config,
                ))
                .await?;
            info!("Target connection upgraded to TLS");
        }

        // An IAM role yields a short-lived token in place of a stored password
        let effective_password = match &target.auth {
            warpgate_common::DatabaseTargetAuth::Password(auth) => auth
                .password
                .resolve(secrets)
                .await?
                .expose_secret()
                .clone(),
            warpgate_common::DatabaseTargetAuth::IamRole(_) => {
                warpgate_aws::generate_rds_auth_token(
                    &target.host,
                    target.port,
                    &target.username,
                    aws_crypto_level,
                )
                .await
                .map_err(|e| WarpgateError::Aws(e.into()))?
            }
        };

        // Servers without PLUGIN_AUTH are pre-plugin and expect mysql_native_password
        let mut auth_plugin = handshake
            .auth_plugin
            .unwrap_or(AuthPlugin::MySqlNativePassword);
        let mut nonce = [
            &handshake.auth_plugin_data.first_ref()[..],
            &handshake.auth_plugin_data.last_ref()[..],
        ]
        .concat();

        // The handshake response only carries a database name under
        // CONNECT_WITH_DB; against a target without it the selection has to be
        // repeated as a COM_INIT_DB once authenticated, or the session would
        // start with no schema and fail every unqualified query.
        let deferred_database = options
            .database
            .clone()
            .filter(|_| !options.capabilities.contains(Capabilities::CONNECT_WITH_DB));

        let response = HandshakeResponse {
            auth_plugin: Some(auth_plugin),
            auth_response: Some(Bytes::from(auth_response(
                auth_plugin,
                &nonce,
                &effective_password,
                stream.is_tls(),
            )?)),
            collation: options.collation,
            database: options.database,
            max_packet_size: options.max_packet_size,
            username: target.username.clone(),
        };

        stream.push(&response, options.capabilities)?;
        stream.flush().await?;

        loop {
            let Some(payload) = stream.recv().await? else {
                return Err(MySqlError::Eof);
            };
            match payload.first() {
                Some(&0) => {
                    debug!("Authorized");
                    break;
                }
                Some(&0xff) => {
                    let error = ErrPacket::decode_with(payload, options.capabilities)?;
                    return Err(MySqlError::ProtocolError(format!(
                        "handshake failed: {error:?}"
                    )));
                }
                Some(&0xfe) => {
                    let req = AuthSwitchRequest::decode(payload)?;
                    auth_plugin = req.plugin;
                    nonce = req.data.to_vec();
                    let response =
                        auth_response(auth_plugin, &nonce, &effective_password, stream.is_tls())?;
                    stream.push(&AuthSwitchResponse(response), options.capabilities)?;
                    stream.flush().await?;
                }
                Some(&1) if auth_plugin == AuthPlugin::CachingSha2Password => {
                    match payload.get(1) {
                        // Fast auth succeeded; an OK packet follows
                        Some(&3) => (),
                        // Server requests full authentication
                        Some(&4) => {
                            let response = caching_sha2_full_auth(
                                &mut stream,
                                &nonce,
                                &effective_password,
                                target.tls.mode,
                            )
                            .await?;
                            stream.push(&&response[..], ())?;
                            stream.flush().await?;
                        }
                        other => {
                            return Err(MySqlError::ProtocolError(format!(
                                "unknown caching_sha2_password status {other:?}"
                            )));
                        }
                    }
                }
                other => {
                    return Err(MySqlError::ProtocolError(format!(
                        "unknown response type {other:?}"
                    )));
                }
            }
        }

        stream.reset_sequence_id();

        if let Some(database) = deferred_database {
            let mut packet = vec![0x02]; // COM_INIT_DB
            packet.extend_from_slice(database.as_bytes());
            stream.push(&&packet[..], ())?;
            stream.flush().await?;

            let Some(payload) = stream.recv().await? else {
                return Err(MySqlError::Eof);
            };
            if payload.first() == Some(&0xff) {
                let error = ErrPacket::decode_with(payload, options.capabilities)?;
                return Err(MySqlError::ProtocolError(format!(
                    "could not select database {database:?}: {error:?}"
                )));
            }
        }

        Ok(Self {
            stream,
            capabilities: options.capabilities,
        })
    }
}

fn password_nul(password: &str) -> Vec<u8> {
    let mut bytes = password.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

fn auth_response(
    plugin: AuthPlugin,
    nonce: &[u8],
    password: &str,
    is_tls: bool,
) -> Result<Vec<u8>, MySqlError> {
    match plugin {
        AuthPlugin::MySqlNativePassword => {
            let nonce: [u8; 20] = nonce.try_into().map_err(|_| {
                MySqlError::ProtocolError(format!("invalid auth challenge length {}", nonce.len()))
            })?;
            Ok(compute_auth_challenge_response(nonce, password).to_vec())
        }
        AuthPlugin::CachingSha2Password => {
            Ok(compute_sha2_auth_challenge_response(nonce, password).to_vec())
        }
        // These plugins expect the password in cleartext, which is only
        // acceptable over an encrypted connection
        AuthPlugin::MySqlClearPassword | AuthPlugin::Sha256Password if is_tls => {
            Ok(password_nul(password))
        }
        AuthPlugin::MySqlClearPassword | AuthPlugin::Sha256Password => {
            Err(MySqlError::ProtocolError(format!(
                "target requests {} authentication, which is only supported over a TLS target connection",
                plugin.name()
            )))
        }
    }
}

/// cleartext over TLS, otherwise
/// RSA with a public key requested from the server
/// https://dev.mysql.com/doc/dev/mysql-server/latest/page_caching_sha2_authentication_exchanges.html
async fn caching_sha2_full_auth(
    stream: &mut MySqlStream<TcpStream, ClientTlsStream<TcpStream>>,
    nonce: &[u8],
    password: &str,
    tls_mode: TlsMode,
) -> Result<Vec<u8>, MySqlError> {
    if stream.is_tls() {
        return Ok(password_nul(password));
    }
    if tls_mode != TlsMode::Disabled {
        return Err(MySqlError::ProtocolError(
            "target requests caching_sha2_password full authentication over a plaintext connection"
                .to_owned(),
        ));
    }

    stream.push(&&[2_u8][..], ())?;
    stream.flush().await?;
    let Some(payload) = stream.recv().await? else {
        return Err(MySqlError::Eof);
    };
    let pem = payload
        .get(1..)
        .filter(|_| payload.first() == Some(&1))
        .ok_or_else(|| {
            MySqlError::ProtocolError("expected an RSA public key response".to_owned())
        })?;
    let key = PublicKey::from_public_key_pem(std::str::from_utf8(pem)?)?;

    let mut masked_password = password_nul(password);
    masked_password
        .iter_mut()
        .zip(nonce.iter().cycle())
        .for_each(|(byte, nonce_byte)| *byte ^= *nonce_byte);

    Ok(key.encrypt(&mut get_crypto_rng(), Oaep::<Sha1>::new(), &masked_password)?)
}

use std::sync::Arc;

use bytes::Bytes;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, PublicKey};
use sha1::Sha1;
use tokio::net::TcpStream;
use tracing::{debug, info};
use warpgate_common::helpers::rng::get_crypto_rng;
use warpgate_common::{SecretResolver, TargetMySqlOptions, WarpgateError};
use warpgate_core::AdmittedTarget;
use warpgate_database_protocols::io::Decode;
use warpgate_database_protocols::mysql::protocol::Capabilities;
use warpgate_database_protocols::mysql::protocol::auth::AuthPlugin;
use warpgate_database_protocols::mysql::protocol::connect::{
    AuthSwitchRequest, AuthSwitchResponse, Handshake, HandshakeResponse, SslRequest,
};
use warpgate_database_protocols::mysql::protocol::response::ErrPacket;
use warpgate_tls::{ClientTlsStream, TlsMode, configure_tls_connector};

use crate::common::{compute_auth_challenge_response, compute_sha2_auth_challenge_response};
use crate::error::MySqlError;
use crate::stream::MySqlStream;

pub struct MySqlClient {
    pub stream: MySqlStream<TcpStream, ClientTlsStream<TcpStream>>,
    /// Negotiated with the target. A subset of what the client negotiated with
    /// us, except for `MYSQL` and `SSL`, which are settled per target connection.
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
        mut options: ConnectionOptions,
        secrets: &dyn SecretResolver,
    ) -> Result<Self, MySqlError> {
        let target = approved.specific_target().options().clone();
        let stream = TcpStream::connect((target.host.clone(), target.port)).await?;
        stream.set_nodelay(true)?;

        let mut stream = MySqlStream::new(stream);

        let Some(payload) = stream.recv().await? else {
            return Err(MySqlError::Eof);
        };
        let handshake = Handshake::decode(payload)?;

        options.capabilities = negotiate_target_capabilities(
            options.capabilities,
            handshake.server_capabilities,
            target.tls.mode,
        );
        if target.tls.mode == TlsMode::Required && !options.capabilities.contains(Capabilities::SSL)
        {
            return Err(MySqlError::TlsNotSupported);
        }

        info!(capabilities=?options.capabilities, "Target handshake");

        if options.capabilities.contains(Capabilities::SSL) && target.tls.mode != TlsMode::Disabled
        {
            let accept_invalid_certs = !target.tls.verify;
            let accept_invalid_hostname = false; // ca + hostname verification
            let client_config = Arc::new(
                configure_tls_connector(accept_invalid_certs, accept_invalid_hostname, None)
                    .await?,
            );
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
                warpgate_aws::generate_rds_auth_token(&target.host, target.port, &target.username)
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

fn negotiate_target_capabilities(
    mut requested: Capabilities,
    server: Capabilities,
    tls_mode: TlsMode,
) -> Capabilities {
    requested.set(Capabilities::SSL, tls_mode != TlsMode::Disabled);
    // Bit 0 is CLIENT_LONG_PASSWORD, which MySQL clients always send and MySQL 8
    // requires to avoid error 1251. MariaDB clears it in its server capabilities,
    // so the intersection drops it again there.
    requested.insert(Capabilities::MYSQL);
    requested & server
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use warpgate_database_protocols::io::Encode;

    use super::*;

    const HANDSHAKE_MYSQL_8_0_18: &[u8] = b"\n8.0.18\x00\x19\x00\x00\x00\x114aB0c\x06g\x00\xff\xff\xff\x02\x00\xff\xc7\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00tL\x03s\x0f[4\rl4. \x00caching_sha2_password\x00";
    const HANDSHAKE_MARIA_DB_10_4_7: &[u8] = b"\n5.5.5-10.4.7-MariaDB-1:10.4.7+maria~bionic\x00\x0b\x00\x00\x00t6L\\j\"dS\x00\xfe\xf7\x08\x02\x00\xff\x81\x15\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00U14Oph9\"<H5n\x00mysql_native_password\x00";

    fn session_capabilities() -> Capabilities {
        Capabilities::LONG_FLAG
            | Capabilities::PROTOCOL_41
            | Capabilities::INTERACTIVE
            | Capabilities::TRANSACTIONS
            | Capabilities::SECURE_CONNECTION
            | Capabilities::PLUGIN_AUTH
            | Capabilities::PLUGIN_AUTH_LENENC_DATA
            | Capabilities::SESSION_TRACK
            | Capabilities::DEPRECATE_EOF
    }

    #[test]
    fn mysql_target_handshake_response_includes_long_password() {
        let handshake = Handshake::decode(HANDSHAKE_MYSQL_8_0_18.into()).unwrap();
        let capabilities = negotiate_target_capabilities(
            session_capabilities(),
            handshake.server_capabilities,
            TlsMode::Disabled,
        );
        assert!(capabilities.contains(
            Capabilities::MYSQL | Capabilities::PLUGIN_AUTH | Capabilities::SECURE_CONNECTION
        ));
        assert!(!capabilities.contains(Capabilities::SSL));

        let response = HandshakeResponse {
            auth_plugin: Some(AuthPlugin::CachingSha2Password),
            auth_response: Some(Bytes::from_static(&[0; 32])),
            collation: handshake.server_default_collation,
            database: None,
            max_packet_size: 1024,
            username: "test".to_owned(),
        };
        let mut encoded = Vec::new();
        response.encode_with(&mut encoded, capabilities);
        let wire_capabilities = u32::from_le_bytes(encoded[..4].try_into().unwrap());
        assert_ne!(wire_capabilities & 1, 0);
        assert!(encoded.ends_with(b"caching_sha2_password\0"));
    }

    #[test]
    fn mariadb_target_drops_mysql_capability() {
        let handshake = Handshake::decode(HANDSHAKE_MARIA_DB_10_4_7.into()).unwrap();
        let capabilities = negotiate_target_capabilities(
            session_capabilities(),
            handshake.server_capabilities,
            TlsMode::Disabled,
        );
        assert!(!capabilities.contains(Capabilities::MYSQL));
    }
}

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::Write;
use std::sync::Arc;

use pgwire::messages::cancel::CancelRequest;
use pgwire::messages::startup::SecretKey;
use pgwire::messages::{DecodeContext, PgWireBackendMessage, ProtocolVersion};
use rsasl::config::SASLConfig;
use rsasl::prelude::{Mechname, SASLClient};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};
use warpgate_common::{SecretResolver, TargetPostgresOptions, WarpgateError};
use warpgate_core::{AdmittedTarget, DATABASE_TARGET_CONNECT_TIMEOUT};
use warpgate_tls::{ClientTlsStream, TlsMode, configure_tls_connector};

use crate::error::PostgresError;
use crate::stream::{PgWireGenericBackendMessage, PostgresEncode, PostgresStream};

pub struct PostgresClient {
    pub stream: PostgresStream<TcpStream, ClientTlsStream<TcpStream>>,
    decode_context: DecodeContext,
}

pub struct ConnectionOptions {
    pub protocol_version: ProtocolVersion,
    pub parameters: BTreeMap<String, String>,
}

impl Default for ConnectionOptions {
    fn default() -> Self {
        Self {
            protocol_version: ProtocolVersion::PROTOCOL3_2,
            parameters: BTreeMap::new(),
        }
    }
}

struct SaslBufferWriter<'a>(&'a mut Option<Vec<u8>>);

impl Write for SaslBufferWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(data) = self.0.as_mut() {
            data.extend_from_slice(buf);
        } else {
            *self.0 = Some(buf.to_vec());
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl PostgresClient {
    pub async fn connect(
        admitted: AdmittedTarget<TargetPostgresOptions>,
        options: ConnectionOptions,
        secrets: &dyn SecretResolver,
    ) -> Result<Self, PostgresError> {
        tokio::time::timeout(
            DATABASE_TARGET_CONNECT_TIMEOUT,
            Self::connect_unbounded(admitted, options, secrets),
        )
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }

    /// Opens a TCP connection to the target and negotiates TLS according to
    /// the target's TLS mode, without sending a startup message.
    async fn open_stream(
        target: &TargetPostgresOptions,
        ctx: &DecodeContext,
    ) -> Result<PostgresStream<TcpStream, ClientTlsStream<TcpStream>>, PostgresError> {
        let stream = TcpStream::connect((target.host.clone(), target.port)).await?;
        stream.set_nodelay(true)?;

        let mut stream = PostgresStream::new(stream);

        if target.tls.mode != TlsMode::Disabled {
            stream.push(pgwire::messages::startup::SslRequest::new())?;
            stream.flush().await?;

            let Some(response) = stream
                .recv::<pgwire::messages::response::SslResponse>(ctx)
                .await?
            else {
                return Err(PostgresError::Eof);
            };

            match target.tls.mode {
                TlsMode::Disabled => unreachable!(),
                TlsMode::Required => {
                    if response == pgwire::messages::response::SslResponse::Refuse {
                        return Err(PostgresError::TlsNotSupported);
                    }
                }
                TlsMode::Preferred => {
                    if response == pgwire::messages::response::SslResponse::Refuse {
                        warn!("TLS not supported by target");
                    }
                }
            }

            if response == pgwire::messages::response::SslResponse::Accept {
                let accept_invalid_certs = !target.tls.verify;
                let accept_invalid_hostname = false; // ca + hostname verification
                let client_config = Arc::new(
                    configure_tls_connector(accept_invalid_certs, accept_invalid_hostname, None)
                        .await?,
                );

                stream = stream
                    .upgrade((
                        target
                            .host
                            .clone()
                            .try_into()
                            .map_err(|_| PostgresError::InvalidDomainName)?,
                        client_config,
                    ))
                    .await?;
                info!("Target connection upgraded to TLS");
            }
        }

        Ok(stream)
    }

    async fn connect_unbounded(
        admitted: AdmittedTarget<TargetPostgresOptions>,
        options: ConnectionOptions,
        secrets: &dyn SecretResolver,
    ) -> Result<Self, PostgresError> {
        let target = admitted.specific_target().options().clone();
        let mut ctx = DecodeContext::new(options.protocol_version);
        let mut stream = Self::open_stream(&target, &ctx).await?;

        let mut startup = pgwire::messages::startup::Startup::new();
        startup.parameters = options.parameters.clone();
        startup
            .parameters
            .insert("user".to_owned(), target.username.clone());
        startup.protocol_number_major = options.protocol_version.version_number().0;
        startup.protocol_number_minor = options.protocol_version.version_number().1;

        stream.push(startup)?;
        stream.flush().await?;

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

        loop {
            let Some(payload) = stream.recv::<PgWireGenericBackendMessage>(&ctx).await? else {
                return Err(PostgresError::Eof);
            };

            match payload.0 {
                PgWireBackendMessage::NegotiateProtocolVersion(neg) => {
                    debug!("Server requested protocol version: {neg:?}");
                    ctx.protocol_version = ProtocolVersion::from_version_number(
                        (neg.newest_minor_protocol >> 16) as u16,
                        neg.newest_minor_protocol as u16,
                    )
                    .ok_or(PostgresError::InvalidVersionDowngradeRequested(neg))?;
                }
                PgWireBackendMessage::ErrorResponse(err) => {
                    return Err(PostgresError::from(err));
                }
                PgWireBackendMessage::Authentication(auth) => match auth {
                    pgwire::messages::startup::Authentication::Ok => {
                        info!("Authenticated at target");
                        break;
                    }
                    pgwire::messages::startup::Authentication::CleartextPassword
                    | pgwire::messages::startup::Authentication::MD5Password(_)
                        if !stream.is_tls() && target.tls.mode != TlsMode::Disabled =>
                    {
                        return Err(PostgresError::PasswordAuthWithoutTls);
                    }
                    pgwire::messages::startup::Authentication::CleartextPassword => {
                        let password_message =
                            pgwire::messages::startup::Password::new(effective_password.clone());
                        stream.push(password_message)?;
                        stream.flush().await?;
                    }
                    pgwire::messages::startup::Authentication::MD5Password(scramble) => {
                        let hashed = pgwire::api::auth::md5pass::hash_md5_password(
                            &target.username,
                            &effective_password,
                            &scramble,
                        );
                        let password_message = pgwire::messages::startup::Password::new(hashed);
                        stream.push(password_message)?;
                        stream.flush().await?;
                    }
                    pgwire::messages::startup::Authentication::SASL(mechanisms) => {
                        Self::run_sasl_auth(
                            &mut stream,
                            mechanisms,
                            &target.username,
                            &effective_password,
                            &ctx,
                        )
                        .await?;
                    }
                    x => {
                        return Err(PostgresError::ProtocolError(format!(
                            "Unsupported authentication method: {x:?}"
                        )));
                    }
                },
                _ => {
                    return Err(PostgresError::ProtocolError(
                        "Expected authentication".to_owned(),
                    ));
                }
            }
        }

        Ok(Self {
            stream,
            decode_context: ctx,
        })
    }

    async fn run_sasl_auth(
        stream: &mut PostgresStream<TcpStream, ClientTlsStream<TcpStream>>,
        mechanisms: Vec<String>,
        username: &str,
        password: &str,
        decode_context: &DecodeContext,
    ) -> Result<(), PostgresError> {
        let cfg = SASLConfig::with_credentials(None, username.into(), password.into())?;
        let sasl = SASLClient::new(cfg);
        let mut session = sasl.start_suggested(
            &mechanisms
                .iter()
                .map(|x| Mechname::parse(x.as_bytes()))
                .filter_map(Result::ok)
                .collect::<Vec<_>>(),
        )?;

        let mut data: Option<Vec<u8>> = None;
        if !session.are_we_first() {
            return Err(PostgresError::ProtocolError(
                "SASL mechanism expects server to send data first".to_owned(),
            ));
        }

        let mut is_first_response = true;
        while {
            let mut data_to_send = None;

            let state = {
                let mut writer = SaslBufferWriter(&mut data_to_send);
                session.step(data.as_deref(), &mut writer)?
            };

            if let Some(data) = data_to_send {
                if is_first_response {
                    let selected_mechanism = session.get_mechname();
                    debug!("Selected SASL mechanism: {selected_mechanism:?}");
                    stream.push(pgwire::messages::startup::SASLInitialResponse::new(
                        selected_mechanism.to_string(),
                        Some(data.into()),
                    ))?;
                    is_first_response = false;
                } else {
                    stream.push(pgwire::messages::startup::SASLResponse::new(data.into()))?;
                }
                stream.flush().await?;
            }

            state.is_running()
        } {
            let Some(payload) = stream
                .recv::<PgWireGenericBackendMessage>(decode_context)
                .await?
            else {
                return Err(PostgresError::Eof);
            };

            match payload.0 {
                PgWireBackendMessage::ErrorResponse(response) => return Err(response.into()),
                PgWireBackendMessage::Authentication(
                    pgwire::messages::startup::Authentication::SASLContinue(msg)
                    | pgwire::messages::startup::Authentication::SASLFinal(msg),
                ) => {
                    data = Some(msg.to_vec());
                }
                payload => {
                    return Err(PostgresError::ProtocolError(format!(
                        "Unexpected message: {payload:?}",
                    )));
                }
            }
        }

        Ok(())
    }

    /// Sends a CancelRequest for a backend of the target on a new connection.
    /// The server answers by closing the connection, so nothing is read back.
    pub async fn send_cancel_request(
        target: &TargetPostgresOptions,
        pid: i32,
        secret_key: SecretKey,
    ) -> Result<(), PostgresError> {
        let ctx = DecodeContext::new(ProtocolVersion::PROTOCOL3_2);
        let mut stream = tokio::time::timeout(
            DATABASE_TARGET_CONNECT_TIMEOUT,
            Self::open_stream(target, &ctx),
        )
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        stream.push(CancelRequest::new(pid, secret_key))?;
        stream.flush().await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Option<PgWireGenericBackendMessage>, PostgresError> {
        self.stream
            .recv::<PgWireGenericBackendMessage>(&self.decode_context)
            .await
            .map_err(Into::into)
    }

    pub async fn send<M: PostgresEncode + Debug>(
        &mut self,
        message: M,
    ) -> Result<(), PostgresError> {
        self.stream.push(message)?;
        self.stream.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PLAIN would hand the target the password itself, on whatever
    /// transport the target negotiated.
    #[test]
    fn sasl_never_selects_a_password_revealing_mechanism() {
        let client = || {
            SASLClient::new(
                SASLConfig::with_credentials(None, "user".into(), "password".into()).unwrap(),
            )
        };
        assert!(
            client()
                .start_suggested(&[Mechname::parse(b"PLAIN").unwrap()])
                .is_err()
        );
        let session = client()
            .start_suggested(&[
                Mechname::parse(b"PLAIN").unwrap(),
                Mechname::parse(b"SCRAM-SHA-256").unwrap(),
            ])
            .unwrap();
        assert_eq!(session.get_mechname().as_str(), "SCRAM-SHA-256");
    }
}

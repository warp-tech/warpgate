use std::sync::Arc;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use redis_protocol::codec::Resp3;
use redis_protocol::resp3::types::{BytesFrame, RespVersion};
use tokio::net::TcpStream;
use tokio_util::codec::Framed;
use tracing::{info, warn};
use warpgate_common::{
    RedisIamAuthService, RedisTargetAuth, SecretResolver, TargetRedisOptions, WarpgateError,
};
use warpgate_tls::{ClientTlsStream, MaybeTlsStream, TlsMode};

use crate::error::RedisError;

pub struct RedisClient {
    framed: Framed<MaybeTlsStream<TcpStream, ClientTlsStream<TcpStream>>, Resp3>,
    /// The target's own reply to the `HELLO` Warpgate sent on the client's
    /// behalf, to be forwarded as the client's authentication reply.
    hello_reply: Option<BytesFrame>,
}

impl RedisClient {
    /// Connects and authenticates to the target. When the client logged in
    /// with `HELLO <version> AUTH ...`, `hello_version` (and `setname`) are
    /// replayed to the target after `AUTH`, so the target speaks the protocol
    /// version the client negotiated and its real `HELLO` reply (with `id`,
    /// `version`, ...) can be forwarded to the client.
    pub async fn connect(
        target: &TargetRedisOptions,
        secrets: &dyn SecretResolver,
        hello_version: Option<RespVersion>,
        setname: Option<&str>,
    ) -> Result<Self, RedisError> {
        let tcp = TcpStream::connect((target.host.clone(), target.port)).await?;
        tcp.set_nodelay(true)?;

        let mut stream = MaybeTlsStream::<TcpStream, ClientTlsStream<TcpStream>>::new(tcp);

        if target.tls.mode != TlsMode::Disabled {
            let client_config = Arc::new(target.tls.client_config()?);
            let domain = target
                .host
                .clone()
                .try_into()
                .map_err(|_| RedisError::InvalidDomainName)?;
            stream = stream
                .upgrade((domain, client_config), Bytes::new())
                .await?;
            info!("Target connection established over TLS");
        }

        let mut framed = Framed::new(stream, Resp3::default());

        if let Some(auth) = &target.auth {
            let password = match auth {
                RedisTargetAuth::Password(auth) => auth
                    .password
                    .resolve(secrets)
                    .await?
                    .expose_secret()
                    .clone(),
                RedisTargetAuth::IamRole(role) => {
                    let cluster_id = target
                        .iam_cluster_id
                        .clone()
                        .unwrap_or_else(|| target.host.clone());
                    let region = target.iam_region.clone().ok_or_else(|| {
                        RedisError::ProtocolError(
                            "iam_region is required for IAM role authentication".into(),
                        )
                    })?;
                    let username = target.username.clone().unwrap_or_default();
                    let service = match role.service {
                        RedisIamAuthService::ElastiCache => {
                            warpgate_aws::RedisIamService::ElastiCache
                        }
                        RedisIamAuthService::MemoryDb => warpgate_aws::RedisIamService::MemoryDb,
                    };
                    warpgate_aws::generate_redis_iam_auth_token(
                        service,
                        &region,
                        &cluster_id,
                        &username,
                    )
                    .await
                    .map_err(|e| WarpgateError::Aws(e.into()))?
                }
            };

            let mut auth_args = vec![command_arg("AUTH")];
            if let Some(username) = &target.username {
                auth_args.push(command_arg(username));
            }
            auth_args.push(command_arg(&password));

            framed
                .send(BytesFrame::Array {
                    data: auth_args,
                    attributes: None,
                })
                .await?;
            expect_ok(&mut framed, "AUTH").await?;
        }

        let hello_reply = match hello_version {
            Some(version) => send_hello(&mut framed, version, setname).await?,
            None => None,
        };

        if let Some(db) = target.database {
            framed
                .send(BytesFrame::Array {
                    data: vec![command_arg("SELECT"), command_arg(&db.to_string())],
                    attributes: None,
                })
                .await?;
            expect_ok(&mut framed, "SELECT").await?;
        }

        Ok(Self {
            framed,
            hello_reply,
        })
    }

    /// The target's reply to `HELLO`, if one was sent and the target supports
    /// it. `None` means the caller has to answer the client itself.
    pub fn take_hello_reply(&mut self) -> Option<BytesFrame> {
        self.hello_reply.take()
    }

    pub async fn send(&mut self, frame: BytesFrame) -> Result<(), RedisError> {
        self.framed.send(frame).await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Option<BytesFrame>, RedisError> {
        match self.framed.next().await {
            Some(Ok(frame)) => Ok(Some(frame)),
            Some(Err(error)) => Err(error.into()),
            None => Ok(None),
        }
    }
}

async fn expect_ok(
    framed: &mut Framed<MaybeTlsStream<TcpStream, ClientTlsStream<TcpStream>>, Resp3>,
    command: &str,
) -> Result<(), RedisError> {
    match framed.next().await {
        Some(Ok(BytesFrame::SimpleString { .. })) => Ok(()),
        Some(Ok(BytesFrame::SimpleError { data, .. })) => {
            Err(RedisError::RemoteError(data.to_string()))
        }
        Some(Ok(other)) => Err(RedisError::ProtocolError(format!(
            "Unexpected reply to {command}: {other:?}"
        ))),
        Some(Err(error)) => Err(error.into()),
        None => Err(RedisError::Eof),
    }
}

async fn send_hello(
    framed: &mut Framed<MaybeTlsStream<TcpStream, ClientTlsStream<TcpStream>>, Resp3>,
    version: RespVersion,
    setname: Option<&str>,
) -> Result<Option<BytesFrame>, RedisError> {
    let mut args = vec![
        command_arg("HELLO"),
        command_arg(match version {
            RespVersion::RESP2 => "2",
            RespVersion::RESP3 => "3",
        }),
    ];
    if let Some(name) = setname {
        args.push(command_arg("SETNAME"));
        args.push(command_arg(name));
    }
    framed
        .send(BytesFrame::Array {
            data: args,
            attributes: None,
        })
        .await?;

    match framed.next().await {
        Some(Ok(reply @ (BytesFrame::Map { .. } | BytesFrame::Array { .. }))) => Ok(Some(reply)),
        // A target older than Redis 6 has no HELLO and can only speak RESP2:
        // the client still gets a synthetic RESP2 HELLO reply. RESP3 can't be
        // faked on top of it, so that case is an error.
        Some(Ok(BytesFrame::SimpleError { data, .. })) if version == RespVersion::RESP2 => {
            warn!(error = %data, "Target rejected HELLO 2, answering the client without it");
            Ok(None)
        }
        Some(Ok(BytesFrame::SimpleError { data, .. })) => {
            Err(RedisError::RemoteError(data.to_string()))
        }
        Some(Ok(other)) => Err(RedisError::ProtocolError(format!(
            "Unexpected reply to HELLO: {other:?}"
        ))),
        Some(Err(error)) => Err(error.into()),
        None => Err(RedisError::Eof),
    }
}

fn command_arg(s: &str) -> BytesFrame {
    BytesFrame::BlobString {
        data: Bytes::copy_from_slice(s.as_bytes()),
        attributes: None,
    }
}

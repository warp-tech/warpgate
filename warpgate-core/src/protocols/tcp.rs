use std::io;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;
use warpgate_common::TargetTcpOptions;
use warpgate_common::helpers::net::enable_tcp_keepalive;

pub const TCP_TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn connect_tcp_target(options: &TargetTcpOptions) -> io::Result<TcpStream> {
    let address = (options.host.as_str(), options.port);
    let stream = timeout(TCP_TARGET_CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    stream.set_nodelay(true)?;
    enable_tcp_keepalive(&stream)?;
    Ok(stream)
}

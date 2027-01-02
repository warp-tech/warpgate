use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use futures::{Stream, StreamExt};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::time::{Instant, timeout};
use tracing::{debug, error, info, warn};

use super::proxy_protocol::remote_address;
use crate::WarpgateError;

/// A connection that sends nothing for this long after accept() or PROXY header
/// is assumed to be a port knock / LB test
const KNOCK_TIMEOUT: Duration = Duration::from_millis(1000);

/// Which side of a protocol sends the first bytes
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpeaksFirst {
    /// The client sends without waiting for the server
    Client,
    /// The client waits for the server's greeting. To the listener it looks
    /// like a port knock that is still open. The handler tells them apart
    /// after the greeting: see [`PortKnock`]
    Server,
}

/// A port knock / LB test where the [server speaks first](SpeaksFirst::Server):
/// the client closed the connection without answering the greeting. It is not
/// an error and must leave no session behind
#[derive(Debug, thiserror::Error)]
#[error("client closed the connection without sending anything")]
pub struct PortKnock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreAuthLimits {
    /// Per-listener cap. At the cap, a new connection closes the oldest one of
    /// the source that holds the most slots. This keeps idle sockets from
    /// exhausting descriptors
    pub slots: usize,
    /// The number of `slots` that one IPv4 address or IPv6 /56 may occupy
    pub slots_per_source: usize,
    /// The longest time that a connection may stay unauthenticated
    pub timeout: Duration,
}

/// The number of unauthenticated connections per source on one listener
#[derive(Default)]
struct SourceSlots(Mutex<HashMap<IpAddr, usize>>);

/// A slot that one connection holds for its source
struct SourceSlot {
    sources: Arc<SourceSlots>,
    source: IpAddr,
}

impl SourceSlots {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<SourceSlot> {
        let source = source_of(ip);
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(source).or_default();
        if *count >= max {
            return None;
        }
        *count += 1;
        Some(SourceSlot {
            sources: self.clone(),
            source,
        })
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut counts = self
            .sources
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.source);
            }
        }
    }
}

/// A listener's unauthenticated connections
#[derive(Default)]
struct Unauthenticated(Mutex<UnauthenticatedConnections>);

#[derive(Default)]
struct UnauthenticatedConnections {
    next_id: u64,
    /// By age, oldest first, with the connection's source. Sending closes the
    /// connection
    evictions: BTreeMap<u64, (IpAddr, oneshot::Sender<()>)>,
}

impl UnauthenticatedConnections {
    /// The oldest connection of the source that holds the most slots, so that
    /// a source that floods the listener closes its own connections. Between
    /// sources with equal counts, the one with the oldest connection
    fn eviction_candidate(&self) -> Option<u64> {
        // ponytail: scans every slot under the lock, but only when the listener
        // is full. Keep per-source counts if the cap grows large
        let mut sources: HashMap<IpAddr, (usize, u64)> = HashMap::new();
        for (id, (source, _)) in &self.evictions {
            sources.entry(*source).or_insert((0, *id)).0 += 1;
        }
        sources
            .into_values()
            .max_by_key(|(count, oldest)| (*count, Reverse(*oldest)))
            .map(|(_, oldest)| oldest)
    }
}

/// A slot that one connection holds on its listener
struct UnauthenticatedSlot {
    connections: Arc<Unauthenticated>,
    id: u64,
}

impl Unauthenticated {
    /// Takes a slot for a connection from `source`. If `max` are taken, the
    /// [eviction candidate](UnauthenticatedConnections::eviction_candidate) is
    /// closed. The receiver resolves when a newer connection closes this one
    fn enter(
        self: &Arc<Self>,
        source: IpAddr,
        max: usize,
    ) -> (UnauthenticatedSlot, oneshot::Receiver<()>) {
        let (evict, evicted) = oneshot::channel();
        let mut connections = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if connections.evictions.len() >= max
            && let Some(candidate) = connections.eviction_candidate()
            && let Some((_, evict)) = connections.evictions.remove(&candidate)
        {
            let _ = evict.send(());
        }
        let id = connections.next_id;
        connections.next_id += 1;
        connections.evictions.insert(id, (source, evict));
        let slot = UnauthenticatedSlot {
            connections: self.clone(),
            id,
        };
        (slot, evicted)
    }
}

impl Drop for UnauthenticatedSlot {
    fn drop(&mut self) {
        self.connections
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evictions
            .remove(&self.id);
    }
}

/// An IPv6 /56 counts as one source. A site usually gets a /56, which
/// contains 256 /64s
fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & (u128::MAX << 72))),
        ip @ IpAddr::V4(_) => ip,
    }
}

/// Raises the soft open-files limit to the hard limit. Each connection holds a
/// descriptor. The default soft limit under systemd is 1024
#[cfg(unix)]
pub fn raise_open_files_limit() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) else {
        return;
    };
    // macOS rejects a soft limit above OPEN_MAX
    let target = if cfg!(target_os = "macos") {
        hard.min(10240)
    } else {
        // Child processes inherit the limit. Some of them loop over every
        // descriptor number
        hard.min(1 << 20)
    };
    if target > soft {
        match setrlimit(Resource::RLIMIT_NOFILE, target, hard) {
            Ok(()) => debug!(from = soft, to = target, "Raised the open files limit"),
            Err(error) => warn!(%error, soft, "Could not raise the open files limit"),
        }
    }
}

/// Limit for concurrent connection setup tasks
pub fn connection_setup_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(4096))
}

/// A connection's unauthenticated phase. The connection holds one of the
/// listener's slots until [`PreAuth::credential_accepted`]. The listener
/// closes a connection that is still unauthenticated at the deadline, or
/// earlier if the slots run out and it is the one chosen to make room.
///
/// The handler passes it to the session registry. The registry removes the
/// deadline when the session authenticates
#[derive(Clone)]
pub struct PreAuth {
    /// `None` once a credential is accepted
    deadline: Arc<watch::Sender<Option<Instant>>>,
    started: Instant,
    evicted: Arc<AtomicBool>,
}

impl PreAuth {
    /// Releases the slot and removes the deadline. Idempotent
    pub fn credential_accepted(&self) {
        self.deadline.send_replace(None);
    }

    /// Moves the deadline to `window` from the start of the connection, for a
    /// login that the user approves out of band. The connection keeps its
    /// slot. Counting from the start keeps a client that asks again from
    /// holding the slot longer
    /// Whether the listener closed the connection to make room for another.
    /// Says nothing about the client: any client's connection may be chosen
    pub fn evicted(&self) -> bool {
        self.evicted.load(Ordering::SeqCst)
    }

    pub fn awaiting_approval(&self, window: Duration) {
        let extended = self.started + window;
        self.deadline.send_if_modified(|deadline| match deadline {
            Some(deadline) if *deadline < extended => {
                *deadline = extended;
                true
            }
            _ => false,
        });
    }
}

#[cfg(test)]
impl PreAuth {
    pub(crate) fn for_test() -> Self {
        Self {
            deadline: Arc::new(watch::channel(Some(Instant::now())).0),
            started: Instant::now(),
            evicted: Arc::default(),
        }
    }

    pub(crate) fn is_over(&self) -> bool {
        self.deadline.borrow().is_none()
    }
}

/// The limits and address blocks for connections that haven't authenticated
#[async_trait]
pub trait PreAuthPolicy: Send + Sync {
    // read on every connection, must be cheap
    async fn limits(&self) -> Result<PreAuthLimits, WarpgateError>;

    async fn is_blocked(&self, ip: IpAddr) -> Result<bool, WarpgateError>;
}

/// Runs a listener and spawns a handler task per connection. Reads PROXY
/// headers if enabled. Refuses blocked addresses and connections past their
/// source's unauthenticated slots.
///
/// An unauthenticated connection is closed at its deadline, or when the
/// listener needs its slot, by dropping the handler's future. The future must
/// therefore own the connection. Any task that it spawns must end when the
/// future is dropped
pub async fn accept_loop<S, F, Fut>(
    tokio_task_name: &str,
    mut listener: S,
    proxy_protocol: bool,
    speaks_first: SpeaksFirst,
    policy: Arc<dyn PreAuthPolicy>,
    handler: F,
) where
    S: Stream<Item = TcpStream> + Unpin,
    F: Fn(TcpStream, SocketAddr, PreAuth) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let setups = connection_setup_slots();
    let unauthenticated = Arc::new(Unauthenticated::default());
    let sources = Arc::new(SourceSlots::default());
    loop {
        let Ok(setup_slot) = setups.clone().acquire_owned().await else {
            // never happens
            return;
        };
        let Some(mut stream) = listener.next().await else {
            return;
        };
        let handler = handler.clone();
        let unauthenticated = unauthenticated.clone();
        let sources = sources.clone();
        let policy = policy.clone();
        let spawned = tokio::task::Builder::new()
            .name(tokio_task_name)
            .spawn(async move {
                let Some(remote_address) =
                    accept_client(&mut stream, proxy_protocol, speaks_first).await
                else {
                    return;
                };
                let limits = match policy.limits().await {
                    Ok(limits) => limits,
                    Err(error) => {
                        error!(%error, %remote_address, "Could not read the connection limits, refusing");
                        return;
                    }
                };
                let Some(source_slot) =
                    sources.try_acquire(remote_address.ip(), limits.slots_per_source)
                else {
                    info!(%remote_address, "Too many connections from this source waiting to authenticate, refusing");
                    return;
                };
                match policy.is_blocked(remote_address.ip()).await {
                    Ok(false) => {}
                    Ok(true) => {
                        debug!(%remote_address, "Refusing a connection from a blocked address");
                        return;
                    }
                    Err(error) => {
                        error!(%error, %remote_address, "Could not check the address for blocks, refusing");
                        return;
                    }
                }
                // Taken after the block check. A blocked address must not close
                // another connection
                let (slot, mut evicted) = unauthenticated.enter(source_slot.source, limits.slots);
                drop(setup_slot);

                // `changed()` can't fail while this task holds the sender
                let started = Instant::now();
                let deadline = Arc::new(watch::channel(Some(started + limits.timeout)).0);
                let mut deadline_changes = deadline.subscribe();
                let pre_auth = PreAuth {
                    deadline: deadline.clone(),
                    started,
                    evicted: Arc::default(),
                };
                let mut connection =
                    Box::pin(handler(stream, remote_address, pre_auth.clone()));
                loop {
                    let due = *deadline_changes.borrow_and_update();
                    let Some(due) = due else {
                        break;
                    };
                    tokio::select! {
                        // When several branches are ready, the deadline is checked last
                        biased;
                        result = &mut connection => {
                            log_failure(result);
                            return;
                        }
                        _ = deadline_changes.changed() => {}
                        _ = &mut evicted => {
                            pre_auth.evicted.store(true, Ordering::SeqCst);
                            drop(connection);
                            info!(%remote_address, "Closed an unauthenticated connection to admit a new one");
                            return;
                        }
                        () = tokio::time::sleep_until(due) => {
                            drop(connection);
                            info!(%remote_address, "Closed a connection that did not authenticate in time");
                            return;
                        }
                    }
                }
                drop((slot, source_slot));
                log_failure(connection.await);
            });
        if let Err(error) = spawned {
            error!(%error, "Failed to spawn a connection task");
        }
    }
}

pub fn enable_tcp_keepalive(stream: &TcpStream) -> std::io::Result<()> {
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

/// A client that waits for an answer sends little or nothing. A stream with
/// more unread data than this is no longer watched
const MAX_UNREAD_WHILE_WAITING: usize = 4096;

fn closed_by_peer_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "the client closed the connection",
    )
}

/// Keep reading into a buffer (bounded) while watching for connection close. Resolves only if connection closes early on
pub async fn recv_waiting_for_connection_close<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut BytesMut,
) -> std::io::Error {
    while buffer.len() <= MAX_UNREAD_WHILE_WAITING {
        match stream.read_buf(buffer).await {
            Ok(0) => return closed_by_peer_error(),
            Ok(_) => {}
            Err(error) => return error,
        }
    }
    std::future::pending().await
}

pub struct ConnectionCloseWatcher(TcpStream);

impl ConnectionCloseWatcher {
    pub fn new(stream: &TcpStream) -> std::io::Result<Self> {
        let socket = SockRef::from(stream).try_clone()?;
        socket.set_nonblocking(true)?;
        TcpStream::from_std(socket.into()).map(Self)
    }

    /// Completes when the connection dies and nothing was ever written
    pub async fn wait_until_closed(&self) -> std::io::Error {
        match self.0.peek(&mut [0]).await {
            Ok(0) => closed_by_peer_error(),
            Ok(_) => std::future::pending().await,
            Err(error) => error,
        }
    }
}

fn log_failure(result: anyhow::Result<()>) {
    if let Err(error) = result {
        error!(%error, "Connection handling failed");
    }
}

/// Connection setup for a freshly accept()'ed stream. If proxy_protocol
/// is on, reads the header.
///
/// Returns None if the connection was a port knock
pub async fn accept_client(
    stream: &mut TcpStream,
    proxy_protocol: bool,
    speaks_first: SpeaksFirst,
) -> Option<SocketAddr> {
    let _ = stream.set_nodelay(true);

    // Only wait where the peer sends first: a PROXY header, or a protocol
    // where the client speaks first. Elsewhere the client is waiting for the
    // greeting, and a knock that is still open is left to the handler
    let peer_sends_first = proxy_protocol || speaks_first == SpeaksFirst::Client;
    let budget = if peer_sends_first {
        KNOCK_TIMEOUT
    } else {
        Duration::ZERO
    };
    if is_closed(stream, budget).await {
        return None;
    }

    let address = match remote_address(stream, proxy_protocol).await {
        Ok(address) => address,
        // Without the wait, a knock can reset the connection before its
        // address is read. A reset connection has no peer address
        Err(_) if !peer_sends_first && stream.peer_addr().is_err() => {
            debug!("Client closed connection immediately");
            return None;
        }
        Err(error) => {
            warn!(%error, "Failed to read PROXY protocol header");
            return None;
        }
    };

    // A HAProxy health check sends the header and closes the connection.
    // Its FIN arrives together with the header, so we don't need to wait
    if proxy_protocol && is_closed(stream, Duration::ZERO).await {
        return None;
    }

    Some(address)
}

/// Wait for up to `budget` for the stream to send something
/// If it sends nothing, assume it is a knock and return true
async fn is_closed(stream: &TcpStream, budget: Duration) -> bool {
    let mut buf = [0u8; 1];
    match timeout(budget, stream.peek(&mut buf)).await {
        // Closed
        Ok(Ok(0) | Err(_)) => {
            debug!("Client closed connection immediately");
            true
        }
        // Data or still open
        Ok(Ok(_)) | Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const V1_HEADER: &[u8] = b"PROXY TCP4 1.2.3.4 5.6.7.8 1111 2222\r\n";

    /// A listener with PROXY protocol on, where the client speaks first.
    async fn accept(payload: &'static [u8], keep_open: bool) -> Option<SocketAddr> {
        accept_on(true, SpeaksFirst::Client, payload, keep_open).await
    }

    /// Runs `accept_client` against a client that writes `payload` and then hangs up
    /// unless `keep_open` holds it.
    async fn accept_on(
        proxy_protocol: bool,
        speaks_first: SpeaksFirst,
        payload: &'static [u8],
        keep_open: bool,
    ) -> Option<SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(payload).await.unwrap();
            stream.flush().await.unwrap();
            if keep_open {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        let (mut stream, _) = listener.accept().await.unwrap();
        if !keep_open {
            // The client has to be done first: a listener that does not wait
            // only finds a hangup that is already there
            stream.peek(&mut [0]).await.unwrap();
        }
        let result = accept_client(&mut stream, proxy_protocol, speaks_first).await;
        client.abort();
        result
    }

    /// A health check behind `send-proxy` sends a complete header and closes.
    #[tokio::test]
    async fn header_then_close_is_a_knock() {
        assert_eq!(accept(V1_HEADER, false).await, None);
    }

    #[tokio::test]
    async fn header_then_protocol_data_is_a_client() {
        let payload = b"PROXY TCP4 1.2.3.4 5.6.7.8 1111 2222\r\nSSH-2.0-Test\r\n";
        assert!(accept(payload, true).await.is_some());
    }

    /// A client that has nothing to say yet (server-speaks-first protocols).
    #[tokio::test]
    async fn header_then_silence_is_a_client() {
        assert!(
            accept_on(true, SpeaksFirst::Server, V1_HEADER, true)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn bare_connect_and_close_is_a_knock() {
        assert_eq!(accept(b"", false).await, None);
    }

    /// A MySQL or VNC client waits for the server's greeting. Waiting for the
    /// client as well would hold every connection for `KNOCK_TIMEOUT`.
    #[tokio::test]
    async fn a_silent_client_is_admitted_at_once_where_the_server_speaks_first() {
        let accepted = timeout(
            KNOCK_TIMEOUT / 2,
            accept_on(false, SpeaksFirst::Server, b"", true),
        )
        .await;
        assert!(accepted.expect("waited for the client").is_some());
    }

    /// A silent SSH, Postgres, RDP or SOCKS client can still turn out to be a knock.
    #[tokio::test]
    async fn a_silent_client_is_waited_for_where_the_client_speaks_first() {
        let accepted = timeout(
            KNOCK_TIMEOUT / 2,
            accept_on(false, SpeaksFirst::Client, b"", true),
        )
        .await;
        assert!(accepted.is_err(), "did not wait for the client");
    }

    #[tokio::test]
    async fn bare_connect_and_close_is_a_knock_where_the_server_speaks_first() {
        assert_eq!(
            accept_on(false, SpeaksFirst::Server, b"", false).await,
            None
        );
    }

    struct FakePolicy {
        limits: PreAuthLimits,
        blocked: AtomicBool,
        /// Every connection's, in the order they were admitted
        pre_auths: Mutex<Vec<PreAuth>>,
    }

    impl FakePolicy {
        fn evicted(&self) -> Vec<bool> {
            self.pre_auths
                .lock()
                .unwrap()
                .iter()
                .map(PreAuth::evicted)
                .collect()
        }
    }

    #[async_trait]
    impl PreAuthPolicy for FakePolicy {
        async fn limits(&self) -> Result<PreAuthLimits, WarpgateError> {
            Ok(self.limits)
        }

        async fn is_blocked(&self, _: IpAddr) -> Result<bool, WarpgateError> {
            Ok(self.blocked.load(Ordering::SeqCst))
        }
    }

    /// The handler accepts a "credential" when the client sends `x`. It starts
    /// an approval wait of [`APPROVAL_WINDOW`] when the client sends `a`. It
    /// answers every message with one byte. A test that has read the answer
    /// knows that the message took effect
    async fn serve(limits: PreAuthLimits) -> (SocketAddr, Arc<FakePolicy>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener)
            .filter_map(|stream| std::future::ready(stream.ok()));
        let policy = Arc::new(FakePolicy {
            limits,
            blocked: AtomicBool::new(false),
            pre_auths: Mutex::default(),
        });
        let pre_auths = policy.clone();
        tokio::spawn(accept_loop(
            "test",
            incoming,
            false,
            SpeaksFirst::Client,
            policy.clone(),
            move |mut stream: TcpStream, _, pre_auth: PreAuth| {
                pre_auths.pre_auths.lock().unwrap().push(pre_auth.clone());
                async move {
                    let mut buf = [0u8; 16];
                    loop {
                        let n = stream.read(&mut buf).await?;
                        if n == 0 {
                            return Ok(());
                        }
                        let received = || buf.iter().take(n);
                        if received().any(|b| *b == b'x') {
                            pre_auth.credential_accepted();
                        }
                        if received().any(|b| *b == b'a') {
                            pre_auth.awaiting_approval(APPROVAL_WINDOW);
                        }
                        stream.write_all(b"k").await?;
                    }
                }
            },
        ));
        (address, policy)
    }

    const APPROVAL_WINDOW: Duration = Duration::from_millis(1500);

    /// Long enough for a loaded machine. A wait for an expected event ends
    /// when the event happens
    const PATIENCE: Duration = Duration::from_secs(10);

    /// Connects without waiting for the listener to admit the connection
    async fn dial(address: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(b"hi").await.unwrap();
        stream
    }

    /// Connects and returns once the connection holds its slots
    async fn connect(address: SocketAddr) -> TcpStream {
        let mut stream = dial(address).await;
        answered(&mut stream).await;
        stream
    }

    /// Returns once the handler has acted on `message`
    async fn send(stream: &mut TcpStream, message: &[u8]) {
        stream.write_all(message).await.unwrap();
        answered(stream).await;
    }

    async fn answered(stream: &mut TcpStream) {
        let read = timeout(PATIENCE, stream.read_exact(&mut [0u8; 1])).await;
        read.expect("no answer from the handler").unwrap();
    }

    /// The server closes without reading everything. The client may see a reset
    /// instead of EOF
    async fn closed_within(stream: &mut TcpStream, wait: Duration) -> bool {
        matches!(
            timeout(wait, stream.read(&mut [0u8; 1])).await,
            Ok(Ok(0) | Err(_))
        )
    }

    async fn closed(stream: &mut TcpStream) -> bool {
        closed_within(stream, PATIENCE).await
    }

    async fn stays_open(stream: &mut TcpStream) -> bool {
        !closed_within(stream, Duration::from_millis(100)).await
    }

    const fn limits(slots: usize, timeout: Duration) -> PreAuthLimits {
        PreAuthLimits {
            slots,
            slots_per_source: slots,
            timeout,
        }
    }

    #[tokio::test]
    async fn a_full_listener_closes_its_oldest_unauthenticated_connection() {
        let (address, policy) = serve(PreAuthLimits {
            slots: 2,
            slots_per_source: 8,
            timeout: Duration::from_secs(60),
        })
        .await;

        let mut authenticated = connect(address).await;
        send(&mut authenticated, b"x").await;
        let mut oldest = connect(address).await;
        let mut second = connect(address).await;
        let mut newest = connect(address).await;

        assert!(closed(&mut oldest).await);
        for open in [&mut authenticated, &mut second, &mut newest] {
            assert!(stays_open(open).await);
        }
        assert_eq!(policy.evicted(), [false, true, false, false]);
    }

    #[tokio::test]
    async fn one_source_cannot_take_every_slot() {
        let (address, _) = serve(PreAuthLimits {
            slots: 4,
            slots_per_source: 2,
            timeout: Duration::from_secs(60),
        })
        .await;
        let mut first = connect(address).await;
        let _second = connect(address).await;
        assert!(closed(&mut dial(address).await).await);

        send(&mut first, b"x").await;
        connect(address).await;
    }

    #[test]
    fn a_full_listener_closes_the_oldest_connection_of_its_busiest_source() {
        let connections = Arc::new(Unauthenticated::default());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (_lone, mut lone_evicted) = connections.enter(ip("10.0.0.1"), 3);
        let (_older, mut older_evicted) = connections.enter(ip("10.0.0.2"), 3);
        let (_newer, mut newer_evicted) = connections.enter(ip("10.0.0.2"), 3);
        let _admitted = connections.enter(ip("10.0.0.3"), 3);

        assert!(older_evicted.try_recv().is_ok());
        assert!(lone_evicted.try_recv().is_err());
        assert!(newer_evicted.try_recv().is_err());
    }

    #[test]
    fn source_slots_count_an_ipv6_56_as_one_source() {
        let sources = Arc::new(SourceSlots::default());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let first = sources.try_acquire(ip("2001:db8::1"), 1);
        assert!(first.is_some());
        assert!(sources.try_acquire(ip("2001:db8:0:ff::2"), 1).is_none());
        assert!(sources.try_acquire(ip("2001:db8:0:100::1"), 1).is_some());
        let mapped = sources.try_acquire(ip("::ffff:10.0.0.1"), 1);
        assert!(mapped.is_some());
        assert!(sources.try_acquire(ip("10.0.0.1"), 1).is_none());
        drop(mapped);

        drop(first);
        assert!(sources.try_acquire(ip("2001:db8::2"), 1).is_some());
        assert!(sources.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn blocked_address_is_refused() {
        let (address, policy) = serve(limits(2, Duration::from_secs(60))).await;
        policy.blocked.store(true, Ordering::SeqCst);
        assert!(closed(&mut dial(address).await).await);
    }

    #[tokio::test]
    async fn only_a_connection_still_unauthenticated_at_the_deadline_is_closed() {
        let (address, policy) = serve(limits(3, Duration::from_secs(1))).await;
        let mut authenticated = connect(address).await;
        send(&mut authenticated, b"x").await;
        // Its deadline is later than the deadline of `authenticated`
        let mut idle = connect(address).await;

        assert!(closed(&mut idle).await);
        assert!(stays_open(&mut authenticated).await);
        assert_eq!(policy.evicted(), [false, false]);
    }

    #[tokio::test]
    async fn approval_wait_extends_the_deadline_once() {
        let timeout = Duration::from_millis(500);
        let (address, _) = serve(limits(2, timeout)).await;
        let started = Instant::now();
        let mut waiting = connect(address).await;
        send(&mut waiting, b"a").await;

        // The second request comes 1 s in. A window counted from it would
        // end 1 s later
        tokio::time::sleep(Duration::from_secs(1)).await;
        send(&mut waiting, b"a").await;

        assert!(closed(&mut waiting).await);
        let open_for = started.elapsed();
        assert!(open_for >= APPROVAL_WINDOW, "closed after {open_for:?}");
        assert!(
            open_for < APPROVAL_WINDOW + Duration::from_millis(900),
            "closed after {open_for:?}"
        );
    }

    #[tokio::test]
    async fn data_before_the_close_stays_buffered() {
        let (mut ours, mut peer) = tokio::io::duplex(64);
        peer.write_all(b"late").await.unwrap();
        drop(peer);

        let mut buffer = BytesMut::new();
        let error = recv_waiting_for_connection_close(&mut ours, &mut buffer).await;
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(&buffer[..], b"late");
    }

    #[tokio::test]
    async fn a_talkative_peer_is_not_buffered_without_limit() {
        let (mut ours, mut peer) = tokio::io::duplex(MAX_UNREAD_WHILE_WAITING * 4);
        peer.write_all(&vec![0; MAX_UNREAD_WHILE_WAITING * 3])
            .await
            .unwrap();
        drop(peer);

        let mut buffer = BytesMut::new();
        let watch = timeout(
            Duration::from_millis(200),
            recv_waiting_for_connection_close(&mut ours, &mut buffer),
        );
        assert!(watch.await.is_err());
        assert!(buffer.len() < MAX_UNREAD_WHILE_WAITING * 3);
    }

    #[tokio::test]
    async fn a_peer_watch_sees_the_close_and_takes_no_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut ours, _) = listener.accept().await.unwrap();
        let watch = ConnectionCloseWatcher::new(&ours).unwrap();

        let closed = timeout(Duration::from_millis(200), watch.wait_until_closed());
        assert!(closed.await.is_err(), "the peer is still connected");

        peer.shutdown().await.unwrap();
        let error = timeout(Duration::from_secs(5), watch.wait_until_closed())
            .await
            .unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);

        // The stream itself is intact, and the peer sees its close only
        // after the watch is gone
        ours.write_all(b"bye").await.unwrap();
        drop(ours);
        let mut received = [0; 3];
        peer.read_exact(&mut received).await.unwrap();
        let more = timeout(Duration::from_millis(200), peer.read(&mut received));
        assert!(more.await.is_err(), "closed while the watch is alive");
        drop(watch);
        assert_eq!(peer.read(&mut received).await.unwrap(), 0);
    }
}

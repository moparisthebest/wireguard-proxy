//! The relay client with the "try UDP first" race.
//!
//! A UDP socket carries packets from the local WireGuard client; every
//! datagram it receives locks the relay onto the first source (the "peer")
//! and is forwarded to the proxy server as a 2-byte big-endian
//! length-prefixed frame over a lazily established, automatically
//! reconnected proxy connection (TLS or plain TCP). When a direct peer
//! endpoint is configured, handshakes are additionally sent directly to the
//! peer over UDP, and the first path to answer a handshake wins the race:
//! the winner carries packets until the next handshake is raced over both
//! paths again. A dead proxy connection is reconnected on the next packet.
//!
//! Everything runs on a tokio runtime owned by the client. Each proxy
//! connection is driven by one pump task that exclusively owns both the
//! socket and the TLS engine, so no lock is ever held across an await.
//! Closing a connection fires its [`Notify`], which wakes whatever await the
//! pump or an in-flight handshake is sitting in; the socket's fd closes with
//! the last handle, ending the connection on the wire.

use std::convert::TryFrom;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::Notify;

// rustls is pulled in transitively and re-exported by tokio-rustls
use tokio_rustls::rustls;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::ServerName;
use rustls::Connection as TlsConn;

use crate::error::{Error, Result};
use crate::tlsverifier;
use crate::MAX_DATAGRAM_LEN;

/// Which path most recently answered a handshake race.
pub const ACTIVE_NONE: u8 = 0;
pub const ACTIVE_UDP: u8 = 1;
/// The proxy path (TLS, or plain TCP when the proxy is not TLS).
pub const ACTIVE_PROXY: u8 = 2;

const WG_TYPE_HANDSHAKE_INITIATION: u8 = 1;
const WG_TYPE_HANDSHAKE_RESPONSE: u8 = 2;
/// How long to wait for the proxy connection to be established.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for a write to the proxy to complete.
const WRITE_DEADLINE: Duration = Duration::from_secs(10);
/// How long to wait for a UDP send to complete before dropping the packet.
const UDP_SEND_DEADLINE: Duration = Duration::from_secs(10);
/// Mirrors wireguard-go's 7 MiB socketBufferSize. The kernel silently clamps
/// (and doubles) the request, so this is a best-effort upper bound.
const SOCKET_BUFFER_SIZE: usize = 7 << 20;

/// Configuration for a relay.
#[derive(Clone)]
pub struct Config {
    /// The UDP bind address the local WireGuard client points at.
    pub relay_bind: SocketAddr,
    /// The proxy server (a pre-resolved IP literal in practice).
    pub server: SocketAddr,
    /// Whether the proxy connection is TLS.
    pub tls: bool,
    /// The explicitly configured TLS hostname; `None`, empty strings and IP
    /// literals disable SNI.
    pub tls_hostname: Option<String>,
    /// Pinned `sha256//...` server public keys; empty means pinning disabled.
    pub pinned_pubkeys: Vec<String>,
    /// The peer's pre-resolved endpoint for the direct-UDP path, or `None`
    /// to always use the proxy.
    pub direct: Option<SocketAddr>,
}

impl Config {
    /// The SNI hostname to advertise: the configured hostname, unless it is
    /// empty or an IP literal (IPs are not valid SNI names). The server
    /// itself is always a resolved IP literal, so it never contributes one.
    pub(crate) fn sni(&self) -> Option<String> {
        let candidate = self
            .tls_hostname
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        match candidate.parse::<IpAddr>() {
            Ok(_) => None,
            Err(_) => Some(candidate.to_string()),
        }
    }
}

/// The relay: the UDP sockets, the proxy connection state and the routing
/// policy. Constructed in a stopped state; the relay tasks start in
/// [`Client::start`].
/// A bound UDP socket, converted into a tokio socket on first use. The
/// conversion (which registers the file descriptor with a runtime) can only
/// happen inside an asynchronous context, so it is deferred to the relay
/// tasks; the raw socket is handed out exactly once.
struct UdpPair {
    raw: Option<std::net::UdpSocket>,
    shared: Option<Arc<UdpSocket>>,
}

pub struct Client {
    cfg: Config,
    runtime: tokio::runtime::Runtime,
    // The relay and direct UDP sockets, see UdpPair.
    relay: Mutex<UdpPair>,
    direct: Mutex<UdpPair>,
    // Locked onto the first UDP source seen on the relay; written once, read
    // on every datagram afterwards.
    peer: Mutex<Option<SocketAddr>>,
    // The proxy connections, published wholesale.
    state: Mutex<State>,
    // Which path most recently answered a handshake race.
    active_path: AtomicU8,
    // True from the moment a handshake goes out over both paths until the
    // first response arrives.
    race_open: AtomicBool,
    closed: AtomicBool,
    // The `sha256//...` pin of the certificate seen on the most recent
    // successful TLS handshake; kept across reconnects.
    server_pin: Mutex<Option<String>>,
    on_failure: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    // Wakes the relay tasks so they can observe `closed` and exit.
    cancel: Arc<Notify>,
}

struct State {
    established: Option<Arc<Connection>>,
    // The connection currently being established; closed to abort it when a
    // direct UDP response wins the race.
    in_flight: Option<Arc<Connection>>,
}

impl Client {
    /// Converts the raw UDP socket into a shared tokio socket, once. Must be
    /// called from within the client's own runtime.
    async fn open(&self, pair: &Mutex<UdpPair>) -> Result<Arc<UdpSocket>> {
        // Fast path: already converted.
        if let Some(sock) = pair.lock().unwrap().shared.clone() {
            return Ok(sock);
        }
        // The conversion is synchronous, so holding the lock across it is
        // fine; it also makes the take-and-store atomic.
        let mut pair = pair.lock().unwrap();
        if let Some(sock) = pair.shared.clone() {
            return Ok(sock);
        }
        let raw = pair
            .raw
            .take()
            .ok_or_else(|| Error::new(&format!("UDP socket unavailable")))?;
        let sock = UdpSocket::from_std(raw)
            .map_err(|e| Error::new(&format!("could not wrap the UDP socket: {}", e)))?;
        let arc = Arc::new(sock);
        pair.shared = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// Binds the UDP sockets and starts the client's runtime.
    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        let runtime = tokio::runtime::Runtime::new()
            .map_err(|e| Error::new(&format!("could not start the runtime: {}", e)))?;
        let relay_raw = bind_udp_socket(cfg.relay_bind)?;
        let direct_raw = match cfg.direct {
            Some(addr) => Some(bind_udp_socket(wildcard_addr(&addr))?),
            None => None,
        };
        println!(
            "UDP relay listening on {}; the WireGuard peer endpoint must point here",
            relay_raw
                .local_addr()
                .map_err(|e| Error::new(&format!("{}", e)))?
        );
        Ok(Arc::new(Client {
            cfg,
            runtime,
            relay: Mutex::new(UdpPair {
                raw: Some(relay_raw),
                shared: None,
            }),
            direct: Mutex::new(UdpPair {
                raw: direct_raw,
                shared: None,
            }),
            peer: Mutex::new(None),
            state: Mutex::new(State { established: None, in_flight: None }),
            active_path: AtomicU8::new(ACTIVE_NONE),
            race_open: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            server_pin: Mutex::new(None),
            on_failure: Mutex::new(None),
            cancel: Arc::new(Notify::new()),
        }))
    }

    /// Registers the callback invoked when the relay's UDP receive fails
    /// persistently.
    pub fn set_failure_callback(&self, callback: Box<dyn Fn() + Send + Sync>) {
        *self.on_failure.lock().unwrap() = Some(callback);
    }

    /// Starts the relay tasks. Call once.
    pub fn start(self: &Arc<Self>) -> bool {
        let this = Arc::clone(self);
        self.runtime.spawn(async move { run_udp_to_proxy(this).await });
        if let Some(addr) = self.cfg.direct {
            let this = Arc::clone(self);
            self.runtime.spawn(async move { run_direct_to_udp(this, addr).await });
            println!(
                "Try UDP first: handshakes are also sent directly to {}; the first path \
                 to answer wins",
                addr
            );
        }
        println!(
            "Relay task started; the proxy connection is established on the first \
             WireGuard packet"
        );
        true
    }

    /// Stops the relay. The relay tasks notice through the cancellation and
    /// exit; the sockets go with the client.
    pub fn close(self: &Arc<Self>) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        println!("Closing relay");
        self.cancel.notify_waiters();
        self.close_proxy();
    }

    /// The exact endpoint the WireGuard peer must be pointed at, derived from
    /// the relay socket's own bound address.
    pub fn relay_endpoint(&self) -> Result<SocketAddr> {
        let pair = self.relay.lock().unwrap();
        match (pair.shared.as_ref(), pair.raw.as_ref()) {
            (Some(sock), _) => sock
                .local_addr()
                .map_err(|e| Error::new(&format!("{}", e))),
            (None, Some(raw)) => raw
                .local_addr()
                .map_err(|e| Error::new(&format!("{}", e))),
            (None, None) => Err(Error::new(&format!("relay socket unavailable"))),
        }
    }

    pub fn active_path(&self) -> u8 {
        self.active_path.load(Ordering::SeqCst)
    }

    pub fn server_pin(&self) -> Option<String> {
        self.server_pin.lock().unwrap().clone()
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn fail(&self, message: &str) {
        println!("error: {}", message);
        let callback = self.on_failure.lock().unwrap();
        if let Some(callback) = callback.as_ref() {
            callback();
        }
    }

    // --- Outgoing path -----------------------------------------------------

    /// Routes an outgoing datagram when "try UDP first" is enabled: the
    /// datagram is always sent directly to the peer first, since that send
    /// does not block, and handshakes are additionally sent through the
    /// proxy. The first path to answer a handshake wins; until the next
    /// handshake, packets follow whichever path won.
    async fn route_outgoing(self: &Arc<Self>, payload: &[u8]) {
        let is_initiation = payload.first() == Some(&WG_TYPE_HANDSHAKE_INITIATION);
        if is_initiation {
            self.race_open.store(true, Ordering::SeqCst);
        }
        let tls = self.state.lock().unwrap().established.clone();
        // Direct UDP leg first: it does not block, so nothing queues behind a
        // proxy setup. While the proxy is the winning path, data packets skip
        // the direct send; if the proxy connection died, they go direct too
        // and the proxy reconnects below.
        if is_initiation
            || self.active_path.load(Ordering::SeqCst) != ACTIVE_PROXY
            || tls.is_none()
        {
            self.send_direct(payload).await;
        }
        match tls {
            Some(conn) => {
                if let Err(e) = conn.send_frame(payload) {
                    if !self.is_closed() {
                        println!("warning: proxy write failed: {}", e);
                        self.close_proxy();
                    }
                }
            }
            None if is_initiation || self.active_path.load(Ordering::SeqCst) == ACTIVE_PROXY => {
                // Handshakes always race over the proxy as well. When the
                // proxy is the winning path, data packets reconnect it too;
                // the connect blocks the relay loop, which is fine, as
                // WireGuard packets simply queue in the relay socket in the
                // meantime.
                self.send_over_proxy(payload).await;
            }
            None => {}
        }
    }

    /// Sends a datagram over the proxy, connecting first if needed; failures
    /// are logged and the packet dropped.
    async fn send_over_proxy(self: &Arc<Self>, payload: &[u8]) {
        match self.ensure_connected().await {
            Ok(Some(conn)) => {
                if let Err(e) = conn.send_frame(payload) {
                    if !self.is_closed() {
                        println!("warning: proxy write failed: {}", e);
                        self.close_proxy();
                    }
                }
            }
            Ok(None) => {} // Discarded: a direct UDP response won the race.
            Err(e) => {
                if !self.is_closed() {
                    println!("warning: proxy connect failed: {}", e);
                }
            }
        }
    }

    /// Sends a datagram to the peer's direct endpoint; failures are logged
    /// and the packet dropped. Transient failures only cost this packet:
    /// WireGuard retransmits.
    async fn send_direct(&self, payload: &[u8]) {
        let Some(addr) = self.cfg.direct else {
            return;
        };
        let sock = match self.open(&self.direct).await {
            Ok(sock) => sock,
            Err(e) => {
                println!("warning: cannot send directly to {}: {}", addr, e);
                return;
            }
        };
        match tokio::time::timeout(UDP_SEND_DEADLINE, sock.send_to(payload, addr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => println!(
                "warning: direct UDP send to {} failed; dropping: {}",
                addr, e
            ),
            Err(_) => println!(
                "warning: direct UDP send to {} timed out; dropping",
                addr
            ),
        }
    }

    /// Establishes the proxy connection if needed. Only ever called from the
    /// relay task.
    async fn ensure_connected(self: &Arc<Self>) -> Result<Option<Arc<Connection>>> {
        if self.is_closed() {
            return Err(Error::new("relay closed"));
        }
        {
            let state = self.state.lock().unwrap();
            if let Some(conn) = state.established.as_ref() {
                if !conn.is_closed() {
                    return Ok(Some(conn.clone()));
                }
            }
        }

        let server = self.cfg.server;
        let sni = self.cfg.sni();
        println!(
            "Connecting to proxy {}{}",
            server,
            sni.as_deref()
                .map(|s| format!(" (SNI {})", s))
                .unwrap_or_default()
        );

        let (conn, rx) = Connection::new();
        // Publish the in-flight connection before connecting, so a direct
        // UDP response that wins the race can close it even while the
        // connect is still in flight.
        self.state.lock().unwrap().in_flight = Some(conn.clone());

        // Connect with a bounded deadline.
        let mut stream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(server)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                self.state.lock().unwrap().in_flight = None;
                return Err(Error::new(&format!("connect to {} failed: {}", server, e)))
            }
            Err(_) => {
                self.state.lock().unwrap().in_flight = None;
                return Err(Error::new(&format!(
                    "connect to {} timed out after {:?}",
                    server, CONNECT_TIMEOUT
                )))
            }
        };
        // A direct UDP response may have won the race while we were
        // connecting; the connection was closed to abort it.
        if conn.is_closed() {
            println!(
                "Discarding proxy connection to {}; direct UDP answered first",
                server
            );
            self.state.lock().unwrap().in_flight = None;
            return Ok(None);
        }
        stream
            .set_nodelay(true)
            .map_err(|e| Error::new(&format!("{}", e)))?;

        // Perform the handshake, if any, on this task; a concurrent close
        // aborts it through the connection's cancellation.
        let setup: Result<PumpIo> = async {
            let mut io = PumpIo::new();
            if self.cfg.tls {
                let server_name = match sni.as_deref() {
                    Some(name) => ServerName::try_from(name.to_string())
                        .map_err(|e| Error::new(&format!("invalid TLS hostname '{}': {}", name, e))),
                    None => {
                        // rustls needs a server name even when SNI is disabled;
                        // the IP literal form disables SNI
                        ServerName::try_from(server.ip().to_string())
                            .map_err(|e| Error::new(&format!("invalid server name: {}", e)))
                    }
                }?;
                let config = build_tls_config()?;
                let mut tls = TlsConn::Client(
                    rustls::ClientConnection::new(Arc::new(config), server_name)
                        .map_err(|e| Error::new(&format!("could not create the TLS connection: {}", e)))?,
                );
                let pre = handshake(&mut stream, &mut tls, &conn.cancel).await?;
                io.reasm.plain.extend_from_slice(&pre);
                // Record the observed pin first (so it can be reported even
                // when pinning is misconfigured), then enforce the pins.
                let pin = peer_pin(&tls)?;
                *self.server_pin.lock().unwrap() = Some(pin.clone());
                if !pins_match(&pin, &self.cfg.pinned_pubkeys) {
                    return Err(Error::new(
                        "proxy certificate public key does not match any pinned key",
                    ));
                }
                io.tls = Some(tls);
            }
            Ok(io)
        }
        .await;

        match setup {
            Ok(io) => {
                // The direct UDP answer may have won the race while the
                // handshake was completing; the connection was closed to
                // abort it, so it must not be established.
                if conn.is_closed() {
                    println!(
                        "Discarding proxy connection to {}; direct UDP answered first",
                        server
                    );
                    self.state.lock().unwrap().in_flight = None;
                    return Ok(None);
                }
                let mut state = self.state.lock().unwrap();
                state.established = Some(conn.clone());
                state.in_flight = None;
                drop(state);
                // Start the pump for this connection; it takes ownership of
                // the socket.
                let this = Arc::clone(self);
                let conn_spawn = Arc::clone(&conn);
                self.runtime.spawn(async move { run_pump(this, conn_spawn, rx, io, stream).await });
                Ok(Some(conn))
            }
            Err(e) => {
                if conn.is_closed() {
                    println!(
                        "Discarding proxy connection to {}; direct UDP answered first",
                        server
                    );
                    self.state.lock().unwrap().in_flight = None;
                    return Ok(None);
                }
                println!("Failed to connect to proxy {}: {}", server, e);
                self.state.lock().unwrap().in_flight = None;
                conn.close();
                Err(e)
            }
        }
    }

    // --- Race outcomes -------------------------------------------------------

    /// Closes the established and the in-flight proxy connections, if any.
    fn close_proxy(&self) {
        let (established, in_flight) = {
            let mut state = self.state.lock().unwrap();
            (state.established.take(), state.in_flight.take())
        };
        if let Some(conn) = established {
            conn.close();
        }
        if let Some(conn) = in_flight {
            conn.close();
        }
    }

    /// A handshake response arrived over direct UDP: the direct path wins
    /// the race, so the proxy connection — including one still being
    /// established — is disconnected, and packets flow directly over UDP
    /// until the next handshake is raced again.
    fn on_udp_response(&self) {
        if !self.race_open.swap(false, Ordering::SeqCst) {
            return;
        }
        self.active_path.store(ACTIVE_UDP, Ordering::SeqCst);
        println!(
            "Direct UDP answered the handshake first; disconnecting the proxy and using UDP \
             until the next handshake"
        );
        self.close_proxy();
    }

    /// A handshake response arrived over the proxy: the proxy wins the race,
    /// and no new direct attempt is made until the next handshake is raced
    /// over both paths.
    fn on_proxy_response(&self) {
        if !self.race_open.swap(false, Ordering::SeqCst) {
            return;
        }
        self.active_path.store(ACTIVE_PROXY, Ordering::SeqCst);
        println!(
            "The proxy answered the handshake first; using it until the next handshake is \
             raced over both paths"
        );
    }
}

/// One proxy connection to the other end, driven by a single pump task.
/// Writers hand datagrams to [`Connection::send_frame`]; the pump frames them
/// and writes them, and hands every decrypted frame to the client. The
/// socket itself is owned by the handshake, then the pump.
pub struct Connection {
    closed: AtomicBool,
    // Datagrams queued for the pump; unbounded, so senders never block.
    tx: UnboundedSender<Vec<u8>>,
    // Fired when the connection is closed, from whichever task closes it;
    // it wakes the pump (or an in-flight handshake) whatever await it is
    // sitting in. The socket's fd closes when the pump exits, ending the
    // connection on the wire.
    cancel: Arc<Notify>,
}

impl Connection {
    fn new() -> (Arc<Self>, UnboundedReceiver<Vec<u8>>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (
            Arc::new(Connection {
                closed: AtomicBool::new(false),
                tx,
                cancel: Arc::new(Notify::new()),
            }),
            rx,
        )
    }

    /// Queues a raw datagram for the pump, which frames and writes it.
    /// Fails only once the pump is gone.
    pub fn send_frame(&self, payload: &[u8]) -> Result<()> {
        if payload.is_empty() || payload.len() > MAX_DATAGRAM_LEN {
            return Err(Error::new(&format!(
                "datagram length {} out of range",
                payload.len()
            )));
        }
        self.tx
            .send(payload.to_vec())
            .map_err(|_| Error::new("connection closed"))
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Closes the connection. Idempotent; safe to call from any task,
    /// including while the pump or the handshake sits in an await.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cancel.notify_waiters();
    }
}

/// Decrypted (or, for a plain TCP stream, received) plaintext reassembled
/// across transport records. Owned by a single pump task.
#[derive(Default)]
struct Reasm {
    plain: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl Reasm {
    fn new() -> Self {
        Self::default()
    }

    /// Returns the next complete frame's payload, stripping the 2-byte
    /// length prefix, or `None` when the buffer does not hold one yet.
    fn take_frame(&mut self) -> Result<Option<Vec<u8>>> {
        let avail = &self.plain[self.pos..];
        if avail.len() < 2 {
            return Ok(None);
        }
        let length = u16::from_be_bytes([avail[0], avail[1]]) as usize;
        if length == 0 || length > MAX_DATAGRAM_LEN {
            return Err(Error::new(&format!(
                "received invalid datagram length {} from proxy",
                length
            )));
        }
        if avail.len() < 2 + length {
            return Ok(None);
        }
        let frame = avail[2..2 + length].to_vec();
        self.pos += 2 + length;
        if self.pos >= self.plain.len() {
            self.plain.clear();
            self.pos = 0;
        }
        Ok(Some(frame))
    }
}

/// The pump task's view of the transport: the optional TLS engine plus the
/// plaintext reassembly buffer. Owned by a single task.
struct PumpIo {
    tls: Option<TlsConn>,
    reasm: Reasm,
}

impl PumpIo {
    fn new() -> Self {
        PumpIo {
            tls: None,
            reasm: Reasm::new(),
        }
    }

    /// Writes one framed datagram to the transport, encrypting it when TLS,
    /// and flushes the engine completely (bounded by the write deadline).
    async fn write_frame(
        &mut self,
        stream: &mut TcpStream,
        cancel: &Notify,
        payload: &[u8],
    ) -> io::Result<()> {
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        match self.tls.as_mut() {
            Some(tls) => {
                {
                    let mut writer = tls.writer();
                    Write::write_all(&mut writer, &frame)?;
                }
                flush_writes(stream, tls, cancel).await
            }
            None => {
                // push every complete [len][payload] frame out immediately
                stream.write_all(&frame).await?;
                stream.flush().await
            }
        }
    }

    /// Reads the next complete frame from the transport, waiting for the
    /// peer's ciphertext when the buffer does not hold one yet.
    async fn read_frame(
        &mut self,
        stream: &mut TcpStream,
        cancel: &Notify,
    ) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.reasm.take_frame() {
                Ok(Some(frame)) => return Ok(Some(frame)),
                Ok(None) => {}
                Err(e) => return Err(io_err(e)),
            }
            if self.reasm.eof {
                return Ok(None);
            }
            match self.tls.as_mut() {
                Some(tls) => {
                    // wait for the peer's next flight of ciphertext
                    let readable = tokio::select! {
                        r = stream.readable() => r,
                        _ = cancel.notified() => Err(io::Error::new(
                            ErrorKind::BrokenPipe,
                            "connection closed while reading",
                        )),
                    };
                    readable?;
                    let read = {
                        let waker = Waker::from(Arc::new(NoopWaker));
                        let mut cx = Context::from_waker(&waker);
                        tls.read_tls(&mut SyncReadAdapter { io: stream, cx: &mut cx })
                    };
                    match read {
                        Ok(0) => {
                            // Peer EOF or a completed close_notify: no more
                            // data comes.
                            drain_plaintext(tls, &mut self.reasm.plain)?;
                            self.reasm.eof = true;
                        }
                        Ok(_) => {
                            let state = tls.process_new_packets().map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                            drain_plaintext(tls, &mut self.reasm.plain)?;
                            if state.peer_has_closed() {
                                self.reasm.eof = true;
                            }
                            // Send the records the engine produced while
                            // reading (e.g. a post-handshake key-update
                            // response), so the peer can proceed.
                            flush_writes(stream, tls, cancel).await?;
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            // spurious readiness, wait for the next flight
                        }
                        Err(e) => return Err(e),
                    }
                }
                None => {
                    // Plain TCP: pull whatever the socket currently has.
                    let readable = tokio::select! {
                        r = stream.readable() => r,
                        _ = cancel.notified() => Err(io::Error::new(
                            ErrorKind::BrokenPipe,
                            "connection closed while reading",
                        )),
                    };
                    readable?;
                    let mut chunk = [0u8; MAX_DATAGRAM_LEN + 2];
                    match stream.read(&mut chunk).await {
                        Ok(0) => self.reasm.eof = true,
                        Ok(n) => self.reasm.plain.extend_from_slice(&chunk[..n]),
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
}

/// A `std::io::Read` adapter over an async source, for the single
/// `read_tls` calls made right after `readable()` resolved: it returns
/// whatever bytes are available now, or `WouldBlock` on the (rare) spurious
/// readiness. Modeled on the equivalent adapter inside tokio-rustls.
struct SyncReadAdapter<'a, T: AsyncRead + Unpin> {
    io: &'a mut T,
    cx: &'a mut Context<'a>,
}

impl<'a, T: AsyncRead + Unpin> Read for SyncReadAdapter<'a, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rb = ReadBuf::new(buf);
        match std::pin::Pin::new(&mut self.io).poll_read(self.cx, &mut rb) {
            std::task::Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            std::task::Poll::Ready(Err(e)) => Err(e),
            std::task::Poll::Ready(Ok(())) => Ok(rb.filled().len()),
        }
    }
}

/// The `std::io::Write` counterpart of [`SyncReadAdapter`].
struct SyncWriteAdapter<'a, T: AsyncWrite + Unpin> {
    io: &'a mut T,
    cx: &'a mut Context<'a>,
}

impl<'a, T: AsyncWrite + Unpin> Write for SyncWriteAdapter<'a, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match std::pin::Pin::new(&mut self.io).poll_write(self.cx, buf) {
            std::task::Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            std::task::Poll::Ready(Err(e)) => Err(e),
            std::task::Poll::Ready(Ok(n)) => Ok(n),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match std::pin::Pin::new(&mut self.io).poll_flush(self.cx) {
            std::task::Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            std::task::Poll::Ready(r) => r,
        }
    }
}

/// A no-op waker: enough to satisfy `poll_read`/`poll_write` calls that are
/// only ever made when the socket is already known to be ready.
#[derive(Debug)]
struct NoopWaker;

impl Wake for NoopWaker {
    fn wake(self: Arc<Self>) {}
}

/// Writes all the TLS records the engine currently holds to the socket
/// (handshake flights, data frames, post-handshake key-update responses),
/// bounded by the write deadline and cancellable through `cancel`.
async fn flush_writes(stream: &mut TcpStream, tls: &mut TlsConn, cancel: &Notify) -> io::Result<()> {
    let inner = tokio::time::timeout(WRITE_DEADLINE, async {
        loop {
            if !tls.wants_write() {
                return Ok(());
            }
            let writable = tokio::select! {
                r = stream.writable() => r,
                _ = cancel.notified() => Err(io::Error::new(
                    ErrorKind::BrokenPipe,
                    "connection closed while writing",
                )),
            };
            writable?;
            match {
                let waker = Waker::from(Arc::new(NoopWaker));
                let mut cx = Context::from_waker(&waker);
                tls.write_tls(&mut SyncWriteAdapter { io: stream, cx: &mut cx })
            } {
                Ok(0) => {
                    return Err(io::Error::new(ErrorKind::WriteZero, "peer closed the connection"));
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    // spurious writability, wait for the next window
                }
                Err(e) => return Err(e),
            }
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            ErrorKind::TimedOut,
            format!("write to the proxy timed out after {:?}", WRITE_DEADLINE),
        )
    })?;
    inner
}

/// Drives the TLS handshake to completion. A concurrent [`Connection::close`]
/// surfaces here through `cancel`, as does the peer closing the connection.
/// Returns the plaintext already delivered by the peer while the handshake
/// was in flight: the client's first data frame rides the same burst as its
/// Finished, so the server side can receive a complete frame before the
/// handshake state machine settles.
async fn handshake(
    stream: &mut TcpStream,
    tls: &mut TlsConn,
    cancel: &Notify,
) -> Result<Vec<u8>> {
    loop {
        // send our flight, if any
        flush_writes(stream, tls, cancel)
            .await
            .map_err(|e| Error::new(&format!("TLS handshake failed: {}", e)))?;
        // wait for the peer's next flight
        let readable = tokio::select! {
            r = stream.readable() => r,
            _ = cancel.notified() => Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "connection closed during the handshake",
            )),
        };
        readable
            .map_err(|e| Error::new(&format!("TLS handshake failed: {}", e)))?;
        let read = {
            let waker = Waker::from(Arc::new(NoopWaker));
            let mut cx = Context::from_waker(&waker);
            tls.read_tls(&mut SyncReadAdapter { io: stream, cx: &mut cx })
        };
        match read {
            Ok(0) => {
                return Err(Error::new(
                    "proxy closed the connection during the handshake",
                ))
            }
            Ok(_) => {}
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {} // spurious
            Err(e) => {
                return Err(Error::new(&format!("TLS handshake failed: {}", e)));
            }
        }
        tls.process_new_packets()
            .map_err(|e| Error::new(&format!("TLS handshake failed: {}", e)))?;
        // Collect the plaintext the peer delivered while the handshake was in
        // flight: the client's first data frame rides the same burst as its
        // Finished, so it must reach the pump's reassembly buffer intact.
        let mut pre = Vec::new();
        let mut chunk = vec![0u8; 16384];
        loop {
            match tls.reader().read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => pre.extend_from_slice(&chunk[..n]),
                Err(ref e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::UnexpectedEof =>
                {
                    break
                }
                Err(e) => return Err(Error::new(&format!("TLS handshake failed: {}", e))),
            }
        }
        if !tls.is_handshaking() {
            return Ok(pre);
        }
    }
}

/// Copies all currently available decrypted plaintext into the reassembly
/// buffer.
fn drain_plaintext(tls: &mut TlsConn, into: &mut Vec<u8>) -> io::Result<()> {
    let mut chunk = vec![0u8; 16384];
    loop {
        match tls.reader().read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => into.extend_from_slice(&chunk[..n]),
            Err(ref e)
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::UnexpectedEof =>
            {
                break
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Builds the client TLS config: no certificate anchoring at the TLS layer
/// (subject to MITM, like the old trust-all manager), handshake signatures
/// still verified, and pinning — when configured — enforced after the
/// handshake by the caller.
fn build_tls_config() -> Result<rustls::ClientConfig> {
    let provider = tlsverifier::crypto_provider();
    let verifier: Arc<dyn ServerCertVerifier> =
        Arc::new(tlsverifier::DummyCertVerifier {
            provider: Arc::clone(provider),
        });
    Ok(
        rustls::ClientConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(&rustls::DEFAULT_VERSIONS)
            .map_err(|e| Error::new(&format!("no usable TLS protocol versions: {}", e)))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    )
}

/// Computes the `sha256//...` SPKI pin of the peer certificate (the leaf).
fn peer_pin(tls: &TlsConn) -> Result<String> {
    let cert = tls
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| Error::new("proxy did not present a certificate"))?;
    tlsverifier::spki_pin(cert)
}

fn io_err(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, e.to_string())
}

// --- The tasks ---------------------------------------------------------------

/// What woke the pump this round.
enum Ready {
    Frame(Option<Vec<u8>>),
    Readable,
}

/// The pump task: writes queued datagrams and reads frames from one proxy
/// connection, exclusively owning the socket and the TLS engine.
async fn run_pump(
    client: Arc<Client>,
    conn: Arc<Connection>,
    mut rx: UnboundedReceiver<Vec<u8>>,
    mut io: PumpIo,
    mut stream: TcpStream,
) {
    loop {
        if conn.is_closed() || client.is_closed() {
            break;
        }
        // Deliver frames reassembled before this round (including the first
        // frame that rode in on the handshake burst) without waiting for
        // more socket activity.
        match io.reasm.take_frame() {
            Ok(Some(payload)) => {
                forward_frame(&client, payload).await;
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                if !conn.is_closed() && !client.is_closed() {
                    println!("warning: invalid frame from proxy: {}", e);
                }
                break;
            }
        }
        if io.reasm.eof {
            break;
        }
        let ready = tokio::select! {
            frame = rx.recv() => Ready::Frame(frame),
            _ = stream.readable() => Ready::Readable,
            _ = conn.cancel.notified() => break,
        };
        match ready {
            Ready::Frame(Some(payload)) => {
                if let Err(e) = io.write_frame(&mut stream, &conn.cancel, &payload).await {
                    if !conn.is_closed() && !client.is_closed() {
                        println!("warning: proxy connection write failed: {}", e);
                    }
                    break;
                }
            }
            Ready::Frame(None) => break, // the connection is gone
            Ready::Readable => {
                match io.read_frame(&mut stream, &conn.cancel).await {
                    Ok(Some(payload)) => forward_frame(&client, payload).await,
                    Ok(None) => break,
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => continue, // spurious
                    Err(e) => {
                        if !conn.is_closed() && !client.is_closed() {
                            println!("warning: proxy connection read failed: {}", e);
                        }
                        break;
                    }
                }
            }
        }
    }
    // Detach if we are still the established connection; the relay task
    // reconnects on the next packet.
    if !client.is_closed() {
        let mut state = client.state.lock().unwrap();
        if state.established.as_ref().map(|c| Arc::ptr_eq(c, &conn)) == Some(true) {
            println!("Proxy connection lost; will reconnect on next UDP packet");
            state.established = None;
        }
    }
}

/// Hands a decrypted frame to the locked WireGuard peer, feeding the path
/// race.
async fn forward_frame(client: &Arc<Client>, frame: Vec<u8>) {
    if frame.is_empty() {
        return;
    }
    let target = client.peer.lock().unwrap().clone();
    match target {
        Some(target) => {
            let relay = match client.open(&client.relay).await {
                Ok(sock) => sock,
                Err(e) => {
                    println!("warning: cannot forward datagram to WireGuard: {}", e);
                    return;
                }
            };
            // The race is decided before the datagram is delivered, so the
            // peer observes the path switch atomically with the response.
            // Ordinary transport data must not pay for the atomic
            // read-modify-write on every packet.
            if frame[0] == WG_TYPE_HANDSHAKE_RESPONSE {
                client.on_proxy_response();
            }
            match tokio::time::timeout(UDP_SEND_DEADLINE, relay.send_to(&frame, target)).await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    println!(
                        "warning: failed to forward datagram to WireGuard at {}: {}",
                        target, e
                    );
                }
                Err(_) => {
                    println!(
                        "warning: timed out forwarding datagram to WireGuard at {}",
                        target
                    );
                }
            }
        }
        None => {
            println!(
                "dropping {} B from proxy: no WireGuard peer locked yet",
                frame.len()
            );
        }
    }
}

/// The relay task: receives datagrams from the relay socket, locks onto the
/// peer, and routes them.
async fn run_udp_to_proxy(client: Arc<Client>) {
    let relay = match client.open(&client.relay).await {
        Ok(sock) => sock,
        Err(e) => {
            println!("relay task: {} (not starting)", e);
            return;
        }
    };
    let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
    loop {
        if client.is_closed() {
            break;
        }
        let received = tokio::select! {
            r = relay.recv_from(&mut buf) => match r {
                Ok(x) => Some(x),
                Err(e) => {
                    if !client.is_closed() {
                        client.fail(&format!("UDP receive failed: {}", e));
                    }
                    None
                }
            },
            _ = client.cancel.notified() => None,
        };
        let Some((len, src)) = received else {
            if client.is_closed() {
                break;
            }
            continue;
        };
        let locked = {
            let mut peer = client.peer.lock().unwrap();
            match *peer {
                None => {
                    *peer = Some(src);
                    println!(
                        "Locked onto WireGuard peer {} (only this UDP source is relayed)",
                        src
                    );
                    Some(src)
                }
                Some(p) if p != src => {
                    if len > 0 {
                        println!("dropping UDP datagram from non-locked source {}", src);
                    }
                    None
                }
                Some(p) => Some(p),
            }
        };
        if locked.is_none() {
            continue;
        }
        if client.cfg.direct.is_some() {
            client.route_outgoing(&buf[..len]).await;
        } else {
            client.send_over_proxy(&buf[..len]).await;
        }
    }
    println!("UDP -> proxy task exited");
}

/// The direct-path task: receives datagrams directly from the peer,
/// forwards them to the relay socket, and feeds the path race.
async fn run_direct_to_udp(client: Arc<Client>, addr: SocketAddr) {
    let sock = match client.open(&client.direct).await {
        Ok(sock) => sock,
        Err(e) => {
            println!("direct task: {} (not starting)", e);
            return;
        }
    };
    let relay = match client.open(&client.relay).await {
        Ok(sock) => sock,
        Err(e) => {
            println!("direct task: {} (not starting)", e);
            return;
        }
    };
    let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
    loop {
        if client.is_closed() {
            break;
        }
        let received = tokio::select! {
            r = sock.recv_from(&mut buf) => match r {
                Ok(x) => Some(x),
                Err(e) => {
                    // The only expected failure is a transient one (e.g. while
                    // a network change is settling); it is consumed here and
                    // the loop carries on with the same socket.
                    if client.is_closed() {
                        break;
                    }
                    println!("warning: direct UDP receive failed: {} (carrying on)", e);
                    None
                }
            },
            _ = client.cancel.notified() => None,
        };
        let Some((len, src)) = received else {
            if client.is_closed() {
                break;
            }
            continue;
        };
        // The direct socket is unconnected, so it also receives anything
        // else that happens to address its port; forward only the peer's
        // datagrams.
        if src != addr {
            if len > 0 {
                println!("dropping direct datagram from unexpected source {}", src);
            }
            continue;
        }
        let Some(target) = client.peer.lock().unwrap().clone() else {
            println!("dropping {} B from {}: no WireGuard peer locked yet", len, addr);
            continue;
        };
        // The race is decided before the datagram is delivered, so the
        // peer observes the path switch atomically with the response.
        if buf[0] == WG_TYPE_HANDSHAKE_RESPONSE {
            client.on_udp_response();
        }
        match tokio::time::timeout(UDP_SEND_DEADLINE, relay.send_to(&buf[..len], target)).await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                println!(
                    "warning: failed to forward datagram to WireGuard at {}: {}",
                    target, e
                );
                continue;
            }
            Err(_) => {
                println!("warning: timed out forwarding datagram to WireGuard at {}", target);
                continue;
            }
        }
    }
    println!("Direct UDP -> relay task exited");
}

/// Logs the pin-check outcome and reports whether the observed pin is
/// acceptable: an empty list accepts any certificate, otherwise the pin must
/// match one of the configured keys.
fn pins_match(pin: &str, pinned: &[String]) -> bool {
    if pinned.is_empty() {
        println!("Pinning disabled; accepting certificate with pin {}", pin);
        return true;
    }
    let matched = pinned.iter().any(|p| p == pin);
    if matched {
        println!("Server certificate matched a pinned key");
    } else {
        println!(
            "Server certificate pin {} does not match any pinned key",
            pin
        );
    }
    matched
}

/// Binds a UDP socket of the family of `bind_addr`, with enlarged buffers
/// set while unbound, mirroring wireguard-go's socketBufferSize. Returns the
/// raw socket; the conversion into a tokio socket (which requires a runtime
/// context) happens in `Client::open`.
fn bind_udp_socket(bind_addr: SocketAddr) -> Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, SockAddr, Type};

    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| Error::new(&format!("socket() failed: {}", e)))?;
    // Enlarging the socket buffers can fail on a hostile kernel; it only
    // costs extra drops under burst, never correctness, so log and ignore.
    let rcv = sock.set_recv_buffer_size(SOCKET_BUFFER_SIZE).is_ok();
    let snd = sock.set_send_buffer_size(SOCKET_BUFFER_SIZE).is_ok();
    if !rcv || !snd {
        println!(
            "warning: could not enlarge UDP socket buffers to {} bytes",
            SOCKET_BUFFER_SIZE
        );
    }
    sock.bind(&SockAddr::from(bind_addr))
        .map_err(|e| Error::new(&format!("could not bind the UDP socket: {}", e)))?;
    let std_sock: std::net::UdpSocket = sock.into();
    // tokio refuses to wrap a blocking socket
    std_sock
        .set_nonblocking(true)
        .map_err(|e| Error::new(&format!("could not set the UDP socket nonblocking: {}", e)))?;
    Ok(std_sock)
}

fn wildcard_addr(addr: &SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

// ---------------------------------------------------------------------------
// Tests (host-side; exercise the client against an in-process fake proxy)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket as StdUdpSocket;

    fn relay_cfg(server: SocketAddr, direct: Option<SocketAddr>) -> Config {
        Config {
            relay_bind: "0.0.0.0:0".parse().unwrap(),
            server,
            tls: true,
            tls_hostname: None,
            pinned_pubkeys: vec![],
            direct,
        }
    }

    /// Closes the relay and drops it on a blocking thread: dropping the
    /// tokio runtime the client owns from within an asynchronous context
    /// panics, and the test bodies are asynchronous.
    fn stop_client(client: Arc<Client>) {
        client.close();
        std::thread::spawn(move || drop(client))
            .join()
            .expect("dropping the client panicked");
    }

    async fn server_handshake(
        stream: &mut TcpStream,
        config: &Arc<rustls::ServerConfig>,
        cancel: &Notify,
    ) -> io::Result<(TlsConn, Vec<u8>)> {
        let mut tls = TlsConn::Server(
            rustls::ServerConnection::new(Arc::clone(config))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
        );
        let pre = handshake(stream, &mut tls, cancel).await.map_err(io_err)?;
        Ok((tls, pre))
    }

    /// An in-process wireguard-proxy: a TLS server that frames datagrams to
    /// a UDP socket standing in for the WireGuard peer, and back again.
    async fn start_fake_proxy(
        peer: SocketAddr,
        handshake_delay: Duration,
        datagram_delay: Duration,
        close_after_frames: usize,
    ) -> (SocketAddr, Arc<UdpSocket>) {
        let keypair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["proxy.test".to_string()]).unwrap();
        let cert = params.self_signed(&keypair).unwrap();
        let provider = tlsverifier::crypto_provider();
        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(provider))
                .with_protocol_versions(&rustls::DEFAULT_VERSIONS)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![rustls::pki_types::CertificateDer::from(cert.der().to_vec())],
                    rustls::pki_types::PrivateKeyDer::try_from(keypair.serialize_der()).unwrap(),
                )
                .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let proxy_wg = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_wg_task = Arc::clone(&proxy_wg);

        tokio::spawn(async move {
            let proxy_wg = proxy_wg_task;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                if !handshake_delay.is_zero() {
                    tokio::time::sleep(handshake_delay).await;
                }
                let cancel = Arc::new(Notify::new());
                let Ok(mut io) = async {
                    let mut io = PumpIo::new();
                    let (tls, pre) = server_handshake(&mut stream, &server_config, &cancel).await?;
                    io.tls = Some(tls);
                    io.reasm.plain.extend_from_slice(&pre);
                    Ok::<PumpIo, io::Error>(io)
                }
                .await
                else {
                    return;
                };
                let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
                let mut sent = 0usize;
                'conn: loop {
                    // Deliver the frame that rode in on the client's handshake
                    // burst, if any, without waiting for more activity.
                    match io.reasm.take_frame() {
                        Ok(Some(frame)) => {
                            let _ = proxy_wg.send_to(&frame, peer).await;
                            sent += 1;
                            if close_after_frames > 0 && sent >= close_after_frames {
                                // drop the stream (FIN) so the client notices
                                // the connection is over
                                break 'conn;
                            }
                            continue;
                        }
                        Ok(None) => {}
                        Err(_) => break 'conn,
                    }
                    if io.reasm.eof {
                        break 'conn;
                    }
                    tokio::select! {
                        r = proxy_wg.recv_from(&mut buf) => {
                            match r {
                                Ok((len, _src)) => {
                                    if io.write_frame(&mut stream, &cancel, &buf[..len]).await.is_err() {
                                        break 'conn;
                                    }
                                    sent += 1;
                                    if close_after_frames > 0 && sent >= close_after_frames {
                                        // drop the stream (FIN) so the client
                                        // notices the connection is over
                                        break 'conn;
                                    }
                                }
                                Err(_) => break 'conn,
                            }
                        }
                        _ = stream.readable() => {
                            match io.read_frame(&mut stream, &cancel).await {
                                Ok(Some(frame)) => {
                                    if !datagram_delay.is_zero() {
                                        tokio::time::sleep(datagram_delay).await;
                                    }
                                    let _ = proxy_wg.send_to(&frame, peer).await;
                                    sent += 1;
                                    if close_after_frames > 0 && sent >= close_after_frames {
                                        // drop the stream (FIN) so the client
                                        // notices the connection is over
                                        break 'conn;
                                    }
                                }
                                Ok(None) => break 'conn,
                                Err(_) => break 'conn,
                            }
                        }
                        _ = cancel.notified() => break 'conn,
                    }
                }
            }
        });
        (tcp_addr, Arc::clone(&proxy_wg))
    }

    /// An in-process WireGuard peer: answers handshake initiations sent to it
    /// with a handshake response, and echoes everything else. The socket is
    /// moved into a detached echo thread; it lives until the test process
    /// exits, which is fine for tests.
    fn start_peer_echo(peer: StdUdpSocket) -> SocketAddr {
        let peer_addr = peer.local_addr().unwrap();
        std::thread::spawn(move || {
            let _ = peer.set_read_timeout(Some(Duration::from_millis(100)));
            let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
            loop {
                match peer.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        let mut out = buf[..n].to_vec();
                        if out.first() == Some(&WG_TYPE_HANDSHAKE_INITIATION) {
                            out[0] = WG_TYPE_HANDSHAKE_RESPONSE;
                        }
                        if peer.send_to(&out, src).is_err() {
                            return;
                        }
                    }
                    // This std reports an expired read timeout as WouldBlock,
                    // so both kinds mean "no datagram yet".
                    Err(ref e)
                        if e.kind() == ErrorKind::TimedOut
                            || e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => return,
                }
            }
        });
        peer_addr
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_forwards_datagrams_over_proxy() {
        // The test-side stand-in for the WireGuard peer.
        let wg = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        wg.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let (tcp_addr, proxy_wg) =
            start_fake_proxy(wg.local_addr().unwrap(), Duration::ZERO, Duration::ZERO, 0).await;

        let client = Client::new(relay_cfg(tcp_addr, None)).unwrap();
        assert!(client.start());

        // Push a "handshake initiation" into the relay the way BoringTun does.
        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        sender.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let relay = client.relay_endpoint().unwrap();
        let mut initiation = vec![1u8; 64];
        initiation[1..].fill(0);
        sender.send_to(&initiation, relay).unwrap();

        // The fake proxy relays it to the "peer" socket.
        let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
        let (n, _) = wg.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &initiation);

        // Answer the way the peer would; the client must forward it to the
        // locked peer.
        let mut response = vec![2u8; 64];
        response[1..].fill(0xAB);
        wg.send_to(&response, proxy_wg.local_addr().unwrap()).unwrap();
        let (n, from) = sender.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &response);
        // The relay socket is bound to the wildcard address, so the source
        // of the answer carries the loopback IP; only the port is stable.
        assert_eq!(from.port(), relay.port());

        // Without a direct path the race is never opened, so the active path
        // stays NONE; the observed pin is recorded either way.
        assert_eq!(client.active_path(), ACTIVE_NONE);
        assert!(client.server_pin().is_some());

        stop_client(client);
        drop(proxy_wg);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pin_mismatch_drops_packets_but_records_pin() {
        let wg = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        wg.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (tcp_addr, _proxy_wg) =
            start_fake_proxy(wg.local_addr().unwrap(), Duration::ZERO, Duration::ZERO, 0).await;

        let mut cfg = relay_cfg(tcp_addr, None);
        cfg.pinned_pubkeys =
            vec!["sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()];
        let client = Client::new(cfg).unwrap();
        assert!(client.start());

        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let relay = client.relay_endpoint().unwrap();
        sender.send_to(&[1u8, 0, 0, 0], relay).unwrap();

        // The connection is attempted, fails pin verification, and the packet
        // is dropped; the observed pin is still recorded.
        let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
        assert!(wg.recv_from(&mut buf).is_err(), "no datagram may be relayed");
        assert!(client.server_pin().is_some());

        stop_client(client);
        drop(_proxy_wg);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn direct_udp_wins_the_handshake_race() {
        // The peer: answers handshake initiations sent to it directly,
        // instantly.
        let peer = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = start_peer_echo(peer);

        // The proxy path is made to answer late, so the direct answer always
        // wins the race.
        let (tcp_addr, _proxy_wg) =
            start_fake_proxy(
                "127.0.0.1:9".parse().unwrap(),
                Duration::from_millis(200),
                Duration::from_millis(200),
                0,
            )
            .await;

        let client = Client::new(relay_cfg(tcp_addr, Some(peer_addr))).unwrap();
        assert!(client.start());

        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        sender.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let relay = client.relay_endpoint().unwrap();
        let mut initiation = vec![1u8; 64];
        initiation[1..].fill(0);
        sender.send_to(&initiation, relay).unwrap();

        // The direct answer is relayed to the locked peer.
        let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
        let (n, _) = sender.recv_from(&mut buf).unwrap();
        assert_eq!(n, 64);
        assert_eq!(buf[0], WG_TYPE_HANDSHAKE_RESPONSE);

        // UDP won the race: no pin was recorded.
        assert_eq!(client.active_path(), ACTIVE_UDP);
        assert!(client.server_pin().is_none());

        // A non-handshake packet now flows only over the winning direct path.
        let mut data = vec![3u8; 40];
        data[1..].fill(0x5A);
        sender.send_to(&data, relay).unwrap();
        let (n, _) = sender.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &data);

        stop_client(client);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_wins_the_handshake_race() {
        // The direct "peer" swallows everything: a bound socket nobody reads.
        let blackhole = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();

        // The fake proxy's "peer" is a responder socket: answers initiations,
        // echoes data.
        let peer = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = start_peer_echo(peer);

        let (tcp_addr, _proxy_wg) =
            start_fake_proxy(peer_addr, Duration::ZERO, Duration::ZERO, 0).await;

        let client = Client::new(relay_cfg(tcp_addr, Some(blackhole_addr))).unwrap();
        assert!(client.start());

        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        sender.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let relay = client.relay_endpoint().unwrap();
        let mut initiation = vec![1u8; 64];
        initiation[1..].fill(0);
        sender.send_to(&initiation, relay).unwrap();

        // The initiation goes direct (swallowed) and over the proxy; the
        // proxy path's answer comes back to the sender.
        let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
        let (n, _) = sender.recv_from(&mut buf).unwrap();
        assert_eq!(n, 64);
        assert_eq!(buf[0], WG_TYPE_HANDSHAKE_RESPONSE);

        // The proxy won the race and its certificate pin was recorded.
        assert_eq!(client.active_path(), ACTIVE_PROXY);
        assert!(client.server_pin().is_some());

        // Data now flows over the proxy only.
        let mut data = vec![3u8; 40];
        data[1..].fill(0x77);
        sender.send_to(&data, relay).unwrap();
        let (n, _) = sender.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &data);

        stop_client(client);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reconnects_after_proxy_closes() {
        // The proxy closes the connection after relaying the first two frames
        // (the initiation and its response).
        let wg = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        wg.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let (tcp_addr, proxy_wg) =
            start_fake_proxy(wg.local_addr().unwrap(), Duration::ZERO, Duration::ZERO, 2).await;

        let client = Client::new(relay_cfg(tcp_addr, None)).unwrap();
        assert!(client.start());

        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        sender.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let relay = client.relay_endpoint().unwrap();
        let mut initiation = vec![1u8; 64];
        initiation[1..].fill(0);
        sender.send_to(&initiation, relay).unwrap();

        // First exchange over the first connection.
        let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
        let (n, _) = wg.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &initiation);
        let mut response = vec![2u8; 64];
        response[1..].fill(0xEE);
        wg.send_to(&response, proxy_wg.local_addr().unwrap()).unwrap();
        let (n, _) = sender.recv_from(&mut buf).unwrap();
        assert_eq!(n, 64);
        assert_eq!(buf[0], WG_TYPE_HANDSHAKE_RESPONSE);

        // Give the pump time to notice the closed connection and detach it.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // A new handshake must re-establish the connection.
        let mut initiation2 = vec![1u8; 64];
        initiation2[1..].fill(0x07);
        sender.send_to(&initiation2, relay).unwrap();
        let (n, _) = wg.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &initiation2);
        let mut response2 = vec![2u8; 64];
        response2[1..].fill(0xFF);
        wg.send_to(&response2, proxy_wg.local_addr().unwrap()).unwrap();
        let (n, _) = sender.recv_from(&mut buf).unwrap();
        assert_eq!(n, 64);
        assert_eq!(buf[0], WG_TYPE_HANDSHAKE_RESPONSE);

        stop_client(client);
        drop(proxy_wg);
    }

    #[test]
    fn sni_derivation() {
        let server = "127.0.0.1:51821".parse().unwrap();
        let cfg = Config {
            relay_bind: "0.0.0.0:0".parse().unwrap(),
            server,
            tls: true,
            tls_hostname: Some("  proxy.example.com ".into()),
            pinned_pubkeys: vec![],
            direct: None,
        };
        assert_eq!(cfg.sni().as_deref(), Some("proxy.example.com"));
        let cfg = Config {
            relay_bind: "0.0.0.0:0".parse().unwrap(),
            server,
            tls: true,
            tls_hostname: Some("198.51.100.7".into()),
            pinned_pubkeys: vec![],
            direct: None,
        };
        assert_eq!(cfg.sni(), None, "IP literals are not valid SNI names");
        let cfg = Config {
            relay_bind: "0.0.0.0:0".parse().unwrap(),
            server,
            tls: true,
            tls_hostname: None,
            pinned_pubkeys: vec![],
            direct: None,
        };
        assert_eq!(cfg.sni(), None);
    }

    #[test]
    fn reasm_returns_complete_frames_in_order() {
        let mut r = Reasm::new();
        let mut plain = Vec::new();
        plain.extend_from_slice(&frame(b"hello"));
        plain.extend_from_slice(&frame(b"world!"));
        r.plain = plain;
        assert_eq!(r.take_frame().unwrap().unwrap(), b"hello");
        assert_eq!(r.take_frame().unwrap().unwrap(), b"world!");
        assert_eq!(r.take_frame().unwrap(), None);
    }

    #[test]
    fn reasm_survives_split_delivery() {
        let mut r = Reasm::new();
        let full = frame(&[0u8; MAX_DATAGRAM_LEN]);
        let mut delivered = 0usize;
        for chunk in full.chunks(7) {
            r.plain.extend_from_slice(chunk);
            delivered += chunk.len();
            if delivered < full.len() {
                assert_eq!(r.take_frame().unwrap(), None, "frame must not complete early");
            }
        }
        assert_eq!(r.take_frame().unwrap().unwrap().len(), MAX_DATAGRAM_LEN);
    }

    #[test]
    fn reasm_rejects_invalid_lengths() {
        let mut r = Reasm::new();
        r.plain.extend_from_slice(&[0u8; 2]);
        assert!(r
            .take_frame()
            .unwrap_err()
            .to_string()
            .contains("invalid datagram length 0"));
        let mut r = Reasm::new();
        r.plain.extend_from_slice(&[0xFF, 0xFF, 0x00]); // 65535 > MAX_DATAGRAM_LEN
        assert!(r.take_frame().unwrap_err().to_string().contains("invalid datagram length"));
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + payload.len());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }
}

use std::thread;
use std::net::SocketAddr;
use crate::error::Result;
use crate::*;

use std::net::TcpListener;
use std::io::{Write, Read};

#[cfg(any(feature = "tls", feature = "openssl_vendored"))]
#[path = ""]
mod tls {
    pub mod openssl;
    pub use super::tls::openssl::{TlsStream, TlsListener};
}

#[cfg(not(any(feature = "tls", feature = "openssl_vendored")))]
#[path = ""]
mod tls {
    pub mod notls;
    pub use super::tls::notls::{TlsStream, TlsListener};
}

use tls::{TlsStream, TlsListener};

/// Suffix (including the leading space) appended to the per-packet debug logs so the two
/// proxy ends can be correlated: the base64-encoded SHA-1 of the datagram payload. SHA-1 is
/// used only as a diagnostic label here, never for anything security related.
#[cfg(any(feature = "tls", feature = "openssl_vendored"))]
fn packet_hash_suffix(data: &[u8]) -> String {
    let mut sha1 = openssl::sha::Sha1::new();
    sha1.update(data);
    format!(" sha1 {}", openssl::base64::encode_block(&sha1.finish()))
}

/// Without a TLS/openssl build there is no crypto available, so the hash is compiled out
/// and the per-packet log lines keep their original format.
#[cfg(not(any(feature = "tls", feature = "openssl_vendored")))]
fn packet_hash_suffix(_data: &[u8]) -> String {
    String::new()
}

pub struct TcpUdpPipe<T: Write + Read + TryClone<T> + Send + 'static> {
    buf: [u8; MAX_DATAGRAM_LEN + 2], // MAX_DATAGRAM_LEN + 2 for the length prefix
    tcp_stream: T,
    udp_socket: UdpSocket,
    udp_peer: Option<SocketAddr>, // remote end of the udp side (wg peer / wg server)
    tcp_peer: Option<SocketAddr>, // remote end of the tcp/tls side (the other proxy end)
}

impl<T: Write + Read + TryClone<T> + Send + 'static> TcpUdpPipe<T> {
    pub fn new(tcp_stream: T, udp_socket: UdpSocket, tcp_peer: Option<SocketAddr>, udp_peer: Option<SocketAddr>) -> TcpUdpPipe<T> {
        TcpUdpPipe {
            tcp_stream,
            udp_socket,
            buf: [0u8; MAX_DATAGRAM_LEN + 2],
            udp_peer,
            tcp_peer,
        }
    }

    pub fn try_clone(&self) -> Result<TcpUdpPipe<T>> {
        Ok(TcpUdpPipe::new(
            self.tcp_stream.try_clone()?,
            self.udp_socket.try_clone()?,
            self.tcp_peer,
            self.udp_peer,
        ))
    }

    pub fn shuffle_after_first_udp(&mut self) -> Result<usize> {
        let (len, src_addr) = self.udp_socket.recv_from(&mut self.buf[2..])?;

        println!("first packet from {}, connecting to that", src_addr);
        self.udp_socket.connect(src_addr)?;
        self.udp_peer = Some(src_addr);

        self.send_udp(len)?;

        self.shuffle()
    }

    pub fn shuffle(&mut self) -> Result<usize> {
        let mut udp_pipe_clone = self.try_clone()?;
        thread::spawn(move || loop {
            if let Err(e) = udp_pipe_clone.udp_to_tcp() {
                println!("error forwarding udp to tls: {}", e);
                break;
            }
        });

        loop {
            self.tcp_to_udp()?;
        }
    }

    pub fn udp_to_tcp(&mut self) -> Result<()> {
        let len = self.udp_socket.recv(&mut self.buf[2..])?;
        self.send_udp(len)?;
        Ok(())
    }

    fn send_udp(&mut self, len: usize) -> Result<()> {
        println!("packet {} udp > tls {} len {}{}",
                 crate::fmt_sockaddr(self.udp_peer), crate::fmt_sockaddr(self.tcp_peer), len,
                 packet_hash_suffix(&self.buf[2..2 + len]));

        self.buf[0] = ((len >> 8) & 0xFF) as u8;
        self.buf[1] = (len & 0xFF) as u8;

        self.tcp_stream.write_all(&self.buf[..len + 2])?;
        // push every complete [len][payload] frame out immediately
        self.tcp_stream.flush()?;
        Ok(())
    }

    pub fn tcp_to_udp(&mut self) -> Result<usize> {
        self.tcp_stream.read_exact(&mut self.buf[..2])?;
        let len = ((self.buf[0] as usize) << 8) + self.buf[1] as usize;
        if len == 0 || len > MAX_DATAGRAM_LEN {
            return Err(crate::error::Error::new(&format!("invalid frame length: {}", len)));
        }
        self.tcp_stream.read_exact(&mut self.buf[..len])?;
        println!("packet {} tls > udp {} len {}{}",
                 crate::fmt_sockaddr(self.tcp_peer), crate::fmt_sockaddr(self.udp_peer), len,
                 packet_hash_suffix(&self.buf[..len]));
        Ok(self.udp_socket.send(&self.buf[..len])?)

        //let sent = udp_socket.send_to(&buf[..len], &self.udp_target)?;
        //assert_eq!(sent, len);
    }
}

pub trait TryClone<T> {
    fn try_clone(&self) -> Result<T>;
}

impl TryClone<UdpSocket> for UdpSocket {
    fn try_clone(&self) -> Result<UdpSocket> {
        Ok(self.try_clone()?)
    }
}

impl TryClone<TcpStream> for TcpStream {
    fn try_clone(&self) -> Result<TcpStream> {
        Ok(self.try_clone()?)
    }
}

impl ProxyClient {

    pub fn start(&self) -> Result<usize> {
        let tcp_stream = self.tcp_connect()?;
        let tcp_peer = tcp_stream.peer_addr().ok();

        let udp_socket = self.udp_connect()?;
        let udp_peer = udp_socket.peer_addr().ok();

        // we want to wait for first udp packet from client first, to set the target to respond to
        TcpUdpPipe::new(tcp_stream, udp_socket, tcp_peer, udp_peer).shuffle_after_first_udp()
    }

    pub fn start_tls(&self, hostname: Option<&str>, pinnedpubkey: Option<&str>) -> Result<usize> {
        let tcp_stream = self.tcp_connect()?;
        let tcp_peer = tcp_stream.peer_addr().ok();

        let tcp_stream = TlsStream::client(hostname, pinnedpubkey, tcp_stream)?;

        let udp_socket = self.udp_connect()?;
        let udp_peer = udp_socket.peer_addr().ok();

        // we want to wait for first udp packet from client first, to set the target to respond to
        TcpUdpPipe::new(tcp_stream, udp_socket, tcp_peer, udp_peer).shuffle_after_first_udp()
    }
}

impl ProxyServer {

    pub fn start(&self) -> Result<()> {
        let listener = TcpListener::bind(&self.tcp_host)?;
        println!("Listening for connections on {}", &self.tcp_host);

        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    if let Ok(addr) = stream.peer_addr() {
                        println!("Connection from {}", addr);
                    }
                    // disable Nagle's algorithm so small wireguard datagrams are sent immediately
                    stream.set_nodelay(true)?;
                    let client_handler = self.client_handler.clone();
                    if let Err(e) = client_handler.set_tcp_options(&stream) {
                        println!("cannot set tcp options: {}", e);
                    }

                    thread::spawn(move || {
                        if let Err(e) = client_handler.handle_client(stream) {
                            println!("error handling connection: {}", e);
                        }
                    });
                }
                Err(e) => {
                    println!("Unable to connect: {}", e);
                }
            }
        }
        Ok(())
    }

    pub fn start_tls(&self, tls_key: &str, tls_cert: &str) -> Result<()> {
        let tls_listener = Arc::new(TlsListener::new(tls_key, tls_cert)?);

        let listener = TcpListener::bind(&self.tcp_host)?;
        println!("Listening for TLS connections on {}", &self.tcp_host);

        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    if let Ok(addr) = stream.peer_addr() {
                        println!("Connection from {}", addr);
                    }
                    // disable Nagle's algorithm so small wireguard datagrams are sent immediately
                    stream.set_nodelay(true)?;
                    let client_handler = self.client_handler.clone();
                    if let Err(e) = client_handler.set_tcp_options(&stream) {
                        println!("cannot set tcp options: {}", e);
                    }

                    let tls_listener = tls_listener.clone();
                    thread::spawn(move || {
                        let stream = match tls_listener.wrap(stream) {
                            Ok(stream) => stream,
                            Err(e) => {
                                println!("cannot wrap with tls: {}", e);
                                return;
                            }
                        };
                        if let Err(e) = client_handler.handle_client_tls(stream) {
                            println!("error handling connection: {}", e);
                        }
                    });
                }
                Err(e) => {
                    println!("Unable to connect: {}", e);
                }
            }
        }
        Ok(())
    }
}

impl ProxyServerClientHandler {

    pub fn set_tcp_options(&self, tcp_stream: &TcpStream) -> Result<()> {
        Ok(tcp_stream.set_read_timeout(self.socket_timeout)?)
    }

    pub fn handle_client(&self, tcp_stream: TcpStream) -> Result<usize> {
        let tcp_peer = tcp_stream.peer_addr().ok();
        let udp_socket = self.udp_bind()?;
        let udp_peer = udp_socket.peer_addr().ok();
        TcpUdpPipe::new(tcp_stream, udp_socket, tcp_peer, udp_peer).shuffle()
    }

    pub fn handle_client_tls(&self, tcp_stream: TlsStream) -> Result<usize> {
        let udp_socket = self.udp_bind()?;
        let udp_peer = udp_socket.peer_addr().ok();
        TcpUdpPipe::new(tcp_stream, udp_socket, None, udp_peer).shuffle()
    }
}
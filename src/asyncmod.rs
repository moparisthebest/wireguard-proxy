use std::convert::TryFrom;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::runtime::Runtime;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use base64::Engine as _;

use crate::error;
use crate::error::Result;
use crate::*;

pub struct TcpUdpPipe<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    buf: [u8; MAX_DATAGRAM_LEN + 2], // MAX_DATAGRAM_LEN + 2 for the length prefix
    tcp_stream: T,
    udp_socket: UdpSocket,
    udp_peer: Option<SocketAddr>, // remote end of the udp side (wg peer / wg server)
    tcp_peer: Option<SocketAddr>, // remote end of the tcp/tls side (the other proxy end)
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> TcpUdpPipe<T> {

    pub fn new(tcp_stream: T, udp_socket: UdpSocket, tcp_peer: Option<SocketAddr>, udp_peer: Option<SocketAddr>) -> TcpUdpPipe<T> {
        TcpUdpPipe {
            tcp_stream,
            udp_socket,
            buf: [0u8; MAX_DATAGRAM_LEN + 2],
            udp_peer,
            tcp_peer,
        }
    }

    pub async fn shuffle_after_first_udp(mut self) -> Result<usize> {
        let (len, src_addr) = self.udp_socket.recv_from(&mut self.buf[2..]).await?;

        println!("first packet from {}, connecting to that", src_addr);
        self.udp_socket.connect(src_addr).await?;
        self.udp_peer = Some(src_addr);

        send_udp(&mut self.buf, &mut self.tcp_stream, len).await?;
        #[cfg(feature = "trace")]
        println!("packet {} udp > tls {} len {}{}",
                 crate::fmt_sockaddr(self.udp_peer), crate::fmt_sockaddr(self.tcp_peer), len,
                 packet_hash_suffix(&self.buf[2..2 + len]));

        self.shuffle().await
    }

    pub async fn shuffle(self) -> Result<usize> {
        // todo: investigate https://docs.rs/tokio/latest/tokio/net/struct.TcpStream.html#method.into_split
        // copy the (Copy) buffer out first, so the spawned task and closure below don't capture the
        // partially-moved `self`
        let buf = self.buf;
        // kept unconditional so the peer fields are always read; only used by trace logging
        #[cfg_attr(not(feature = "trace"), allow(unused_variables))]
        let udp_peer = self.udp_peer;
        #[cfg_attr(not(feature = "trace"), allow(unused_variables))]
        let tcp_peer = self.tcp_peer;
        let (mut tcp_rd, mut tcp_wr) = tokio::io::split(self.tcp_stream);
        // tokio 1.x UdpSocket methods all take &self, so share it between tasks with an Arc
        let udp_socket = Arc::new(self.udp_socket);
        let udp_rd = udp_socket.clone();
        let mut recv_buf = buf; // or zeroed or?

        tokio::spawn(async move {
            loop {
                let len = match udp_rd.recv(&mut recv_buf[2..]).await {
                    Ok(len) => len,
                    Err(e) => {
                        println!("error reading udp: {}", e);
                        break;
                    }
                };
                #[cfg(feature = "trace")]
                println!("packet {} udp > tls {} len {}{}",
                         crate::fmt_sockaddr(udp_peer), crate::fmt_sockaddr(tcp_peer), len,
                         packet_hash_suffix(&recv_buf[2..2 + len]));
                if let Err(e) = send_udp(&mut recv_buf, &mut tcp_wr, len).await {
                    println!("error forwarding udp to tls: {}", e);
                    break;
                }
            }
        });

        let mut send_buf = buf; // or zeroed or?

        loop {
            tcp_rd.read_exact(&mut send_buf[..2]).await?;
            let len = ((send_buf[0] as usize) << 8) + send_buf[1] as usize;
            if len == 0 || len > MAX_DATAGRAM_LEN {
                return Err(error::Error::new(&format!("invalid frame length: {}", len)));
            }
            tcp_rd.read_exact(&mut send_buf[..len]).await?;
            #[cfg(feature = "trace")]
            println!("packet {} tls > udp {} len {}{}",
                     crate::fmt_sockaddr(tcp_peer), crate::fmt_sockaddr(udp_peer), len,
                     packet_hash_suffix(&send_buf[..len]));
            udp_socket.send(&send_buf[..len]).await?;
        }
    }
}

async fn send_udp<T: AsyncWrite + Unpin + 'static>(buf: &mut [u8; MAX_DATAGRAM_LEN + 2], tcp_stream: &mut T, len: usize) -> Result<()> {
    buf[0] = ((len >> 8) & 0xFF) as u8;
    buf[1] = (len & 0xFF) as u8;

    tcp_stream.write_all(&buf[..len + 2]).await?;
    // push every complete [len][payload] frame out immediately
    tcp_stream.flush().await?;
    Ok(())
}

// tokio 1.x requires sockets handed to it via from_std to be nonblocking
fn async_tcp_stream(stream: std::net::TcpStream) -> Result<tokio::net::TcpStream> {
    stream.set_nonblocking(true)?;
    Ok(tokio::net::TcpStream::from_std(stream)?)
}

fn async_udp_socket(socket: std::net::UdpSocket) -> Result<UdpSocket> {
    socket.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(socket)?)
}

impl ProxyClient {

    pub async fn start_async(&self) -> Result<usize> {
        let tcp_stream = self.tcp_connect()?;
        let tcp_peer = tcp_stream.peer_addr().ok();

        let udp_socket = self.udp_connect()?;
        let udp_peer = udp_socket.peer_addr().ok();

        TcpUdpPipe::new(async_tcp_stream(tcp_stream)?, async_udp_socket(udp_socket)?, tcp_peer, udp_peer)
            .shuffle_after_first_udp().await
    }

    pub fn start(&self) -> Result<usize> {
        let rt = Runtime::new()?;

        rt.block_on(async {
            self.start_async().await
        })
    }

    pub async fn start_tls_async(&self, hostname: Option<&str>, pinnedpubkey: Option<&str>) -> Result<usize> {
        let tcp_stream = self.tcp_connect()?;
        let tcp_peer = tcp_stream.peer_addr().ok();
        let tcp_stream = async_tcp_stream(tcp_stream)?;

        use tokio_rustls::{ TlsConnector, rustls::ClientConfig };

        // make sure a rustls crypto provider is installed before building a config
        let provider = install_crypto_provider();

        let verifier: Arc<dyn ServerCertVerifier> = match pinnedpubkey {
            Some(pinnedpubkey) => Arc::new(PinnedpubkeyCertVerifier { pinnedpubkey: pinnedpubkey.to_owned(), signature_verifier: DummyCertVerifier { provider } }),
            None => Arc::new(DummyCertVerifier { provider }),
        };

        let mut config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        let hostname = match hostname.and_then(|hostname| ServerName::try_from(hostname.to_owned()).ok()) {
            Some(hostname) => hostname,
            None => {
                config.enable_sni = false;
                // rustls requires *some* server name even when SNI is disabled;
                // this literal is fixed, so parsing can only fail if it never
                // would in a valid build, but handle it gracefully anyway
                ServerName::try_from("dummy.hostname")
                    .map_err(|e| error::Error::new(&format!("could not build dummy hostname: {}", e)))?
            },
        };
        //println!("hostname: {:?}", hostname);

        let connector = TlsConnector::from(Arc::new(config));

        let tcp_stream = connector.connect(hostname, tcp_stream).await?;

        let udp_socket = self.udp_connect()?;
        let udp_peer = udp_socket.peer_addr().ok();

        // we want to wait for first udp packet from client first, to set the target to respond to
        TcpUdpPipe::new(tcp_stream, async_udp_socket(udp_socket)?, tcp_peer, udp_peer)
            .shuffle_after_first_udp().await
    }

    pub fn start_tls(&self, hostname: Option<&str>, pinnedpubkey: Option<&str>) -> Result<usize> {
        let rt = Runtime::new()?;

        rt.block_on(async {
            self.start_tls_async(hostname, pinnedpubkey).await
        })
    }
}

/// Installs and returns the process-wide rustls crypto provider selected by our features.
fn install_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use std::sync::OnceLock;

    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();

    PROVIDER.get_or_init(|| {
        #[cfg(feature = "ring")]
        use rustls::crypto::ring as provider;
        #[cfg(feature = "aws-lc-rs")]
        use rustls::crypto::aws_lc_rs as provider;

        let provider = provider::default_provider();
        match provider.clone().install_default() {
            Ok(()) => Arc::new(provider),
            // if something else already installed a provider, use that one instead
            Err(already_installed) => already_installed,
        }
    }).clone()
}

/// Wraps `content` in a DER SEQUENCE (tag 0x30) header, this is what webpki strips off.
fn der_wrap_sequence(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(0x30);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(feature = "ring")]
fn sha256(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, data).as_ref().to_vec()
}

#[cfg(feature = "aws-lc-rs")]
fn sha256(data: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref().to_vec()
}

#[cfg(all(feature = "trace", feature = "ring"))]
fn sha1(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
}

#[cfg(all(feature = "trace", feature = "aws-lc-rs"))]
fn sha1(data: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
}

/// Suffix (including the leading space) appended to the per-packet trace logs so the two
/// proxy ends can be correlated: the base64-encoded SHA-1 of the datagram payload. SHA-1 is
/// used only as a diagnostic label here, never for anything security related.
#[cfg(feature = "trace")]
fn packet_hash_suffix(data: &[u8]) -> String {
    format!(" sha1 {}", base64::engine::general_purpose::STANDARD.encode(sha1(data)))
}

#[derive(Debug)]
struct DummyCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for DummyCertVerifier {
    fn verify_server_cert(&self,
                          _end_entity: &CertificateDer<'_>,
                          _intermediates: &[CertificateDer<'_>],
                          _server_name: &ServerName<'_>,
                          _ocsp_response: &[u8],
                          _now: UnixTime) -> core::result::Result<ServerCertVerified, rustls::Error> {
        // verify nothing, subject to MITM
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self,
                              message: &[u8],
                              cert: &CertificateDer<'_>,
                              dss: &DigitallySignedStruct) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self,
                              message: &[u8],
                              cert: &CertificateDer<'_>,
                              dss: &DigitallySignedStruct) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedpubkeyCertVerifier {
    pinnedpubkey: String,
    signature_verifier: DummyCertVerifier,
}

impl ServerCertVerifier for PinnedpubkeyCertVerifier {
    fn verify_server_cert(&self,
                          end_entity: &CertificateDer<'_>,
                          _intermediates: &[CertificateDer<'_>],
                          _server_name: &ServerName<'_>,
                          _ocsp_response: &[u8],
                          _now: UnixTime) -> core::result::Result<ServerCertVerified, rustls::Error> {
        // we aren't validating a chain at all here, we only parse the leaf cert to extract
        // its SubjectPublicKeyInfo and compare it against --pinnedpubkey
        let cert = webpki::anchor_from_trusted_cert(end_entity)
            .map_err(|e| rustls::Error::General(format!("invalid certificate: {}", e)))?;

        // webpki returns the contents of the SubjectPublicKeyInfo SEQUENCE without the outer
        // SEQUENCE tag+length header, re-add it to get the full DER that curl (and openssl)
        // hash into a pinnedpubkey
        let pubkey = der_wrap_sequence(cert.subject_public_key_info.as_ref());
        let pubkey = sha256(&pubkey);
        let pubkey = base64::engine::general_purpose::STANDARD.encode(pubkey);
        let pubkey = ["sha256//", &pubkey].join("");

        for key in self.pinnedpubkey.split(";") {
            if key == pubkey {
                return Ok(ServerCertVerified::assertion());
            }
        }

        Err(rustls::Error::General(format!("pubkey '{}' not found in allowed list '{}'", pubkey, self.pinnedpubkey)))
    }

    fn verify_tls12_signature(&self,
                              message: &[u8],
                              cert: &CertificateDer<'_>,
                              dss: &DigitallySignedStruct) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.signature_verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self,
                              message: &[u8],
                              cert: &CertificateDer<'_>,
                              dss: &DigitallySignedStruct) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.signature_verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signature_verifier.supported_verify_schemes()
    }
}

impl ProxyServer {

    pub async fn start_async(&self) -> Result<()> {
        let listener = tokio::net::TcpListener::bind(&self.tcp_host).await?;
        println!("Listening for connections on {}", &self.tcp_host);

        loop {
            let (stream, addr) = listener.accept().await?;
            println!("Connection from {}", addr);
            // disable Nagle's algorithm so small wireguard datagrams are sent immediately
            stream.set_nodelay(true)?;
            let client_handler = self.client_handler.clone();
            tokio::spawn(async move {
                if let Err(e) = client_handler.handle_client_async(stream, Some(addr)).await {
                    println!("error handling connection: {}", e);
                }
            });
        }
    }

    pub fn start(&self) -> Result<()> {
        let rt = Runtime::new()?;

        rt.block_on(async {
            self.start_async().await
        })
    }

    pub async fn start_tls_async(&self, tls_key: &str, tls_cert: &str) -> Result<()> {

        use std::fs::File;
        use std::io::{self, BufReader};

        // make sure a rustls crypto provider is installed before building a config
        install_crypto_provider();

        let tls_cert = rustls_pemfile::certs(&mut BufReader::new(File::open(tls_cert)?))
            .collect::<core::result::Result<Vec<_>, io::Error>>()?;
        let tls_key = rustls_pemfile::private_key(&mut BufReader::new(File::open(tls_key)?))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid key"))?;

        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(tls_cert, tls_key)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

        let listener = tokio::net::TcpListener::bind(&self.tcp_host).await?;
        println!("Listening for TLS connections on {}", &self.tcp_host);

        loop {
            let (stream, addr) = listener.accept().await?;
            println!("Connection from {}", addr);
            // disable Nagle's algorithm so small wireguard datagrams are sent immediately
            stream.set_nodelay(true)?;
            let client_handler = self.client_handler.clone();
            let acceptor = acceptor.clone();

            tokio::spawn(async move {
                let stream = match acceptor.accept(stream).await {
                    Ok(stream) => stream,
                    Err(e) => {
                        println!("failed to wrap with TLS: {}", e);
                        return;
                    }
                };

                if let Err(e) = client_handler.handle_client_async(stream, Some(addr)).await {
                    println!("error handling connection: {}", e);
                }
            });
        }
    }

    pub fn start_tls(&self, tls_key: &str, tls_cert: &str) -> Result<()> {
        let rt = Runtime::new()?;

        rt.block_on(async {
            self.start_tls_async(tls_key, tls_cert).await
        })
    }
}

impl ProxyServerClientHandler {

    pub async fn handle_client_async<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(&self, tcp_stream: T, tcp_peer: Option<SocketAddr>) -> Result<usize> {
        let udp_socket = self.udp_bind()?;
        let udp_peer = udp_socket.peer_addr().ok();
        TcpUdpPipe::new(tcp_stream,
                        async_udp_socket(udp_socket)?,
                        tcp_peer,
                        udp_peer
        ).shuffle().await
    }
}

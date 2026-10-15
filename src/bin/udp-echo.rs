#![forbid(unsafe_code)]

//! A stand-in for a WireGuard peer, for testing the "try UDP first" race:
//! answers a handshake initiation (type 1) with a handshake response (type
//! 2, otherwise identical), and echoes everything else back to its source.

use std::env;
use std::net::{SocketAddr, UdpSocket};
use std::process::exit;
use wireguard_proxy::{Args, MAX_DATAGRAM_LEN};

const WG_TYPE_HANDSHAKE_INITIATION: u8 = 1;
const WG_TYPE_HANDSHAKE_RESPONSE: u8 = 2;

fn main() {
    let raw_args = env::args().collect();
    let args = Args::new(&raw_args);

    if args.flag("-V") || args.flag("--version") {
        println!("udp-echo {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.flag("-h") || args.flag("--help") {
        println!(r#"usage: udp-echo [options...]
 A stand-in for a WireGuard peer, for testing the "try UDP first" race:
 answers a handshake initiation (type 1) with a handshake response
 (type 2, otherwise identical), and echoes everything else back to its
 source.
  -h, --help                      print this usage text
  -V, --version                   show the version and quit
  -uh, --udp-host <ip:port>       UDP host to bind, default: 127.0.0.1:51823
  --no-initiation-respond         swallow type 1 packets instead of answering"#);
        return;
    }

    let bind: SocketAddr = args
        .get_str(&["-uh", "--udp-host"], "127.0.0.1:51823")
        .parse()
        .unwrap_or_else(|e| {
            println!("invalid udp host: {}", e);
            exit(1);
        });
    let respond = !args.flag("--no-initiation-respond");

    let sock = UdpSocket::bind(bind).unwrap_or_else(|e| {
        println!("cannot bind {}: {}", bind, e);
        exit(1);
    });
    println!("udp-echo bound to {}, responding to initiations: {}", bind, respond);

    let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
    loop {
        let (len, src) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) => {
                println!("recv failed: {}", e);
                exit(1);
            }
        };
        let mut out = buf[..len].to_vec();
        match out.first() {
            Some(&WG_TYPE_HANDSHAKE_INITIATION) if respond => {
                out[0] = WG_TYPE_HANDSHAKE_RESPONSE;
            }
            Some(&WG_TYPE_HANDSHAKE_INITIATION) => {
                continue; // swallow the initiation
            }
            _ => {}
        }
        if sock.send_to(&out, src).is_err() {
            exit(1);
        }
    }
}

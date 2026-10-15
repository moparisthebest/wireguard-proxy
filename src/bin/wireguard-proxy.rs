#![forbid(unsafe_code)]

use std::env;
use wireguard_proxy::{Args, ProxyClient, ProxyServer};

fn main() {
    let raw_args = env::args().collect();
    let args = Args::new(&raw_args);

    if args.flag("-V") || args.flag("--version") {
        print!("wireguard-proxy {} ", env!("CARGO_PKG_VERSION"));
        #[cfg(feature = "async")]
        println!("TLS support: tokio-rustls");
        #[cfg(not(feature = "async"))]
        println!("TLS support: None");
        #[cfg(feature = "async")]
        println!("try-UDP-first race: supported");
        #[cfg(not(feature = "async"))]
        println!("try-UDP-first race: requires the async build");
        #[cfg(feature = "ring")]
        println!("TLS crypto provider: ring");
        #[cfg(feature = "aws-lc-rs")]
        println!("TLS crypto provider: aws-lc-rs");
        return;
    }

    let default_udp_host_target = "127.0.0.1:51820";
    let default_socket_timeout = 0;

    let tcp_target = args.get_option(&["-tt", "--tcp-target"]);
    let tcp_host = args.get_option(&["-th", "--tcp-host"]);

    if args.flag("-h") || args.flag("--help") ||
        // one of them must be set
        (tcp_target.is_none() && tcp_host.is_none()) ||
        // but both cannot be set
        (tcp_target.is_some() && tcp_host.is_some())
        {
        println!(r#"usage: wireguard-proxy [options...]
 Client Mode (requires --tcp-target):
 -tt, --tcp-target <ip:port>     TCP target to send packets to, where
                                 wireguard-proxy server is running
 -uh, --udp-host <ip:port>       UDP host to listen on, point wireguard
                                 client here, default: {}
 -d, --direct <ip:port>          also send packets directly to the
                                 WireGuard peer at this endpoint: handshakes
                                 are raced between this path and the proxy,
                                 the first path to answer a handshake wins,
                                 and the winner carries packets until the
                                 next handshake
 --tls                           use TLS when connecting to tcp-target
                                 WARNING: authenticates/verifies nothing
                                 without --pinnedpubkey below!!
 --pinnedpubkey <sha256_hashes>  Public key to verify peer against,
                                 format is any number of base64 encoded
                                 sha256 hashes preceded by "sha256//"
                                 and separated by ";". Identical to curl's
                                 --pinnedpubkey and CURLOPT_PINNEDPUBLICKEY
 --tls-hostname                  send this in SNI instead of host
                                 from --tcp-target, useful for avoiding
                                 DNS lookup on connect

 Server Mode (requires --tcp-host):
 -th, --tcp-host <ip:port>                TCP host to listen on
 -ut, --udp-target <ip:port>              UDP target to send packets to, where
                                          wireguard server is running,
                                          default: {}
 -ur, --udp-bind-host-range <ip:low-high> UDP host and port range to bind to,
                                          one port per TCP connection, to
                                          listen on for UDP packets to send
                                          back over the TCP connection,
                                          default: 127.0.0.1:30000-40000
 -tk, --tls-key <ip:port>                 TLS key to listen with,
                                         requires --tls-cert also
 -tc, --tls-cert <ip:port>                TLS cert to listen with,
                                         requires --tls-key also
 Note: with both --tls-key and --tls-cert,
       - means stdin,
       also the same file can work for both if you combine them into
       one pem file

 Common Options:
 -h, --help                      print this usage text
 -V, --version                   Show version number and TLS support then quit
 -st, --socket-timeout <seconds> Socket timeout (time to wait for data)
                                 before terminating, default: {}

 Environment variable support:
 For every long command line option (starting with --), if you replace the
 leading -- with WGP_, and replace all remaining - with _, and uppercase
 the whole thing, if you don't specify that command line option we will
 read that environment variable for the argument. boolean arguments are
 true if anything but unset, empty, 0, or false.
 Examples:
   --tcp-target ARG is WGP_TCP_TARGET=ARG
   --socket-timeout 5 is WGP_SOCKET_TIMEOUT=5
   --tls is WGP_TLS=1 or WGP_TLS=true
   WGP_TLS=0 or WGP_TLS=false would be like not sending --tls
        "#, default_udp_host_target, default_udp_host_target, default_socket_timeout);
        return;
    }

    let socket_timeout = args.get(&["-st", "--socket-timeout"], default_socket_timeout);

    let result: Result<(), Box<dyn std::error::Error>> = if let Some(tcp_target) = tcp_target {
        client(&tcp_target, socket_timeout, args)
    } else if let Some(tcp_host) = tcp_host {
        server(&tcp_host, socket_timeout, args)
    } else {
        return; // unreachable, the help/usage check above covers it
    };

    if let Err(e) = result {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

fn client(tcp_target: &str, socket_timeout: u64, args: Args) -> Result<(), Box<dyn std::error::Error>> {
    if args.get_option(&["-d", "--direct"]).is_some() {
        #[cfg(feature = "async")]
        {
            race_client(tcp_target, socket_timeout, args)
        }
        #[cfg(not(feature = "async"))]
        {
            Err("the --direct option requires the async (tokio) build".into())
        }
    } else {
        plain_client(tcp_target, socket_timeout, args)
    }
}

fn plain_client(tcp_target: &str, socket_timeout: u64, args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let proxy_client = ProxyClient::new(
        args.get_str(&["-uh", "--udp-host"], "127.0.0.1:51820").to_owned(),
        tcp_target.to_owned(),
        socket_timeout,
    );

    let tls = args.flag("--tls");

    println!(
        "udp_host: {}, tcp_target: {}, socket_timeout: {:?}, tls: {}",
        proxy_client.udp_host,
        proxy_client.tcp_target,
        proxy_client.socket_timeout,
        tls,
    );

    if tls {
        let hostname = args.get_option(&["--tls-hostname"]).or_else(|| tcp_target.split(":").next().map(&str::to_owned));
        let pinnedpubkey = args.get_option(&["--pinnedpubkey"]);
        proxy_client.start_tls(hostname.as_ref().map(String::as_str), pinnedpubkey.as_ref().map(String::as_str))?;
    } else {
        proxy_client.start()?;
    }
    Ok(())
}

#[cfg(feature = "async")]
fn race_client(tcp_target: &str, socket_timeout: u64, args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let udp_host = args.get_str(&["-uh", "--udp-host"], "127.0.0.1:51820");
    let direct = args.get_option(&["-d", "--direct"]).expect("checked by the caller");
    let tls = args.flag("--tls");
    let hostname = args.get_option(&["--tls-hostname"]);
    let pinnedpubkey = args.get_option(&["--pinnedpubkey"]);

    println!(
        "udp_host: {}, tcp_target: {}, socket_timeout: {:?}, tls: {}, direct: {}",
        udp_host, tcp_target, socket_timeout, tls, direct,
    );

    let cfg = wireguard_proxy::race::Config {
        relay_bind: udp_host
            .parse()
            .map_err(|e| format!("invalid udp host '{}': {}", udp_host, e))?,
        server: tcp_target
            .parse()
            .map_err(|e| format!("invalid tcp target '{}': {}", tcp_target, e))?,
        tls,
        tls_hostname: hostname,
        pinned_pubkeys: pinnedpubkey
            .map(|p| p.split(';').map(|s| s.to_owned()).collect())
            .unwrap_or_default(),
        direct: Some(
            direct
                .parse()
                .map_err(|e| format!("invalid direct target '{}': {}", direct, e))?,
        ),
    };

    let client = wireguard_proxy::race::Client::new(cfg).map_err(|e| format!("{}", e))?;

    // A persistent relay UDP receive failure is fatal for the daemon: bring
    // the process down.
    client.set_failure_callback(Box::new(|| {
        eprintln!("relay UDP receive failed; exiting");
        std::process::exit(1);
    }));
    if !client.start() {
        return Err("could not start the relay tasks".into());
    }
    println!(
        "relay endpoint: {}",
        client.relay_endpoint().map_err(|e| format!("{}", e))?
    );
    // block forever, like the plain client's relay loop does
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn server(tcp_host: &str, socket_timeout: u64, args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let udp_bind_host_range_str = args.get_str(&["-ur", "--udp-bind-host-range"], "127.0.0.1:30000-40000");
    let mut udp_bind_host_range = udp_bind_host_range_str.split(":");
    let udp_host = udp_bind_host_range
        .next()
        .ok_or("udp_bind_host_range host invalid")?
        .to_string();
    let mut udp_ports = udp_bind_host_range
        .next()
        .ok_or("udp_bind_host_range port range invalid")?
        .split("-");
    let udp_low_port = udp_ports
        .next()
        .ok_or("udp_bind_host_range low port invalid")?
        .trim()
        .parse::<u16>()
        .map_err(|e| format!("udp_bind_host_range low port invalid: {}", e))?;
    let udp_high_port = udp_ports
        .next()
        .ok_or("udp_bind_host_range high port invalid")?
        .trim()
        .parse::<u16>()
        .map_err(|e| format!("udp_bind_host_range high port invalid: {}", e))?;

    let proxy_server = ProxyServer::new(
        tcp_host.to_owned(),
        args.get_str(&["-ut", "--udp-target"], "127.0.0.1:51820").to_owned(),
        udp_host,
        udp_low_port,
        udp_high_port,
        socket_timeout,
    );

    let tls_key = args.get_option(&["-tk", "--tls-key"]);
    let tls_cert = args.get_option(&["-tc", "--tls-cert"]);

    println!(
        "udp_target: {}, udp_bind_host_range: {}, socket_timeout: {:?}, tls_key: {:?}, tls_cert: {:?}",
        proxy_server.client_handler.udp_target,
        udp_bind_host_range_str,
        proxy_server.client_handler.socket_timeout,
        tls_key,
        tls_cert,
    );

    match (tls_key, tls_cert) {
        (Some(tls_key), Some(tls_cert)) => {
            proxy_server.start_tls(&tls_key, &tls_cert)?;
        }
        (None, None) => {
            proxy_server.start()?;
        }
        _ => {
            return Err("if one of --tls-key or --tls-cert is specified both must be".into());
        }
    }
    Ok(())
}
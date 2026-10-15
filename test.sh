#!/bin/sh
set -x

# cert created with:
# cd ci && echo -e '\n\n\n\n\n\n\n' | openssl req -new -x509 -days 3650 -nodes -out cert.pem -keyout cert.key

export PATH="${CARGO_TARGET_DIR:-$(pwd)/target}/release:$PATH"

run_tests() {
client_arg="$1"
shift 2>/dev/null || true

# first make sure udp-test succeeds running against itself
udp-test || exit 1

# now run udp-test without spawning other processes
udp-test -is "$@" || exit 1

# now run proxyd pointing to udp-test
wireguard-proxy -th 127.0.0.1:5555 -ut 127.0.0.1:51822 "$@" &
proxyd_pid=$!
# wait for ports to be set up, this is fragile...
sleep 5
# proxy pointing to proxyd
wireguard-proxy -tt 127.0.0.1:5555 "$client_arg" &
proxy_pid=$!
# wait for ports to be set up, this is fragile...
sleep 1
# and udp-test pointing to proxy, which then hops to proxyd, and finally back to udp-test
udp-test -uh 127.0.0.1:51822
udp_exit=$?

kill $proxyd_pid $proxy_pid

[ $udp_exit -ne 0 ] && exit $udp_exit

# now run udp-test essentially just like the script above, but all in rust
udp-test -s "$@" || exit 1

}

run_pubkey_tests() {

# these should fail
udp-test -s --tls-key ci/cert.key --tls-cert ci/cert.pem --pinnedpubkey sha256//BEyQeSjwwUBLXXNuCILHRWyV1gLmY31CdMHNA4VH4de= && exit 1
udp-test -is --tls-key ci/cert.key --tls-cert ci/cert.pem --pinnedpubkey sha256//BEyQeSjwwUBLXXNuCILHRWyV1gLmY31CdMHNA4VH4de= && exit 1

# these should pass
udp-test -s --tls-key ci/cert.key --tls-cert ci/cert.pem --pinnedpubkey sha256//BEyQeSjwwUBLXXNuCILHRWyV1gLmY31CdMHNA4VH4dE= || exit 1
udp-test -is --tls-key ci/cert.key --tls-cert ci/cert.pem --pinnedpubkey sha256//BEyQeSjwwUBLXXNuCILHRWyV1gLmY31CdMHNA4VH4dE= || exit 1

}

# race tests, async builds only: run the "try UDP first" relay client, which
# races the proxy against a direct UDP peer. Both "peers" are udp-echo
# stand-ins: one direct, one behind proxyd.
run_race_tests() {
client_arg="$1"
shift 2>/dev/null || true

# in-process race client, racing the in-process proxyd against a direct peer
udp-echo -uh 127.0.0.1:51823 &
peer_pid=$!
# wait for the peer to bind, this is fragile...
sleep 1
udp-test -is -d 127.0.0.1:51823 "$@" || { kill $peer_pid; exit 1; }
kill $peer_pid

# daemon-level race client, probed the way a WireGuard client would:
# race a handshake over it, then push a data packet
udp-echo -uh 127.0.0.1:51821 &
far_peer_pid=$!
udp-echo -uh 127.0.0.1:51825 &
direct_peer_pid=$!
sleep 1
# proxyd: relays between the race client's TCP and the far peer
wireguard-proxy -th 127.0.0.1:5555 -ut 127.0.0.1:51821 "$@" &
proxyd_pid=$!
sleep 1
# race client: relay on 51820, proxy on 5555, direct peer on 51825
wireguard-proxy -tt 127.0.0.1:5555 -uh 127.0.0.1:51820 -d 127.0.0.1:51825 "$client_arg" &
proxy_pid=$!
sleep 1
# and probe the relay
udp-test -pr -uh 127.0.0.1:51824 -ut 127.0.0.1:51820
probe_exit=$?

kill $far_peer_pid $direct_peer_pid $proxyd_pid $proxy_pid

if [ $probe_exit -ne 0 ]; then
    exit $probe_exit
fi

}

# first run without TLS (plain tcp only)
cargo clean
cargo build --release --no-default-features || exit 1
run_tests || exit 1

# second run with async+ring (tokio-rustls with the ring crypto provider)
cargo clean
cargo build --release --no-default-features --features async,ring || exit 1
# first plaintext tests
run_tests || exit 1
# then TLS tests
run_tests --tls --tls-key ci/cert.key --tls-cert ci/cert.pem || exit 1
# then pubkey tests
run_pubkey_tests || exit 1
# then race tests, plain and TLS
run_race_tests "" || exit 1
run_race_tests "--tls" --tls-key ci/cert.key --tls-cert ci/cert.pem || exit 1

# third run with async+aws-lc-rs (tokio-rustls with the aws-lc-rs crypto provider)
cargo clean
cargo build --release --no-default-features --features async,aws-lc-rs || exit 1
# first plaintext tests
run_tests || exit 1
# then TLS tests
run_tests --tls --tls-key ci/cert.key --tls-cert ci/cert.pem || exit 1
# then pubkey tests
run_pubkey_tests || exit 1
# then race tests, plain and TLS
run_race_tests "" || exit 1
run_race_tests "--tls" --tls-key ci/cert.key --tls-cert ci/cert.pem || exit 1

exit 0
# wireguard-proxy client protocol

This document describes the tunnel protocol from the point of view of the **client** side
(`wireguard-proxy -tt <tcp-target> [-uh <udp-host>]`), precisely enough to implement a
compatible client in any language. The server side is described only where needed to
reason about what the client should expect.

## 1. Topology

```
  local wireguard      udp_host        tcp_target           udp_target
  peer (client)   (UDP)   proxy-client   (TCP/TLS)  proxy-server   (UDP)   wireguard
  ---------------- +------> +----------------------> +-----------+----------> server
  wg.conf endpoint = udp_host  |   one connection     |           |
                               <----------------------+           +-----------
                                                       per-connection
                                                       UDP socket
```

- The proxy client exposes a **UDP** listener on `udp_host` (default `127.0.0.1:51820`).
  The wireguard peer's `Endpoint` is pointed at this address.
- The proxy client opens exactly one **TCP** connection (optionally wrapped in TLS) to
  `tcp_target`, the proxy server.
- The proxy server relays each connection's UDP traffic to/from `udp_target`, the real
  wireguard server.

Traffic flows in both directions over the same TCP connection; there is otherwise no
request/response structure.

## 2. Wire format

Stream framing is identical in **both** directions and there is **no handshake, magic
bytes, version field, or initial greeting**. As soon as it has a datagram to send, the
client just starts writing frames.

```
 0               1               2                     2 + len
+---------------+----------------------------------------------+
|  length (u16) |              datagram payload                |
|   big-endian  |          (len bytes, 1..=2048)               |
+---------------+----------------------------------------------+
```

- `length` is an unsigned 16-bit integer in **big-endian** byte order. It is the size of
  the UDP datagram that follows, **not** including this 2-byte prefix.
- One frame = one UDP datagram.
- The maximum supported datagram length is **2048** bytes (payload buffer is
  `2048 + 2`). Wireguard datagrams are typically ≤ 1420 bytes, so this is generous.
  A length > 2048 is a protocol error; close the connection.
- Because TCP is a byte stream, a frame may arrive split across, or combined with,
  other frames. The receiver must implement *read-exactly* semantics: read 2 bytes,
  interpret the length, then read exactly `len` more bytes.
- A zero-length frame (`len == 0`) has never been produced by the reference
  implementation and should be treated as a protocol error.

## 3. Client behavior

### 3.1 Connect
1. Resolve and connect a TCP socket to `tcp_target`. If TLS is used, perform the TLS
   handshake immediately (see section 6) before anything else.
2. Bind a UDP socket to `udp_host`.

### 3.2 Lock onto the first local peer
3. Block on `recvfrom` on the UDP socket. The first datagram received identifies the
   single local wireguard peer. **Remember its source address/port** — from now on this
   is the only peer the client talks to. (The reference implementation calls
   `connect()` with that address, which also disposes of datagrams from any other
   sender.)
4. Immediately write the first datagram to the TCP connection as one frame
   (`[len BE][datagram]`). This is the first byte written on the connection.

### 3.3 Relay loop (forever)
Run both directions concurrently:

- **UDP → TCP:** for every datagram received on the UDP socket (from the locked peer),
  write `[len BE][datagram]` to the TCP connection.
- **TCP → UDP:** read-exactly a 2-byte length, read-exactly that many bytes, then
  `sendto` the datagram to the remembered peer address.

One direction stalling must not block the other.

### 3.4 Teardown
Close both the TCP connection and the UDP socket when any of the following happens:

- the TCP connection is closed/errors (server went away),
- the UDP socket errors,
- an invalid frame is read (length > 2048), or
- a read timeout configured via `--socket-timeout` expires (`0`/unset means no timeout).

Both directions end together: the server also treats the TCP connection as the session
lifetime and allocates its per-connection UDP socket accordingly.

## 4. Server expectations (for completeness)

- The server accepts many concurrent TCP/TLS connections; each one gets its own UDP
  socket bound from `--udp-bind-host-range` (`127.0.0.1:30000-40000` by default).
- The server never writes a single byte proactively. The client always sends the first
  frame.
- The server uses the exact same frame format in both directions: UDP datagrams it
  receives from the wireguard server are framed and sent back down the same TCP
  connection.

## 5. Timeouts

`--socket-timeout <seconds>` sets a read timeout on the TCP stream and on the UDP
socket (applies to both client and server, default `0` = infinite). If no data arrives
within the timeout the side tears the session down. It is the operator's job to make
sure both ends agree, but a client may use any timeout (or none) independently.

## 6. TLS

TLS is purely a transport layer; the framing in section 2 is unchanged.

- Client enables it with `--tls`. The server enables it with `-tk`/`-tc`.
- A TLS client without `--pinnedpubkey` **verifies nothing**: any certificate
  (including self-signed, and including none matching the hostname) is accepted. This
  is intentional — the real security layer is Wireguard itself, TLS is mostly
  obfuscation. Implement it with `dangerous`/insecure verification.
- `--tls-hostname` sets the SNI/verification hostname; it defaults to the hostname part
  of `tcp-target`. If it isn't a valid DNS name (e.g. a bare IP), SNI is disabled.

### pinnedpubkey format

`--pinnedpubkey` is a `;`-separated list of pins in curl's format:

```
sha256//<base64>
```

Computation (matching curl/openssl):

1. Take the server certificate's `subjectPublicKeyInfo` DER bytes (the full
   `SubjectPublicKeyInfo` element of the leaf cert, exactly as
   `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der` produces).
2. Compute SHA-256 of those bytes.
3. Base64-encode (standard alphabet, with padding) and prefix with `sha256//`.

The client reads the leaf certificate during the handshake, derives this value, and
accepts the server only if it equals one of the listed pins.

## 7. Reference implementation (Python)

A complete minimal client, using `select` on both sockets:

```python
#!/usr/bin/env python3
import socket, struct, select

SERVER = ("127.0.0.1", 5555)   # --tcp-target
UDP    = ("127.0.0.1", 51820)  # --udp-host (point wireguard's Endpoint here)

tcp = socket.create_connection(SERVER)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(UDP)

peer = None       # address of the first local wireguard peer
tcp_buf = b""     # partially-read TCP frames

while True:
    r, _, _ = select.select([tcp, udp], [], [])
    if tcp in r:  # bytes from the server -> forward to the wireguard peer
        # the server never sends before we do, so there may be no peer yet; hold the bytes
        tcp_buf += tcp.recv(4096)
        while peer is not None and len(tcp_buf) >= 2:
            (n,) = struct.unpack(">H", tcp_buf[:2])
            if n == 0 or n > 2048:
                raise ValueError("bad frame length")
            if len(tcp_buf) < 2 + n:
                break
            udp.sendto(tcp_buf[2:2 + n], peer)
            tcp_buf = tcp_buf[2 + n:]
    if udp in r:  # datagram from the wireguard peer -> send to the server
        data, addr = udp.recvfrom(2048)
        if peer is None:
            peer = addr            # lock onto the first sender
        if addr == peer and data:
            tcp.sendall(struct.pack(">H", len(data)) + data)
```

## 8. Summary of client-side flags

| Flag | Meaning |
|------|---------|
| `-tt, --tcp-target <ip:port>` | proxy server to connect to (TCP or TLS) |
| `-uh, --udp-host <ip:port>` | local UDP listener for the wireguard peer (default `127.0.0.1:51820`) |
| `--tls` | wrap the connection in TLS (unverified cert unless pinned) |
| `--pinnedpubkey <pins>` | `;`-separated `sha256//<base64>` SPKI pins to require |
| `--tls-hostname <name>` | SNI / hostname to use in the TLS handshake |
| `-st, --socket-timeout <secs>` | read timeout, `0` = none (default) |
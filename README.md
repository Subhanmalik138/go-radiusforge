# RadiusForge

A RADIUS authentication and accounting client, server, and packet inspector
in Go — RFC 2865 (authentication), RFC 2866 (accounting), and RFC 3579
(Message-Authenticator), implemented from scratch with **zero dependencies**
(standard library only).

RADIUS is the protocol behind Wi-Fi enterprise logins, VPN gateways, and ISP
broadband sessions: a NAS (network access server) asks a central server
"may this user in?" over UDP, and later reports how long the session lasted
and how many bytes moved. It is small enough to implement honestly and old
enough that its quirks — MD5-based password hiding, silent discards instead
of error packets, duplicate detection by authenticator — are the interesting
part.

## What it does

- **Strict wire codec** — Code / Identifier / Length / Authenticator header
  plus Type-Length-Value attributes. Malformed datagrams (bad length field,
  attribute overrun, truncated TLV) are rejected with a typed
  `ErrMalformed`, never a panic.
- **User-Password hiding** (RFC 2865 §5.2) — the MD5 XOR chain seeded by the
  Request Authenticator, for passwords up to 128 bytes.
- **All three authenticators** — Response Authenticator, Accounting Request
  Authenticator (derived, not random), and the HMAC-MD5
  Message-Authenticator that modern deployments require after the
  BlastRADIUS attack (CVE-2024-3596). Comparisons are constant-time.
- **Retransmitting client** — identical bytes resent with doubling timeouts
  (so the server can recognise the duplicate), while forged, stray, or
  wrong-identifier datagrams are silently discarded and the wait continues.
- **Server with duplicate suppression** — a retransmitted request (same
  source, Identifier, and Authenticator) gets the cached response resent
  without re-authenticating or double-counting accounting. Malformed
  packets and bad Message-Authenticators get the RFC-mandated answer:
  silence.
- **Typed attributes** — string / uint32 / IPv4 helpers, Vendor-Specific
  sub-TLV parsing, and a dictionary that renders packets readably
  (`Service-Type = Framed (2)`), with password material shown as a length,
  never as bytes.
- **Transport abstraction** — client and server run over any `PacketConn`:
  real UDP sockets in the CLI, an in-memory datagram hub in tests and the
  demo, so the full exchange is testable without sockets.

## Quick start

```sh
go run ./cmd/radiusforge demo
```

The demo runs a client and server over the in-memory transport: a successful
login, a rejected one, accounting Start/Stop, and a Status-Server probe.

Run a real server and probe it (two terminals):

```sh
RADIUS_SECRET=testing123 go run ./cmd/radiusforge serve \
  --addr :1812 --users examples/users.json --require-message-authenticator

RADIUS_SECRET=testing123 RADIUS_PASSWORD=wonderland \
  go run ./cmd/radiusforge auth --server 127.0.0.1:1812 --user alice \
  --nas-ip 192.0.2.1 --nas-port 7
```

Accounting (conventionally port 1813 — run a second `serve --addr :1813`,
or point `--server` at the auth port; this server handles both codes on one
socket):

```sh
RADIUS_SECRET=testing123 go run ./cmd/radiusforge account \
  --server 127.0.0.1:1812 --user alice --session sess-0001 --status start
RADIUS_SECRET=testing123 go run ./cmd/radiusforge account \
  --server 127.0.0.1:1812 --user alice --session sess-0001 --status stop \
  --session-time 1842 --input-octets 1048576 --output-octets 5242880
```

Inspect a captured packet, and verify its authenticators:

```sh
radiusforge decode --hex 0101001a...        # or pipe hex on stdin
radiusforge check  --hex 0201... --secret testing123 --request-auth <hex>
```

Every client command takes `--json`. Exit codes are script-friendly:
**0** = Access-Accept / Accounting-Response / valid packet, **1** =
Access-Reject or failed verification, **2** = usage error or timeout — so
`radiusforge auth ...` works directly as a monitoring probe.

## Design decisions

- **Silence is a feature.** RADIUS has no error packet for "you sent
  garbage" or "wrong secret"; the server drops the datagram and the client
  times out. RadiusForge models that faithfully (server `Handle` returns
  `nil, nil` for silence; the client surfaces `ErrTimeout`) and counts each
  discard reason in `ServerStats`, because operationally "rising
  BadMessageAuthenticator" is how you notice a NAS with the wrong secret.
- **Duplicate handling before authentication.** UDP retransmission means
  the same request legitimately arrives twice. Caching the response by
  (source, Identifier, Authenticator) and resending it — without re-running
  the password check or the accounting callback — is what makes client
  retries safe. The cache is capped at 256 entries with FIFO eviction.
- **Message-Authenticator ordering.** The HMAC covers the packet with its
  own value zeroed and, for responses, the *request's* authenticator in the
  header field; only then is the Response Authenticator signed over
  everything including the Message-Authenticator. Getting that order wrong
  produces packets that verify against yourself and nothing else, so the
  tests pin both directions.
- **No user-enumeration oracle.** Unknown user and wrong password return the
  identical Reply-Message, and the password comparison runs in constant
  time even when the user does not exist.
- **Honest about MD5.** The MD5 constructions are protocol-mandated, not a
  recommendation. The README of a new protocol should not copy them; the
  Message-Authenticator exists precisely because the original design was
  too weak (see BlastRADIUS).

## Scope limits

PAP only — no EAP/CHAP/MS-CHAP, no proxying, no per-NAS secrets, no
RadSec (RADIUS over TLS), and the user table is a JSON map rather than a
directory. Those are deployment features; the wire behaviour, authenticator
math, retransmission, and duplicate handling are the protocol core and are
implemented in full.

## Project layout

```
cmd/radiusforge/      CLI: demo / auth / account / status / serve / decode / check
internal/radius/
  packet.go           wire codec, attribute dictionary, vendor-specific TLVs
  crypto.go           password hiding, authenticators, Message-Authenticator
  client.go           retransmitting client (auth, accounting, Status-Server)
  server.go           server with duplicate suppression and discard stats
  transport.go        PacketConn interface + in-memory datagram hub
  radius_test.go      codec, crypto, server-silence, duplicate, end-to-end tests
examples/users.json   sample user table for `serve`
```

## Tests

```sh
go test ./...
go test -race ./...
go vet ./...
```

The suite covers codec round-trips and malformed-input rejection, password
hiding at every block boundary, tamper detection for all three
authenticators, vendor-specific parsing, the server's silence cases,
duplicate suppression for both auth and accounting, a client that
retransmits after a lost datagram while ignoring a forged response, and a
wrong-secret timeout — all over the in-memory transport.

## Tech stack

Go 1.23, standard library only (`crypto/md5`, `crypto/hmac`,
`crypto/subtle`, `net`, `encoding/json`). MIT licensed.

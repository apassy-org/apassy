# Staged TLS-over-HTTP carrier v1

Status: private staging only. No production relay or Worker route is mounted.

## Purpose and trust

An ordinary Watch app can send HTTP(S) using URLSession but cannot use raw sockets,
NWConnection, URLSessionStreamTask or URLSessionWebSocketTask for this feature
([Apple TN3135](https://developer.apple.com/documentation/technotes/tn3135-low-level-networking-on-watchos)).
The carrier transfers opaque records of the existing Rustls session. It does not
introduce a cryptographic handshake. Rust authenticates the independently pinned
ML-DSA identity and requires X25519MLKEM768 before sending application bytes.

The outer request MUST NOT contain account/owner bearer tokens, cookies, signed
application requests, pairing secrets or an arbitrary destination. Only ciphertext,
public framing and an unpredictable temporary stream capability are carried.
A capability grants access to one bounded stream, not application authorization.
The inner service retains all authentication and authorization checks.

The server is configured locally with exactly one nonzero loopback SocketAddr of
a TLS ingress. HTTP supplies no hostname, port, URL, path, resolver or CONNECT target.
The client separately binds the HTTPS carrier origin and outer leaf pin to the
exact logical target origin and inner leaf pin. A carrier response cannot provision
or change either identity. The phone is not a data transport dependency.

## Wire

All paths are exact raw paths, with no query or normalization. JSON is UTF-8;
unknown fields fail. Version is integer 1. Binary fields use canonical unpadded
base64url. Responses use `Content-Type: application/json`, `Cache-Control: no-store`.
No redirects, cookies or HTTP authentication challenges are supported.

`POST /v1/tls-carrier` request:

```json
{"version":1}
```

201 response:

```json
{"version":1,"session":"<32 random bytes, base64url>","expires_ms":120000,"max_chunk":65536}
```

Create opens the one configured socket but sends no application/TLS bytes. Do not
retry create automatically; an indeterminate response can leave an empty stream
until expiry, bounded by the global stream quota.

`POST /v1/tls-carrier/step` request:

```json
{"version":1,"session":"<capability>","sequence":0,"send_b64u":"","receive_max":65536,"wait_ms":30000}
```

200 response:

```json
{"version":1,"sequence":0,"received_b64u":"","eof":false,"sent_total":0,"received_total":0}
```

Each step writes all supplied bytes in order, then reads up to `receive_max` bytes
once. An ordinary read timeout produces empty bytes with `eof:false`. A zero-byte
socket read produces `eof:true`. Counters include only transferred bytes, never
HTTP framing, and are cumulative in each direction. The client must validate
sequence, both counters and response size before accepting bytes.

There is one outstanding step per session. Sequence begins at zero and increases
by one; it totally orders both directional byte streams. An exact repeat of the
last completed request returns its cached response with unchanged counters and
performs no read or write. Repeating the sequence with different data, or using an
older/future sequence, closes the stream with `carrier_order`. An in-flight duplicate
returns `carrier_busy` and may be retried unchanged. After an indeterminate HTTP
failure, retry only the same step, never a new sequence or a new connection carrying
the same application operation. A failed/partial socket write destroys the session;
it must not be replayed automatically as a fresh application request.

`DELETE /v1/tls-carrier` request:

```json
{"version":1,"session":"<capability>"}
```

204, empty body. Idempotent. Cancellation shuts down both socket directions without
waiting for a step lock. Any late step response after local cancellation is ignored.
Closing the client Rustls stream also closes the carrier session best effort.

Errors have `{"error":"<code>"}` only:

| HTTP | Code | Meaning |
| --- | --- | --- |
| 400 / 413 / 405 | carrier_invalid | Invalid/oversized input or wrong method |
| 404 | carrier_missing | Missing/expired stream or unknown path |
| 429 | carrier_busy | Session quota, HTTP worker quota or concurrent open |
| 409 | carrier_busy | Another step is in flight; retry unchanged |
| 409 | carrier_order | Sequence violation; stream closed |
| 502 / 503 | carrier_broken | Connection, stream or randomness failure |

Outer `Authorization`, `Proxy-Authorization`, `Cookie`, `Origin`, `Upgrade` and
`X-Apassy-*` headers are refused. A future edge adapter must validate its own trusted
edge metadata before consuming it; it must not expose it as an inner header or let
a client inject it. No session capability or record body may be logged.

## Limits and suitability

- 64 active streams per process; 16 simultaneous staging HTTP handlers.
- 120 seconds absolute lifetime; 60 seconds idle between completed steps.
- At most 1,024 completed steps; 16 MiB transferred in each direction.
- 65,536 bytes per send and per receive; 90,000 bytes per JSON request.
- `receive_max` is 1..65,536; `wait_ms` is 1..30,000.
- Fixed-target connect timeout 2 seconds; absolute write budget 5 seconds; reads
  bounded by requested wait and remaining lifetime.
- Staging HTTP header/body deadlines 5 seconds, handler deadline 40 seconds.
- Expired streams are shut down by an adapter sweep at least once per second.

This supports Watch's ordinary bounded JSON request/response and question long
polls within the total lifetime. It is not a file/snapshot sync transport, indefinite
subscription, or arbitrary tunnel. The existing external Watch exchange caps JSON
responses at 2 MiB; retain that independent application limit. An endpoint needing
larger/longer transfers requires a separately reviewed carrier profile.

## Private staging entrypoint

`apassy_relay::server::tls_carrier::StagedCarrier::new(fixed_target)` creates an
in-process adapter without a listener. `handle(method, raw_path, headers, body)`
returns `{status, body}` and `reap()` expires abandoned sessions.

For an explicit operator-owned loopback fixture:

```sh
cargo run -p apassy-relay --example tls-carrier-stage -- 127.0.0.1:18080 127.0.0.1:18443
```

Run build commands through the repository's heavy-check gate. Both addresses are
mandatory. The listener rejects non-loopback binds, and the target rejects non-loopback
or zero ports. The target must already be an isolated TLS fixture. This entrypoint
serves plain HTTP on loopback only; testing URLSession HTTPS additionally needs an
operator-provided HTTPS frontend, its verified certificate and the signed app's
carrier/target configuration. It does not expose a remotely reachable service.
Stop the staging process and fixture when finished. No background daemon is installed.

The synthetic `tls_http_carrier` integration test invokes this same adapter over
loopback HTTP, runs the actual strict Rustls handshake to a generated fixture
identity, sends a synthetic bearer in inner HTTP, reads its JSON response and
repeats every carrier step to check idempotence. That is host evidence only.

## Native Watch configuration and route scope

`WatchCoreService` reads `ApassyWatchCarrier.json` from the signed app bundle before
creating the Rust core. Its exact fields are `carrier_origin`,
`carrier_leaf_sha256`, `target_origin`, and `target_leaf_sha256`. Origins are canonical
HTTPS origins without path/query/userinfo/fragment; both pins are independently
provisioned full SHA-256 leaf DER hashes in canonical base64url. There are deliberately
no sample production pins or fallback identities. Missing configuration leaves
first-party networking unavailable; a response or pairing link cannot install it.

The host installs `apassy_core_set_pinned_stream_transport`, whose opener receives
only the logical origin, expected pin and timeout. It refuses any origin/pin outside
that fixed configuration. Open is lazy: the first carrier POST occurs only after
Rust registered cancellation. The native read/write callbacks exchange ciphertext
only, with separate idempotent cancel and final release callbacks. Rust performs
its ordinary pinned TLS handshake and existing bounded HTTP parsing over that pipe.

This covers fixed-target REST calls through the normal relay HTTP engine, including
Watch handoff/join, Questions long polls and access-request list/answer calls.
It does not add a generic paired-node/tailnet target, Connect WebSocket dial, snapshot
download or another push-gateway origin. Those remain unsupported unless separately
designed and configured; no raw-socket or classical-TLS fallback is used. iPhone's
existing direct/tailnet route is unchanged because it does not install this carrier.

Native tests separate the Swift carrier state machine from the Rust callback/TLS
boundary: the former mocks bounded outer HTTP; the latter passes real strict TLS
through the staged gateway and checks exact retry and no plaintext application
header in carrier bytes. Neither is physical Watch acceptance.

## Production deployment gate

**Do not mount this route in the existing production Worker or relay.** The current
Worker validates paths, internal-only routes, request sizes and path-specific rates
before forwarding HTTP and adding its edge secret. It cannot inspect inner encrypted
paths. Blind forwarding to a privileged loopback TLS listener would bypass those
controls; injecting an edge header inside encrypted HTTP is impossible without
terminating end-to-end TLS. The carrier itself does not solve this boundary.

Enabling production therefore requires an explicit ingress decision: provision a
TLS endpoint whose post-decryption router enforces the same public/internal route
separation, origin rules, authentication, authorization, body limits and per-path
quotas, with trustworthy client attribution. Do not target a privileged management
listener or expand targets to external hosts. Also provision actual service identity,
client trust and rotation, HTTPS frontend, capability abuse quotas and revocation,
then demonstrate the deployed route. Public-node routing needs separate existing
account/grant checks; the Watch currently does not install a Connect dialer.

Physical Watch acceptance must include Wi-Fi and LTE with the paired phone unavailable.
Simulator networking is not evidence: Apple explicitly says simulators allow low-level
networking that a real Watch blocks. No staging result proves those device conditions.

# Isolated Connect service TLS rehearsal

`apassy-connect-prelaunch` is an explicit foreground staging utility. The normal
`apassy-relay serve` command and production listeners do not start it. It is not a
replacement for the public Cloudflare edge.

The utility loads an operator-provisioned ML-DSA-65 service certificate and matching
PKCS#8 private key. The existing strict TLS front requires TLS 1.3 and
X25519MLKEM768, disables tickets/early data, and pumps the authenticated connection
into the existing relay HTTP parser and account authorization handlers. It never
creates a deployment key or learns trust from the first connection.

## Offline provisioning

Use a separate staging origin, keys, account and directory. Provision these files
outside the checkout through the approved offline key procedure:

- An ML-DSA-65 X.509 leaf certificate in DER form.
- Its matching private key in unencrypted PKCS#8 DER form, mode `0600` or stricter.
- A separate ML-DSA-65 entitlement private key in PKCS#8 DER or PEM form, mode
  `0600` or stricter.

Create a configuration file using absolute paths. For example, with operator-chosen
paths and a local test endpoint:

```json
{
  "v": 1,
  "data_dir": "/absolute/private/staging/connect-data",
  "origin": "https://127.0.0.1:9443",
  "listen": "127.0.0.1:9443",
  "certificate_der": "/absolute/private/staging/service.der",
  "private_key_pkcs8": "/absolute/private/staging/service.pk8",
  "entitlement_key_pkcs8": "/absolute/private/staging/entitlement.pk8"
}
```

The parent directory must exist; `connect-data` must not exist. Initialization
creates it privately, binds its marker to the exact origin, then initializes a new
Connect database. An existing directory is refused, including one containing a
production database. Starting requires the matching marker. This profile rejects
the official hosted origin, non-loopback binds, symlink input files, broad private
key permissions, mismatched key/certificate pairs and classical TLS identities.

With the separately built candidate binary:

```sh
apassy-connect-prelaunch init /absolute/private/staging/config.json
apassy-connect-prelaunch identity /absolute/private/staging/config.json
apassy-connect-prelaunch serve /absolute/private/staging/config.json
```

`identity` prints only `{ "origin": "...", "leaf_sha256": "..." }`. The pin is
the complete SHA-256 hash of the leaf DER, encoded as unpadded base64url. Verify it
through the trusted operator channel. Install that object in the native host's
`connect_service_identity` configuration, or the self-host client's explicit
`APASSY_CONNECT_SERVICE_IDENTITY` configuration. Never obtain it from the service's
first TLS connection. Set the client origin to exactly the object’s origin.

For an installer with several first-party origins, supply
`APASSY_FIRST_PARTY_SERVICE_IDENTITIES` **at Rust compile time** as a JSON array
of those verified `{ "origin", "leaf_sha256" }` objects. For example, collect the
public objects into an operator-owned `service-identities.json` outside the
checkout and export its exact JSON to that build input before building the
shared Rust core for each desktop/CLI/phone/watch target. This is public trust
material, never a private key. The signed phone/watch binary embeds it; it does
not depend on an environment variable being present on an installed device.
The real `CoreVaultService` and `WatchCoreService` constructors use this same core;
no extra Swift property or downloaded configuration is needed.

The list accepts at most 32 entries and 16 KiB of combined JSON. Every origin
must be canonical HTTPS (no path, trailing slash or explicit default `:443`),
and every fingerprint must be the full canonical SHA-256 leaf hash. Duplicate
origins, malformed entries, or excess limits reject the entire list before use.
The legacy compile-time `APASSY_CONNECT_SERVICE_IDENTITY` single object still
works; an origin repeated across both formats is rejected too. Trusted native
hosts may atomically rotate a validated batch with `install_service_identities`;
the existing single-object `connect_service_identity` core input still requires
the configured Connect origin to match exactly.

The plural process environment variable is never read at runtime. The legacy
singular runtime variable remains an explicit self-host owner configuration and
must match the requested origin. It cannot provide trust for the reserved hosted
`apassy-relay.wyderka.cc`, `apassy.wyderka.cc` or its subdomains, including push,
on any port. Hosted trust comes from the embedded installer input or an explicitly
trusted host installation. No hosted deployment fingerprint is supplied here.

The same requirement applies to unpinned first-party Questions memberships,
relay membership sign-in, and push gateway/Worker requests, including restored
memberships and queued retries. Paired nodes retain their independently paired
full leaf pin; explicit HTTP loopback fixtures remain local. Provision each
service origin independently through the trusted host installer (or the explicit
self-host configuration above). No production service pin is supplied by this
repository. A push Worker behind ordinary Web PKI cannot currently accept these
strict clients: its operator must provide the reviewed strict TLS endpoint or
ciphertext carrier before push is available. External provider TLS is separate.

`serve` runs until Enter or stdin EOF and then stops its connections and relay.
The TLS bind is always loopback. A separately authorized fixed-target ciphertext
carrier can target that local listener; it must preserve the configured logical
HTTPS origin and exact certificate pin. This utility does not publish a carrier,
create a tunnel, change DNS or expose a public port. For rotation, stop clients and
the staging listener, replace the operator-provisioned identity, independently
install the new full pin, and restart. Keep the staging origin unchanged.

## Request boundary

The dedicated scope serves existing Connect account routes, well-known keys,
plans, tunnel routes and the existing vault-sync subset. It reuses their request
limits, account/device proof verification, bearer validation, roles and entitlement
checks. It does not introduce an authorization route or an account-plan override.
A normal account can be created, signed in and read over this service. This profile
has no billing provider, so plan-dependent vault-store and tunnel operations remain
refused until a separate reviewed staging entitlement setup exists.

There is no public/tailnet node listener, operator socket, OAuth flow, MCP, proxy,
SMTP, push or Stripe configuration. Team/host management and internal routes are
not in the scope. Both the TLS and private HTTP backend bind loopback. Supplied
edge/client-prefix proofs, `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `CF-*`
headers are refused, as is a missing, duplicated or different `Host`. The profile
uses no edge secret and never converts a caller's header into trusted edge identity.
TLS acceptance is capped at 16 concurrent connections with a 10-second handshake
deadline; the existing front idle limit and HTTP body/handler deadlines also apply.

## Production boundary still outstanding

The Worker in `crates/apassy-relay/deploy/worker/src/index.ts` performs public
per-address/route rate limiting, strips client-supplied edge metadata and adds the
edge secret and authenticated client-prefix proof before forwarding. This isolated
profile does not duplicate that policy. It must not be put directly on an Internet
listener or treated as public-edge parity. A production design must preserve those
policies while providing authenticated strict service TLS and a reviewed edge-to-
relay boundary. Watch additionally needs the separately implemented fixed-target
high-level ciphertext carrier and real-device acceptance; loopback synthetic
success proves neither public deployment nor Watch hardware behavior.

## Isolated guarded carrier candidate

The optional `carrier` field selects a **different, narrower** request scope in
this foreground utility. It does not expose the ordinary staging backend:

```json
"carrier": {
  "listen": "127.0.0.1:18080",
  "edge_secret_file": "/absolute/private/staging/carrier-edge-secret"
}
```

This field belongs in the existing configuration object. The secret file must be
an operator-provisioned regular private file, at least 32 UTF-8 bytes with no
whitespace or control characters; no production environment value is inherited.
Both listeners still bind loopback. `serve` prints the separate carrier address
and stops both listeners on Enter/EOF. Omitting `carrier` retains the ordinary
private TLS rehearsal. The ordinary `apassy-relay serve` never enables either.

The separate candidate Worker entry point is
`crates/apassy-relay/deploy/worker/src/connect-carrier.ts`. No Wrangler configuration,
route, DNS record or service binding references it. It requires its own `RELAY`
private service binding to this utility's **carrier HTTP port**, and its own
`EDGE_SECRET`; it has no public-origin fetch fallback. It must not be pointed at
the regular relay's HTTP port. Operator provisioning and topology review remain
necessary before this source can become a deployed service.

The edge copies only the platform-provided client IP into
`X-Apassy-Carrier-Client`, signs the exact text with HMAC-SHA256 under the separate
edge secret and domain `apassy-connect carrier client v1` followed by a NUL byte,
and adds `X-Apassy-Edge`. It discards caller-provided metadata by constructing new
headers. The adapter rejects absent, duplicate or invalid credentials/proofs and
invalid IP addresses. Its live socket record carries the verified attribution to
the strict TLS front, then to the decrypted HTTP connection before any application
byte reaches the router. No inner header creates or replaces that record. A direct
connection to the TLS/backend port lacks it and cannot serve an application request.
The client still independently pins the ML-DSA-65 service identity and requires
TLS 1.3/X25519MLKEM768; edge authentication never authenticates an account.

Only these exact methods/paths are enabled:

| Routes | Decrypted ingress budget |
| --- | --- |
| `POST /v1/account` | 5/min per IPv4 address or IPv6 /64 |
| `POST /v1/account/challenge`, `POST /v1/account/token` | Shared 60/min per full IP address |
| `GET /v1/account/list-authority` | 60/min per IPv4 address or IPv6 /64, separate read budget |
| `POST /v1/account/list-authority` | 60/min per IPv4 address or IPv6 /64, separate write budget |
| `GET /v1/account`, `GET /v1/plans`, `GET /healthz` | Existing handler authorization/limits |

Only list-authority reads allow a query: `?after=<canonical unsigned integer>`.
All other query strings, methods and routes are refused. This includes recovery,
sharing, tunnels, vault sync, management, OAuth, MCP, internal/push and Stripe routes.
The authority routes are necessary for the client's existing protected account
creation and verified-view flow. Declared body limits are checked before authentication; this narrow profile requires
Content-Length on POST, rejects chunked input and permits no body on GET. Existing
byte limits, signatures, bearer checks and authority validation remain in their
normal handlers. Account admission also
receives the authenticated IPv4 /24 or IPv6 /48 for its existing coarse-prefix
accounting. No entitlements are issued or changed by the carrier.

Budgets are process-local 60-second windows, start on the first attempt, retain at
most 4,096 live bucket keys and reject new keys when full. They fail closed. Every
request is counted after decryption, so opening another stream does not reset a
route budget. Carrier sessions are bound to their authenticated IPv4 or IPv6 /64;
a capability from another prefix cannot step or close them. Each prefix has at
most four simultaneous sessions and 20 opens/minute, inside the existing global
session, byte, lifetime and HTTP-handler bounds. These limits require one owning
service process; replicas need coordinated limits before deployment. Session
capabilities and record bodies must never be logged.

The candidate Worker rejects outer application credentials, upgrades, unrecognized
paths, redirects and requests without a bounded Content-Length. It forwards opaque
bodies to the one private binding; the adapter independently bounds bytes read.
Only normal Cloudflare public ingress may supply `CF-Connecting-IP`: deployment
must exclude untrusted same-zone Worker subrequests and Pseudo IPv4 overwrite mode.
No code here proves those account/network settings. Outer TLS trust/pin provisioning,
private ingress isolation, actual service/edge identity rotation and operational
abuse controls still require independent provisioning and acceptance.

`cargo nextest run -p apassy-relay --test connect_carrier_ingress` exercises the
real client creation/sign-in/protected-authority/view flow over an authenticated
loopback HTTP carrier and strict inner TLS, plus negative route, spoofed metadata,
wrong-prefix capability and per-prefix limit checks. It is a synthetic test, not
public deployment or physical Watch evidence. The separate Worker tests run under
Node with a fake private binding; they do not prove Cloudflare ingress attribution.
The complete public Connect feature set remains unavailable through this narrow
profile, and this work does not remove the production gate in
`docs/contracts/tls-http-carrier-v1.md`.

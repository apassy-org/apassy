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

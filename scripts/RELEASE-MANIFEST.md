# Post-quantum release manifests (private staging and operator handoff)

The macOS updater requires an ML-DSA-65 proof in `latest.json` before it makes
release decisions. Apple Developer ID signing, notarization, bundle identifier,
arm64 platform, exact commit, artifact size/SHA-256 and strictly increasing
semantic version checks still apply. A signed lower/equal version is not an update.
A build without provisioned public roots refuses updates with an explicit diagnostic.
No production release key or test key is checked in. Unit tests generate ephemeral
keys in memory under `cfg(test)`; these are absent from ordinary builds.

This change does not configure CI secrets or change existing release workflows.
The existing DMG workflow still produces an **unsigned** manifest; that alone is
not consumable by the PQ updater. The following explicit offline signing and
verified staging handoff supplies the missing proof. It publishes nothing.
Do not claim a private RC or production update is ready until root provisioning,
Apple checks, artifact signing and actual delivery have been independently verified.

## Build the tool

Build the repository's `release-manifest` Cargo example with the `vault` feature
in trusted CI or the permitted build environment. On this Mac, any build must use
`~/.local/bin/heavy-check`; full release builds belong in CI. The tool uses
`aws-lc-rs` 1.19.0 stable FIPS 204 ML-DSA-65 APIs and shares the verifier source
with the real updater. The commands below refer to that reviewed executable as
`/trusted/release-manifest`. None should be run with real private keys by an agent.

## Independent keys and first trust bootstrap

On a controlled offline signing machine, the operator runs:

```
/trusted/release-manifest keygen private-staging staging-2026 private.der roots.json
```

Use a separate independently generated key with channel `production` for a real
production root. `keygen` uses the library's OS-backed key generator, writes PKCS#8
private material and a public-root JSON file using exclusive creation/mode 0600,
and never overwrites an existing file. Store the private file offline with an
independently protected backup and access control. Do not copy it to the repository,
GitHub secrets, application bundle, agent workspace, logs or chat. Do not derive it
from an account, device, recovery or TLS key. The public file is not secret.

Authenticate the public file and its SHA-256 fingerprint over an independent
operator-controlled channel. Review the build source, immutable source commit and
public file together before creating the first trusted installer. Compile with:

```
export APASSY_RELEASE_ROOTS_JSON="$(cat /trusted/public/roots.json)"
export APASSY_RELEASE_BASE=https://private-update.example.invalid
```

The second variable is only used when all compiled roots have channel
`private-staging`. Replace the illustrative origin with an actual operator-owned
HTTPS origin. Production roots use the built-in production origin. Variables are
compile-time inputs (`option_env!`), not runtime environment trust overrides.
Pass them to the actual Rust build, including the build of prebuilt CI artifacts;
setting them only at packaging time does not change compiled trust. Rebuild if
public roots change. The build operator must record source commit, public roots
fingerprint and origin in the build evidence. Never install a root downloaded from
`latest.json`, a mutable URL, or user-writable preferences.

Deliver the first provisioned, Apple-signed/notarized app through the independently
verified bootstrap channel. A pre-PQ installed app cannot gain retroactive PQ
assurance for its bootstrap download. Authenticate that first install separately.

## Sign and prepare exact artifacts

Run the existing macOS app and DMG packaging/signing/notarization process. Preserve
its unsigned manifest and the exact final `Apassy-VERSION.dmg`. Independently check
`codesign --verify --deep --strict`, the expected Developer ID identity, Gatekeeper
and notarization/stapling on macOS, and check the app's embedded version and full
`ApassyBuildCommit`. The manifest's `notarized: true` is a declaration; the offline
tool does not call Apple or establish notarization.

Transfer the exact image and unsigned manifest to the offline operator. Supply
the expected version and full commit from the independently approved release:

```
/trusted/release-manifest sign roots.json staging-2026 private.der unsigned.json Apassy-VERSION.dmg signed.json VERSION FULL_COMMIT
/trusted/release-manifest verify roots.json signed.json Apassy-VERSION.dmg VERSION FULL_COMMIT
```

The signer checks the raw private/public key match, expected identity, platform,
notarization declaration, filename, image size and full SHA-256, adds a signature,
then verifies its result with the same verifier the updater calls. Output uses
exclusive creation. Private-key input buffers are zeroized. The app's parser also
validates semantic version, release date and minimum macOS before use.

Move only public roots, the image and signed manifest to the staging machine:

```
export APASSY_RELEASE_MANIFEST_TOOL=/trusted/release-manifest
scripts/stage-pq-release.sh roots.json signed.json Apassy-VERSION.dmg VERSION FULL_COMMIT /new/stage-directory
```

This creates a new directory and re-verifies the copied bytes. Do not publish a
partial directory after failure. Publication is a separate operator action: serve
the exact image under `/download/Apassy-VERSION.dmg` and, when `file` is
`Apassy.dmg`, under `/download/Apassy.dmg`; publish exact `latest.json` bytes last.
No pretty-printing, CDN transformation or newline is allowed. Fetch those live
bytes and verify them again against the approved public file and release identity.
Exercise a provisioned previous-version app through download, restart/install and
post-install identity checks. Synthetic unit tests do not establish this live path.

## Encoding and verification

Version 1 uses canonical UTF-8 JSON: object keys sorted lexicographically,
serde_json string escaping, integers only, no whitespace or trailing newline.
The verifier parses and re-encodes the whole document and requires byte equality,
rejecting duplicate keys, alternate escapes/number encodings and unknown proof
fields. `release_proof` contains `schema: 1`, `algorithm: "ML-DSA-65"`, `key_id`,
`channel`, `platform: "macos-arm64"`, and lowercase-hex `signature` (3309 bytes).
The signed message is the exact byte prefix
`Apassy release manifest\0ML-DSA-65\0v1\0` followed by canonical JSON of the whole
manifest with only `release_proof.signature` removed. Thus every artifact and
identity field, the algorithm, channel, platform and signer ID is authenticated.
ML-DSA uses pure mode/empty context; domain separation is in the signed bytes.
Raw public keys are exactly 1952 bytes encoded as lowercase hex. DER public keys
and alternate key/signature encodings are rejected, even if the crypto library
would accept them. Root JSON is a nonempty array of at most four records with
unique IDs, all of the same channel; each record has exactly `key_id`, `channel`
and `public_key`.

The updater retains the authenticated image and manifest. At restore and before
install it verifies the signature again, rehashes the original image, mounts it
read-only, and compares the entire staged app's files, names, modes and symlinks
with that exact image. It rechecks Apple signing and Gatekeeper. The installer
receives the verified commit and full SHA-256 CodeDirectory digest as fixed process
arguments, then checks them before and after the post-quit replacement. Missing
commit or SHA-256 CodeDirectory identity fails closed. Legacy staged downloads
without a signed manifest must be downloaded again.

## Controlled rotation and revocation

Roots cannot be added or removed by a manifest. To rotate A to B, independently
generate and authenticate B offline. Build a strictly newer bridge app with both
A and B in its compiled public-root array, sign its manifest with A, and verify
its delivery to the intended installed cohort. Then sign subsequent releases with
B. Remove A only in a later strictly newer, reviewed build distributed under a root
already trusted by the intended clients. Offline or older clients still trusting
only A need the bridge release or independently verified reinstallation; do not
silently lock them out by replacing its manifest first. A client fetching a B-only
release without B refuses it.

If A is compromised, its authority cannot safely authenticate its own replacement.
Use independent bootstrap/reinstallation and operator incident procedures. There
is no unsigned `remove_root`/`rotate_to` field, remote key discovery, trust-on-first-use,
or classical-signature fallback. Changing trust requires a reviewed build and a
trusted delivery path. Do not mix production and private-staging roots.

# Post-quantum release manifests (private staging and operator handoff)

The macOS updater requires an ML-DSA-65 proof in `latest.json` before it makes
release decisions. Apple Developer ID signing, notarization, bundle identifier,
arm64 platform, exact commit, artifact size/SHA-256 and strictly increasing
semantic version checks still apply. A signed lower/equal version is not an update.
A build without provisioned public roots refuses updates with an explicit diagnostic.
No production release key or test key is checked in. Unit tests generate ephemeral
keys in memory under `cfg(test)`; these are absent from ordinary builds.

No private signing key is configured in CI. The normal Release workflow now
produces an attested, downloadable **offline-signing handoff**, never a public
unsigned manifest. The production boundary is `scripts/promote-pq-release.py`,
which verifies the operator's signature against the exact already-notarized image
and all original metadata before any public R2 write. A missing proof is a hard
failure. The workflow's successful staging run is not a published release.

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
For production CI, the owner sets the non-secret repository configuration variable
`APASSY_RELEASE_ROOTS_JSON` to the exact authenticated JSON file bytes (the keygen
output has no trailing newline). Only a push to main receives this variable at the
actual `release-binaries` Rust build; pull requests and development branches do
not receive production trust. Release checks that the hashed immutable CI binary
contains those exact configured bytes before Apple signing. An unprovisioned or
changed root configuration refuses a real release. The root fingerprint and IDs
are recorded in `release-trust.json`, attested and included in the handoff. Promotion
reads them back from the final Apple-signed binary too. Setting roots only at
packaging time cannot change compiled trust. Rebuild if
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
partial directory after failure. For private staging, publication is a separate operator action: serve the exact
image under `/download/Apassy-VERSION.dmg` and, when `file` is `Apassy.dmg`, under
`/download/Apassy.dmg`; publish exact `latest.json` bytes last. No pretty-printing,
CDN transformation or trailing newline is allowed. Exercise a provisioned previous
version through download/restart/install. Synthetic tests do not establish that
live path.

## Normal production publication: exact offline handoff

The owner first provisions the public configuration above; no agent generates or
installs a production key. A green release-eligible CI main push uses the normal
immutable-binary, coordinated-version and anti-republish checks. Release verifies
the compiled public roots, performs all existing Developer ID/provider/notarization
checks, and creates Actions artifact
`apassy-offline-signing-VERSION-RELEASE_ATTEMPT`. It contains:

- The exact final `Apassy-VERSION.dmg` (never rebuilt after offline signing).
- `latest.unsigned.json`, with the exact image digest/size and source identity.
- Attested `stage.json` identifying repository, commit, Release run/attempt and
  source CI run/artifact-producing attempt.
- Attested `release-trust.json`, `service-trust.json`, `macos-binaries.json` and the SPDX SBOM.

Download from the approved successful **Release** run, not the CI binary run:

```
gh run download RELEASE_RUN_ID --repo apassy-org/apassy --name apassy-offline-signing-VERSION-RELEASE_ATTEMPT --dir /new/offline-stage
```

The handoff and source CI binary artifacts have a seven-day retention window.
Complete offline signing/promotion in that window; expired evidence fails closed.
Do not substitute a second rebuild or a new notarization of the same version.
Verify the unsigned handoff's GitHub attestations on the controlled transfer
machine before the operator signs (use each of `stage.json`, `release-trust.json`, `service-trust.json`,
`latest.unsigned.json`, `macos-binaries.json`, and the DMG):

```
gh attestation verify /new/offline-stage/Apassy-VERSION.dmg --repo apassy-org/apassy --signer-workflow apassy-org/apassy/.github/workflows/release.yml --source-ref refs/heads/main --source-digest FULL_COMMIT --deny-self-hosted-runners
```

On the offline signing machine, inspect the approved identity and public-root
fingerprint; sign the unchanged `latest.unsigned.json` and exact DMG with the
independent production key using the `sign` command above. Return **only** the
signed manifest; never bring the private key to CI or the promotion machine.

Use a clean checkout of FULL_COMMIT on a trusted macOS machine with Python 3.12,
GitHub CLI, Apple tools, the reviewed `release-manifest` executable, and the
repository's locked Wrangler install (`site/node_modules`). Prepare dependencies
using the repository's normal gated install procedure before promotion. The
operator supplies the independently authenticated release roots, service identity
file and expected Developer ID team. The service identity file contains the
approved HTTPS origins and their complete leaf certificate fingerprints.
Existing scoped Cloudflare credentials authorize the optional publication step.
No signing credentials are needed on the promotion machine.

```
python3.12 scripts/promote-pq-release.py --roots /trusted/production-roots.json --identities /trusted/service-identities.json --signed-manifest /transfer/signed.json --stage /new/offline-stage --tool /trusted/release-manifest --version VERSION --commit FULL_COMMIT --repository apassy-org/apassy --release-run-id RELEASE_RUN_ID --expected-team APPLE_TEAM
```

This default command performs read-only remote verification and local artifact
checks; it does not upload. It checks canonical ML-DSA proof and exact image digest,
compares every unsigned metadata field with the original attested manifest,
checks GitHub source provenance and successful Release/CI attempts, verifies the
release roots and service pins embedded in the app, and repeats Developer ID, Gatekeeper, stapled-notarization, exact
bundle identity and immutable Mach-O hashes. It also checks current main, dated
release eligibility, all six component versions, v-tags, and strictly higher
public version. Missing original CI artifact evidence refuses promotion.

Use one designated operator Mac for every production promotion (the normal
workflow has no public writes), then run the same command with `--publish`. The
helper holds an exclusive local lock across checkouts on that Mac. Do not run
promotions on another machine concurrently: this operator path has no distributed
cross-host lock.
Every check repeats, including current main and public version immediately before
writes. This is the only supported normal Mac publication entry. It uploads the
same verified image under both existing R2 keys, uploads the **signed** manifest
last, downloads live image/manifest and runs the same cryptographic verifier on
them. It then removes the prior versioned image; a failed old-image removal only
warns. A failed upload/readback is not a completed release. Preserve the staged
artifacts and investigate rather than rebuilding the same version.

The helper publishes only macOS artifacts. The coordinated six-component policy
and per-component live readbacks still determine completion of the full release.
No private key or PQ secret enters either workflow or helper.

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

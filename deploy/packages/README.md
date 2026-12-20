# Linux release delivery

**HOLD #801.** The [2026.12.0 proposal](releases/2026.12.0.json) supplies
build inputs for an unsigned Community candidate. It does not authorize
a tag, signing, installation or rollout. The stock `trust.py` has no approved
vendor digest and rejects every production keyring. Provision the bootstrap
tool, keyring and reviewed pin independently. Never install any of these
from an incoming package.
GitHub Actions builds unsigned inputs only.

## Candidate review

Keep this proposal on a release preparation branch. Development uses
`0.0.0`. A named CLI refuses direct application of pending migrations,
including on a machine without an installed generation. For a fresh
installation, the [installer](../scripts/install.sh) loads the pristine
catalog before the CLI checks the ledger and provisions roles. For an
upgrade, use the [authenticated handoff](../../docs/guides/UPGRADE.md).
Do not promote the version change to a development baseline.

The proposal covers the V335 to V340 transition. V336 retires the updater
and is destructive. V337 and V338 change enforcement and rule execution.
V339 and V340 change trigger privileges. The draft treats all four as
maintenance changes. The major boundary at 2026.12.0 requires a verified
recovery point when crossing from an earlier release. A schema floor alone
cannot admit an existing installation. The empty `legacySources` list
refuses every pre-package tree, including a V335 source in Compose.
A positive adoption rehearsal needs a separate, reviewed tree identity.

Before tagging, the release owner must confirm the Community channel, the
proposed validity window and the extra 1 GiB reserve. Review each migration
against the target commit and recheck the signed delivery requirements in
[#778](https://github.com/setjoin/setjoin/issues/778). Replace this review
if the catalog changes, including the [V001 baseline cut](https://github.com/setjoin/setjoin/issues/771).
Rehearsal keys and locally tagged fixtures do not establish provenance.

## Tagged build

Use a clean checkout, Python 3.11+, OpenSSL 3+, GNU tar and native Linux
binaries from the locked build. The workflow builds amd64. The native
packager also accepts arm64 and loong64. A named release needs a workspace
CalVer, a matching `vYYYY.M.P` Git tag and committed review data in
`deploy/packages/releases/YYYY.M.P.json`. The review object has these exact keys.

* `channels` lists approved channels. `advisoryChannel` selects one of them.
* `publishedAt` and `expiresAt` are UTC timestamps with whole seconds and a
  trailing Z. `minimumFreeBytes` is a nonnegative integer reserve.
* `schemaFloor` is `1`. The file inventory includes the exact
  `sql/dbschema/V001__baseline.sql` path and its raw SHA-256. The matching CLI
  verifies those bytes against its embedded baseline.
* `migrations` maps every exact basename from V002 through the catalog head to an
  object containing `sha256` of its committed bytes and an explicit `impact`
  of `additive`, `major` or `destructive`. The initial V001-only release uses
  an empty map. Include every intervening migration for later releases.
* `majorBoundaries` lists all named major releases in increasing numeric order.
* The signed manifest always includes `legacySources: []`. Omit the field or
  supply an empty array in review data. Upgrade sources require a signed
  release in the final V001 lineage with an exact migration prefix.

```sh
bin_stage="$(mktemp -d)"
for bin in setjoind mailctl asrbotd; do
  install -m 0755 "server/target/release/$bin" "$bin_stage/$bin"
  [[ "$(stat -c '%h' "$bin_stage/$bin")" == 1 ]]
done
bash scripts/deploy/package-server-release.sh amd64 "$bin_stage/setjoind" \
  "$bin_stage/mailctl" webmail/build payload --asrbotd "$bin_stage/asrbotd"
```

Stage binaries into a temporary directory with `install -m 0755` so every input
is a single-link file (`st_nlink == 1`) before packaging; omit `--asrbotd` to
exclude captions. The output is a new directory.
The native version probes run **only** on locally built inputs. The inventory
uses root-level binaries and `webmail/` as expected by the private hook.
Keep file modes during artifact transfer.

## Release owner

Use the trusted checkout at the exact tag. Set `GITHUB_REPOSITORY=setjoin/setjoin`
and `BUILD_RUN_ID` for the successful GitHub tag push. Run the provenance guard
with the expected version and full commit before downloading the payload.
The signer repeats that check and retrieves an independent manifest from
the same run using read-only `gh` access. Provision schema 1, purpose
`release` public keys at `/etc/setjoin/release-roots.json` with distinct
Ed25519 key IDs and unpadded standard Base64 public keys. Keep private PEMs
owner-only and outside all work, artifact and image contexts.

```sh
bash scripts/guards/check-server-release-build.sh "$VERSION" "$COMMIT"
bash scripts/deploy/sign-server-release.sh payload payload signed \
  --key "$ID1" "$PEM1" --key "$ID2" "$PEM2"
python3 -EBs deploy/packages/formats.py signed artifacts --gpg-key "$FINGERPRINT"
# Build and verify the OCI images before signing the final delivery index.
bash scripts/deploy/sign-server-release.sh index signed artifacts \
  --key "$ID1" "$PEM1" --key "$ID2" "$PEM2" \
  --candidate-sha256 "$CANDIDATE_SHA256" --runtime-sha256 "$RUNTIME_SHA256"
```

Use `dpkg-deb`, `rpmbuild`, `debsigs`, `rpmsign` and the separate native
package signing fingerprint. The Debian builder uses xz for both
`control.tar.xz` and `data.tar.xz` so Ubuntu 24.04's `debsigs` includes
both archives in the origin signature.

Without `--gpg-key` the containers have no native
signature. `--unsigned` accepts a draft for fixture packaging only. Neither
can substitute for repository authentication. The external index covers
the final DEB, RPM and tar.gz bytes and both OCI manifest digests. Do not
recompress, rebuild or sign containers after indexing. Keep the approved
root digest, source commit, run ID, signed index, native package identities,
repository metadata and installation results for release review.

## Before any install or script execution

Provision `trust.py`, `delivery.py` and `inventory.py` independently in
`/usr/local/lib/setjoin/bootstrap/` under root control. Use the host's
`/var/lib/setjoin` state directory. Put the delivery, release and advisory
JSON files with their detached signatures and the selected artifact in a
new root-owned mode 0700 incoming directory. Files must be mode 0600.
Run the trusted verifier as root from a trusted working directory.

```sh
python3 -EBs /usr/local/lib/setjoin/bootstrap/delivery.py /root/incoming community deb
```

Use `rpm` or `tar.gz` for the corresponding file. For OCI use `candidate`
or `runtime` with `--image-digest "sha256:$DIGEST"` from the resolved image.
Only proceed on success. Keep rejected inputs isolated in that directory.
Before verifying state, `delivery.py` ensures `/var/lib/setjoin` is root-owned
mode 0755 (migrating legacy `setjoin`-owned directories without disturbing
subdirectories) and acquires `.activation-lock` while checking `.package-pending`,
refusing to advance the delivery high-water mark to a different release while
an activation is active or interrupted past `staged`. The verifier records a
private rejection receipt and preserves the previous high-water mark. An
identical authenticated retry is permitted. Serialize verification and
installation and use the exact verified file. Also require
signed APT Release metadata and matching package hashes, or DNF repository
and RPM signature checks against independently pinned repository keys.
Never bypass the package manager's trust checks.

For fresh sites, verify the offline archive first, extract into an empty
root-controlled directory and run the explicit installer. Existing managed
hosts must already have the private hook and unit catalog. Debian configure
and RPM post-install pass the versioned package directory to that hook.
No automatic unit restart macros run. Use the [OCI topology](../oci/README.md)
for image delivery.

Run `REQUIRE_NATIVE_PACKAGES=1 python3 -B scripts/deploy/test-package-server-release.py`
on a disposable Linux builder. The tests create ephemeral keys and isolated
files. The native lane builds packages and inspects their contents without
installing them. Live installation, database transitions and listener
continuity need separate guest evidence.

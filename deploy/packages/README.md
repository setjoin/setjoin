# Linux release delivery

**[HOLD #803](../../docs/verification/2026-12-20-first-core-ga-w6.md).**
[#801](https://github.com/setjoin/setjoin/issues/801) qualified the
historical V340 delivery. The V001 lineage needs separate named, signed
media and operator evidence. The empty pin set in `trust.py` rejects
every production keyring. Provision the trusted
bootstrap tool and a reviewed SHA-256 pin independently of the delivery.
Never install a verifier, keyring or pin obtained from an incoming package.
GitHub Actions builds unsigned inputs only.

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

## Package directory modes

The [Debian builder](formats.py) sets directory modes inside the new
package tree to `0755`, including the control directory and every parent of
the installed files. This also applies under umask `077`. The signed file
modes, input directories, private work parent and caller's umask stay
unchanged. A permission error stops the build before publication.

[Delivery admission](delivery.py) prepares `/var/lib/setjoin` before taking
the state and activation locks. On a fresh host it creates this root-owned
directory privately and sets it to `0755`. It preserves a safe existing
root-owned directory's permissions, including `0700`. Legacy
`setjoin`-owned state transfers to root with mode `0755`. Preparation leaves
children untouched. A creation collision or failed mode change stops that
attempt before admission. Inspect any private directory left by an
interrupted initialization before retrying.

## Configuration preflight

Install and configuration refresh read the parser shipped in the signed
tree. Neither operation may leave Python bytecode in that tree. The
[package tests](../../scripts/deploy/test-package-server-release.py)
verify a signed copy after accepted settings and after rejection of
retired ACME settings in a file or in the environment.

An unexpected file still invalidates a package. Preserve the failing
inventory and stop. Use a clean, independently authenticated copy for the
next attempt. The fix leaves any previously changed release untouched.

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
After [state preparation](#package-directory-modes), `delivery.py` checks
`.package-pending` under `.activation-lock`. It refuses to advance the
delivery high-water mark to a different release while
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

# Signed package preflight on 20 December 2026

**[W6 #803](2026-12-20-first-core-ga-w6.md) remains on hold.** These
disposable builds repeat the affected checks with a new signing identity.
The release owner and an independent operator must repeat qualification
with the final media.

## Why the original packages failed

On the [first QA pair](2026-12-20-first-core-ga-w6.md#rollback-and-file-inventory),
the shared configuration check imported `yaml-config.py` into Python.
A bytecode file appeared in the installer copy. Refreshing the live
configuration created another one inside the active release. The verifier
correctly rejected both changed inventories.

The fix in `1e5772c91` runs the shipped parser from source in an isolated
Python process with bytecode writes disabled. The
[regression test](../../scripts/deploy/test-package-server-release.py)
runs the actual preflight from a different directory with ordinary Python
cache settings. It verifies three independently signed copies after an
allowed configuration, a file refusal and an environment refusal.
All three failed verification before the fix and passed afterward.
Refusals name the triggering setting and keep its value private.

All 20 package tests passed under each of `022`, `027` and `077` with
both native package builders required. The TLS socket tests, upgrade
contracts and planted contract failure passed. Existing installations with
extra files still require [operator attention](../../deploy/packages/README.md#configuration-preflight).

## Exact lab inputs

Both cases used the [original Ubuntu profile](2026-12-20-first-core-ga-w6.md#ubuntu-2404-qa)
in separate networkless QEMU guests. They used the same kernel, PostgreSQL
18.7, PgBouncer 1.26.2, local SeaweedFS 4.56, Webmail build `1797755687267`
and development compiler settings. The source trees had 6,689 and 6,692
tracked files respectively. We checked the original Git blobs and modes
before changing the lab versions and applying only the
[preflight script](../../deploy/scripts/lib-livekit.sh) to the two payloads.
The script's SHA-256 was
`726d6bed26cb711949f7a838baaea194aa49c3fb6aea221acda9e138e4110e81`.
The package tools included the W6 permission and directory scan fixes.

| Input | V001 | V002 |
| --- | --- | --- |
| Base revision | `ebc5fefbdd2629a5f787aae5d910f2388722c51d` | `71c6073a35ee1d0efe61bbab24442f4825538600` |
| QA version | `2099.1.805` | `2099.1.806` |
| Signed files | 2,702 | 2,703 |
| Release manifest SHA-256 | `f65bb4387f0694c7a008eb0214e3c508dd253061e8aea52f5bd7ea303a5e3866` | `920b78294817231fd47791eed0d746f1c34244a7c3ad3cde09bf97761d6a468a` |
| Offline archive SHA-256 | `65a2a3d7959acdd4baad98df1bc703c3d70824309e8a1f6701920480ef68e70f` | `b2327051a31e7f4b2f596fbc5c10b9b1a32b333bb280d8ccd830dc2fff832913` |
| Debian SHA-256 | `c5c2962434f205fc0a13cbe48b97d9854728859c1335c28fe959d7685779bb77` | `6c27d0390d4b1d8d610f17043d26b0d137b6c6383516474de9fbb16f43f067d7` |
| RPM SHA-256 | `3e3a8657122ab3a0c194332c91d7a3a3d97042e81521c6a339776d0de8cb1950` | `c033727a1d211103c43e8e07be6bb76d0b81342e8f4c054c2c635f391cef9674` |

Both tar inventories, both native package pairs and the negative Debian
signature controls passed. The V002 Debian build used umask `077`.
The control root and 37 data directories were `0755`. The lab's signed
APT `InRelease` had SHA-256
`c52c42115c8b0cdede0e7bd038976dae7fd4902a33d472c650b9cbd0f893e8ef`.
The lab kept verification keys on a separate read-only volume and destroyed
the temporary signing keys. Only the V002 Debian package went through APT.
DNF and live OCI deployment remain unverified on this pair.

## Installation and handoff

At each check we compared the list of files, modes, sizes and SHA-256
values with the pinned manifest. We ran `mailctl package verify` on both
the original installer directory and the active V001 release after setup.
Both installations passed. Neither created a Python cache directory.
With umask `077` in the automatic case, fresh delivery state was
root-owned and had mode `0755`.

| Activation under the [guest probe](../../deploy/DOX.md#disposable-guest-verification) | Service PID | Connections | Refused | HTTP bodies | HTTPS bodies |
| --- | --- | ---: | ---: | ---: | ---: |
| Signed APT with automatic restart | 5509 → 5977 | 1,772 | 0 | 34 | 34 |
| `setjoinctl upgrade` after staging | 5487 → 6050 | 998 | 0 | 21 | 21 |

With `AUTO_RESTART_ON_UPGRADE=false`, the second guest first installed
the Debian package and confirmed the original PID, active link, V001
ledger, draft and attachment were unchanged. The connection probe
covered the following manual activation. Both probes therefore observed
a PID change.

In both guests all eight systemd socket identities stayed fixed. The
counts include 20 sync connections per guest. Ordered replay, SSE
reconnection and guest mailbox isolation passed. V001 kept its original
timestamp and the new evidence row matched the V002 migration digest.
The active V002 tree passed the full inventory and native verification.
The retained V001 files still matched their original manifest.
Each guest served the original message and the same 4,021-byte attachment.

## Recovery and package verification

A copy of the stopped automatic-upgrade guest created and verified a
fresh recovery set. It restored into a second PostgreSQL cluster with
its own PgBouncer pool and SeaweedFS storage. All 9,403 catalog entries
matched. We used the [bootstrap role procedure](../guides/RESTORE_REHEARSAL.md#match-the-bootstrap-role)
and checked that the temporary privileges were gone after the restore.
The grants, policies and role memberships matched.

| Item | Recorded value |
| --- | --- |
| Recovery set | `7c9d1f7f-ea5b-4469-8712-4a345fe62533` |
| Manifest SHA-256 | `1657092a05e3bf5302bfe364dc32cef22516f6b13465334a81992edae37afa81` |
| Source and target clusters | `7721354869818110843` → `7721361008924226621` |
| Target | `9db242be-b514-418f-9a8d-8a6bc09ae741` |
| Restore proof | `be1369b3-9ecf-4f34-bb3a-9920c56d7b4f` |
| Attachment SHA-256 | `4d561f7715ad660facdbc7efa874bf08b2e7bf83699fa84b9889d2dc39b48574` |

The target passed all seven checks, including sign-in, draft retrieval
and full attachment comparison. Submitting the same proof twice returned
the same IDs. Readback on the source matched the recorded set, manifest,
target and proof. The old installer copy now reached the downgrade check
and was rejected for its version.

We ran `upgrade.sh refresh-setjoind-env` normally and then repeated it
with the requested HTTP port already occupied. The second refresh failed
as intended. Automatic rollback restored the units, projections and
working listener. Login and the original draft and attachment still passed.

After **each** refresh attempt, all 2,703 V002 files matched the signed
manifest, no cache directory appeared and `mailctl package verify`
accepted the active release. The 2,702 original V001 files still matched.
The active link, migration ledger and release high-water mark were intact.
This corrects the earlier failure for the tested builds. Keep the
[operator and release gates](2026-12-20-first-core-ga-w6.md#owners-and-open-decisions)
open for the final delivery chain.

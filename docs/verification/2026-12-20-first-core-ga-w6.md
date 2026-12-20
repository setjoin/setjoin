# First Core GA qualification on 20 December 2026

**[W6 #803](https://github.com/setjoin/setjoin/issues/803) · HOLD.**
The V001 cut is verified. Staged and automatic APT upgrades to V002
preserved mail and socket continuity in QA. Release still requires two
owner-signed builds and independent operator evidence on the
[supported profile](../design/release-maturity-and-first-ga-boundary.md#server-platform-profiles).

## Inputs at the cut

All 14 native dependencies of [#771](https://github.com/setjoin/setjoin/issues/771#issuecomment-7860037196)
closed before the cut. [#837](https://github.com/setjoin/setjoin/commit/381d98a9e438689f1d0bfe88fd22d09224f48921)
landed V319–V321. [#839](https://github.com/setjoin/setjoin/commit/b66593b7a36365068252efabbfd6e80b9184a9bc)
landed V322–V340.

| Accepted wave | Evidence carried into W6 |
| --- | --- |
| [W3](https://github.com/setjoin/setjoin/issues/800) | [#759](https://github.com/setjoin/setjoin/issues/759) moved service ownership to `setjoind`. [#854](https://github.com/setjoin/setjoin/commit/3ae8ca5bdececc6b849022c4b845a61415af1fe1) finished the shared HTTP and blob work. |
| [W4](https://github.com/setjoin/setjoin/issues/801) | One SQL tree, retirement of client re-ingestion, approval governance, receipts and updater retirement through V336. V337 includes [#843](https://github.com/setjoin/setjoin/issues/843). V339 and V340 cover first-account state and the mailbox trigger. [#859](https://github.com/setjoin/setjoin/commit/43b03f0a3aced8af61b147670f4c25183fe4d39c) verified the Compose runtime. |
| [W5](https://github.com/setjoin/setjoin/issues/802) | V322–V324 cover [#767](https://github.com/setjoin/setjoin/issues/767) attribution and replay. V338 hardens rule execution. |

From #839 to [the reference](https://github.com/setjoin/setjoin/tree/2d008a3638f2397aa47d4c6f0a70f0ddad461797/sql),
only [#860’s DLP test](https://github.com/setjoin/setjoin/commit/821a5e6fd89386a0fa7cb67a8f9d914a46a4160e)
changed under SQL. The reference had 336 migrations through V340 and 867 Reducer files.
Reducer tree `44462056ee415bab17fbab06e56014a13f28d07f` stayed identical
through the [V001 merge](https://github.com/setjoin/setjoin/commit/35c47ce7c28d88135a10c71b4c804390941e9bb5)
and the combined queue. [#865](https://github.com/setjoin/setjoin/pull/865)
added V002 for atomic Calendar and Contacts overwrites. It preserved V001
and updated the Reducer tree to `11acbf4a049b9ecb2fe24deabfaf890939949483`.

| Tested revision | Hosted merge queue | pgTAP on each PG version | Live PG18.7 SQL contracts |
| --- | --- | --- | --- |
| [V001 · ebc5fefb](https://github.com/setjoin/setjoin/commit/ebc5fefbdd2629a5f787aae5d910f2388722c51d) | [14,720 Rust tests](https://github.com/setjoin/setjoin/actions/runs/50346094120) | 13,741 assertions in 692 files | 1,492 |
| [V002 · 71c6073a](https://github.com/setjoin/setjoin/commit/71c6073a35ee1d0efe61bbab24442f4825538600) | [14,725 Rust tests](https://github.com/setjoin/setjoin/actions/runs/50584566035) | 13,797 assertions in 694 files | 1,491 |

Both queues passed guards and matched all selected Rust tests once over
eight shards. PostgreSQL 17.12 and 18.7 matched each pgTAP total with zero
skips or TODOs. All four runs used disposable `mailserver_test` databases
after a guest helper refused another name. Both revisions passed 14 live
denial probes and the 189-table `rls_full_matrix` on PG18.7.

## Schema comparison

We [reproduced the cut](../guides/SCHEMA_BASELINE.md#reproducing-the-cut)
with matching server and `pg_dump` versions, UTC, `en_US.UTF-8`,
each revision's own [Reducer replay](../../scripts/reload-reducers.sh),
[role provisioning](../../scripts/provision-roles.sql) and the existing
[normalization](../../scripts/guards/check-schema-determinism.sh).

| Comparison | Bytes | Shared normalized SHA-256 |
| --- | ---: | --- |
| PG17.12, V340 and V001 with test fixtures | 5,455,526 | `fc220c33a80e044625c2727f2eaa3ff67260156ead3799851b473f4b328168b9` |
| PG18.7, V340 and V001 with test fixtures | 5,464,326 | `aee736c8f1433a04d09a1c578c1f4b5a623a9a51f9e3de89630f8d8156d57405` |
| PG18.7, installer V001 before and after two no-op applies | 5,449,019 | `13313c9c9e1823642634eb5d4097f70575b343d0d7d0b546522a498118e41a6c` |
| PG18.7, fresh installer V002, upgraded V001 and repeated V002 apply | 5,457,308 | `ce8ede6c48c64024e20b2c12c727fe293459740dda2fa534c46fac53f3288443` |

Excluding random restriction keys, strict V340 and V001 dumps differed
only by the generation comment `setjoin.schema.v1.771`.
The strict installer dumps matched within each comparison. The owner CLI
found V002 alone pending, preserved V001's timestamp and left both rows
unchanged on replay. The older CLI refused V002. The direct database suite
covered cancellation and transaction rollback.

| Committed migration | Raw SHA-256 |
| --- | --- |
| [V001](../../sql/dbschema/V001__baseline.sql) | `ee844518d340bbbfce896681d6ab4b61a83a0c0b2fae2aac5dceebbf4420e91a` |
| [V002](../../sql/dbschema/V002__atomic_overwrite_import.sql) | `12ba3747e4bffd658bfb033f803f3217bd531aea25429c55798ab10ddeee6c7d` |

## Ubuntu 24.04 QA

These offline QEMU guests used the committed V002,
Ubuntu 24.04.5 LTS x86_64, kernel `6.8.0-155-generic`, systemd 255,
PostgreSQL 18.7, PgBouncer 1.26.2 and local SeaweedFS 4.56.

Both QA builds used disposable keys, synthetic Cargo versions, Webmail
`1797755687267` and optimized `sha2`, `hmac` and `postgres-protocol` for
emulation. The lab treated V002 as additive.

| QA build | Inventory | Release manifest SHA-256 |
| --- | ---: | --- |
| `2099.1.803` from V001 | 2,702 files | `2782041bedd416ac107795bb65ef7fa66422e9c9c3fcad0dd8115d58d5da91b9` |
| `2099.1.804` from V002 | 2,703 files | `ecb96ff978a3654d4cdc841d6884dc02637e55436d6b958b98ca16ddc4d8d4c3` |

### Delivery checks

Both archives and both sets of package signatures verified. Altering either
Debian control or data bytes invalidated the signature. Only the patches
ran through APT. DNF and live OCI remain unverified for these builds.

| Artifact | V001 SHA-256 | V002 SHA-256 |
| --- | --- | --- |
| Offline | `ae9619fc1e27f00506a7669b3272db66c587b5914a35dcd9606639432cd550df` | `9848530de95ed507d241b8971aa221e025066df2f4489208d6f1515936a3e1be` |
| RPM | `f4e00f8d5756070780cb9f33b865134df414388ba0d3584f7a09c6eed81d0c54` | `c4fc42420bd04e7dda07980922cac6f3c65aea12ddc61a01861e1bdaa2075488` |
| Debian | `eab4a030aa6b1274cd60a68a69c2c30a543f4f1b375962267ddcbc274db4dd3e` | See both builds below |

Each [install](../../deploy/scripts/install.sh) used a fresh cluster, a
verified V001 tree and a separate QA trust volume. After bootstrap login
retirement, one administrator signed in and saved a 4,021-byte attachment.

| Debian patch | SHA-256 of package | SHA-256 of APT `InRelease` |
| --- | --- | --- |
| Original build, umask `022` | `6d2d720a3797628d3661c03d02aaa152fe973e200c0dc3de7da5c7783f211743` | `88406f56ac25c926e1a47a02c51bf5ccbe487067eb2b3bbdd49e02e1ab8cccf7` |
| Fixed builder, umask `077` | `57d3e91746320868cde43d009d16c8b5cbbeab09d428ad21ef0a2ab9be41844f` | `2273c72a9b51a220af0a72de9a6afb8fdd0143ae0e1ad2a3feb2624210fed150` |

**Staged activation.** With `AUTO_RESTART_ON_UPGRADE=false`, APT left
the PID, current link, V001 ledger and message intact. The
[disposable guest probe](../../deploy/DOX.md#disposable-guest-verification)
observed `setjoinctl upgrade` change the PID from 5453 to 5994. All eight
socket invocation IDs stayed fixed. All 609 connections completed without
a refusal, including 20 sync connections. Ten HTTP and ten HTTPS bodies
finished. Ordered replay, SSE reconnect and guest isolation passed.
The V001 timestamp and V002 provenance matched, and the operator retrieved
the same message and full attachment after activation.

**Automatic activation.** The second guest created fresh root-owned
delivery state at `0755` under umask `077`. APT installed the rebuilt
package and changed the PID from 5447 to 5906. All 1,369 connections
completed with zero refusals and the same eight systemd socket identities.
All 26 HTTP and 26 HTTPS bodies completed. Sync replay, guest isolation,
ledger continuity, sign-in and full attachment comparison passed.

### Recovery of the automatic upgrade

The first restore lacked the retired grantor `mail`. A fresh trial [matched that role](../guides/RESTORE_REHEARSAL.md#match-the-bootstrap-role)
without enabling login and retired its temporary privileges. The
installed CLI authenticated a new set. All 9,403 catalog entries matched.

| Recovered QA V002 | Identity |
| --- | --- |
| Recovery set | `9b8fd1d4-4086-4c25-9ac4-4c46617f5cdd` |
| Manifest SHA-256 | `ad27b1e5d15b55a00c4ac4f90a46c62f5d8e09bfd8e3f96156b8bc8f40f63cac` |
| Source and target clusters | `7721314789525209970` → `7721320470095950881` |
| Target | `24c9ab70-bee5-4e52-beb5-5eed29f169bb` |
| Proof | `67be988a-7c03-4534-bda3-4777b220d74a` |

The target used a separate SeaweedFS process and PgBouncer pool in the
same offline guest. All seven restore checks passed, including sign-in
and the full 4,021-byte attachment. Proof replay and readback matched
the same set.

### Rollback and file inventory

A separate probe used the retained V001 package. The host refused the
downgrade and preserved the active V002 link, ledger and high-water mark.
An occupied HTTP bind forced automatic configuration rollback. The service
restored its units and projections. Login and the draft attachment passed.

**Open packaging defect.** The configuration preflight wrote
`deploy/scripts/__pycache__/yaml-config.cpython-312.pyc` into the installer
working copy and, on refresh, into the active release. Both retained trees
matched before refresh. `mailctl package verify` refused the changed trees
and preserved the high-water mark.

### Package checks

With the [mode fixes](../../deploy/packages/README.md#package-directory-modes),
all 19 [package tests](../../scripts/deploy/test-package-server-release.py)
passed under `022`, `027` and `077`. The rebuilt Debian control root and
37 data directories were `0755`. Signed file bytes and modes matched.
After the guest runs, package tests verified the final scan-error fix,
failed mode changes, private staging and no publication on failure.
The [upgrade suite](../../scripts/guards/check-upgrade-contracts.sh)
passed under a private home. Compose used a stub runtime.

## Development upgrade and recovery

Ubuntu 26.04.1 x86_64 on WSL2 ran PG18.7, PgBouncer 1.25.1 in transaction
mode and local SeaweedFS 4.56. The installer database phase ran on dedicated
clusters. The locked Rust 1.99.0 builds reported `0.0.0`. Webmail typechecking
and the production build passed.

| Artifact | V001 SHA-256 | V002 SHA-256 |
| --- | --- | --- |
| `setjoind` | `874da49d7822996cb41853ef19e36ef8c47cf57ac367cae0071b458960e637d5` | `0783dc278a209accbffcd25ca4e644863447ad6658bbd7d38bb4465210f01bd8` |
| `mailctl` | `e9605760256645c49c9c0d0ce1576ef331d34a31003a4e90673df851844c4d36` | `f6c815a7f87f73316bdf4fd5f627bbf092edda3d70dff2743a02b1ba2b3535e4` |

The [handoff probe](../../scripts/deploy/test-socket-handoff.py) ran with
parent-held sockets. The initial incomplete TLS fixture timed out. With
the documented peer and switches, V002 completed 54 connections and a
25.037-second stalled drain. A temporary driver then applied V002 to a
populated V001 database and passed the descriptors in reverse order.
All 50 connections completed across HTTP, HTTPS, IMAP, IMAPS, SMTP, SMTPS,
submission and federation with zero refusals. Both active bodies, ordered
sync replay, SSE reconnect and guest isolation passed.

### Independent development recovery sets

Each [restore](../guides/RESTORE_REHEARSAL.md) used the matching
`mailctl backup create` and `verify`, a new PostgreSQL cluster, separate
SeaweedFS storage and `pg_restore --exit-on-error` retaining ownership and
grants. The operator ran `mailctl schema provision-roles --yes`, `check`
and `preflight`. The source cluster was `7721300076957988432`.

| Evidence | V001 | V002 |
| --- | --- | --- |
| Recovery set | `20d5762c-a8ac-4053-b70d-473e709ad536` | `2dbc90cd-5c01-46a7-a78e-f8e4837a3ac4` |
| Manifest SHA-256 | `4682cbc425fefdc1ed537f3477a6124b7f9a3f2bce6fa4f516ea7856461e6729` | `817798a3523a6c6fc9e5698c72e436b7113ca84a3458ef530dea1133e1755fcc` |
| Restored cluster | `7721303994999450637` | `7721305089103854698` |
| Isolated target | `ff5b3660-c088-4b6c-b4fb-750fa276f13d` | `eae805f8-33c9-4831-82e8-36fa99e1188c` |
| Restore proof | `ed3d31bf-4be7-4464-b32c-2dc3b1268e0f` | `f0e6173b-7d43-4870-b5b1-999ccf470c70` |

Each target passed all seven checks, including identity, counts,
representative IDs, encrypted configuration, real sign-in, JMAP draft,
attachment bytes, readiness and endpoint isolation. Both proofs replayed
and read back against the same set. Both CLIs refused incomplete proofs.
The restored V001 service still served the original account, draft and
attachment after the source advanced to V002.

Restore dumps differed from their sources. PostgreSQL reparsed 30 CHECK
expressions with different parentheses and reordered seven GRANT pairs.
Reparsing each source expression on a temporary table in a rolled-back
transaction reproduced the restored definition. The grant sets and role
memberships matched. There were no other differences. This comparison
does not relax the byte equality required for the baseline cut.

On a separate copy V002 rejected eight changes covering the dump, restore
list, inventory, configuration, attachment, manifest and both keys. The
original proof stayed intact. Over five minutes each V002 service completed
600 Drafts queries and 600 full 4,129-byte attachment comparisons at four
requests per second with no retries. This measured one synthetic account.

The backup suite ran in parts. The eight root-only account cases passed
in an offline Ubuntu 24.04 container. The remaining suites passed on WSL2.

## Owners and open decisions

- **Deployment maintainers · #803.** Resolve the [preflight cache write](#rollback-and-file-inventory).
  Reverify signed inventories after install, refresh and rollback.
- **Release engineering · [#803](https://github.com/setjoin/setjoin/issues/803).**
  Review the named revisions, migration impact, build provenance,
  independent trust roots and [delivery index](../../deploy/packages/README.md).
  Record the offline, Debian, RPM, repository and both OCI digests.
- **Independent operator · #803.** On the exact Ubuntu profile, bind
  [install](../guides/SINGLE_NODE_SETUP.md), [patch](../guides/UPGRADE.md),
  both handoff modes, interruption, [rollback](../guides/UPGRADE_RECOVERY.md)
  and [restore](../guides/RESTORE_REHEARSAL.md) to those digests. Report
  each deployment path separately. Repeat checks when inputs change.
- **Product, security, client and operations leads · [#796](https://github.com/setjoin/setjoin/issues/796).**
  Apply [maturity gates](../design/release-maturity-and-first-ga-boundary.md)
  to each capability, client and migration path. Publish support limits,
  load, security and recovery evidence. Keep Office and Meet optional and
  off by default. HA and other server profiles have separate gates.
- **Verification · [#797](https://github.com/setjoin/setjoin/issues/797).**
  [19 December](https://github.com/setjoin/setjoin/actions/runs/50472694097)
  and [20 December](https://github.com/setjoin/setjoin/actions/runs/50609923462)
  each passed 369 cases with 45 declared skips and no retries.
  [#707](https://github.com/setjoin/setjoin/issues/707) has two of seven
  qualifying nights. A human administrator decides on promotion.

[Signed v2026.12.0](https://github.com/setjoin/setjoin/issues/778)
and [W4 recovery](https://github.com/setjoin/setjoin/issues/801) cover
V340 only. [#855](https://github.com/setjoin/setjoin/pull/855) remains
a separate draft. Outlook, AD and customer migration acceptance stay with
[Exchange qualification #1](https://github.com/setjoin/setjoin/issues/1).

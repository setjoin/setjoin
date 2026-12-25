# Program directory

Use [GitHub issues](https://github.com/setjoin/setjoin/issues) for scope, owners, acceptance criteria and live dependencies. [ADRs](../README.md#decisions) record decisions. Rollout requires its own approval.

## First Core GA

[First Core GA](https://github.com/setjoin/setjoin/issues/796) targets the [Ubuntu 24.04 LTS x86_64 profile](../design/release-maturity-and-first-ga-boundary.md#server-platform-profiles) with PostgreSQL 18, PgBouncer and local SeaweedFS. [Other CPU builds](../../.github/CI-RUNNERS.md#first-core-ga-server-builds) are optional. The customer's classic Outlook, AD and migration checks belong to [Exchange qualification](https://github.com/setjoin/setjoin/issues/1). They do not gate First Core GA. Core GA does not certify Exchange replacement.

### W0 verification · 2026-12-25

[The 25 December run](https://github.com/setjoin/setjoin/actions/runs/51776544006) broke the six-night sequence. [W0](https://github.com/setjoin/setjoin/issues/797) also allows [three consecutive full dispatches on one revision](../../webmail/e2e/DOX.md#same-revision-candidate-review) for administrator review. Keep nightly evidence separate. [#707](https://github.com/setjoin/setjoin/issues/707) retains the human decision. Release remains on hold.

### Delivery check · 2026-12-20

**Core GA remains on hold.** [#771](https://github.com/setjoin/setjoin/issues/771#issuecomment-7860037196) closed after [#862](https://github.com/setjoin/setjoin/pull/862) merged the verified V001 baseline. [#865](https://github.com/setjoin/setjoin/pull/865) then delivered the first forward migration, V002. The [W6 qualification record](../verification/2026-12-20-first-core-ga-w6.md) separates the development upgrade and recovery results from the outstanding release-owner and operator checks in [#803](https://github.com/setjoin/setjoin/issues/803).

### Delivery check · 2026-12-18

[PR #860](https://github.com/setjoin/setjoin/pull/860) landed at [821a5e6f](https://github.com/setjoin/setjoin/commit/821a5e6fd89386a0fa7cb67a8f9d914a46a4160e). The [merge queue](https://github.com/setjoin/setjoin/actions/runs/50223863513) verified 14,721 Rust tests and 13,740 pgTAP assertions. [Draft #855](https://github.com/setjoin/setjoin/pull/855) includes this change. Signing and rollout require separate approval.

| Wave and owner | State | Evidence and remaining work |
| --- | --- | --- |
| [W0 · Verification](https://github.com/setjoin/setjoin/issues/797) | Open | [#707](https://github.com/setjoin/setjoin/issues/707) tracks scheduled runs and the administrator decision. The [manual six-phase run](https://github.com/setjoin/setjoin/actions/runs/50220517794) passed 369 cases without retries, with 45 declared skips. It does not count toward the seven scheduled runs. The [20 December follow-up](../verification/2026-12-20-browser-complete-w0.md) records two consecutive qualifying nights after the 18 December failure. |
| [W1 · Admin switches](https://github.com/setjoin/setjoin/issues/798) | Closed | [#805](https://github.com/setjoin/setjoin/pull/805) introduced admin switches. [#755](https://github.com/setjoin/setjoin/issues/755) records the final checks. |
| [W2 · Client and server access](https://github.com/setjoin/setjoin/issues/799) | Closed | Client entry points, scoped transactions and PolicyGate landed in [#808](https://github.com/setjoin/setjoin/pull/808). |
| [W3 · Server cutover](https://github.com/setjoin/setjoin/issues/800) | Closed | The unified host, domain modules and comparison evidence are accepted. [#670](https://github.com/setjoin/setjoin/issues/670) records the lease and rollback checks. |
| [W4 · Operations and governance](https://github.com/setjoin/setjoin/issues/801) | Closed | [#778](https://github.com/setjoin/setjoin/issues/778) verified the signed V340 packages, offline archive and private OCI pair. W4 records the isolated restore. These artifacts predate the baseline reset. |
| [W5 · Rules](https://github.com/setjoin/setjoin/issues/802) | Closed | [#766](https://github.com/setjoin/setjoin/issues/766), [#769](https://github.com/setjoin/setjoin/issues/769) and [#846](https://github.com/setjoin/setjoin/issues/846) verify rule replay and editing. [#843](https://github.com/setjoin/setjoin/issues/843) and [#840](https://github.com/setjoin/setjoin/issues/840) verify blocking DLP before external approval and rechecking on dispatch. Overrides stay deferred under [#852](https://github.com/setjoin/setjoin/issues/852). |
| [W6 · Baseline and release media](https://github.com/setjoin/setjoin/issues/803) | Open | [#771](https://github.com/setjoin/setjoin/issues/771) owns the [V001 cut](../guides/SCHEMA_BASELINE.md). Qualify the new signed baseline and its first patch on the initial supported server profile before release. |

### Delivery check · 2026-12-17

The [December 17 record](https://github.com/setjoin/setjoin/blob/821a5e6fd89386a0fa7cb67a8f9d914a46a4160e/docs/agents/PROGRAM_STATUS.md#delivery-check--2026-12-17) covers the earlier integration. The tables and runtime notes below are historical. See the [December 20 check](#delivery-check--2026-12-20) for the current release decision.

### Delivery check · 2026-12-16

Checked against [main at c6a838d2](https://github.com/setjoin/setjoin/tree/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1). Follow the wave link for subsequent changes. [Draft #839](https://github.com/setjoin/setjoin/pull/839) at [`6bb40717`](https://github.com/setjoin/setjoin/tree/6bb40717b15395775d6cbcfddb97b080d40c919c) combines W3–W5 and carries browser fixes for W0. It remains unmerged. Each wave needs its own acceptance evidence.

| Wave and owner | State at the check | Delivery evidence and remaining work |
| --- | --- | --- |
| [W0 · Verification](https://github.com/setjoin/setjoin/issues/797) | Open | [#807](https://github.com/setjoin/setjoin/pull/807) fixed the parallel guard race. [#707](https://github.com/setjoin/setjoin/issues/707) requires seven consecutive qualifying scheduled browser runs on `main` and an administrator decision. The December 14 checkpoint recorded 0 of 7. |
| [W1 · Admin switches](https://github.com/setjoin/setjoin/issues/798) | Closed | [#805](https://github.com/setjoin/setjoin/pull/805) merged surface switches, live revocation and client policy. |
| [W2 · Client and server access](https://github.com/setjoin/setjoin/issues/799) | Closed | [#808](https://github.com/setjoin/setjoin/pull/808) merged the client, scoped transactions and PolicyGate. The [acceptance record](https://github.com/setjoin/setjoin/issues/799#issuecomment-7547901955) identifies the tested revision and hosted checks. |
| [W3 · Server cutover](https://github.com/setjoin/setjoin/issues/800) | Open | [#759](https://github.com/setjoin/setjoin/issues/759) still needs equivalent [routing coverage](https://github.com/setjoin/setjoin/issues/682) and a deployment rehearsal on the final single-server revision. [PR #686](https://github.com/setjoin/setjoin/pull/686) for [#670](https://github.com/setjoin/setjoin/issues/670) remains open. Use its code and review notes as inputs. |
| [W4 · Operations and governance](https://github.com/setjoin/setjoin/issues/801) | Open | [#837](https://github.com/setjoin/setjoin/pull/837) merged the SQL cleanup in [#764](https://github.com/setjoin/setjoin/issues/764). Verify [recovery](https://github.com/setjoin/setjoin/issues/777), [signed delivery](https://github.com/setjoin/setjoin/issues/778), [approvals](https://github.com/setjoin/setjoin/issues/779) and [SQL unification](https://github.com/setjoin/setjoin/issues/780). |
| [W5 · Rules](https://github.com/setjoin/setjoin/issues/802) | Open | [#837](https://github.com/setjoin/setjoin/pull/837) delivered the rule engine changes in [#765](https://github.com/setjoin/setjoin/issues/765). Bounded attribution and rescue signals ([#767](https://github.com/setjoin/setjoin/issues/767)), [personal preview](https://github.com/setjoin/setjoin/issues/766) and [admin replay](https://github.com/setjoin/setjoin/issues/769) still need evidence. |
| [W6 · Baseline and release media](https://github.com/setjoin/setjoin/issues/803) | Open | Before deriving V001, check [#771 and its dependencies](https://github.com/setjoin/setjoin/issues/771), including #759, #767 and #777–#780. Include [#843](https://github.com/setjoin/setjoin/issues/843) if its schema change lands before the cut. Then qualify installation, the first patch and isolated restore on the [supported profile](../design/release-maturity-and-first-ga-boundary.md#server-platform-profiles). |

### Runtime and release evidence

[Delivery as of 2026-12-20](#delivery-check--2026-12-20) supersedes the December 16 runtime snapshot below.

[ARCH-037](../adr/ARCH-037-setjoind-modular-monolith-topology.md) defines the server topology. [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) calls for a single `setjoind` server, one SQL tree and named packages or OCI images in place of the updater.

- **Merged source on `main`.** The [server tree](https://github.com/setjoin/setjoin/tree/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1/server/bins) contains `setjoind` alongside `setjoin-server` and `setjoin-auth`. The [archive builder](https://github.com/setjoin/setjoin/blob/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1/scripts/deploy/package-server-release.sh#L190) still stages `setjoin-updater` even for unified archives. The [SQL tree](https://github.com/setjoin/setjoin/tree/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1/sql) still contains `sql/auth/`.
- **Draft #839.** The [candidate SQL tree](https://github.com/setjoin/setjoin/tree/6bb40717b15395775d6cbcfddb97b080d40c919c/sql) brings authentication and mail under [one SQL contract](../../sql/AGENTS.md). The draft removes the split launchers and retires the updater in [V336](https://github.com/setjoin/setjoin/blob/6bb40717b15395775d6cbcfddb97b080d40c919c/sql/dbschema/V336__retire_transactional_updater.sql). Its [package builder](https://github.com/setjoin/setjoin/blob/6bb40717b15395775d6cbcfddb97b080d40c919c/deploy/packages/build.py#L115) uses `setjoind` as the sole server, with `mailctl` and optional `asrbotd`. Follow the [upgrade instructions](https://github.com/setjoin/setjoin/blob/6bb40717b15395775d6cbcfddb97b080d40c919c/docs/guides/UPGRADE.md) for this revision.
- **Cutover evidence.** For [#759](https://github.com/setjoin/setjoin/issues/759), verify live dispatch, unmatched paths, subtree handling, allowed methods and EdgeContract after retiring the route inventory. Check deployment contracts and rehearse the cutover. [W3](https://github.com/setjoin/setjoin/issues/800) also requires both successful drain and visible shutdown failure.
- **Signed media.** [#778](https://github.com/setjoin/setjoin/issues/778) took over release trust verification from [#300](https://github.com/setjoin/setjoin/issues/300). The candidate’s [approved root digest set](https://github.com/setjoin/setjoin/blob/6bb40717b15395775d6cbcfddb97b080d40c919c/deploy/packages/trust.py#L16) is empty. The release owner must independently verify real Debian, RPM, OCI and offline artifacts, recording version, digest, platform, trust-root provenance and rejection of tampered or untrusted inputs. Report fresh installation and upgrade results separately. Match the backup to the [isolated restore](https://github.com/setjoin/setjoin/issues/777) by recovery-set UUID and carry the results into [#803](https://github.com/setjoin/setjoin/issues/803).

### Agent Access Door and rules

See [W4 and W5 on 2026-12-18](#delivery-check--2026-12-18) for the latest issue states. The December 16 decision still applies.

[The original request #148](https://github.com/setjoin/setjoin/issues/148#issuecomment-7438830155) closed after [#688](https://github.com/setjoin/setjoin/pull/688) recorded [ARCH-039](../adr/ARCH-039-agent-access-door.md) and [#743](https://github.com/setjoin/setjoin/pull/743) delivered [#718](https://github.com/setjoin/setjoin/issues/718). [W1 #805](https://github.com/setjoin/setjoin/pull/805) changed the fresh-install default from off to on under [#762](https://github.com/setjoin/setjoin/issues/762). Disabling the protocol blocks agent requests and cancels pending actions. Rollout still requires approval.

Within [Smart Rules #754](https://github.com/setjoin/setjoin/issues/754), [W5 #802](https://github.com/setjoin/setjoin/issues/802) covers evaluation, limited attribution and previews. [Cleanup suggestions #768](https://github.com/setjoin/setjoin/issues/768), [agent rule proposals and grant advice #770](https://github.com/setjoin/setjoin/issues/770) and [Rule Health #804](https://github.com/setjoin/setjoin/issues/804) remain post-GA.

**DLP decision · 2026-12-16.** First Core GA excludes a DLP override. Neither ordinary external-send approval nor an administrator preview can authorize blocked mail. [#779](https://github.com/setjoin/setjoin/issues/779) and [W4 #801](https://github.com/setjoin/setjoin/issues/801) remain open for governance and delivery evidence. [#840](https://github.com/setjoin/setjoin/issues/840) and [#843](https://github.com/setjoin/setjoin/issues/843) require rejection before review and a policy recheck at dispatch. A new block leaves the request pending and sends nothing. [#852](https://github.com/setjoin/setjoin/issues/852) only evaluates whether to propose a separate process after GA.

## Active / held programs

The [admin switches](https://github.com/setjoin/setjoin/issues/755), [zero-legacy cutover](https://github.com/setjoin/setjoin/issues/756) and [packaging and runtime scope](https://github.com/setjoin/setjoin/issues/772) retain their original acceptance criteria. See [ARCH-041](../adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) and [product positioning](../product-positioning.md) for their boundaries.

Exchange-first extensibility uses open protocols, MCP, webhooks and typed admin switches. Optional Meet and Office workloads remain off by default. ARCH-042 supersedes the earlier [public extension control plane](../design/extension-control-plane-public-system-apps.md), managed dependency coordination and client mail re-ingestion plans. W4 tracks updater and client mail recovery changes. ARCH-042 defers dedicated native mobile apps until after GA and resolves [#336](https://github.com/setjoin/setjoin/issues/336).

## Earlier programs

Wave numbers below belong to the November 2026 programs. The [historical phase checklist](../phases.md) starts in May 2026 and uses its original numbering.

- **Go-free Rust rewrite.** [#25](https://github.com/setjoin/setjoin/issues/25) culminated in [#142](https://github.com/setjoin/setjoin/issues/142) and [PR #579](https://github.com/setjoin/setjoin/pull/579). The [native DAV handover](https://github.com/setjoin/setjoin/pull/567), [final forwarding cutover](https://github.com/setjoin/setjoin/pull/569) and [dress rehearsal](https://github.com/setjoin/setjoin/issues/141) preceded deletion. [ARCH-031](../adr/ARCH-031-go-is-deleted.md) closed the migration phase. [ARCH-036](../adr/ARCH-036-80-20-reducer-boundary-and-tokio-postgres-pipelining.md) retains the Rust and PL/pgSQL boundary.
- **Post-Go target architecture, waves 1–3 ([#520](https://github.com/setjoin/setjoin/issues/520)).** [#613](https://github.com/setjoin/setjoin/pull/613), [#614](https://github.com/setjoin/setjoin/pull/614) and [#615](https://github.com/setjoin/setjoin/pull/615) cover the server foundation, scoped transactions, sync, durable workers, blob collection, search, TLS and EdgeContract. [#628](https://github.com/setjoin/setjoin/pull/628) records the repository layout change.
- **Client work and hardening waves 1–8.** [#625](https://github.com/setjoin/setjoin/issues/625) tracks message-list virtualization. [Wave 8E](https://github.com/setjoin/setjoin/pull/662) covered TLS, threat and blob fixes. [#666](https://github.com/setjoin/setjoin/pull/666) added retrospective guardrails.

## Completed / gated 2026 programs

[Program history](../archive/PROGRAM_STATUS_HISTORY.md) preserves dated outcomes, receipts and open release gates. Keep rollout-gated features off until a separate rollout decision. References beginning with `retired-docs:` identify historical sources. See the [tracker conventions](skills.md#issue-tracker) for current issues.

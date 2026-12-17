# Program directory

Use [GitHub issues](https://github.com/setjoin/setjoin/issues) for scope, owners, acceptance criteria and live dependencies. [ADRs](../README.md#decisions) record decisions. Rollout requires its own approval.

## First Core GA

[Program #796](https://github.com/setjoin/setjoin/issues/796) tracks the first supported single-node release. [Exchange qualification #1](https://github.com/setjoin/setjoin/issues/1) covers a specific customer's Outlook, AD and migration evidence. A Core GA result alone cannot establish customer compatibility.

### Historical delivery check · 2026-12-16

This table records [main at c6a838d2](https://github.com/setjoin/setjoin/tree/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1), before [#839](https://github.com/setjoin/setjoin/pull/839) merged. Follow the wave links for current acceptance and the [release evidence](#runtime-and-release-evidence) below for the subsequent cutover.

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

[ARCH-037](../adr/ARCH-037-setjoind-modular-monolith-topology.md) defines the server topology. [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) calls for a single `setjoind` server, one SQL tree and named packages or OCI images in place of the updater.

- **Merged source.** [#839](https://github.com/setjoin/setjoin/pull/839) landed in [b66593b7](https://github.com/setjoin/setjoin/commit/b66593b7a36365068252efabbfd6e80b9184a9bc). [The server](../../server/AGENTS.md) runs `setjoind` with [one SQL tree](../../sql/AGENTS.md). [V336](../../sql/dbschema/V336__retire_transactional_updater.sql) retires the updater. [#853](https://github.com/setjoin/setjoin/pull/853) subsequently updated desktop checks. See the [upgrade runbook](../guides/UPGRADE.md).
- **Draft release inputs.** This branch proposes [2026.12.0](../../deploy/packages/README.md#candidate-review) for release-owner review. Keep it separate from ongoing development and recheck [#771](https://github.com/setjoin/setjoin/issues/771) before any tag. The unsigned proposal cannot qualify release media.
- **Cutover evidence.** For [#759](https://github.com/setjoin/setjoin/issues/759), verify live dispatch, unmatched paths, subtree handling, allowed methods and EdgeContract after retiring the route inventory. Check deployment contracts and rehearse the cutover. [W3](https://github.com/setjoin/setjoin/issues/800) also requires both successful drain and visible shutdown failure.
- **Signed media.** [#778](https://github.com/setjoin/setjoin/issues/778) took over release trust verification from [#300](https://github.com/setjoin/setjoin/issues/300). The candidate’s [approved root digest set](../../deploy/packages/trust.py) is empty. The release owner must independently verify real Debian, RPM, OCI and offline artifacts, recording version, digest, platform, trust-root provenance and rejection of tampered or untrusted inputs. Report fresh installation and upgrade results separately. Match the backup to the [isolated restore](https://github.com/setjoin/setjoin/issues/777) by recovery-set UUID and carry the results into [#803](https://github.com/setjoin/setjoin/issues/803).

### Agent Access Door and rules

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

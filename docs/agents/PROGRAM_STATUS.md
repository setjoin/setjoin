# Program directory

Use [GitHub issues](https://github.com/setjoin/setjoin/issues) for scope, owners, acceptance criteria and live dependencies. [ADRs](../README.md#decisions) record decisions. Rollout requires its own approval.

## First Core GA

[Program #796](https://github.com/setjoin/setjoin/issues/796) tracks the first supported single-node release. [Exchange qualification #1](https://github.com/setjoin/setjoin/issues/1) covers a specific customer's Outlook, AD and migration evidence. A Core GA result alone cannot establish customer compatibility.

### Delivery check · 2026-12-17

[PR #839](https://github.com/setjoin/setjoin/pull/839) merged the W3–W5 changes and W0 browser work. [PR #853](https://github.com/setjoin/setjoin/pull/853) then stabilized the desktop checks. This snapshot uses [main at 982fabeb](https://github.com/setjoin/setjoin/tree/982fabeb42045fd23ab8d5fce33842209d5044b4). Follow the wave links for later acceptance decisions.

| Wave and owner | State at the check | Delivery evidence and remaining work |
| --- | --- | --- |
| [W0 · Verification](https://github.com/setjoin/setjoin/issues/797) | Open | [Guard](https://github.com/setjoin/setjoin/pull/807) and Agent Door checks are recorded. [The six-phase browser run](https://github.com/setjoin/setjoin/actions/runs/49910006156) was manual. [#707](https://github.com/setjoin/setjoin/issues/707) tracks seven qualifying nights and the administrator decision in parallel. |
| [W1 · Admin switches](https://github.com/setjoin/setjoin/issues/798) | Closed | [#805](https://github.com/setjoin/setjoin/pull/805) merged surface switches, live revocation and client policy. |
| [W2 · Client and server access](https://github.com/setjoin/setjoin/issues/799) | Closed | [#808](https://github.com/setjoin/setjoin/pull/808) merged the client, scoped transactions and PolicyGate. The [acceptance record](https://github.com/setjoin/setjoin/issues/799#issuecomment-7547901955) identifies the tested revision and hosted checks. |
| [W3 · Server cutover](https://github.com/setjoin/setjoin/issues/800) | Open | [#682](https://github.com/setjoin/setjoin/issues/682) records route equivalence and live method checks. Reconcile domain ownership, the [unified server](https://github.com/setjoin/setjoin/issues/759) and native replacements for the [old replay suites](https://github.com/setjoin/setjoin/issues/760). |
| [W4 · Operations and governance](https://github.com/setjoin/setjoin/issues/801) | Open | [#837](https://github.com/setjoin/setjoin/pull/837) merged the SQL cleanup in [#764](https://github.com/setjoin/setjoin/issues/764). Verify [recovery](https://github.com/setjoin/setjoin/issues/777), [signed delivery](https://github.com/setjoin/setjoin/issues/778), [approvals](https://github.com/setjoin/setjoin/issues/779) and [SQL unification](https://github.com/setjoin/setjoin/issues/780). |
| [W5 · Rules](https://github.com/setjoin/setjoin/issues/802) | Open | [#767](https://github.com/setjoin/setjoin/issues/767) records rule attribution and rescue. Verify [personal preview](https://github.com/setjoin/setjoin/issues/766) and [admin replay](https://github.com/setjoin/setjoin/issues/769) within the initial release scope. |
| [W6 · Baseline and release media](https://github.com/setjoin/setjoin/issues/803) | Open | Resolve [#771 and its dependencies](https://github.com/setjoin/setjoin/issues/771) before deriving V001. [#843](https://github.com/setjoin/setjoin/issues/843) entered the catalog at V337. Qualify installation, the first patch and isolated restore on the [supported profile](../design/release-maturity-and-first-ga-boundary.md#server-platform-profiles). |

### Runtime and release evidence

[ARCH-037](../adr/ARCH-037-setjoind-modular-monolith-topology.md) defines the server topology. [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) calls for a single `setjoind` server, one SQL tree and named packages or OCI images in place of the updater.

- [The merged server](../../server/AGENTS.md) runs `setjoind` with [one SQL tree](../../sql/AGENTS.md). [V336](../../sql/dbschema/V336__retire_transactional_updater.sql) retires the updater. Use the [upgrade runbook](../guides/UPGRADE.md) for deployment procedures.
- The [2026.12.0 proposal](../../deploy/packages/README.md#candidate-review) is unsigned. [#778](https://github.com/setjoin/setjoin/issues/778) carries the release trust obligation from [#300](https://github.com/setjoin/setjoin/issues/300). The [bootstrap verifier](../../deploy/packages/trust.py) still has no approved vendor digest.
- Record the version, artifact digests, platform, trust provenance, tamper rejection and installation and upgrade results for each Debian, RPM, OCI and offline delivery. Match the backup and [isolated restore](https://github.com/setjoin/setjoin/issues/777) by recovery-set UUID and retain the evidence for [#803](https://github.com/setjoin/setjoin/issues/803).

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

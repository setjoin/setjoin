---
name: verify-exchange-eas-wipe
description: Check Exchange ActiveSync PolicyKey admission and remote wipe fencing when changing provisioning, revocation, snapshot reconciliation or uncertain wipe results.
---

# Verify Exchange ActiveSync remote wipe

Last confirmed sync commit: `cee7f7a6b`

Use the pstack `/statechart` skill with `model/ExchangeEasWipe.tla`, `model/ExchangeEasWipe.cfg` and `model/ExchangeEasWipe.view.mjs`. Check all four invariants. The same-enrollment remount in [FINDINGS.md](model/FINDINGS.md) is expected to expose a retry opportunity. Require the actual trace before recording a result.

## Code covered

| Source | Modeled decisions |
| --- | --- |
| `server/crates/domains/devices/src/eas_partnership_wipe_engine.rs:1-5,48-65,106-175` | `plan` with one valid binding, fresh enrollment, live policy and revocation checks, replacement, admin wipe and confirmation. The host owns atomic publication. |
| `server/crates/domains/devices/src/eas_partnership_wipe_engine.rs:178-275` | Valid `Checkpoint` inputs to `deliver`, `issue` and `device`. Temporary offers, applied and denied responses, final-key authorization, retry-limit wipe and keyless receipt after delivery. |
| `webmail/src/lib/components/settings/eas-devices/partnership.ts:12-33,43-65,72-94,96-152` | `RequestWipe` contract, denial evidence from `readDevice`, one complete row or a withdrawn list from `readDevices`, `reconcile` and `posture`. |
| `webmail/src/lib/components/settings/eas-devices/partnership.ts:155-195` | `confirmationWord`, `canSubmit` and `transition` for exact input, submission, definitive refusal, acceptance, revocation and uncertainty. |
| `webmail/src/lib/components/settings/eas-devices/EasDevicesPanel.svelte:22-44,60-88,102-110` | Call-site evidence for initial reconciliation, `syncDevices`, teardown, `submit` exception handling and the review button. |

## Safety properties

| Invariant | Property | Harm if violated |
| --- | --- | --- |
| `TypeOK` | Every checkpoint, key, host call, panel state and history value stays in its declared domain. | An unrecognized state can hide a denial and give the user misleading recovery instructions. |
| `NoWipeRewind` | The committed wipe advances through delivery, receipt and independent confirmation in order. The panel retains its strongest confirmed evidence, including revocation. | A stale refresh could invite another destructive request or falsely report erasure. |
| `NoRevokedAccessWithCurrentKey` | Only an active, unrevoked enrollment on the live policy may use its exact final key. Once the panel learns of revocation it cannot show compliance or allow a wipe. | A lost device could keep reading mail or appear trusted after access was withdrawn. |
| `NoBlindRetryOnUncertainOutcome` | Losing a submitted request or timing out must keep that enrollment locked against another review or submission. | An operator could submit a second wipe while the first can still commit. |

## Bounds and assumptions

- Two actors interleave on one enrollment. The server commits one plan at a time. The panel submits one request and the reply can lag the commit. The live grant, valid binding and whole-row comparison through publication are host obligations. No database lock is inferred.
- Two policy versions and `MaxKey = 4` allow two offer/final pairs from zero. A policy change can strand an offer. The issuance floor and activation history survive replacement. `Admits` checks every key from zero through four in every state, including stale and temporary keys. Zero stands for missing or invalid input.
- One authorized listing with a wipe grant suffices. The panel receives a server verdict, never a wire key. An earlier active listing can arrive after denial. A lost handler retires a sending flow. A thrown host timeout leaves the commit unresolved. A refusal requires a fresh review. A remount may receive the same eligible listing before commit.
- Server progress counts four committed milestones. The panel separately remembers confirmed evidence and whether a result was lost. These histories are verification witnesses. A stale display before notification does not authorize a data command.
- Repeated offers, invalid keys, negative receipts after delivery and late results that leave state unchanged are folded away. The retry-limit path uses the data-command variant. The model checks safety without a delivery deadline or fairness guarantee.

### Outside the model

No host implementation, durable storage, concurrent enrollments, malformed lists, wire parsing, actual device erasure, execution proofs, or independent key-rotation grace and wipe-ledger engines are verified. The model assumes the exact confirmation phrase and omits typing mistakes and cancellation. The timeout is a rejected host promise. The panel has no modeled timer.

## Reading and updating a run

1. Check the configured bounds, state count, actions and invariant names. Inspect traces for first activation, renewal, retained wipe eligibility, delivery before receipt, stale refresh after revocation and both sides of a lost reply. A stopped run gives no pass for unexplored paths.
2. Replay the shortest failing sequence against the cited branches. Distinguish live server access from the panel's last observation. If a real guard excludes a step, correct the abstraction with its source line. If all steps are possible, preserve the invariant, record the counterexample and request a regression test at the owning layer. Check host assumptions explicitly.
3. Update the action, guard, source range, bounds, configuration and plain-English view together. Keep states with different future decisions distinguishable. Confirm every declared value is reachable. Advance the sync marker only after checking the source revision and rerunning the model.
4. In separate scratch copies, check the mutations below. Require a trace caused by each mutation. If the known remount failure appears first, continue exploration to inspect the other violations. Keep the full checks in the staged configuration.

| Target | Scratch change |
| --- | --- |
| `TypeOK` | Set the initial issuance floor to `MaxKey + 1`. |
| `NoWipeRewind` | Allow `ReplacePolicy` on a pending wipe after the policy advances, leaving the milestone history intact. |
| `NoRevokedAccessWithCurrentKey` | Remove the revocation test from `Open` and check the current key immediately after revoking an active device. |
| `NoBlindRetryOnUncertainOutcome` | Clear the local lock in `Timeout` while retaining the lost-result witness. Require failure before reopening settings. |

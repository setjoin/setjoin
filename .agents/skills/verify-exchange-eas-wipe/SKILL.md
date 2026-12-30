---
name: verify-exchange-eas-wipe
description: Check Exchange ActiveSync PolicyKey admission and remote wipe fencing when changing provisioning, revocation, snapshot reconciliation or uncertain wipe results.
---

# Verify Exchange ActiveSync remote wipe

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with `model/ExchangeEasWipe.tla`, `model/ExchangeEasWipe.cfg` and `model/ExchangeEasWipe.view.mjs`. Check all four invariants with deadlock detection enabled. Reopening settings for the same enrollment during an unresolved wipe must keep review unavailable. See [FINDINGS.md](model/FINDINGS.md) for the historical regression and the limits of the source review.

## Source map

| Source | Modeled decisions |
| --- | --- |
| `server/crates/domains/devices/src/eas_partnership_wipe_engine.rs:1-5,14-65,88-93,106-139,178-193` | `Binding`, `Grant`, `Live`, `Checkpoint`, `plan` and `validate`. Fresh enrollment, scoped authority, revocation, policy rollback and committed input. The host owns atomic publication. |
| `server/crates/domains/devices/src/eas_partnership_wipe_engine.rs:140-175,195-216,218-275` | `plan` dispatch, `deliver`, `issue` and `device`. Policy replacement, temporary and final keys, data admission, denial, admin and retry-limit wipes, keyless receipt and independent confirmation. |
| `webmail/src/lib/components/settings/eas-devices/partnership.ts:12-33,35-69,71-103,105-160` | `EasDevice`, `RequestWipe`, `own`, `readDevice`, `readDevices`, ordered fences, `advance`, `reconcile` and `posture`. A complete row can supply a target. Withdrawing the list preserves fences. |
| `webmail/src/lib/components/settings/eas-devices/partnership.ts:162-170,178-208,210-225` | `confirmationWord`, `canSubmit`, `transition`, `sessionFences`, `resetWipeSession` and `openWipePanel`. Submit marks uncertainty before the call. Only a matching definitive refusal clears that mark. |
| `webmail/src/lib/components/settings/eas-devices/EasDevicesPanel.svelte:13-26,30-45,53-55,61-89,98-112,142-160` | Panel initialization, `syncDevices`, teardown, review and `submit`. Recheck handler, target and visible input, catch host failure and discard aborted replies. |

## Safety properties

| Invariant | Property | Harm if violated |
| --- | --- | --- |
| `TypeOK` | Every checkpoint, key, host call, panel state and history value stays in its declared domain. | An unrecognized state can hide a denial and give the user misleading recovery instructions. |
| `NoWipeRewind` | The committed wipe advances through delivery, receipt and independent confirmation in order. The panel retains its strongest confirmed evidence, including revocation. | A stale refresh could invite another destructive request or falsely report erasure. |
| `NoRevokedAccessWithCurrentKey` | Only an active, unrevoked enrollment on the live policy may use its exact final key. Once the panel learns of revocation it cannot show compliance or allow a wipe. | A lost device could keep reading mail or appear trusted after access was withdrawn. |
| `NoBlindRetryOnUncertainOutcome` | Losing a submitted request or timing out must keep that enrollment locked against another review or submission. | An operator could submit a second wipe while the first can still commit. |

## Bounds and assumptions

- One server and one browser panel interleave on a single enrollment. The host serializes publication, rechecks the binding, policy and grant, and compares the full prior checkpoint. A commit can outlive the panel.
- Two policy versions and `MaxKey = 4` allow two offer/final pairs from zero. Replacement preserves issuance and prior activation, even after a stranded offer. `Admits` evaluates keys zero through four under a live Allow disposition. Zero represents a missing or invalid key. Both pairs are needed to check renewal against a stale final key. Interleaving server, panel and host steps took more than 500 states in the previous run.
- The panel sees the server's verdict and a wipe grant. An older active listing can arrive after denial. Stale keys can leave a device wipeable. Only an unfenced active listing with a current verdict can show compliance.
- `Submit` assumes exact confirmation and writes fence 1. A thrown host failure, lost handler or direct unmount retires the result. `Remount` replays an active row in the same browser module, including while the host call is unresolved. Late replies stutter. A definitive refusal requires a fresh review.
- `progress` counts committed wipe milestones. `strongest` remembers confirmed evidence and `retired` remembers lost results independently of the session fence. The view distinguishes the checkpoint, live policy, snapshot, call, flow, fence and history. Group colors summarize states. Use the full label for identity.
- Repeated offers, invalid keys and negative receipts after delivery stutter. `ForceWipe` uses the data-command variant. Provision can also deliver immediately. `Done` self-loops on revocation or confirmed execution. There is no fairness or delivery deadline.

### Outside the model

The model excludes storage, concurrent panels or enrollments, session reset, reload, malformed lists, typing mistakes, cancellation, wire parsing, device erasure, independent key rotation and wipe ledgers. It assumes the host supplies trustworthy execution evidence. Timeout represents a rejected promise. The panel has no modeled timer.

## Reading and updating a run

1. Check the configured bounds, reachable actions, state count and all four invariants. Inspect first activation, renewal, denial, delivery before receipt, stale refresh after revocation and both orders of commit and loss. Exercise `Submit → Remount` without a timeout and `Submit → Timeout → Remount`. Neither path may reopen review. If remount leaves the displayed row unchanged, insert `WithdrawList` just before `Remount` to make the transition visible.
2. Replay the shortest failure against the cited branches. Distinguish server authority from the last displayed snapshot. Correct any impossible step against its source guard. Preserve the invariant for a genuine violation and record the trace and owning regression test.
3. Keep the source map, bounds, actions, configuration and view aligned. Record the source revision separately from execution evidence. Require a complete run before claiming a pass.
4. Apply each mutation separately in a scratch copy with all checks enabled. Require a trace for the named invariant. Leave the staged configuration intact.

| Target | Guard removed in scratch copy | Expected witness from `Init` |
| --- | --- | --- |
| `TypeOK` | Delete `issued + 2 <= MaxKey` from `OfferPolicy`. | Two offer/apply pairs, then another offer issues key 5. |
| `NoWipeRewind` | In `ReplacePolicy` replace `Open` with `~revoked`, dropping only the wipe guard. | `ForceWipe → AdvancePolicy → ReplacePolicy` resets the phase while progress stays 1. |
| `NoWipeRewind` | Remove the `evidence > prior` check in `Reconcile` by assigning `fence' = evidence`. | `ForceWipe → Refresh → WithdrawList` forgets the observed pending wipe. |
| `NoRevokedAccessWithCurrentKey` | Remove `~revoked` from `Open`. | `OfferPolicy → ApplyPolicy → Revoke` still admits key 2. |
| `NoRevokedAccessWithCurrentKey` | Remove `k = issued` from `Admits`. | `OfferPolicy → ApplyPolicy` admits temporary key 1 alongside final key 2. |
| `NoBlindRetryOnUncertainOutcome` | Remove the `flow = "sending"` guard from `Refusal`. | `OfferPolicy → ApplyPolicy → Refresh → Review → Submit → Remount → Refusal` clears a retired request's fence. |
| `NoBlindRetryOnUncertainOutcome` | Omit the submit-time fence by replacing `fence' = 1` with `UNCHANGED fence` in `Submit`. | The same sequence through `Remount` loses protection before any reply. |

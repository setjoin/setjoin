# Exchange ActiveSync wipe findings

## Source review at `9c6074047`

No new implementation violation was found within the modeled scope. The partnership engine, panel, reducer and cited regression tests are unchanged from `cee7f7a6b`. The prior skill still predicted a retry after remount and could only remount an idle panel. It missed destruction between submission and the first reply.

The staged model writes the uncertainty fence in `Submit`, before any host result. `Remount` can retire a live flow while preserving the session fence and outstanding call. `Refusal` only clears uncertainty on the current flow. A lost reply and an observed wipe remain distinct.

## FIXED in `cee7f7a6b` — same-session retry after remount

Before the fix the panel kept fences in instance state. A fresh instance could offer another review while the same enrollment's first request could still commit. The shortest source-derived trace for an active row is `Init → OfferPolicy → ApplyPolicy → Refresh → Review → Submit → Remount`. The timeout variant inserts `Timeout` before `Remount`. Both assume the host still lists the device with a wipe grant. A second submission would require confirmation.

- `webmail/src/lib/components/settings/eas-devices/partnership.ts:190-205,210-225` records uncertainty on submit, checks request identity and binds browser panels to the same enrollment map.
- `webmail/src/lib/components/settings/eas-devices/EasDevicesPanel.svelte:22-23,30-45,61-88,98-112` uses those bound operations, aborts on destruction and ignores late results. The review button requires eligibility.
- `webmail/src/lib/components/settings/eas-devices/partnership.ts:96-103,116-159` preserves stronger evidence through list changes and suppresses compliance and review while fenced.

Regression selectors in `webmail/src/lib/components/settings/eas-devices/EasDevicesPanel.test.ts:308-326,329-345,347-371,373-387` cover direct unmount with late refusal, timeout and session reset, stale remounts with a new enrollment, and fresh confirmation after rejection. See also `webmail/src/lib/components/settings/eas-devices/partnership.test.ts:111-124,175-188,209-233` for compliance, stale evidence and request identity.

## Caller obligations

- `server/crates/domains/devices/src/eas_partnership_wipe_engine.rs:1-5,14-54,88-93,106-139` requires a trusted binding, fresh scoped grant and policy, vacant enrollment slot and correct issuance floor. Serialize revocation through publication. Compare the whole prior checkpoint atomically, commit denied plans and discard results on conflict, encoding failure or uncertain commit.
- Only `Authorized` admits data. A pending wipe preempts ordinary device processing. Receipt needs committed delivery and a successful acknowledgement. Only the independently authorized confirmation establishes completion (`server/crates/domains/devices/src/eas_partnership_wipe_engine.rs:140-171,195-205,218-234,257-274`).
- Supply globally unique enrollment IDs, authorized snapshots and server policy verdicts. Recheck authority at commit, persist revocation and return rejection only for definitive refusal. Abort cannot recall a command (`webmail/src/lib/components/settings/eas-devices/partnership.ts:12-33`).
- The shared map lasts only in the current browser module. Reset replaces it and server rendering uses a separate map (`webmail/src/lib/components/settings/eas-devices/partnership.ts:210-225`). Across resets, reloads or separate contexts, the host must reconcile outstanding commands before restoring wipe eligibility.

## Evidence boundary

The earlier run recorded in `db3dc3f3a` reported 7,227 distinct states for the previous model with `MaxKey = 4`. Its scratch mutation cleared the remount fence and violated `NoBlindRetryOnUncertainOutcome`. This sync is a source review only. The revised model, scratch mutations and application tests await execution.

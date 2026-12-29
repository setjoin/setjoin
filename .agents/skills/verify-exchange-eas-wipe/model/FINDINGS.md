# Reopening settings can lose an unresolved wipe

**Suspected integration defect.** This is a source-derived counterexample for `NoBlindRetryOnUncertainOutcome`. It requires a host that still lists the same enrollment as wipeable while the first command is outstanding. A host that durably withholds the grant during uncertainty would exclude this trace. That guarantee is absent from the supplied request contract.

## Reproduction

1. Enroll, accept the temporary offer and activate the device. The first final key is 2. The server permits an admin wipe for this enrollment (`server/crates/domains/devices/src/eas_partnership_wipe_engine.rs:117-130,151-156,236-256,268-274`).
2. Open settings with this active device and a wipe grant. Review, enter the exact confirmation and submit once (`webmail/src/lib/components/settings/eas-devices/partnership.ts:155-162,174-185`).
3. Let the host call time out before the server records the command. The panel catches the error and stores an uncertain result. The same panel now hides the wipe action (`EasDevicesPanel.svelte:76-87,102-110` and `partnership.ts:138-152,186-192` in that directory).
4. Close and reopen settings before the first command settles. The server can still truthfully report the same active device. The new panel calls `reconcile(devices)` without the previous state. Its new map contains no lock. The active row supplies no denial evidence, so review is available again (`EasDevicesPanel.svelte:22-23,44,102-110`, `partnership.ts:50-56,111-115,128-146`).

The same window exists if the handler changes while sending. The old instance remembers uncertainty at `partnership.ts:116-129`. That memory ends with the instance. Aborting cannot recall a submitted command, and the cross-mount contract explicitly requires persistence of revocation (`partnership.ts:28-33`).

## Impact and regression case

A user can initiate another review without learning whether the first wipe succeeded. A second submission still requires confirmation. This trace establishes neither automatic retransmission nor two committed wipes. The server rejects another request once a wipe is pending (`eas_partnership_wipe_engine.rs:141-157`).

Extend the existing unmount and timeout cases in `EasDevicesPanel.test.ts:295-321` with a second mount using the same enrollment and an outstanding first command. Require the wipe action to remain unavailable and the host call count to stay at one. Check the host's durable handling of unresolved submissions before attributing this to a deployed integration.

## W129B Remediation (`cee7f7a6b`)

- `fvh-p2-eas-remount` stores wipe/revocation fences in a browser-session `SvelteMap` (`sessionFences` in `partnership.ts:218-225`), so remounting preserves unresolved/confirmed fences across component lifetimes.
- Model `Remount` synced (`fence' = IF Evidence > fence THEN Evidence ELSE fence`). Live OpenJDK 21 TLC (`ExchangeEasWipe.cfg`, `MaxKey = 4`): **`RC=0`**, 43,430 generated / 7,227 distinct states, 0 errors.
- Scratch mutation reverting `fence' = 0` caught **`RC=12`** (`NoBlindRetryOnUncertainOutcome`, 4,961 generated / 1,540 distinct states).

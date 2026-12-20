# First Core GA verification on 20 December 2026

**[W0 #797](https://github.com/setjoin/setjoin/issues/797) remains open.
[Browser graduation #707](https://github.com/setjoin/setjoin/issues/707)
has two of seven consecutive qualifying nights.** Keep the existing schedule
and manual dispatch. No administrator decision or merge-queue change has
been made.

## Scheduled evidence on main

The [local verifier](../../webmail/e2e/DOX.md#offline-nightly-review) reproduced the two-night streak from retained first attempts. It excluded the manual control.

For each run, the first attempt's artifact ZIP matched GitHub's SHA-256.
Where reports were present, we checked all six against the
[source inventory](../../webmail/e2e/scripts/check-complete-browser-evidence.mjs)
for the tested revision and counted the results of every attempt separately.
The six phase counts are first-attempt passes. A dash means no report.
The 45 declared main skips per complete run receive no pass credit. No dedicated phase skipped a test.

| UTC night and run | Revision | Main | Parallel | CA | CSP | Onboarding | Meet | Retry flakes | Workflow | Matrix | Streak |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [14 Dec](https://github.com/setjoin/setjoin/actions/runs/49383404017) | [9f770ebd](https://github.com/setjoin/setjoin/commit/9f770ebdb8a9f882ad9e933d964bdd392fe9b583) | — | — | — | — | — | — | — | 10m 08s | 1m 22s | 0 |
| [15 Dec](https://github.com/setjoin/setjoin/actions/runs/49679027743) | [c6a838d2](https://github.com/setjoin/setjoin/commit/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1) | — | — | — | — | — | — | — | 10m 03s | 1m 29s | 0 |
| [16 Dec](https://github.com/setjoin/setjoin/actions/runs/49826776149) | [c6a838d2](https://github.com/setjoin/setjoin/commit/c6a838d23b32d9b8c319c0a4e13e7068eba3c3b1) | — | — | — | — | — | — | — | 9m 49s | 2m 06s | 0 |
| [17 Dec](https://github.com/setjoin/setjoin/actions/runs/50034408461) | [982fabeb](https://github.com/setjoin/setjoin/commit/982fabeb42045fd23ab8d5fce33842209d5044b4) | 296 | 20 | 26 | 1 | 6 | 19 | 0 | 19m 37s | 13m 26s | 1 |
| [18 Dec](https://github.com/setjoin/setjoin/actions/runs/50274093711) | [2d008a36](https://github.com/setjoin/setjoin/commit/2d008a3638f2397aa47d4c6f0a70f0ddad461797) | 296 | 20 | 26 | 1 | 6 | 19 | 1 | 20m 23s | 15m 10s | 0 |
| [19 Dec](https://github.com/setjoin/setjoin/actions/runs/50472694097) | [ebc5fefb](https://github.com/setjoin/setjoin/commit/ebc5fefbdd2629a5f787aae5d910f2388722c51d) | 297 | 20 | 26 | 1 | 6 | 19 | 0 | 20m 30s | 14m 38s | 1 |
| [20 Dec](https://github.com/setjoin/setjoin/actions/runs/50609923462) | [73f4a1a6](https://github.com/setjoin/setjoin/commit/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279) | 297 | 20 | 26 | 1 | 6 | 19 | 0 | 18m 37s | 13m 04s | 2 |

The [14–16 December runs](https://github.com/setjoin/setjoin/issues/707)
failed during schema loading. On 18 December the authenticated Inbox warm
reload failed, then passed on retry. The checker reproduced that refusal.
[PR #863](https://github.com/setjoin/setjoin/pull/863) persisted activation
before claiming clients and isolated Playwright discovery. Its
[manual run](https://github.com/setjoin/setjoin/actions/runs/50340734955)
at [7babcca2](https://github.com/setjoin/setjoin/commit/7babcca2c1fb77aea7eef546a2e84f934944a11e)
took 20m 18s and passed 369 of 414 selected cases on the first attempt,
with 45 declared skips. It earned no scheduled credit.

Workflow duration runs from the start of attempt 1 to the completion update.
Matrix duration comes from `timing.json`. Count a night only with a successful
scheduled run on main, all six complete reports, zero retry flakes and total
wall time at most 35 minutes. A gap or failed run breaks the sequence. After
seven qualifying nights a human repository administrator must record the
decision in #707. If approved, verify both the `merge_group` trigger and the
required check. Otherwise document the reason to stay nightly-only.

| Retained artifact | ZIP SHA-256 |
| --- | --- |
| [14 Dec](https://github.com/setjoin/setjoin/actions/runs/49383404017/artifacts/16806096688) | `a80e4fa6f0833c7875c6f960b59bfc64a63bc0ce3279188767cae8ccaa733c28` |
| [15 Dec](https://github.com/setjoin/setjoin/actions/runs/49679027743/artifacts/16946700177) | `35bc39988d83ee0adbb1a1df88ac3b032ce97b654f27b0a8bad06f9e285ec897` |
| [16 Dec](https://github.com/setjoin/setjoin/actions/runs/49826776149/artifacts/17014691466) | `4b0121543bfff90ed0e943b19e70aa0eab6d45f784511234845c56820b18081b` |
| [17 Dec](https://github.com/setjoin/setjoin/actions/runs/50034408461/artifacts/17106333725) | `18bb606bcfa9a53412864b22f92ae6856ee28c395f299269e4412bf57cb4fd96` |
| [18 Dec](https://github.com/setjoin/setjoin/actions/runs/50274093711/artifacts/17218176506) | `7ea747ce7347e0e1596fd3c989acde102e1db146b30adbea2c8042ab6b3ee7b4` |
| [18 Dec manual](https://github.com/setjoin/setjoin/actions/runs/50340734955/artifacts/17247814097) | `2fa6038e7a26ceb9a0bcb9908c6ecbe413b4767ff71150cb011cbd431424070d` |
| [19 Dec](https://github.com/setjoin/setjoin/actions/runs/50472694097/artifacts/17303894110) | `acda40053abd32077edb788094b103e93f90f6457df4ed23124d9c43af2b42df` |
| [20 Dec](https://github.com/setjoin/setjoin/actions/runs/50609923462/artifacts/17360286918) | `0e2e9945c510f17632d20f9ddba63d20d22abba76a478789ac8d95327e8428e4` |

## What landed

- **Browser database.** [#806](https://github.com/setjoin/setjoin/pull/806)
  remains a draft. [#839](https://github.com/setjoin/setjoin/commit/b66593b7a36365068252efabbfd6e80b9184a9bc)
  incorporated the pgTAP-capable [pinned image](../../.github/ci/images.lock).
  The only workflow difference from the draft is the unified server build.
  The [20 December hosted job](https://github.com/setjoin/setjoin/actions/runs/50609923462/job/156163725045)
  completed database setup, all phases and artifact upload. Local checks
  listed 414 cases. All 19 browser tooling tests and all 7,277 Webmail
  unit tests in 556 files passed, including 38 service-worker cases.
  Seven Windows Chromium fixture controls gave the expected results
  with retries disabled.
- **Parallel guards.** [#746](https://github.com/setjoin/setjoin/issues/746#issuecomment-7443018026)
  reproduced three failures in 240 runs before [#807](https://github.com/setjoin/setjoin/pull/807).
  Exclusive claims passed 240 original runs and 100 collision regressions.
  In a separate WSL2 Ubuntu 26.04.1 replay with uutils 0.10.0 we alternated
  the same [original fixture](https://github.com/setjoin/setjoin/blob/1efc0c057d39f476c292e2182bb7bda639a26a3a/scripts/run-guards-selftest.sh)
  under `RUN_GUARDS_JOBS=4`. The old runner failed 71 of 240 trials on
  the listed-red assertion. The corrected runner passed 240 of 240.
  Its [current self-test](../../scripts/run-guards-selftest.sh) also
  passed 100 repetitions. Each checked unlisted
  red, listed red, stale green and an unknown name with one and four workers.
  The [hosted guard job](https://github.com/setjoin/setjoin/actions/runs/50597055958/job/156124046806)
  retained all eight assertions.
- **Integration counts.** [#839 precheck](https://github.com/setjoin/setjoin/actions/runs/49910022743)
  selected zero Rust integration units. Its [passing merge group](https://github.com/setjoin/setjoin/actions/runs/49915579337)
  ran 14,681 Rust tests and 13,730 pgTAP assertions. The [#862 and #863 queue](https://github.com/setjoin/setjoin/actions/runs/50346094120)
  ran 14,720 and 13,741 respectively. The [73f4a1a6 queue](https://github.com/setjoin/setjoin/actions/runs/50597055958)
  matched 14,725 Rust tests once each across eight shards and passed
  13,797 pgTAP assertions in 694 files.
- **Agent Access.** [#148](https://github.com/setjoin/setjoin/issues/148#issuecomment-7438830155)
  records the [decision](https://github.com/setjoin/setjoin/pull/688) and
  [implementation](https://github.com/setjoin/setjoin/pull/743).
  [#762](https://github.com/setjoin/setjoin/issues/762) and
  [#805](https://github.com/setjoin/setjoin/pull/805) own later defaults and
  administrator shutdown. [#770](https://github.com/setjoin/setjoin/issues/770)
  keeps agent rule proposals outside this release.

## Local verification on isolated ports

These runs used WSL2 Ubuntu 26.04.1, the explicit host browser override,
Node 26.13.1, Chromium, a disposable PG17 cluster, SeaweedFS and LiveKit.
They diagnose the local runner. They earn no scheduled credit and do not
qualify a hosted runtime. All attempts had retries disabled.

| Revision | Selected | Passed | Declared skips | Failed | Did not start | Elapsed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `eae9dd7b1` | 395 | 349 | 45 | 1 | 0 | 12m 35s |
| `c53f4664a` | 414 | 352 | 45 | 7 | 10 | 11m 49s |
| `f4231c192` | 414 | 369 | 45 | 0 | 0 | 12m 28s |

1. The forced-colors login check stopped before the form appeared.
   The trace recorded 18 failed requests with `ERR_NETWORK_CHANGED`.
   Ten isolated repetitions passed. Later, SeaweedFS could not bind its
   volume gRPC port, so the first run stopped before selecting Meet.
   The next two runs used checked ports outside the local ephemeral range.
2. With only `E2E_GATEWAY_PORT=28797` selecting the gateway, Meet's
   [login setup](../../webmail/e2e/global.setup.ts) tried `localhost:8080`.
   Seven connection refusals prevented ten meeting cases from starting.
   All 19 selections passed separately with both origins set explicitly.
   The [runner](../../scripts/dev/e2e-browser-complete.sh) now passes the
   same validated origin to setup and the live UI. The
   [offline regression](../../webmail/e2e/scripts/check-complete-browser-evidence.test.mjs)
   failed before the change and passed afterward.
3. With the same port and no `E2E_SERVER` override, the fixed runner
   passed 297, 20, 26, 1, 6 and 19 cases in phase order. All 45 declared
   skips were in main. Rechecking the six reports against source reproduced
   the verdict byte for byte. Its SHA-256 was
   `e4409725f44bc0c11d65360143afa67a25ea99edaff0d9d20d00f2030c5d7408`.

On `c53f4664a`, Webmail passed type checking, ESLint, Stylelint and
7,277 Vitest cases in 556 files. Coverage was 86.73% of statements,
75.88% of branches, 86.76% of functions and 88.94% of lines. The
changed-coverage check selected no product source lines. The static
browser gate passed 39 cases plus one CSP check. Seven fixture controls
gave the expected results. The 35 browser tooling tests on `f4231c192`
included 16 offline nightly cases. No screenshot tolerance, assertion,
retry policy or runtime budget changed to admit a failure.

## Separate findings

**Desktop.** After [#853](https://github.com/setjoin/setjoin/pull/853),
[the first Electron attempt](https://github.com/setjoin/setjoin/actions/runs/50355418944/job/155343391925)
on ebc5fefb passed 364 of 365 cases. The Drive move assertion saw an empty
queue after 4.554 seconds. [Attempt 2](https://github.com/setjoin/setjoin/actions/runs/50355418944/job/155608572310)
passed 365 unchanged. Keep the original failure visible.

On WSL2 the unchanged assertion passed 48 isolated repetitions, then 100
more on the hosted Node version (26.13.1) with four workers sharing two
CPUs. All 365 Electron tests, typecheck, build, lint and patch cadence
passed. The native watcher delivered both events for 1,200 pairs on tmpfs
and 5,000 on ext4. Delaying either callback by 950 ms
still passed. Artificially dropping the delete or acknowledging a
subscription before attaching it reproduced an empty queue. Holding a
write open for 1.45 seconds hit a different five-second timeout. The
hosted log has no event trace. The Desktop owner still needs to establish what
happened in that run.

**Weekly Assurance.** The [20 December schedule](https://github.com/setjoin/setjoin/actions/runs/50607267593)
on 73f4a1a6 failed during setup. These jobs are non-blocking and provide no
evidence toward #707. Workflow owners should correct setup before interpreting campaign results.

| Job | Observed stopping point |
| --- | --- |
| [Mutation testing](https://github.com/setjoin/setjoin/actions/runs/50607267593/job/156155328780) | The runner rejected `--locked` before selecting mutations. |
| [EXPLAIN](https://github.com/setjoin/setjoin/actions/runs/50607267593/job/156155328995) and [OpenAPI](https://github.com/setjoin/setjoin/actions/runs/50607267593/job/156155329021) | V001 stopped at line 63. Both PG17 images lacked the pgTAP extension. |
| [Parser tooling](https://github.com/setjoin/setjoin/actions/runs/50607267593/job/156155329109) | The `cargo-fuzz` installation failed while compiling `rustix`. |

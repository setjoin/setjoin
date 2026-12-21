# Parent acceptance on 21 December 2026

**First Core GA remains on hold.** This comparison uses [main at `73f4a1a6`](https://github.com/setjoin/setjoin/commit/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279)
and the original stories in [#690](https://github.com/setjoin/setjoin/issues/690), [#756](https://github.com/setjoin/setjoin/issues/756), [#772](https://github.com/setjoin/setjoin/issues/772) and [#796](https://github.com/setjoin/setjoin/issues/796). Each row
covers the named scope at its cited revision. Under [#796](https://github.com/setjoin/setjoin/issues/796), a parent
needs evidence or an explicit successor for every requirement. A merged
pull request can cover only part of a story.

## Browser coverage · [#690](https://github.com/setjoin/setjoin/issues/690)

[#741](https://github.com/setjoin/setjoin/pull/741) merged at [`2661327b`](https://github.com/setjoin/setjoin/commit/2661327b7fd2f86ab2953719b6cdac22c7b395aa). The [Webmail job](https://github.com/setjoin/setjoin/actions/runs/46973929366/job/143796016243)
ran on the pull request head `64f6c084`. The [Webmail workflow](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/.github/workflows/webmail.yml) and
[nightly workflow](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/.github/workflows/browser-complete.yml) last changed
in [#839](https://github.com/setjoin/setjoin/pull/839) at [`b66593b7`](https://github.com/setjoin/setjoin/commit/b66593b7a36365068252efabbfd6e80b9184a9bc).

| Stories | Evidence and remaining checks |
| --- | --- |
| 1–6, 12–14 | [#701](https://github.com/setjoin/setjoin/issues/701) and [#702](https://github.com/setjoin/setjoin/issues/702) cover [browser faults and unused allowances](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/e2e/fixtures/error-guard.ts), [planted faults](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/e2e/scripts/selftest-fail-closed-fixture.mjs), [Playwright lint rules](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/eslint.config.mjs#L401-L424) and [rule tests](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/src/lib/eslint-playwright.rule.test.ts). |
| 7–10 | [#703](https://github.com/setjoin/setjoin/issues/703) and [#706](https://github.com/setjoin/setjoin/issues/706) separate [PR lint, build, CSP and browser checks](https://github.com/setjoin/setjoin/actions/runs/49910022779) from [nightly and manual full-stack runs](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/.github/workflows/browser-complete.yml). |
| 11 | On 21 December the [workflows job](https://github.com/setjoin/setjoin/actions/runs/50747082225/job/156595244494) confirmed both workflow files matched `73f4a1a6` and passed `actionlint` 1.7.12. This result covers only that job. |
| 15–23 | [#704](https://github.com/setjoin/setjoin/issues/704) and [#705](https://github.com/setjoin/setjoin/issues/705) cover [contrast, routes and overlays](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/e2e/a11y.spec.ts), [offline, duplicate submit and draft recovery](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/e2e/network-resilience.spec.ts) and [project isolation and coverage](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/e2e/COVERAGE.md). |

The [W0 record](2026-12-20-browser-complete-w0.md) counted two qualifying
nights through 20 December. The [first scheduled run on 21 December](https://github.com/setjoin/setjoin/actions/runs/50790415011)
added a third consecutive night. Its six phases passed 369 cases with 45
declared skips and zero retries in 12 minutes 18 seconds. The workflow
finished in 17 minutes 3 seconds. The [read-only seven-day check](https://github.com/setjoin/setjoin/actions/runs/50793421302/job/156749126602)
confirmed **three of seven**. A retry on 18 December broke the earlier streak.
[Manual dispatch on 21 December](https://github.com/setjoin/setjoin/actions/runs/50704010328) on
`73f4a1a6` completed all six phases and adds no night. [#797](https://github.com/setjoin/setjoin/issues/797) owns
verification. Under [#707](https://github.com/setjoin/setjoin/issues/707), a human repository administrator decides
after seven consecutive successful scheduled nights on main, each with
six complete reports, zero retry flakes and at most 35 minutes each.
Record the reason to remain nightly-only or, after approval, verify both
the merge-group trigger and the required check.

## Pre-GA cleanup · [#756](https://github.com/setjoin/setjoin/issues/756)

| Stories | Evidence and remaining checks |
| --- | --- |
| 1–4, 7, 14, 17–18 | [#787](https://github.com/setjoin/setjoin/pull/787) at [`1efc0c05`](https://github.com/setjoin/setjoin/commit/1efc0c057d39f476c292e2182bb7bda639a26a3a) covers user JWTs, preserved token profiles, sealed secrets, SCIM and pools. [#800](https://github.com/setjoin/setjoin/issues/800) records the unified daemon, HTTP errors and Rust coverage through [#854](https://github.com/setjoin/setjoin/pull/854) at [`3ae8ca5b`](https://github.com/setjoin/setjoin/commit/3ae8ca5bdececc6b849022c4b845a61415af1fe1). |
| 5, 13, 15–16, 23–26 | [#783](https://github.com/setjoin/setjoin/pull/783) at [`eed76f46`](https://github.com/setjoin/setjoin/commit/eed76f461025fdea5ba31869eeadf196adf3a404) covers the contract, workspace, guard and documentation cleanup. The [EdgeContract check](https://github.com/setjoin/setjoin/actions/runs/50346094209), [shared helpers](https://github.com/setjoin/setjoin/tree/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/server/tests/conformance/src), [benchmark](https://github.com/setjoin/setjoin/tree/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/server/tools/bench-mark-read) and [roadmap SQL](https://github.com/setjoin/setjoin/tree/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/sql/reducers) remain. [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) assigns upgrades to [#778](https://github.com/setjoin/setjoin/issues/778) and final qualification to [#803](https://github.com/setjoin/setjoin/issues/803). |
| 6, 20, 22 | [#820](https://github.com/setjoin/setjoin/pull/820), [#827](https://github.com/setjoin/setjoin/pull/827) and [#837](https://github.com/setjoin/setjoin/pull/837) cover argument names and retired columns. [Baseline acceptance](https://github.com/setjoin/setjoin/issues/771#issuecomment-7860037196) records V001 at [`35c47ce7`](https://github.com/setjoin/setjoin/commit/35c47ce7c28d88135a10c71b4c804390941e9bb5). [#865](https://github.com/setjoin/setjoin/pull/865) added V002 at [`71c6073a`](https://github.com/setjoin/setjoin/commit/71c6073a35ee1d0efe61bbab24442f4825538600). New migrations must move forward. |
| 8–12 | [#786](https://github.com/setjoin/setjoin/pull/786) at [`eba049ce`](https://github.com/setjoin/setjoin/commit/eba049ce65395a6f7c7b7107472b346499d9756f) covers client cleanup. [Live reconnect and revocation](https://github.com/setjoin/setjoin/actions/runs/48277918735/job/148212448041) passed. The [native inspector case](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/e2e/offline-mail.spec.ts#L17-L35) opens the inspector without exercising retry. [Browser coverage](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/webmail/e2e/COVERAGE.md#L110-L113) excludes the native bridge. Retain a real native retry result through the SQLCipher queue for story 9. |
| 19, 21 | [#811](https://github.com/setjoin/setjoin/pull/811), [#814](https://github.com/setjoin/setjoin/pull/814), [#823](https://github.com/setjoin/setjoin/pull/823) and [#837](https://github.com/setjoin/setjoin/pull/837) removed specific signatures, including all seven Drive cutover functions. [The retirement test](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/sql/tests/retired_reducer_signatures.pg) preserves rate-limit cleanup. The [four-argument hold test](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/server/bins/setjoind/tests/retention_audit/state.rs#L367) still calls a listed overload. Reconcile each remaining signature with its owner. |

**On main, story 21 remains partial.** [The capability resolver](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/sql/reducers/effective_capabilities.sql#L81-L89)
calls the user authority directly. The [mailbox wrapper](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/sql/reducers/check_app_entitlement.sql)
remains. [#814](https://github.com/setjoin/setjoin/pull/814) demonstrated an older installed resolver calling it.
[#823](https://github.com/setjoin/setjoin/pull/823) recorded no deployed databases at that time. The [SQL contract](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/sql/DOX.md#L441)
requires a forward migration that installs and verifies the current resolver
before retiring the wrapper. Preserve the [Rust policy gate](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/server/crates/authz/src/policy_gate.rs#L3106-L3118),
which already calls the user authority.

## Delivery and scope · [#772](https://github.com/setjoin/setjoin/issues/772)

| Stories | Evidence and remaining checks |
| --- | --- |
| 1–5, 7–8, 20 | [#777](https://github.com/setjoin/setjoin/issues/777), [#778](https://github.com/setjoin/setjoin/issues/778) and [#801](https://github.com/setjoin/setjoin/issues/801) cover backup, recovery, package controls, the read-only portal and signed **Community V340** delivery at [`62e5f9e7`](https://github.com/setjoin/setjoin/commit/62e5f9e7b01e1bff606de38951b067eb883b8881) in [run 50289987755](https://github.com/setjoin/setjoin/actions/runs/50289987755). Separate fresh installs from lab upgrade trials. [#803](https://github.com/setjoin/setjoin/issues/803) owns the post-cut install, handoff and restore. |
| 6 | The [Enterprise release contract](https://github.com/setjoin/setjoin/blob/73f4a1a6b8867fafae1d2a7fbaf1189ab1a12279/docs/design/release-maturity-and-first-ga-boundary.md#L173) still needs soak and certification evidence, signed offline mirrors and LTS security backports, or an explicit successor. Community evidence cannot certify Enterprise. |
| 9–10, 17–19 | [#788](https://github.com/setjoin/setjoin/pull/788) at [`b215ac47`](https://github.com/setjoin/setjoin/commit/b215ac4775437c0ba81e5e1d2f5b075aeae64f68) and [#805](https://github.com/setjoin/setjoin/pull/805) at [`9ad14556`](https://github.com/setjoin/setjoin/commit/9ad14556403744be25a99a42c2647667094003d6) cover client scope, optional workloads off by default, always-on sync and device policy. [#755](https://github.com/setjoin/setjoin/issues/755) and [#799](https://github.com/setjoin/setjoin/issues/799) record protocol and Agent access. Native mobile shells and a marketplace remain outside First Core GA. |
| 11–16 | [#779](https://github.com/setjoin/setjoin/issues/779) covers atomic approvals, dedicated capability signing, strict JSON and receipts for external effects. Extensible requests follow their own contracts. [#840](https://github.com/setjoin/setjoin/issues/840) and [#843](https://github.com/setjoin/setjoin/issues/843) enforce DLP at submission and dispatch. Ordinary review cannot override a block. [#852](https://github.com/setjoin/setjoin/issues/852) owns later evaluation. |
| 21–22 | [#785](https://github.com/setjoin/setjoin/pull/785) at [`465a6997`](https://github.com/setjoin/setjoin/commit/465a6997599b92d272d47fb2e95a1664a48d0ca3) covers derived catalogs and retained ownership and blob safeguards. [#780](https://github.com/setjoin/setjoin/issues/780) records SQL unification before V001. The [queue](https://github.com/setjoin/setjoin/actions/runs/50346094120) ran guards, Rust and pgTAP. |

## Release program · [#796](https://github.com/setjoin/setjoin/issues/796)

- **W0** stays open under [#797](https://github.com/setjoin/setjoin/issues/797) and [#707](https://github.com/setjoin/setjoin/issues/707). [#807](https://github.com/setjoin/setjoin/pull/807) addressed the
  parallel guards. [Agent Door acceptance](https://github.com/setjoin/setjoin/issues/148#issuecomment-7438830155)
  transfers switch behavior to W1.
- **W1 and W2** closed under [#798](https://github.com/setjoin/setjoin/issues/798) and [the W2 acceptance](https://github.com/setjoin/setjoin/issues/799#issuecomment-7547901955).
  [#808](https://github.com/setjoin/setjoin/pull/808) at [`d8294a20`](https://github.com/setjoin/setjoin/commit/d8294a200cef523cb7ca26224ce4508f347c6fc8) is the integrated W2 result.
  [#686](https://github.com/setjoin/setjoin/pull/686) remains historical input. [#670](https://github.com/setjoin/setjoin/issues/670) and [#755](https://github.com/setjoin/setjoin/issues/755)
  retain their own acceptance.
- **W3, W4 and W5** have separate results in [#800](https://github.com/setjoin/setjoin/issues/800), [#801](https://github.com/setjoin/setjoin/issues/801) and [#802](https://github.com/setjoin/setjoin/issues/802)
  despite shared delivery in [#839](https://github.com/setjoin/setjoin/pull/839). [#754](https://github.com/setjoin/setjoin/issues/754) retains the story 27 audit
  disclosure decision. [#768](https://github.com/setjoin/setjoin/issues/768), [#770](https://github.com/setjoin/setjoin/issues/770) and [#804](https://github.com/setjoin/setjoin/issues/804) cover different deferred work.
- **W6** remains open. The [qualification record](2026-12-20-first-core-ga-w6.md)
  separates schema equivalence, [QA rehearsal](https://github.com/setjoin/setjoin/issues/803#issuecomment-7860037997)
  and release qualification. Release engineering must bind the owner-signed
  post-cut baseline and first patch to their digests. An independent operator
  must verify install, upgrade, listener continuity and isolated recovery
  on Ubuntu 24.04 LTS x86_64 with PostgreSQL 18, PgBouncer and local SeaweedFS.
  Keep Office and Meet off by default. The release leads assess the [maturity gates](../design/release-maturity-and-first-ga-boundary.md).
  [#855](https://github.com/setjoin/setjoin/pull/855) remains a separate draft.
- **Customer qualification** remains with [#1](https://github.com/setjoin/setjoin/issues/1). [#5](https://github.com/setjoin/setjoin/issues/5) closed for read-only
  asset binding. [#2](https://github.com/setjoin/setjoin/issues/2) and [#8](https://github.com/setjoin/setjoin/issues/8) retain their own prerequisites. A Core GA
  decision cannot establish Outlook, AD or migration acceptance.

## Additional branch evidence

The comparison above used main at `73f4a1a6`. These results apply to the named candidate
commits. They grant no merge, promotion or deployment approval.

| Requirement | Verified behavior | Outstanding evidence |
| --- | --- | --- |
| [#797](https://github.com/setjoin/setjoin/issues/797) · client checks | The [earlier job](https://github.com/setjoin/setjoin/actions/runs/50809666350/job/156804266349) skipped dependency licences and sources. [5196c08ae](https://github.com/setjoin/setjoin/commit/5196c08ae3e7658c5526c45301ed9eac13af46c9) passed [strict tool controls](https://github.com/setjoin/setjoin/actions/runs/50812385067) and the [actual Clients job](https://github.com/setjoin/setjoin/actions/runs/50812532629/job/156814041753) with cargo-deny 0.19.0. | Keep the seven-night and human decision gates separate. |
| [#756](https://github.com/setjoin/setjoin/issues/756) · story 21 | [7a487f4f3](https://github.com/setjoin/setjoin/commit/7a487f4f3827c8a3387e87c353ccf0a8d38bbbc7) retires the mailbox entitlement wrapper in V003. V001 and V002 are unchanged. [PostgreSQL 17.12](https://github.com/setjoin/setjoin/actions/runs/50773735677/job/156682517446) and [18.7](https://github.com/setjoin/setjoin/actions/runs/50784041955/job/156717465945) each passed 13,811 pgTAP assertions across 694 files, alongside [ownership and access checks](https://github.com/setjoin/setjoin/actions/runs/50785095746). | Confirm integration and release lineage. Keep story 19 independent. |
| [#756](https://github.com/setjoin/setjoin/issues/756) · story 9 | [eac189271](https://github.com/setjoin/setjoin/commit/eac1892714c7127a78534d2a03382c22644893ed) passed [1,994 targeted assertions](https://github.com/setjoin/setjoin/actions/runs/50818031292/job/156833015697) across 82 files, including all 31 modified test files. [Managed storage](https://github.com/setjoin/setjoin/actions/runs/50818618723/job/156835027473) passed five queue tests and ten transaction tests. Only newly attributable personal issues can be shown. Historical unowned records remain in storage. | The positive paired Electron journey needs an enrolled device, trusted write channel and supported rollback. |
| [#8](https://github.com/setjoin/setjoin/issues/8) · synthetic mail | [2fed067f5](https://github.com/setjoin/setjoin/commit/2fed067f5a14e38b4d7c10d09f5b8e61717ae35b) exercised recipient bytes and read-state convergence with two clients. [The test overlay on eac189271](https://github.com/setjoin/setjoin/actions/runs/50818668403/job/156835193447) passed all 11 selected cases. | A customer must still confirm the supported environment. Classic Outlook, directory access and migration require an approved customer scope. |
| [#803](https://github.com/setjoin/setjoin/issues/803) · installation | [8c3b999a5](https://github.com/setjoin/setjoin/commit/8c3b999a5337b91f4c547e02785b040e2f43a997) passed [four HTTP smoke runs and cancellation controls](https://github.com/setjoin/setjoin/actions/runs/50765260269/job/156654310218). | Keep the signed post-cut baseline, first patch and independent operator requirements. |

[Client checks](https://github.com/setjoin/setjoin/actions/runs/50818540828) and [Webmail](https://github.com/setjoin/setjoin/actions/runs/50818534792)
ran at `eac189271`. All 7,939 Webmail tests passed. Changed-line coverage
was 3,142 of 3,169 and all 64 critical lines were covered. The [branch browser
run](https://github.com/setjoin/setjoin/actions/runs/50818528065) finished its six phases
in 15 minutes 48 seconds, with 369 passes, 45 declared skips and no retries.
This manual run adds no qualifying night. The existing Clients workflow omitted cargo-deny on that revision, so the [pinned licence
and source check](https://github.com/setjoin/setjoin/actions/runs/50818668403/job/156835194076) ran separately.

[Five independent native processes](https://github.com/setjoin/setjoin/actions/runs/50818618723/job/156835026955)
used SQLCipher, the desktop addon and the Linux keyring with synthetic
login and policy data. Changing the user, primary mailbox or origin hid the
original issues. A [separate test](https://github.com/setjoin/setjoin/actions/runs/50818644302)
remounted the inspector during Retry and Discard. Each action performed
one transaction. The [ordinary Electron login](https://github.com/setjoin/setjoin/actions/runs/50818596463)
used an unpaired shell on Ubuntu 22.04. A real paired-device test still
needs an approved host.

The [disposable compatibility run](https://github.com/setjoin/setjoin/actions/runs/50818668403/job/156835194242)
checked all 221 shell scripts, documentation links, test wiring and
dependency policy together. It preserved both changes to the root index
by applying the client documentation row separately after verifying its
original text. It also included the inactive rule and grant analysis
sources. This static check did not run a merge group, alter main or enable
any feature.

### Terminal navigation and synthetic database checks

[5f03b519e](https://github.com/setjoin/setjoin/commit/5f03b519e8aa993e7ad1c837386723e37dc3b041)
adds a current-caller check before a terminal mail response can capture
drafts or redirect the page. [Four old-session controls](https://github.com/setjoin/setjoin/actions/runs/50824027229/job/156853717878)
failed before the change. [The focused check](https://github.com/setjoin/setjoin/actions/runs/50824436157)
passed 439 cases and the broader selection passed 1,999 cases at the
same revision. These selections overlap.

- [Webmail](https://github.com/setjoin/setjoin/actions/runs/50824876789)
  passed 7,944 tests with 99.15% coverage of changed executable lines and
  all 64 critical lines. The [manual browser run](https://github.com/setjoin/setjoin/actions/runs/50824869981)
  passed 369 cases with 45 planned skips and no retries across all six
  phases in 18 minutes 24 seconds including setup. It adds no night.
- [Clients](https://github.com/setjoin/setjoin/actions/runs/50824884688)
  and the [separate pinned dependency check](https://github.com/setjoin/setjoin/actions/runs/50825509365/job/156858919497)
  passed. [Storage isolation](https://github.com/setjoin/setjoin/actions/runs/50825454832),
  [inspector remounts](https://github.com/setjoin/setjoin/actions/runs/50825484188),
  [unpaired desktop login](https://github.com/setjoin/setjoin/actions/runs/50825428770)
  and [two-client delivery](https://github.com/setjoin/setjoin/actions/runs/50825509365/job/156858919917)
  were verified at the same revision with the limits above.
- The [20 December database job](https://github.com/setjoin/setjoin/actions/runs/50607267593/job/156155328995)
  stopped while loading V001. [The stock image control](https://github.com/setjoin/setjoin/actions/runs/50820269966/job/156840703030)
  reproduced missing pgTAP. [4f20a66fe](https://github.com/setjoin/setjoin/commit/4f20a66fe63fb01832666b23de1036574baee3e5)
  used the pinned PostgreSQL 17 environment and [checked all eight partitioned tables](https://github.com/setjoin/setjoin/actions/runs/50826290790)
  with 5,000 synthetic rows each. An empty predicate correctly failed
  despite using an index. [Independent database contracts](https://github.com/setjoin/setjoin/actions/runs/50825861329)
  passed. Only the PostgreSQL job was exercised from Weekly Assurance.
  The other campaigns and their schedule remain separate.

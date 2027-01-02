# e2e — Playwright suite (DOX rail)

Owns Playwright specs/fixtures/helpers. New specs import `test`/`expect` from `./fixtures/test` (fail-closed `pageerror`/5xx/asset-404/`console.error` guard; narrow `allowExpectedErrors` only for intentional faults) and obey `eslint-plugin-playwright` (no `waitForTimeout`, `force: true`, `networkidle`, or `elementHandle`). Read `admin-crud.spec.ts` for isolated admin and new-user contexts with separate guards, routing, seeded fixtures and deterministic rules. Use describe-level `@user`/`@user-parallel`/`@admin` tags, not body skips: `@user-parallel` uses `workerUser` (`e2e-w0`..`e2e-w3`) for stateless/self-seeding parallel specs; serial `workers: 1` remains default for shared Alice/global-toggle/visual-snapshot specs. Capture mutation ACK before action and await before reload; no `networkidle`/timed-sleep synchronization. Destructive arrangements use dedicated identities, run/project names and captured IDs. Restore through strict product API; SQL arrange/assert must not bypass deletion/audit. Shared Alice is not disposable. Install first-document state before navigation; preserve SW fencing and dedicated real lifecycle tests. Never relax errors/skips/snapshot tolerance/retries to fabricate pass. Read selected stack/runtime/lane and COVERAGE.md; preserve source-bound cases and resource ownership. Onboarding runs once per fresh database through the disposable [first-boot launcher](DOX.md#first-boot-onboarding).

For [scoped Agent audit](DOX.md#scoped-agent-audit), follow the Admin
link from Apps and verify the reader controls and the exporter download.

## DOX sections

- [Stack and phase evidence](DOX.md#stack) and [local ports, cleanup and self-tests](DOX.md#local-stack-checks)
- [Browser coverage details](DOX.md#browser-coverage-details), [inbox and drafts](DOX.md#inbox-and-draft-checks-902), [single submit](DOX.md#single-task-submit-945), [navigation checks](DOX.md#browser-navigation-checks) and [continuation documents](DOX.md#continuation-document)
- [Logs, audit, alerts, jobs and trace review](DOX.md#browser-coverage-details) — real-browser width/keyboard/touch evidence in `admin-logs-review.spec.ts`
- [PR checks, merge queue and graduation criteria](DOX.md#ci-posture--graduation-criteria) and [nightly dates and phase timing](DOX.md#offline-nightly-review), plus [same-revision candidate review](DOX.md#same-revision-candidate-review)
- [Evidence review](DOX.md#evidence-review) checks simulated purges, holds and selected MBOX bytes
- [Project routing — tags, not skips](DOX.md#project-routing--tags-not-skips)
- [Seeded fixtures and isolated policy setup](DOX.md#seeded-fixtures-fixturesseedsql)
- [Team actions](DOX.md#team-actions-901) — synthetic task, approval and Chat receipts on desktop and touch
- [Approval workflows](DOX.md#approval-workflows) — isolated held mail, signed confirmation and policy persistence
- [Assessment and mailbox operations](DOX.md#assessment-and-mailbox-operations) — run selection, transfer targets and keyboard confirmation
- [Migration receipts](DOX.md#migration-receipts) — synthetic setup, viewport names and recovery
- [Calendar availability](DOX.md#calendar-availability) and [import receipts](DOX.md#calendar-import-receipts) with the four-event sample
- [The rules that keep the suite deterministic, including personal and admin policy replay](DOX.md#the-rules-that-keep-the-suite-deterministic)
- [Device selection](DOX.md#device-selection) covers registry actions, policy ownership, pending approvals, recovery and the separate device smoke test.
- [Helpers (helpers.ts)](DOX.md#helpers-helpersts)
- [Live-stack gated specs](DOX.md#live-stack-gated-specs) include Office lock handoff, replay and stale-branch evidence.
- [Local repeat-runs](DOX.md#local-repeat-runs)
- **Windows PR functional gate**: run `npm run test:e2e:pr:functional` for platform-independent `@admin`/a11y browser checks (avoids Ubuntu-font screenshot diffs in `@visual` snapshots on Windows).
# First-boot onboarding

[Details](DOX.md#first-boot-onboarding)

- [Supported Linux browser runtime](DOX.md#supported-linux-browser-runtime)

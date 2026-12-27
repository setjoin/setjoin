# Merged issue closure audit, December 2026

**Keep all 14 issues open pending evidence.** One has an unresolved scope question and 13 need runtime verification. None qualifies as `READY_TO_CLOSE` from this review.

## Evidence and limits

- Local `origin/main` and the clean checkout both resolved to `923d6ed8bfab9f63bde2f55bf72518e5daa6ceee`. GitHub issue bodies and remote CI results were unavailable. Reconcile each issue's current acceptance criteria before closure.
- Matched issue references and PR suffixes in `git log origin/main`, inspected `git show --stat` for each SHA and checked all 457 changed paths against both the Git tree and disk, counting shared paths once per PR. All were present. Later edits may have changed their contents.
- The entries list selected implementation and test files from each PR, relative to the repository root. Counts include all changed files. For Webmail, the second count includes only changed `*.test.ts` and `*.spec.ts` files. No product suites were run in this audit.
- Later PRs #1348 (SR0) and #1349 (Webmail) add Stage 0 models and tests. Synthetic observations, mocked requests and snapshots alone cannot establish live behavior. See the [testing standard](../standards/AI_ASSISTED_TESTING.md#required-evidence).

## Closure criteria

`PARTIAL_REMAINING` flags an outstanding scope or decision check. `NEEDS_REAL_E2E` means the implementation and tests are present but runtime evidence is missing from this review. Reserve `READY_TO_CLOSE` for complete scope with passing evidence tied to the reviewed revision. Record the environment, commands or CI runs, results and any skips. Missing, skipped or flaky required cases block closure.

## Findings

### #754 Smart Rules audit metadata

**PARTIAL_REMAINING** · [PR #1216](https://github.com/setjoin/setjoin/pull/1216) · `354484a81f0aa22928b832bf94abda7a10638720` · 27 files

- Key changes include `sql/dbschema/V011__rule_audit_metadata.sql`, `sql/reducers/rule_config_update.sql`, `server/crates/domains/rules/src/authority.rs`.
- Tests on main include `server/bins/mailctl/tests/rule_audit_upgrade.py`, `server/bins/mailctl/tests/rule_audit_admission.py`, `server/bins/setjoind/tests/rules_oracle/cutover.rs`, `sql/tests/rules_wave4c.pg`.
- The [parent record](2026-12-21-parent-acceptance.md) assigns story 27 disclosure to #754. Confirm that decision against V011 and the refusal metadata before closing the parent. [Program status](../agents/PROGRAM_STATUS.md) separates post-GA work. Run fresh bootstrap, predecessor upgrade, drift rejection and rollback checks against PostgreSQL. Verify exact fields and exclusion of rule content on success and denial.

### #893 Navigation and admin entry

**NEEDS_REAL_E2E** · [PR #1212](https://github.com/setjoin/setjoin/pull/1212) · `ed69d3b69110d1f4f92c78e540e2aee149f7489e` · 88 files, 30 test files

- Key changes include `webmail/src/routes/+layout.svelte`, `webmail/src/lib/nav/pageTitle.ts`, `webmail/src/lib/components/PimShell.svelte`.
- Tests on main include `webmail/src/routes/layout.test.ts`, `webmail/src/routes/layout-title-navigation.test.ts`, `webmail/src/lib/components/PimShell.test.ts`.
- Check signed-out admin entry and authenticated return, page titles after navigation, keyboard focus and touch access to both menus and the assistant on a narrow viewport. The changed PNG is a baseline only.

### #896 Approvals, consent and sharing

**NEEDS_REAL_E2E** · [PR #1215](https://github.com/setjoin/setjoin/pull/1215) · `f4af12e9acf66992f66d113c4d0c20fc2c6c0167` · 39 files, 20 test files

- Key changes include `webmail/src/routes/agent/oauth/authorize/+page.svelte`, `webmail/src/lib/components/ShareMailboxDialog.svelte`, `webmail/src/routes/admin/(access)/approvals/+page.svelte`.
- Tests on main include `webmail/src/routes/agent/oauth/authorize/page.test.ts`, `webmail/src/lib/components/ShareMailboxDialog.test.ts`, `webmail/e2e/approval-policies.spec.ts`, `webmail/e2e/admin-agent-access.spec.ts`.
- The agent access spec mocks admin responses. Exercise sign-in return, consent denial, approval policy changes and grant then revoke with separate users. Verify effective access after reload.

### #901 Chat, tasks and approvals

**NEEDS_REAL_E2E** · [PR #1218](https://github.com/setjoin/setjoin/pull/1218) · `69becda813b437bb34740d7ce6ef04d93e3fbdb7` · 57 files, 28 test files

- Key changes include `webmail/src/lib/components/chat/ChatApp.svelte`, `webmail/src/lib/components/TasksApp.svelte`, `webmail/src/lib/components/ApprovalQueue.svelte`.
- Tests on main include `webmail/src/lib/components/chat/ChatApp.test.ts`, `webmail/src/lib/components/TasksApp.u09.test.ts`, `webmail/src/lib/components/ApprovalQueue.guest.test.ts`, `webmail/e2e/design-system-patterns.spec.ts`.
- The team actions fixture intercepts HTTP and sockets. Verify roster changes, uncertain sends, assigned task edits and guest approval restrictions with live sessions. Check for duplicate writes after reconnect.

### #903 Drive operations and sharing

**NEEDS_REAL_E2E** · [PR #1222](https://github.com/setjoin/setjoin/pull/1222) · `bade3c03e176b1d18256efe0226d19e96e580e38` · 24 files, 9 test files

- Key changes include `webmail/src/lib/components/drive/DriveApp.svelte`, `webmail/src/lib/components/drive/NodeAccessDrawer.svelte`, `webmail/src/routes/admin/(access)/sharing/+page.svelte`.
- Tests on main include `webmail/src/lib/components/drive/DriveApp.test.ts`, `webmail/src/lib/components/drive/NodeAccessDrawer.test.ts`, `webmail/src/routes/admin/(access)/sharing/sharing-admin.test.ts`, `webmail/e2e/sharing-delegation.spec.ts`.
- The delegation spec includes mailbox rights. Separately verify Drive mutations, inherited ACLs and revoked access from a second account, including refresh after a rejected change.

### #904 Privacy and personal preferences

**NEEDS_REAL_E2E** · [PR #1209](https://github.com/setjoin/setjoin/pull/1209) · `32ca295f1cc9a36780f6ff9fb028917a80fa2663` · 23 files, 10 test files

- Key changes include `webmail/src/lib/stores/imageTrust.svelte.ts`, `webmail/src/routes/settings/automatic-replies/+page.svelte`, `webmail/src/lib/components/ui/Input.svelte`.
- Tests on main include `webmail/src/lib/stores/imageTrust.test.ts`, `webmail/src/routes/settings/privacy/page.test.ts`, `webmail/src/routes/settings/automatic-replies/page.test.ts`, `webmail/src/lib/components/ui/Input.test.ts`.
- Force a trusted-sender read failure and verify remote images stay blocked through retry. Check persisted automatic replies, notification and delegation changes and visible keyboard focus in a browser.

### #905 Settings editors

**NEEDS_REAL_E2E** · [PR #1211](https://github.com/setjoin/setjoin/pull/1211) · `1959a4d7420de87cf5f7f5ffd7cb510ca92d9fee` · 31 files, 12 test files

- Key changes include `webmail/src/routes/settings/quick-steps/+page.svelte`, `webmail/src/routes/settings/rules/+page.svelte`, `webmail/src/routes/settings/templates/+page.svelte`, `webmail/src/routes/admin/(system)/system/welcome-email/welcomeForm.svelte.ts`.
- Tests on main include `webmail/src/routes/settings/quick-steps/page.test.ts`, `webmail/src/routes/settings/rules/page.test.ts`, `webmail/src/routes/settings/templates/page.test.ts`, `webmail/e2e/settings-editors-review.spec.ts`.
- The review spec mocks routes. Check unsaved edits across navigation, failed saves, repeated submission and rules fallback with real responses. Reopen templates, signatures and welcome mail to confirm persistence.

### #906 Migration, assessments and mailbox scope

**NEEDS_REAL_E2E** · [PR #1219](https://github.com/setjoin/setjoin/pull/1219) · `c17c667e193dbe15ef2ad34ef5985049d3beef7c` · 52 files, 22 test files

- Key changes include `server/crates/admin-adapters/src/migration.rs`, `webmail/src/routes/admin/(mail)/migration/migrationAdmin.svelte.ts`, `webmail/src/routes/admin/(mail)/exchange-replacement/AssessmentWorkspace.svelte`.
- Tests on main include `webmail/src/routes/admin/(mail)/migration/migrationCancel.test.ts`, `webmail/src/routes/admin/(mail)/exchange-replacement/assessment-selection.test.ts`, `webmail/e2e/migration-admin.spec.ts`, `webmail/e2e/assessment-history.spec.ts`, `webmail/e2e/mailbox-scopes.spec.ts`.
- The migration admin spec uses synthetic responses. Run a disposable job through cancellation and receipt refresh. Check assessment history and mailbox isolation after a scope switch with requests in flight.

### #908 Directory and address policies

**NEEDS_REAL_E2E** · [PR #1221](https://github.com/setjoin/setjoin/pull/1221) · `3c5c05cd22090dfae207a3edf3c013d9f2aa6ca1` · 28 files, 13 test files

- Key changes include `webmail/src/routes/admin/(mail)/users/+page.svelte`, `webmail/src/routes/admin/(mail)/departments/+page.svelte`, `webmail/src/routes/admin/(mail)/email-address-policies/+page.svelte`.
- Tests on main include `webmail/src/routes/admin/(mail)/users/users-account-review.test.ts`, `webmail/src/routes/admin/(mail)/departments/departments.test.ts`, `webmail/src/routes/admin/(mail)/email-address-policies/email-address-policies-review.test.ts`.
- Check cancellation and confirmation of privilege changes, department moves and policy preview versus application. Verify persisted results and denied operations with a scoped administrator.

### #909 Conditional access and user risk

**NEEDS_REAL_E2E** · [PR #1207](https://github.com/setjoin/setjoin/pull/1207) · `750231ef751d131f9e7ee030aa6a4f1c75d6f159` · 18 files, 5 test files

- Key changes include `webmail/src/lib/components/ca/trace-evidence.ts`, `webmail/src/routes/admin/(identity)/conditional-access/simulate/+page.svelte`, `webmail/src/routes/admin/(access)/user-risk/+page.svelte`.
- Tests on main include `webmail/src/lib/components/ca/trace-evidence.test.ts`, `webmail/src/routes/admin/(identity)/conditional-access/why/why-page.test.ts`, `webmail/src/routes/admin/(access)/user-risk/user-risk.test.ts`, `webmail/e2e/conditional-access-why-simulate.spec.ts`.
- The browser spec installs mocks. Compare explanations and simulations with actual policy decisions, verify simulation leaves policy unchanged and reconcile risk after a failed or delayed update.

### #910 Identity continuity

**NEEDS_REAL_E2E** · [PR #1220](https://github.com/setjoin/setjoin/pull/1220) · `0cb8a65dbbc8eaf2ede0e212e3420365e5c0bc1f` · 14 files, 5 test files

- Key changes include `webmail/src/lib/components/admin/identity/IdentityModelConsole.svelte`, `webmail/src/lib/components/ui/Tabs.svelte`.
- Tests on main include `webmail/src/routes/admin/(identity)/identity/identity.test.ts`, `webmail/src/lib/components/ui/Tabs.test.ts`, `webmail/e2e/identity-model.spec.ts`.
- Run the responsive console and non-source-owned preview rejection cases. Verify transition and conflict outcomes against persisted identity events, including a stale preview and keyboard tab navigation.

### #911 Delivery reports and domain administration

**NEEDS_REAL_E2E** · [PR #1217](https://github.com/setjoin/setjoin/pull/1217) · `e5df903c70bd0907f66590b636c1951129f35214` · 18 files, 6 test files

- Key changes include `webmail/src/lib/admin/domainInput.ts`, `webmail/src/routes/admin/(mail)/reports/+page.svelte`, `webmail/src/routes/admin/(mail)/dns/+page.svelte`, `webmail/src/routes/admin/(mail)/dmarc/+page.svelte`, `webmail/src/routes/admin/(mail)/spam/+page.svelte`.
- Tests on main include `webmail/src/routes/admin/(mail)/reports/reports.test.ts`, `webmail/src/routes/admin/(mail)/domains/domains.test.ts`, `webmail/src/routes/admin/(mail)/dns/dns.test.ts`, `webmail/src/routes/admin/(mail)/dmarc/dmarc.test.ts`, `webmail/src/routes/admin/(mail)/spam/spam-page.test.ts`.
- Use controlled DNS records and delivery data to verify mixed DNS/DANE results, domain normalization, report totals and empty states. Re-read DMARC and spam settings after save and denial.

### #912 Health, backup and updates

**NEEDS_REAL_E2E** · [PR #1214](https://github.com/setjoin/setjoin/pull/1214) · `add3bc6aefb134a84469075e7a72aac4e1aeee44` · 24 files, 9 test files

- Key changes include `webmail/src/lib/admin/health.ts`, `webmail/src/routes/admin/(system)/system/ServerVersion.svelte`, `webmail/src/routes/admin/(system)/deploy/+page.svelte`, `webmail/src/routes/admin/(system)/updates/server/+page.svelte`.
- Tests on main include `webmail/src/lib/admin/health.test.ts`, `webmail/src/routes/admin/(system)/deploy/deploy-page.test.ts`, `webmail/src/routes/admin/(system)/system/system.test.ts`, `webmail/src/routes/admin/(system)/updates/server/server-version.test.ts`, `webmail/e2e/server-version.spec.ts`.
- The version spec intercepts API calls. Compare displayed health, build, backup and update states with actual service responses, including unavailable data. Verify branding after reload. UI assertions cannot establish restore success.

### #913 Feature switches and integrations

**NEEDS_REAL_E2E** · [PR #1213](https://github.com/setjoin/setjoin/pull/1213) · `45ab3f25d056f7995aa25376135db3c193fc4ebb` · 14 files, 5 test files

- Key changes include `webmail/src/routes/admin/(system)/features/+page.svelte`, `webmail/src/routes/admin/(system)/webhooks/+page.svelte`, `webmail/src/routes/admin/(system)/office/+page.svelte`.
- Tests on main include `webmail/src/routes/admin/(system)/features/features.test.ts`, `webmail/src/routes/admin/(system)/webhooks/webhooks.test.ts`, `webmail/src/routes/admin/(system)/office/page.test.ts`, `webmail/e2e/admin-switches.spec.ts`, `webmail/e2e/feature-registry.visual.spec.ts`.
- The visual registry uses mocks. Run the switch spec against a disposable stack and verify both the rail and API admission change. Check Office configuration persistence and webhook delivery to a controlled receiver, including denied edits.

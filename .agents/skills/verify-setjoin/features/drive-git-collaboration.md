# Drive Git repositories, conflicts, shared spaces and version views

As a Drive member, you can check Git availability, review sync conflicts, manage shared access and trace a file’s version history.

## Sub-features

- `drive-git` validates repository links and shows the disabled HTTPS remote.
- `drive-git-archive` shows `Archive checks are unavailable.` at `/drive/git-archive`.
- `drive-git-blob-size` shows `Git blob size information is unavailable.` at `/drive/git-blob-size`.
- `drive-git-bundle` shows `Bundle verification is unavailable.` at `/drive/git-bundle`.
- `drive-git-notes-policy` shows `Git notes policy is unavailable.` at `/drive/git-notes-policy`.
- `drive-git-push-cert` shows `Push certificate receipts are unavailable.` at `/drive/git-push-cert`.
- `drive-git-reflog` shows `Git reflog unavailable.` at `/drive/git-reflog`.
- `drive-git-submodule-policy` shows `Validation results for .gitmodules are unavailable.` at `/drive/git-submodule-policy`.
- `drive-git-subrepo` shows `The submodule policy report is unavailable.` at `/drive/git-subrepo`.
- `drive-git-tag-gpg` shows `Release tag policy is unavailable.` at `/drive/git-tag-gpg`.
- `drive-conflicts` distinguishes an unavailable queue from an empty queue and offers review when the sync host supplies a conflict.
- `drive-shared` lists incoming and outgoing shares and supports recipient review when the host supplies link details.
- `drive-space-access` grants space membership and distinguishes inherited file access from request-only access.
- `drive-versions` shows the main head, parents, branches and rebase preview. Secure files support server-side restore from Drive.
- `drive-sync` resumes folder listings and the change journal across bounded pages.

## How to get to it (user POV)

- Sign in as Alice with Drive enabled. Click `Drive` in `Main navigation` to open `/drive`. Select a space for `Members` or a file for its history. Bob is the recipient. The admin account controls the test switches.
- Open `/drive/shared`, `/drive/conflicts` and `/drive/versions` directly. Supply exactly one `fileId` from a readable file node for the graph. Use your own member session with `effectiveCapabilities.apps.drive` enabled. Guests lack Drive access and most Git reports reject impersonation.
- Open `/drive/git` with exactly one positive integer `repoId`. Visit each report URL above directly. Neither ID accepts leading zeros or values outside JavaScript’s safe integer range.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable stack with SeaweedFS S3 available. Keep `EVIDENCE_DIR` outside `INSTANCE_DIR`. The fixture helpers use `psql` with the skill’s exported connection settings, including `PGPASSWORD`.
- Load `webmail/e2e/fixtures/seed.sql` for Alice, Bob, admin and the directory-excluded guest. The registry defaults are `feature.drive=true` and `feature.drive_access_governance=false`. The ACL spec enables both, waits for propagation and signs in again.

- **Check Git links directly.** On bare `/drive/git`, expect `getByRole('alert')` to say `This link is missing a valid repository ID.` Use the route test’s `/drive/git?repoId=42` to check valid syntax. Expect `Git access is disabled.` in `getByRole('region', { name: 'Git remote' })` and a disabled `Copy HTTPS URL` button. On each report page require the exact message above in `getByRole('status').filter({ hasText: /unavailable/i })`. The bundle panel also has `[data-status="unavailable"]`.
- **Review conflicts directly.** Without a queue, expect `Sync conflicts are unavailable on this device.` in a status. Only a confirmed empty queue says `No sync conflicts to review.` For a pending item click `getByRole('button', { name: 'Review conflict' })`. Check the matching action for the conflict kind, `Save a copy`, `Merge changes`, `Sync later` or acknowledgement only (`Got it`) for revoked access.
- **Check shares directly.** In `getByRole('group', { name: 'Filter files' })`, switch between `Shared with me` and `Shared by me`. After `Refresh`, compare the named list with `GET /api/drive/quick-views?view=shared` or `GET /api/drive/quick-views?view=shares` and current node metadata. An empty result says `No items in this view.` With a verified active link and resend support, click `getByRole('button', { name: /^Review recipients/ })`. In `Resend this link?` confirm `Resend link` stays disabled until acknowledgement.
- **Grant membership.** In `getByRole('dialog', { name: 'Members' })`, use `getByPlaceholder('Search by name or email')`. Check that the guest is absent from both the directory response and results. Choose `Bob Test`, set `Role` to `editor`, close and reopen. Expect an empty search, `viewer` and disabled `Add member`. Repeat and submit. Require HTTP 200, Bob’s `Editor` row and persisted `editor` before revocation.
- **Check file access.** Open `Strategy`, hover `Quarterly roadmap.docx` and open `Properties and permissions`. Check `Inherited (1)` and `Add people`. After Bob’s grant changes to traversal only, require the access GET to return `canManage: false` and `traverseOnly: true`. In `getByRole('dialog', { name: '属性和权限' })` require `申请访问权限` and no `添加人员`.
- **Restore and verify through the API.** In the secure space open `photo.png`, click the first exact `View` and check `/governed export request/i`. Close the dialog and click `Restore as new version`. Require HTTP 201 and no browser request for original bytes. Before teardown, `drive-secure.spec.ts` reads back `await page.request.get('/api/drive/files/' + pngNodeId + '/versions')` using the created node ID. Require three versions and HTTP 403 for `await page.request.get('/api/drive/versions/' + pngVersionId + '/content')` using the restored version ID.
- **Inspect the graph separately.** With the same secure fixture still present, use `await page.goto('/drive/versions?fileId=' + pngNodeId)`. In `getByRole('region', { name: 'Version graph' })` compare `li[aria-current="true"]` with `headVersionId` from `await page.request.get('/api/drive/nodes?ids=' + pngNodeId)`. Check `Branch` and `Rebase preview` with an open branch. Bare `/drive/versions` must show an alert.
- **Check sync paging.** The sync spec creates `First` and `Second`, reads two tree pages at the same head and follows `newState` to that head. Require both folder IDs, at most one change per response and at most 4096 bytes.
- **Command.** From `webmail/`, run the four automated cases serially and keep the JSON report and traces private in `EVIDENCE_DIR`.

```bash
env -u DISPLAY -u WAYLAND_DISPLAY \
  E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}" \
  E2E_DB_DSN="postgres://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}" \
  PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/drive-git-collaboration.json" \
  npx playwright test e2e/drive-acl.visual.spec.ts e2e/drive-secure.spec.ts e2e/drive-sync.spec.ts \
  --project=chromium --workers=1 --retries=0 --trace=on --output="${EVIDENCE_DIR:?}/pw-drive-git-collaboration"
```

## Gotchas

- The three specs cover `/drive` and gateway calls. Record direct-link checks separately with screenshots in `EVIDENCE_DIR`. The Git remote is disabled in the route and all nine reports receive null data. No repository operation or policy decision is proven.
- The seed supplies neither a conflict queue nor a sharing feed. Without the feed, `Recent` and `Starred` are unavailable and the quick views cannot resend links. Report missing host-dependent journeys as unrun.
- Use a live, undeleted file with `read_metadata` and more than traversal rights. The secure spec removes its files during teardown and restores on main without creating a branch. Its Office fallback expects no preview worker. Keep the audited spaces in the disposable database.
- Keep the ACL baselines at 1440×900 English/light and 375×812 Chinese/dark. Unset `DISPLAY` and `WAYLAND_DISPLAY` on WSL2 to avoid stalled headless Chromium actionability checks.

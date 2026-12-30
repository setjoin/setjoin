# Drive & Office versions

Verify that Drive keeps the accepted file, its history and a conflicting branch through Office retries and provider removal. Exercise secure viewing, membership and sync separately.

## Sub-features

- `drive-version-upload` creates a space, file, SHA-256 chunk and initial version.
- `office-switch-matrix` checks Drive, web editing and local-open choices.
- `office-wopi-continuity` distinguishes lock denial, accepted save, replay and branching.
- `office-provider-removal` revokes an active editor while preserving Drive bytes.
- `drive-secure` checks governed export, server-side restore, preview fallback and member grants.
- `drive-sync` resumes bounded tree and change pages.

## How to get to it (user POV)

As admin, open `/admin/office` and review **Web editing** and **App local open**. As Alice, open `/drive`, choose the **E2E Office** space and its document, then inspect **Current**, **Timeline** and **Details**. Use **View** on secure files and **Members** in the separate regular space.

## Driving it with Playwright

Require `DOCTOR PASS` on a seeded disposable stack with SeaweedFS S3 and `psql`. The Office spec seeds synthetic provider policies, qualifications and health observations. From `webmail/`, export `E2E_SERVER` and `E2E_DB_DSN` for this stack and a fresh, restricted `EVIDENCE_DIR` outside it. Keep traces private because they include editor authorization data.

```bash
set -eu
: "${E2E_SERVER:?}" "${E2E_DB_DSN:?}" "${EVIDENCE_DIR:?}"
env -u DISPLAY -u WAYLAND_DISPLAY PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/drive-office.json" \
  npx playwright test e2e/office-foundation.spec.ts e2e/drive-secure.spec.ts e2e/drive-sync.spec.ts \
  --project=chromium --project=admin-chromium --workers=1 --retries=0 \
  --trace on --output="$EVIDENCE_DIR/pw-drive"
```

Require one `admin-chromium` Office case and three `chromium` Drive cases.

1. **Office and Drive.** With `feature.drive`, `feature.office_editing` and `feature.office_local_open` off, check `getByRole('heading', { name: 'Office', exact: true })` and both labels. Enable Drive. As Alice, POST `/api/drive/spaces` and `/api/drive/nodes` (201 each), PUT `/api/drive/chunks/<sha>?space=<id>` and POST `/api/drive/files/<id>/versions` (201). History works while web Office choices return 404. Enable editing and local open. Only Electron allows local open, and disabling it removes that choice. Bob as viewer can discover choices but a write launch returns 403.
2. **WOPI.** Check file metadata and original bytes. Two editor sessions start on the same base. Require these persisted outcomes, counting all versions including branches.

   | Action | HTTP and result | Head | Versions | Receipts |
   | --- | --- | --- | ---: | ---: |
   | Save while the other editor holds a lock | 409 `BZ325` | Base | 1 | 0 |
   | Unlock the other editor, save and replay the same operation | 200, same version on replay | Accepted | 2 | 1 |
   | Unlock primary, relock stale base, save and replay | 409 `branched`, same branch and version on replay | Accepted | 3 | 2 |

3. **History and removal.** Follow `history?limit=2` via `nextCursor`. A modified cursor must return 400. Open **Timeline** and check `getByRole('list', { name: 'File timeline' })`. From **Details**, **Edit in** submits once with authorization in the form body. Draining removes a provider from choices. Removing the active provider makes the prior WOPI request return 404 and the session `revoked`. Re-read History and compare the accepted version's bytes. Turning editing off preserves ordinary versions.
4. **Secure Drive.** Raw original reads return 403 even with the client header. **View** on `photo.png` shows the governed export notice. **Restore as new version** returns 201 and leaves three versions without fetching the original into the browser. For `report.docx` check pending preview, then unsupported preview after **Retry**.
   In the **Members** dialog, use `getByPlaceholder('Search by name or email')`. Exclude the guest from JMAP and UI, verify reopening clears the selection and resets the role to viewer, then grant Bob editor. Require grant 200, persisted `editor` and revoke 204.
5. **Sync.** Read `/api/drive/spaces/<id>/tree?limit=1&maxBytes=4096` and `&offset=1`. Require one folder per page, both IDs and the same head. Follow `/api/drive/changes?space=<id>&since=<cursor>&limit=1&maxBytes=4096`. Each response is at most 4096 bytes with at most one change. Require advancing `newState` through the head, `hasMore` before it and both folder IDs.

**Read-only second view.** From the Office trace take `SPACE_ID` and `FILE_ID` from the two creation responses and `ACCEPTED_ID` from the successful main save's `versionId`. After provider removal, require Alice's exact file to retain that head, three versions and two receipts.

```bash
set -eu
psql -X -qAt -v ON_ERROR_STOP=1 -d "${E2E_DB_DSN:?}" \
  -v space="${SPACE_ID:?}" -v file="${FILE_ID:?}" -v accepted="${ACCEPTED_ID:?}" \
  >"${EVIDENCE_DIR:?}/drive-versions.txt" <<'SQL'
BEGIN READ ONLY;
SELECT f.head_version_id = :'accepted'::bigint,
       (SELECT count(*) FROM drive_file_versions v
        WHERE v.space_id = f.space_id AND v.file_node_id = f.node_id),
       (SELECT count(*) FROM office_save_receipts r
        WHERE r.space_id = f.space_id AND r.file_node_id = f.node_id)
FROM drive_files f JOIN drive_spaces s ON s.id = f.space_id
JOIN users u ON u.id = s.owner_user_id
WHERE u.email = 'alice@test.local' AND f.space_id = :'space'::bigint
  AND f.node_id = :'file'::bigint;
COMMIT;
SQL
test "$(cat "$EVIDENCE_DIR/drive-versions.txt")" = 't|3|2'
```

## Gotchas

- The synthetic provider and intercepted form submission cover the integration contract. Live editor rendering needs separate evidence.
- Office teardown attempts both provider removals, clears synthetic health and qualification rows and targets Drive on with both Office switches off. Some cleanup errors are caught. Confirm switch state before reuse. Keep the uniquely named spaces and their audit history until disposable stack cleanup.

# 10-app Office suite

Lets a member open Office files from Drive history, restore an earlier version and check whether a PDF copy is safe to save.

## Sub-features

- `office-handoff` distinguishes the current Drive version from branches and confirms a restore by SHA-256.
- `office-wordset` previews DOCX text, outline and references and accepts an eligible replacement file as a new version.
- `office-gridset` inspects a read-only XLSX grid and formulas and saves changed recalculation results.
- `office-slideset` previews PPTX slide text and runs a read-only slideshow.
- `office-pdfset` rearranges sample pages and checks signed originals and redaction evidence for admitted documents.
- `office-provider-history` checks WOPI lock conflicts, save replay, branching and history after provider removal.
- `office-managed-retirement` keeps Collabora CODE history readable after managed installation retirement.

## How to get to it (user POV)

- Sign in as Alice, a member with Drive enabled. On `/apps`, follow `Drive` to `/drive`. The launcher filters tiles by session grants. The ten-app catalog does not supply individual editor tiles.
- Open `/office/handoff` with one positive `fileId` query parameter from the Drive file's `nodeId`. History requires `read_metadata`. With `download`, a compatible DOCX, XLSX or PPTX opens in `/office/word`, `/office/excel` or `/office/powerpoint` with the same ID. Restore also needs `modify_content` and an unprotected head.
- Visit `/pdf` directly with a matching member session and explicit `effectiveCapabilities.apps.pdf=true`. A real document also requires `effectiveCapabilities.features.pdfset=true` and host data matching the current user, session, tenant and version.
- As the seeded admin, open `/admin/apps` (`apps.view` or `apps.manage`) and follow `Open Office configuration` to `/admin/office` (`office.view` or `office.manage`). Provider changes require `office.manage`.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the fresh disposable verify-setjoin stack with SeaweedFS, the full `webmail/e2e/fixtures/seed.sql` seed and the launch shell's PostgreSQL environment. Keep `EVIDENCE_DIR` outside `INSTANCE_DIR`.
- Use English labels. The two `@admin` specs cover providers and Drive. Record handoff, editor and PdfSet checks separately with their feature IDs and screenshots in `$EVIDENCE_DIR`.

- **Handoff.** For a file with two compatible versions, check `getByRole('heading', { name: 'Versions' })`. Click the older row's `getByRole('button', { name: /^Review restore · Version / })`. In `Restore as a new version?`, verify `Restore version` stays disabled until `getByRole('textbox', { name: 'Enter or paste the full SHA-256 digest shown above' })` matches exactly. Restore once and refresh. Verify the new current version has the source digest and both earlier versions remain.
- **WordSet.** Click `Open Word document in browser`. Check `getByRole('region', { name: 'Word document editor' })`, then open `Notes · Sources` and verify the `References` dialog. Where allowed, use `getByLabel('Save a new version from a file')` with a valid DOCX and click `Save new version`.
- **GridSet.** Click `Open Excel workbook in browser`, select a grid cell and compare `getByRole('textbox', { name: 'Formula' })` with the workbook. On an eligible workbook click `Refresh`. Require changed bytes before `Save new version` becomes available.
- **SlideSet.** Click `Preview PowerPoint slides in browser`, select a slide tab and click `Start slideshow`. Check the selected text in `getByRole('dialog', { name: 'Slideshow' })` and click `End slideshow`. Expect `Add slide` disabled.
- **PdfSet.** Without a document, focus the first button in `getByRole('region', { name: 'Sample pages' })`. Press ArrowDown then R, verify 90° on the second page and click `Undo`. On a `SafeEditable` document, require `[data-redaction-status="verified_zero_text"]` after a passing server audit of the exact burned copy with zero faux redactions and zero recoverable text. A stale audit, overlay or `ReadOnly` admission must disable `Save new copy` and `Export copy`. Signed originals stay read-only. Claim preservation only after verified unwrapping with identical length and digest.
- **Drive and WOPI.** In `office-foundation.spec.ts`, check `Web editing` and `App local open`, Bob's viewer launch denial (403), a blocked save (409), accepted save and replay (200), then stale branch and replay (409). In Drive switch from `Current` to `Timeline`, verify `getByRole('list', { name: 'File timeline' })`, then open `Details`. Provider removal must revoke the launch while preserving history and accepted bytes.
- **Admin Apps.** In `office-managed-install.spec.ts`, require `[data-managed-install-retired]`, `Installed revisions`, `Operations`, zero `Install` buttons and no mutations under `/api/admin/apps`. Follow `Open Office configuration` and require `GET /api/admin/office` to return 200.
- **Command.** From `webmail/` in the stack launch shell, run both specs serially. Require both to pass on the first attempt and retain the JSON report and trace.

```bash
export E2E_DB_DSN="postgresql://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}"
office_start=$(date +%s)
env -u DISPLAY -u WAYLAND_DISPLAY E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}" \
  PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/office-suite-10apps.json" \
  npx playwright test e2e/office-foundation.spec.ts e2e/office-managed-install.spec.ts \
  --project=admin-chromium --workers=1 --retries=0 --trace=on --output="$EVIDENCE_DIR/pw-office-suite"
```

- **Second view.** Before cleanup, require exactly one result for Alice's foundation file with three versions, one branch, two receipts, the accepted head and a separate branched save. Empty or extra results fail.

```bash
PGOPTIONS='-c default_transaction_read_only=on' psql "${E2E_DB_DSN:?}" -XAt -v ON_ERROR_STOP=1 -v start="${office_start:?}" \
  -o "${EVIDENCE_DIR:?}/office-versions.txt" <<'SQL'
SELECT count(DISTINCT v.id), count(DISTINCT v.id) FILTER (WHERE v.branch_id IS NOT NULL), count(DISTINCT r.id),
       count(*) FILTER (WHERE r.result_version_id=v.id AND r.response_class='accepted'
                        AND v.id=f.head_version_id AND v.branch_id IS NULL),
       count(*) FILTER (WHERE r.result_version_id=v.id AND r.response_class='branched'
                        AND v.id<>f.head_version_id AND v.branch_id=r.result_branch_id)
FROM drive_spaces s JOIN users u ON u.id=s.owner_user_id
JOIN drive_files f ON f.space_id=s.id
JOIN drive_file_versions v ON v.space_id=s.id AND v.file_node_id=f.node_id
LEFT JOIN office_save_receipts r ON r.space_id=s.id AND r.file_node_id=f.node_id
WHERE u.email='alice@test.local' AND s.name ~ '^E2E Office [0-9]+$' AND s.created_at>=to_timestamp(:'start'::double precision)
GROUP BY s.id, f.node_id;
SQL
test "$?" -eq 0 && test "$(cat "$EVIDENCE_DIR/office-versions.txt")" = '3|1|2|1|1'
```

## Gotchas

- `feature.drive` defaults on. `feature.office_editing` and `feature.office_local_open` default off. Foundation flips all three, waits 1.2 seconds for propagation and restores defaults. It seeds synthetic providers and intercepts form submission. Live Collabora editing and Electron local open need separate evidence.
- The foundation DOCX contains plain test bytes. Use valid Office packages for previews. Native requests in `webmail/src/lib/office/nativeOfficeApi.ts` are provisional. Report missing endpoints as blocked. For standalone previews use `/office/word/outline`, `/office/grid/calc` and `/office/slides/show` without claiming Drive saves.
- The seed supplies no PDF grant or document context. Sample edits stay in memory. `pdfPhaseAEnabled` defaults off for the extra audit and envelope controls. `webmail/src/lib/components/pdfset/phaseAFlow.test.ts` uses fixtures. `server/crates/domains/office/tests/pdfset_envelope_redaction_e2e.rs` needs the conformance database to exercise principal-bound checks and performs no durable save.
- **PdfSet Phase B WASM artifacts are gated (#1521).** `pdfWasmEnabled` defaults off. Require a qualified local WASM artifact, SHA-256 integrity, isolated worker and parity evidence. Run `scripts/guards/check-pdfset-wasm-deps.py` with `--self-test` separately from `--allowlist` and `--graph` using the reviewed list and complete resolved dependency graph. A static viewport or guard pass cannot prove rendering. Report missing artifacts as gated.
- Use the default desktop viewport. PdfSet stacks its panes at 767px and below. On WSL2 unset `DISPLAY` and `WAYLAND_DISPLAY` to prevent headless Chromium actionability stalls. Keep authenticated traces private.

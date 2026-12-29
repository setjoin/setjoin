# Drive & Office versions

Exercises Drive space/file creation, chunked SHA-256 upload, version creation, version history continuity, admin Office switch toggles (`Web editing`, `App local open`), WOPI save/replay/conflict branching, and clean provider removal without losing Drive history.

## Sub-features

- `drive-version-upload` uploads a SHA-256 chunk via `PUT /api/drive/chunks/<sha>?space=<id>` and registers a version.
- `office-switch-matrix` toggles `feature.office_local_open`, `feature.office_editing`, and `feature.drive` through admin APIs and verifies `/admin/office` UI headings.
- `office-wopi-continuity` validates WOPI save, replay, and conflict branch (`409` receipt).
- `office-provider-removal` removes synthetic test providers while preserving Drive file history.

## How to get to it (user POV)

- Sign in as admin to `/admin/office` to review `Web editing` and `App local open`; sign in as a user to create spaces/files in Drive.

## Driving it with Playwright

Preconditions:

- `doctor.sh` reports `DOCTOR PASS` on `http://127.0.0.1:18080` with SeaweedFS S3 reachable on `E2E_S3_PORT=19000`.
- `psql` can reach the disposable DB for synthetic `office_provider_policies` / `office_provider_qualifications` fixture setup and cleanup.

- **Admin Office check.** Authenticate via `apiToken`, disable `feature.office_local_open`, `feature.office_editing`, and `feature.drive`, visit `/admin/office`, assert heading `Office` and labels `Web editing` and `App local open` are visible.
- **Drive upload & history.** Enable `feature.drive`, sign in as user, `POST /api/drive/spaces` (`201`), `POST /api/drive/nodes` (`201`), `PUT /api/drive/chunks/<sha>?space=<id>` (`ok`), `POST /api/drive/files/<id>/versions` (`201`), assert `GET /api/drive/files/<id>/history` returns `ok`.
- **WOPI & cleanup.** Exercise qualification/save/replay/conflict paths and delete synthetic providers in `afterEach` (restoring `feature.drive=true` and Office toggles `false`).
- **Command.** From `webmail/`: `E2E_SERVER=http://localhost:18080 E2E_DB_DSN=postgres://mail:mail@127.0.0.1:5432/mailserver_vskill_e2e PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/office-foundation.json" npx playwright test e2e/office-foundation.spec.ts --project=admin-chromium --output="$EVIDENCE_DIR/pw-office"`.

## Gotchas

- `start-test-stack.sh` must have SeaweedFS running with the `mailblobs` bucket and matching `any`/`anysecret` S3 identity or chunk uploads return HTTP 500.
- Allow ~1.2s after flipping `feature_toggles` via admin API for gateway cache convergence before asserting UI/API visibility.
- `afterEach` deletes synthetic provider health/qualification rows from PostgreSQL; always run against a disposable DB.

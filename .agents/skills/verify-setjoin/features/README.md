# Setjoin verification map

Maintained index for verifying user-facing Setjoin behavior against a live disposable stack. Read this index before driving a journey, then follow the matching feature file.

## Baseline preconditions

- Launch Setjoin on isolated ports (`E2E_GATEWAY_PORT=18080`, `E2E_S3_PORT=19000`, `E2E_DB_NAME=mailserver_vskill_e2e`) using `webmail/e2e/scripts/start-test-stack.sh`.
- Run `bash .agents/skills/verify-setjoin/scripts/doctor.sh` and require `DOCTOR PASS`.
- Never drive a shared or production instance. Set `EVIDENCE_DIR` outside the stack's `$INSTANCE_DIR` so cleanup preserves proofs.
- Seeded fixtures come from `webmail/e2e/fixtures/seed.sql` (loaded automatically by `start-test-stack.sh` unless `E2E_SKIP_SEED=1`).

## Driving conventions

- Prefer Playwright ARIA role/label handles and repo `data-*` selectors over CSS layout selectors.
- Import `test`/`expect` from `./fixtures/test` (fail-closed `pageerror`, 5xx, asset-404, `console.error` guard).
- Restore mutations through strict product APIs (never leave created domains/users/providers behind).
- Do not skip, relax, or retry-mask failing assertions.

## Proof and skip reporting

- Capture action + resulting state (Playwright JSON report + screenshot/trace in `$EVIDENCE_DIR`).
- Verify persisted side effects with a second read-only view (API GET or read-only `psql`).
- Report gated/unrun paths (e.g., LiveKit SFU Meet) explicitly rather than claiming coverage via another route.

## Features

- [Mail compose round-trip](./mail-compose.md) — compose, undo-send window, delivery to Sent.
- [Admin provisioning](./admin-provisioning.md) — create domain, create user (weak-password sad path in dialog), new user login to `/apps`, strict API cleanup.
- [Drive & Office versions](./drive-office-versions.md) — Drive chunk upload, version history, Office admin switches, WOPI save/replay/branch, provider cleanup.
- [Meet lobby authority](./meet-lobby-authority.md) — two-browser + guest LiveKit SFU lobby, lock, kick/re-admit, end-for-all (gated on LiveKit).

# Mail compose round-trip

Lets an authenticated user compose a message, send it through the real submission path with the undo-send affordance, and verify the delivered message appears in Sent.

## Sub-features

- `mail-open-compose` navigates to Mail and opens the composer.
- `mail-send-undo` submits the message and displays the inline Undo control.
- `mail-lands-in-sent` delivers the message into Sent after the undo window closes.

## How to get to it (user POV)

- Sign in as a standard user (`alice@`), click `Mail` in `Main navigation`, then click `Compose`.

## Driving it with Playwright

Preconditions:

- `doctor.sh` reports `DOCTOR PASS` on `http://127.0.0.1:18080`.
- Stack launched with `E2E_BROWSER_COMPLETE=1` so `start-test-stack.sh` enables `RUST_WORKERS_ON` (`work-queue`, etc.) required to flush the undo-send window into Sent.
- Seeded users `alice` and `bob` exist from `webmail/e2e/fixtures/seed.sql`.

- **Navigate to Mail.** Click `Mail` in `getByRole('navigation', { name: 'Main navigation' })`. URL matches `/inbox/`.
- **Open composer.** Click `getByRole('button', { name: 'Compose' })`.
- **Fill message.** Fill `getByRole('combobox', { name: 'To' })` with `bob`'s email, `getByRole('textbox', { name: 'Subject' })` with a unique subject, click `.ProseMirror`, and type body text.
- **Send.** Click `getByRole('button', { name: 'Send', exact: true })`. The `Undo` button (`getByRole('button', { name: /undo/i })`) appears within 10s.
- **Confirm in Sent.** Click `getByRole('button', { name: /^sent/i })`. The unique subject is visible within 35s (outlasts the 30s undo-send window).
- **Command.** From `webmail/`: `E2E_SERVER=http://localhost:18080 E2E_DB_DSN=postgres://mail:mail@127.0.0.1:5432/mailserver_vskill_e2e PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/mail-compose.json" npx playwright test e2e/compose-roundtrip.spec.ts --project=chromium --output="$EVIDENCE_DIR/pw-mail"`.

## Gotchas

- Use a tall viewport (`1280x2000`) so the To-field GAL autocomplete overlay does not cover the bottom Send button.
- Include `testInfo.project.name` and timestamp in the subject so concurrent workers never collide on strict-mode text matching.
- Expect delivery to Sent after the 30s undo-send window unless the worker flushes earlier; keep the assertion timeout >= 35s.

# Conditional Access, Device Lockdown, Cert Status, Risk, Terms, Sign-in Activity, and MAM

Lets administrators review and enforce access policies while users check their sign-ins and certificate status and respond to access challenges.

## Sub-features

- `ca-quickstart` sets a break-glass admin, applies a report-only template and promotes it after review.
- `ca-policy-tools` reviews coverage gaps, shadowed policies, named locations and authentication strengths.
- `ca-why-simulate` explains a sign-in and simulates a changed context with a policy trace and impact counts.
- `device-lockdown` reviews enrollment, approval and revocation and checks access with and without device proof.
- `cert-status` shows the user's client certificate state, including expiry warnings and the no-certificate state.
- `user-risk` reviews risk signals and reset targets and challenges a high-risk user.
- `terms-of-use` versions terms and requires the user to scroll and accept before access resumes.
- `signin-activity` shows personal login history and guards the administrator's secure-account action.
- `mam-devices` filters devices by platform and compliance and opens device details, policies and event history.
- `mam-selection` scopes lock and unlock actions to visible devices and reviews global and group policy changes.

## How to get to it (user POV)

- Sign in as `admin@test.local`. Under `Auth admin`, open `Conditional Access` (`/admin/conditional-access`), `Device Lockdown` (`/admin/device-lockdown`), `Terms of use` (`/admin/terms-of-use`) or `Identity` (`/admin/identity?user=1` for the sign-in test). Under `Access`, open `User risk` (`/admin/user-risk`). Use the seeded admin's organization-wide `access.policy_read` and `access.policy_write` grants for policy work and `identity.write` for Identity.
- Under `Mail admin`, open `MAM devices` (`/admin/mam/devices`) or `MAM Policies` (`/admin/mam/policies`). MAM and the lockdown queue require `mam.read` for reads and `mam.write` for actions.
- Open the deep links `/admin/mdm-compliance` (Mail enabled, `mam.read`, no impersonation), `/admin/security/auth-profiles` (`identity.write`) and `/admin/security/certificates` (`mail.security`).
- As `alice@test.local`, open `/settings/security` and select `Login history`. Use `risky@test.local` at `/inbox`, `terms@test.local` at `/settings/storage` and `device@test.local` for desktop registration.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the skill's loopback stack with a fresh marked disposable database, `webmail/e2e/fixtures/seed.sql` loaded and `EVIDENCE_DIR` outside the instance directory. Keep the launch shell's database and port variables.
- Start with `feature.conditional_access`, `feature.user_risk` and `feature.device_lockdown` all off in defaults, storage and the gateway. With `E2E_CA_LIVE=1`, the `chromium` worker enables risk and Conditional Access through `/api/admin/switches` and restores both. The device spec controls lockdown separately.

- **Promote a policy.** Require `getByTestId('bg-banner-set')` and no `bg-banner-unset`. The quickstart runs `mailctl ca init block-legacy-auth`, exports, validates the exact export and applies a fresh export. Check `getByRole('row', { name: /block legacy auth/i }).getByTestId('ca-state-badge')` reads `Report-only` before and after apply. After the sign-in log and Why checks, promotion uses the current policy ID and the badge must read `On`.
- **Inspect policy tools manually.** From the policy page follow `/admin/conditional-access/templates` to `Policy templates` and `/admin/conditional-access/coverage` to `getByTestId('coverage-page')`. Check `gap-card` and `shadow-card` when present. On `/admin/conditional-access/named-locations`, click `getByTestId('nl-new-btn')` and inspect `nl-cidr-input`. On `/admin/conditional-access/auth-strengths`, check `getByTestId('as-new-btn')`.
- **Explain and simulate.** In the mocked spec, open `/admin/conditional-access/why?correlation_id=CA-abc`, expand `getByTestId('expand-btn')` and inspect `trace-row-reason` and `impact-tiles`. On `/admin/conditional-access/simulate`, fill `getByLabel('Sign-in correlation ID')` with `CA-abc`, click `seed-btn` then `run-btn`. Check `input-summary` clears on editing `Country`. Distinguish `report-only-state`, `nomatch-state`, `incomplete-state` and `error-state`.
- **Check lockdown.** In `By user`, enter a positive numeric `User ID` and click `Look up`. The live spec registers, enrolls and approves a fresh desktop through the API. Require `POST /jmap` to return 200 with proof, 403 with `BZ095` without proof and 200 without proof once disarmed. With lockdown enabled the exempt admin sees `getByRole('alert').filter({ hasText: /this device isn.t approved yet/i })` on `/apps`.
- **Check risk.** While risk is enabled, manually select `high` in `getByLabel('Filter by level')` and review `Reset risk for risky@test.local` without resetting. The user spec requires a high risk claim, a `/jmap` 403 with `remediation: risk` and `getByRole('dialog', { name: /verify it.s you/i })`.
- **Accept terms.** Review `E2E Acceptable Use` on Terms of use. The user spec requires a `/jmap` 403 with `remediation: terms` and numeric `remediation_tou_id`. Scroll `getByTestId('tou-body')` to the end and check `getByRole('button', { name: 'Accept' })` changes from disabled to enabled. Click it and require successful `POST /terms/accept`, dismissal and a fresh `/jmap` 200.
- **Check personal security.** Expect the heading `Security certificate` and `No security certificate detected` over plain HTTP. Click `getByRole('tab', { name: 'Login history' })`. Require `Your sign-ins`, `getByTestId('failed-summary')` and a nonempty `aria-label` on the first `[data-testid^="signin-row-"]`.
- **Check admin authorization.** In `admin-signin-activity`, click `admin-secure-trigger`. Check `admin-secure-confirm` stays disabled until `getByTestId('admin-secure-type').fill('SECURE')`. Stop before committing. As `limited-admin@test.local`, require `GET /api/admin/users/1/sign-ins` to return 403 and Identity to redirect to `/admin/system` without mounting the section or issuing restricted requests.
- **Inspect MAM devices.** Compare `GET /api/admin/mam/devices` with the list, including the registry-only row with unknown platform and compliance. Select `android` in `Platform` and `quarantined` in `Compliance status`. Clear both and follow the fixture iPhone's `View details for` link. Verify `Device details`, iOS version `17.5`, app version `1.0.0`, `Compliant` and `Last check-in`.
- **Check selection and policy review.** In the mocked spec select both iOS rows, switch to Android and require `getByRole('checkbox', { name: /select all/i })` to clear. Cancel Lock and check focus returns. Read-only users must have disabled selection and lock controls. In `getByRole('form', { name: 'Global policies' })` inspect `Policy key` and `Policy value`. Clear the reviewed `require_pin` value and verify `Empty value retained`.
- **Commands.** From `webmail/` in Bash, run the projects serially. Keep stdout, exit codes, both JSON reports and their separate artifact directories in `EVIDENCE_DIR`.

```bash
set -eu
unset DISPLAY WAYLAND_DISPLAY MAILCTL_TOKEN E2E_CA_BREAK_GLASS
test -d "$EVIDENCE_DIR"
export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT}"
export E2E_DB_DSN="user=$E2E_PGUSER host=$E2E_PGHOST port=$E2E_PGPORT dbname=$E2E_DB_NAME sslmode=disable"
export PGPASSWORD="$E2E_PGPASSWORD" MAILCTL_SERVER="$E2E_SERVER"
export MAILCTL_BIN="${TMPDIR:-/tmp}/setjoin-e2e-${E2E_DB_NAME}-${E2E_GATEWAY_PORT}/mailctl"
test -x "$MAILCTL_BIN"
PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/identity-admin.json" \
  npx playwright test e2e/conditional-access-why-simulate.spec.ts e2e/signin-activity.spec.ts \
  e2e/mam-devices.spec.ts e2e/mam-selection.spec.ts --project=admin-chromium \
  --workers=1 --retries=0 --output="$EVIDENCE_DIR/pw-identity-admin"
E2E_CA_LIVE=1 PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/ca-live.json" \
  npx playwright test e2e/conditional-access-quickstart.spec.ts e2e/device-lockdown.spec.ts \
  e2e/cert-status.spec.ts e2e/risk-remediation.spec.ts e2e/terms-of-use.spec.ts \
  e2e/signin-activity-enduser.spec.ts --project=chromium \
  --workers=1 --retries=0 --output="$EVIDENCE_DIR/pw-ca-live"
```

- **Verify persistence.** Before cleanup, require one promoted policy, one matching versioned acceptance and all three switches restored. Save the read-only result alongside the reports.

```bash
psql "$E2E_DB_DSN" -X -qAt -v ON_ERROR_STOP=1 >"$EVIDENCE_DIR/ca-state.txt" <<'SQL'
BEGIN READ ONLY;
SELECT (SELECT count(*) FROM conditional_access_policies
        WHERE name = 'Block legacy authentication' AND deleted_at IS NULL AND state = 'on'),
       (SELECT count(*) FROM terms_of_use_acceptance a
        JOIN users u ON u.id = a.user_id AND u.email = 'terms@test.local'
        JOIN terms_of_use t ON t.id = a.tou_id AND t.version = a.version
        WHERE t.name = 'E2E Acceptable Use' AND t.lang = 'en' AND t.version = 1),
       (SELECT count(*) FROM feature_toggles WHERE enabled IS FALSE
        AND key IN ('feature.conditional_access','feature.user_risk','feature.device_lockdown'));
COMMIT;
SQL
test "$(cat "$EVIDENCE_DIR/ca-state.txt")" = '1|1|3'
```

## Gotchas

- Quickstart runs under `chromium` even though it signs in as admin. It needs the stack's `mailctl` binary, replaces policies and can change IDs. Keep the seeded break-glass admin and use only the disposable stack. An empty sign-in log or a visible `lookup-btn` alone cannot establish an evaluated trace.
- `E2E_DEVICE_LOCKDOWN=1` alone omits the banner and risk setup. The device fixture revokes its desktop during teardown. The approval queue defaults to waiting devices. MAM creates separate registry and compliance fixtures that persist until stack cleanup.
- Use `/settings/storage` for terms because inbox reconnects can reset scroll progress. The risk test restores the high score before login and stops at the prompt. The plain HTTP certificate test covers only `status: none`.
- The admin previews use `Sample scenario` and `Chain status` with local data. The MDM route passes a null device and shows `Device compliance information is unavailable.` Record these and manual console checks separately from live enforcement.
- Keep the mocked Why and simulation checks at 390×844 and 320×700 and MAM selection at 390×844 touch and 320×720 keyboard. These verify UI behavior only. On WSL2 unset both display variables to avoid Chromium actionability stalls. Retain failure screenshots and traces, and treat missing or skipped journeys as failures.

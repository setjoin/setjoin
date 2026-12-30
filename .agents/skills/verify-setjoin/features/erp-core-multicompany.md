# Multi-company ERP on one database

Lets a member work in one company at a time and see how their modules and records change with their company role.

## Sub-features

- `erp-shell` previews modules for the active company and withdraws them when access expires.
- `erp-accounting` previews vouchers and starts closing an open fiscal period.
- `erp-banking` previews statement reconciliation and creates a bank journal.
- `erp-sales` previews quotes, invoices and credits and requests sales order confirmation.
- `erp-purchasing` previews three-way matching and lets an independent reviewer approve a draft order.
- `erp-inventory` checks routing, lots and counts and posts a stock move.
- `erp-manufacturing` previews consumption and adds a component to a bill of materials.
- `erp-hr-expenses` previews leave, expenses and timesheets and prepares payroll.
- `erp-compliance-cn` previews e-invoices and seal records and activates a jurisdiction pack.
- `erp-operations` shows suite references and service deadlines and pauses or resumes a subscription.

## How to get to it (user POV)

- Sign in as `alice@test.local` and open `/erp/shell` directly. There is no ERP launcher in `Main navigation`. The `ERP modules` buttons change the preview in place. Use the direct URLs below for each module.
- For the live check, use two active companies in the same tenant with codes `A` and `B`. Give Alice only `accountant` in A and only `sales` in B. The page has no company picker. Start a fresh session for each company so the host binds each `CompanyTx` to the authenticated actor, tenant and company.
- Stage B HTTP defaults OFF. Live access requires an embedding with `RuntimeOptions.stage_b`, `with_erp`, an `ErpHost` and `ErpHttpRouter { erp_enabled: true }`. The tenant also needs `erp_tenant_settings.erp_enabled` and the direct user needs live membership. Each page requires its own literal `data.enabled === true`, matching company data and a `liveClient` for live calls.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable stack. Export its `E2E_SERVER` and `E2E_DB_DSN`. Keep `EVIDENCE_DIR` outside `INSTANCE_DIR`. Use English labels.

- **Login command.** From `webmail/`, run the existing authentication check. It proves Alice reaches `Main navigation`. No spec under `webmail/e2e/` drives ERP.

```bash
env -u DISPLAY -u WAYLAND_DISPLAY E2E_SERVER="${E2E_SERVER:?}" E2E_DB_DSN="${E2E_DB_DSN:?}" \
  PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/erp-login.json" \
  npx playwright test e2e/smoke.spec.ts --project=chromium --retries=0 \
  --grep 'valid credentials redirect away from login' --output="$EVIDENCE_DIR/pw-erp-login"
```

- **Check the stock gate.** After sign-in, use `page.goto('/erp/shell')`. Require the route to stay open with `getByRole('navigation', { name: 'Main navigation' })` visible and zero `getByRole('region', { name: 'ERP preview' })` matches. Independently query the read-only roles endpoint. The stock gateway must return 404 before authentication.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' \
  --data '{}' "${E2E_SERVER:?}/erp/erp_current_company_roles" >"${EVIDENCE_DIR:?}/erp-off.status" &&
  test "$(cat "$EVIDENCE_DIR/erp-off.status")" = 404
```

- **Compare admitted sessions.** Scope buttons to `getByRole('navigation', { name: 'ERP modules' })`. In A expect only `Accounting` and `Financial reports`. Click `getByRole('button', { name: 'Accounting' })` and check the heading in the preview status. In B expect only `CRM` and `Sales`. Check that `X-Tenant-Id` stays fixed and `X-Company-Id` matches each session on company entry.
- **Check consolidation.** With a separate reader holding `group_consolidation_readonly` in every active company, click `Consolidation`. Require `Read-only group financial statements.` in the preview status and no editable fields.
- **Create in A.** On `/erp/banking`, start with journal code `BK` unused in both companies. Fill `getByRole('textbox', { name: 'Journal code' })` with `BK` and `getByRole('textbox', { name: 'Journal name' })` with `Operating`. Click `getByRole('button', { name: 'Create bank journal' })`. Save the `Bank journal created` status and returned ID in a screenshot under `$EVIDENCE_DIR`.
- **Verify persistence.** From the disposable fixture connection with visibility into both companies, require exactly two rows. A must show the displayed ID, `Operating` and `bank`. B must have empty journal columns. Missing company rows fail the check.

```bash
PGOPTIONS='-c default_transaction_read_only=on' psql -X -v ON_ERROR_STOP=1 --csv "${E2E_DB_DSN:?}" \
  >"${EVIDENCE_DIR:?}/erp-journals.csv" <<'SQL'
SELECT c.code, m.role_key, j.journal_id, j.name, j.journal_kind
FROM users u
JOIN erp_company_memberships m ON m.user_id = u.id AND m.tenant_id = u.domain_id
JOIN erp_companies c ON c.tenant_id = m.tenant_id AND c.company_id = m.company_id
JOIN erp_tenant_settings s ON s.tenant_id = m.tenant_id
LEFT JOIN erp_journals j ON j.tenant_id = c.tenant_id AND j.company_id = c.company_id AND j.code = 'BK'
WHERE u.email = 'alice@test.local' AND u.enabled AND m.revoked_at IS NULL
  AND c.is_active AND s.erp_enabled AND c.code IN ('A', 'B')
ORDER BY c.code, m.role_key;
SQL
```

For each live action, save screenshots under `$EVIDENCE_DIR` by feature ID and confirm the company record independently before crediting a write.

- **Accounting.** In A on `/erp/accounting`, click `getByRole('button', { name: 'Start closing', exact: true })` on an open period. Expect `Closing started.`
- **Sales.** In B on `/erp/sales`, click `Request confirmation` in the `Sales order confirmation` region for a draft order covering its costs. Expect `Confirmation requested.`
- **Purchasing.** On `/erp/purchasing`, use an `approver` different from the creator. Click `Approve` and expect `Approved`.
- **Inventory.** On `/erp/inventory`, use `inventory` with a host-supplied `liveMove`. Click `Post stock move` and expect `Move posted.` with an ID.
- **Manufacturing.** On `/erp/manufacturing`, use `inventory`. Enter distinct active products in `Parent product ID` and `Component product ID`, then `1000` in `Quantity in thousandths`. Click `Save component` and expect `Component saved. The preview is unchanged.`
- **Payroll.** On `/erp/hr-expenses`, use `hr` and click `Prepare payroll run` in the `Payroll` region. Expect `Payroll run prepared` with an ID.
- **Compliance.** On `/erp/compliance-cn`, use `company_admin`. Verify `getByRole('radio', { name: 'China (CN)' })` is checked, fill `Pack version` with `1` and click `Activate pack (CN)`. Expect `Pack activated.`
- **Operations.** On `/erp/operations`, use `sales` with an active subscription free of dunning holds. Click `Pause subscription`, expect `Subscription updated.`, refresh the host snapshot and use `Resume subscription`.
- **Revoke access.** With B's sales preview open in `/erp/shell`, have the host revoke the grant and abort the session signal. Require `locator('[role="status"][data-state="stale"]')` and removal of the company name, selection and module navigation.

## Gotchas

- `webmail/e2e/fixtures/seed.sql` supplies users but no ERP grants or business records. The stock executable leaves all 44 reducers closed. Web clients validate `/api/` paths, while Stage B accepts exact root POSTs such as `/erp/erp_company_tx_enter` and rejects the `/api/erp/` alias. Report live journeys as blocked without compatible host wiring. Headers and query parameters cannot enable ERP.
- A preview, a stubbed `liveClientWiring.test.ts` response or a fixture query alone cannot prove isolation. Check the company boundary against `sql/tests/erp_m0_company_tx_rls.pg` and `server/crates/pg/tests/erp_v030_pg_e2e.rs`. The Rust database lane needs disposable owner and app connections with `REQUIRE_DB=1` to fail on missing setup.
- From the repository root, `python3 scripts/qualify/erp_cn_pack_verify.py --input "$EVIDENCE_DIR/erp-cn.json" >"$EVIDENCE_DIR/erp-cn-result.json"` requires a separate UTF-8 capture of the enhanced CN pack, CAS accounts, red-storno previews at 13%, 9%, 6% and 0%, and reserved slots. It runs offline. Neither `--self-test` nor pack activation proves voucher posting or a tax service connection.
- Use the default Chromium desktop viewport. On WSL2 unset `DISPLAY` and `WAYLAND_DISPLAY` for headless runs to avoid stalled actionability checks.

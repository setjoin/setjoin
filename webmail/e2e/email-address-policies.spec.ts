import { test, expect, type Request } from './fixtures/test';
import { loginAsAdmin } from './helpers';

// Email Address Policies admin console (Task 12).
// Mirrors the admin auth/setup of the other admin e2e specs. Requires the full
// running stack (gateway + DB); intended to run in CI. Kept well-formed and
// consistent with smoke.spec.ts / a11y.spec.ts.

const ROUTE = '/admin/email-address-policies';
// Unique name per run so re-runs don't collide on a leftover row.
const POLICY_NAME = `E2E Policy ${Date.now()}`;

test.describe('Email Address Policies console @admin', () => {
  let createdPolicyId: number | undefined;
  test.afterEach(async ({ request }) => {
    if (createdPolicyId === undefined) return;
    const removed = await request.delete(`/api/admin/email-address-policies/${createdPolicyId}`);
    expect(removed.status()).toBe(204);
    createdPolicyId = undefined;
  });

  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
    // The form computes the next free priority from the loaded list.
    const list = page.waitForResponse((r) =>
      new URL(r.url()).pathname === '/api/admin/email-address-policies-list' && r.request().method() === 'GET',
    );
    await page.goto(ROUTE);
    expect((await list).status()).toBe(200);
    // Page heading from i18n key admin.eap.title.
    await expect(page.getByRole('heading', { name: /email address polic/i })).toBeVisible({ timeout: 15000 });
  });

  test('create, preview, apply, and delete a policy', async ({ page }) => {
    // ── Create ──
    await page.getByRole('button', { name: /new policy/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible({ timeout: 10000 });

    // Target the two text fields by their unique placeholders — the "Name" and
    // "Primary Template" labels each collide with a section <h3> of the same text,
    // and the template must use a REAL variable ({user_name}/{domain}; {local}
    // is not in the allowed set, so it fails server validation).
    await dialog.getByPlaceholder('Engineering staff').fill(POLICY_NAME);
    await dialog.getByPlaceholder('{first_initial}{surname}@{domain}').fill('{user_name}@{domain}');

    // A condition: tick the "personal" mailbox-type checkbox.
    await dialog.getByText('personal', { exact: true }).click();
    await expect(dialog.getByRole('checkbox', { name: 'personal' })).toBeChecked();

    const create = page.waitForResponse((r) =>
      new URL(r.url()).pathname === '/api/admin/email-address-policies' && r.request().method() === 'POST',
    );
    await dialog.getByRole('button', { name: /^save$/i }).click();
    const created = await create;
    expect(created.status()).toBe(201);
    const policy = await created.json() as { id: number };
    expect(policy.id).toBeGreaterThan(0);
    createdPolicyId = policy.id;
    expect(policy).toMatchObject({ name: POLICY_NAME, condMailboxType: ['personal'] });
    await expect(dialog).toBeHidden({ timeout: 10000 });

    // Match only the name cell. The action buttons also announce the policy name.
    await expect(page.getByRole('cell', { name: POLICY_NAME, exact: true })).toBeVisible({ timeout: 10000 });

    // ── Open it and trigger Preview ──
    const row = page.getByRole('row', { name: new RegExp(POLICY_NAME.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')) });
    await row.getByRole('button', { name: `Edit ${POLICY_NAME}`, exact: true }).click();
    const editDialog = page.getByRole('dialog', { name: 'Edit Policy', exact: true });
    await expect(editDialog).toBeVisible({ timeout: 10000 });
    // Preview section is present (sample-user search) once editing a saved policy.
    const sample = editDialog.getByPlaceholder(/sample user/i);
    await expect(sample).toBeVisible({ timeout: 5000 });
    await sample.fill('admin@test.local');
    const preview = page.waitForResponse((r) =>
      new URL(r.url()).pathname === `/api/admin/email-address-policies/${policy.id}/preview` &&
      r.request().method() === 'POST',
    );
    await editDialog.getByRole('button', { name: /^Admin Test admin@test\.local$/i }).click();
    const previewed = await preview;
    expect(previewed.status()).toBe(200);
    expect(await previewed.json()).toMatchObject({ primary: 'admin@test.local', collided: false });
    await expect(editDialog.getByText('admin@test.local', { exact: true })).toBeVisible();

    // ── Review, cancel, then confirm exactly one apply job ──
    // The eapjobs worker ticks every 3s (slower on a cold stack), so a fixed-
    // timeout text assertion races it. Instead: capture the enqueue ACK's jobId,
    // poll the SAME status endpoint the page's own 1.5s poll uses until the job
    // settles, THEN assert the deterministic done-state banner.
    const applyPath = '/api/admin/email-address-policies/apply';
    const isApply = (request: Request) =>
      new URL(request.url()).pathname === applyPath && request.method() === 'POST';
    let applyPostCount = 0;
    page.on('request', (request) => {
      if (isApply(request)) applyPostCount++;
    });
    const review = page.getByRole('dialog', { name: 'Apply email address policy', exact: true });
    const start = editDialog.getByRole('button', { name: 'Apply Now', exact: true });
    const applyPrompt = `Apply the saved version of ${POLICY_NAME} to matching mailboxes?`;
    await start.click();
    await expect(review).toContainText(applyPrompt);
    await expect(review).toContainText('Affected users:');
    await review.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(review).toBeHidden();
    await expect(editDialog).toBeVisible();
    expect(applyPostCount).toBe(0);

    await start.click();
    await expect(review).toContainText(applyPrompt);
    const confirmApply = review.getByRole('button', { name: 'Confirm apply', exact: true });
    await expect(confirmApply).toBeEnabled();
    expect(applyPostCount).toBe(0);
    const applyAck = page.waitForResponse((r) => isApply(r.request()), { timeout: 10000 });
    await confirmApply.click();
    const enqueued = await applyAck;
    expect(enqueued.status()).toBe(202);
    expect(enqueued.request().postDataJSON()).toEqual({ policyId: policy.id });
    const { jobId } = (await enqueued.json()) as { jobId: number };
    expect(jobId).toBeGreaterThan(0);
    await expect(review).toBeHidden();
    await editDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(editDialog).toBeHidden({ timeout: 10000 });
    await expect
      .poll(
        async () => {
          const res = await page.request.get(`/api/admin/email-address-policies/apply/${jobId}`);
          if (!res.ok()) return `http-${res.status()}`;
          const s = (await res.json()) as { status: string; error: string | null };
          if (s.status === 'error' || s.status === 'failed') {
            throw new Error(`eap apply job ${jobId} failed: ${s.error}`);
          }
          return s.status;
        },
        { timeout: 30000, message: 'eap apply job did not complete' },
      )
      .toMatch(/^(done|completed)$/);
    // The page's own poll flips the banner to the done state within ~1.5s.
    await expect(page.getByRole('status').filter({ hasText: /applied to \d+ mailbox/i })).toBeVisible({ timeout: 10000 });
    expect(applyPostCount).toBe(1);

    // ── Delete ──
    await row.getByRole('button', { name: `Delete ${POLICY_NAME}`, exact: true }).click();
    const delDialog = page.getByRole('dialog');
    await expect(delDialog).toBeVisible({ timeout: 5000 });
    await expect(delDialog).toContainText(POLICY_NAME);
    const deleted = page.waitForResponse((r) =>
      new URL(r.url()).pathname === `/api/admin/email-address-policies/${policy.id}` &&
      r.request().method() === 'DELETE',
    );
    await delDialog.getByRole('button', { name: /^delete$/i }).click();
    expect((await deleted).status()).toBe(204);
    createdPolicyId = undefined;
    // Assert the row leaves the TABLE — the name also appears in the confirm
    // dialog's body, so an unscoped getByText matches 2 elements (strict-mode).
    await expect(page.getByRole('table').getByText(POLICY_NAME)).toBeHidden({ timeout: 10000 });
  });

  test('editor renders as a full-height sheet on a narrow viewport', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 720 });
    await page.getByRole('button', { name: /new policy/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible({ timeout: 10000 });
    // Under 640px the sheet spans (near) the full viewport width.
    const box = await dialog.boundingBox();
    expect(box).not.toBeNull();
    if (box) {
      expect(box.width).toBeGreaterThan(340);
    }
  });

  test('console exposes accessible controls', async ({ page }) => {
    // Primary actions are real buttons with accessible names.
    await expect(page.getByRole('button', { name: /new policy/i }).first()).toBeVisible();
    await expect(page.getByRole('button', { name: /apply now/i }).first()).toBeVisible();
    // The editor dialog is a labelled modal.
    await page.getByRole('button', { name: /new policy/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible({ timeout: 10000 });
    await expect(dialog).toHaveAttribute('aria-modal', 'true');
  });
});

import { randomUUID } from 'node:crypto';
import { test, expect, type Page } from './fixtures/test';
import { loginAsAdmin } from './helpers';

const route = '/admin/approvals';
const policies = '/api/admin/approval-policies';

function ack(page: Page, method: string, target: string) {
  return page.waitForResponse(r => {
    const { pathname, search } = new URL(r.url());
    return pathname + search === target && r.request().method() === method;
  });
}

async function selectConsumer(page: Page, name: string, consumer: string) {
  const loaded = ack(page, 'GET', `${policies}?consumer_type=${consumer}`);
  await page.getByRole('tab', { name, exact: true }).click();
  const reply = await loaded;
  expect(reply.status()).toBe(200);
  await expect(page.getByRole('button', { name: 'Add policy' }).first()).toBeEnabled();
  return reply.json();
}

test.describe('Approval policies console @admin', () => {
  let createdId = 0;

  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
    const loaded = ack(page, 'GET', `${policies}?consumer_type=rbac.jit_activation`);
    await page.goto(route);
    await expect(page.getByRole('heading', { name: 'Approval policies' })).toBeVisible();
    expect((await loaded).status()).toBe(200);
  });

  test.afterEach(async ({ request }) => {
    if (createdId) {
      const reply = await request.delete(`${policies}/${createdId}`);
      expect(reply.status()).toBe(204);
      createdId = 0;
    }
  });

  test('create, edit, and delete a policy', async ({ page }) => {
    const name = `E2E guest ${randomUUID()}`;
    const changes = {
      name, enabled: false, requiresApproval: true,
      approverSpec: { kind: 'default_admin' }, conditions: { invited_domain: 'outside.test' },
    };
    await selectConsumer(page, 'Guest invitation', 'guest.invite');
    await page.getByRole('button', { name: 'Add policy' }).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('textbox', { name: 'Name' }).fill(name);
    // Leave the test policy disabled throughout the journey.
    const enabled = dialog.getByRole('switch', { name: 'Enabled' });
    await enabled.press('Space');
    await expect(enabled).not.toBeChecked();
    await dialog.getByRole('textbox', { name: 'Conditions (JSON)' }).fill(JSON.stringify(changes.conditions));
    const create = ack(page, 'POST', policies);
    await dialog.getByRole('button', { name: 'Save' }).click();
    const created = await create;
    expect(created.status()).toBe(201);
    createdId = (await created.json()).id;
    expect(createdId).toBeGreaterThan(0);
    expect(await created.headerValue('x-operation-id')).toBeNull();
    expect(created.request().postDataJSON()).toEqual({ consumerType: 'guest.invite', ...changes });
    await expect(dialog).toBeHidden();

    const target = `${policies}/${createdId}`;
    await page
      .getByRole('row')
      .filter({ hasText: name })
      .getByRole('button', { name: `Edit — ${name}` })
      .click();
    await expect(dialog).toHaveAccessibleName('Edit policy');
    await expect(enabled).not.toBeChecked();
    const revised = `${name} revised`;
    await dialog.getByRole('textbox', { name: 'Name' }).fill(revised);
    const update = ack(page, 'PUT', target);
    await dialog.getByRole('button', { name: 'Save' }).click();
    const updated = await update;
    expect(updated.status()).toBe(204);
    expect(updated.request().postDataJSON()).toEqual({ ...changes, name: revised });
    expect(await updated.headerValue('x-operation-id')).toBeNull();
    await expect(dialog).toBeHidden();
    const table = page.getByRole('region', { name: 'Approval policies' });
    await expect(table).toHaveAttribute('tabindex', '0');
    const row = table.getByRole('row').filter({ hasText: revised });
    await expect(row).toBeVisible();
    await page.reload();
    const saved = await selectConsumer(page, 'Guest invitation', 'guest.invite');
    expect(saved).toContainEqual(expect.objectContaining({ ...changes, id: createdId, name: revised }));

    await row.getByRole('button', { name: `Delete — ${revised}` }).click();
    const confirm = page.getByRole('dialog', { name: 'Confirm delete' });
    const remove = ack(page, 'DELETE', target);
    await confirm.getByRole('button', { name: 'Delete' }).click();
    const removed = await remove;
    expect(removed.status()).toBe(204);
    const deletedId = createdId;
    createdId = 0;
    expect(removed.request().postDataBuffer()).toBeNull();
    expect(await removed.headerValue('x-operation-id')).toBeNull();
    await expect(confirm).toBeHidden();
    await expect(row).toHaveCount(0);
    await page.reload();
    const remaining = await selectConsumer(page, 'Guest invitation', 'guest.invite');
    expect(remaining).not.toContainEqual(expect.objectContaining({ id: deletedId }));
    await expect(row).toHaveCount(0);
  });

  test('navigates all consumer tabs and the audit log', async ({ page }) => {
    await expect(page.getByRole('tab')).toHaveCount(7);
    for (const [tab, consumer] of [
      ['External send', 'mail.external_send'],
      ['Group moderation', 'mail.group_moderation'],
      ['Guest invitation', 'guest.invite'],
      ['Drive sharing', 'drive.share'],
      ['Drive export', 'drive.export'],
      ['RBAC / JIT', 'rbac.jit_activation'],
    ]) {
      await selectConsumer(page, tab, consumer);
    }
    const audit = ack(page, 'GET', '/api/admin/approval-requests/audit?limit=50&offset=0');
    await page.getByRole('tab', { name: 'Audit log' }).click();
    expect((await audit).status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'All approval requests' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Add policy' })).toHaveCount(0);
  });

  test('console exposes accessible controls', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByRole('button', { name: 'Add policy' }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog).toHaveAttribute('aria-modal', 'true');
    await expect(dialog.getByRole('textbox', { name: 'Conditions (JSON)' })).toBeVisible();
    await expect(dialog.getByRole('radio', { name: /skip/i })).toHaveCount(0);
    await dialog.getByRole('radio', { name: 'Manager' }).check();
    await dialog.getByRole('combobox', { name: 'If manager not found' }).selectOption('named');
    await expect(dialog.getByRole('spinbutton', { name: 'User ID' })).toBeVisible();
    const fits = await dialog.evaluate(node => {
      const outer = node.getBoundingClientRect();
      return [...node.querySelectorAll('form, input, textarea, select, button')].every(control => {
        const bounds = control.getBoundingClientRect();
        return bounds.left >= outer.left && bounds.right <= outer.right;
      });
    });
    expect(fits, 'Policy controls fit inside the dialog without horizontal scrolling').toBe(true);
  });
});

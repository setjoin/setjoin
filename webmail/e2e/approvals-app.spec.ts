import { randomUUID } from 'node:crypto';
import { test, expect, type Page } from './fixtures/test';
import { loginAsAdmin, psql } from './helpers';
import { holdPost, moderationState } from './fixtures/approvals';

function decision(page: Page, id: string) {
  return page.waitForResponse(r =>
    new URL(r.url()).pathname === `/api/me/approvals/${id}/decide` && r.request().method() === 'POST',
  );
}

test.describe('Approvals app — decide @admin', () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
  });

  test('pending requests for me are listed with their consumer label', async ({ page }) => {
    const post = holdPost();
    await page.goto('/approvals');
    const row = page.getByRole('listbox').getByRole('option').filter({ hasText: post.subject });
    await expect(row).toBeVisible();
    await expect(row).toContainText('Group Mail');
    await row.click();
    await expect(page.getByRole('button', { name: `Approve: ${post.subject}` })).toBeEnabled();
    const deny = page.getByRole('button', { name: `Deny: ${post.subject}` });
    await expect(deny).toBeDisabled();
    await page.locator('#ad-comment-input').fill('Reject this post.');
    const ack = decision(page, post.id);
    await deny.click();
    const reply = await ack;
    expect(reply.status()).toBe(200);
    expect(await reply.json()).toEqual({ status: 'denied' });
    expect(await reply.headerValue('x-operation-id')).toBeNull();
    await expect(row).toHaveCount(0);
    expect(moderationState(post)).toEqual({ status: 'denied', revision: 2, held: 0, delivered: 0 });
  });

  test('approving a group-moderation request marks it applied', async ({ page }) => {
    const post = holdPost();
    await page.goto('/approvals');
    const row = page.getByRole('option').filter({ hasText: post.subject });
    await row.click();
    expect(moderationState(post)).toEqual({ status: 'pending', revision: 1, held: 1, delivered: 0 });
    const ack = decision(page, post.id);
    await page.getByRole('button', { name: `Approve: ${post.subject}` }).click();
    const reply = await ack;
    expect(reply.status()).toBe(200);
    expect(reply.request().postDataJSON()).toEqual({ decision: 'approve', comment: '' });
    expect(await reply.json()).toEqual({ status: 'applied' });
    await expect(row).toHaveCount(0);
    expect(moderationState(post)).toEqual({ status: 'applied', revision: 2, held: 0, delivered: 1 });
  });

  test('denying requires a comment, then denies', async ({ page }) => {
    const subject = `E2E JIT ${randomUUID()}`;
    const id = psql(`
      WITH settings AS MATERIALIZED (
        SELECT set_config('app.audit_hmac_key', 'e2e-audit-hmac-key-32-bytes-fixed', true)
      )
      SELECT approval_request_create('rbac.jit_activation', requester.id, '${subject}',
        '{}'::jsonb, NULL, 'user', reviewer.id, 60)
      FROM users requester CROSS JOIN users reviewer CROSS JOIN settings
      WHERE requester.email = 'alice@test.local' AND reviewer.email = 'admin@test.local'`);
    expect(id).toMatch(/^[1-9]\d*$/);
    await page.goto('/approvals');
    const row = page.getByRole('option').filter({ hasText: subject });
    await row.click();
    const deny = page.getByRole('button', { name: `Deny: ${subject}` });
    await expect(deny).toBeDisabled();
    const comment = 'Not this time (e2e).';
    await page.locator('#ad-comment-input').fill(comment);
    await expect(deny).toBeEnabled();
    const ack = decision(page, id);
    await deny.click();
    const reply = await ack;
    expect(reply.status()).toBe(200);
    expect(reply.request().postDataJSON()).toEqual({ decision: 'deny', comment });
    expect(await reply.headerValue('x-operation-id')).toBeNull();
    expect(await reply.json()).toEqual({ status: 'denied' });
    await expect(row).toHaveCount(0);
    expect(psql(`SELECT r.status, r.revision, r.decision_comment
      FROM approval_requests r JOIN users u ON u.id = r.decided_by_user_id
      WHERE r.id = ${id} AND r.approver_ref = u.id AND u.email = 'admin@test.local'`))
      .toBe(`denied|2|${comment}`);
  });

  test('queue and decision controls are accessible', async ({ page }) => {
    const post = holdPost();
    await page.goto('/approvals');
    const queue = page.getByRole('listbox');
    await expect(queue).toBeVisible();
    await queue.getByRole('option').filter({ hasText: post.subject }).click();
    await expect(page.getByRole('button', { name: `Approve: ${post.subject}` })).toBeVisible();
    const deny = page.getByRole('button', { name: `Deny: ${post.subject}` });
    await expect(deny).toBeVisible();
    await page.locator('#ad-comment-input').fill('End accessibility check.');
    const ack = decision(page, post.id);
    await deny.focus();
    await page.keyboard.press('Enter');
    const reply = await ack;
    expect(reply.status()).toBe(200);
    expect(await reply.json()).toEqual({ status: 'denied' });
    expect(moderationState(post)).toEqual({ status: 'denied', revision: 2, held: 0, delivered: 0 });
  });
});

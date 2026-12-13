import { createHmac, hkdfSync } from 'node:crypto';
import { test, expect } from './fixtures/test';
import { holdPost, moderationState } from './fixtures/approvals';

// Reproduce the v1 wire vector with the disposable stack's synthetic root.
// The live worker's delivered-link round trip belongs to the Rust mail suite.
function emailPath(post: ReturnType<typeof holdPost>): string {
  const signingKey = hkdfSync('sha256', Buffer.alloc(32, 0x42),
    'setjoin/approval-email/v1', 'setjoin/approval-email/signing/hmac-sha256', 32);
  const padded = (b: Buffer) => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
  const claims = `{"v":1,"p":"approval-email","r":${post.id},"a":${post.approver},"d":"approve","e":${post.expiresAt},"consumer":"mail.group_moderation","revision":${post.revision}}`;
  const payload = padded(Buffer.from(claims));
  const signature = createHmac('sha256', Buffer.from(signingKey)).update(payload).digest();
  return `/approvals/email/${payload}.${padded(signature)}`;
}

// Exercise the unauthenticated form. Its action contains a signed capability,
// so keep this page's network and DOM out of retained Playwright traces.
test.use({ storageState: { cookies: [], origins: [] }, trace: 'off' });

test.describe('Approve-by-email confirmation page @admin', () => {
  test('a valid token renders the page and approves the request', async ({ page }) => {
    const post = holdPost();
    const path = emailPath(post);
    const preview = await page.goto(path).catch(() => {
      throw new Error('Could not open the approval confirmation page.');
    });
    expect(preview?.status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'Approval Request' })).toBeVisible();
    await expect(page.getByText(post.subject, { exact: true })).toBeVisible();
    expect(moderationState(post)).toEqual({ status: 'pending', revision: 1, held: 1, delivered: 0 });

    const ack = page.waitForResponse(r =>
      new URL(r.url()).pathname === path && r.request().method() === 'POST',
    );
    await page.getByRole('button', { name: 'Approve this request' }).click();
    const reply = await ack;
    expect(reply.status()).toBe(200);
    expect(reply.request().postDataBuffer()?.length ?? 0).toBe(0);
    await expect(page.getByRole('heading', { name: 'Decision recorded' })).toBeVisible();
    await expect(page.getByRole('main')).toContainText('You have approved this request.');
    expect(moderationState(post)).toEqual({ status: 'applied', revision: 2, held: 0, delivered: 1 });

    const replay = await page.evaluate(async () => {
      const response = await fetch(location.href, { method: 'POST' });
      const html = new DOMParser().parseFromString(await response.text(), 'text/html');
      return { status: response.status, heading: html.querySelector('h1')?.textContent, forms: html.forms.length };
    });
    expect(replay).toEqual({ status: 200, heading: 'This approval is no longer active', forms: 0 });
    expect(moderationState(post)).toEqual({ status: 'applied', revision: 2, held: 0, delivered: 1 });
  });

  test('an invalid token shows the error page', async ({ page, allowExpectedErrors }) => {
    allowExpectedErrors({
      reason: 'The invalid approval link must return the bad-request page.',
      http: { method: 'GET', status: 400, url: /\/approvals\/email\/not-a-valid-token\.deadbeef$/ },
    });
    const response = await page.goto('/approvals/email/not-a-valid-token.deadbeef');
    expect(response?.status()).toBe(400);
    await expect(page.getByRole('heading', { name: 'Invalid or expired link' })).toBeVisible();
    await expect(page.getByRole('button')).toHaveCount(0);
  });
});

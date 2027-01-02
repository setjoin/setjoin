import { test, expect, attachErrorGuardToPage, type APIRequestContext, type Page } from './fixtures/test';
import { createErrorGuard } from './fixtures/error-guard';
import { requireDisposableStack } from './fixtures/live-policies';
import { TEST_USERS } from './fixtures/test-data';
import { loginAs, loginAsAdmin } from './helpers';
import type { WelcomeEmailConfig } from '../src/lib/admin/client';

/**
 * Admin provisioning journey (W3): create a domain → create a user in it →
 * that user can log in and reach /apps. This is the REFERENCE implementation
 * of the e2e contract documented in e2e/AGENTS.md (tag routing, network-ack,
 * dedicated fixtures, strict product API cleanup).
 *
 * Includes the sad path that motivated the in-dialog error fix: a server-side
 * create rejection (password policy) must render INSIDE the dialog with
 * role="alert" — it used to land in a page banner BEHIND the modal overlay,
 * leaving the admin staring at a dead Create button.
 */

const ts = Date.now();
const DOMAIN = `e2e-admin-${ts}.test`;
const USER_EMAIL = `probe@${DOMAIN}`;
const USER_PASSWORD = 'Zx9#Quorum2026'; // policy: 4 char classes, no email-substring overlap

const welcomePath = '/api/admin/system/welcome-email';

async function readWelcome(request: APIRequestContext): Promise<WelcomeEmailConfig> {
  const response = await request.get(welcomePath, { maxRedirects: 0 });
  expect(response.status()).toBe(200);
  return response.json();
}

async function setWelcome(request: APIRequestContext, config: WelcomeEmailConfig) {
  const response = await request.put(welcomePath, {
    data: config,
    headers: { 'X-Audit-Reason': 'Isolated admin provisioning journey' },
    maxRedirects: 0,
  });
  expect(response.status()).toBe(204);
  expect(await readWelcome(request)).toEqual(config);
}

// Capture the create ACKs for strict product API teardown.
let createdUserId = 0;
let createdDomainId = 0;

test.describe('Admin provisioning journey @admin', () => {
  let welcomeToRestore: WelcomeEmailConfig | undefined;

  // Delivery is asynchronous and the default retention policy protects new mail.
  // Keep this disposable mailbox empty through deletion, leaving retention intact.
  test.beforeEach(async ({ request, baseURL }, testInfo) => {
    if (!baseURL) throw new Error('Missing provisioning gateway');
    requireDisposableStack(baseURL, testInfo.config.workers);
    const config = await readWelcome(request);
    expect(typeof config.enabled).toBe('boolean');
    if (config.enabled) {
      welcomeToRestore = config;
      await setWelcome(request, { ...config, enabled: false });
    }
  });

  test.afterEach(async ({ request }) => {
    if (createdUserId) {
      const res = await request.delete(`/api/admin/users/${createdUserId}`, { maxRedirects: 0 });
      expect(res.status(), 'admin user delete must succeed').toBe(204);
      const deleted = await request.get(`/api/admin/users/${createdUserId}`, { maxRedirects: 0 });
      expect(deleted.status(), 'deleted user must be absent').toBe(404);
    }
    if (createdDomainId) {
      const res = await request.delete(`/api/admin/domains/${createdDomainId}`, { maxRedirects: 0 });
      expect(res.status(), 'admin domain delete must succeed').toBe(204);
    }
    createdUserId = 0;
    createdDomainId = 0;
  });

  // Playwright runs this hook even if setup or the deletion assertions fail.
  test.afterEach(async ({ request }) => {
    if (welcomeToRestore) {
      await setWelcome(request, welcomeToRestore);
      welcomeToRestore = undefined;
    }
  });

  test('create domain → create user (sad path in-dialog) → new user reaches /apps', async ({ page, browser, baseURL, ignoreHTTPSErrors, allowExpectedErrors }) => {
    await loginAsAdmin(page);

    // ── Domain ──
    await page.goto('/admin/domains');
    await page.getByRole('button', { name: 'Add domain' }).click();
    await page.getByLabel('Domain name').fill(DOMAIN);
    const domainAck = page.waitForResponse(
      (r) => r.url().includes('/api/admin/domains') && r.request().method() === 'POST',
      { timeout: 10000 },
    );
    await page.getByRole('dialog').getByRole('button', { name: /^(save|add|create)/i }).click();
    const domain = await domainAck;
    expect(domain.status()).toBe(201);
    createdDomainId = ((await domain.json()) as { id: number }).id;
    expect(createdDomainId).toBeGreaterThan(0);
    await expect(page.getByRole('cell', { name: DOMAIN, exact: true })).toBeVisible({ timeout: 10000 });

    // ── User: sad path first — a policy-rejected password must surface IN the
    // dialog (role=alert), not behind it. ──
    await page.goto('/admin/users');
    await page.getByRole('button', { name: 'Add user' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Email').fill(USER_EMAIL);
    await dialog.getByLabel('Password').fill('weakpassword1'); // ≥8 chars: passes client, fails server policy
    allowExpectedErrors({
      reason: 'The deliberately weak password must be rejected by the user creation endpoint.',
      http: { method: 'POST', status: 400, url: /\/api\/admin\/users$/ },
    });
    const rejected = page.waitForResponse(
      (r) => new URL(r.url()).pathname === '/api/admin/users' && r.request().method() === 'POST',
    );
    await dialog.getByRole('button', { name: 'Create', exact: true }).click();
    expect((await rejected).status()).toBe(400);
    const inDialogAlert = dialog.getByRole('alert');
    await expect(inDialogAlert).toBeVisible({ timeout: 10000 });
    await expect(inDialogAlert).toContainText(/uppercase/i);

    // ── Happy path: fix the password in the SAME dialog and create. ──
    await dialog.getByLabel('Password').fill(USER_PASSWORD);
    const userAck = page.waitForResponse(
      (r) => new URL(r.url()).pathname === '/api/admin/users' && r.request().method() === 'POST',
      { timeout: 10000 },
    );
    await dialog.getByRole('button', { name: 'Create', exact: true }).click();
    const created = await userAck;
    expect(created.status()).toBe(201);
    createdUserId = ((await created.json()) as { id: number }).id;
    expect(createdUserId).toBeGreaterThan(0);

    // ── The filter box is wired to the server-side ?q= filter (debounced
    // re-fetch), so the fresh user must be findable regardless of pagination. ──
    const filterAck = page.waitForResponse(
      (r) => r.url().includes('/api/admin/users?') && r.url().includes(encodeURIComponent(USER_EMAIL)),
      { timeout: 10000 },
    );
    await page.getByPlaceholder(/filter by name/i).fill(USER_EMAIL);
    await filterAck;
    await expect(page.getByRole('cell', { name: USER_EMAIL }).first()).toBeVisible({ timeout: 10000 });

    // Keep the live admin page on its own identity until strict API cleanup.
    // The new user must not inherit the admin's expected 400 or storage state.
    const userContext = await browser.newContext({
      baseURL, ignoreHTTPSErrors, serviceWorkers: 'block', storageState: { cookies: [], origins: [] },
    });
    const guard = createErrorGuard();
    const bind = (newPage: Page) => attachErrorGuardToPage(newPage, guard);
    const errors: unknown[] = [];
    try {
      userContext.on('page', bind);
      const userPage = await userContext.newPage();
      await loginAs(userPage, USER_EMAIL, USER_PASSWORD);
      await expect(userPage).toHaveURL(/\/apps/);

      const userSession = await userPage.request.get('/.well-known/jmap', { maxRedirects: 0 });
      expect(userSession.status()).toBe(200);
      expect((await userSession.json()).username).toBe(USER_EMAIL);
      const adminSession = await page.request.get('/.well-known/jmap', { maxRedirects: 0 });
      expect(adminSession.status()).toBe(200);
      expect((await adminSession.json()).username).toBe(TEST_USERS.admin.email);
    } catch (error) {
      errors.push(error);
    } finally {
      try {
        await userContext.close();
      } catch (error) {
        errors.push(error);
      } finally {
        userContext.off('page', bind);
      }
      try {
        guard.assertClean();
      } catch (error) {
        errors.push(error);
      }
    }
    if (errors.length === 1) throw errors[0];
    if (errors.length) throw new AggregateError(errors, 'Provisioned user check and teardown failed');
  });
});

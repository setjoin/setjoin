import { expect, test, type Page } from './fixtures/test';

async function installMocks(page: Page) {
  await page.addInitScript(() => {
    localStorage.setItem('locale', 'en');
    localStorage.setItem('sj-welcome-tour:admin@test.local', '1');
  });
  await page.routeWebSocket(/\/jmap\/ws(?:\?|$)/, () => {});
  await page.route(/^https?:\/\/[^/]+\/(auth|jmap|api)\b/, (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: '{}' }));
  await page.route(/\/auth\/me(?:\?|$)/, (route) => route.fulfill({
    status: 200, contentType: 'application/json',
    body: JSON.stringify({
      email: 'admin@test.local', display_name: 'Admin', is_admin: true,
      has_mailbox: true, totp_enabled: true, delegates: [], impersonating: false,
    }),
  }));
  const session = {
    apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload',
    eventSourceUrl: '/events', state: 'state-1', username: 'admin@test.local',
    accounts: { admin: { name: 'admin@test.local', isPersonal: true, accountCapabilities: {} } },
    primaryAccounts: { 'urn:ietf:params:jmap:mail': 'admin' },
    capabilities: {
      'urn:setjoin:params:jmap:mail': {
        admin: { consoles: ['system'], permissions: ['system.upgrade'] },
      },
    },
  };
  await page.route(/(?:\.well-known\/jmap|\/jmap\/session)(?:\?|$)/, (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(session) }));
  await page.route(/\/api\/user\/offline\/caps(?:\?|$)/, (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: '{"allowed":false}' }));
}

test.describe('Server version @admin', () => {
  test.use({ serviceWorkers: 'block' });

  for (const [status, label, stagedVersion] of [
    ['current', 'Up to date', null],
    ['update_available', 'Update available', null],
    ['update_available', 'Update available', '2027.2.0'],
    ['stale', 'Advisory expired', null],
    ['unknown', 'Update status unknown', '2027.2.0'],
  ] as const) {
    test(`${status} with staged version ${stagedVersion}`, async ({ page }) => {
      await installMocks(page);
      const calls: string[] = [];
      page.on('request', request => {
        const path = new URL(request.url()).pathname;
        if (path.startsWith('/api/admin/system/upgrade') || path === '/api/admin/system/version'
          || (path.startsWith('/api/admin/') && request.method() !== 'GET')) {
          calls.push(`${request.method()} ${path}`);
        }
      });
      const known = status !== 'unknown';
      await page.route('**/api/admin/system/version', route => route.fulfill({ json: {
        version: '2027.1.0', stagedVersion,
        advisory: {
          status, latestVersion: known ? (status === 'current' ? '2027.1.0' : '2027.2.0') : null,
          publishedAt: known ? '2027-02-01T00:00:00Z' : null,
          expiresAt: known ? '2027-02-08T00:00:00Z' : null,
        },
      } }));
      await page.route('**/api/admin/system/config?*', route => route.fulfill({ json: [] }));
      for (const [path, width] of [['/admin/system', 1280], ['/admin/updates/server', 360]] as const) {
        await page.setViewportSize({ width, height: 800 });
        await page.goto(path);
        const panel = page.locator('[data-server-version]');
        await expect(panel).toContainText(label);
        await expect(panel.locator('dd')).toHaveText([
          '2027.1.0',
          ...(stagedVersion ? [stagedVersion] : []),
          ...(known ? [
            status === 'current' ? '2027.1.0' : '2027.2.0',
            /\S/, /\S/,
          ] : []),
        ]);
        await expect(panel.locator('time')).toHaveCount(known ? 2 : 0);
        if (known) {
          await expect(panel.locator('time').nth(0)).toHaveAttribute('datetime', '2027-02-01T00:00:00Z');
          await expect(panel.locator('time').nth(1)).toHaveAttribute('datetime', '2027-02-08T00:00:00Z');
        }
        await expect(panel.getByText('Staged', { exact: true })).toHaveCount(stagedVersion ? 1 : 0);
        await expect(panel.getByText(/setjoinctl upgrade/)).toHaveCount(stagedVersion ? 1 : 0);
        await expect(panel.getByText(/install the new package/)).toHaveCount(
          status === 'update_available' && !stagedVersion ? 1 : 0,
        );
        await expect(panel.locator('button, form, input, select, a')).toHaveCount(0);
        await expect(page.getByRole('button', { name: /upgrade|schedule|rollback|preview release/i })).toHaveCount(0);
        expect(await panel.evaluate(el => el.getBoundingClientRect().right <= innerWidth)).toBe(true);
      }
      expect(calls).toEqual(['GET /api/admin/system/version', 'GET /api/admin/system/version']);
    });
  }
});

import { expect, test, type Page } from './fixtures/test';

const mailboxA = 'shared.mailbox.seven.for.service.desk@example.test';
const mailboxB = 'shared.mailbox.eight.for.service.desk.with.long.identifier@example.test';
const displayName = 'Shared Support';
const mboxSubject = 'Synthetic delivery for mailbox eight';
const mboxBody = 'Synthetic RFC822 body for mailbox eight.';
const mailboxes = [
  { id: 7, userId: 71, userEmail: mailboxA, email: mailboxA, displayName, domainName: 'example.test', isPrimary: false, type: 'shared', quotaBytes: 5_368_709_120, usedBytes: 1_073_741_824, enabled: true, deletedPurgeDays: null, spamPurgeDays: null, litigationHold: false, createdAt: '2025-01-01T00:00:00.000Z' },
  { id: 8, userId: 71, userEmail: mailboxB, email: mailboxB, displayName, domainName: 'example.test', isPrimary: false, type: 'shared', quotaBytes: 5_368_709_120, usedBytes: 1_073_741_824, enabled: true, deletedPurgeDays: null, spamPurgeDays: null, litigationHold: false, createdAt: '2025-01-01T00:00:00.000Z' },
];
const folder = { id: 14, mailboxId: 8, name: 'Nested', role: '', path: 'Projects/Work/Nested', totalCount: 2, unreadCount: 1 };
const viewports = [{ width: 320, height: 568 }, { width: 390, height: 844 }, { width: 768, height: 1024 }, { width: 1024, height: 768 }, { width: 1440, height: 900 }, { width: 640, height: 360 }] as const;
const mboxReply = ['From MAILER-DAEMON Mon Jan 01 00:00:00 2024', `From: ${displayName} <${mailboxB}>`, 'To: Synthetic Recipient <recipient@example.test>', `Subject: ${mboxSubject}`, 'Date: Mon, 01 Jan 2024 00:00:00 +0000', '', mboxBody, ''].join('\r\n');

type Observed = { external: string[]; searches: string[]; exports: string[]; mutations: string[] };
const compactViewport = { width: 390, height: 844 } as const;
const compactProfiles = [
  { name: 'German', locale: 'de', title: 'Postfachverwaltung', importName: 'Importieren', exportName: 'Exportieren', theme: 'system', leafName: 'german.eml' },
  { name: 'Chinese', locale: 'zh', title: '邮箱管理', importName: '导入', exportName: '导出', theme: 'system', leafName: 'chinese.eml' },
  { name: 'dark', locale: 'en', title: 'Mailboxes', importName: 'Import', exportName: 'Export', theme: 'dark', leafName: 'dark.eml' },
] as const;

async function installSyntheticAdmin(page: Page, profile: { locale?: string; theme?: string } = {}): Promise<Observed> {
  const baseURL = test.info().project.use.baseURL;
  if (!baseURL) throw new Error('Missing project baseURL');
  const origin = new URL(baseURL).origin;
  await page.addInitScript((prefs) => {
    localStorage.setItem('locale', prefs.locale);
    localStorage.setItem('sj-theme', prefs.theme);
    localStorage.setItem('sj-welcome-tour:sample@example.test', '1');
  }, { locale: profile.locale ?? 'en', theme: profile.theme ?? 'system' });
  const observed: Observed = { external: [], searches: [], exports: [], mutations: [] };
  const member = { user_id: 71, email: 'sample@example.test', display_name: 'Synthetic Admin', totp_enabled: true, impersonating: false, account_type: 'member', has_mailbox: true, is_admin: true, delegates: [], permissions: ['domains.read', 'users.create', 'mail.export'] };
  const session = { isGuest: false, username: 'sample@example.test', state: 'stable', apiUrl: '/jmap', accounts: { '71': { name: 'sample@example.test', isPersonal: true, accountCapabilities: {} } }, primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' }, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: member.permissions } } }, effectiveCapabilities: { apps: { mail: true, settings: true }, features: {} } };
  await page.routeWebSocket(/\/jmap\/ws/, () => {});
  await page.route('**/*', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) { observed.external.push(url.origin); return route.abort(); }
    const path = url.pathname;
    const method = request.method();
    if ((path === '/auth/me' || path === '/api/auth/me' || path === '/api/admin/me') && method === 'GET') return route.fulfill({ json: member });
    if ((path === '/.well-known/jmap' || path === '/jmap/session') && method === 'GET') return route.fulfill({ json: session });
    if (path === '/jmap' && method === 'POST') {
      const payload = request.postDataJSON() as { methodCalls?: [string, Record<string, unknown>, string][] };
      const methodResponses = (payload.methodCalls ?? []).map(([name, , callId]) => [name, { accountId: '71', list: [], ids: [], created: [], updated: [], destroyed: [], newState: '1' }, callId]);
      return route.fulfill({ json: { methodResponses } });
    }
    if (path === '/api/user/offline/caps') return route.fulfill({ json: { allowed: false } });
    if (path === '/api/admin/mailboxes' && method === 'GET') {
      observed.searches.push(url.search);
      return route.fulfill({ json: mailboxes });
    }
    if (path === '/api/admin/mailboxes/8/folders' && method === 'GET') return route.fulfill({ json: [folder] });
    if (path === '/api/admin/mailboxes/8/import' && method === 'POST') {
      observed.mutations.push(method + ' ' + path);
      return route.fulfill({ status: 200, json: { imported: 1, failed: null } });
    }
    if (path === '/api/admin/mailboxes/8/export' && method === 'GET') {
      observed.exports.push(`${path}${url.search}`);
      return url.searchParams.get('format') === 'mbox' ? route.fulfill({ status: 200, headers: { 'content-type': 'application/mbox' }, body: mboxReply }) : route.fulfill({ status: 400, json: {} });
    }
    if (path.startsWith('/api/admin/mailboxes') || path === '/api/admin/users') { observed.mutations.push(`${method} ${path}`); return route.fulfill({ status: 405, json: {} }); }
    if (path.startsWith('/api/') || path.startsWith('/auth/') || path.startsWith('/jmap') || path.startsWith('/.well-known/')) return route.fulfill({ status: 200, json: {} });
    return route.continue();
  });
  return observed;
}

async function openMailboxes(page: Page, expectedHeading = 'Mailboxes') {
  await page.goto('/admin/mailboxes');
  await expect(page.getByRole('heading', { name: expectedHeading, exact: true })).toBeVisible();
  await expect(page.getByRole('row')).toHaveCount(3);
}

test.describe('Mailbox targeting @admin', () => {
  test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block', hasTouch: true });

  for (const viewport of viewports) {
    test(`rows stay contained at ${viewport.width}x${viewport.height}`, async ({ page }) => {
      await page.setViewportSize(viewport);
      const observed = await installSyntheticAdmin(page);
      await openMailboxes(page);
      const compact = viewport.width <= 768;
      const row8 = page.getByRole('row').nth(2);
      await row8.scrollIntoViewIfNeeded();
      if (viewport.width === 320) await page.emulateMedia({ forcedColors: 'active' });
      const emailCell = row8.getByRole('cell').filter({ hasText: mailboxB });
      await expect(emailCell).toContainText(mailboxB);
      await expect(row8.getByRole('group', { name: 'Actions for ' + mailboxB })).toBeVisible();
      await emailCell.scrollIntoViewIfNeeded();
      await expect(emailCell).toBeInViewport({ ratio: 1 });
      expect(await emailCell.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      await expect(row8.getByRole('cell', { name: 'Active', exact: true })).toBeVisible();
      await expect(row8.getByRole('cell', { name: 'Active', exact: true })).toHaveText('Active');
      for (const cell of [row8.getByRole('cell').filter({ hasText: '/' }), row8.getByRole('cell', { name: 'Active', exact: true })]) {
        await cell.scrollIntoViewIfNeeded();
        await expect(cell).toBeInViewport({ ratio: 1 });
        expect(await cell.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
      }
      if (compact) {
        if (viewport.width < 400) expect(await emailCell.evaluate((element) => { const range = document.createRange(); range.selectNodeContents(element); return range.getClientRects().length > 1; })).toBe(true);
        const buttons = [...(await row8.getByRole('button').all()), page.getByRole('button', { name: 'New mailbox', exact: true }), page.getByRole('button', { name: 'Import', exact: true }), page.getByRole('button', { name: 'Export', exact: true })];
        for (const button of buttons) { const box = await button.boundingBox(); expect(box?.width ?? 0).toBeGreaterThanOrEqual(44); expect(box?.height ?? 0).toBeGreaterThanOrEqual(44); }
      }
      expect(observed.external).toEqual([]);
      expect(observed.mutations).toEqual([]);
    });
  }

  test('searches and exports selected mailbox as mbox', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const observed = await installSyntheticAdmin(page);
    await openMailboxes(page);
    const search = page.getByPlaceholder('Search mailboxes…');
    await search.fill(displayName);
    await search.press('Enter');
    await expect.poll(() => observed.searches.some(entry => new URLSearchParams(entry).get('q') === displayName)).toBe(true);
    await expect(page.getByRole('row')).toHaveCount(3);
    await expect(page.getByRole('row').nth(2)).toContainText(mailboxB);
    const headerExport = page.getByRole('button', { name: 'Export', exact: true });
    await expect(headerExport).toHaveCount(1);
    await headerExport.tap();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    const mailboxSelect = dialog.getByRole('combobox', { name: 'Mailbox', exact: true });
    await expect(mailboxSelect.getByRole('option').filter({ hasText: mailboxB })).toHaveCount(1);
    const submit = dialog.getByRole('button', { name: /^(Export|Download)/i });
    await expect(submit).toBeDisabled();
    await mailboxSelect.selectOption('8');
    await expect(submit).toBeEnabled();
    await expect(dialog.getByText(mailboxB, { exact: true })).toBeVisible();
    await dialog.getByLabel('Format', { exact: true }).selectOption('mbox');
    const downloadPromise = page.waitForEvent('download');
    await submit.focus();
    await page.keyboard.press('Enter');
    const download = await downloadPromise;
    const stream = await download.createReadStream();
    if (!stream) throw new Error('Missing download stream');
    let content = '';
    for await (const chunk of stream) content += String(chunk);
    expect(content).toContain(`Subject: ${mboxSubject}`);
    expect(content).toContain(mboxBody);
    expect(observed.exports).toEqual(['/api/admin/mailboxes/8/export?format=mbox']);
    await expect(dialog).toBeHidden();
    expect(observed.mutations).toEqual([]);
    expect(observed.external).toEqual([]);
  });

  test('confirms the import target and clears the processed file', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    const observed = await installSyntheticAdmin(page);
    await openMailboxes(page);
    await page.getByRole('button', { name: 'Import', exact: true }).tap();
    const dialog = page.getByRole('dialog');
    const submit = dialog.getByRole('button', { name: 'Import', exact: true });
    await expect(submit).toBeDisabled();
    await dialog.getByLabel('Mailbox', { exact: true }).selectOption('8');
    await expect(dialog.getByText(mailboxB, { exact: true })).toBeVisible();
    const file = dialog.getByLabel('Import file');
    await file.setInputFiles({ name: 'single.eml', mimeType: 'message/rfc822', buffer: Buffer.from(mboxReply) });
    await expect(dialog.getByText(/single\.eml/)).toBeVisible();
    await Promise.all([
      page.waitForResponse(r => r.url().endsWith('/api/admin/mailboxes/8/import') && r.request().method() === 'POST'),
      submit.press('Enter')
    ]);
    await expect(dialog.getByText('Imported: 1')).toBeVisible();
    await expect(file).toHaveValue('');
    await expect(submit).toBeDisabled();
    expect(observed.mutations).toEqual(['POST /api/admin/mailboxes/8/import']);
    expect(observed.external).toEqual([]);
  });

  test('keeps nested delete confirmation cancellable with Escape', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    const observed = await installSyntheticAdmin(page);
    await openMailboxes(page);
    const row8 = page.getByRole('row').nth(2);
    await expect(row8).toContainText(mailboxB);
    await row8.getByRole('button', { name: 'Folders', exact: true }).tap();
    const foldersDialog = page.getByRole('dialog');
    await expect(foldersDialog).toBeVisible();
    await expect(foldersDialog.getByText('Projects/Work/Nested', { exact: true })).toBeVisible();
    const deleteNested = foldersDialog.getByRole('button', { name: /Delete.*Nested|Nested.*Delete/i });
    await expect(deleteNested).toHaveCount(1);
    await deleteNested.focus();
    await page.keyboard.press('Enter');
    const confirm = page.getByRole('dialog').filter({ has: page.getByRole('button', { name: 'Cancel', exact: true }) });
    await expect(confirm).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(confirm).toBeHidden();
    await expect(deleteNested).toBeFocused();
    expect(observed.mutations).toEqual([]);
    await foldersDialog.getByRole('button', { name: 'Close', exact: true }).last().tap();
    await expect(foldersDialog).toBeHidden();
    expect(observed.external).toEqual([]);
  });

  for (const profile of compactProfiles) {
    test(`mailbox UI in ${profile.name} at compact width`, async ({ page }) => {
      await page.setViewportSize(compactViewport);
      const observed = await installSyntheticAdmin(page, profile);
      await openMailboxes(page, profile.title);
      const row8 = page.getByRole('row').nth(2);
      await expect(row8).toContainText(mailboxB);
      const emailCell = row8.getByRole('cell').filter({ hasText: mailboxB });
      await expect(emailCell).toContainText(mailboxB);
      await expect(row8.getByRole('group')).toBeVisible();
      await emailCell.scrollIntoViewIfNeeded();
      await expect(emailCell).toBeInViewport({ ratio: 1 });
      expect(await emailCell.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
      const headerActions = page.locator('header .actions').getByRole('button');
      await expect(headerActions).toHaveCount(4);
      await page.getByRole('button', { name: profile.importName, exact: true }).tap();
      const importDialog = page.getByRole('dialog');
      await expect(importDialog).toBeVisible();
      const importTarget = importDialog.getByRole('combobox');
      await expect(importTarget).toHaveAccessibleName(/\S/);
      const importFile = importDialog.locator('input[type="file"]');
      await expect(importFile).toHaveAccessibleName(/\S/);
      const importActions = importDialog.locator('.transfer-actions').getByRole('button');
      const importSubmit = importActions.first();
      await expect(importSubmit).toBeDisabled();
      await expect(importFile).toBeDisabled();
      await importTarget.selectOption('8');
      await expect(importFile).toBeEnabled();
      await importFile.setInputFiles({ name: profile.leafName, mimeType: 'message/rfc822', buffer: Buffer.from(mboxReply) });
      await expect(importDialog).toContainText(profile.leafName);
      await expect(importSubmit).toBeEnabled();
      await importActions.last().tap();
      await expect(importDialog).toBeHidden();
      await page.getByRole('button', { name: profile.exportName, exact: true }).tap();
      const exportDialog = page.getByRole('dialog');
      await expect(exportDialog).toBeVisible();
      const exportTarget = exportDialog.getByRole('combobox').first();
      const exportFormat = exportDialog.getByRole('combobox').nth(1);
      await expect(exportTarget).toHaveAccessibleName(/\S/);
      await expect(exportFormat).toHaveAccessibleName(/\S/);
      const exportActions = exportDialog.locator('.transfer-actions').getByRole('button');
      const exportSubmit = exportActions.first();
      await expect(exportSubmit).toBeDisabled();
      await exportTarget.selectOption('8');
      await expect(exportSubmit).toBeEnabled();
      await exportActions.last().tap();
      await expect(exportDialog).toBeHidden();
      expect(observed.external).toEqual([]);
      expect(observed.mutations).toEqual([]);
    });
  }
});

import { expect, test, type Locator, type Page, type Route } from './fixtures/test';
test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block' });
const assessmentPath = '/admin/exchange-replacement';
const permissions = ['exchange.assessment.read', 'exchange.assessment.audit', 'exchange.assessment.decide'];
const titles = { en: 'Exchange replacement assessment', de: 'Exchange-Ablösebewertung', zh: 'Exchange 替代评估' } as const;
type Locale = keyof typeof titles;
const projectA = { id: 9, domainId: 1, name: 'Exchange 华东', state: 'active', retentionUntil: null, createdAt: '2026-08-23T00:00:00Z', updatedAt: '2026-08-23T00:00:00Z' };
const projectB = { id: 12, domainId: 1, name: 'Exchange 华北', state: 'active', retentionUntil: null, createdAt: '2026-08-24T00:00:00Z', updatedAt: '2026-08-24T00:00:00Z' };
const projects = [projectA, projectB];
const historical = { id: 17, projectId: projectA.id, generation: 2, state: 'partial', supportCellId: 'EX2019-ONPREM-INITIAL', supportCellDigest: 'a'.repeat(64), registryVersion: 1, registryDigest: 'c'.repeat(64), catalogVersion: 1, collectorVersion: '1', errorCode: null, createdAt: '2026-08-23T00:00:00Z', updatedAt: '2026-08-23T00:00:00Z', completedAt: null };
const latest = { ...historical, id: 18, generation: 3, state: 'preflight' };
const otherRun = { ...historical, id: 21, projectId: projectB.id, generation: 1, state: 'preflight' };
const runs = [latest, historical, otherRun];
const audit = { run_id: historical.id, claims: [{ run_id: historical.id, id: 1 }], evidence: [{ run_id: historical.id, id: 1 }, { run_id: historical.id, id: 2 }], attestations: [{ run_id: historical.id, id: 1 }], publications: [{ run_id: historical.id, id: 1 }] };
const registry = { schemaVersion: 'setjoin.exchange.projection/v1', registryVersion: 1, catalogVersion: 1, sourceDigest: 'c'.repeat(64), capabilities: [{ id: 'EX-CAP-01', category: 'mailbox', outcome: { zh: '功能 1', en: 'Outcome 1' }, mappingMaximum: 'native', claimMaximum: 'experimental', phaseImpacts: [] }], supportCells: [{ id: 'EX2019-ONPREM-INITIAL', productFamily: 'Exchange Server 2019', topology: 'on_premises', admission: 'unassessed', digest: 'a'.repeat(64), collectorVersion: '1' }] };
const member = { user_id: 71, email: 'sample@example.test', display_name: 'Admin', totp_enabled: true, impersonating: false, account_type: 'member', has_mailbox: true, is_admin: true, delegates: [] };
const session = { isGuest: false, username: member.email, state: 'stable', apiUrl: '/jmap', accounts: { '71': { name: member.email, isPersonal: true, accountCapabilities: {} } }, primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' }, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } } }, effectiveCapabilities: { apps: { mail: true, settings: true }, features: {} } };
interface AuditCall { method: string; runId: string | null; }
async function json(route: Route, body: unknown, status = 200) { await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) }); }
async function open(page: Page, locale: Locale) {
  const baseURL = test.info().project.use.baseURL;
  if (!baseURL) throw new Error('Missing project baseURL');
  const origin = new URL(baseURL).origin;
  await page.addInitScript((language) => {
    if (!localStorage.getItem('locale')) localStorage.setItem('locale', language);
    localStorage.setItem('sj-theme', 'system');
    localStorage.setItem('sj-welcome-tour:sample@example.test', '1');
  }, locale);
  const external: string[] = []; const mutations: string[] = []; const audits: AuditCall[] = [];
  await page.routeWebSocket(/\/jmap\/ws(?:\?|$)/, () => {});
  await page.route('**/*', async (route) => {
    const request = route.request(); const url = new URL(request.url()); const path = url.pathname;
    if (url.origin !== origin) { external.push(url.origin); return route.abort(); }
    if ((path === '/auth/me' || path === '/api/auth/me') && request.method() === 'GET') return json(route, member);
    if ((path === '/.well-known/jmap' || path === '/jmap/session') && request.method() === 'GET') return json(route, session);
    if (path === '/jmap' && request.method() === 'POST') {
      const payload = request.postDataJSON() as { methodCalls?: [string, Record<string, unknown>, string][] };
      const methodResponses = (payload.methodCalls ?? []).map(([method, , call]) => [method, { accountId: '71', list: [], ids: [], created: [], updated: [], destroyed: [], newState: '1' }, call]);
      return json(route, { methodResponses });
    }
    if (path === '/api/user/offline/caps') return json(route, { allowed: false });
    if (!path.startsWith('/api/admin/exchange-replacement/')) {
      if (/^\/(auth|jmap|api)\b/.test(path)) return json(route, {});
      return route.continue();
    }
    if (request.method() !== 'GET') { mutations.push(path); return json(route, {}, 405); }
    const auditPath = /\/runs\/(\d+)\/audit$/.exec(path);
    if (auditPath) {
      audits.push({ method: request.method(), runId: auditPath[1] });
      if (auditPath[1] === String(historical.id)) return json(route, audit);
      return json(route, { claims: [], evidence: [], attestations: [], publications: [] });
    }
    if (path.endsWith('/projects')) return json(route, projects);
    if (path.endsWith('/runs')) {
      const match = /projects\/(\d+)\/runs$/.exec(path);
      const projectId = Number(match?.[1] ?? url.searchParams.get('project_id') ?? projectA.id);
      return json(route, runs.filter((run) => run.projectId === projectId));
    }
    if (path.endsWith('/registry')) return json(route, registry);
    return json(route, {}, 404);
  });
  await page.goto(new URL(assessmentPath, baseURL).href);
  return { external, mutations, audits };
}
async function expectKeyboardFocus(locator: Locator) {
  await expect(locator).toBeFocused();
  expect(await locator.evaluate((element) => element.matches(':focus-visible'))).toBe(true);
}
async function expectNoOverflow(page: Page) {
  const sizes = await page.evaluate(() => { const header = document.querySelector('.assessment > header'); return { page: Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - document.documentElement.clientWidth, header: header ? header.scrollWidth - header.clientWidth : null }; });
  expect(sizes.page).toBeLessThanOrEqual(0);
  expect(sizes.header).not.toBeNull();
  expect(sizes.header ?? 1).toBeLessThanOrEqual(0);
}
test.describe('Exchange replacement assessment history @admin', () => {
  test('localized responsive forced colors and focus', async ({ page }) => {
    const state = await open(page, 'en');
    for (const locale of Object.keys(titles) as Locale[]) {
      if (locale !== 'en') { await page.evaluate((language) => localStorage.setItem('locale', language), locale); await page.reload(); }
      await expect(page.getByRole('heading', { name: titles[locale], exact: true })).toBeVisible();
    }
    await page.evaluate(() => localStorage.setItem('locale', 'en'));
    const viewports = [
      { name: '320 forced colors', width: 320, height: 800, forced: true },
      { name: '390', width: 390, height: 844, forced: false },
      { name: '640x360', width: 640, height: 360, forced: false },
      { name: '768', width: 768, height: 1024, forced: false },
      { name: '1024', width: 1024, height: 768, forced: false },
      { name: 'desktop', width: 1440, height: 900, forced: false },
    ];
    for (const viewport of viewports) {
      await page.setViewportSize({ width: viewport.width, height: viewport.height });
      await page.emulateMedia({ forcedColors: viewport.forced ? 'active' : 'none' });
      await page.reload();
      await expect(page.getByRole('heading', { name: titles.en, exact: true })).toBeVisible();
      await expectNoOverflow(page);
      await page.keyboard.press('Tab');
      const project = page.getByRole('combobox', { name: 'Project', exact: true });
      await expect(project).toBeEnabled();
      await project.focus();
      await expectKeyboardFocus(project);
      for (const tab of ['Documents', 'Mappings', 'Outcomes', 'Settings']) {
        await page.getByRole('navigation', { name: 'Assessment views' }).getByRole('button', { name: tab, exact: true }).click();
        await expect(project).toBeVisible();
        await expect(page.getByLabel('Run')).toBeVisible();
        await expectNoOverflow(page);
      }
    }
    expect(state.external).toEqual([]);
    expect(state.mutations).toEqual([]);
  });
  test('historical audit and keyboard cancel', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    const state = await open(page, 'en');
    const project = page.getByRole('combobox', { name: 'Project', exact: true });
    const run = page.getByLabel('Run');
    await expect(run).toHaveValue('18');
    await run.selectOption({ label: '#17 · partial' });
    await page.getByRole('button', { name: 'Documents', exact: true }).click();
    await page.getByRole('button', { name: 'View audit', exact: true }).click();
    const counts = page.getByText('1 claim snapshot(s) · 2 evidence row(s)', { exact: true });
    await expect(counts).toBeVisible();
    expect(state.audits.length).toBeGreaterThan(0);
    for (const call of state.audits) { expect(call.method).toBe('GET'); expect(call.runId).toBe('17'); }
    await run.selectOption({ label: '#18 · preflight' });
    await expect(counts).toHaveCount(0);
    await project.selectOption('12');
    await run.selectOption({ label: '#21 · preflight' });
    await expect(counts).toHaveCount(0);
    await project.selectOption('9');
    await run.selectOption('17');
    await page.getByRole('button', { name: 'Mappings', exact: true }).click();
    await page.getByLabel('Capability').selectOption('EX-CAP-01');
    await page.getByLabel('Reason').fill('Synthetic historical review');
    const record = page.getByRole('button', { name: 'Record decision', exact: true });
    await expect(record).toBeEnabled();
    await page.keyboard.press('Tab');
    await record.focus();
    await expectKeyboardFocus(record);
    await page.keyboard.press('Enter');
    const cancel = page.getByRole('button', { name: 'Cancel', exact: true });
    await expect(page.getByRole('button', { name: 'Confirm decision', exact: true })).toBeVisible();
    await cancel.focus();
    await expectKeyboardFocus(cancel);
    await page.keyboard.press('Enter');
    await expect(page.getByRole('button', { name: 'Confirm decision', exact: true })).toBeHidden();
    await expectKeyboardFocus(record);
    expect(state.mutations).toEqual([]);
    expect(state.external).toEqual([]);
  });
});

import { expect, test } from './fixtures/test';

const ACCOUNT_ID = '71';
const CALENDAR_ID = '101';
const DIRECTORY_ALIAS = 'riley.chen@example.test';
const WINDOW_START = '2026-06-17T01:00:00.000Z';
const WINDOW_END = '2026-06-17T08:00:00.000Z';
const SLOT_START = '2026-06-17T02:00:00.000Z';
const SLOT_END = '2026-06-17T02:30:00.000Z';
const EMPTY_LIST = { accountId: ACCOUNT_ID, state: 'state-1', list: [], notFound: [], ids: [], hasMoreChanges: false, position: 0, queryState: 'state-1', total: 0 };
const EMPTY_READ_METHODS = new Set(['Mailbox/get', 'Mailbox/query', 'Email/get', 'Email/query', 'Identity/get', 'Reminder/get', 'CalendarEvent/get', 'CalendarEvent/query', 'CalendarEvent/changes', 'ContactCard/get', 'ContactCard/query', 'ContactCard/changes', 'Calendar/delegateList', 'Task/query', 'Task/get', 'TaskList/get', 'TaskList/tasks', 'Calendar/changes', 'CalendarEvent/queryChanges']);
type JmapResponse = [string, Record<string, unknown>, string];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function availabilityWindows(raw: unknown, people: Record<string, unknown>[]) {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).map((window) => ({
    start: typeof window.start === 'string' ? window.start : '',
    end: typeof window.end === 'string' ? window.end : '',
    people,
  }));
}

test.describe('Calendar directory availability @user', () => {
  test.describe.configure({ retries: 0 });
  test.use({
    timezoneId: 'Asia/Shanghai',
    locale: 'en-US',
    storageState: { cookies: [], origins: [] },
    serviceWorkers: 'block',
  });

  test('selected alias resolves to a directory person and unknown recheck keeps the draft', async ({ page, baseURL }) => {
    const jmapMethods: string[] = [];
    const availabilityRequests: Record<string, unknown>[] = [];
    const directoryRequests: Record<string, unknown>[] = [];
    const unexpectedMethods: string[] = [];
    if (!baseURL) throw new Error('Missing local calendar server');
    const origin = new URL(baseURL).origin;
    const jmapSession = {
      apiUrl: '/jmap', downloadUrl: '/blobs/{blobId}', uploadUrl: '/upload', eventSourceUrl: '/events',
      state: 'session-state-1', username: 'organizer@example.test',
      accounts: { [ACCOUNT_ID]: { name: 'organizer@example.test', isPersonal: true, accountCapabilities: { 'urn:ietf:params:jmap:calendars': {}, 'urn:ietf:params:jmap:mail': {}, 'urn:ietf:params:jmap:contacts': {} } } },
      primaryAccounts: { 'urn:ietf:params:jmap:mail': ACCOUNT_ID, 'urn:ietf:params:jmap:calendars': ACCOUNT_ID, 'urn:ietf:params:jmap:contacts': ACCOUNT_ID },
      effectiveCapabilities: { apps: { mail: true, calendar: true, contacts: true }, features: {} },
      capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: [], permissions: [] } } },
    };
    const readStubs = new Map<string, unknown>([
      ['/auth/me', { email: 'organizer@example.test', user_id: 7, account_type: 'member', display_name: 'Sample User', is_admin: false, has_mailbox: true, totp_enabled: false, delegates: [], impersonating: false }],
      ['/.well-known/jmap', jmapSession],
      ['/jmap/session', jmapSession],
      ['/api/calendar/subscriptions', { subscriptions: [], calendars: [] }],
      ['/api/me/sharing', { defaultsEnabled: false, myDefaults: [], inheritedDefaults: [], delegates: [] }],
      ['/api/user/offline/caps', { allowed: false }],
    ]);
    await page.addInitScript(() => {
      localStorage.setItem('locale', 'en');
      localStorage.setItem('sj-welcome-tour:organizer@example.test', '1');
    });
    await page.routeWebSocket('**/*', () => {});
    await page.route('**/*', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const httpMethod = request.method();
      const fulfillJson = (body: unknown) => route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(body),
      });
      const unexpected = async () => {
        unexpectedMethods.push(httpMethod + ' unexpected route');
        await route.abort();
      };
      if (url.origin !== origin) return unexpected();
      const isRead = httpMethod === 'GET' || httpMethod === 'HEAD';
      const stubBody = readStubs.get(url.pathname);
      if (stubBody !== undefined) {
        if (!isRead) return unexpected();
        await fulfillJson(stubBody);
        return;
      }
      if (url.pathname === '/jmap') {
        if (httpMethod !== 'POST') return unexpected();
        const body: unknown = request.postDataJSON();
        if (!isRecord(body) || !Array.isArray(body.methodCalls)) throw new Error('Unexpected JMAP request body');
        const methodResponses: JmapResponse[] = [];
        for (const rawCall of body.methodCalls) {
          if (!Array.isArray(rawCall)) throw new Error('Unexpected JMAP method call');
          const method = rawCall[0];
          const args = rawCall[1];
          const callId = rawCall[2];
          if (typeof method !== 'string' || !isRecord(args) || typeof callId !== 'string') throw new Error('Unexpected JMAP method call');
          jmapMethods.push(method);
          if (method === 'Calendar/get') {
            methodResponses.push([method, { ...EMPTY_LIST, state: 'calendar-state-1', list: [{
              id: CALENDAR_ID, name: 'Personal', isDefault: true, isReadOnly: false, color: '#2563eb', sortOrder: 0, isVisible: true, isSubscribed: false,
              myRights: { mayReadItems: true, mayWriteItems: true, mayCreateItems: true, mayUpdateItems: true, mayDeleteItems: true, mayAdmin: false, mayDelete: false },
            }] }, callId]);
          } else if (method === 'ContactCard/galSearch') {
            directoryRequests.push({ ...args });
            methodResponses.push([method, { ...EMPTY_LIST, state: 'contacts-state-1', total: 1, list: [{
              id: '41', displayName: 'Riley Chen', email: 'riley@example.test',
              addresses: [{ email: 'riley@example.test', type: 'primary', isPrimary: true }, { email: DIRECTORY_ALIAS, type: 'alias', isPrimary: false }],
            }] }, callId]);
          } else if (method === 'CalendarEvent/queryAvailability') {
            availabilityRequests.push({ ...args });
            const recheck = availabilityRequests.length > 1;
            const people = recheck
              ? [{ index: 0, state: 'known', busy: [] }, { index: 1, state: 'unknown' }]
              : [{ index: 0, state: 'known', busy: [] }, { index: 1, state: 'known', busy: [] }];
            const slots = recheck ? [] : [{ windowIndex: 0, start: SLOT_START, end: SLOT_END, score: 80, contiguousFreeMinutes: 120, conflictCount: 0 }];
            methodResponses.push([method, {
              accountId: typeof args.accountId === 'string' ? args.accountId : '',
              durationMinutes: typeof args.durationMinutes === 'number' ? args.durationMinutes : 0,
              windows: availabilityWindows(args.windows, people),
              slots,
            }, callId]);
          } else if (EMPTY_READ_METHODS.has(method)) {
            methodResponses.push([method, EMPTY_LIST, callId]);
          } else {
            unexpectedMethods.push(method);
            methodResponses.push(['error', { type: 'unknownMethod' }, callId]);
          }
        }
        await fulfillJson({ methodResponses, sessionState: 'session-state-1' });
        return;
      }
      if (/^\/(?:api|auth|jmap|events|setup)\b/.test(url.pathname)) {
        if (!isRead) return unexpected();
        const emptyList = ['/api/user/vip-senders', '/api/terms/pending'].includes(url.pathname);
        await fulfillJson(emptyList ? [] : {});
        return;
      }
      if (!isRead) return unexpected();
      await route.continue();
    });

    await page.clock.setFixedTime(new Date('2026-06-15T00:00:00Z'));
    await page.goto('/calendar');
    await page.getByRole('button', { name: 'New event' }).click();
    await page.getByLabel('Title', { exact: true }).fill('Planning session');
    const attendees = page.getByLabel('Attendees (comma-separated emails)', { exact: true });
    await attendees.fill(DIRECTORY_ALIAS);
    await page.getByRole('button', { name: 'Add Scheduling Assistant' }).click();
    const dialog = page.getByRole('dialog', { name: 'Find a meeting time' });
    await expect(dialog).toBeVisible();
    const timeInputs = page.locator('.editor-fields input[type=date], .editor-fields input[type=time]');
    const readTimes = () => timeInputs.evaluateAll((inputs) => inputs.map((input) => (input instanceof HTMLInputElement ? input.value : '')));
    const search = dialog.getByRole('searchbox');
    await expect(dialog.getByText(DIRECTORY_ALIAS, { exact: true })).toBeVisible();
    await search.fill(DIRECTORY_ALIAS);
    const suggestion = dialog.getByRole('button', { name: /Riley Chen/ });
    await expect(suggestion).toContainText('riley@example.test');
    await suggestion.click();
    await expect(dialog.locator('.roster-chip').getByText('Riley Chen', { exact: true })).toBeVisible();
    expect(directoryRequests).toEqual([{ accountId: ACCOUNT_ID, text: DIRECTORY_ALIAS, limit: 20 }]);
    await dialog.getByLabel('From', { exact: true }).fill('2026-06-17T09:00');
    await dialog.getByLabel('To', { exact: true }).fill('2026-06-17T16:00');
    const workHours = dialog.locator('input[type=time]');
    await workHours.first().fill('09:00');
    await workHours.last().fill('16:00');
    const timesBefore = await readTimes();
    expect(timesBefore).toHaveLength(4);
    await dialog.getByRole('button', { name: 'Find slots', exact: true }).click();
    const recommendation = dialog.getByRole('button', { name: /10:00.*10:30/ });
    await expect(recommendation).toBeVisible();
    expect(availabilityRequests).toEqual([{
      accountId: ACCOUNT_ID, personIds: ['41'], windows: [{ start: WINDOW_START, end: WINDOW_END }], durationMinutes: 30, timeZone: 'Asia/Shanghai',
    }]);
    await recommendation.click();
    await expect(dialog.getByRole('alert')).toBeVisible();
    await expect(dialog.locator('.roster-person.unknown')).toContainText('Riley Chen');
    await expect(dialog.locator('.roster-person.unknown')).toContainText('Unknown');
    await expect(recommendation).toHaveCount(0);
    await expect(dialog).toBeVisible();
    expect(availabilityRequests).toHaveLength(2);
    expect(availabilityRequests[1]).toEqual({
      accountId: ACCOUNT_ID, personIds: ['41'], windows: [{ start: SLOT_START, end: SLOT_END }], durationMinutes: 30, timeZone: 'Asia/Shanghai',
    });
    await expect(attendees).toHaveValue(DIRECTORY_ALIAS);
    expect(await readTimes()).toEqual(timesBefore);
    expect(jmapMethods.filter((method) => /\/(?:set|copy|import)$/.test(method))).toEqual([]);
    expect(jmapMethods).not.toContain('CalendarEvent/set');
    expect(unexpectedMethods).toEqual([]);
  });
});

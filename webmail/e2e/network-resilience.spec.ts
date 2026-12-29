import {
  test,
  expect,
  type APIRequestContext,
  type Locator,
  type Page,
  type Request,
  type Response,
  type Route,
} from './fixtures/test';
import { TEST_USERS } from './fixtures/test-data';
import {
  apiToken,
  loginAs,
  reloadAfterServiceWorkerControl,
} from './helpers';

const isJmapUrl = (url: URL) => url.pathname === '/jmap';
const isTaskSetRequest = (req: Request) =>
  isJmapUrl(new URL(req.url())) &&
  req.method() === 'POST' &&
  (req.postData() ?? '').includes('Task/set');

async function openNewTaskModal(
  page: Page,
  title: string,
  description: string,
): Promise<Locator> {
  await page.goto('/tasks');
  await expect(page.getByRole('button', { name: 'New task' })).toBeVisible({
    timeout: 15000,
  });
  await page.getByRole('button', { name: 'New task' }).click();
  const dialog = page.getByRole('dialog', { name: 'New task' });
  await expect(dialog).toBeVisible({ timeout: 10000 });
  await dialog.getByLabel('Title').fill(title);
  await dialog.getByLabel('Description').fill(description);
  return dialog;
}

function waitForTaskSetResponse(page: Page, timeout = 15000): Promise<Response> {
  return page.waitForResponse((res) => isTaskSetRequest(res.request()), {
    timeout,
  });
}

async function extractCreatedTaskId(ack: Response): Promise<string> {
  expect(ack.status()).toBe(200);
  const ackBody = (await ack.json()) as {
    methodResponses?: Array<[string, { created?: Record<string, { id: string }> }]>;
  };
  const createdId = ackBody.methodResponses?.[0]?.[1]?.created?.k1?.id;
  expect(createdId).toBeTruthy();
  return createdId!;
}

async function destroyTasksViaApi(
  request: APIRequestContext,
  email: string,
  password: string,
  ids: string[],
): Promise<void> {
  if (ids.length === 0) return;
  const token = await apiToken(request, email, password);
  const sessionRes = await request.get('/.well-known/jmap', {
    headers: { Authorization: `Bearer ${token}` },
  });
  expect(sessionRes.status()).toBe(200);
  const session = (await sessionRes.json()) as {
    primaryAccounts?: Record<string, string>;
    accounts?: Record<string, unknown>;
  };
  const accountId =
    session.primaryAccounts?.['urn:ietf:params:jmap:mail'] ??
    Object.keys(session.accounts ?? {})[0];
  expect(accountId).toBeTruthy();

  const res = await request.post('/jmap', {
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    data: {
      using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:tasks'],
      methodCalls: [['Task/set', { accountId, destroy: ids }, '0']],
    },
  });
  expect(res.status()).toBe(200);
  const body = (await res.json()) as {
    methodResponses?: Array<[string, { destroyed?: number[] }]>;
  };
  const destroyed = body.methodResponses?.[0]?.[1]?.destroyed ?? [];
  // Task/set returns created IDs as strings and destroyed IDs as integers.
  expect(destroyed.every(Number.isSafeInteger)).toBe(true);
  expect(destroyed.map(String).sort()).toEqual([...ids].sort());
}

async function saveDraftAndExpect401Recovery(
  page: Page,
  to: string,
  subject: string,
  bodyText: string,
): Promise<void> {
  await page.goto('/inbox');
  const composeBtn = page.getByRole('button', { name: 'Compose' });
  await expect(composeBtn).toBeVisible({ timeout: 15000 });
  await composeBtn.click();

  const compose = page.getByTestId('compose-screen');
  await expect(compose).toBeVisible({ timeout: 10000 });
  await compose.getByRole('combobox', { name: 'To' }).fill(to);
  await compose.getByRole('textbox', { name: 'Subject' }).fill(subject);
  const editor = compose.locator('.ProseMirror');
  await editor.click();
  await page.keyboard.type(bodyText);

  let intercepted = false;
  const handler = async (route: Route) => {
    const req = route.request();
    if (
      !intercepted &&
      req.method() === 'POST' &&
      (req.postData() ?? '').includes('Email/set')
    ) {
      // Model browser expiry in this context. Server logout is a different
      // transition and can sign out other sessions using the worker fixture.
      await page.context().clearCookies();
      intercepted = true;
      await route.fulfill({
        status: 401,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'session_expired' }),
      });
      return;
    }
    await route.fallback();
  };
  await page.route(isJmapUrl, handler);

  // Recovery preserves drafts but deliberately excludes in-flight submissions.
  await compose.getByRole('button', { name: 'Close', exact: true }).click();
  await page.getByRole('dialog', { name: 'Unsaved draft' })
    .getByRole('button', { name: 'Save and close' }).click();
  await page.waitForURL(
    (url) =>
      url.pathname === '/' &&
      url.searchParams.get('reason') === 'session_expired',
    { timeout: 15000 },
  );
  expect(intercepted).toBe(true);
  // Keep routing stable while Chromium loads the login page's JS modules.
  // The URL changes before those requests have completed.
  await expect(page.locator('.sj-session-expired-banner')).toBeVisible({
    timeout: 10000,
  });
  await page.unroute(isJmapUrl, handler);
  const stored = await page.evaluate(() =>
    sessionStorage.getItem('sj-401-draft-recovery'),
  );
  expect(stored).not.toBeNull();
}

async function signInViaForm(
  page: Page,
  email: string,
  password: string,
): Promise<void> {
  await page.getByLabel(/email/i).fill(email);
  await page.getByLabel(/password/i).fill(password);
  await page.getByRole('button', { name: /continue/i }).click();
  await expect(
    page.getByRole('navigation', { name: 'Main navigation' }),
  ).toBeVisible({ timeout: 15000 });
}

test.describe('Network resilience @user-parallel', () => {
  test.use({ viewport: { width: 1280, height: 2000 } });

  const createdTaskIds: string[] = [];

  test.afterEach(async ({ request, workerUser }) => {
    const ids = createdTaskIds.splice(0);
    await destroyTasksViaApi(
      request,
      workerUser.email,
      workerUser.password,
      ids,
    );
  });

  test('mid-save offline drop shows error, preserves inputs, retries cleanly, and persists across reload', async ({
    page,
    workerUser,
    allowExpectedErrors,
  }) => {
    allowExpectedErrors(
      {
        reason:
          'Test aborts Task/set mutation once with internetdisconnected to verify offline error preservation and retry',
        requestFailed: {
          method: 'POST',
          url: /\/jmap$/,
          errorText: 'net::ERR_INTERNET_DISCONNECTED',
        },
      },
      {
        reason:
          'Aborted Task/set fetch emits Chromium net::ERR_INTERNET_DISCONNECTED console error',
        consoleError: /^Failed to load resource: net::ERR_INTERNET_DISCONNECTED$/,
      },
    );

    const ts = Date.now();
    const title = `E2E offline task ${workerUser.index}-${ts}`;
    const description = `Preserved offline body ${workerUser.index}-${ts}`;

    await loginAs(page, workerUser.email, workerUser.password);
    const dialog = await openNewTaskModal(page, title, description);

    const reminder = dialog.locator('input[name="reminderAt"]');
    await reminder.fill('2031-02-03T08:30');
    let abortedOnce = false;
    const abortHandler = async (route: Route) => {
      if (!abortedOnce && isTaskSetRequest(route.request())) {
        abortedOnce = true;
        await route.abort('internetdisconnected');
        return;
      }
      await route.fallback();
    };
    await page.route(isJmapUrl, abortHandler);

    await dialog.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(dialog.getByRole('alert')).toBeVisible({ timeout: 10000 });
    expect(abortedOnce).toBe(true);
    await expect(reminder).toHaveValue('2031-02-03T08:30');
    await expect(dialog.getByLabel('Title')).toHaveValue(title);
    await expect(dialog.getByLabel('Description')).toHaveValue(description);

    await page.unroute(isJmapUrl, abortHandler);

    const ackPromise = waitForTaskSetResponse(page, 10000);
    await dialog.getByRole('button', { name: 'Save', exact: true }).click();
    createdTaskIds.push(await extractCreatedTaskId(await ackPromise));

    await expect(dialog).toBeHidden({ timeout: 10000 });
    await expect(page.locator('.task-card', { hasText: title })).toBeVisible({
      timeout: 10000,
    });

    page = await reloadAfterServiceWorkerControl(page);
    await expect(page.getByRole('button', { name: 'New task' })).toBeVisible({
      timeout: 15000,
    });
    const card = page.locator('.task-card', { hasText: title });
    await expect(card).toBeVisible({ timeout: 10000 });
    await card.getByRole('button', { name: 'View task — ' + title, exact: true }).click();
    const detail = page.getByRole('dialog', { name: title });
    await expect(detail).toBeVisible({ timeout: 10000 });
    await expect(detail.getByText(description)).toBeVisible();
  });

  test('slow-network submit locks controls, fires one POST, and creates one item', async ({
    page,
    workerUser,
  }) => {
    const ts = Date.now();
    const title = `E2E slow lock ${workerUser.index}-${ts}`;
    const description = `Single submit body ${workerUser.index}-${ts}`;

    await loginAs(page, workerUser.email, workerUser.password);
    const dialog = await openNewTaskModal(page, title, description);

    let postCount = 0;
    let sawBoardQuery: boolean;
    let markInFlight!: () => void;
    let releaseMutation!: () => void;
    const inFlight = new Promise<void>((resolve) => {
      markInFlight = resolve;
    });
    const mutationGate = new Promise<void>((resolve) => {
      releaseMutation = resolve;
    });

    const slowHandler = async (route: Route) => {
      const req = route.request();
      if (isTaskSetRequest(req)) {
        postCount += 1;
        markInFlight();
        await mutationGate;
        await route.continue();
        return;
      }
      if (req.method() === 'POST' && req.postData()?.includes('"Task/query"')) {
        sawBoardQuery = true;
      }
      await route.fallback();
    };
    await page.route(isJmapUrl, slowHandler);

    // Keep the route active through the board refresh. Removing the last
    // route at receipt time can race the page's next discovery request.
    try {
      const ackPromise = waitForTaskSetResponse(page, 15000);
      await dialog.getByRole('button', { name: 'Save', exact: true }).click();
      await inFlight;

      let createdId: string;
      try {
        const savingBtn = dialog.getByRole('button', { name: 'Saving...' });
        await expect(savingBtn).toBeVisible();
        await expect(savingBtn).toBeDisabled();

        // Attempt a duplicate form submission via Enter while Task/set is in flight.
        await dialog.getByLabel('Title').press('Enter');
        expect(postCount).toBe(1);
      } finally {
        // Exclude initial reads and capture the ID for cleanup even on failure.
        sawBoardQuery = false;
        releaseMutation();
        createdId = await extractCreatedTaskId(await ackPromise);
        createdTaskIds.push(createdId);
      }

      expect(postCount).toBe(1);
      await expect(dialog).toBeHidden({ timeout: 10000 });
      const card = page.locator('.task-card', { hasText: title });
      await expect(card).toHaveCount(1, { timeout: 10000 });
      expect(sawBoardQuery).toBe(true);
      await expect(card).toHaveAttribute('data-task-id', createdId);
      // A push can start another refresh while the previous cards remain visible.
      const board = page.locator('.kanban[aria-busy="false"]');
      await expect(board.locator(`.task-card[data-task-id="${createdId}"]`)).toHaveCount(1);
      await expect(card).toBeVisible();
      expect(postCount).toBe(1);
    } finally {
      await page.unroute(isJmapUrl, slowHandler);
    }
  });

  test.describe(() => {
    // Start from a fresh browser so the session expiry belongs to this case.
    test.use({ storageState: { cookies: [], origins: [] } });

    test('mid-compose 401 captures draft for same-user restore and purges for a different user', async ({
      page,
      workerUser,
      allowExpectedErrors,
    }) => {
      allowExpectedErrors({
        reason:
          'Test intercepts POST /jmap with HTTP 401 to verify 401 draft recovery across same-user and cross-user logins',
        http: { status: 401, method: 'POST', url: /\/jmap$/ },
      });

      const ts = Date.now();
      const draftTo = TEST_USERS.bob.email;
      const draftSubject = `E2E 401 recovery ${workerUser.index}-${ts}`;
      const draftBody = `Recovered body ${workerUser.index}-${ts}`;

      await loginAs(page, workerUser.email, workerUser.password);
      await saveDraftAndExpect401Recovery(
        page,
        draftTo,
        draftSubject,
        draftBody,
      );

      await signInViaForm(page, workerUser.email, workerUser.password);

      const recoveryBanner = page.getByTestId('draft-recovery-banner');
      await expect(recoveryBanner).toBeVisible({ timeout: 10000 });
      await recoveryBanner
        .getByRole('button', { name: 'Restore', exact: true })
        .click();

      const restoredCompose = page.getByTestId('compose-screen');
      await expect(restoredCompose).toBeVisible({ timeout: 10000 });
      await expect(
        restoredCompose.getByRole('combobox', { name: 'To' }),
      ).toHaveValue(draftTo);
      await expect(
        restoredCompose.getByRole('textbox', { name: 'Subject' }),
      ).toHaveValue(draftSubject);
      await expect(restoredCompose.locator('.ProseMirror')).toContainText(
        draftBody,
      );

      await restoredCompose.getByRole('button', { name: 'Close' }).click();
      const decision = page.getByRole('dialog', { name: 'Unsaved draft' });
      await expect(decision).toBeVisible();
      await expect(decision.getByRole('button', { name: 'Keep editing' })).toBeFocused();
      await decision.getByRole('button', { name: 'Keep editing' }).click();
      await expect(restoredCompose.getByRole('textbox', { name: 'Subject' })).toHaveValue(draftSubject);
      await expect(restoredCompose.locator('.ProseMirror')).toContainText(draftBody);
      await restoredCompose.getByRole('button', { name: 'Close' }).click();
      await decision.getByRole('button', { name: 'Discard changes' }).click();
      await expect(restoredCompose).toBeHidden({ timeout: 10000 });

      const freshTo = TEST_USERS.alice.email;
      const freshSubject = `E2E 401 cross-user ${workerUser.index}-${ts}`;
      const freshBody = `Cross-user secret draft ${workerUser.index}-${ts}`;
      await saveDraftAndExpect401Recovery(
        page,
        freshTo,
        freshSubject,
        freshBody,
      );

      await signInViaForm(page, TEST_USERS.bob.email, TEST_USERS.bob.password);
      await expect(page.getByTestId('draft-recovery-banner')).toHaveCount(0);
      await expect
        .poll(() =>
          page.evaluate(() => sessionStorage.getItem('sj-401-draft-recovery')),
        )
        .toBeNull();
    });
  });
});

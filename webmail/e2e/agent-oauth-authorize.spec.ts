import { expect, test, type Page } from './fixtures/test';

async function installAuthenticatedShellMocks(page: Page) {
  await page.addInitScript(() => {
    localStorage.setItem('locale', 'en');
    localStorage.setItem('sj-welcome-tour:alice@example.test', '1');
  });
  await page.routeWebSocket(/\/jmap\/ws(?:\?|$)/, () => {});
  await page.route(/\/api\/auth\/me(?:\?|$)|\/auth\/me(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        email: 'alice@example.test',
        display_name: 'Alice',
        is_admin: false,
        has_mailbox: true,
        totp_enabled: false,
        delegates: [],
        impersonating: false,
      }),
    }),
  );
  await page.route(/(?:\.well-known\/jmap|\/jmap\/session)(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        apiUrl: '/api/jmap',
        downloadUrl: '/api/blobs/{blobId}',
        uploadUrl: '/api/upload',
        eventSourceUrl: '/api/events',
        state: 'state-1',
        username: 'alice@example.test',
        accounts: {},
        primaryAccounts: {},
        capabilities: {},
      }),
    }),
  );
  await page.route(/\/api\/jmap(?:\?|$)|\/jmap(?:\?|$)/, (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ methodResponses: [], sessionState: 'state-1' }),
    }),
  );
  await page.route(/\/api\/user\/vip-senders(?:\?|$)/, (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: '{"list":[]}' }),
  );
  await page.route(/\/api\/user\/offline\/caps(?:\?|$)/, (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: '{"allowed":false}' }),
  );
  await page.route(/\/api\/terms\/pending(?:\?|$)/, (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: '{"pending":[]}' }),
  );
}

const VALID_QUERY =
  'client_id=test-mcp-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A4199%2Fcallback&response_type=code&resource=http%3A%2F%2F127.0.0.1%3A4173%2Fmcp&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&scope=mail%3Aread+calendar%3Aread&state=st-e2e-1';

test.describe('Agent OAuth 2.1 browser consent flow @user', () => {
  test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block' });

  test.beforeEach(async ({ page }) => {
    await installAuthenticatedShellMocks(page);
    await page.route(/\/api\/auth\/(?:passkeys|webauthn\/credentials)(?:\?|$)|\/auth\/webauthn\/credentials(?:\?|$)/, (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );
  });

  test('renders OAuth consent preview, enforces step-up, and redirects to callback on approve', async ({
    page,
    allowExpectedErrors,
  }) => {
    allowExpectedErrors({
      reason: 'Initial POST /api/v1/agent/oauth/authorize without step-up token returns 403 reauth_required to trigger MfaReauthHandoff',
      http: { status: 403, method: 'POST', url: /\/api\/v1\/agent\/oauth\/authorize(?:\?|$)/ },
      consoleError: /status of 403/,
    });

    await page.route(/\/api\/auth\/mfa\/reauth(?:\?|$)|\/auth\/mfa\/reauth(?:\?|$)/, (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ reauth_token: 'e2e-stepup-tok', expires_in: 300 }),
      }),
    );

    let postCount = 0;
    await page.route('**/api/v1/agent/oauth/authorize**', async (route) => {
      if (route.request().method() === 'GET') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            clientId: 'test-mcp-cli',
            clientName: 'Test MCP CLI',
            redirectUri: 'http://127.0.0.1:4199/callback',
            resource: 'http://127.0.0.1:4173/mcp',
            scopes: ['mail:read', 'calendar:read'],
            state: 'st-e2e-1',
            codeChallengeMethod: 'S256',
          }),
        });
        return;
      }
      postCount += 1;
      if (postCount === 1) {
        await route.fulfill({
          status: 403,
          contentType: 'application/problem+json',
          body: JSON.stringify({
            type: 'reauth_required',
            title: 'Fresh interactive step-up verification required',
            status: 403,
            detail: 'step_up_required',
          }),
        });
        return;
      }
      const headers = route.request().headers();
      expect(headers['x-reauth-token']).toBe('e2e-stepup-tok');
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          code: 'sjc_e2e_ok',
          redirectUri: 'http://127.0.0.1:4199/callback',
          redirectTo: 'http://127.0.0.1:4199/callback?code=sjc_e2e_ok&state=st-e2e-1',
          state: 'st-e2e-1',
          scopes: ['mail:read', 'calendar:read'],
        }),
      });
    });

    await page.route('http://127.0.0.1:4199/callback**', (route) =>
      route.fulfill({ status: 200, contentType: 'text/plain', body: 'authorized' }),
    );

    await page.goto(`/agent/oauth/authorize?${VALID_QUERY}`);

    await expect(page.getByTestId('agent-oauth-page')).toBeVisible();
    await expect(page.getByTestId('agent-oauth-client-id')).toHaveText('test-mcp-cli');
    await expect(page.getByTestId('agent-oauth-scopes')).toContainText('mail:read');

    await page.getByTestId('agent-oauth-approve-btn').click();
    await expect(page.getByTestId('mfa-reauth-form')).toBeVisible();
    await page.getByTestId('mfa-reauth-password').fill('AlicePassword123!');
    await page.getByTestId('mfa-reauth-confirm').click();

    await page.waitForURL('http://127.0.0.1:4199/callback?code=sjc_e2e_ok&state=st-e2e-1');
  });

  test('redirects with access_denied when user denies consent', async ({ page }) => {
    await page.route('**/api/auth/passkeys', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }),
    );
    await page.route('**/api/v1/agent/oauth/authorize**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          clientId: 'test-mcp-cli',
          clientName: 'Test MCP CLI',
          redirectUri: 'http://127.0.0.1:4199/callback',
          resource: 'http://127.0.0.1:4173/mcp',
          scopes: ['mail:read', 'calendar:read'],
          state: 'st-e2e-1',
          codeChallengeMethod: 'S256',
        }),
      }),
    );
    await page.route('http://127.0.0.1:4199/callback**', (route) =>
      route.fulfill({ status: 200, contentType: 'text/plain', body: 'denied' }),
    );

    await page.goto(`/agent/oauth/authorize?${VALID_QUERY}`);
    await expect(page.getByTestId('agent-oauth-scopes')).toContainText('mail:read');
    await expect(page.getByTestId('agent-oauth-scopes')).toContainText('calendar:read');
    await page.getByTestId('agent-oauth-deny-btn').click();

    await page.waitForURL('http://127.0.0.1:4199/callback?error=access_denied&state=st-e2e-1');
  });
});

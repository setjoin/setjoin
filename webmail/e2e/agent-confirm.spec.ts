import { expect, test, type Page } from './fixtures/test';

const ACTION_SEND_ID = '91000100-0000-4000-8000-00000000e101';
const ACTION_TRASH_ID = '91000100-0000-4000-8000-00000000e102';
const ACTION_REVOKED_ID = '91000100-0000-4000-8000-00000000e103';
const ACTION_DISABLED_ID = '91000100-0000-4000-8000-00000000e104';

function futureIso(minutes = 15): string {
  return new Date(Date.now() + minutes * 60_000).toISOString();
}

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

test.describe('Agent Access confirmation flow @user', () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test.beforeEach(async ({ page }) => {
    await installAuthenticatedShellMocks(page);
  });

  test('previews immutable mail_send payload with countdown and approves execution', async ({ page }) => {
    const previewBody = {
      actionId: ACTION_SEND_ID,
      agentGrantId: '91000100-0000-4000-8000-00000000a001',
      grantName: 'Claude Mail Agent',
      grantRevoked: false,
      clientId: 'personal_token',
      toolName: 'mail_send',
      requiredScope: 'mail:act',
      summary: 'Send email "Quarterly Budget" to bob@example.test',
      status: 'pending',
      payload: {
        fromAddr: 'alice@example.test',
        to: [{ email: 'bob@example.test', name: 'Bob' }],
        cc: [],
        bcc: [],
        subject: 'Quarterly Budget',
        bodyText: 'Immutable draft snapshot body 724.',
      },
      payloadSha256: 'a'.repeat(64),
      expiresAt: futureIso(14),
      createdAt: new Date().toISOString(),
      decidedAt: null,
      resultSummary: null,
      errorDetail: null,
      agentAccessEnabled: true,
    };

    await page.route(`**/api/v1/agent/confirm/${ACTION_SEND_ID}`, async (route) => {
      if (route.request().method() === 'GET') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(previewBody),
        });
        return;
      }
      const postPayload = route.request().postDataJSON() as { decision: string };
      expect(postPayload.decision).toBe('approve');
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          actionId: ACTION_SEND_ID,
          status: 'executed',
          decidedAt: new Date().toISOString(),
          resultSummary: { sentMessageId: '900123' },
          errorDetail: null,
        }),
      });
    });

    await page.goto(`/agent/confirm/${ACTION_SEND_ID}`);

    await expect(page.getByTestId('agent-confirm-page')).toBeVisible();
    await expect(page.getByTestId('agent-confirm-digest')).toContainText('a'.repeat(16));
    await expect(page.getByTestId('agent-confirm-countdown')).toContainText('Expires in');
    await expect(page.getByTestId('agent-confirm-mail-body')).toContainText('Immutable draft snapshot body 724.');

    const approveAck = page.waitForResponse(
      (r) => r.url().includes(`/api/v1/agent/confirm/${ACTION_SEND_ID}`) && r.request().method() === 'POST',
    );
    await page.getByTestId('agent-confirm-approve-btn').click();
    expect((await approveAck).status()).toBe(200);

    await expect(page.getByTestId('agent-confirm-status-badge')).toContainText('Executed');
    await expect(page.getByTestId('agent-confirm-result-summary')).toContainText('900123');
    await expect(page.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
    await expect(page.getByTestId('agent-confirm-reject-btn')).toBeDisabled();
  });

  test('rejects a mail_trash action with optional reason and disables actions', async ({ page }) => {
    const previewBody = {
      actionId: ACTION_TRASH_ID,
      agentGrantId: '91000100-0000-4000-8000-00000000a001',
      grantName: 'Claude Mail Agent',
      grantRevoked: false,
      clientId: 'personal_token',
      toolName: 'mail_trash',
      requiredScope: 'mail:act',
      summary: 'Move message "Receipt" to Trash',
      status: 'pending',
      payload: {
        mailboxId: 1,
        messageIds: ['55'],
        messages: [{ id: '55', subject: 'Receipt' }],
      },
      payloadSha256: 'b'.repeat(64),
      expiresAt: futureIso(10),
      createdAt: new Date().toISOString(),
      decidedAt: null,
      resultSummary: null,
      errorDetail: null,
      agentAccessEnabled: true,
    };

    await page.route(`**/api/v1/agent/confirm/${ACTION_TRASH_ID}`, async (route) => {
      if (route.request().method() === 'GET') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(previewBody),
        });
        return;
      }
      const postPayload = route.request().postDataJSON() as { decision: string; reason?: string };
      expect(postPayload.decision).toBe('reject');
      expect(postPayload.reason).toBe('Keep this receipt');
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          actionId: ACTION_TRASH_ID,
          status: 'rejected',
          decidedAt: new Date().toISOString(),
          resultSummary: null,
          errorDetail: 'Keep this receipt',
        }),
      });
    });

    await page.goto(`/agent/confirm/${ACTION_TRASH_ID}`);
    await expect(page.getByTestId('agent-confirm-trash-list')).toContainText('Receipt');

    await page.getByTestId('agent-confirm-reason-input').fill('Keep this receipt');
    const rejectAck = page.waitForResponse(
      (r) => r.url().includes(`/api/v1/agent/confirm/${ACTION_TRASH_ID}`) && r.request().method() === 'POST',
    );
    await page.getByTestId('agent-confirm-reject-btn').click();
    expect((await rejectAck).status()).toBe(200);

    await expect(page.getByTestId('agent-confirm-status-badge')).toContainText('Rejected');
    await expect(page.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
    await expect(page.getByTestId('agent-confirm-reject-btn')).toBeDisabled();
  });

  test('fails closed on revoked grant and disabled feature.agent_access', async ({ page, allowExpectedErrors }) => {
    allowExpectedErrors({
      reason: 'Disabled Agent Access feature intentionally returns HTTP 403',
      http: { status: 403, method: 'GET', url: /\/api\/v1\/agent\/confirm\// },
    });

    await page.route(`**/api/v1/agent/confirm/${ACTION_REVOKED_ID}`, (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          actionId: ACTION_REVOKED_ID,
          agentGrantId: '91000100-0000-4000-8000-00000000a001',
          grantName: 'Revoked Agent',
          grantRevoked: true,
          clientId: 'personal_token',
          toolName: 'mail_send',
          requiredScope: 'mail:act',
          summary: 'Send email',
          status: 'cancelled',
          payload: { subject: 'Cancelled' },
          payloadSha256: 'c'.repeat(64),
          expiresAt: futureIso(10),
          createdAt: new Date().toISOString(),
          decidedAt: new Date().toISOString(),
          resultSummary: null,
          errorDetail: 'grant_revoked',
          agentAccessEnabled: true,
        }),
      }),
    );

    await page.goto(`/agent/confirm/${ACTION_REVOKED_ID}`);
    await expect(page.getByTestId('agent-confirm-revoked-alert')).toBeVisible();
    await expect(page.getByTestId('agent-confirm-approve-btn')).toBeDisabled();
    await expect(page.getByTestId('agent-confirm-reject-btn')).toBeDisabled();

    await page.route(`**/api/v1/agent/confirm/${ACTION_DISABLED_ID}`, (route) =>
      route.fulfill({
        status: 403,
        contentType: 'application/problem+json',
        body: JSON.stringify({
          type: 'agent_access_disabled',
          status: 403,
          detail: 'Agent access is disabled',
        }),
      }),
    );

    await page.goto(`/agent/confirm/${ACTION_DISABLED_ID}`);
    await expect(page.getByTestId('agent-confirm-disabled')).toBeVisible();
  });
});

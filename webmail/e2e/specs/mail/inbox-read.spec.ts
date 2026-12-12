import { test, expect, type Page } from '../../fixtures/test';
import { loginAsUser, psql, reloadAfterServiceWorkerControl } from '../../helpers';

// Earlier journeys deliver newer messages to Alice. Reach the original seed
// through the virtualized grid without opening it or changing the sort order.
async function showSeededRows(page: Page) {
  const inbox = page.getByRole('grid', { name: 'Messages' });
  await expect(inbox.getByRole('row').first()).toBeVisible();
  await inbox.evaluate((grid) => { grid.scrollTop = grid.scrollHeight; });
  await expect(inbox.getByRole('button', { name: /E2E seeded message 1/ })).toBeVisible();
  return inbox;
}

test.describe('Inbox reading @user', () => {
  test.beforeEach(async ({ page }, _testInfo) => {
    // The seeded messages belong to alice (the user project); admin's inbox is
    // empty, so this user-data journey only runs under the user project.
    await loginAsUser(page);
    await page.getByRole('navigation', { name: 'Main navigation' }).getByRole('button', { name: 'Mail' }).click();
    await expect(page).toHaveURL(/inbox/);
  });

  test('seeded messages render as rows in the list', async ({ page }) => {
    // MailRow is role=button, aria-label="[Unread, ]message from <sender>: <subject>[, <time>]".
    const inbox = await showSeededRows(page);
    await expect(inbox.getByRole('button', { name: /message from .*E2E seeded message/ })).toHaveCount(3);
  });

  test('opening a message shows its subject and body in the reading pane', async ({ page }) => {
    const inbox = await showSeededRows(page);
    await inbox.getByRole('button', { name: /E2E seeded message 1/ }).click();
    // Subject renders in the main frame (reading-pane header).
    await expect(page.getByText('E2E seeded message 1', { exact: false }).first()).toBeVisible();
    // The plain-text seeded body renders in the reading pane (HTML bodies sandbox
    // into an iframe; plain text shows directly). Scope to the reading-pane body
    // so it's not the list-row snippet that carries the same preview text.
    await expect(page.locator('.sj-reading-body__text')).toContainText('Body of seeded message 1', { timeout: 10000 });
  });

  test('an HTML message renders as HTML, not the 256-char preview (regression)', async ({ page }) => {
    // emailGet under-fetched (no bodyHTML) and openEmail reused the list item, so the
    // reading pane fell back to the truncated preview and HTML never rendered. Opening
    // an HTML message must now surface the HTML/plain toggle — present only when
    // bodyHTML was actually fetched — and the body marker beyond the 256-char cap.
    const inbox = await showSeededRows(page);
    await inbox.getByRole('button', { name: /E2E HTML render check/ }).click();
    await expect(page.getByText('E2E HTML render check', { exact: false }).first()).toBeVisible();
    await expect(page.getByRole('button', { name: /Show (HTML|Plain Text)/ })).toBeVisible({ timeout: 10000 });
  });

  test('archiving a message removes it from the inbox list', async ({ page }) => {
    // Self-contained: deliver a dedicated message (unique subject) so we don't
    // consume the shared seed — archive mutates persistent e2e-DB state.
    const subject = `Archive me ${Date.now()}`;
    psql(
      `SELECT deliver('triage-${Date.now()}', '<triage-${Date.now()}@test.local>', ` +
      `'triager@partner.test', 'T', 'alice@test.local', ` +
      `'[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '${subject}', NULL, NULL, ` +
      `'archive me body', NULL, 100, FALSE, now(), 'pass', 'pass', 'pass', 0.0, NULL)`
    );
    page = await reloadAfterServiceWorkerControl(page);

    await page.getByRole('button', { name: new RegExp(subject) }).click();
    await expect(page.getByText(subject, { exact: false }).first()).toBeVisible();
    // Scope to the reading-pane toolbar — "Archive" also matches the sidebar view
    // and the per-row hover buttons.
    await page.locator('.sj-reading-pane__toolbar').getByRole('button', { name: 'Archive', exact: true }).click();

    // Archive strips the location tag, so the row leaves the Inbox view.
    await expect(page.getByRole('button', { name: new RegExp('message from .*' + subject) }))
      .toHaveCount(0, { timeout: 10000 });
  });
});

test.describe('Inbox synchronization @user', () => {
  test('one inbox socket catches up on mail delivered during a disconnect', async ({ page }) => {
    const id = `e2e-reconnect-${Date.now()}`;
    const subject = `E2E reconnect ${id}`;
    let deliveredId = '';
    let connections = 0;
    let primaryAttaches = 0;
    let disconnect: () => Promise<void>;
    await page.routeWebSocket('**/jmap/ws', (socket) => {
      connections++;
      // The replacement connection has not reached the gateway yet. Deliver a
      // message in the gap; the client must discover it with Email/changes.
      if (connections === 2) {
        deliveredId = psql(
          `SELECT deliver('${id}', '<${id}@test.local>', 'sender@partner.test', 'Sender', ` +
          `'alice@test.local', '[]', '[]', '[]', '${subject}', NULL, NULL, ` +
          `'Reconnect body', NULL, 100, FALSE, now(), 'pass', 'pass', 'pass', 0.0, NULL)`
        );
      }
      const server = socket.connectToServer();
      server.onMessage((message) => {
        socket.send(message);
        const frame = JSON.parse(message.toString()) as {
          '@type': string;
          attached?: { scopeKind: string; scopeId: string }[];
        };
        if (frame['@type'] === 'ScopeAttachResponse' &&
            frame.attached?.some((s) => s.scopeKind === 'mailbox' && s.scopeId === 'primary')) {
          primaryAttaches++;
        }
      });
      disconnect = async () => {
        await Promise.all([socket.close(), server.close()]);
      };
    });

    await page.goto('/inbox');
    const inbox = await showSeededRows(page);
    // Return to newest mail before the message arrives during the disconnect.
    await inbox.evaluate((grid) => { grid.scrollTop = 0; });
    await expect.poll(() => primaryAttaches).toBe(1);
    expect(connections).toBe(1);

    const changes = page.waitForResponse((res) => new URL(res.url()).pathname === '/jmap' &&
      (res.request().postData() ?? '').includes('"Email/changes"'));
    await disconnect!();
    const response = await changes;
    expect(response.ok()).toBe(true);
    const { methodResponses } = await response.json();
    // psql prints the delivery key as text; the changes reducer returns numeric IDs.
    expect(deliveredId).toMatch(/^[1-9][0-9]*$/);
    expect(methodResponses).toContainEqual(['Email/changes', expect.objectContaining({
      created: expect.arrayContaining([Number(deliveredId)]),
    }), expect.any(String)]);
    await expect(page.getByRole('button', { name: new RegExp(subject) })).toBeVisible();
    expect(connections).toBe(2);
    await expect.poll(() => primaryAttaches).toBe(2);
  });
});

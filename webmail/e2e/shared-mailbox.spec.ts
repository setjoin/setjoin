import { test, expect, type Page, type APIRequestContext } from './fixtures/test';
import { loginAsUser, loginAs, apiToken, psql } from './helpers';
import { TEST_USERS } from './fixtures/test-data';

/**
 * Shared-mailbox USE surface (#13, WAVE-5 tail — 2026-07-03 design). The
 * delegation substrate (mailbox_delegates + /api/me/sharing) shipped earlier
 * this session (sharing-delegation.spec.ts covers the grant/revoke UI); this
 * spec covers the OTHER side: the delegate actually USING alice's mailbox —
 * sidebar section, context-guard signals, read, attachment download (the
 * blob.go Download delegate arm), Send As copy placement with the default
 * shared-copy setting off, and the revoked-mid-session danger state.
 *
 * Alice grants full_access and send_as separately via the API for the Send As
 * journey. sharing-delegation.spec.ts covers the grant UI. Alice sends the
 * delegate a real message with an S3-backed attachment. Never repurpose
 * alice's 3 numbered/pile/HTML seeded messages (this spec also marks-as-read
 * whatever it opens — read-on-expand — so touching a shared fixture message
 * would poison another spec's unread-count assertion).
 *
 * Delegate identity: ADMIN, not bob. sharing-delegation.spec.ts's own grant/
 * revoke-UI test already owns the real alice→bob mailbox_delegates row
 * (same table, same key) and send-quota.spec.ts owns a real login session as
 * bob (its dedicated destructive-mutation account, per that file's own
 * "Sender is BOB" note) — reusing bob here raced BOTH under full-suite
 * parallelism (a stray second delegate row / a stray login mid-quota-drain).
 * admin has its own ordinary personal mailbox (like any user) and no other
 * @user-tagged spec logs into it as a real mail actor, so it's uncontended.
 */
test.use({ viewport: { width: 1280, height: 2000 } });

const ts = Date.now();

async function composeAndSend(
  page: Page,
  opts: { to: string; subject: string; body: string; fileName?: string; fileBody?: string },
) {
  await page.getByRole('button', { name: 'Compose' }).click();
  await page.getByRole('combobox', { name: 'To' }).fill(opts.to);
  await page.getByRole('textbox', { name: 'Subject' }).fill(opts.subject);
  await page.locator('.ProseMirror').click();
  await page.keyboard.type(opts.body);
  if (opts.fileName) {
    await page.getByTestId('compose-screen').locator('input[type="file"][multiple]').setInputFiles({
      name: opts.fileName,
      mimeType: 'text/plain',
      buffer: Buffer.from(opts.fileBody ?? 'e2e attachment body'),
    });
    await expect(page.getByText(opts.fileName)).toBeVisible({ timeout: 10000 });
  }
  // Scoped to the compose overlay: a reply-while-reading (or, here, composing
  // over an already-open message in the shared workspace) leaves the reading
  // pane's OWN inline-reply Send button mounted behind the compose overlay —
  // an unscoped Send locator resolves to both and Playwright strict-mode 403s.
  await page.getByTestId('compose-screen').getByRole('button', { name: 'Send', exact: true }).click();
  await expect(page.getByRole('button', { name: /undo/i })).toBeVisible({ timeout: 10000 });
  await page.mouse.move(0, 0); // toast hygiene (e2e/AGENTS.md rule 6)
}

async function aliceComposeAndSend(
  parentPage: Page,
  opts: Parameters<typeof composeAndSend>[1],
): Promise<void> {
  // Isolate Alice's inbox in its own page and close it before switching the
  // shared context's auth cookies, so an old inbox tab cannot poll after logout.
  const alicePage = await parentPage.context().newPage();
  try {
    await loginAsUser(alicePage); // alice (project storageState — cheap no-op re-check)
    await alicePage.getByRole('navigation', { name: 'Main navigation' }).getByRole('button', { name: 'Mail' }).click();
    await expect(alicePage).toHaveURL(/inbox/);
    await composeAndSend(alicePage, opts);
    // The delegate's view uses manual refresh. Finish delivery before its first read.
    await alicePage.locator('.sj-mail-sidebar').getByRole('button', { name: 'Sent', exact: true }).click();
    await expect(alicePage.getByText(opts.subject, { exact: true })).toBeVisible({ timeout: 15000 });
  } finally {
    await alicePage.close();
  }
}

/** Grant `granteeEmail` `permission` on the caller (alice)'s own mailbox via
 *  the real /api/me/sharing/delegates API — the #13 binding contract's "API
 *  arrange" step. Returns the grantee's userId (mailbox_delegates row key,
 *  used for strict teardown). */
async function grantDelegate(
  request: APIRequestContext,
  granterToken: string,
  granteeEmail: string,
  permission: string,
): Promise<number> {
  const res = await request.post('/api/me/sharing/delegates', {
    headers: { Authorization: `Bearer ${granterToken}`, 'Content-Type': 'application/json' },
    data: { granteeEmail, permission },
  });
  expect(res.status(), 'grant delegate must succeed').toBe(201);
  const overview = (await (
    await request.get('/api/me/sharing', { headers: { Authorization: `Bearer ${granterToken}` } })
  ).json()) as { delegates: { userId: number; email: string }[] };
  const id = overview.delegates.find((d) => d.email === granteeEmail)?.userId ?? 0;
  expect(id, 'grant must be visible in GET /me/sharing').toBeGreaterThan(0);
  return id;
}

async function revokeDelegate(
  request: APIRequestContext,
  granterToken: string,
  granteeUserId: number,
): Promise<void> {
  const res = await request.delete(`/api/me/sharing/delegates/${granteeUserId}`, {
    headers: { Authorization: `Bearer ${granterToken}` },
  });
  expect(res.status()).toBe(204);
}

test.describe('Shared-mailbox use surface @user', () => {
  let leakedDelegateId = 0; // strict teardown if a test fails before its own revoke

  test.afterEach(async ({ request }) => {
    if (leakedDelegateId) {
      const aliceToken = await apiToken(request, TEST_USERS.alice.email, TEST_USERS.alice.password);
      const res = await request.delete(`/api/me/sharing/delegates/${leakedDelegateId}`, {
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      expect([204, 404]).toContain(res.status());
      leakedDelegateId = 0;
    }
  });

  test.beforeEach(async ({ context, baseURL }) => {
    // Exercise both real send-undo flows using the supported five-second preference
    // across both Alice's isolated arrange page and the delegate's page.
    const appOrigin = new URL('/', baseURL).origin;
    await context.addInitScript((origin) => {
      if (location.origin === origin) {
        localStorage.setItem('sj-undo-window', '5');
      }
    }, appOrigin);
  });

  test('full_access: sidebar → read → download attachment → send-as → shared Sent isolation → revoke → delegate Sent', async ({
    page,
    request,
  }) => {
    const readSubject = `E2E shared-mailbox read ${ts}`;
    const sendAsSubject = `E2E shared-mailbox send-as ${ts}`;
    const fileName = `shared-e2e-${ts}.txt`;

    // ── Arrange: alice sends herself→admin a message WITH a real attachment
    // (lands in alice's Sent — one of the 4 shared-context views admin will see). ──
    await aliceComposeAndSend(page, {
      to: TEST_USERS.admin.email,
      subject: readSubject,
      body: 'Attachment round-trip for the shared-mailbox e2e.',
      fileName,
      fileBody: `shared mailbox attachment body ${ts}`,
    });

    // Full access permits shared drafts. Submission requires a separate Send As grant.
    const aliceToken = await apiToken(request, TEST_USERS.alice.email, TEST_USERS.alice.password);
    const delegateId = await grantDelegate(request, aliceToken, TEST_USERS.admin.email, 'full_access');
    leakedDelegateId = delegateId;
    const sendAsDelegateId = await grantDelegate(request, aliceToken, TEST_USERS.admin.email, 'send_as');
    expect(sendAsDelegateId).toBe(delegateId);

    // ── The delegate's session: USING alice's shared mailbox. ──
    await loginAs(page, TEST_USERS.admin.email, TEST_USERS.admin.password);
    await page.goto('/inbox');
    await expect(page).toHaveURL(/inbox/);

    const sidebar = page.locator('.sj-mail-sidebar');
    await expect(sidebar.getByText('Shared mailboxes')).toBeVisible({ timeout: 10000 });
    await sidebar.getByRole('button', { name: TEST_USERS.alice.email }).click();
    await expect(page).toHaveURL(/mbx=/);

    // Context-guard SIGNAL 1 (sidebar header) + SIGNAL 2 (persistent info strip):
    // mailbox name AND permission level, both visible.
    await expect(sidebar.locator('.sj-mail-sidebar__shared-badge')).toHaveText('Shared');
    const infoStrip = page.locator('.sj-inbox__shared-strip');
    await expect(infoStrip).toContainText(TEST_USERS.alice.email);
    await expect(infoStrip).toContainText('Full access');

    // Read the message + download its attachment (exercises blob.go Download's
    // delegate arm — any mail grant on the SHARED mailbox admits the download).
    await sidebar.getByRole('button', { name: 'Sent', exact: true }).click();
    await page.getByRole('button', { name: new RegExp(readSubject) }).first().click();
    await expect(page.getByRole('heading', { name: readSubject })).toBeVisible({ timeout: 10000 });
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('link', { name: `Download ${fileName}` }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe(fileName);

    // The draft-only warning also names Alice. Verify the selected Send As identity.
    await sidebar.getByRole('button', { name: 'Compose' }).click();
    const compose = page.getByTestId('compose-screen');
    const mailboxId = psql(`SELECT id FROM mailboxes WHERE email = '${TEST_USERS.alice.email}'
      AND is_primary AND delegated_sent_policy = 'both' AND NOT message_copy_for_sent_as_enabled`);
    expect(mailboxId).toMatch(/^\d+$/);
    expect(new URL(page.url()).searchParams.get('mbx')).toBe(mailboxId);
    await expect(compose.getByRole('combobox', { name: 'From', exact: true })).toHaveValue(`s:${mailboxId}:as`);
    await expect(compose.locator('.cp-from-caption')).toContainText(TEST_USERS.alice.email);
    await compose.getByRole('combobox', { name: 'To' }).fill(TEST_USERS.alice.email);
    await compose.getByRole('textbox', { name: 'Subject' }).fill(sendAsSubject);
    await compose.locator('.ProseMirror').click();
    await page.keyboard.type('Sending as the shared mailbox.');
    const send = compose.getByRole('button', { name: 'Send', exact: true });
    await expect(send).toBeEnabled();
    const submission = page.waitForResponse((response) =>
      new URL(response.url()).pathname === '/jmap' && response.request().method() === 'POST' &&
      (response.request().postData() ?? '').includes('"EmailSubmission/set"'));
    await send.click();
    const ack = await submission;
    expect(ack.ok()).toBe(true);
    expect(ack.request().postDataJSON().methodCalls).toContainEqual([
      'EmailSubmission/set', expect.objectContaining({
        accountId: mailboxId,
        create: { 'sub-1': expect.objectContaining({ delegateMode: 'send_as', onSendUndoWindowSeconds: 5 }) },
      }), expect.any(String),
    ]);
    await expect(page.getByRole('button', { name: /undo/i })).toBeVisible({ timeout: 10000 });
    await expect(compose).toBeHidden({ timeout: 10000 });

    // V035 defaults Send As copies to delegate-only. Wait for the worker's
    // committed Sent membership before querying the manual-refresh shared view.
    await expect.poll(() => psql(`SELECT mb.email, m.from_addr FROM mailboxes mb
      JOIN messages m ON m.mailbox_id = mb.id
      JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
      JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = mb.id
      WHERE mb.is_primary AND (mb.id = ${mailboxId} OR mb.email = '${TEST_USERS.admin.email}')
        AND m.subject = '${sendAsSubject}' AND NOT m.is_deleted AND t.name = 'Sent'`),
      { timeout: 15000 }).toBe(`${TEST_USERS.admin.email}|${TEST_USERS.alice.email}`);

    await sidebar.getByRole('button', { name: /^Inbox(?:\s+\d+)?$/ }).click();
    await expect(page.getByText(sendAsSubject, { exact: true })).toBeVisible();
    await sidebar.getByRole('button', { name: 'Sent', exact: true }).click();
    await expect(page.getByText(readSubject, { exact: true })).toBeVisible();
    await expect(page.getByText(sendAsSubject, { exact: true })).toHaveCount(0);

    // A live ScopeRevoked frame must evict the open shared mailbox without
    // requiring another click or a denied JMAP read.
    await revokeDelegate(request, aliceToken, delegateId);
    leakedDelegateId = 0;
    await expect(page.getByText('You no longer have access to this mailbox')).toBeVisible({ timeout: 10000 });
    await expect(page.getByText(readSubject, { exact: true })).toHaveCount(0);
    await page.getByRole('button', { name: 'Back to my mail' }).click();
    await expect(page).toHaveURL(/\/inbox$/);
    await expect(page.getByRole('combobox', { name: 'Sort by', exact: true })).toBeEnabled();
    await sidebar.getByRole('button', { name: 'Sent', exact: true }).click();
    await expect(page.getByText(sendAsSubject, { exact: true })).toBeVisible({ timeout: 15000 });
  });

  test('manual refresh reports access removed after a missed revocation push', async ({ page, request }) => {
    const aliceToken = await apiToken(request, TEST_USERS.alice.email, TEST_USERS.alice.password);
    const delegateId = await grantDelegate(request, aliceToken, TEST_USERS.admin.email, 'read');
    leakedDelegateId = delegateId;

    // Leave push unavailable for this session. The grant, reads and revoke
    // still go through the live gateway.
    await page.routeWebSocket('**/jmap/ws', () => {});
    await loginAs(page, TEST_USERS.admin.email, TEST_USERS.admin.password);
    await page.goto('/inbox');
    await page.locator('.sj-mail-sidebar').getByRole('button', { name: TEST_USERS.alice.email }).click();
    await expect(page).toHaveURL(/mbx=/);
    const message = page.getByRole('button', { name: /E2E seeded message 1/ });
    await expect(message).toBeVisible();

    await revokeDelegate(request, aliceToken, delegateId);
    leakedDelegateId = 0;
    const refresh = page.locator('.sj-inbox__shared-strip').getByRole('button', { name: 'Refresh' });
    const read = page.waitForResponse((response) =>
      new URL(response.url()).pathname === '/jmap' &&
      (response.request().postData() ?? '').includes('"Email/query"'));
    await refresh.click();
    const response = await read;
    expect(response.ok()).toBe(true);
    expect((await response.json()).methodResponses).toContainEqual([
      'error', expect.objectContaining({ type: 'urn:ietf:params:jmap:error:accountNotFound' }), expect.any(String),
    ]);
    await expect(page.getByText('You no longer have access to this mailbox')).toBeVisible();
    await expect(message).toHaveCount(0);
  });

  test('read-only grant: compose/reply/forward render disabled with a tooltip', async ({ page, request }) => {
    const subject = `E2E shared-mailbox read-only ${ts}`;

    await aliceComposeAndSend(page, {
      to: TEST_USERS.alice.email, // arbitrary peer (self); keeps this spec bob-free
      subject,
      body: 'Read-only shared-mailbox danger-state check.',
    });

    const aliceToken = await apiToken(request, TEST_USERS.alice.email, TEST_USERS.alice.password);
    const delegateId = await grantDelegate(request, aliceToken, TEST_USERS.admin.email, 'read');
    leakedDelegateId = delegateId;

    await loginAs(page, TEST_USERS.admin.email, TEST_USERS.admin.password);
    await page.goto('/inbox');
    const sidebar = page.locator('.sj-mail-sidebar');
    await sidebar.getByRole('button', { name: TEST_USERS.alice.email }).click();
    await expect(page).toHaveURL(/mbx=/);
    await expect(page.locator('.sj-inbox__shared-strip')).toContainText('Read only');

    // Danger state: the global Compose button is disabled (not hidden), with a
    // tooltip explaining why.
    const composeBtn = sidebar.getByRole('button', { name: 'Compose' });
    await expect(composeBtn).toBeDisabled();
    await sidebar.locator('.sj-mail-sidebar__compose-wrap').hover();
    await expect(sidebar.getByRole('tooltip')).toHaveText(/read-only access/i);

    // Per-message Reply/Forward render disabled too (never hidden).
    await sidebar.getByRole('button', { name: 'Sent', exact: true }).click();
    await page.getByRole('button', { name: new RegExp(subject) }).first().click();
    await expect(page.getByRole('heading', { name: subject })).toBeVisible({ timeout: 10000 });
    const senderActions = page.locator('.sj-reading-body__sender-actions button');
    await expect(senderActions.first()).toBeDisabled();

    // The inline-reply box is disabled too.
    await expect(page.locator('.sj-reading-body__reply textarea')).toBeDisabled();

    await revokeDelegate(request, aliceToken, delegateId);
    leakedDelegateId = 0;
  });
});

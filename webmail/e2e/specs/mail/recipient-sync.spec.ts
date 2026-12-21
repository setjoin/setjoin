import { deepStrictEqual } from 'node:assert/strict';
import { buffer } from 'node:stream/consumers';
import { createErrorGuard } from '../../fixtures/error-guard';
import { attachErrorGuardToPage, expect, test, type Page } from '../../fixtures/test';
import { loginAs } from '../../helpers';
import { primaryAccount, recipientMailbox, requireWorkerStack } from './recipient-mail';

// #5 froze the Inbox read contract. sql/tests/local_delivery_attachments.pg
// independently distinguishes the delivered copy from Sent. Keep the binary
// expectation literal so it cannot come from the upload or download response.
type Receipt = {
  emailId: string;
  name: string;
  hex: string;
  onlineUnread: string | null;
  reconnectedUnread: string | null;
};

function checkReceipt(inboxId: string, receipt: Receipt) {
  deepStrictEqual(receipt, {
    emailId: inboxId,
    name: 'recipient.bin',
    hex: '00534a0d0a807fff00',
    onlineUnread: 'false',
    reconnectedUnread: 'false',
  });
}

type Mailbox = Awaited<ReturnType<typeof recipientMailbox>>;
type Delivery = Awaited<ReturnType<Mailbox['deliver']>>;

function inboxRow(page: Page, mail: Delivery) {
  const grid = page.getByRole('grid', { name: 'Messages' });
  const row = grid.locator(`[data-vkey=${JSON.stringify(mail.rowKey)}]`)
    .filter({ has: page.getByText(mail.subject, { exact: true }) });
  const subject = row.getByRole('button', { name: /message from / }).filter({ hasText: mail.subject });
  return {
    subject,
    async toggle(label: 'Mark read' | 'Mark unread') {
      await row.hover();
      await row.getByRole('button', { name: label, exact: true }).click();
    },
  };
}

async function observeCall(
  page: Page, mail: Delivery,
  expected: { method: 'Email/set'; seen: boolean } | { method: 'Email/changes'; sinceState: string },
) {
  const { accountId } = mail;
  const { method } = expected;
  const response = await page.waitForResponse((res) => {
    if (new URL(res.url()).pathname !== '/jmap' || res.request().method() !== 'POST') return false;
    let calls: unknown;
    try {
      calls = res.request().postDataJSON()?.methodCalls;
    } catch {
      return false;
    }
    if (!Array.isArray(calls) || calls.length !== 1 || !Array.isArray(calls[0]) || calls[0].length !== 3) return false;
    const [name, args, tag] = calls[0];
    if (name !== method || args?.accountId !== accountId || typeof tag !== 'string') return false;
    if (expected.method === 'Email/changes') return args.sinceState === expected.sinceState;
    return args.update?.[mail.id]?.keywords?.$seen === expected.seen &&
      !Array.isArray(args.update) && Object.keys(args.update).length === 1;
  }, { timeout: 10_000 });
  expect(response.status()).toBe(200);
  const [[, args, tag]] = response.request().postDataJSON().methodCalls;
  expect(args.accountId).toBe(accountId);
  const { methodResponses } = await response.json();
  expect(methodResponses).toEqual([[method, expect.objectContaining({ accountId }), tag]]);
  return { args, result: methodResponses[0][1] };
}

// Only proxy B's realtime stream. Hold the actual replacement attempt before
// it reaches setjoind so a buffered live notification cannot prove recovery.
async function observeSocket(page: Page) {
  const attached: number[] = [];
  let connections = 0;
  let closeFirst: () => Promise<void>;
  let phase: 'held' | 'released' | 'closing' = 'held';
  let resume!: () => void;
  const gate = new Promise<void>((resolve) => { resume = resolve; });
  await page.routeWebSocket('**/jmap/ws', async (client) => {
    const generation = ++connections;
    if (generation === 2) await gate;
    if (phase === 'closing' || generation > 2) {
      await client.close();
      return;
    }
    const server = client.connectToServer();
    server.onMessage((data) => {
      client.send(data);
      const frame = JSON.parse(data.toString()) as {
        '@type': string;
        attached?: { scopeKind: string; scopeId: string }[];
      };
      if (frame['@type'] === 'ScopeAttachResponse' &&
          frame.attached?.some((scope) => scope.scopeKind === 'mailbox' && scope.scopeId === 'primary')) {
        attached.push(generation);
      }
    });
    if (generation === 1) {
      closeFirst = async () => { await Promise.all([client.close(), server.close()]); };
    }
  });
  return {
    release() {
      if (phase !== 'held') throw new Error('Replacement socket already released');
      phase = 'released';
      resume();
    },
    stop() {
      const held = phase === 'held';
      phase = 'closing';
      if (held) resume();
    },
    async connected(generation: 1 | 2) {
      await expect.poll(() => attached).toEqual(generation === 1 ? [1] : [1, 2]);
      expect(connections).toBe(generation);
    },
    async disconnect() {
      await closeFirst();
      await expect.poll(() => connections).toBe(2);
    },
    expectGap() {
      expect(connections).toBe(2);
      expect(attached).toEqual([1]);
    },
  };
}

async function exerciseReceipt(
  writer: Page, observer: Page, mailbox: Mailbox, socket: Awaited<ReturnType<typeof observeSocket>>,
) {
  const mail = await mailbox.deliver();
  const a = inboxRow(writer, mail);
  const b = inboxRow(observer, mail);
  // B logged in at /apps. Replace that document and its socket after installing the route.
  await Promise.all([writer.goto('/inbox'), observer.goto('/inbox')]);
  const documents = () => Promise.all([writer, observer].map((page) => page.evaluate(() => performance.timeOrigin)));
  const initial = await documents();

  async function bothUnread(value: 'true' | 'false') {
    for (const button of [a.subject, b.subject]) {
      await expect(button).toBeVisible();
      await expect(button).toHaveAttribute('data-unread', value);
    }
  }
  async function changeRead(seen: boolean, action: () => Promise<void>) {
    const [{ args, result }] = await Promise.all([observeCall(writer, mail, { method: 'Email/set', seen }), action()]);
    expect(Object.keys(args.update)).toEqual([mail.id]);
    expect(args.update[mail.id].keywords.$seen).toBe(seen);
    expect(result.updated).toEqual({ [mail.id]: null });
    expect(result.notUpdated).toEqual({});
    expect(result.oldState).toMatch(/^[0-9]+$/);
    expect(await mailbox.readState(mail.id, seen)).toBe(result.newState);
    expect(BigInt(result.newState)).toBeGreaterThan(BigInt(result.oldState));
    return { id: Object.keys(result.updated)[0], state: result.newState as string };
  }

  await socket.connected(1);
  await bothUnread('true');
  await mailbox.rejectInvalidRead(mail.id);
  await bothUnread('true');
  const opened = await changeRead(true, () => a.subject.click());
  await bothUnread('false');
  await socket.connected(1);
  const onlineUnread = await b.subject.getAttribute('data-unread');
  await expect(writer.locator('.sj-reading-body__text')).toHaveText('Recipient fixture body.');
  const link = writer.getByRole('link', { name: 'Download recipient.bin', exact: true });
  await expect(link).toHaveAttribute('href', mail.downloadPath);
  const [download] = await Promise.all([writer.waitForEvent('download', { timeout: 10_000 }), link.click()]);
  expect(download.url()).toBe(new URL(mail.downloadPath, writer.url()).href);
  expect(await download.failure()).toBeNull();
  const bytes = await buffer(await download.createReadStream());

  const reset = await changeRead(false, () => a.toggle('Mark unread'));
  await bothUnread('true');
  await socket.connected(1);
  await socket.disconnect();
  socket.expectGap();
  await bothUnread('true');
  const read = await changeRead(true, () => a.toggle('Mark read'));
  await expect(b.subject).toHaveAttribute('data-unread', 'true');
  socket.expectGap();
  const changes = observeCall(observer, mail, { method: 'Email/changes', sinceState: reset.state });
  socket.release();
  const { args, result } = await changes;
  expect(args.sinceState).toBe(reset.state);
  expect(result.oldState).toBe(reset.state);
  expect(result.newState).toBe(read.state);
  expect(result.updated).toContain(Number(mail.id));
  await socket.connected(2);
  await bothUnread('false');
  expect(await documents()).toEqual(initial);
  checkReceipt(mail.id, {
    emailId: opened.id, name: download.suggestedFilename(), hex: bytes.toString('hex'),
    onlineUnread, reconnectedUnread: await b.subject.getAttribute('data-unread'),
  });
}

test.describe('Recipient mail @user-parallel', () => {
  test.describe.configure({ retries: 0 });
  test.use({ actionTimeout: 10_000, navigationTimeout: 15_000 });

  test('detects a Sent copy, a changed byte and stale reads', () => {
    const valid = {
      emailId: 'inbox-copy',
      name: 'recipient.bin',
      hex: '00534a0d0a807fff00',
      onlineUnread: 'false',
      reconnectedUnread: 'false',
    };
    checkReceipt('inbox-copy', valid);
    expect(() => checkReceipt('inbox-copy', { ...valid, emailId: 'sent-copy' })).toThrow();
    expect(() => checkReceipt('inbox-copy', { ...valid, hex: '00534a0d0a807ffe00' })).toThrow();
    expect(() => checkReceipt('inbox-copy', { ...valid, onlineUnread: 'true' })).toThrow();
    expect(() => checkReceipt('inbox-copy', { ...valid, reconnectedUnread: 'true' })).toThrow();
  });

  test('downloads the Inbox bytes and converges on read online and after reconnect', async ({
    page, browser, workerUser, baseURL, ignoreHTTPSErrors,
  }, info) => {
    requireWorkerStack(baseURL, workerUser, info);
    const accountId = await primaryAccount(page, workerUser.email);
    const mailbox = await recipientMailbox(page, workerUser.email, accountId);
    const context = await browser.newContext({
      baseURL, ignoreHTTPSErrors, serviceWorkers: 'block', storageState: { cookies: [], origins: [] },
    });
    const guard = createErrorGuard();
    const bind = (newPage: Page) => attachErrorGuardToPage(newPage, guard);
    const errors: unknown[] = [];
    let socket: Awaited<ReturnType<typeof observeSocket>> | undefined;
    try {
      context.on('page', bind);
      context.pages().forEach(bind);
      const observer = await context.newPage();
      await loginAs(observer, workerUser.email, workerUser.password);
      expect(await primaryAccount(observer, workerUser.email)).toBe(accountId);
      socket = await observeSocket(observer);
      await exerciseReceipt(page, observer, mailbox, socket);
    } catch (error) {
      errors.push(error);
    } finally {
      socket?.stop();
      try {
        await context.close();
      } catch (error) {
        errors.push(error);
      } finally {
        context.off('page', bind);
      }
      await mailbox.cleanup(errors);
      try {
        guard.assertClean({ testPassed: errors.length === 0 && info.errors.length === 0 });
      } catch (error) {
        errors.push(error);
      }
    }
    if (errors.length === 1) throw errors[0];
    if (errors.length) throw new AggregateError(errors, 'Recipient mail check and teardown failed');
  });
});

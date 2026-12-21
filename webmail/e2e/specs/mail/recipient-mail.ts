import { createHash, randomUUID } from 'node:crypto';
import { expect, type Page, type TestInfo, type WorkerUser } from '../../fixtures/test';
import { WORKER_USERS } from '../../fixtures/test-data';
import { psql } from '../../helpers';

const MAIL = 'urn:ietf:params:jmap:mail';
const bytes = Buffer.from([0, 83, 74, 13, 10, 128, 127, 255, 0]);
const attachment = {
  blobId: createHash('sha256').update(bytes).digest('hex'),
  name: 'recipient.bin',
  type: 'application/octet-stream',
  size: bytes.length,
};

export function requireWorkerStack(baseURL: string | undefined, user: WorkerUser, info: TestInfo) {
  expect(info.project.name).toBe('user-parallel');
  expect(info.config.workers).toBeLessThanOrEqual(WORKER_USERS.length);
  expect(user.email).toBe(`e2e-w${info.parallelIndex}@test.local`);
  expect(baseURL).toBe(process.env.E2E_SERVER ?? 'http://localhost:8080');
  const origin = new URL(baseURL!);
  expect(['localhost', '127.0.0.1', '[::1]']).toContain(origin.hostname);
  expect(origin.protocol).toMatch(/^https?:$/);
  expect(origin.username + origin.password).toBe('');
  expect(psql("SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname=current_database()"))
    .toBe('setjoin-disposable-test-db');
}

export async function primaryAccount(page: Page, email: string): Promise<string> {
  const session = await page.request.get('/.well-known/jmap', { maxRedirects: 0 });
  expect(session.status()).toBe(200);
  const { primaryAccounts, username } = await session.json();
  expect(username).toBe(email);
  expect(primaryAccounts[MAIL]).toMatch(/^[1-9][0-9]*$/);
  return primaryAccounts[MAIL];
}

// Only the worker's personal mailbox. Keep the draft, Sent and Inbox identities
// separate even when delivery is local to the sender (local_delivery_attachments.pg).
export async function recipientMailbox(page: Page, email: string, accountId: string) {
  const subject = `E2E recipient user-parallel ${randomUUID()}`;
  const owned = new Map<string, string>();

  async function call(method: string, args: Record<string, unknown>) {
    const response = await page.request.post('/jmap', {
      maxRedirects: 0,
      data: {
        using: ['urn:ietf:params:jmap:core', MAIL, 'urn:ietf:params:jmap:submission'],
        methodCalls: [[method, { accountId, ...args }, 'fixture']],
      },
    });
    expect(response.status(), method).toBe(200);
    const { methodResponses } = await response.json();
    expect(methodResponses).toEqual([[method, expect.objectContaining({ accountId }), 'fixture']]);
    return methodResponses[0][1];
  }

  const folders = await call('Mailbox/get', { properties: ['id', 'role'] });
  function folder(role: string): string {
    const matches = folders.list.filter((box: { role: string }) => box.role === role);
    expect(matches, role).toHaveLength(1);
    expect(matches[0].id).toMatch(/^[1-9][0-9]*$/);
    return matches[0].id;
  }
  const inbox = folder('inbox');
  const sent = folder('sent');
  const drafts = folder('drafts');
  const trash = folder('trash');

  async function message(id: string) {
    const result = await call('Email/get', {
      ids: [id], properties: ['id', 'subject', 'threadId', 'mailboxIds', 'attachments', 'keywords'],
    });
    expect(result.list).toEqual([expect.objectContaining({ id, subject })]);
    return { row: result.list[0], state: result.state as string };
  }

  async function absent(id: string) {
    const result = await call('Email/get', { ids: [id], properties: ['id'] });
    expect(result.list).toEqual([]);
    expect(result.notFound).toEqual([id]);
    owned.delete(id);
  }

  async function remove(id: string) {
    const expectedFolder = owned.get(id);
    if (!expectedFolder) throw new Error('Refusing to remove an untracked message');
    const { row } = await message(id);
    // First destroy moves the message to Trash. The second tombstones it.
    const destroy = async () => {
      const result = await call('Email/set', { destroy: [id] });
      expect(result.destroyed).toEqual([id]);
      expect(result.notDestroyed).toEqual({});
    };
    if (!row.mailboxIds[trash]) {
      expect(row.mailboxIds[expectedFolder]).toBe(true);
      await destroy();
      expect((await message(id)).row.mailboxIds[trash]).toBe(true);
    }
    await destroy();
    await absent(id);
  }

  async function deliver() {
    expect((await call('Email/query', { filter: { subject } })).ids).toEqual([]);
    const upload = await page.request.put(`/api/blobs/${attachment.blobId}`, {
      maxRedirects: 0, headers: { 'Content-Type': attachment.type }, data: bytes,
    });
    expect(upload.ok()).toBe(true);
    const created = await call('Email/set', {
      create: { draft: {
        subject, from: [{ email }], to: [{ email }], mailboxIds: { [drafts]: true },
        textBody: [{ partId: 'text', type: 'text/plain' }],
        bodyValues: { text: { partId: 'text', value: 'Recipient fixture body.' } },
        attachments: [attachment],
      } },
    });
    expect(created.notCreated).toEqual({});
    const draftId: string = created.created.draft.id;
    expect(draftId).toMatch(/^[1-9][0-9]*$/);
    owned.set(draftId, drafts);
    const submission = await call('EmailSubmission/set', { create: { send: { emailId: draftId } } });
    expect(submission.notCreated).toEqual({});
    const sentId: string = submission.created.send.id;
    expect(sentId).toMatch(/^[1-9][0-9]*$/);
    expect(sentId).not.toBe(draftId);
    expect(submission.created.send).toMatchObject({ emailId: draftId, heldForApproval: false });
    owned.set(sentId, sent);
    await absent(draftId);

    const delivered = await call('Email/query', { filter: { inMailbox: inbox, subject } });
    expect(delivered.ids).toHaveLength(1);
    const id: string = delivered.ids[0];
    expect(id).toMatch(/^[1-9][0-9]*$/);
    expect([draftId, sentId]).not.toContain(id);
    const { row } = await message(id);
    expect(row.mailboxIds[inbox]).toBe(true);
    owned.set(id, inbox);
    expect(row.attachments).toEqual([expect.objectContaining(attachment)]);
    expect(row.threadId).toEqual(expect.any(String));
    expect(row.threadId).not.toBe('');
    expect((await message(sentId)).row.mailboxIds[sent]).toBe(true);
    // Remove Sent before opening the conversation. Its card must never supply
    // the downloaded attachment or trigger the read acknowledgement.
    await remove(sentId);
    return {
      id, subject, accountId, rowKey: `row:${row.threadId}:${id}`,
      downloadPath: `/jmap/download/${accountId}/${attachment.blobId}/recipient.bin?type=application/octet-stream`,
    };
  }

  async function readState(id: string, seen: boolean) {
    const { row, state } = await message(id);
    expect(row.mailboxIds[inbox]).toBe(true);
    expect(row.keywords.$seen).toBe(seen);
    expect(state).toMatch(/^[0-9]+$/);
    return state;
  }

  async function rejectInvalidRead(id: string) {
    // #5 baseline mark-read-invalid-seen and its reviewed #263 divergence
    // require an ID-keyed empty updated object and unchanged email state.
    const before = await readState(id, false);
    const rejection = await call('Email/set', { update: { [id]: { keywords: { $seen: '' } } } });
    expect(rejection.updated).toEqual({});
    expect(rejection.notUpdated).toEqual({ [id]: { type: 'invalidArguments', description: 'Update failed' } });
    expect(rejection.oldState).toBe(before);
    expect(rejection.newState).toBe(before);
    expect(await readState(id, false)).toBe(before);
  }

  async function cleanup(errors: unknown[]) {
    for (const id of owned.keys()) {
      try {
        await remove(id);
      } catch (error) {
        errors.push(error);
      }
    }
  }

  return { deliver, readState, rejectInvalidRead, cleanup };
}

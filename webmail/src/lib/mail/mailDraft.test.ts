import { describe, expect, it, vi } from 'vitest';
import { mailDraftLease, mailDraftOpen, mailDraftReplace, type MailDraftSession } from './mailDraft';

const call = vi.hoisted(() => vi.fn());
vi.mock('$lib/jmap/client', () => ({ jmapCall: call }));

const accountId = 'team';
const session: MailDraftSession = {
	id: 'session', messageId: 'draft', receivedAt: '2026-08-01T12:00:00Z',
	contentRevision: '2', leaseEpoch: '1', leaseExpiresAt: '2026-08-01T12:05:00Z',
};
const open = () => mailDraftOpen({
	accountId, messageId: session.messageId, receivedAt: session.receivedAt, finalSenderAddress: 'team@example.test',
});

function replyWith(responses: (method: string, id: string) => unknown[]) {
	call.mockImplementationOnce(async ([[method, args, id]]: [[string, { operationId: string }, string]]) => {
		expect(args.operationId).toBe(id);
		return { methodResponses: responses(method, id) };
	});
}

describe('shared draft receipts', () => {
	it('accepts the matching open, lease and replacement responses', async () => {
		replyWith((_, id) => [['MailDraft/open', session, id]]);
		await expect(open()).resolves.toEqual(session);
		replyWith((_, id) => [['MailDraft/lease', { ...session, accountId, operationId: id }, id]]);
		await expect(mailDraftLease({ accountId, session, action: 'renew', reason: 'editing' }))
			.resolves.toMatchObject(session);
		const next = { ...session, messageId: 'replacement', contentRevision: '3' };
		replyWith((_, id) => [['MailDraft/replace', next, id]]);
		await expect(mailDraftReplace({ accountId, session, draft: {} })).resolves.toEqual(next);
	});

	it('rejects an unrelated method, stale call ID or ambiguous receipt', async () => {
		replyWith((_, id) => [['MailDraft/replace', session, id]]);
		await expect(open()).rejects.toThrow('Mismatched draft response');
		replyWith(method => [[method, session, 'earlier-call']]);
		await expect(mailDraftLease({ accountId, session, action: 'renew', reason: 'editing' }))
			.rejects.toThrow('Mismatched draft response');
		replyWith((method, id) => [[method, session, id], ['error', { type: 'forbidden' }, id]]);
		await expect(mailDraftReplace({ accountId, session, draft: {} })).rejects.toThrow('Mismatched draft response');
	});

	it('rejects conflicting scope and malformed successes, and preserves method errors', async () => {
		for (const changes of [
			{ accountId: 'other' }, { operationId: 'other' }, { id: ' ' }, { leaseEpoch: null }, { leaseExpiresAt: undefined },
		]) {
			replyWith((method, id) => [[method, { ...session, ...changes }, id]]);
			await expect(open()).rejects.toThrow('Invalid draft response');
		}
		replyWith((method, id) => [[method, { ...session, id: 'other-session' }, id]]);
		await expect(mailDraftReplace({ accountId, session, draft: {} })).rejects.toThrow('Invalid draft response');
		replyWith((_, id) => [['error', session, id]]);
		await expect(open()).rejects.toThrow('Invalid draft response');
		replyWith((_, id) => [['error', { type: 'forbidden' }, id]]);
		await expect(open()).rejects.toThrow('forbidden');
	});
});

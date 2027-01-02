import { describe, expect, it, vi } from 'vitest';
import { mailDraftLease, mailDraftOpen, mailDraftReplace, type MailDraftSession } from './mailDraft';

const call = vi.hoisted(() => vi.fn());
vi.mock('$lib/jmap/client', () => ({ jmapCall: call }));

const accountId = 'team';
const session: MailDraftSession = {
	id: 'session', messageId: 'draft', receivedAt: '2026-08-01T12:00:00Z',
	contentRevision: '2', leaseEpoch: '1', leaseExpiresAt: '2026-08-01T12:05:00Z',
	leaseHolderUserId: '19', finalSenderAddress: 'team@example.test',
};
const lease = {
	accountId, id: session.id, contentRevision: '2', leaseEpoch: '1',
	leaseHolderUserId: '19', leaseExpiresAt: '2026-08-01T12:06:00Z', state: '3', replayed: false,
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
		replyWith((_, id) => [['MailDraft/lease', lease, id]]);
		await expect(mailDraftLease({ accountId, session, action: 'renew', reason: 'editing' }))
			.resolves.toEqual({ ...session, ...lease });
		const next = { ...session, messageId: 'replacement', contentRevision: '3' };
		replyWith((_, id) => [['MailDraft/replace', next, id]]);
		await expect(mailDraftReplace({ accountId, session, draft: {} })).resolves.toEqual(next);
	});

	it('accepts a released lease with a null holder and expiry', async () => {
		const released = { ...lease, leaseHolderUserId: null, leaseExpiresAt: null };
		replyWith((_, id) => [['MailDraft/lease', released, id]]);
		await expect(mailDraftLease({ accountId, session, action: 'release', reason: 'closing' }))
			.resolves.toEqual({ ...session, ...released });
	});

	it.each(['renew', 'handoff', 'takeover'] as const)('requires a non-empty expiry for %s', async action => {
		const input = { accountId, session, action, reason: 'editing', targetUserId: action === 'handoff' ? '20' : undefined };
		const active = action === 'renew' ? lease : { ...lease, leaseEpoch: '2', leaseHolderUserId: '20' };
		replyWith((_, id) => [['MailDraft/lease', active, id]]);
		await expect(mailDraftLease(input)).resolves.toEqual({ ...session, ...active });
		for (const leaseExpiresAt of [null, undefined, ' ', 123]) {
			replyWith((_, id) => [['MailDraft/lease', { ...active, leaseExpiresAt }, id]]);
			await expect(mailDraftLease(input)).rejects.toThrow('Invalid draft response');
		}
	});

	it('rejects incomplete releases and malformed or unrelated lease receipts', async () => {
		for (const changes of [{ leaseHolderUserId: null, leaseExpiresAt: undefined }, { leaseExpiresAt: null }]) {
			replyWith((_, id) => [['MailDraft/lease', { ...lease, ...changes }, id]]);
			await expect(mailDraftLease({ accountId, session, action: 'release', reason: 'closing' }))
				.rejects.toThrow('Invalid draft response');
		}
		for (const changes of [
			{ accountId: 'other' }, { accountId: undefined }, { id: 'other' }, { operationId: 'other' },
			{ leaseHolderUserId: null }, { leaseEpoch: ' ' }, { contentRevision: 2 }, { state: '' }, { replayed: 'false' },
		]) {
			replyWith((_, id) => [['MailDraft/lease', { ...lease, ...changes }, id]]);
			await expect(mailDraftLease({ accountId, session, action: 'renew', reason: 'editing' }))
				.rejects.toThrow('Invalid draft response');
		}
	});

	it('still requires message identity, timestamp and expiry on open and replace', async () => {
		for (const changes of [{ messageId: undefined }, { receivedAt: ' ' }, { leaseExpiresAt: null }]) {
			replyWith((method, id) => [[method, { ...session, ...changes }, id]]);
			await expect(open()).rejects.toThrow('Invalid draft response');
			replyWith((method, id) => [[method, { ...session, ...changes }, id]]);
			await expect(mailDraftReplace({ accountId, session, draft: {} })).rejects.toThrow('Invalid draft response');
		}
	});

	it('rejects an unrelated method, stale call ID or ambiguous receipt', async () => {
		replyWith((_, id) => [['MailDraft/replace', session, id]]);
		await expect(open()).rejects.toThrow('Mismatched draft response');
		replyWith(method => [[method, lease, 'earlier-call']]);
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

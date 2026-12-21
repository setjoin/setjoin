import { describe, expect, it, vi } from 'vitest';
import type { JmapMethodResponse } from '$lib/types/jmap';
import { beginSend, confirmedEdit, createdItem, MailWriteIssue, sendBlocked } from './mailWrite';

let generation = 0;
vi.mock('$lib/offline/personalSession', () => ({
	captureMailLogin() {
		const ticket = generation;
		return () => ticket === generation;
	},
}));

// #756 binds a visible result to the initiating login and exact JMAP items.
describe('mail write receipts', () => {
	it('does not release a new login’s gesture from a late finally', () => {
		const prior = beginSend('draft')!;
		expect(beginSend('draft')).toBeNull();
		generation++;
		const next = beginSend('draft')!;
		prior('failed');
		expect(sendBlocked('draft')).toBe(true);
		next('unknown');
		expect(beginSend('draft')).toBeNull();
		generation++;
		expect(sendBlocked('draft')).toBe(false);
	});

	it('accepts exactly the requested update IDs and account', () => {
		const result = { kind: 'online' as const, response: { accountId: 'shared', updated: { a: null, b: null } } };
		expect(confirmedEdit(result, ['a', 'b'], 'shared')).toBeNull();
		expect(() => confirmedEdit(result, ['a'], 'shared')).toThrow();
		expect(() => confirmedEdit(result, ['a', 'b'], 'other')).toThrow();
		expect(() => confirmedEdit({ offline: true }, ['a'], null)).toThrow();
		expect(() => confirmedEdit({ kind: 'unknown' }, ['a'], null)).toThrow();
		expect(() => confirmedEdit({ kind: 'queued', offline: true, operation: 'create' }, ['a'], null)).toThrow();
	});

	// #756. The gateway reports one own, ID-keyed null per successful
	// Email/set update. A partial or contradictory result cannot authorize cleanup.
	const denied = { type: 'forbidden', description: 'Access denied' };
	const key = 'a';
	const edit = (response: unknown, ids = [key]) =>
		confirmedEdit({ kind: 'online', response: response as JmapMethodResponse }, ids, null);
	const create = (response: unknown) => createdItem(response as JmapMethodResponse, key, 'Unconfirmed');

	function issue(action: () => unknown): MailWriteIssue {
		try {
			action();
		} catch (error) {
			expect(error).toBeInstanceOf(MailWriteIssue);
			return error as MailWriteIssue;
		}
		throw new Error('Expected an uncertain or rejected receipt');
	}

	it('preserves complete gateway updates, creation, approval and empty companion buckets', () => {
		const empty = { created: {}, updated: {}, destroyed: [], notCreated: {}, notUpdated: {}, notDestroyed: {} };
		expect(edit({ ...empty, updated: { a: null, b: null } }, ['b', 'a'])).toBeNull();
		const item = { id: '42' };
		expect(create({ created: { a: item }, notCreated: {} })).toEqual(item);
		const held = { id: '73', emailId: '42', heldForApproval: true };
		expect(create({ ...empty, created: { a: held } })).toEqual(held);
	});

	it('keeps the code and description of a single definitive rejection', () => {
		const expected = { reason: 'rejected', code: denied.type, message: denied.description };
		expect(issue(() => edit({ updated: {}, notUpdated: { a: denied } }))).toMatchObject({
			reason: 'rejected', code: denied.type,
		});
		expect(issue(() => create({ created: {}, notCreated: { a: denied } }))).toMatchObject(expected);
	});

	// JMAP Set returns a result per key. A thread is refused as a whole
	// only when every requested operation has the same definite outcome.
	it.each(['forbidden', 'accountNotFound', 'notFound'])('preserves every matching refusal of type %s', type => {
		const notUpdated = { a: { type }, b: { type, description: 'private context' } };
		for (const ids of [['a', 'b'], ['b', 'a']]) {
			const failure = issue(() => edit({ notUpdated, updated: {} }, ids));
			expect(failure).toMatchObject({ reason: 'rejected', code: type });
			expect(failure.message).not.toContain('private context');
		}
	});

	it.each([
		{ notUpdated: { a: denied, b: { type: 'notFound' } } },
		{ notUpdated: { a: denied, b: { ...denied, description: [] } } },
		{ notUpdated: { a: denied, b: { ...denied, addresses: [1] } } },
		{ notUpdated: { a: denied, b: { type: ' ' } } },
		{ notUpdated: { a: denied, other: denied } },
		{ updated: { a: null }, notUpdated: { a: denied } },
		{ updated: { b: null }, notUpdated: { a: denied } },
		{ notUpdated: { a: denied } },
		{ updated: { a: null } },
	])('treats incomplete or mixed thread outcomes as unknown regardless of order, case %#', (response) => {
		for (const ids of [['a', 'b'], ['b', 'a']]) {
			expect(issue(() => edit(response, ids)).reason).toBe('unknown');
		}
	});

	it.each([
		{ updated: { a: null }, notUpdated: { a: denied } },
		{ notUpdated: { a: denied, other: denied } },
		{ notUpdated: { a: denied }, created: { other: { id: '2' } } },
		{ updated: { a: null }, notDestroyed: { other: denied } },
		{ updated: { a: null }, destroyed: ['other'] },
		{ updated: { a: {} } },
		{ updated: ['a'] },
		{ updated: { a: null }, notUpdated: [] },
		{ updated: { a: null }, created: false },
		{ notUpdated: { a: { type: '  ' } } },
		{ notUpdated: { a: 'forbidden' } },
	])('does not treat an ambiguous update as a refusal or success, case %#', (response) => {
		expect(issue(() => edit(response)).reason).toBe('unknown');
	});

	it.each([
		{ created: { a: { id: '1' } }, notCreated: { a: denied } },
		{ created: { other: { id: '1' } }, notCreated: { a: denied } },
		{ notCreated: { a: denied, other: denied } },
		{ notCreated: { a: denied }, updated: { other: null } },
		{ created: { a: { id: '1' } }, notUpdated: { other: denied } },
		{ created: { a: { id: '1' } }, destroyed: ['other'] },
		{ created: { a: { id: '1' } }, notDestroyed: { other: denied } },
		{ created: { a: { id: '1' } }, notCreated: [] },
		{ created: { a: { id: '1' } }, destroyed: {} },
		{ notCreated: { a: { type: '', description: 'forbidden' } } },
		{ notCreated: { a: { description: 'forbidden' } } },
		{ notCreated: { a: [] } },
	])('does not turn an ambiguous creation into permission to remove a draft, case %#', (response) => {
		expect(issue(() => create(response)).reason).toBe('unknown');
	});

	it('rejects a missing, foreign, empty, or ambiguous create acknowledgement', () => {
		const samples: Record<string, { id: string }>[] = [
			{}, { other: { id: 'id' } }, { k: { id: '' } }, { k: { id: '1' }, other: { id: '2' } },
		];
		for (const created of samples) {
			expect(() => createdItem({ created }, 'k', 'unconfirmed')).toThrow();
		}
		expect(() => createdItem({ created: { k: { id: '1' } }, notCreated: {
			k: { type: 'overQuota', description: '' },
		} }, 'k', 'unconfirmed')).toThrow();
	});
});

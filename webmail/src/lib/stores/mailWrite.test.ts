import { describe, expect, it, vi } from 'vitest';
import { beginSend, confirmedEdit, createdItem, sendBlocked } from './mailWrite';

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

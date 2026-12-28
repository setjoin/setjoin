import { describe, expect, it } from 'vitest';
import { delegationPreview, type SharedMailboxSnapshot } from './preview';

const mailbox: SharedMailboxSnapshot = {
	name: 'Support', fullAccess: true, sendAs: false, sendOnBehalf: false
};

describe('delegationPreview', () => {
	it.each([
		[false, false, false], [true, false, false],
		[false, true, false], [true, true, false],
		[false, false, true], [true, false, true],
		[false, true, true], [true, true, true]
	] as const)('keeps full=%s, as=%s, behalf=%s independent of Sent settings', (fullAccess, sendAs, sendOnBehalf) => {
		for (const [copyAs, copyBehalf] of [[true, true], [true, false], [false, true], [false, false]]) {
			const view = delegationPreview(Object.freeze({
				name: 'Support', fullAccess, sendAs, sendOnBehalf,
				messageCopyForSentAsEnabled: copyAs,
				messageCopyForSendOnBehalfEnabled: copyBehalf
			}));
			expect(view?.permissions).toEqual([
				{ key: 'fullAccess', granted: fullAccess, sentCopy: null },
				{ key: 'sendAs', granted: sendAs, sentCopy: copyAs ? 'on' : 'off' },
				{ key: 'sendOnBehalf', granted: sendOnBehalf, sentCopy: copyBehalf ? 'on' : 'off' }
			]);
		}
	});

	it('does not infer send grants or copy flags from legacy discovery', () => {
		const legacy = {
			...mailbox, legacy: true, delegatedSentPolicy: 'both',
			inlineDelegatedSubmission: true, sendAsAliases: ['Support']
		};
		expect(delegationPreview(legacy)).toEqual({
			name: 'Support', legacy: true,
			permissions: [
				{ key: 'fullAccess', granted: true, sentCopy: null },
				{ key: 'sendAs', granted: false, sentCopy: 'unknown' },
				{ key: 'sendOnBehalf', granted: false, sentCopy: 'unknown' }
			]
		});
	});

	it('keeps a known flag when its sibling is absent, inherited or malformed', () => {
		const inherited = Object.create({ messageCopyForSentAsEnabled: true }) as SharedMailboxSnapshot;
		const partial = Object.assign(inherited, mailbox, { messageCopyForSendOnBehalfEnabled: false });
		expect(delegationPreview(partial)?.permissions.map(row => row.sentCopy)).toEqual([null, 'unknown', 'off']);

		for (const value of [null, undefined, 'true', 1, 'false', {}]) {
			const first = { ...mailbox, messageCopyForSendOnBehalfEnabled: true };
			Object.defineProperty(first, 'messageCopyForSentAsEnabled', { value });
			expect(delegationPreview(first)?.permissions.map(row => row.sentCopy)).toEqual([null, 'unknown', 'on']);
			const second = { ...mailbox, messageCopyForSentAsEnabled: false };
			Object.defineProperty(second, 'messageCopyForSendOnBehalfEnabled', { value });
			expect(delegationPreview(second)?.permissions.map(row => row.sentCopy)).toEqual([null, 'off', 'unknown']);
		}
	});

	it('withdraws incomplete, malformed or revoked snapshots', () => {
		expect(delegationPreview(null)).toBeNull();
		expect(delegationPreview({ ...mailbox, revoked: true })).toBeNull();
		expect(delegationPreview({ ...mailbox, name: '   ' })).toBeNull();
		expect(delegationPreview({ ...mailbox, name: 'Support\u202e' })).toBeNull();
		for (const key of ['fullAccess', 'sendAs', 'sendOnBehalf']) {
			const invalid = { ...mailbox };
			Reflect.deleteProperty(invalid, key);
			expect(delegationPreview(invalid)).toBeNull();
			Object.defineProperty(invalid, key, { value: 'true' });
			expect(delegationPreview(invalid)).toBeNull();
		}
	});
});

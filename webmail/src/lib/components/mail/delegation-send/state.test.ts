import { describe, expect, it } from 'vitest';
import { createPreview, previewDelegation } from './state';

describe('EX13-05 delegation preview', () => {
	it('starts with no grants and independent copy settings for each preview', () => {
		const first = createPreview();
		const second = createPreview();
		first.grants.fullAccess = true;
		first.copyToDelegator.sendAs = false;
		expect(second).toEqual({
			grants: { fullAccess: false, sendAs: false, sendOnBehalf: false },
			destination: 'both',
			copyToDelegator: { sendAs: true, sendOnBehalf: true }
		});
	});

	it('keeps FullAccess and both send grants independent in all eight combinations', () => {
		for (const fullAccess of [false, true]) {
			for (const sendAs of [false, true]) {
				for (const sendOnBehalf of [false, true]) {
					const grants = { fullAccess, sendAs, sendOnBehalf };
					const result = previewDelegation({ ...createPreview(), grants });
					expect(result.canManage).toBe(fullAccess);
					expect(result.sending).toEqual([
						{ mode: 'sendAs', granted: sendAs, canSend: sendAs, policy: 'both' },
						{ mode: 'sendOnBehalf', granted: sendOnBehalf, canSend: sendOnBehalf, policy: 'both' }
					]);
				}
			}
		}
	});

	it.each([
		['both', true, 'both'],
		['both', false, 'delegate_only'],
		['shared_only', true, 'shared_only'],
		['shared_only', false, 'blocked'],
		['delegate_only', true, 'delegate_only'],
		['delegate_only', false, 'delegate_only']
	] as const)('applies %s with the selected copy flag set to %s', (destination, enabled, policy) => {
		for (const mode of ['sendAs', 'sendOnBehalf'] as const) {
			const input = {
				grants: { fullAccess: false, sendAs: true, sendOnBehalf: true },
				destination,
				copyToDelegator: { sendAs: true, sendOnBehalf: true, [mode]: enabled }
			};
			const before = structuredClone(input);
			const result = previewDelegation(input);
			expect(result.sending.find(row => row.mode === mode)).toEqual({
				mode, granted: true, policy, canSend: policy !== 'blocked'
			});
			expect(result.sending.find(row => row.mode !== mode)).toMatchObject({
				granted: true, canSend: true, policy: destination
			});
			expect(input).toEqual(before);
		}
	});

	it('keeps a blocked copy policy separate from a missing grant', () => {
		const input = createPreview();
		input.destination = 'shared_only';
		input.copyToDelegator.sendOnBehalf = false;
		const { sending } = previewDelegation(input);
		expect(sending).toEqual([
			{ mode: 'sendAs', granted: false, canSend: false, policy: 'shared_only' },
			{ mode: 'sendOnBehalf', granted: false, canSend: false, policy: 'blocked' }
		]);
	});
});

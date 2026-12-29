import { describe, expect, it } from 'vitest';
import {
	createNativeMacroState, executeNativeMacro, previewNativeMacro,
	type NativeMacroAccess, type NativeMacroState
} from './nativeMacroActions';

// Synthetic expectations only. No reference Office run has been performed.
const owner = { tenantId: 'sample', actorId: 'operator' };
const post = {
	macro: 'PostExpenseTotal', idempotencyKey: 'run-1', reportId: 'expenses-1', amountsCents: [125, 375]
} as const;
const notify = {
	...post, macro: 'PostAndNotifyExpenseTotal', idempotencyKey: 'run-2', recipientId: 'finance'
} as const;
const write = { action: 'write-total', reportId: post.reportId, approverId: 'manager' } as const;
const outbound = {
	action: 'notify', reportId: post.reportId, recipientId: notify.recipientId, approverId: 'controller'
} as const;
const access: NativeMacroAccess = {
	...owner, outboxLimit: 1,
	grants: [
		{ ...write, macro: post.macro },
		{ ...write, macro: notify.macro },
		{ ...outbound, macro: notify.macro }
	]
};
const initial = createNativeMacroState(owner);

function confirmation(state: NativeMacroState) {
	if (!state.pending) throw new Error('Expected a pending review');
	return { preview: state.pending, confirmed: true };
}

function expectUnchanged(before: NativeMacroState, after: NativeMacroState) {
	expect(after.reports).toBe(before.reports);
	expect(after.outbox).toBe(before.outbox);
	expect(after.receipts).toBe(before.receipts);
	expect(after.pending).toBeNull();
}

describe('native expense workflows', () => {
	it('previews the input, sum, previous value, ordered scopes and approvers without applying effects', () => {
		const input = { ...notify, amountsCents: [125, 375] };
		const dryRun = previewNativeMacro(initial, input, access);
		input.amountsCents[0] = 900;
		expect(dryRun.pending).toEqual({
			...owner, ...notify, previousTotalCents: null,
			calculation: { action: 'sum-cents', totalCents: 500 },
			effects: [write, outbound], legacyCodeExecuted: false
		});
		expect(dryRun.reports).toBe(initial.reports);
		expect(dryRun.outbox).toBe(initial.outbox);
		expect(dryRun.receipts).toBe(initial.receipts);
		expect(initial.audit).toEqual([]);
		expect(dryRun.audit[0].outcome).toBe('preview');
		const approval = confirmation(dryRun);
		const applied = executeNativeMacro(dryRun, access, approval);
		expect(applied.pending).toBeNull();
		expect(applied.receipts).toEqual([dryRun.pending]);
		expect(applied.reports).toEqual([{ reportId: post.reportId, totalCents: 500 }]);
		expect(applied.outbox).toEqual([{ reportId: post.reportId, totalCents: 500, recipientId: 'finance' }]);
		expect(applied.audit[1]).toEqual({
			...owner, macro: notify.macro, idempotencyKey: notify.idempotencyKey,
			outcome: 'applied', effects: [write, outbound], failedStep: null, legacyCodeExecuted: false
		});
		for (const value of [
			approval.preview, approval.preview.amountsCents, approval.preview.calculation,
			approval.preview.effects, ...approval.preview.effects, applied, applied.reports,
			...applied.reports, applied.outbox, ...applied.outbox, applied.receipts, applied.audit, ...applied.audit
		]) expect(Object.isFrozen(value)).toBe(true);
	});

	it('requires explicit confirmation of the exact current review and consumes it on refusal', () => {
		const first = previewNativeMacro(initial, post, access);
		const next = previewNativeMacro(first, post, access);
		const approval = confirmation(next);
		for (const choice of [null, { ...approval, confirmed: false }]) {
			const refused = executeNativeMacro(next, access, choice);
			expectUnchanged(next, refused);
			expect(refused.audit.at(-1)?.outcome).toBe('unconfirmed');
			expectUnchanged(refused, executeNativeMacro(refused, access, approval));
		}
		for (const choice of [confirmation(first), { ...approval, preview: { ...approval.preview } }]) {
			const stale = executeNativeMacro(next, access, choice);
			expectUnchanged(next, stale);
			expect(stale.audit.at(-1)?.outcome).toBe('stale-preview');
		}
	});

	it('rejects unknown workflows, extra instructions, malformed identifiers and invalid cents', () => {
		for (const input of [
			null, { ...notify, macro: 'AutoOpen' }, { ...post, actions: ['notify'] },
			{ ...post, recipientId: 'finance' }, { ...post, idempotencyKey: '' },
			{ ...notify, recipientId: 'finance\n' }, { ...post, reportId: 'a\u0000b' },
			{ ...notify, get macro() { throw new Error('Unexpected accessor'); } },
			...[[0.1], [-1], ['2'], [NaN], [Infinity], [], Array<number>(1), Array<number>(1001).fill(0)]
				.map(amountsCents => ({ ...post, amountsCents }))
		]) {
			const result = previewNativeMacro(initial, input, access);
			expectUnchanged(initial, result);
			expect(result.audit[0].outcome).toBe('invalid-input');
		}
		const overflow = previewNativeMacro(initial, { ...post, amountsCents: [Number.MAX_SAFE_INTEGER, 1] }, access);
		expectUnchanged(initial, overflow);
		expect(overflow.audit[0]).toMatchObject({ outcome: 'overflow', failedStep: 'sum-cents' });
	});

	it('uses the recorded amount count and retires the previous review on inspection failure', () => {
		const prior = previewNativeMacro(initial, post, access);
		const oversized = new Proxy(Array<number>(1001).fill(1), {
			get: (items, key) => key === 'length' ? 1 : Reflect.get(items, key)
		});
		const revoked = Proxy.revocable(post, {});
		revoked.revoke();
		for (const input of [{ ...post, amountsCents: oversized }, revoked.proxy]) {
			const result = previewNativeMacro(prior, input, access);
			expectUnchanged(prior, result);
			expect(result.audit.at(-1)?.outcome).toBe('invalid-input');
			expect(executeNativeMacro(result, access, confirmation(prior)).audit.at(-1)?.outcome).toBe('stale-preview');
		}
		const amountsCents = Array<number>(1000).fill(1);
		expect(previewNativeMacro(initial, { ...post, amountsCents }, access).pending?.calculation.totalCents).toBe(1000);
	});

	it('requires exactly one approval per macro, report and recipient, including at execution', () => {
		const dryRun = previewNativeMacro(initial, notify, access);
		const [postGrant, writeGrant, notifyGrant] = access.grants;
		const rejectedGrants: NativeMacroAccess['grants'][] = [
			[postGrant, notifyGrant], [writeGrant], [writeGrant, notifyGrant, notifyGrant],
			[writeGrant, { ...notifyGrant, reportId: 'expenses-2' }],
			[writeGrant, { ...outbound, macro: notify.macro, recipientId: 'other' }],
			[writeGrant, { ...notifyGrant, approverId: 'bad\tid' }]
		];
		for (const grants of rejectedGrants) {
			const restricted = { ...access, grants };
			const denied = previewNativeMacro(initial, notify, restricted);
			expectUnchanged(initial, denied);
			expect(denied.audit[0].outcome).toBe('permission-denied');
			const revoked = executeNativeMacro(dryRun, restricted, confirmation(dryRun));
			expectUnchanged(dryRun, revoked);
			expect(revoked.audit.at(-1)?.outcome).toBe('permission-denied');
		}
		const replaced = { ...access, grants: [writeGrant, { ...notifyGrant, approverId: 'replacement' }] };
		const denied = executeNativeMacro(dryRun, replaced, confirmation(dryRun));
		expectUnchanged(dryRun, denied);
		expect(denied.audit.at(-1)).toMatchObject({ outcome: 'permission-denied', failedStep: 'notify' });
	});

	it('rejects tenant and actor changes before preview or confirmation', () => {
		const dryRun = previewNativeMacro(initial, post, access);
		for (const other of [{ ...access, tenantId: 'other' }, { ...access, actorId: 'other' }]) {
			expectUnchanged(initial, previewNativeMacro(initial, post, other));
			const rejected = executeNativeMacro(dryRun, other, confirmation(dryRun));
			expectUnchanged(dryRun, rejected);
			expect(rejected.audit.at(-1)).toMatchObject({ outcome: 'wrong-identity', actorId: null });
		}
	});

	it('discards a staged overwrite on outbox failure and permits a freshly reviewed retry', () => {
		const first = previewNativeMacro(initial, { ...post, amountsCents: [42] }, access);
		const saved = executeNativeMacro(first, access, confirmation(first));
		expect(saved.reports).toEqual([{ reportId: post.reportId, totalCents: 42 }]);
		expect(saved.outbox).toEqual([]);
		const next = previewNativeMacro(saved, notify, access);
		expect(next.pending?.previousTotalCents).toBe(42);
		const failed = executeNativeMacro(next, { ...access, outboxLimit: 0 }, confirmation(next));
		expectUnchanged(saved, failed);
		expect(failed.audit.at(-1)).toMatchObject({
			outcome: 'rolled-back', failedStep: 'notify', effects: [write, outbound]
		});
		const retry = previewNativeMacro(failed, notify, access);
		const applied = executeNativeMacro(retry, access, confirmation(retry));
		expect(applied.reports).toEqual([{ reportId: post.reportId, totalCents: 500 }]);
		expect(applied.outbox).toHaveLength(1);
		expect(applied.receipts).toHaveLength(2);
		expect(applied.audit.map(entry => entry.outcome)).toEqual([
			'preview', 'applied', 'preview', 'rolled-back', 'preview', 'applied'
		]);
	});

	it('replays an exact request once authorized and rejects key reuse even for equal totals', () => {
		const dryRun = previewNativeMacro(initial, notify, access);
		const applied = executeNativeMacro(dryRun, access, confirmation(dryRun));
		const duplicate = executeNativeMacro(applied, access, confirmation(dryRun));
		expectUnchanged(applied, duplicate);
		expect(duplicate.audit.at(-1)?.outcome).toBe('replayed');
		const revoked = executeNativeMacro(applied, { ...access, grants: [] }, confirmation(dryRun));
		expectUnchanged(applied, revoked);
		expect(revoked.audit.at(-1)?.outcome).toBe('permission-denied');
		const replay = previewNativeMacro(applied, { ...notify }, access);
		expectUnchanged(applied, replay);
		expect(replay.audit.at(-1)?.outcome).toBe('replayed');
		const denied = previewNativeMacro(applied, notify, { ...access, grants: [] });
		expect(denied.audit.at(-1)?.outcome).toBe('permission-denied');
		for (const changed of [
			{ ...notify, amountsCents: [375, 125] }, { ...post, idempotencyKey: notify.idempotencyKey }
		]) {
			const conflict = previewNativeMacro(applied, changed, access);
			expectUnchanged(applied, conflict);
			expect(conflict.audit.at(-1)?.outcome).toBe('key-conflict');
		}
	});
});

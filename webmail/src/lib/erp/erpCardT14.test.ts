import { describe, expect, it } from 'vitest';
import {
	erpCardT14,
	evaluateErpCardT14 as evaluate,
	type ErpCardT14Input,
	type PaymentObservation,
	type PaymentSample,
	type PaymentScreen,
	type T12Decision
} from './erpCardT14';

const asOfMs = Date.parse('2024-06-15T12:00:00Z');
const originalSampleKeys = Array.from({ length: 24 }, (_, i) => `sample-${i + 1}`);
const sample: PaymentSample = {
	sampleKey: 'sample-9', model: 'account.payment', ownerId: 12,
	entryId: 'draft-payments', effectiveViewId: 'payment-form', companyId: 7,
	language: 'zh', temporaryRowKey: 'row-2', revision: 4,
	action: 'select-draft-journal', originalJournalId: 11, selectedJournalId: 13,
	warningId: 'journal-change', originalControlId: 'journal-picker',
	replacementControlId: 'journal-list'
};
const t12: T12Decision = {
	receiptId: 'grant-8', decidedByOwnerId: 12, sample: { ...sample },
	decision: 'approved', destination: null, role: 'payment-clerk', status: 'active',
	validFromMs: asOfMs - 1000, expiresAtMs: asOfMs + 1000,
	paymentAllowed: false, reconciliationAllowed: false
};
const unchanged: PaymentObservation['readback'] = {
	journalId: 11, revision: 4, state: 'draft', dirty: false,
	draftWrites: 0, payments: 0, reconciliations: 0
};
const saved: PaymentObservation = {
	receiptId: 'replacement-save', outcome: 'saved', role: 'payment-clerk',
	permission: 'allow', selectedJournalId: 13, selectedJournalCompanyId: 7,
	warningShown: 'journal-change', acknowledged: true,
	readback: { ...unchanged, journalId: 13, revision: 5, draftWrites: 1 }
};
const cancelled: PaymentObservation = {
	...saved, receiptId: 'replacement-cancel', outcome: 'cancelled',
	acknowledged: false, readback: unchanged
};
const denied: PaymentObservation = {
	receiptId: 'replacement-deny', outcome: 'denied', role: 'viewer',
	permission: 'deny', selectedJournalId: null, selectedJournalCompanyId: null,
	warningShown: null, acknowledged: false, readback: unchanged
};
const replacement: PaymentScreen = {
	side: 'replacement', screenId: 'screen-b', t12ReceiptId: t12.receiptId,
	grid: { ...sample }, controlId: 'journal-list', entryVisible: true, controlUsable: true,
	capabilities: ['selection', 'permissions', 'warning', 'cancel', 'readback'],
	observations: [saved, cancelled, denied]
};
const original: PaymentScreen = {
	...replacement, side: 'original', screenId: 'screen-a', controlId: 'journal-picker',
	grid: { ...sample },
	observations: replacement.observations.map((row) => ({
		...row, receiptId: `original-${row.outcome}`
	}))
};
const input: ErpCardT14Input = {
	asOfMs, originalSampleKeys, sample, t12, screens: [original, replacement]
};

function blocked(patch: Partial<ErpCardT14Input>, reason: string) {
	const result = evaluate({ ...input, ...patch });
	expect(result).toMatchObject({ ...erpCardT14, status: 'blocked', evidence: null });
	expect(result.missing).toContain(reason);
	expect(Object.isFrozen(result.missing)).toBe(true);
}

function rejectScreen(patch: Partial<PaymentScreen>, reason: string) {
	blocked({ screens: [original, { ...replacement, ...patch }] }, reason);
}

function rejectObservation(row: PaymentObservation, patch: Partial<PaymentObservation>) {
	const observations = replacement.observations.map((item) =>
		item === row ? { ...item, ...patch } : item);
	rejectScreen({ observations }, `replacement-${row.outcome}`);
}

describe('T14 Stage-0 synthetic payment form comparison', () => {
	it('keeps the original denominator and both sets of receipts with rollout OFF', () => {
		const result = evaluate({ ...input, screens: [replacement, original] });
		expect(result).toMatchObject({
			card: 'T14', enabled: false, g0Status: 'no-go', liveVerification: 'pending',
			status: 'synthetic-match', denominator: 24, sampleKey: 'sample-9', missing: [],
			evidence: {
				t12ReceiptId: 'grant-8',
				sample: {
					grid: { entryId: 'draft-payments', model: 'account.payment', revision: 4 },
					originalControlId: 'journal-picker', replacementControlId: 'journal-list'
				},
				original: { saved: 'original-saved', cancelled: 'original-cancelled', denied: 'original-denied' },
				replacement: { saved: 'replacement-save', cancelled: 'replacement-cancel', denied: 'replacement-deny' }
			}
		});
	});

	it('detaches and freezes the complete result without taking ownership of fixture objects', () => {
		const source = { ...sample, extra: { value: 1 } };
		const screen = { ...replacement };
		const fixture = { ...input, sample: source, screens: [original, screen] };
		const result = evaluate(fixture);
		if (!result.evidence) throw new Error('Expected paired synthetic evidence');
		for (const value of [erpCardT14, result, result.missing, result.evidence, result.evidence.sample,
			result.evidence.sample.grid, result.evidence.original, result.evidence.replacement]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		for (const value of [fixture, fixture.screens, source, source.extra, screen,
			screen.observations, saved, saved.readback, t12, t12.sample]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		expect(source).toEqual({ ...sample, extra: { value: 1 } });
		source.revision = 9;
		screen.screenId = 'changed';
		expect(result.evidence.sample.grid.revision).toBe(4);
		expect(result.evidence.sample.grid).not.toHaveProperty('extra');
		expect(result.evidence.replacement.screenId).toBe('screen-b');
	});

	it('rejects sample substitution, duplicate keys, invalid IDs and unsafe revisions', () => {
		blocked({ originalSampleKeys: originalSampleKeys.slice(1) }, 'original-sample');
		blocked({ originalSampleKeys: [...originalSampleKeys.slice(1), 'sample-2'] }, 'original-sample');
		for (const patch of [
			{ sampleKey: 'sample-25' }, { ownerId: 0 }, { companyId: NaN }, { entryId: ' ' },
			{ effectiveViewId: 'view\n' }, { temporaryRowKey: '' }, { warningId: ' bad' },
			{ originalJournalId: -1 }, { selectedJournalId: 11 }, { selectedJournalId: Infinity },
			{ revision: 1.5 }, { revision: Number.MAX_SAFE_INTEGER }, { revision: NaN },
			{ replacementControlId: sample.originalControlId }, { model: 'other' },
			{ language: 'unknown' }, { action: 'pay' }, { action: 'reconcile' }
		]) {
			blocked({ sample: { ...sample, ...patch } as PaymentSample }, 'original-sample');
		}
	});

	it('requires the original owner to approve this exact T12 scope', () => {
		blocked({ t12: null }, 't12-owner-receipt');
		blocked({ t12: { ...t12, receiptId: '' } }, 't12-owner-receipt');
		blocked({ t12: { ...t12, decidedByOwnerId: 8 } }, 't12-owner-receipt');
		for (const patch of [
			{ sampleKey: 'sample-8' }, { ownerId: 6 }, { revision: 3 }, { companyId: 5 },
			{ replacementControlId: 'other' }, { selectedJournalId: 14 }
		]) {
			blocked({ t12: { ...t12, sample: { ...sample, ...patch } } }, 't12-owner-receipt');
		}
	});

	it('keeps pauses and redirects on hold and records the destination', () => {
		for (const decision of ['paused', 'redirected'] as const) {
			const hold = { ...t12, decision, destination: 'scope-review' };
			expect(evaluate({ ...input, t12: hold })).toMatchObject({
				status: 'blocked', sampleKey: sample.sampleKey, destination: 'scope-review',
				missing: [decision], evidence: null
			});
			blocked({ t12: { ...hold, destination: null } }, 'destination');
		}
	});

	it('fails closed on grant conflicts, unknown enums and invalid or expired times', () => {
		for (const patch of [
			{ status: 'revoked' }, { status: 'expired' }, { status: 'unknown' },
			{ decision: 'unreviewed' }, { destination: 'other' }, { role: 'viewer' },
			{ paymentAllowed: true }, { reconciliationAllowed: true },
			{ validFromMs: NaN }, { validFromMs: asOfMs + 1 }, { expiresAtMs: Infinity },
			{ expiresAtMs: asOfMs }
		]) {
			blocked({ t12: { ...t12, ...patch } as T12Decision }, 't12-grant');
		}
		for (const clock of [NaN, -Infinity, t12.expiresAtMs]) blocked({ asOfMs: clock }, 't12-grant');
	});

	it('requires independent screens, a matching GRID and usable controls on both sides', () => {
		blocked({ screens: [original] }, 'paired-screens');
		blocked({ screens: [original, original] }, 'paired-screens');
		rejectScreen({ screenId: original.screenId }, 'paired-screens');
		rejectScreen({ side: 'other' as PaymentScreen['side'] }, 'paired-screens');
		rejectScreen({ t12ReceiptId: 'unrelated' }, 'replacement-entry-or-grid');
		for (const patch of [
			{ sampleKey: 'sample-2' }, { companyId: 3 }, { revision: 3 }, { entryId: 'other' },
			{ effectiveViewId: 'other' }, { temporaryRowKey: 'row-9' }, { warningId: 'other' }
		]) {
			rejectScreen({ grid: { ...sample, ...patch } }, 'replacement-entry-or-grid');
		}
		rejectScreen({ controlId: original.controlId }, 'replacement-control');
		const screens = [
			{ ...original, entryVisible: false },
			{ ...replacement, controlUsable: false, capabilities: ['selection'] as const }
		];
		expect(evaluate({ ...input, screens }).missing).toEqual(expect.arrayContaining([
			'original-entry-or-grid', 'replacement-control', 'replacement-permissions',
			'replacement-warning', 'replacement-cancel', 'replacement-readback'
		]));
		rejectScreen({ capabilities: [...replacement.capabilities, 'warning'] }, 'replacement-capabilities');
	});

	it('rejects missing, duplicated, unknown and contradictory observations', () => {
		rejectScreen({ observations: [saved, denied] }, 'replacement-observations');
		rejectScreen({ observations: [saved, cancelled, cancelled] }, 'replacement-denied');
		rejectObservation(saved, { outcome: 'posted' as PaymentObservation['outcome'] });
		rejectObservation(saved, { receiptId: '' });
		rejectObservation(saved, { receiptId: 'original-saved' });
		rejectObservation(denied, { receiptId: saved.receiptId });
		rejectObservation(saved, { receiptId: t12.receiptId });
		rejectObservation(saved, { role: 'viewer' });
		rejectObservation(denied, { permission: 'allow' });
		rejectObservation(denied, { selectedJournalId: 13 });
	});

	it('checks selection, warnings, acknowledgement and exact draft readback', () => {
		for (const row of [saved, cancelled]) {
			rejectObservation(row, { selectedJournalId: 14 });
			rejectObservation(row, { selectedJournalCompanyId: 5 });
			rejectObservation(row, { warningShown: null });
			rejectObservation(row, { acknowledged: !row.acknowledged });
		}
		for (const patch of [{ revision: 4 }, { revision: 6 }, { journalId: 11 }, { draftWrites: 2 }]) {
			rejectObservation(saved, { readback: { ...saved.readback, ...patch } });
		}
	});

	it('requires zero residue on cancel and denial and zero financial effects in all cases', () => {
		for (const row of [cancelled, denied]) {
			for (const patch of [{ journalId: 13 }, { draftWrites: 1 }, { revision: 5 }, { dirty: true }]) {
				rejectObservation(row, { readback: { ...unchanged, ...patch } });
			}
		}
		for (const row of [saved, cancelled, denied]) {
			for (const patch of [{ payments: 1 }, { reconciliations: 1 }, { payments: NaN },
				{ revision: Infinity }, { state: 'posted' as const }]) {
				rejectObservation(row, { readback: { ...row.readback, ...patch } as PaymentObservation['readback'] });
			}
		}
	});
});

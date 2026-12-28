import { describe, expect, it } from 'vitest';
import { validateGate } from './gate';
import type { Decisions, WorkOrder } from './gate';
import { sampleContext as context, sampleOrder as order } from './sample';

const clear: Decisions = {
	approval: 'approved',
	quality: 'passed',
	maintenance: 'operational'
};

function evaluate(changes: Partial<WorkOrder>, decisions: Decisions = clear) {
	return validateGate(context, { ...order, ...changes }, decisions);
}

describe('production release gate', () => {
	it('returns only the reviewed references and leaves the input intact', () => {
		const snapshot = structuredClone(order);
		const decisions = Object.freeze({ ...clear });
		expect(validateGate(context, snapshot, decisions)).toStrictEqual({
			kind: 'ready',
			preview: {
				orderId: 'WO-204', revision: 'B', ecoId: 'ECO-18',
				checkId: 'QC-53', equipmentId: 'MX-07'
			}
		});
		expect(snapshot).toStrictEqual(order);
	});

	it('reports all outstanding checks in workflow order', () => {
		expect(evaluate({}, { approval: 'pending', quality: 'unchecked', maintenance: 'unknown' }))
			.toStrictEqual({ kind: 'blocked', blockers: ['pending', 'unchecked', 'unknown'] });
		expect(evaluate({}, { approval: 'rejected', quality: 'failed', maintenance: 'servicing' }))
			.toStrictEqual({ kind: 'blocked', blockers: ['rejected', 'failed', 'servicing'] });
	});

	it.each([
		{ approval: 'rejected' },
		{ quality: 'failed' },
		{ maintenance: 'servicing' }
	] as const)('blocks independently on %o', (change) => {
		expect(evaluate({}, { ...clear, ...change }).kind).toBe('blocked');
	});

	it('requires maintenance coverage strictly beyond the planned start', () => {
		const due = order.equipment.maintenanceDueAt;
		expect(evaluate({ startAt: due - 1 }).kind).toBe('ready');
		for (const startAt of [due, due + 1]) {
			expect(evaluate({ startAt })).toStrictEqual({ kind: 'blocked', blockers: ['due'] });
		}
	});

	it('fails closed on invalid times, blank identifiers and unrelated evidence', () => {
		const invalid: Partial<WorkOrder>[] = [
			{ startAt: Number.NaN },
			{ startAt: Number.MAX_SAFE_INTEGER },
			{ equipment: { ...order.equipment, maintenanceDueAt: Infinity } },
			{ id: ' ' },
			{ quality: { ...order.quality, id: '' } },
			{ ecoId: 'other' },
			{ equipmentId: 'other' },
			{ eco: { ...order.eco, revision: 'A' } },
			{ quality: { ...order.quality, revision: 'A' } },
			{ quality: { ...order.quality, orderId: 'other' } }
		];
		for (const changes of invalid) {
			expect(evaluate(changes)).toStrictEqual({ kind: 'unavailable' });
		}
	});

	it('rejects absent permission and empty or foreign session scope', () => {
		for (const changes of [
			{ canReview: false }, { reviewerId: '' }, { reviewerId: ' reviewer' },
			{ companyId: '' }, { tenantId: ' ' },
			{ tenantId: 'other' }, { companyId: 'other' }
		]) {
			expect(validateGate({ ...context, ...changes }, order, clear))
				.toStrictEqual({ kind: 'unavailable' });
		}
	});

	it('withholds details when a record is revoked or belongs to another tenant or company', () => {
		for (const change of [{ revoked: true }, { companyId: 'other' }, { tenantId: 'other' }]) {
			expect(evaluate(change)).toStrictEqual({ kind: 'unavailable' });
			for (const key of ['eco', 'quality', 'equipment'] as const) {
				expect(evaluate({ [key]: { ...order[key], ...change } }))
					.toStrictEqual({ kind: 'unavailable' });
			}
		}
	});
});

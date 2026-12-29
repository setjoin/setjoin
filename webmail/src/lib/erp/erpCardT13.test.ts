import { describe, expect, it } from 'vitest';
import {
	evaluateErpCardT13, type T13Line, type T13Scenario, type T13Step, type T13Trace
} from './erpCardT13';

const scope = {
	sampleKey: 'sample-13', entryId: 'purchase-form', viewId: 'view-2', orderId: 'order-4',
	companyId: 'company-1', role: 'buyer', language: 'zh', revision: 30
} as const;
const t12 = {
	receiptId: 't12-1', ownerId: 'owner-1', scope, decision: 'retest', destination: null,
	sampleKeys: Array.from({ length: 24 }, (_, i) => 'sample-' + (i + 1)),
	serverObservationCount: 79, archiveReceiptId: 'archive-1'
} as const;
const grant = {
	receiptId: 'grant-1', ownerId: t12.ownerId, scope, permission: 'retest-original',
	validFrom: '2024-06-01', expiresOn: '2024-07-01', revoked: false
} as const;
const day = '2024-06-15';
const next = '2024-06-18';
const first: T13Line = {
	key: 'row-1', savedId: 'line-1', kind: 'ordinary', productId: 'product-1',
	quantity: 2, plannedDate: day, sectionLabel: null
};
const heading: T13Line = {
	key: 'row-2', savedId: 'line-2', kind: 'section', productId: null,
	quantity: null, plannedDate: null, sectionLabel: 'Supplies'
};
const draft: T13Line = {
	...first, key: 'tmp-3', savedId: null, kind: 'unsaved', productId: 'product-2', quantity: 5
};
const warning = { lineKey: draft.key, code: 'pack-size', message: 'Check pack size' } as const;
const linked = { ...first, plannedDate: next };
const saved = { ...draft, kind: 'ordinary', savedId: 'line-3', plannedDate: next } as const;
const persisted = [linked, heading, saved] as const;

function trace(side: 'original' | 'candidate'): T13Trace {
	function step(action: T13Step['action'], revision: number, orderDate: string,
		lines: readonly T13Line[], warnings: T13Step['warnings'] = []): T13Step {
		return { action, revision, orderDate, lines, warnings, receiptId: side + '-' + revision };
	}
	return {
		scope,
		controls: [
			{ field: 'product', type: 'relation', relation: 'product', defaultValue: null, writable: true },
			{ field: 'quantity', type: 'number', relation: null, defaultValue: 1, writable: true },
			{ field: 'sectionLabel', type: 'text', relation: null, defaultValue: '', writable: true },
			{ field: 'orderDate', type: 'date', relation: null, defaultValue: day, writable: true },
			{ field: 'plannedDate', type: 'date', relation: null, defaultValue: null, writable: false }
		],
		steps: [
			step('ordinary', 31, day, [first]),
			step('section', 32, day, [first, heading]),
			step('unsaved', 33, day, [first, heading, draft], [warning]),
			step('date-change', 34, next, [linked, heading, { ...draft, plannedDate: next }]),
			step('save', 35, next, persisted),
			step('reopen', 36, next, persisted),
			step('edit', 37, next, [linked, heading, { ...saved, quantity: 8 }]),
			step('undo', 38, next, persisted)
		]
	};
}

const original = trace('original');
const candidate = trace('candidate');
const scenario: T13Scenario = { asOf: day, t12, grant, original, candidate };
const off = { enabled: false, g0Status: 'no-go', liveVerification: 'pending' } as const;

function changeStep(source: T13Trace, action: T13Step['action'], patch: Partial<T13Step>): T13Trace {
	return { ...source, steps: source.steps.map(s => s.action === action ? { ...s, ...patch } : s) };
}

function blocked(patch: Partial<T13Scenario>, reason: string) {
	expect(evaluateErpCardT13({ ...scenario, ...patch })).toMatchObject({ ...off, status: 'blocked', reason });
}

function different(changed: T13Trace, at: string, issue: string) {
	expect(evaluateErpCardT13({ ...scenario, candidate: changed })).toMatchObject({
		...off, status: 'different', differences: [{ at, issue }]
	});
}

describe('T13 Stage-0 owner and original sample boundary', () => {
	it('requires a current, explicit grant for the exact form and company', () => {
		blocked({ grant: null }, 'grant');
		for (const patch of [
			{ receiptId: '' }, { ownerId: 'owner-2' }, { revoked: true },
			{ expiresOn: day }, { validFrom: next }, { expiresOn: '2024-06-31' },
			{ scope: { ...scope, companyId: 'company-2' } }, { scope: { ...scope, revision: 29 } },
			{ permission: 'view' as typeof grant.permission }
		]) blocked({ grant: { ...grant, ...patch } }, 'grant');
		blocked({ asOf: '2024-02-30' }, 'grant');
	});

	it('retains the destination and stops for both non-retest decisions', () => {
		for (const decision of ['pause', 'rescope'] as const) {
			const result = evaluateErpCardT13({
				...scenario, grant: null, t12: { ...t12, decision, destination: 'owner-review' }
			});
			expect(result).toEqual({ ...off, status: 'blocked', reason: decision, destination: 'owner-review' });
			expect(Object.isFrozen(result)).toBe(true);
		}
		blocked({ t12: { ...t12, destination: 'owner-review' } }, 't12');
		blocked({ t12: { ...t12, decision: 'unknown' as typeof t12.decision } }, 't12');
	});

	it('preserves the 24 original keys, selected entry and separate 79-observation archive', () => {
		const rest = t12.sampleKeys.filter(key => key !== scope.sampleKey);
		for (const patch of [
			{ sampleKeys: rest }, { sampleKeys: [...rest, 'replacement'] },
			{ sampleKeys: [...t12.sampleKeys.slice(1), scope.sampleKey] },
			{ receiptId: '' }, { archiveReceiptId: ' ' }, { serverObservationCount: 78 as 79 },
			{ scope: { ...scope, entryId: 'invalid entry' } },
			{ scope: { ...scope, role: 'admin' as 'buyer' } },
			{ scope: { ...scope, language: 'unknown' as 'zh' } },
			{ scope: { ...scope, revision: Number.NaN } }
		]) blocked({ t12: { ...t12, ...patch } }, 't12');
		blocked({ candidate: { ...candidate, steps: [] } }, 'trace');
	});

	it('locks both endpoints to the same authorized scope', () => {
		for (const patch of [
			{ entryId: 'alternate' }, { sampleKey: 'sample-14' }, { companyId: 'company-2' },
			{ orderId: 'order-5' }, { viewId: 'view-3' }, { revision: 29 },
			{ role: 'viewer' as 'buyer' }, { language: 'en' as const }
		]) {
			const changed = { ...scope, ...patch };
			blocked({ original: { ...original, scope: changed } }, 'scope');
			blocked({ candidate: { ...candidate, scope: changed } }, 'scope');
		}
	});
});

describe('T13 synthetic purchase form comparison', () => {
	it('stays off after a match and detects all three independent negative controls', () => {
		const result = evaluateErpCardT13(scenario);
		expect(result).toEqual({
			...off, status: 'synthetic-match', differences: [],
			checks: { wrongRelation: true, lostWarning: true, lostLine: true }
		});
	});

	it('compares field metadata by key and rejects missing or duplicate controls', () => {
		const [product, ...rest] = candidate.controls;
		for (const patch of [
			{ type: 'text' as const }, { relation: 'vendor' }, { defaultValue: 'product-9' }, { writable: false }
		]) {
			different({ ...candidate, controls: [...rest, { ...product, ...patch }] }, 'product', Object.keys(patch)[0]);
		}
		blocked({ candidate: { ...candidate, controls: rest } }, 'trace');
		blocked({ candidate: { ...candidate, controls: [...rest, rest[0]] } }, 'trace');
	});

	it('rejects matching traces that edit a read-only control', () => {
		for (const field of ['orderDate', 'quantity'] as const) {
			const controls = original.controls.map(c => c.field === field ? { ...c, writable: false } : c);
			blocked({ original: { ...original, controls }, candidate: { ...candidate, controls } }, 'reference');
			different({ ...candidate, controls }, field, 'writable');
		}
	});

	it('locates transient differences even if both final snapshots agree', () => {
		different(changeStep(candidate, 'ordinary', { lines: [{ ...first, productId: 'product-9' }] }), 'ordinary', 'line');
		different(changeStep(candidate, 'section', { lines: [first, first] }), 'section', 'line');
		different(changeStep(candidate, 'unsaved', { warnings: [] }), 'unsaved', 'warning');
		different(changeStep(candidate, 'unsaved', { warnings: [{ ...warning, message: 'Changed' }] }), 'unsaved', 'warning');
		different(changeStep(candidate, 'date-change', { lines: [linked, heading, draft] }), 'date-change', 'line');
		different(changeStep(candidate, 'date-change', { orderDate: day }), 'date-change', 'date');
		different(changeStep(candidate, 'save', { lines: [linked, heading, { ...saved, key: 'other' }] }), 'save', 'line');
		different(changeStep(candidate, 'reopen', { lines: [linked, heading] }), 'reopen', 'line');
		different(changeStep(candidate, 'edit', { lines: persisted }), 'edit', 'line');
		different(changeStep(candidate, 'undo', { lines: candidate.steps[6].lines }), 'undo', 'line');
	});

	it('rejects stale or duplicate edits and missing or replayed receipts', () => {
		blocked({ candidate: changeStep(candidate, 'edit', { revision: 36 }) }, 'trace');
		blocked({ original: changeStep(original, 'edit', { revision: Infinity }) }, 'trace');
		blocked({ original: changeStep(original, 'undo', { action: 'edit' }) }, 'trace');
		blocked({ candidate: changeStep(candidate, 'save', { action: 'unknown' as T13Step['action'] }) }, 'trace');
		for (const receiptId of ['', 'bad id', grant.receiptId, 'candidate-36', 'original-35']) {
			blocked({ candidate: changeStep(candidate, 'save', { receiptId }) }, 'receipt');
		}
	});

	it('rejects matching corrupt evidence on both sides', () => {
		for (const patch of [
			{ lines: [first, heading, { ...draft, quantity: Number.NaN }] },
			{ lines: [first, heading, { ...draft, quantity: Infinity }] },
			{ lines: [first, heading, { ...draft, key: first.key }] },
			{ lines: [first, heading, { ...draft, kind: 'unknown' as T13Line['kind'] }] },
			{ warnings: [] }, { warnings: [warning, { ...warning, message: 'Contradiction' }] }
		]) {
			blocked({
				original: changeStep(original, 'unsaved', patch),
				candidate: changeStep(candidate, 'unsaved', patch)
			}, 'reference');
		}
		for (const action of ['save', 'reopen', 'undo'] as const) {
			const patch = { lines: [linked, heading] };
			blocked({ original: changeStep(original, action, patch), candidate: changeStep(candidate, action, patch) }, 'reference');
		}
	});

	it('freezes only the detached report and preserves the supplied observations', () => {
		const lines = [linked, heading];
		const changed = changeStep(candidate, 'reopen', { lines });
		const before = JSON.stringify(changed);
		const result = evaluateErpCardT13({ ...scenario, candidate: changed });
		if (!('differences' in result)) throw new Error('Expected a comparison');
		for (const value of [result, result.checks, result.differences, result.differences[0]]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		for (const value of [scope, grant, t12, original, original.steps, changed, lines, heading, warning]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		expect(JSON.stringify(changed)).toBe(before);
		lines.push(saved);
		expect(result.differences).toEqual([{ at: 'reopen', issue: 'line' }]);
		expect(evaluateErpCardT13({ ...scenario, candidate: changed }).status).toBe('synthetic-match');
	});
});

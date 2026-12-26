import { describe, expect, it } from 'vitest';
import {
	evaluatePurchaseWorkbenchEdit as evaluate,
	type PurchaseAccess,
	type PurchaseAction,
	type PurchaseReadback,
	type PurchaseRow,
	type PurchaseSaveReceipt,
	type PurchaseScope,
	type PurchaseWorkbenchEdit,
} from './erpPurchaseWorkbenchEdit';

const p2 = {
	sampleKey: 'p2-purchase-1', viewId: 'grid-1', language: 'zh', organizationId: 'org-1',
	subjectId: 'buyer-1', deviceId: 'device-1', companyId: 'company-1', orderId: 'order-1',
	role: 'buyer', membershipRevision: 4, selectionGeneration: 2, fieldRevision: 3,
} as const satisfies PurchaseScope;
const retest = { receiptId: 'retest-1', purpose: 'T26', scope: p2 } as const;
const grant = {
	scope: p2, expiresOn: '2024-07-01', revoked: false,
	surfaces: ['form', 'query', 'action', 'download'],
	fields: ['productId', 'quantity', 'unitPriceMinor', 'plannedDate', 'title'],
} as const;
const access: PurchaseAccess = { current: p2, today: '2024-06-15', orderRevision: 7, grant };
const first = {
	kind: 'line', key: 'line-1', productId: 'item-1', quantity: 2,
	unitPriceMinor: 100, plannedDate: '2024-06-18',
} as const;
const last = { ...first, key: 'line-2', productId: 'item-2', quantity: 1 };
const original = {
	orderId: p2.orderId, companyId: p2.companyId, revision: 7, rows: [first, last], totalMinor: 300,
} as const satisfies PurchaseReadback;
const fixture = { p2, retest, original, access, steps: [] } as const satisfies PurchaseWorkbenchEdit;

function step(sequence: number, action: PurchaseAction, current = access) {
	return { sequence, action, access: current } as const;
}

function replay(...steps: PurchaseWorkbenchEdit['steps']) {
	return evaluate({ ...fixture, steps });
}

const edited = { ...first, quantity: 3, plannedDate: '2024-06-20' };
const section = { kind: 'section', key: 'tmp-heading', title: 'Supplies' } as const;
const added = { ...first, key: 'tmp-item', productId: 'item-3' };
const edit = step(0, { kind: 'edit', row: edited, control: 'generic' });
const insertSection = step(1, { kind: 'insert', index: 1, row: section, control: 'generic' });
const insertLine = step(2, { kind: 'insert', index: 2, row: added, control: 'business-with-fallback' });
const link = { kind: 'link', key: added.key, unitPriceMinor: 125, warning: 'price-changed' } as const;
const draftSteps = [edit, insertSection, insertLine, step(3, link)] as const;
const mapping = [
	{ temporary: section.key, persistent: 'section-1' },
	{ temporary: added.key, persistent: 'line-3' },
] as const;
const savedSection = { ...section, key: 'section-1' };
const savedLine = { ...added, key: 'line-3', unitPriceMinor: 125 };
const readback = {
	...original, revision: 8, rows: [edited, savedSection, savedLine, last], totalMinor: 650,
} as const;
const receipt = {
	receiptId: 'save-1', scope: p2, baseRevision: 7, sequence: 4, mapping, readback,
} as const satisfies PurchaseSaveReceipt;
const save = step(4, { kind: 'save', receipt });
const afterSave = { ...access, orderRevision: 8 };

describe('T26.AC1 synthetic P2 retest', () => {
	it('stays off and holds the original sample separate from product results', () => {
		const result = replay(...draftSteps, save);
		expect(result).toMatchObject({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending', reason: 'ready',
			saved: readback,
		});
		expect(original.rows).toEqual([first, last]);
		expect(original.totalMinor).toBe(300);
		expect(Object.isFrozen(p2)).toBe(false);
		expect(Object.isFrozen(original.rows)).toBe(false);
	});

	it('requires the original scope and a matching T26 receipt before opening', () => {
		for (const invalid of [
			{ ...retest, receiptId: '' }, { ...retest, scope: { ...p2, sampleKey: 'different' } },
			{ ...retest, scope: { ...p2, viewId: 'other' } }, { ...retest, purpose: 'T42' }, null,
		]) {
			expect(evaluate({ ...fixture, retest: invalid as typeof retest })).toMatchObject({
				reason: 'p2', draft: null, saved: null, enabled: false,
			});
		}
	});

	it.each(['', ' ', 'bad id', 'buyer\n', '../other', 'x'.repeat(65)])('rejects invalid ID %j', (subjectId) => {
		expect(evaluate({ ...fixture, p2: { ...p2, subjectId } }).reason).toBe('p2');
	});

	it('rejects ambiguous or untrusted original rows, totals and revisions', () => {
		for (const order of [
			{ ...original, rows: [first, { ...last, key: first.key }] },
			{ ...original, rows: [first, { ...last, key: 'tmp-old' }] },
			{ ...original, companyId: 'other' }, { ...original, orderId: 'other' },
			{ ...original, totalMinor: 301 }, { ...original, totalMinor: NaN },
			{ ...original, revision: 6 }, { ...original, revision: Infinity },
		]) {
			expect(evaluate({ ...fixture, original: order }).reason).toBe('original');
		}
	});
});

describe('T26.AC2 synthetic purchase line edits', () => {
	it('preserves interleaved rows, persistent identities, date and total through save and refresh', () => {
		const draft = replay(...draftSteps);
		expect(draft.draft).toEqual({
			rows: [edited, section, { ...added, unitPriceMinor: 125 }, last],
			totalMinor: 650, dirty: true, warnings: [{ key: added.key, warning: 'price-changed' }],
		});
		expect(draft.saved).toEqual(original);
		const result = replay(...draftSteps, save, step(5, { kind: 'refresh', readback }, afterSave));
		expect(result).toMatchObject({
			reason: 'ready', sequence: 5, mapping, saved: readback,
			draft: { rows: readback.rows, dirty: false, totalMinor: 650, warnings: [] },
		});
	});

	it('ignores late and repeated linkage without replacing newer values or warnings', () => {
		const newer = { ...added, quantity: 5 };
		const result = replay(edit, insertSection, insertLine,
			step(3, { kind: 'edit', row: newer, control: 'generic' }),
			step(3, link), step(4, { ...link, warning: 'delivery-delay', unitPriceMinor: 80 }),
			step(4, link));
		expect(result).toMatchObject({
			reason: 'ready', ignoredLinks: 2, sequence: 5,
			draft: { totalMinor: 800, warnings: [{ key: added.key, warning: 'delivery-delay' }] },
		});
		expect(result.draft?.rows[2]).toEqual({ ...newer, unitPriceMinor: 80 });
		expect(replay(edit, step(1, link)).reason).toBe('invalid-edit');
		expect(replay(edit, edit).reason).toBe('stale');
	});

	it('cancels to the last save and invalidates outstanding edits and temporary keys', () => {
		const cancel = step(4, { kind: 'cancel' });
		expect(replay(...draftSteps, cancel, step(3, link))).toMatchObject({
			reason: 'ready', ignoredLinks: 1, draft: { rows: original.rows, dirty: false, warnings: [] },
		});
		expect(replay(...draftSteps, cancel, step(5, insertSection.action)).reason).toBe('invalid-edit');
		const changed = step(5, { kind: 'edit', row: { ...savedSection, title: 'New' }, control: 'generic' }, afterSave);
		expect(replay(...draftSteps, save, changed, step(6, { kind: 'cancel' }, afterSave)))
			.toMatchObject({ mapping, draft: { rows: readback.rows, dirty: false } });
	});

	it('keeps unsaved rows and warnings on refresh or failed save', () => {
		const before = replay(...draftSteps);
		expect(replay(...draftSteps, step(4, { kind: 'refresh', readback: original })))
			.toMatchObject({ reason: 'dirty-refresh', draft: before.draft, saved: original });
		for (const bad of [
			null, { ...receipt, receiptId: '' }, { ...receipt, receiptId: retest.receiptId },
			{ ...receipt, scope: { ...p2, deviceId: 'other' } },
			{ ...receipt, sequence: 3 }, { ...receipt, baseRevision: 6 },
			{ ...receipt, readback: { ...readback, revision: 7 } },
			{ ...receipt, readback: { ...readback, totalMinor: 649 } },
		]) {
			expect(replay(...draftSteps, step(4, { kind: 'save', receipt: bad }))).toMatchObject({
				reason: 'save-failed', draft: before.draft, saved: original, sequence: 4, mapping: [],
			});
		}
	});

	it('rejects missing, duplicate, conflicting and colliding key mappings atomically', () => {
		const [a, b] = mapping;
		for (const pairs of [
			[a], [a, a], [a, { ...b, temporary: a.temporary }], [a, { ...b, persistent: a.persistent }],
			[a, { ...b, temporary: 'tmp-other' }], [a, { ...b, persistent: first.key }], [a, b, b],
		]) {
			const attempt = step(4, { kind: 'save', receipt: { ...receipt, mapping: pairs } });
			expect(replay(...draftSteps, attempt)).toMatchObject({
				reason: 'readback-mismatch', saved: original, mapping: [], draft: { dirty: true },
			});
		}
	});

	it('compares row order, identities and values even when totals match', () => {
		for (const rows of [
			[edited, savedLine, savedSection, last],
			[{ ...edited, key: 'other' }, savedSection, savedLine, last],
			[edited, savedSection, { ...savedLine, plannedDate: '2024-06-21' }, last],
			[edited, { ...savedSection, title: 'Different' }, savedLine, last],
		]) {
			const changed = { ...readback, rows };
			const attempt = step(4, { kind: 'save', receipt: { ...receipt, readback: changed } });
			expect(replay(...draftSteps, attempt).reason).toBe('readback-mismatch');
			expect(replay(...draftSteps, save, step(5, { kind: 'refresh', readback: changed }, afterSave)))
				.toMatchObject({ reason: 'readback-mismatch', saved: readback });
		}
	});

	it('validates dates, integer amounts, row kinds and safe totals before changing a draft', () => {
		for (const patch of [
			{ plannedDate: '2024-02-30' }, { plannedDate: '2023-02-29' }, { plannedDate: '2024-6-1' },
			{ quantity: NaN }, { quantity: 0 }, { quantity: 1.5 }, { quantity: Number.MAX_SAFE_INTEGER },
			{ unitPriceMinor: Infinity }, { unitPriceMinor: -1 }, { productId: ' ' },
			{ key: 'unknown' }, { kind: 'subtotal' },
		]) {
			const row = { ...first, ...patch } as PurchaseRow;
			expect(replay(step(0, { kind: 'edit', row, control: 'generic' }))).toMatchObject({
				reason: 'invalid-edit', draft: { dirty: false, rows: original.rows },
			});
		}
		for (const row of [
			{ ...section, quantity: 1 }, { ...section, title: ' ' }, { ...section, key: first.key },
		]) {
			expect(replay(step(0, { kind: 'insert', row, index: 0, control: 'generic' })).reason)
				.toBe('invalid-edit');
		}
		const leap = { ...first, plannedDate: '2024-02-29' };
		expect(replay(step(0, { kind: 'edit', row: leap, control: 'generic' })).reason).toBe('ready');
		expect(replay(edit, insertSection, step(2, insertSection.action)).reason).toBe('invalid-edit');
		expect(replay(step(NaN, edit.action)).reason).toBe('invalid-step');
	});

	it('returns deeply frozen detached results while callers retain mutable inputs', () => {
		const row = { ...edited };
		const pair = { ...mapping[0] };
		const supplied = { ...readback, rows: [row, savedSection, savedLine, last] };
		const proof = { ...receipt, readback: supplied, mapping: [pair, mapping[1]] };
		const result = replay(...draftSteps, step(4, { kind: 'save', receipt: proof }));
		if (!result.draft) throw new Error('Expected a synthetic draft');
		const warning = replay(...draftSteps).draft?.warnings;
		for (const value of [
			result, result.saved, result.draft, result.draft.rows, result.draft.rows[0],
			result.mapping, result.mapping[0], warning, warning?.[0],
		]) {
			expect(value).toBeDefined();
			expect(Object.isFrozen(value)).toBe(true);
		}
		row.quantity = 10;
		supplied.rows.reverse();
		proof.mapping.reverse();
		expect(Object.isFrozen(pair)).toBe(false);
		expect(result.mapping[0]).not.toBe(pair);
		expect(result.mapping).toEqual(mapping);
		expect(result.saved).toEqual(readback);
		expect(result.saved?.rows[3]).not.toBe(last);
	});
});

describe('T26.AC3 shared surface scope', () => {
	const operations = [
		['form', { kind: 'form' }], ['query', { kind: 'query' }],
		['action', { kind: 'cancel' }], ['download', { kind: 'download' }],
	] as const;

	it('checks each surface against the current buyer, device, company, view and revisions', () => {
		for (const [surface, action] of operations) {
			expect(replay(edit, step(1, action)).reason).toBe('ready');
			const surfaces = grant.surfaces.filter((value) => value !== surface);
			const denied = { ...access, grant: { ...grant, surfaces } };
			expect(replay(edit, step(1, action, denied)).reason).toBe('access');
			for (const patch of [
				{ role: 'viewer' }, { role: 'unknown' }, { companyId: 'other' }, { subjectId: 'other' },
				{ organizationId: 'other' }, { deviceId: 'other' }, { orderId: 'other' },
				{ viewId: 'other' }, { language: 'de' }, { membershipRevision: 5 },
				{ selectionGeneration: 3 }, { fieldRevision: 4 }, { membershipRevision: NaN },
			]) {
				const current = { ...p2, ...patch } as PurchaseScope;
				expect(replay(edit, step(1, action, { ...access, current }))).toMatchObject({
					reason: 'access', draft: null, saved: null,
				});
			}
		}
	});

	it('denies expired, revoked, incomplete, duplicate or unknown grants even on a late response', () => {
		for (const patch of [
			{ revoked: true }, { expiresOn: access.today }, { expiresOn: '2024-06-14' },
			{ expiresOn: '2024-06-31' }, { scope: { ...p2, companyId: 'other' } },
			{ fields: grant.fields.slice(1) }, { fields: [...grant.fields, 'quantity'] },
			{ fields: [...grant.fields.slice(1), 'unexpected'] },
			{ surfaces: [...grant.surfaces, 'download'] }, { surfaces: [...grant.surfaces, 'other'] },
		]) {
			const changed = { ...grant, ...patch } as PurchaseAccess['grant'];
			expect(replay(edit, step(0, link, { ...access, grant: changed }))).toMatchObject({
				reason: 'access', draft: null, saved: null,
			});
		}
		expect(replay(step(0, edit.action, { ...access, orderRevision: 6 })).reason).toBe('access');
		const noQuery: PurchaseAccess = { ...access, grant: { ...grant, surfaces: ['form', 'action'] } };
		expect(replay(...draftSteps, step(4, save.action, noQuery)).reason).toBe('access');
	});

	it('marks missing generic fallback pending and rejects unknown actions, controls and warnings', () => {
		const unsupported = { kind: 'edit', row: edited, control: 'business-only' } as const;
		expect(replay(step(0, unsupported))).toMatchObject({
			reason: 'pending-support', draft: { dirty: false, rows: original.rows },
		});
		for (const action of [{ kind: 'other' }, { ...unsupported, control: 'other' }]) {
			expect(replay(step(0, action as unknown as PurchaseAction)).reason).toBe('invalid-step');
		}
		const invalid = { ...link, warning: 'unknown' } as unknown as PurchaseAction;
		expect(replay(edit, insertSection, insertLine, step(3, invalid)).reason).toBe('invalid-edit');
		expect(replay(...draftSteps, step(3, invalid))).toMatchObject({
			reason: 'invalid-edit', ignoredLinks: 0, sequence: 4,
		});
		expect(replay(edit, insertSection, insertLine, step(3, { ...link, unitPriceMinor: NaN })).reason)
			.toBe('invalid-edit');
	});
});

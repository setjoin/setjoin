import { describe, expect, it } from 'vitest';
import { validateSuiteBindings, type ErpRecord, type SuiteReference } from './suiteBindings';

const record = {
	tenantId: 'tenant-a', companyId: 'company-a', recordId: 'invoice-42', access: 'granted',
} as const satisfies ErpRecord;

const item = {
	...record, app: 'DriveSet', itemId: 'file-5', linked: true,
	label: 'Statement.pdf', updatedAt: '2026-12-28T00:05:00.123Z',
} as const satisfies SuiteReference;

function rows(...references: SuiteReference[]) {
	const view = validateSuiteBindings(true, record, references);
	if (view.kind !== 'ready') throw new Error('Expected a readable record');
	return view.rows;
}

const hidden = { kind: 'tombstone' };

describe('validateSuiteBindings', () => {
	it('requires an explicit gate and a readable, fully scoped ERP record', () => {
		expect(validateSuiteBindings(false, record, [item])).toEqual({ kind: 'off' });
		for (const target of [
			null, { access: 'revoked' }, { ...record, tenantId: '' },
			{ ...record, companyId: ' ' }, { ...record, recordId: 'a\nb' },
		] as const) {
			expect(validateSuiteBindings(true, target, [item])).toEqual({ kind: 'unavailable' });
		}
		expect(validateSuiteBindings(true, record, [])).toEqual({ kind: 'ready', canManage: false, rows: [] });
	});

	it('projects only display fields and the item identity, leaving the snapshot intact', () => {
		const source = Object.freeze({ ...item, filename: 'extra.pdf', author: 'Extra metadata' });
		expect(rows(source)).toStrictEqual([{
			kind: 'visible', app: 'DriveSet', itemId: 'file-5', label: 'Statement.pdf',
			updatedAt: item.updatedAt, linked: true,
		}]);
		expect(source.filename).toBe('extra.pdf');
	});

	it('does not read protected display data after either grant is lost', () => {
		const stale = <T extends 'granted' | 'revoked'>(access: T) => ({
			...item, access,
			get label(): string { throw new Error('Read a revoked label'); },
			get updatedAt(): string { throw new Error('Read a revoked timestamp'); },
		});
		expect(validateSuiteBindings(true, { access: 'revoked' }, [stale('granted')])).toEqual({ kind: 'unavailable' });
		expect(rows(stale('revoked'), { access: 'revoked' })).toStrictEqual([hidden, hidden]);
		expect(rows(stale('granted'), stale('revoked'))).toStrictEqual([hidden, hidden]);
		expect(rows(stale('revoked'), stale('granted'))).toStrictEqual([hidden, hidden]);
	});

	it('redacts mismatched scopes and invalid identity, text or UTC instants', () => {
		for (const patch of [
			{ tenantId: 'tenant-b' }, { companyId: 'company-b' }, { recordId: 'invoice-43' },
			{ itemId: '' }, { label: '   ' }, { updatedAt: 'invalid' },
			{ updatedAt: '2026-02-30T12:00:00Z' }, { updatedAt: '2026-12-28T24:00:00Z' },
			{ updatedAt: '2026-12-28T12:00:00' },
		]) {
			expect(rows({ ...item, ...patch })).toStrictEqual([hidden]);
		}
	});

	it('requires a positive year for the HTML time element', () => {
		expect(rows({ ...item, updatedAt: '0000-01-01T00:00:00Z' })).toStrictEqual([hidden]);
		const updatedAt = '0001-01-01T00:00:00Z';
		expect(rows({ ...item, updatedAt })).toStrictEqual([{
			kind: 'visible', app: item.app, itemId: item.itemId, label: item.label, updatedAt, linked: true,
		}]);
	});

	it('fails closed on unrecognized input at runtime', () => {
		for (const raw of [
			null, { ...item, app: 'Other' }, { ...item, access: undefined },
			{ ...item, access: 'pending' }, { ...item, linked: 'true' },
		]) {
			expect(rows(raw as unknown as SuiteReference)).toStrictEqual([hidden]);
		}
	});

	it('rejects ambiguous copies in either order and namespaces item IDs by app', () => {
		const revoked = { ...item, access: 'revoked' } as const;
		expect(rows(item, revoked)).toStrictEqual([hidden, hidden]);
		expect(rows(revoked, item)).toStrictEqual([hidden, hidden]);
		expect(rows(item, item)).toStrictEqual([hidden, hidden]);
		expect(rows(item, { ...item, app: 'PdfSet' }).map(row => row.kind)).toEqual(['visible', 'visible']);
	});
});

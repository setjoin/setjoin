// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	ERP_CROSS_COMPANY_FIELD_PROJECTION_POSTURE,
	PROJECTION_FIELDS,
	erpCrossCompanyFieldProjection as project,
	type ProjectionGrant,
	type ProjectionInput,
	type ProjectionMaster,
	type ProjectionReceipt,
} from './erpCrossCompanyFieldProjection';

const validity = { validFrom: '2024-06-01', expiresOn: '2024-07-01' };
const source = { organizationId: 'org', ownerCompanyId: 'A', revision: 7 };
const partner = {
	...source, ...validity, model: 'partner', masterId: 'p1', importId: 'import1',
	name: 'Sample', contactId: 'c1', contactName: 'Contact One',
	paymentTermsDays: 45, quoteBasis: 'local-terms',
} as const satisfies ProjectionMaster;
const product = {
	...source, ...validity, model: 'product', masterId: 'item1', importId: 'import2',
	name: 'Sample unit', sku: 'SKU1', unitCategory: 'count', conversionFactor: 12,
	currency: 'USD', cost: 83, quoteBasis: 'local-price',
} as const satisfies ProjectionMaster;

function example(
	master: ProjectionMaster = partner,
	companyId = 'B',
	action: ProjectionGrant['action'] = 'list',
	fields: ProjectionGrant['fields'] = ['name'],
) {
	const scope = companyId === 'A' ? 'exclusive' : companyId === 'P' ? 'parent' : 'shared';
	const membership = {
		organizationId: 'org', subjectId: 'member', deviceId: 'device', companyId,
		membershipRevision: 3, selectionGeneration: 5,
		role: scope === 'parent' ? 'manager' as const : 'sales' as const,
	};
	const grant: ProjectionGrant = {
		...membership, ...validity, action, fields, scope, model: master.model,
		ownerCompanyId: 'A', receiptId: 'field-approval', status: 'approved',
	};
	const targetId = scope === 'exclusive' ? master.masterId : 'mapped1';
	const link = {
		...source, companyId, masterId: master.masterId, targetId,
		receiptId: 'link1', status: 'verified', mappingRevision: 4,
	} as const;
	const receipt: ProjectionReceipt = master.model === 'partner'
		? { ...link, kind: 'T36', contactId: master.contactId,
			targetContactId: scope === 'exclusive' ? master.contactId : 'mapped-contact1' }
		: { ...link, kind: 'T37' };
	const request: ProjectionInput['request'] = action === 'search'
		? { action, fields, query: 'sAmPle' }
		: action === 'readback'
			? { action, fields, targetId, targetContactId: receipt.kind === 'T36' ? receipt.targetContactId : null }
			: { action, fields };
	return {
		asOf: '2024-06-15', actor: { ...membership, authenticated: true },
		model: master.model, ownerCompanyId: 'A', parentCompanyId: 'P', mappingRevision: 4,
		request, grants: [grant], masters: [master], receipts: [receipt],
	} as const satisfies ProjectionInput;
}

// Malformed snapshots deliberately cross the static type boundary here.
function expectDenied(input: unknown): void {
	expect(project(input as ProjectionInput)).toStrictEqual({ allowed: false, rows: [] });
}

describe('T27.AC1 synthetic model and field registry', () => {
	it('keeps execution off and registers immutable ceilings for each model', () => {
		expect(ERP_CROSS_COMPANY_FIELD_PROJECTION_POSTURE).toStrictEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending',
		});
		expect(Object.isFrozen(ERP_CROSS_COMPANY_FIELD_PROJECTION_POSTURE)).toBe(true);
		expect(Object.isFrozen(PROJECTION_FIELDS)).toBe(true);
		for (const model of Object.values(PROJECTION_FIELDS)) {
			expect(Object.isFrozen(model)).toBe(true);
			for (const fields of Object.values(model)) expect(Object.isFrozen(fields)).toBe(true);
		}
		expect(PROJECTION_FIELDS.partner.shared).toEqual(['name']);
		expect(PROJECTION_FIELDS.partner.parent).toEqual(['name']);
		expect(PROJECTION_FIELDS.product.shared).toEqual(['name', 'sku', 'unitCategory']);
		expect(PROJECTION_FIELDS.product.parent).toEqual(['name', 'sku']);
	});

	it('requires an explicit parent grant, direct parent selection and manager role', () => {
		const parent = example(product, 'P', 'list', ['name', 'sku']);
		const [grant] = parent.grants;
		expect(project(parent).rows).toEqual([{ name: product.name, sku: product.sku }]);
		expect(project(example(partner, 'P')).rows).toEqual([{ name: partner.name }]);
		expectDenied({ ...parent, grants: [] });
		expectDenied({ ...parent, parentCompanyId: 'other' });
		expectDenied({ ...parent, parentCompanyId: 'A' });
		expectDenied({ ...parent, grants: [{ ...grant, scope: 'shared' }] });
		expectDenied({ ...parent, actor: { ...parent.actor, role: 'sales' }, grants: [{ ...grant, role: 'sales' }] });
		expectDenied(example(product, 'P', 'list', ['unitCategory']));
		expectDenied(example(partner, 'P', 'list', ['contactName']));
	});

	it('rejects unclassified, excessive, duplicate and empty field sets without partial output', () => {
		const input = example(product);
		for (const fields of [[], ['name', 'name'], ['name', 'unknown'], ['paymentTermsDays'], ['cost']]) {
			expectDenied({ ...input, grants: [{ ...input.grants[0], fields }] });
			expectDenied({ ...input, request: { action: 'list', fields } });
		}
		expectDenied({ ...input, request: { action: 'list', fields: ['name', 'sku'] } });
		expectDenied(example(partner, 'A', 'list', ['cost']));
		expectDenied(example(product, 'A', 'list', ['paymentTermsDays']));
	});
});

describe('T27.AC2 verified associations', () => {
	const input = example();
	const [link] = input.receipts;
	const second = {
		...partner, masterId: 'p2', contactId: 'c2', importId: 'import3', contactName: 'Contact Two',
	};
	const secondLink = {
		...link, masterId: 'p2', contactId: 'c2', targetId: 'mapped2',
		targetContactId: 'mapped-contact2', receiptId: 'link2',
	};

	it('keeps same-name records separate and reads back only the mapped partner/contact pair', () => {
		const batch = { ...input, masters: [partner, second], receipts: [secondLink, link] };
		expect(project(batch).rows).toStrictEqual([{ name: 'Sample' }, { name: 'Sample' }]);
		const read = { ...example(partner, 'B', 'readback'), masters: batch.masters, receipts: batch.receipts };
		expect(project(read).rows).toStrictEqual([{ name: 'Sample' }]);
		expectDenied({ ...read, request: { ...read.request, targetId: 'mapped2' } });
		expectDenied({ ...read, request: { ...read.request, targetId: 'p1' } });
		expectDenied({ ...read, receipts: [link, { ...secondLink, status: 'disconnected' }] });
	});

	it('rejects repeated imports, duplicate keys and contradictory evidence in either order', () => {
		const batch = { ...input, masters: [partner, second], receipts: [link, secondLink] };
		for (const change of [{ masterId: 'p1' }, { importId: 'import1' }, { contactId: 'c1' }]) {
			expectDenied({ ...batch, masters: [partner, { ...second, ...change }] });
		}
		for (const change of [
			{ masterId: 'p1' }, { receiptId: 'link1' }, { targetId: 'mapped1' },
			{ targetContactId: 'mapped-contact1' }, { ...link, status: 'disconnected' },
		]) {
			const conflict = { ...secondLink, ...change };
			expectDenied({ ...batch, receipts: [link, conflict] });
			expectDenied({ ...batch, receipts: [conflict, link] });
		}
	});

	it('requires current T36 or T37 evidence for the exact parties and revision', () => {
		for (const change of [
			{ status: 'disconnected' }, { status: 'unknown' }, { receiptId: '' }, { receiptId: 'field-approval' },
			{ organizationId: 'other' }, { companyId: 'C' }, { ownerCompanyId: 'B' }, { revision: 6 },
			{ mappingRevision: 3 }, { masterId: 'other' }, { contactId: 'c2' }, { targetContactId: ' ' },
			{ targetId: '' }, { kind: 'T37' }, { kind: 'other' },
		]) expectDenied({ ...input, receipts: [{ ...link, ...change }] });
		for (const snapshot of [input, example(product)]) {
			expectDenied({ ...snapshot, receipts: [] });
			expectDenied({ ...snapshot, receipts: [null] });
			expectDenied({ ...snapshot, masters: [{ ...snapshot.masters[0], ownerCompanyId: 'C' }] });
		}
		const item = example(product);
		expectDenied({ ...item, receipts: [{ ...item.receipts[0], kind: 'T36' }] });
		const local = example(partner, 'A');
		expectDenied({ ...local, receipts: [{ ...local.receipts[0], targetId: 'other' }] });
	});
});

describe('T27.AC3 company and operation isolation', () => {
	for (const action of ['list', 'search', 'export', 'readback'] as const) {
		it(`applies distinct A and B field grants and denies C on ${action}`, () => {
			const local = example(partner, 'A', action, PROJECTION_FIELDS.partner.exclusive);
			expect(project(local).rows).toStrictEqual([{
				name: 'Sample', contactName: 'Contact One', paymentTermsDays: 45, quoteBasis: 'local-terms',
			}]);
			const item = example(product, 'A', action, PROJECTION_FIELDS.product.exclusive);
			expect(project(item).rows).toStrictEqual([{
				name: 'Sample unit', sku: 'SKU1', unitCategory: 'count', conversionFactor: 12,
				currency: 'USD', cost: 83, quoteBasis: 'local-price',
			}]);
			const shared = example(partner, 'B', action);
			expect(project(shared).rows).toStrictEqual([{ name: 'Sample' }]);
			const sharedItem = example(product, 'B', action, ['name', 'sku']);
			expect(project(sharedItem).rows).toStrictEqual([{ name: 'Sample unit', sku: 'SKU1' }]);
			for (const snapshot of [shared, sharedItem]) {
				expectDenied({ ...snapshot, actor: { ...snapshot.actor, companyId: 'C' } });
				expectDenied({ ...snapshot, actor: { ...snapshot.actor, subjectId: 'outsider' } });
				expectDenied({ ...snapshot, grants: [{ ...snapshot.grants[0], scope: 'exclusive' }] });
			}
			expectDenied(example(partner, 'B', action, ['name', 'paymentTermsDays']));
			expectDenied(example(product, 'B', action, ['name', 'cost']));
			expectDenied(example(product, 'B', action, ['quoteBasis']));
			expectDenied({ ...example(product, 'C', action), grants: [] });
		});
	}

	it('never searches hidden values, unrequested columns or mapping keys', () => {
		for (const master of [partner, product]) {
			const input = example(master, 'B', 'search');
			for (const query of ['local-', '45', 'Contact', '83', 'SKU1', 'mapped1']) {
				expect(project({ ...input, request: { action: 'search', fields: ['name'], query } }))
					.toStrictEqual({ allowed: true, rows: [] });
			}
			expectDenied({ ...input, request: { ...input.request, query: ' ' } });
		}
	});

	it('fences authentication, device, membership, company selection and action', () => {
		const input = example();
		const [grant] = input.grants;
		for (const change of [
			{ authenticated: false }, { role: 'manager' }, { organizationId: 'org2' }, { deviceId: 'other' },
			{ membershipRevision: 4 }, { selectionGeneration: 6 },
		]) expectDenied({ ...input, actor: { ...input.actor, ...change } });
		for (const change of [
			{ role: 'guest' }, { role: 'unknown' }, { deviceId: '' }, { subjectId: 'member\n' },
			{ membershipRevision: NaN }, { selectionGeneration: 0 },
		]) expectDenied({ ...input, actor: { ...input.actor, ...change }, grants: [{ ...grant, ...change }] });
		for (const change of [
			{ ownerCompanyId: 'other' }, { model: 'product' }, { action: 'export' }, { receiptId: '' },
			{ status: 'revoked' }, { status: 'other' }, { scope: 'other' },
		]) expectDenied({ ...input, grants: [{ ...grant, ...change }] });
		expectDenied({ ...input, grants: [grant, grant] });
		expectDenied({ ...input, grants: [grant, { ...grant, status: 'revoked' }] });
		expectDenied({ ...input, request: { ...input.request, action: 'export' } });
		expectDenied({ ...input, request: { ...input.request, action: 'other' }, grants: [{ ...grant, action: 'other' }] });
		expectDenied({ ...input, model: 'other', grants: [{ ...grant, model: 'other' }] });
	});

	it('uses calendar days with inclusive start and exclusive expiry for grants and masters', () => {
		const input = example();
		expect(project({ ...input, asOf: validity.validFrom }).allowed).toBe(true);
		for (const asOf of ['2024-05-31', validity.expiresOn, '2024-06-31', 'invalid']) {
			expectDenied({ ...input, asOf });
		}
		for (const change of [{ expiresOn: input.asOf }, { validFrom: '2024-06-16' }, { validFrom: '2024-02-30' }]) {
			expectDenied({ ...input, grants: [{ ...input.grants[0], ...change }] });
			expectDenied({ ...input, masters: [{ ...partner, ...change }] });
		}
	});

	it('rejects invalid units and numbers even outside the requested projection', () => {
		const input = example(product);
		for (const value of [NaN, Infinity, -Infinity, -1]) {
			expectDenied({ ...input, masters: [{ ...product, cost: value }] });
			expectDenied({ ...input, masters: [{ ...product, conversionFactor: value }] });
			expectDenied({ ...example(), masters: [{ ...partner, paymentTermsDays: value }] });
		}
		for (const change of [{ conversionFactor: 0 }, { currency: 'xx' }, { unitCategory: '' }, { revision: 1.5 }]) {
			expectDenied({ ...input, masters: [{ ...product, ...change }] });
		}
	});

	it('freezes detached results without changing or freezing caller data', () => {
		const input = example();
		const master = { ...partner, name: 'Original' };
		const fields: ('name' | 'contactName')[] = ['name'];
		const snapshot = { ...input, masters: [master], request: { ...input.request, fields } };
		const result = project(snapshot);
		expect(master.name).toBe('Original');
		master.name = 'Changed';
		fields.push('contactName');
		expect(result.rows).toStrictEqual([{ name: 'Original' }]);
		for (const value of [snapshot, snapshot.actor, snapshot.masters, snapshot.receipts,
			snapshot.receipts[0], snapshot.grants, snapshot.grants[0], snapshot.request]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		const blocked = project({ ...snapshot, grants: [] });
		for (const value of [result, result.rows, result.rows[0], blocked, blocked.rows]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});

import { describe, expect, it } from 'vitest';
import {
	projectErpProductCatalog as project,
	type ErpCatalogApp,
	type ErpCatalogReceipt,
	type ErpProductCatalogInput
} from './erpProductCatalog';

// Synthetic compatibility fixture. The two historical lists have separate orders.
const direct = ['sales', 'finance', 'purchases', 'stock', 'projects', 'expenses', 'service'] as const;
const entryIds = ['projects', 'approvals', 'sales', 'service', 'stock', 'finance', 'expenses', 'purchases'] as const;
const asOfMs = Date.parse('2024-06-15T12:00:00Z');
const grant = {
	id: 'grant-a', companyId: 'company-a', actorId: 'admin-a',
	role: 'app-admin', status: 'active', expiresAtMs: asOfMs + 60_000
} as const;
const receipt = {
	id: 'review-a', decision: 'approved', companyId: grant.companyId, grantId: grant.id,
	version: '2.0.0', revision: 4, directGrantIds: direct,
	entries: entryIds.map((id) => ({ id, path: '/erp/' + id })),
	approvalSources: ['purchases', 'expenses']
} as const satisfies ErpCatalogReceipt;

function app(id: string, changes: Partial<ErpCatalogApp> = {}): ErpCatalogApp {
	return {
		id, version: '1.0.0', namespace: 'erp.' + id, domain: id, feature: 'feature.erp.' + id,
		labels: { en: id, zh: '示例' + id, de: 'Beispiel ' + id },
		grant: 'direct', path: '/erp/' + id, dependencies: [], provides: [], requires: [],
		...changes
	};
}

const pricing = { id: 'pricing', version: '1.2.0' } as const;
const sales = app('sales', {
	labels: { en: 'Sales', zh: '销售', de: 'Vertrieb' },
	dependencies: ['sales-bridge'], requires: [{ ...pricing, provider: 'sales-bridge' }]
});
const bridge = app('sales-bridge', {
	grant: 'none', path: null, dependencies: ['finance'], provides: [pricing]
});
const approvals = app('approvals', { grant: 'derived' });
const apps: readonly ErpCatalogApp[] = [sales, bridge, approvals, ...direct.slice(1).map((id) => app(id))];
const release = { version: receipt.version, revision: receipt.revision, apps } as const;
const input: ErpProductCatalogInput = {
	asOfMs, companyId: grant.companyId, actorId: grant.actorId, grant, receipt,
	release, language: 'zh', selectedDirectIds: ['sales']
};
const off = { enabled: false, g0Status: 'no-go', liveVerification: 'pending' } as const;

function replaceApp(id: string, changes: Partial<ErpCatalogApp>): ErpProductCatalogInput {
	return {
		...input,
		release: { ...release, apps: apps.map((row) => row.id === id ? { ...row, ...changes } : row) }
	};
}

function accepted(snapshot: ErpProductCatalogInput) {
	const result = project(snapshot);
	if (!result.ok) throw new Error(result.reason);
	return result;
}

function rejected(snapshot: ErpProductCatalogInput, reason: string) {
	// Rejection must not expose a partial catalog, route or preview.
	expect(project(snapshot)).toEqual({ ...off, ok: false, reason });
}

function expectDeepFreeze(value: unknown): void {
	if (value === null || typeof value !== 'object') return;
	expect(Object.isFrozen(value)).toBe(true);
	for (const child of Object.values(value)) expectDeepFreeze(child);
}

describe('T02.AC1 synthetic release projections', () => {
	it('projects metadata, localized routes and a dependency-first static install order', () => {
		const catalog = accepted(input);
		expect(catalog).toMatchObject({ ...off, version: '2.0.0', revision: 4, language: 'zh' });
		const row = catalog.apps.find(({ id }) => id === 'sales');
		expect(row).toEqual({
			id: 'sales', version: '1.0.0', namespace: 'erp.sales', domain: 'sales',
			feature: 'feature.erp.sales', label: '销售', path: '/erp/sales', grant: 'direct',
			dependencies: ['sales-bridge'], provides: [], requires: [{ ...pricing, provider: bridge.id }],
			disabledReason: 'stage-0-off'
		});
		expect(catalog.entries.find(({ id }) => id === 'sales')).toBe(row);
		expect(catalog.apps.find(({ id }) => id === bridge.id)).toMatchObject({
			path: null, grant: 'none', disabledReason: 'technical-bridge', provides: [pricing]
		});
		const order = catalog.installOrder;
		expect([...order].sort()).toEqual(apps.map(({ id }) => id).sort());
		expect(order.indexOf('finance')).toBeLessThan(order.indexOf(bridge.id));
		expect(order.indexOf(bridge.id)).toBeLessThan(order.indexOf('sales'));
		expect(accepted({ ...input, language: 'en' }).preview[0].label).toBe('Sales');
		expect(accepted({ ...input, language: 'de' }).preview[0].label).toBe('Vertrieb');
	});

	it('detaches and freezes every output without freezing the supplied snapshot', () => {
		const dependencies = [bridge.id];
		const requirement = { ...pricing, provider: bridge.id, version: '1.2.0' };
		const offer = { ...pricing, version: '1.2.0' };
		const labels = { ...sales.labels };
		const directGrantIds = [...direct];
		const approvalSources = [...receipt.approvalSources];
		const rows = apps.map((row) => {
			if (row.id === sales.id) return { ...row, labels, dependencies, requires: [requirement] };
			if (row.id === bridge.id) return { ...row, provides: [offer] };
			return row;
		});
		const snapshot = {
			...input, release: { ...release, apps: rows },
			receipt: { ...receipt, directGrantIds, approvalSources }
		};
		const result = accepted(snapshot);
		expectDeepFreeze(result);
		expect(Object.isFrozen(snapshot)).toBe(false);
		expect(Object.isFrozen(rows[0])).toBe(false);
		dependencies.pop();
		requirement.version = '9.0.0';
		offer.version = '9.0.0';
		labels.zh = '修改';
		directGrantIds.reverse();
		approvalSources.pop();
		rows.pop();
		expect(result).toEqual(accepted(input));
	});

	it('requires an active, unexpired administrator grant for the same actor and company', () => {
		rejected({ ...input, grant: null }, 'access-denied');
		for (const changes of [
			{ role: 'member' }, { role: 'owner' }, { status: 'revoked' }, { status: 'expired' },
			{ status: 'unknown' }, { expiresAtMs: asOfMs }, { expiresAtMs: asOfMs - 1 },
			{ actorId: 'admin-b' }, { companyId: 'company-b' }, { id: 'grant a' }
		]) {
			rejected({ ...input, grant: { ...grant, ...changes } } as ErpProductCatalogInput, 'access-denied');
		}
		for (const id of ['', ' ', 'a/b', 'a\n', '*']) {
			rejected({ ...input, companyId: id, grant: { ...grant, companyId: id } }, 'access-denied');
			rejected({ ...input, actorId: id, grant: { ...grant, actorId: id } }, 'access-denied');
		}
	});

	it('binds the synthetic receipt to the grant, company and current release revision', () => {
		rejected({ ...input, receipt: null }, 'invalid-receipt');
		for (const changes of [
			{ id: '' }, { decision: 'withdrawn' }, { decision: 'unknown' }, { grantId: 'grant-b' },
			{ companyId: 'company-b' }, { revision: 3 }, { version: '1.0.0' }
		]) {
			rejected({ ...input, receipt: { ...receipt, ...changes } as ErpCatalogReceipt }, 'invalid-receipt');
		}
		for (const value of [NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			rejected({ ...input, asOfMs: value }, 'access-denied');
			rejected({ ...input, grant: { ...grant, expiresAtMs: value } }, 'access-denied');
			rejected({
				...input, release: { ...release, revision: value }, receipt: { ...receipt, revision: value }
			}, 'invalid-release');
		}
	});
});

describe('T02.AC2 invalid releases fail closed', () => {
	it('rejects collisions, ambiguous routes, unknown enums and incomplete metadata', () => {
		rejected({ ...input, language: 'fr' } as unknown as ErpProductCatalogInput, 'invalid-language');
		rejected({ ...input, release: { ...release, version: '' } }, 'invalid-release');
		rejected({ ...input, release: { ...release, apps: [...apps, sales] } }, 'invalid-release');
		for (const changes of [
			{ id: 'finance' }, { id: 'sales ' }, { path: '/erp/finance' }, { path: '/erp/sales/' },
			{ path: '/erp/%73ales' }, { path: '/erp/../sales' }, { path: null }, { grant: 'other' },
			{ namespace: bridge.namespace }, { feature: bridge.feature }, { domain: '' },
			{ version: '' }, { version: '1.x' }, { labels: { ...sales.labels, zh: '' } },
			{ labels: { ...sales.labels, fr: 'Ventes' } }, { dependencies: [bridge.id, bridge.id] },
			{ requires: [...sales.requires, ...sales.requires] }, { provides: [pricing] },
			{ provides: [{ ...pricing, version: '' }] }, { requires: [{ ...sales.requires[0], version: '' }] }
		]) {
			rejected(replaceApp('sales', changes as Partial<ErpCatalogApp>), 'invalid-release');
		}
		rejected(replaceApp(bridge.id, { path: '/erp/bridge' }), 'invalid-release');
	});

	it('requires every provider to be a declared dependency offering the exact contract version', () => {
		for (const changes of [
			{ dependencies: [] }, { dependencies: [bridge.id, 'missing'] },
			{ requires: [{ ...pricing, provider: 'missing' }] },
			{ requires: [{ ...sales.requires[0], version: '2.0.0' }] },
			{ requires: [{ ...sales.requires[0], id: 'unlisted' }] }
		]) {
			rejected(replaceApp('sales', changes), 'unknown-dependency-or-provider');
		}
		rejected(replaceApp(bridge.id, { provides: [] }), 'unknown-dependency-or-provider');
	});

	it('rejects self cycles and indirect cycles even outside the selection', () => {
		rejected(replaceApp('service', { dependencies: ['service'] }), 'dependency-cycle');
		rejected({
			...replaceApp('finance', { dependencies: ['sales'] }), selectedDirectIds: ['stock']
		}, 'dependency-cycle');
	});
});

describe('T02.AC3 historical entry compatibility', () => {
	it('keeps seven direct declarations and eight disabled entries stable across release order', () => {
		const result = accepted({ ...input, release: { ...release, apps: [...apps].reverse() } });
		expect(result.directGrantIds).toEqual(direct);
		expect(result.approvalSources).toEqual(receipt.approvalSources);
		expect(result.entries.map(({ id, path }) => ({ id, path }))).toEqual(receipt.entries);
		expect(result.entries.every(({ disabledReason }) => disabledReason === 'stage-0-off')).toBe(true);
		expect(result.preview.map(({ id }) => id)).toEqual(['sales']);
		expect(accepted({ ...input, selectedDirectIds: [] }).preview).toEqual([]);
	});

	it('derives approvals once from explicit sources and never from technical dependencies', () => {
		const technical = replaceApp('stock', { dependencies: ['purchases'] });
		for (const [selectedDirectIds, expected] of [
			[['stock'], ['stock']],
			[['expenses'], ['approvals', 'expenses']],
			[['purchases', 'expenses'], ['approvals', 'expenses', 'purchases']],
			[direct, entryIds]
		] as const) {
			const result = accepted({ ...technical, selectedDirectIds });
			expect(result.preview.map(({ id }) => id)).toEqual(expected);
		}
		for (const selectedDirectIds of [['sales', 'sales'], [bridge.id], ['approvals'], ['unknown']]) {
			rejected({ ...input, selectedDirectIds }, 'invalid-selection');
		}
	});

	it('rejects drift in the pinned paths, grant types, entry set or approval sources', () => {
		rejected(replaceApp('sales', { path: '/erp/selling' }), 'incompatible-entries');
		rejected(replaceApp('approvals', { grant: 'direct' }), 'incompatible-entries');
		rejected(replaceApp('sales', { grant: 'derived' }), 'incompatible-entries');
		rejected({ ...input, release: { ...release, apps: [...apps, app('extra')] } }, 'incompatible-entries');
		for (const changes of [
			{ directGrantIds: direct.slice(1) }, { directGrantIds: [...direct.slice(1), 'finance'] },
			{ entries: receipt.entries.slice(1) }, { entries: [...receipt.entries.slice(1), receipt.entries[1]] },
			{ approvalSources: [] }, { approvalSources: ['approvals'] },
			{ approvalSources: [bridge.id] }, { approvalSources: ['sales', 'sales'] }
		]) {
			rejected({ ...input, receipt: { ...receipt, ...changes } }, 'incompatible-entries');
		}
	});
});

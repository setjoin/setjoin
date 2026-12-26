import { describe, expect, it } from 'vitest';
import {
	erpRevocationSurfaces,
	evaluateErpRevocationConvergence as evaluate,
	type ErpAccessScope,
	type ErpRevocationEntry,
	type ErpRevocationSnapshot,
	type ErpRevocationSurface,
} from './erpRevocationConvergence';

const nowMs = Date.parse('2024-06-15T12:00:00Z');
const scope: ErpAccessScope = {
	appId: 'sample-orders', dependencies: ['catalog', 'units'], catalogVersion: 3, switchRevision: 4,
	organizationId: 1, subjectId: 2, deviceId: 3, companyId: 4, role: 'employee',
	eligibilityRevision: 5, membershipRevision: 6, selectionGeneration: 7,
};

function snapshot(binding = scope, grantId = 'grant-a') {
	return {
		scope: binding, nowMs, switchResult: 'enabled', membership: 'active',
		availableSurfaces: [...erpRevocationSurfaces],
		grant: {
			grantId, scope: binding, status: 'active', surfaces: [...erpRevocationSurfaces],
			issuedAtMs: nowMs - 1000, expiresAtMs: nowMs + 1000,
		},
	} satisfies ErpRevocationSnapshot;
}

function entry(surface: ErpRevocationSurface, binding = scope, grantId = 'grant-a') {
	return {
		surface,
		receipt: { receiptId: `proof-${surface}`, grantId, surface, scope: binding },
	} satisfies ErpRevocationEntry;
}

function entries(binding = scope, grantId = 'grant-a') {
	return erpRevocationSurfaces.map(surface => entry(surface, binding, grantId));
}

const current = snapshot();
const original = entries();

function expectClosed(
	state: ErpRevocationSnapshot | null,
	probes: readonly ErpRevocationEntry[] = original,
) {
	const result = evaluate(state, probes);
	expect(result.matrix.map(row => row.surface)).toEqual(erpRevocationSurfaces);
	expect(result.matrix.every(row => !row.returnsNewContent && row.action !== 'retain')).toBe(true);
	return result;
}

describe('T05.b Stage-0 synthetic ERP revocation convergence', () => {
	it('keeps live access off even when every synthetic entry has current proof', () => {
		const result = evaluate(current, original);
		expect(result).toMatchObject({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending', gaps: [], invalidationScope: [],
		});
		expect(result.matrix.every(row => row.returnsNewContent && row.reason === 'current')).toBe(true);
	});

	it.each(['disabled', 'emergency-revoked'] as const)(
		'converges on %s for open, replayed and in-flight entries without changing another app',
		switchResult => {
			const other = { ...scope, appId: 'sample-stock' };
			const control = snapshot(other, 'grant-b');
			const probes = entries(other, 'grant-b');
			const before = evaluate(control, probes);
			expect(before.matrix.every(row => row.returnsNewContent)).toBe(true);

			const stopped: ErpRevocationSnapshot = {
				...current, switchResult, scope: { ...scope, switchRevision: 5 },
			};
			const result = expectClosed(stopped);
			expect(result.projection).toEqual({ ...scope, switchRevision: 5, switchResult });
			expect(result.invalidationScope).toEqual(erpRevocationSurfaces);
			expect(result.matrix.every(row => row.reason === switchResult)).toBe(true);
			expect(Object.fromEntries(result.matrix.map(row => [row.surface, row.action]))).toEqual({
				navigation: 'hide', page: 'clear', 'history-back': 'discard', 'direct-link': 'block',
				query: 'discard', list: 'clear', search: 'clear', export: 'block', attachment: 'block',
				file: 'block', download: 'block', subscription: 'disconnect', 'late-response': 'discard',
			});
			expectClosed({ ...current, switchResult });
			expect(evaluate(control, probes)).toEqual(before);
			expectClosed(control, original);
		},
	);

	it('requires fresh proof after reopen, membership re-entry and grant replacement', () => {
		expectClosed({ ...current, membership: 'withdrawn' });
		for (const fresh of [
			{ ...scope, switchRevision: 6 },
			{ ...scope, membershipRevision: 8 },
			{ ...scope, eligibilityRevision: 7 },
			{ ...scope, selectionGeneration: 9 },
		]) {
			const reopened = snapshot(fresh);
			expect(expectClosed(reopened).matrix.every(row => row.reason === 'stale-receipt')).toBe(true);
			expect(evaluate(reopened, entries(fresh)).matrix.every(row => row.returnsNewContent)).toBe(true);
		}
		const replaced = snapshot(scope, 'grant-new');
		expectClosed(replaced);
		expect(evaluate(replaced, entries(scope, 'grant-new')).invalidationScope).toEqual([]);
	});

	it('drops stale responses and handles independently of fresh entries in the same snapshot', () => {
		const fresh = { ...scope, switchRevision: 6 };
		const old: readonly ErpRevocationSurface[] = ['history-back', 'download', 'subscription', 'late-response'];
		const mixed = entries(fresh).map(probe => old.includes(probe.surface) ? entry(probe.surface) : probe);
		const result = evaluate(snapshot(fresh), mixed);
		expect(result.invalidationScope).toEqual(old);
		for (const row of result.matrix) {
			expect(row.returnsNewContent).toBe(!old.includes(row.surface));
		}
	});

	it('separates absent surfaces, absent receipts and upstream permission denials', () => {
		const partial: ErpRevocationSnapshot = {
			...current, availableSurfaces: ['page', 'download', 'search', 'list'],
			grant: { ...current.grant, surfaces: ['page', 'download', 'list'] },
		};
		const result = evaluate(partial, [entry('page'), { surface: 'download', receipt: null }, entry('search')]);
		expect(result.gaps).toEqual(erpRevocationSurfaces.filter(id => !partial.availableSurfaces.includes(id)));
		expect(result.invalidationScope).toEqual(['list', 'search', 'download']);
		expect(result.matrix.filter(row => row.reason !== 'gap').map(row => [row.surface, row.reason]))
			.toEqual([['page', 'current'], ['list', 'missing-receipt'], ['search', 'not-granted'],
				['download', 'missing-receipt']]);
		const absent = expectClosed({ ...current, availableSurfaces: [] }, []);
		expect(absent.gaps).toEqual(erpRevocationSurfaces);
		expect(absent.invalidationScope).toEqual([]);
		expectClosed(current, []);
		expectClosed(null);
	});

	it('rejects mismatched grants and receipts even when identities or versions look plausible', () => {
		const changes: readonly Partial<ErpAccessScope>[] = [
			{ appId: 'sample-stock' }, { organizationId: 11 }, { subjectId: 12 }, { deviceId: 13 },
			{ companyId: 14 }, { role: 'app-admin' }, { catalogVersion: 2 }, { switchRevision: 3 },
			{ membershipRevision: 5 }, { eligibilityRevision: 4 }, { selectionGeneration: 6 },
			{ dependencies: ['catalog', 'other'] }, { dependencies: ['units'] },
		];
		for (const change of changes) {
			const changed = { ...scope, ...change };
			expectClosed(current, entries(changed));
			expectClosed({ ...current, grant: { ...current.grant, scope: changed } });
		}
		const reordered = { ...scope, dependencies: ['units', 'catalog'] };
		expect(evaluate(current, entries(reordered)).invalidationScope).toEqual([]);
	});

	it('rejects missing, revoked, expired and future grants at the instant of delivery', () => {
		expectClosed({ ...current, grant: null });
		expectClosed({ ...current, grant: { ...current.grant, status: 'revoked' } });
		expectClosed({ ...current, nowMs: current.grant.expiresAtMs });
		expectClosed({ ...current, nowMs: current.grant.issuedAtMs - 1 });
		expect(evaluate({ ...current, nowMs: current.grant.issuedAtMs }, original).invalidationScope)
			.toEqual([]);
	});

	it('fails closed even when all copies agree on invalid numbers, IDs or roles', () => {
		for (const value of [0, -1, 1.5, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			for (const key of ['organizationId', 'subjectId', 'deviceId', 'companyId', 'catalogVersion',
				'switchRevision', 'eligibilityRevision', 'membershipRevision', 'selectionGeneration'] as const) {
				const invalid = { ...scope, [key]: value };
				expectClosed(snapshot(invalid), entries(invalid));
			}
			expectClosed({ ...current, nowMs: value });
			expectClosed({ ...current, grant: { ...current.grant, issuedAtMs: value } });
			expectClosed({ ...current, grant: { ...current.grant, expiresAtMs: value } });
		}
		for (const appId of ['', ' sample', 'sample\n', 'a/b', 'a'.repeat(65)]) {
			const invalid = { ...scope, appId };
			expectClosed(snapshot(invalid), entries(invalid));
			expectClosed(snapshot(scope, appId), entries(scope, appId));
		}
		for (const role of ['guest', 'unknown' as ErpAccessScope['role']] as const) {
			const invalid = { ...scope, role };
			expectClosed(snapshot(invalid), entries(invalid));
		}
		for (const dependencies of [['catalog', 'catalog'], [''], [scope.appId]]) {
			const invalid = { ...scope, dependencies };
			expectClosed(snapshot(invalid), entries(invalid));
		}
	});

	it('rejects ambiguous inventories, duplicate proof, contradictory bindings and unknown enums', () => {
		const unknown = 'unknown' as ErpRevocationSurface;
		const page = entry('page');
		const list = entry('list');
		for (const surfaces of [['page', 'page'], ['page', unknown]] as const) {
			expectClosed({ ...current, availableSurfaces: surfaces });
			expectClosed({ ...current, grant: { ...current.grant, surfaces } });
		}
		expectClosed(current, [page, page]);
		expectClosed(current, [page, { surface: 'page', receipt: null }]);
		expectClosed(current, [page, { ...list, receipt: { ...list.receipt, receiptId: page.receipt.receiptId } }]);
		expectClosed(current, [page, { ...list, receipt: { ...list.receipt, receiptId: '' } }]);
		expectClosed(current, [page, { ...list, receipt: entry('search').receipt }]);
		expectClosed(current, [page, entry(unknown)]);
		expectClosed({ ...current, switchResult: 'unknown' as ErpRevocationSnapshot['switchResult'] });
		expectClosed({ ...current, membership: 'unknown' as ErpRevocationSnapshot['membership'] });
		expectClosed({ ...current, grant: { ...current.grant, status: 'unknown' as 'active' } });
	});

	it('freezes detached results and leaves caller-owned arrays and records mutable', () => {
		const dependencies = ['units', 'catalog'];
		const state = snapshot({ ...scope, dependencies });
		const probes = entries();
		const result = evaluate(state, probes);
		for (const value of [result, result.projection, result.projection?.dependencies,
			result.matrix, ...result.matrix, result.invalidationScope, result.gaps]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		for (const value of [state, state.scope, state.scope.dependencies, state.grant, state.grant.surfaces,
			state.availableSurfaces, probes, ...probes, ...probes.map(probe => probe.receipt)]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		expect(state.scope.dependencies).toEqual(['units', 'catalog']);
		dependencies.length = 0;
		state.availableSurfaces.length = 0;
		state.grant.surfaces.length = 0;
		probes.length = 0;
		expect(result.projection?.dependencies).toEqual(['units', 'catalog']);
		expect(result.matrix.every(row => row.returnsNewContent)).toBe(true);
		expect(result.gaps).toEqual([]);
	});
});

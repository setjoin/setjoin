import { describe, expect, it } from 'vitest';
import {
	applyErpAppEntitlementCommand as apply,
	erpAppEntitlementLifecycle,
	evaluateErpAppAccess as access,
	type ErpAccessRequest,
	type ErpEntitlementCommand,
	type ErpEntitlementSnapshot,
} from './erpAppEntitlementLifecycle';

const scope = {
	organizationId: 'org-a', companyId: 'company-a', catalogVersion: 3, entitlementRevision: 7,
} as const;
const member = {
	subjectId: 'member-a', deviceId: 'device-a', role: 'member', membershipRevision: 4,
	selectionGeneration: 2, receiptId: 'binding-a', status: 'active', expiresOn: '2024-07-01',
} as const;
const admin = {
	...member, subjectId: 'admin-a', deviceId: 'device-b', role: 'app-admin', receiptId: 'binding-b',
} as const;
const core = { appId: 'core', enabled: true, protected: false, dependencies: [] } as const;
const orders = { ...core, appId: 'orders', dependencies: ['core'] } as const;
const reports = { ...orders, appId: 'reports', dependencies: ['orders'], enabled: false } as const;
const grant = {
	subjectId: member.subjectId, membershipRevision: member.membershipRevision,
	appId: orders.appId, receiptId: 'grant-a', status: 'active', expiresOn: '2024-06-16',
	actions: ['open-page', 'subscription', 'deep-link', 'download'], fields: ['total'],
} as const;
const state: ErpEntitlementSnapshot = {
	...scope, asOf: '2024-06-15', apps: [core, orders, reports],
	bindings: [member, admin], grants: [grant],
};

function identity(binding: ErpEntitlementSnapshot['bindings'][number]) {
	return {
		...scope, subjectId: binding.subjectId, deviceId: binding.deviceId,
		membershipRevision: binding.membershipRevision, selectionGeneration: binding.selectionGeneration,
		bindingReceiptId: binding.receiptId,
	} as const;
}

const request = {
	...identity(member), appId: orders.appId, action: 'open-page', fieldId: 'total',
	grantReceiptId: grant.receiptId,
} as const satisfies ErpAccessRequest;
const disable = {
	...identity(admin), source: 'admin', action: 'disable', appId: orders.appId,
} as const satisfies ErpEntitlementCommand;
const enable = {
	...disable, source: 'legacy', action: 'enable', appId: reports.appId,
} as const satisfies ErpEntitlementCommand;
const emergency = {
	...disable, source: 'import', action: 'emergency-revoke', appId: core.appId,
	targetSubjectId: member.subjectId, targetMembershipRevision: member.membershipRevision,
} as const satisfies ErpEntitlementCommand;

function applied(snapshot: ErpEntitlementSnapshot, command: ErpEntitlementCommand) {
	const result = apply(snapshot, command);
	if (result.status !== 'applied') throw new Error(result.reason);
	return result;
}

function rejects(snapshot: ErpEntitlementSnapshot, command: ErpEntitlementCommand, reason: string) {
	expect(apply(snapshot, command)).toEqual({ ...erpAppEntitlementLifecycle, status: 'rejected', reason });
}

describe('T05.AC1 synthetic ERP access', () => {
	it('keeps the product off even for a complete synthetic match', () => {
		expect(erpAppEntitlementLifecycle).toEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending',
		});
		expect(Object.isFrozen(erpAppEntitlementLifecycle)).toBe(true);
		expect(access(state, request)).toEqual({
			...erpAppEntitlementLifecycle, allowed: true, reason: 'granted',
		});
		expect(access(state, { ...request, ...identity(admin) }).allowed).toBe(false);
	});

	it('requires an explicit enabled switch, live binding and matching field and action grant', () => {
		const denied: readonly ErpEntitlementSnapshot[] = [
			{ ...state, apps: [core], grants: [] },
			{ ...state, apps: [core, { ...orders, enabled: null }] },
			{ ...state, apps: [core, { ...orders, enabled: false }] },
			{ ...state, bindings: [admin] },
			{ ...state, bindings: [{ ...member, status: 'revoked' }] },
			{ ...state, bindings: [{ ...member, expiresOn: state.asOf }] },
			{ ...state, grants: [] },
			{ ...state, grants: [{ ...grant, status: 'revoked' }] },
			{ ...state, grants: [{ ...grant, membershipRevision: 3 }] },
			{ ...state, grants: [{ ...grant, actions: ['download'] }] },
			{ ...state, grants: [{ ...grant, fields: ['cost'] }] },
			{ ...state, asOf: grant.expiresOn },
		];
		for (const snapshot of denied) expect(access(snapshot, request).allowed).toBe(false);
	});

	it('rejects cross-scope, stale, unreceipted and unknown requests', () => {
		for (const patch of [
			{ organizationId: 'org-b' }, { companyId: 'company-b' }, { subjectId: 'unknown' },
			{ deviceId: 'device-b' }, { appId: 'missing' }, { fieldId: 'cost' }, { action: 'print' },
			{ selectionGeneration: 1 }, { membershipRevision: 3 }, { catalogVersion: 2 },
			{ entitlementRevision: 6 }, { bindingReceiptId: undefined }, { grantReceiptId: undefined },
			{ bindingReceiptId: admin.receiptId }, { grantReceiptId: member.receiptId },
		]) {
			expect(access(state, { ...request, ...patch } as ErpAccessRequest).allowed).toBe(false);
		}
	});
});

describe('T05.AC2 synthetic ERP command path', () => {
	it.each(['admin', 'legacy', 'import'] as const)('applies identical constraints for %s', (source) => {
		const command = { ...disable, source };
		const result = applied(state, command);
		expect(result.receipt).toEqual({
			...scope, previousRevision: 7, entitlementRevision: 8, actorId: admin.subjectId,
			action: 'disable', source, appId: 'orders', dependencies: ['core'],
			invalidation: {
				subjectId: null, membershipRevision: null, appIds: ['orders'], surfaces: grant.actions,
			},
		});
		rejects(state, { ...command, ...identity(member) }, 'admin-required');
		rejects(state, { ...command, companyId: 'company-b' }, 'wrong-scope');
		rejects(state, { ...command, bindingReceiptId: '' }, 'invalid-binding');
		rejects(state, { ...command, selectionGeneration: 1 }, 'invalid-binding');
		rejects(state, { ...command, catalogVersion: 2 }, 'stale-revision');
		rejects(state, { ...command, appId: 'core' }, 'dependency-conflict');
		rejects(result.snapshot, command, 'stale-revision');
		rejects(result.snapshot, { ...command, entitlementRevision: 8 }, 'unchanged');
	});

	it('rejects the stale loser and its conflicting retry in both serialization orders', () => {
		const enabled = applied(state, enable).snapshot;
		expect(enabled.apps.map((app) => app.enabled)).toEqual([true, true, true]);
		rejects(enabled, disable, 'stale-revision');
		rejects(enabled, { ...disable, entitlementRevision: 8 }, 'dependency-conflict');

		const disabled = applied(state, disable).snapshot;
		expect(disabled.apps.map((app) => app.enabled)).toEqual([true, false, false]);
		rejects(disabled, enable, 'stale-revision');
		rejects(disabled, { ...enable, entitlementRevision: 8 }, 'dependency-conflict');
	});

	it('requires fresh access after disable and re-enable, including delayed work', () => {
		const off = applied(state, disable).snapshot;
		const on = applied(off, { ...enable, appId: 'orders', entitlementRevision: 8 }).snapshot;
		for (const action of grant.actions) {
			const original = { ...request, action };
			expect(access(off, { ...original, entitlementRevision: 8 }).reason).toBe('disabled');
			expect(access(on, original).reason).toBe('stale-revision');
			expect(access(on, { ...original, entitlementRevision: 9 }).allowed).toBe(true);
		}
	});

	it('revokes through protected and transitive dependencies for only the selected employee', () => {
		const other = { ...member, subjectId: 'member-c', deviceId: 'device-c', receiptId: 'binding-c' };
		const before: ErpEntitlementSnapshot = {
			...state,
			apps: [{ ...core, protected: true }, orders, { ...reports, enabled: true }, { ...core, appId: 'tax' }],
			bindings: [...state.bindings, other],
			grants: [
				grant, { ...grant, appId: 'core', receiptId: 'grant-core' },
				{ ...grant, appId: 'reports', receiptId: 'grant-reports' },
				{ ...grant, appId: 'tax', receiptId: 'grant-tax' },
				{ ...grant, subjectId: other.subjectId, receiptId: 'grant-c' },
			],
		};
		rejects(before, { ...disable, appId: 'core' }, 'protected');
		const { snapshot, receipt } = applied(before, emergency);
		expect(receipt.invalidation).toEqual({
			subjectId: member.subjectId, membershipRevision: 4,
			appIds: ['core', 'orders', 'reports'], surfaces: grant.actions,
		});
		expect(snapshot.apps).toEqual(before.apps);
		expect(snapshot.grants.map((row) => row.status)).toEqual([
			'revoked', 'revoked', 'revoked', 'active', 'active',
		]);
		for (const action of grant.actions) {
			expect(access(before, { ...request, action }).allowed).toBe(true);
			expect(access(snapshot, { ...request, action }).reason).toBe('stale-revision');
			expect(access(snapshot, { ...request, action, entitlementRevision: 8 }).reason).toBe('invalid-grant');
		}
		expect(access(snapshot, {
			...request, ...identity(other), entitlementRevision: 8, grantReceiptId: 'grant-c',
		}).allowed).toBe(true);
		rejects(snapshot, { ...emergency, entitlementRevision: 8 }, 'unchanged');
	});

	it('cannot restore revoked grants by toggling the switch or refreshing membership', () => {
		const revoked = applied(state, { ...emergency, appId: 'orders' }).snapshot;
		const off = applied(revoked, { ...disable, entitlementRevision: 8 }).snapshot;
		const on = applied(off, { ...enable, appId: 'orders', entitlementRevision: 9 }).snapshot;
		expect(access(on, { ...request, entitlementRevision: 10 }).allowed).toBe(false);
		const rejoined = { ...member, membershipRevision: 5, receiptId: 'binding-new' };
		const refreshed = { ...state, bindings: [admin, rejoined] };
		expect(access(refreshed, { ...request, ...identity(rejoined) }).allowed).toBe(false);
		rejects(refreshed, emergency, 'invalid-target');
	});

	it('keeps authorization and revision checks on emergency commands', () => {
		rejects(state, { ...emergency, ...identity(member) }, 'admin-required');
		rejects(state, { ...emergency, organizationId: 'org-b' }, 'wrong-scope');
		rejects(state, { ...emergency, targetSubjectId: 'missing' }, 'invalid-target');
		rejects(state, { ...emergency, entitlementRevision: 6 }, 'stale-revision');
		rejects(state, { ...emergency, membershipRevision: 1 }, 'invalid-binding');
		rejects({ ...state, bindings: [member, { ...admin, expiresOn: state.asOf }] }, emergency, 'invalid-binding');
		rejects({ ...state, bindings: [member, { ...admin, status: 'revoked' }] }, emergency, 'invalid-binding');
		rejects({ ...state, apps: [{ ...core, enabled: null }], grants: [] }, emergency, 'missing-switch');
	});
});

describe('synthetic input and output boundaries', () => {
	it('rejects malformed, ambiguous and contradictory evidence on both paths', () => {
		const malformed: readonly unknown[] = [
			{ organizationId: ' org-a' }, { companyId: 'company-a\n' },
			{ asOf: '2024-02-30' }, { grants: [{ ...grant, expiresOn: 'invalid' }] },
			{ apps: [core, orders, orders] }, { apps: [core, orders, { ...orders, enabled: false }] },
			{ apps: [core, { ...orders, dependencies: ['core', 'core'] }] },
			{ apps: [orders] }, { apps: [{ ...core, enabled: false }, orders] },
			{ apps: [{ ...core, dependencies: ['orders'] }, orders] },
			{ apps: [core, orders, { ...reports, dependencies: ['reports'] }] },
			{ apps: [core, { ...orders, enabled: 'yes' }] },
			{ bindings: [member, admin, { ...member, receiptId: 'duplicate' }] },
			{ bindings: [member, { ...admin, role: 'owner' }] },
			{ bindings: [member, { ...admin, status: 'pending' }] },
			{ grants: [grant, { ...grant, receiptId: 'duplicate', status: 'revoked' }] },
			{ grants: [{ ...grant, status: 'unknown' }] }, { grants: [{ ...grant, receiptId: '' }] },
			{ grants: [{ ...grant, receiptId: admin.receiptId }] },
			{ grants: [{ ...grant, fields: ['total', 'total'] }] },
			{ grants: [{ ...grant, actions: ['open-page', 'open-page'] }] },
			{ grants: [{ ...grant, actions: ['open-page', 'other'] }] },
			{ bindings: [null] }, { apps: null }, { grants: [null] },
		];
		for (const patch of malformed) {
			const invalid = { ...state, ...(patch as Partial<ErpEntitlementSnapshot>) };
			expect(access(invalid, request).reason).toBe('invalid-input');
			rejects(invalid, disable, 'invalid-input');
		}
	});

	it('rejects unknown command variants and ambiguous targets', () => {
		for (const patch of [{ action: 'toggle' }, { source: 'direct' }, { targetSubjectId: member.subjectId }]) {
			rejects(state, { ...disable, ...patch } as ErpEntitlementCommand, 'invalid-command');
		}
	});

	it.each([NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])(
		'rejects invalid counters even when both sides supply %s', (value) => {
			const invalid = { ...state, entitlementRevision: value };
			expect(access(invalid, { ...request, entitlementRevision: value }).allowed).toBe(false);
			rejects(invalid, { ...disable, entitlementRevision: value }, 'invalid-input');
			rejects({ ...state, catalogVersion: value }, disable, 'invalid-input');
			rejects({ ...state, bindings: [member, { ...admin, selectionGeneration: value }] }, disable, 'invalid-input');
			rejects({ ...state, grants: [{ ...grant, membershipRevision: value }] }, disable, 'invalid-input');
		},
	);

	it('cannot roll over the shared revision', () => {
		const entitlementRevision = Number.MAX_SAFE_INTEGER;
		rejects({ ...state, entitlementRevision }, { ...disable, entitlementRevision }, 'revision-exhausted');
	});

	it('freezes each output level without retaining or freezing fixture objects', () => {
		function checkFrozen(value: unknown) {
			if (value === null || typeof value !== 'object') return;
			expect(Object.isFrozen(value)).toBe(true);
			for (const child of Object.values(value)) checkFrozen(child);
		}
		const dependencies = ['core'];
		const fields = ['total'];
		const input = { ...state, apps: [core, { ...orders, dependencies }], grants: [{ ...grant, fields }] };
		const result = applied(input, disable);
		checkFrozen(result);
		checkFrozen(access(input, request));
		checkFrozen(access(result.snapshot, request));
		checkFrozen(apply(result.snapshot, disable));
		expect(Object.isFrozen(input)).toBe(false);
		expect(Object.isFrozen(member)).toBe(false);
		expect(Object.isFrozen(grant.actions)).toBe(false);
		expect(input.apps[1].enabled).toBe(true);
		dependencies.push('extra');
		fields.push('other');
		expect(result.snapshot.apps[1].dependencies).toEqual(['core']);
		expect(result.receipt.dependencies).toEqual(['core']);
		expect(result.snapshot.grants[0].fields).toEqual(['total']);
	});
});

import { describe, expect, it } from 'vitest';
import {
	projectErpWorkbenchEntryScope as project,
	type WorkbenchApp,
	type WorkbenchGrant,
	type WorkbenchIntent,
	type WorkbenchSnapshot,
} from './erpWorkbenchEntryScope';

const nowMs = Date.parse('2024-06-15T12:00:00Z');
const identity = {
	organizationId: 'org-a',
	subjectId: 'member-a',
	deviceId: 'device-a',
	authGeneration: 2,
	selectionGeneration: 3,
	revocationGeneration: 4,
	catalogRevision: 5,
} as const;
const member = { companyId: 'north', revision: 6 } as const;
const app = {
	appId: 'orders',
	namespace: 'sales',
	path: '/erp/sales/orders',
	version: 1,
	contractVersion: 1,
	domain: 'erp',
	authorization: 't05',
	switchedOn: true,
	dependencies: ['forms'],
} as const satisfies WorkbenchApp;
const otherApp = {
	...app, appId: 'stock', namespace: 'inventory', path: '/erp/inventory/stock',
} as const;
const grant = {
	...identity,
	companyId: member.companyId,
	membershipRevision: member.revision,
	appId: app.appId,
	receiptId: 'receipt-a',
	action: 'open',
	status: 'granted',
	expiresAtMs: Date.parse('2024-06-16T00:00:00Z'),
} as const satisfies WorkbenchGrant;
const otherGrant = { ...grant, appId: otherApp.appId, receiptId: 'receipt-b' } as const;
const base = {
	...identity,
	host: 'web',
	widthPx: 768,
	nowMs,
	role: 'employee',
	memberships: [member, { companyId: 'south', revision: 7 }],
	selectedCompanyId: member.companyId,
	availableDependencies: ['forms'],
	catalog: [app, otherApp],
	grants: [grant, otherGrant],
} as const satisfies WorkbenchSnapshot;

const blocked = { state: 'blocked', target: null, discardContent: true, focusedAppId: null };

describe.each(['web', 'online-electron'] as const)('T32 synthetic %s', (host) => {
	const snapshot = { ...base, host };

	it('distinguishes missing selection, permission, single and multiple entries', () => {
		expect(project({ ...snapshot, selectedCompanyId: null, memberships: [] })).toMatchObject({
			state: 'no-company', entries: [], target: null,
		});
		for (const patch of [
			{ role: 'guest' }, { selectedCompanyId: 'west' }, { grants: [] },
			{ memberships: [] }, { availableDependencies: [] },
		] as const) {
			expect(project({ ...snapshot, ...patch })).toMatchObject({
				state: 'no-permission', entries: [], target: null,
			});
		}
		const one = project({ ...snapshot, grants: [otherGrant] });
		expect(one).toMatchObject({ state: 'one-entry', focusedAppId: 'stock', target: null });
		expect(one.entries.map((entry) => entry.appId)).toEqual(['stock']);
		const many = project({ ...snapshot, grants: [otherGrant, grant] });
		expect(many).toMatchObject({
			state: 'multiple-entries', enabled: false, g0Status: 'no-go', liveVerification: 'pending',
		});
		expect(many.entries.map((entry) => entry.appId)).toEqual(['orders', 'stock']);
	});

	it('keeps rail and drawer order, keyboard activation and focus recovery consistent', () => {
		const wide = project(snapshot);
		const narrow = { ...snapshot, widthPx: 767 };
		expect(wide.navigation).toBe('rail');
		expect(project(narrow)).toMatchObject({ navigation: 'drawer', entries: wide.entries });
		const [first, last] = wide.entries;
		for (const [entry, key, focusedAppId] of [
			[first, 'ArrowDown', 'stock'], [first, 'ArrowUp', 'stock'],
			[last, 'ArrowDown', 'orders'], [last, 'Home', 'orders'], [first, 'End', 'stock'],
		] as const) {
			expect(project(narrow, { kind: 'key', key, entry })).toMatchObject({
				focus: 'entry', focusedAppId, target: null,
			});
		}
		for (const key of ['Enter', ' '] as const) {
			expect(project(narrow, { kind: 'key', key, entry: last })).toMatchObject({
				state: 'loading', target: last, focus: 'main', discardContent: true,
			});
		}
		const escape = { kind: 'key', key: 'Escape', entry: last } as const;
		expect(project(narrow, escape).focus).toBe('drawer-trigger');
		expect(project(snapshot, escape).focus).toBe('rail-trigger');
		expect(project(narrow, { kind: 'load-error', entry: last })).toMatchObject({
			state: 'error', focus: 'entry', focusedAppId: 'stock', discardContent: true, target: null,
		});
	});

	it('starts a fresh load for links and history and only accepts current completions', () => {
		const [entry] = project(snapshot).entries;
		for (const kind of ['open', 'deep-link', 'history'] as const) {
			expect(project(snapshot, { kind, entry })).toMatchObject({
				state: 'loading', target: entry, discardContent: true,
			});
		}
		expect(project(snapshot, { kind: 'load-complete', entry })).toMatchObject({
			state: 'ready', target: entry, discardContent: false, enabled: false,
		});
	});

	it('drops stale loads, focus, history and links even when the app is granted again', () => {
		const [entry] = project(snapshot).entries;
		const switched = {
			...snapshot, selectedCompanyId: 'south', selectionGeneration: 4,
			grants: [{ ...grant, companyId: 'south', membershipRevision: 7, selectionGeneration: 4 }],
		};
		expect(project(switched).state).toBe('one-entry');
		const changes: readonly WorkbenchSnapshot[] = [
			switched,
			{ ...snapshot, selectionGeneration: 5, grants: [{ ...grant, selectionGeneration: 5 }] },
			{ ...snapshot, revocationGeneration: 6, grants: [{ ...grant, revocationGeneration: 6 }] },
			{ ...snapshot, catalogRevision: 7, grants: [{ ...grant, catalogRevision: 7 }] },
			{ ...snapshot, authGeneration: 8, grants: [{ ...grant, authGeneration: 8 }] },
			{ ...snapshot, memberships: [{ ...member, revision: 9 }], grants: [{ ...grant, membershipRevision: 9 }] },
			{ ...snapshot, grants: [{ ...grant, receiptId: 'replacement' }] },
			{ ...snapshot, grants: [{ ...grant, status: 'revoked' }, otherGrant] },
			{ ...snapshot, nowMs: grant.expiresAtMs },
			{ ...snapshot, selectedCompanyId: null },
			{ ...snapshot, role: 'guest' },
		];
		for (const current of changes) {
			for (const kind of ['open', 'load-complete', 'load-error', 'history', 'deep-link'] as const) {
				expect(project(current, { kind, entry })).toMatchObject(blocked);
			}
			expect(project(current, { kind: 'key', key: 'Enter', entry })).toMatchObject(blocked);
		}
	});

	it('prompts upgrades only for eligible entries and never opens unknown versions', () => {
		for (const change of [{ version: 2 }, { contractVersion: 2 }]) {
			const unknown = { ...app, ...change };
			const only = { ...snapshot, catalog: [unknown], grants: [grant] };
			expect(project(only)).toMatchObject({
				state: 'upgrade-required', entries: [], upgradeRequired: true, target: null,
			});
			expect(project({ ...only, grants: [] }).upgradeRequired).toBe(false);
			expect(project({ ...snapshot, catalog: [unknown, otherApp] })).toMatchObject({
				state: 'one-entry', focusedAppId: 'stock', upgradeRequired: true,
			});
			const [entry] = project(snapshot).entries;
			expect(project(snapshot, { kind: 'deep-link', entry: { ...entry, ...change } }))
				.toMatchObject({ state: 'upgrade-required', target: null, discardContent: true });
		}
	});
});

describe('T32 input boundaries', () => {
	it('requires exact subject, device, company, revisions and an unexpired grant', () => {
		for (const change of [
			{ organizationId: 'org-b' }, { subjectId: 'member-b' }, { deviceId: 'device-b' },
			{ companyId: 'south' }, { membershipRevision: 5 }, { selectionGeneration: 2 },
			{ revocationGeneration: 3 }, { authGeneration: 1 }, { catalogRevision: 4 },
			{ status: 'revoked' }, { expiresAtMs: nowMs - 1 },
		] as const) {
			expect(project({ ...base, grants: [{ ...grant, ...change }] }).entries).toEqual([]);
		}
		expect(project({ ...base, catalog: [{ ...app, switchedOn: false }] }).entries).toEqual([]);
	});

	it('rejects malformed inputs, collisions and conflicting decisions in either order', () => {
		const revoked = { ...grant, receiptId: 'revoked', status: 'revoked' };
		for (const change of [
			{ host: 'offline' }, { role: 'owner' }, { organizationId: '' }, { subjectId: ' *' },
			{ deviceId: 'bad\nvalue' }, { selectedCompanyId: '../north' }, { nowMs: NaN },
			{ widthPx: Infinity }, { authGeneration: 1.5 }, { selectionGeneration: -1 },
			{ revocationGeneration: NaN }, { catalogRevision: Number.MAX_SAFE_INTEGER + 1 },
			{ memberships: [member, { ...member, revision: 9 }] }, { memberships: [null] },
			{ catalog: [app, app] }, { catalog: [app, { ...otherApp, namespace: app.namespace }] },
			{ catalog: [{ ...app, path: '/erp/sales/orders?extra' }] },
			{ catalog: [{ ...app, dependencies: ['forms', 'forms'] }] },
			{ catalog: [{ ...app, authorization: 'public' }] }, { catalog: [{ ...app, domain: 'other' }] },
			{ catalog: [{ ...app, version: NaN }] }, { catalog: [{ ...app, contractVersion: Infinity }] },
			{ grants: [grant, revoked] }, { grants: [revoked, grant] }, { grants: [grant, grant] },
			{ grants: [grant, { ...otherGrant, receiptId: grant.receiptId }] },
			{ grants: [grant, { ...otherGrant, companyId: '' }] },
			{ grants: [grant, { ...otherGrant, membershipRevision: NaN }] },
			{ grants: [{ ...grant, status: 'pending' }] }, { grants: [{ ...grant, action: 'edit' }] },
			{ grants: [{ ...grant, expiresAtMs: Infinity }] }, { grants: [{ ...grant, receiptId: '' }] },
			{ grants: [{ ...grant, receiptId: undefined }] }, { grants: [null] },
		]) {
			expect(project({ ...base, ...change } as unknown as WorkbenchSnapshot)).toMatchObject({
				state: 'invalid', entries: [], target: null, discardContent: true,
			});
		}
	});

	it('blocks tampered links, missing receipts and unknown runtime intents', () => {
		const [entry] = project(base).entries;
		for (const change of [
			{ path: '/erp/inventory/stock' }, { receiptId: '' }, { subjectId: 'member-b' },
			{ deviceId: 'device-b' }, { version: NaN }, { contractVersion: Infinity },
		]) {
			expect(project(base, { kind: 'deep-link', entry: { ...entry, ...change } })).toMatchObject(blocked);
		}
		for (const intent of [
			{ kind: 'resume', entry }, { kind: 'key', key: 'other', entry }, { kind: 'history' },
		]) {
			expect(project(base, intent as WorkbenchIntent)).toMatchObject(blocked);
		}
	});

	it('detaches and deeply freezes every returned object without freezing fixtures', () => {
		const catalog = [{ ...app, dependencies: ['forms'] }];
		const grants = [{ ...grant }];
		const input = { ...base, catalog, grants };
		const entry = { ...project(input).entries[0] };
		const result = project(input, { kind: 'open', entry });
		for (const item of [result, result.entries, ...result.entries, result.target]) {
			expect(Object.isFrozen(item)).toBe(true);
		}
		for (const item of [input, catalog, catalog[0], catalog[0].dependencies, grants, grants[0], entry]) {
			expect(Object.isFrozen(item)).toBe(false);
		}
		expect(result.target).not.toBe(entry);
		entry.path = '/changed';
		catalog[0].dependencies.push('extra');
		grants.pop();
		expect(result.target?.path).toBe(app.path);
		expect(result.entries).toHaveLength(1);
		expect(project(input).entries).toEqual([]);
	});
});

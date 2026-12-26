import { describe, expect, it } from 'vitest';
import {
	canReuseErpPageItem, discoverErpCompanies, erpNoMailCompanySwitch, switchErpCompany,
	type ErpCompanyAction, type ErpCompanyContext, type ErpCompanyGrant, type ErpCompanySession,
	type ErpEligibilityProjection, type ErpPageItem
} from './erpNoMailCompanySwitch';

const nowMs = Date.parse('2024-06-15T00:00:00Z');
const binding = {
	sourceId: 'host', organizationId: 'org-1', subjectId: 'worker-1', deviceId: 'device-1',
	memberKey: 'member-1', sessionGeneration: 3, membershipRevision: 7, receiptId: 'receipt-7'
};
const employee = {
	...binding, authenticated: true, role: 'employee' as const, hasMailbox: false,
	selectionGeneration: 0, companyId: null
};
const grantA = { companyId: 'A', entryId: 'entry-A', status: 'active' as const, expiresAtMs: nowMs + 1000 };
const grantB = { ...grantA, companyId: 'B', entryId: 'entry-B' };
const projection = { ...binding, status: 'active' as const, grants: [grantA, grantB] };
const initial = { session: employee, projection, nowMs };
const pageItems = ['response', 'draft', 'pagination', 'subscription', 'offline'] as const;

function select(context: ErpCompanyContext, companyId: string) {
	if (!context.session) throw new Error('Expected an authenticated fixture');
	const result = switchErpCompany(context, { type: 'select', from: context.session, companyId });
	expect(result.discard).toEqual(pageItems);
	if (result.status !== 'selected') throw new Error('Expected a valid selection');
	return result.session;
}

function expectDenied(context: ErpCompanyContext) {
	expect(discoverErpCompanies(context)).toEqual({ status: 'denied', companies: [] });
	const from = context.session ?? employee;
	expect(switchErpCompany(context, { type: 'select', from, companyId: 'A' }))
		.toEqual({ status: 'denied', session: null, discard: pageItems });
	expect(canReuseErpPageItem(context, 'response', from)).toBe(false);
}

describe('T03.AC2 synthetic company discovery', () => {
	it('keeps the boundary OFF and returns only company and entry IDs without a mailbox', () => {
		expect(erpNoMailCompanySwitch).toEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending'
		});
		expect(Object.isFrozen(erpNoMailCompanySwitch)).toBe(true);
		const directory = discoverErpCompanies(initial);
		expect(directory).toEqual({
			status: 'multiple',
			companies: [{ companyId: 'A', entryId: 'entry-A' }, { companyId: 'B', entryId: 'entry-B' }]
		});
		const withMailbox = { ...employee, hasMailbox: true };
		expect(discoverErpCompanies({ ...initial, session: withMailbox })).toEqual(directory);
	});

	it('distinguishes an eligible empty directory from denial and requires explicit selection', () => {
		const empty = { ...initial, projection: { ...projection, grants: [] } };
		expect(discoverErpCompanies(empty)).toEqual({ status: 'empty', companies: [] });
		expect(switchErpCompany(empty, { type: 'select', from: employee, companyId: 'A' }).session).toBeNull();
		const single = { ...initial, projection: { ...projection, grants: [grantA] } };
		expect(discoverErpCompanies(single)).toEqual({
			status: 'single', companies: [{ companyId: 'A', entryId: 'entry-A' }]
		});
		expect(canReuseErpPageItem(single, 'draft', employee)).toBe(false);
		expect(select(single, 'A')).toMatchObject({ companyId: 'A', selectionGeneration: 1 });
		for (const companyId of ['B', '', ' A', 'A\n', '*']) {
			expect(switchErpCompany(single, { type: 'select', from: employee, companyId }).session).toBeNull();
		}
	});

	it('does not promote a guest, customer or unauthenticated account to employee', () => {
		for (const role of ['guest', 'customer', 'unknown'] as const) {
			const session = { ...employee, role } as ErpCompanySession;
			expectDenied({ ...initial, session });
		}
		expectDenied({ ...initial, session: { ...employee, authenticated: false } });
		expectDenied({ ...initial, session: null });
		expectDenied({ ...initial, projection: null });
	});

	it('requires a current receipt bound to every host identity and revision field', () => {
		const session = select(initial, 'A');
		for (const change of [
			{ sourceId: 'other' }, { organizationId: 'org-2' }, { subjectId: 'worker-2' },
			{ deviceId: 'device-2' }, { memberKey: 'member-2' }, { sessionGeneration: 2 },
			{ membershipRevision: 6 }, { receiptId: 'receipt-6' }, { receiptId: '' }
		]) {
			expectDenied({ session, nowMs, projection: { ...projection, ...change } });
		}
		for (const status of ['revoked', 'unknown'] as const) {
			expectDenied({ session, nowMs, projection: { ...projection, status } as ErpEligibilityProjection });
		}
	});

	it('rejects malformed matching IDs, missing receipts and unsafe numbers', () => {
		for (const key of ['sourceId', 'organizationId', 'subjectId', 'deviceId', 'memberKey', 'receiptId']) {
			for (const id of ['', 'bad id', 'bad\n', undefined]) {
				expectDenied({ session: { ...employee, [key]: id }, projection: { ...projection, [key]: id }, nowMs });
			}
		}
		for (const value of [NaN, Infinity, -Infinity, -1, 0.5, Number.MAX_SAFE_INTEGER + 1]) {
			expectDenied({ ...initial, nowMs: value });
			expectDenied({ ...initial, session: { ...employee, selectionGeneration: value } });
			for (const key of ['membershipRevision', 'sessionGeneration']) {
				expectDenied({ session: { ...employee, [key]: value }, projection: { ...projection, [key]: value }, nowMs });
			}
			expectDenied({ ...initial, projection: { ...projection, grants: [{ ...grantA, expiresAtMs: value }] } });
		}
	});

	it('rejects malformed, duplicate or contradictory rows even when inactive or reordered', () => {
		const revoked = { ...grantA, status: 'revoked' as const };
		for (const grants of [
			[grantA, grantA], [revoked, grantA], [grantA, revoked],
			[grantA, { ...grantB, companyId: 'A' }], [grantA, { ...grantB, entryId: 'entry-A' }],
			[grantA, { ...grantB, companyId: ' ' }], [grantA, { ...grantB, entryId: '' }],
			[grantA, { ...grantB, status: 'unknown' } as unknown as ErpCompanyGrant]
		]) {
			expectDenied({ ...initial, projection: { ...projection, grants } });
		}
	});

	it('detaches and freezes each output without freezing or exposing caller data', () => {
		const session = { ...employee };
		const grant = { ...grantA };
		const input = { session, projection: { ...projection, grants: [grant] }, nowMs };
		const directory = discoverErpCompanies(input);
		const result = switchErpCompany(input, { type: 'select', from: session, companyId: 'A' });
		for (const value of [directory, directory.companies, directory.companies[0], result, result.session, result.discard]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(input).toEqual({ ...initial, projection: { ...projection, grants: [grantA] } });
		session.subjectId = 'changed';
		grant.entryId = 'changed';
		input.projection.grants.pop();
		expect(directory.companies).toEqual([{ companyId: 'A', entryId: 'entry-A' }]);
		expect(result.session?.subjectId).toBe('worker-1');
		expect(result.session).not.toHaveProperty('hasMailbox');
	});
});

describe('T03.AC3 selection generation and page cleanup', () => {
	it('drops first-round A and B work on A → B → A, including stale selection requests', () => {
		const first = select(initial, 'A');
		const second = select({ ...initial, session: first }, 'B');
		const third = select({ ...initial, session: second }, 'A');
		const current = { ...initial, session: third };
		expect([first.selectionGeneration, second.selectionGeneration, third.selectionGeneration]).toEqual([1, 2, 3]);
		for (const kind of pageItems) {
			expect(canReuseErpPageItem(current, kind, first)).toBe(false);
			expect(canReuseErpPageItem(current, kind, second)).toBe(false);
			expect(canReuseErpPageItem(current, kind, third)).toBe(true);
		}
		expect(switchErpCompany(current, { type: 'select', from: first, companyId: 'B' }).session).toBeNull();
	});

	it('isolates each page scope dimension even at the same selection generation', () => {
		const session = select(initial, 'A');
		const current = { ...initial, session };
		for (const change of [
			{ sourceId: 'other' }, { organizationId: 'org-2' }, { subjectId: 'worker-2' },
			{ deviceId: 'device-2' }, { memberKey: 'member-2' }, { sessionGeneration: 4 },
			{ receiptId: 'receipt-8' }, { membershipRevision: 8 }, { companyId: 'B' }
		]) {
			const captured = { ...session, ...change };
			expect(canReuseErpPageItem(current, 'draft', captured)).toBe(false);
			expect(switchErpCompany(current, { type: 'select', from: captured, companyId: 'B' }).session).toBeNull();
		}
	});

	it('rechecks expiry and withdrawal without hiding another active grant', () => {
		const session = select(initial, 'A');
		const current = { ...initial, session };
		for (const grant of [
			{ ...grantA, expiresAtMs: nowMs }, { ...grantA, expiresAtMs: nowMs - 1 },
			{ ...grantA, status: 'revoked' as const }
		]) {
			const withdrawn = { ...current, projection: { ...projection, grants: [grant, grantB] } };
			expect(discoverErpCompanies(withdrawn)).toEqual({
				status: 'single', companies: [{ companyId: 'B', entryId: 'entry-B' }]
			});
			expect(switchErpCompany(withdrawn, { type: 'select', from: session, companyId: 'A' }).session).toBeNull();
			for (const kind of pageItems) expect(canReuseErpPageItem(withdrawn, kind, session)).toBe(false);
		}
	});

	it('requires fresh evidence and selection after withdrawal and regrant', () => {
		const first = select(initial, 'A');
		const withdrawal = { membershipRevision: 8, receiptId: 'receipt-8' };
		const revoked = { ...projection, ...withdrawal, status: 'revoked' as const };
		expectDenied({ nowMs, session: { ...first, ...withdrawal }, projection: revoked });

		const regrant = { membershipRevision: 9, receiptId: 'receipt-9' };
		const renewed = { ...projection, ...regrant };
		expectDenied({ nowMs, session: first, projection: renewed });
		const unselected = { ...first, ...regrant, companyId: null };
		const session = select({ nowMs, session: unselected, projection: renewed }, 'A');
		const current = { nowMs, session, projection: renewed };
		for (const kind of pageItems) {
			expect(canReuseErpPageItem(current, kind, first)).toBe(false);
			expect(canReuseErpPageItem(current, kind, session)).toBe(true);
		}
	});

	it('clears on logout even without a receipt and fences a fresh login', () => {
		const session = select(initial, 'A');
		const logout = switchErpCompany({ session, projection: null, nowMs }, { type: 'logout' });
		expect(logout).toEqual({ status: 'signed-out', session: null, discard: pageItems });
		expectDenied({ ...initial, session: logout.session });
		const login = {
			nowMs, session: { ...employee, sessionGeneration: 4 }, projection: { ...projection, sessionGeneration: 4 }
		};
		const fresh = { ...login, session: select(login, 'A') };
		for (const kind of pageItems) expect(canReuseErpPageItem(fresh, kind, session)).toBe(false);
	});

	it('never wraps selection generations or accepts unknown runtime actions and item kinds', () => {
		const session = { ...select(initial, 'A'), selectionGeneration: Number.MAX_SAFE_INTEGER };
		const current = { ...initial, session };
		expect(switchErpCompany(current, { type: 'select', from: session, companyId: 'B' }).session).toBeNull();
		const unknown = { type: 'resume', from: employee, companyId: 'A' } as unknown as ErpCompanyAction;
		expect(switchErpCompany(initial, unknown).status).toBe('denied');
		expect(canReuseErpPageItem(current, 'unknown' as ErpPageItem, session)).toBe(false);
	});
});

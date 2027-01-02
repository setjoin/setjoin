import { SvelteDate } from 'svelte/reactivity';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { v030CompanyTx, type V030Routes } from '$lib/api/erp/v030CompanyTx';
import {
	createV031AccountingClient, type PartyCreateRequest, type V031AccountingRoutes
} from '$lib/api/erp/v031Accounting';
import { httpRequest, typedFetch } from '$lib/http';
import {
	previewDocument, validateParty, type DocumentSequence, type Party
} from '../party-master/partyMaster';
import { validateErpShell, type ErpShellSnapshot } from './shellGate';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn(), typedFetch: vi.fn() };
});

const routes = {
	erp_current_company_roles: '/api/fixtures/roles',
	erp_company_tx_enter: '/api/fixtures/enter',
	erp_company_create: '/api/fixtures/create',
	erp_company_grant_membership: '/api/fixtures/grant',
	erp_company_revoke_membership: '/api/fixtures/revoke',
	erp_group_consolidation_assert_readonly: '/api/fixtures/consolidation',
	erp_account_create: '/api/fixtures/accounts',
	erp_journal_create: '/api/fixtures/journals',
	erp_party_create: '/api/fixtures/parties',
	erp_sequence_next: '/api/fixtures/sequences',
	erp_fiscal_period_transition: '/api/fixtures/periods',
	erp_journal_entry_post: '/api/fixtures/post',
	erp_journal_entry_reverse: '/api/fixtures/reverse'
} satisfies V030Routes & V031AccountingRoutes;

// These adjacent company IDs would collide if converted to JS numbers.
const north = { tenantId: '42', companyId: '9007199254740993' };
const south = { ...north, companyId: '9007199254740992' };
const partner: Party = {
	companyId: north.companyId, name: 'Linden', taxId: 'DE123456789',
	customer: true, vendor: true, employee: false
};
const partyRequest: PartyCreateRequest = {
	...north, code: 'P1', legalName: partner.name, taxId: partner.taxId,
	isCustomer: partner.customer, isVendor: partner.vendor, currencyCode: 'EUR'
};
const sequence: DocumentSequence = {
	companyId: north.companyId, series: 'INV', lastNumber: 41, asOfMs: Date.UTC(2026, 4, 1)
};
const accounting = createV031AccountingClient(routes);
const send = vi.mocked(httpRequest);

beforeEach(() => {
	vi.mocked(httpRequest).mockReset();
	vi.mocked(typedFetch).mockReset();
});

describe('ERP partner and document numbering scope (#1939)', () => {
	it('leaves accounting access with the original company when the same member switches', async () => {
		const session = { ...north, enabled: true, stillCurrent: () => true };
		const client = v030CompanyTx(routes, session);
		vi.mocked(httpRequest).mockResolvedValueOnce(Response.json(['accountant']));
		const roles = await client.companyTxEnter(north);
		const member = { ...north, subjectId: 'member' };
		const snapshot: ErpShellSnapshot = {
			enabled: true, asOf: new SvelteDate(sequence.asOfMs).toISOString(),
			session: { ...member, companyName: 'North', guest: false },
			bindings: roles.map(role => ({ ...member, role, active: true }))
		};
		expect(validateErpShell(snapshot)).toMatchObject({
			state: 'ready', modules: ['accounting', 'reports']
		});

		session.companyId = south.companyId;
		const switched = { ...snapshot.session, companyId: session.companyId, companyName: 'South' };
		expect(validateErpShell({ ...snapshot, session: switched })).toEqual({ state: 'denied' });
		await expect(client.companyTxEnter(north)).rejects.toThrow('ERP scope mismatch');
		expect(httpRequest).toHaveBeenCalledOnce();
	});

	it('scopes one customer/vendor record and its numbering series to each company', async () => {
		for (const scope of [north, south]) {
			const start = send.mock.calls.length;
			const party = { ...partyRequest, ...scope };
			const next = { ...scope, seriesKey: sequence.series };
			send.mockResolvedValueOnce(Response.json('7')).mockResolvedValueOnce(Response.json('000001'));
			await expect(accounting.partyCreate(party, { enabled: true })).resolves.toBe('7');
			await expect(accounting.sequenceNext(next, { enabled: true })).resolves.toBe('000001');

			const calls = send.mock.calls.slice(start);
			expect(calls.map(([path]) => path)).toEqual([routes.erp_party_create, routes.erp_sequence_next]);
			expect(calls.map(([, options]) => JSON.parse(String(options?.body)))).toStrictEqual([party, next]);
			for (const [, options] of calls) {
				expect(options).toMatchObject({
					method: 'POST',
					headers: { 'X-Tenant-Id': scope.tenantId, 'X-Company-Id': scope.companyId }
				});
			}
		}
	});

	it('rejects a party ID and a formatted number that arrive after a company switch', async () => {
		let current = north;
		const options = { enabled: true, stillCurrent: () => current.companyId === north.companyId };
		send.mockResolvedValueOnce(Response.json('7')).mockResolvedValueOnce(Response.json('000042'));
		const pendingParty = accounting.partyCreate(partyRequest, options);
		const pendingNumber = accounting.sequenceNext({ ...north, seriesKey: sequence.series }, options);
		const guards = () => send.mock.calls.map(([, request]) => request?.stillCurrent?.());
		expect(guards()).toEqual([true, true]);
		current = south;
		expect(guards()).toEqual([false, false]);
		await expect(pendingParty).rejects.toMatchObject({ name: 'AbortError' });
		await expect(pendingNumber).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('isolates the same series even for identical partner details and overlapping numbers', () => {
		const otherPartner = { ...partner, companyId: south.companyId };
		const otherSequence = { ...sequence, companyId: south.companyId };
		expect(validateParty(north.companyId, partner)).toBeNull();
		expect(validateParty(south.companyId, partner)).toBe('unavailable');
		const first = previewDocument(north.companyId, partner, sequence);
		const other = previewDocument(south.companyId, otherPartner, otherSequence);
		if (!first.ok || !other.ok) throw new Error('Expected both companies to have a preview');
		expect(first).toStrictEqual({
			ok: true, companyId: north.companyId, series: 'INV', issuedThrough: 41,
			number: 42, documentId: 'INV-42'
		});
		expect(other).toStrictEqual({ ...first, companyId: south.companyId });

		const blocked = { ok: false, error: 'unavailable' };
		expect(previewDocument(south.companyId, partner, otherSequence)).toStrictEqual(blocked);
		expect(previewDocument(south.companyId, otherPartner, sequence)).toStrictEqual(blocked);
		expect(previewDocument(south.companyId, otherPartner, otherSequence, first)).toStrictEqual(blocked);

		const refreshed = { ...sequence, lastNumber: 70 };
		expect(previewDocument(north.companyId, partner, refreshed, first))
			.toMatchObject({ issuedThrough: 70, documentId: 'INV-71' });
		expect(previewDocument(south.companyId, otherPartner, otherSequence, other))
			.toMatchObject({ issuedThrough: 41, documentId: 'INV-43' });
	});

	it('hides role validation errors for a foreign partner and preserves the next local number', () => {
		const noRoles = { ...partner, customer: false, vendor: false };
		expect(previewDocument(north.companyId, noRoles, sequence))
			.toStrictEqual({ ok: false, error: 'missingRole' });
		expect(previewDocument(south.companyId, noRoles, { ...sequence, companyId: south.companyId }))
			.toStrictEqual({ ok: false, error: 'unavailable' });
		expect(previewDocument(north.companyId, partner, sequence))
			.toMatchObject({ ok: true, number: 42, documentId: 'INV-42' });
	});
});

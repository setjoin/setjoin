import { describe, expect, it } from 'vitest';
import {
	erpCrossAppSearchBoundary as search,
	posture,
	type SearchCandidate,
	type SearchGrant,
	type SearchPage,
	type SearchRequest,
	type SearchResponse,
	type SearchScope
} from './erpCrossAppSearchBoundary';

const scope: SearchScope = {
	organizationId: 'org-1',
	subjectId: 'subject-1',
	deviceId: 'device-1',
	companyId: 'company-a',
	membershipRevision: 4,
	accessRevision: 7,
	selectionGeneration: 1,
	role: 'salesperson',
	action: 'search'
};
const request: SearchRequest = {
	...scope, requestId: 'request-1', asOf: '2024-06-15', query: 'order', pageSize: 1
};
const sales: SearchGrant['sources'][number] = {
	source: 'sales', fields: ['title', 'summary', 'suggestion']
};
const grant: SearchGrant = {
	scope, receiptId: 'grant-1', status: 'active',
	validFrom: '2024-06-01', validThrough: '2024-06-30', sources: [sales]
};

function candidate(
	documentId: string,
	check: Partial<SearchCandidate['recheck']> = {}
): SearchCandidate {
	return {
		organizationId: scope.organizationId, companyId: scope.companyId, documentId,
		indexedRevision: 3,
		recheck: {
			receiptId: 'read-' + documentId, revision: 3, accessRevision: scope.accessRevision,
			decision: 'read', fields: ['title', 'summary', 'suggestion'],
			title: 'Order ' + documentId, summary: 'Open', suggestion: 'Orders', ...check
		}
	};
}

function response(
	candidates: readonly SearchCandidate[],
	overrides: Partial<SearchResponse> = {}
): SearchResponse {
	return { request, source: 'sales', receiptId: 'batch-1', status: 'available', candidates, ...overrides };
}

const first = candidate('d1');
const second = candidate('d2');
const batch = response([second, first]);
const both: SearchGrant = {
	...grant, sources: [sales, { source: 'invoicing', fields: ['title', 'suggestion'] }]
};
const invoices = response([candidate('i1')], { source: 'invoicing', receiptId: 'batch-2' });
const unavailable: SearchResponse = { ...invoices, status: 'unavailable', candidates: [] };

function expectDiscarded(page: SearchPage) {
	expect(page).toEqual({
		status: 'discarded', rows: [], suggestions: [], total: null, nextCursor: null
	});
}

describe('T33 Stage-0 synthetic cross-app search', () => {
	it('keeps the boundary disabled and live verification pending', () => {
		expect(posture).toEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
		expect(Object.isFrozen(posture)).toBe(true);
	});

	it('AC1 pages only authorized matches across sources in stable order', () => {
		const otherCompany = {
			...candidate('d1', { receiptId: 'other-read', summary: 'Private', suggestion: 'Private' }),
			companyId: 'company-b'
		};
		const otherOrg = { ...candidate('d3'), organizationId: 'org-2' };
		const noTitle = candidate('d4', { fields: ['summary'], summary: 'Order hidden' });
		const mixed = response([otherCompany, noTitle, second, otherOrg, first]);
		const current = { ...request, pageSize: 2 };
		const replies = [{ ...mixed, request: current }, { ...invoices, request: current }];
		const page = search(current, both, replies);
		expect(page.status).toBe('complete');
		expect(page.total).toBe(3);
		expect(page.rows).toEqual([
			{ source: 'invoicing', documentId: 'i1', title: 'Order i1', summary: null },
			{ source: 'sales', documentId: 'd1', title: 'Order d1', summary: 'Open' }
		]);
		expect(page.suggestions).toEqual(['Orders']);
		expect(page.nextCursor).not.toBeNull();
		expect(JSON.stringify(page.nextCursor)).toBe('{}');
		expect(JSON.stringify(page)).not.toContain('Private');
		const next = search(current, both, [{ ...batch, request: current }, replies[1]], page.nextCursor);
		expect(next).toEqual({
			status: 'complete', total: 3, nextCursor: null, suggestions: ['Orders'],
			rows: [{ source: 'sales', documentId: 'd2', title: 'Order d2', summary: 'Open' }]
		});
	});

	it('AC1 excludes masked text from matching, counts, suggestions and continuation', () => {
		const current = { ...request, query: '  NEEDLE  ' };
		const hidden = candidate('hidden', { fields: ['title'], summary: 'needle', suggestion: 'needle' });
		const restricted = {
			...invoices,
			request: current, candidates: [candidate('i1', { summary: 'needle' })]
		};
		const empty = search(current, both, [response([hidden], { request: current }), restricted]);
		expect(empty).toEqual({ status: 'complete', rows: [], suggestions: [], total: 0, nextCursor: null });
		const visible = candidate('d1', { fields: ['title', 'summary'], summary: 'Needle' });
		const result = search(current, both, [restricted, response([hidden, visible], { request: current })]);
		expect(result).toEqual({
			status: 'complete', total: 1, suggestions: [], nextCursor: null,
			rows: [{ source: 'sales', documentId: 'd1', title: 'Order d1', summary: 'Needle' }]
		});
		const suggested = candidate('i1', { suggestion: 'Needle' });
		expect(search(current, both, [
			{ ...restricted, candidates: [suggested] }, response([hidden], { request: current })
		])).toMatchObject({ total: 1, suggestions: ['Needle'], rows: [{ documentId: 'i1' }] });
	});

	it('AC2 rechecks stale hits, drops renamed documents and honors revocation on a fresh index', () => {
		const changed = candidate('d1', { revision: 5, title: 'New order', suggestion: 'New' });
		const renamed = candidate('d2', { revision: 4, title: 'Quote', suggestion: null });
		const denied = candidate('d3', {
			decision: 'denied', fields: [], title: null, summary: null, suggestion: null
		});
		expect(search(request, grant, [response([denied, renamed, changed])])).toEqual({
			status: 'complete', total: 1, suggestions: ['New'], nextCursor: null,
			rows: [{ source: 'sales', documentId: 'd1', title: 'New order', summary: 'Open' }]
		});
		const cursor = search(request, grant, [response([first, candidate('d3')])]).nextCursor;
		expectDiscarded(search(request, grant, [response([first, denied])], cursor));
	});

	it('AC2 rejects old field decisions under a renewed grant and rechecks the next page', () => {
		const cursor = search(request, grant, [batch]).nextCursor;
		const current = { ...request, accessRevision: 8 };
		const renewed = { ...grant, scope: current };
		expectDiscarded(search(current, renewed, [{ ...batch, request: current }]));
		const fresh = response([
			candidate('d1', { accessRevision: 8 }), candidate('d2', { accessRevision: 8 })
		], { request: current });
		expect(search(current, renewed, [fresh]).total).toBe(2);
		expectDiscarded(search(current, renewed, [fresh], cursor));
	});

	it('AC2 discards old responses and cursors on A to B to A and other request changes', () => {
		const cursor = search(request, grant, [batch]).nextCursor;
		expect(cursor).not.toBeNull();
		const changes: readonly Partial<SearchRequest>[] = [
			{ companyId: 'company-b', selectionGeneration: 2 }, { selectionGeneration: 3 },
			{ subjectId: 'subject-2' }, { deviceId: 'device-2' }, { organizationId: 'org-2' },
			{ membershipRevision: 5 }, { requestId: 'request-2' }, { pageSize: 2 },
			{ query: 'ord' }, { asOf: '2024-06-16' }
		];
		for (const change of changes) {
			const current = { ...request, ...change };
			const renewed = { ...grant, scope: current };
			const fresh = { ...batch, request: current };
			expectDiscarded(search(current, renewed, [batch]));
			expectDiscarded(search(current, renewed, [fresh], cursor));
			expect(search(current, renewed, [fresh]).status).toBe('complete');
		}
		expectDiscarded(search(request, grant, [batch], {} as SearchPage['nextCursor']));
		expectDiscarded(search(request, { ...grant, receiptId: 'grant-2' }, [batch], cursor));
	});

	it('AC3 reports partial pages without a total, including empty results', () => {
		const page = search(request, both, [unavailable, batch]);
		expect(page).toMatchObject({ status: 'incomplete', total: null, rows: [{ documentId: 'd1' }] });
		expect(page.nextCursor).not.toBeNull();
		expect(search(request, both, [batch, unavailable], page.nextCursor)).toMatchObject({
			status: 'incomplete', total: null, rows: [{ documentId: 'd2' }], nextCursor: null
		});
		expectDiscarded(search(request, both, [batch, invoices], page.nextCursor));
		expect(search(request, both, [response([]), unavailable])).toEqual({
			status: 'incomplete', total: null, rows: [], suggestions: [], nextCursor: null
		});
	});

	it('rejects invalid identities, roles, actions, dates and stale or revoked grants', () => {
		const changes: readonly Partial<SearchRequest>[] = [
			{ organizationId: '' }, { subjectId: ' ' }, { deviceId: 'device/2' },
			{ companyId: 'bad\ncompany' }, { requestId: ' invalid' }, { query: ' ' },
			{ role: 'guest' }, { role: 'other' as SearchScope['role'] },
			{ action: 'write' as SearchScope['action'] }, { asOf: '2024-06-31' },
			{ selectionGeneration: 0 }, { membershipRevision: NaN }, { accessRevision: Infinity },
			{ pageSize: NaN }, { pageSize: -Infinity }, { pageSize: 0 }, { pageSize: 1.5 }
		];
		for (const change of changes) {
			const current = { ...request, ...change };
			expectDiscarded(search(current, { ...grant, scope: current }, [{ ...batch, request: current }]));
		}
		const invalid: readonly Partial<SearchGrant>[] = [
			{ scope: { ...scope, companyId: 'company-b' } }, { scope: { ...scope, membershipRevision: 3 } },
			{ scope: { ...scope, accessRevision: 6 } }, { receiptId: '' }, { status: 'revoked' },
			{ status: 'unknown' as SearchGrant['status'] }, { validThrough: '2024-06-14' },
			{ validFrom: '2024-06-16' }, { validFrom: '2024-02-30' }, { sources: [] },
			{ sources: [{ ...sales, fields: ['title', 'title'] }] },
			{ sources: [{ ...sales, fields: ['other'] as unknown as typeof sales.fields }] }
		];
		for (const change of invalid) expectDiscarded(search(request, { ...grant, ...change }, [batch]));
	});

	it('rejects duplicate, missing, unknown and contradictory source evidence', () => {
		expectDiscarded(search(request, both, [batch]));
		expectDiscarded(search(request, both, [batch, { ...batch, receiptId: 'other' }]));
		expectDiscarded(search(request, { ...both, sources: [sales, sales] }, [batch, invoices]));
		expectDiscarded(search(request, both, [batch, { ...unavailable, candidates: [first] }]));
		expectDiscarded(search(request, grant, [invoices]));
		const source = 'other' as SearchResponse['source'];
		expectDiscarded(search(request, { ...grant, sources: [{ ...sales, source }] }, [{ ...batch, source }]));
		expectDiscarded(search(request, grant, [{ ...batch, receiptId: '' }]));
		expectDiscarded(search(request, grant, [{ ...batch, status: 'other' as SearchResponse['status'] }]));
		expectDiscarded(search(request, grant, [response([first, candidate('d1', { receiptId: 'another' })])]));
	});

	it('rejects missing or stale rechecks, invalid revisions and conflicting decisions', () => {
		const invalid: readonly SearchCandidate[] = [
			{ ...first, documentId: '' }, { ...first, indexedRevision: Infinity },
			{ ...first, recheck: null as unknown as SearchCandidate['recheck'] },
			candidate('d1', { receiptId: '' }), candidate('d1', { receiptId: 'batch-1' }),
			candidate('d1', { revision: 2 }), candidate('d1', { revision: NaN }),
			candidate('d1', { accessRevision: 6 }), candidate('d1', { decision: 'denied' }),
			candidate('d1', { decision: 'other' as SearchCandidate['recheck']['decision'] }),
			candidate('d1', { fields: ['title', 'title'] }), candidate('d1', { title: null })
		];
		for (const entry of invalid) expectDiscarded(search(request, grant, [response([second, entry])]));
	});

	it('freezes only detached outputs and leaves caller data mutable', () => {
		const recheck = { ...first.recheck };
		const candidates = [{ ...first, recheck }, second];
		const result = search(request, grant, [response(candidates)]);
		for (const value of [result, result.rows, result.rows[0], result.suggestions, result.nextCursor]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		for (const value of [grant, grant.sources, scope, request, candidates, recheck, recheck.fields]) {
			expect(Object.isFrozen(value)).toBe(false);
		}
		recheck.title = 'Changed';
		candidates.pop();
		expect(result.rows[0].title).toBe('Order d1');
		expect(result.total).toBe(2);
	});
});

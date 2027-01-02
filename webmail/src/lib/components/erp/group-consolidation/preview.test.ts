import { describe, expect, it } from 'vitest';
import { balance, scope, snapshot } from './fixtures';
import { validateConsolidationPreview, type IntercompanyBalance } from './preview';

function check(...balances: IntercompanyBalance[]) {
	return validateConsolidationPreview(true, scope, { ...snapshot, balances });
}

describe('validateConsolidationPreview', () => {
	it('requires explicit enablement, a current grant and a report', () => {
		expect(validateConsolidationPreview(false, scope, snapshot)).toEqual({ status: 'off' });
		expect(validateConsolidationPreview(true, null, snapshot)).toEqual({ status: 'unavailable' });
		expect(validateConsolidationPreview(true, scope, null)).toEqual({ status: 'unavailable' });
	});

	it.each([
		{ role: 'admin' },
		{ role: 'cfo' },
		{ role: 'group_consolidation_write' },
		{ role: 'group_consolidation ' },
		{ readOnly: false },
		{ scopeKey: 'group-v2' },
		{ tenantId: 'tenant-b' },
		{ activeCompanyId: 'West' },
		{ companyIds: ['North'] },
		{ companyIds: ['North', 'West'] },
		{ companyIds: ['North', 'South', 'North'] },
		{ companyIds: ['North', 'South', ' '] }
	])('discloses no report fields for an invalid grant %o', change => {
		expect(validateConsolidationPreview(true, { ...scope, ...change }, snapshot))
			.toEqual({ status: 'unavailable' });
	});

	it('requires a nonblank binding and an authorized active company even with no rows', () => {
		for (const change of [{ scopeKey: '' }, { tenantId: ' ' }, { activeCompanyId: 'East' }]) {
			expect(validateConsolidationPreview(true, { ...scope, ...change }, {
				...snapshot, ...change, balances: []
			})).toEqual({ status: 'unavailable' });
		}
	});

	it.each(['\u034f', '\u2800', 'No\u2800rth'])('rejects a granted debtor ID containing an invisible character (%#)', debtorId => {
		expect(validateConsolidationPreview(true, { ...scope, companyIds: ['North', debtorId] }, {
			...snapshot, balances: [{ ...balance, debtorId }]
		})).toEqual({ status: 'unavailable' });
	});

	it('rejects a debtor distinguished from the creditor only by an invisible joiner', () => {
		const debtorId = `${balance.creditorId}\u034f`;
		expect(validateConsolidationPreview(true, { ...scope, companyIds: [balance.creditorId, debtorId] }, {
			...snapshot, balances: [{ ...balance, debtorId }]
		})).toEqual({ status: 'unavailable' });
	});

	it('withholds the report when an invisible joiner disguises a duplicate reference', () => {
		expect(check(balance, { ...balance, reference: `${balance.reference}\u034f` }))
			.toEqual({ status: 'unavailable' });
	});

	it('withholds the total for canonically equivalent references', () => {
		expect(check(
			{ ...balance, reference: 'IC-\u00e9' },
			{ ...balance, reference: 'IC-e\u0301' }
		)).toEqual({ status: 'unavailable' });
	});

	it('withholds the total when references collapse to the same table text', () => {
		expect(check(
			{ ...balance, reference: 'IC 101' },
			{ ...balance, reference: 'IC  101' }
		)).toEqual({ status: 'unavailable' });
	});

	it('withholds the total when references differ only by Unicode whitespace', () => {
		expect(check(
			{ ...balance, reference: 'IC 101 A' },
			{ ...balance, reference: 'IC\u00a0101 \u2009A' }
		)).toEqual({ status: 'unavailable' });
	});

	it.each([
		{ difference: 'Unicode composition', creditorId: 'Caf\u00e9', debtorId: 'Cafe\u0301' },
		{ difference: 'nonbreaking space', creditorId: 'South Ltd', debtorId: 'South\u00a0Ltd' },
		{ difference: 'repeated spaces', creditorId: 'South Ltd', debtorId: 'South  Ltd' }
	])('rejects company IDs differing only in $difference and requires exact grants', ({ creditorId, debtorId }) => {
		const grant = { ...scope, companyIds: ['North', creditorId, debtorId] };
		expect(validateConsolidationPreview(true, grant, {
			...snapshot, balances: [{ ...balance, creditorId, debtorId }]
		})).toEqual({ status: 'unavailable' });

		const report = { ...snapshot, balances: [{ ...balance, debtorId }] };
		expect(validateConsolidationPreview(true, { ...scope, companyIds: ['North', creditorId] }, report))
			.toEqual({ status: 'unavailable' });
		expect(validateConsolidationPreview(true, { ...scope, companyIds: ['North', debtorId] }, report))
			.toMatchObject({ status: 'matched', rows: [{ debtorId }] });
	});

	it('rejects an unpaired surrogate in a granted debtor ID but accepts a valid pair', () => {
		function withDebtor(debtorId: string) {
			return validateConsolidationPreview(true, { ...scope, companyIds: ['North', debtorId] }, {
				...snapshot, balances: [{ ...balance, debtorId }]
			});
		}
		expect(withDebtor('South-\ud840')).toEqual({ status: 'unavailable' });
		expect(withDebtor('South-\ud840\udc00')).toMatchObject({ status: 'matched' });
	});

	it.each(['2027-02-29', '2028-02-30', '2028-2-9', '2028-02-29T00:00Z', '0000-01-01'])(
		'rejects invalid or ambiguous reporting date %s', asOf => {
			expect(validateConsolidationPreview(true, scope, { ...snapshot, asOf }))
				.toEqual({ status: 'unavailable' });
		}
	);

	it.each(['ZZZ', 'XDR', 'XSU'])('rejects %s without a recognized minor unit even when both sides agree', currency => {
		expect(validateConsolidationPreview(true, scope, {
			...snapshot, currency, balances: [{ ...balance, currency }]
		})).toEqual({ status: 'unavailable' });
	});

	function onRead<T extends object>(value: T, field: keyof T, change: () => void): T {
		const property = typeof field === 'number' ? String(field) : field;
		return new Proxy(value, {
			get(target, key, receiver) {
				if (key === property) change();
				return Reflect.get(target, key, receiver);
			}
		});
	}

	it.each([
		{ tenantId: 'tenant-b', currency: balance.currency },
		{ tenantId: balance.tenantId, currency: 'JPY' }
	])('withholds mixed balances when the projection changes to %o between rows', change => {
		const grant = { ...scope };
		const second = { ...balance, reference: 'IC-102', ...change };
		const report = { ...snapshot, balances: [balance, second] };
		report.balances = onRead(report.balances, 1, () => {
			grant.tenantId = second.tenantId;
			report.currency = second.currency;
		});
		expect(validateConsolidationPreview(true, grant, report)).toEqual({ status: 'unavailable' });
	});

	it('withholds the total if the reporting currency changes while reading the last amount', () => {
		const report = { ...snapshot, balances: [balance] };
		report.balances[0] = onRead({ ...balance }, 'payableMinor', () => {
			report.currency = 'JPY';
		});
		expect(validateConsolidationPreview(true, scope, report)).toEqual({ status: 'unavailable' });
	});

	function mutableInputs() {
		return {
			grant: { ...scope, companyIds: [...scope.companyIds] },
			report: { ...snapshot, balances: [{ ...balance }, { ...balance, reference: 'IC-102' }] }
		};
	}

	it.each(['grant', 'report', 'balance'] as const)('rejects an inherited tenant binding on the %s', target => {
		const { grant, report } = mutableInputs();
		const record = target === 'grant' ? grant : target === 'report' ? report : report.balances[1];
		Object.setPrototypeOf(record, { tenantId: record.tenantId });
		Reflect.deleteProperty(record, 'tenantId');
		expect(validateConsolidationPreview(true, grant, report)).toEqual({ status: 'unavailable' });
	});

	it('rejects a last amount getter that changes a previously rechecked balance', () => {
		const { grant, report } = mutableInputs();
		let reads = 0;
		Object.defineProperty(report.balances[1], 'payableMinor', {
			get() {
				if (++reads === 2) report.balances[0].payableMinor = 1;
				return balance.payableMinor;
			}
		});
		expect(validateConsolidationPreview(true, grant, report)).toEqual({ status: 'unavailable' });
		expect(reads).toBe(0);
	});

	it('rejects a balance slot getter that changes an amount on the final binding check', () => {
		const { grant, report } = mutableInputs();
		const last = report.balances[1];
		let reads = 0;
		Object.defineProperty(report.balances, 1, {
			get() {
				if (++reads === 3) report.balances[0].payableMinor = 1;
				return last;
			}
		});
		expect(validateConsolidationPreview(true, grant, report)).toEqual({ status: 'unavailable' });
		expect(reads).toBe(0);
	});

	it.each<[string, (inputs: ReturnType<typeof mutableInputs>) => void]>([
		['role', ({ grant }) => { grant.role = 'admin'; }],
		['read-only access', ({ grant }) => { grant.readOnly = false; }],
		['grant key', ({ grant }) => { grant.scopeKey = 'group-v2'; }],
		['active company', ({ grant }) => { grant.activeCompanyId = 'West'; }],
		['report key', ({ report }) => { report.scopeKey = 'group-v2'; }],
		['report company', ({ report }) => { report.activeCompanyId = 'West'; }],
		['both keys', ({ grant, report }) => {
			grant.scopeKey = 'group-v2';
			report.scopeKey = 'group-v2';
		}],
		['report date', ({ report }) => { report.asOf = '2028-03-01'; }],
		['grant array', ({ grant }) => { grant.companyIds = [...grant.companyIds]; }],
		['balance array', ({ report }) => { report.balances = [...report.balances]; }],
		['granted debtor', ({ grant }) => { grant.companyIds[1] = 'East'; }],
		['grant length', ({ grant }) => { grant.companyIds.pop(); }],
		['balance length', ({ report }) => { report.balances.pop(); }],
		['prior balance', ({ report }) => { report.balances[0] = { ...balance }; }],
		['balance order', ({ report }) => { report.balances.reverse(); }],
		['prior tenant', ({ report }) => { report.balances[0].tenantId = 'tenant-b'; }],
		['prior amount', ({ report }) => { report.balances[0].payableMinor = 1; }],
		['prior balance ownership', ({ report }) => {
			Object.setPrototypeOf(report.balances, [...report.balances]);
			Reflect.deleteProperty(report.balances, '0');
		}]
	])('withholds all fields if %s changes during the last amount read', (_, change) => {
		const inputs = mutableInputs();
		let changed = false;
		inputs.report.balances[1] = onRead(inputs.report.balances[1], 'payableMinor', () => {
			changed = true;
			change(inputs);
		});
		expect(validateConsolidationPreview(true, inputs.grant, inputs.report))
			.toEqual({ status: 'unavailable' });
		expect(changed).toBe(true);
	});

	it('rejects inherited company and balance slots even when their values match', () => {
		const { grant, report } = mutableInputs();
		Object.setPrototypeOf(grant.companyIds, scope.companyIds);
		Reflect.deleteProperty(grant.companyIds, '1');
		expect(validateConsolidationPreview(true, grant, snapshot)).toEqual({ status: 'unavailable' });
		Object.setPrototypeOf(report.balances, snapshot.balances);
		Reflect.deleteProperty(report.balances, '0');
		expect(validateConsolidationPreview(true, scope, report)).toEqual({ status: 'unavailable' });
	});

	it.each([
		{ tenantId: 'tenant-b' },
		{ creditorId: 'East' },
		{ debtorId: 'East' },
		{ debtorId: 'North' },
		{ currency: 'USD' },
		{ reference: balance.reference },
		{ reference: ' ' },
		{ reference: '\ufe0f' },
		{ reference: '\u2800 \u034f' },
		{ reference: 'IC-\u2800101' },
		{ reference: 'IC-\u2028102' },
		{ reference: 'IC-\u2029102' },
		{ reference: 'IC-\u202e23' },
		{ reference: 'IC-\ud800' },
		{ reference: 'IC-\udc00' },
		{ payableMinor: -1 },
		{ receivableMinor: 1.5 },
		{ payableMinor: Number.NaN },
		{ receivableMinor: Number.POSITIVE_INFINITY },
		{ payableMinor: Number.MAX_SAFE_INTEGER + 1 },
		{ receivableMinor: 0, payableMinor: 0 }
	])('withholds the entire report when a later balance is invalid %o', change => {
		expect(check(balance, { ...balance, reference: 'IC-102', ...change }))
			.toEqual({ status: 'unavailable' });
	});

	it('distinguishes empty, matched and unresolved balances without netting unrelated references', () => {
		expect(check()).toMatchObject({ status: 'empty', rows: [], totalMinor: BigInt(0) });
		const second = { ...balance, reference: 'IC-102', creditorId: 'West', receivableMinor: 1, payableMinor: 1 };
		expect(check(balance, second)).toMatchObject({
			status: 'matched', totalMinor: BigInt(123457), reviewCount: 0,
			rows: [{ eliminationMinor: 123456 }, { eliminationMinor: 1 }]
		});
		const result = check(balance, { ...second, payableMinor: 0 },
			{ ...second, reference: 'IC-103', receivableMinor: 0 });
		expect(result).toMatchObject({
			status: 'review', totalMinor: BigInt(123456), reviewCount: 2,
			rows: [{ eliminationMinor: 123456 }, { eliminationMinor: null }, { eliminationMinor: null }]
		});
	});

	it('sums safe balances exactly beyond the safe integer range', () => {
		const max = Number.MAX_SAFE_INTEGER;
		expect(check(balance, { ...balance, reference: 'IC-102', receivableMinor: max, payableMinor: max }))
			.toMatchObject({ status: 'matched', totalMinor: BigInt(max) + BigInt(balance.receivableMinor) });
	});
});

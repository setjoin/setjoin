import { describe, expect, it } from 'vitest';
import { SvelteSet } from 'svelte/reactivity';
import { copy } from './copy';
import { familyIds, parseMatrix, statuses, visibleRows, type FamilyReport, type MatrixView } from './matrix';

const verified: FamilyReport = { id: 'X02', status: 'verified', total: 2, passed: 2, failed: 0 };
const partial: FamilyReport = { id: 'X01', status: 'partial', total: 8, passed: 3, failed: 1 };
const pending: FamilyReport = { id: 'X03', status: 'unverified', total: 10, passed: 0, failed: 0 };
const unsupported: FamilyReport = { id: 'X29', status: 'unsupported', total: 0, passed: 0, failed: 0 };

function matrix(input: unknown) {
	const result = parseMatrix(input);
	if (!result) throw new Error('Expected a valid matrix');
	return result;
}

describe('formula qualification', () => {
	it('preserves all 29 families without inventing results for absent reports', () => {
		const result = matrix([]);
		expect(result.rows.map(row => row.id)).toEqual(
			Array.from({ length: 29 }, (_, i) => 'X' + String(i + 1).padStart(2, '0'))
		);
		expect(result.byStatus).toEqual({ verified: 0, partial: 0, unsupported: 1, unverified: 28 });
		expect(result.reported).toBe(0);
		expect(result.totals).toBeNull();
		expect(result.rows.every(row => row.counts === null)).toBe(true);
		expect(result.rows[28]).toEqual({ id: 'X29', status: 'unsupported', counts: null });
		expect(matrix([unsupported]).totals).toEqual({ checked: 0, total: 0, passed: 0, failed: 0 });
	});

	it('sums reported cases once, including failures and pending cases, independent of input order', () => {
		const input = [unsupported, verified, pending, partial];
		const result = matrix(input);
		expect(result).toEqual(matrix([...input].reverse()));
		expect(result.byStatus).toEqual({ verified: 1, partial: 1, unsupported: 1, unverified: 26 });
		expect(result.reported).toBe(4);
		expect(result.totals).toEqual({ checked: 6, total: 20, passed: 5, failed: 1 });
		expect(result.rows[0].counts).toEqual({ checked: 4, total: 8, passed: 3, failed: 1 });
	});

	it.each(['total', 'passed', 'failed'] as const)('requires an exact nonnegative integer for %s', key => {
		const missing: Partial<FamilyReport> = { ...partial };
		delete missing[key];
		expect(parseMatrix([missing])).toBeNull();
		for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', null, undefined, true]) {
			expect(parseMatrix([{ ...partial, [key]: value }])).toBeNull();
		}
	});

	it('rejects bad containers, missing fields, unknown fields, duplicate IDs and aggregate overflow', () => {
		for (const input of [
			null, undefined, {}, verified, '[]', [null], [1], [[]], Array(1),
			[verified, verified], [verified, { ...partial, status: 'done' }],
			[{ ...partial, id: 'X00' }], [{ ...partial, id: 'X30' }], [{ ...partial, id: 'x01' }],
			[{ ...partial, rate: 1 }], [{ ...partial, total: 3 }],
			[verified, { ...pending, total: Number.MAX_SAFE_INTEGER }]
		]) expect(parseMatrix(input)).toBeNull();
	});

	it('rejects a computed qualification that changes after validation', () => {
		let reads = 0;
		const report = { ...unsupported, get status() { return reads++ === 0 ? 'unsupported' : 'verified'; } };
		expect(parseMatrix([report])).toBeNull();
		expect(reads).toBe(0);
	});

	it('rejects computed array entries before they can change an already validated family', () => {
		const cube = { ...unsupported };
		const reports = [cube, verified];
		Object.defineProperty(reports, 1, {
			get() {
				cube.status = 'verified';
				return verified;
			}
		});
		expect(parseMatrix(reports)).toBeNull();
		expect(cube.status).toBe('unsupported');
	});

	it('reads array slots and report fields from data descriptors without invoking proxy getters', () => {
		const reads: PropertyKey[] = [];
		const cube = new Proxy(unsupported, {
			get(target, key) {
				reads.push(key);
				return Reflect.get(target, key);
			}
		});
		const reports = new Proxy([cube], {
			get(target, key) {
				reads.push(key);
				return key === '0' ? verified : Reflect.get(target, key);
			}
		});
		expect(matrix(reports)).toEqual(matrix([unsupported]));
		expect(matrix([cube])).toEqual(matrix([unsupported]));
		expect(reads).toEqual([]);
	});

	it('detaches validated reports before inspecting later slots and rejects unreadable snapshots', () => {
		const cube = { ...unsupported };
		const reports = new Proxy([cube, verified], {
			getOwnPropertyDescriptor(target, key) {
				if (key === '1') cube.status = 'verified';
				return Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		expect(matrix(reports)).toEqual(matrix([unsupported, verified]));
		const revoked = Proxy.revocable([verified], {});
		revoked.revoke();
		expect(parseMatrix(revoked.proxy)).toBeNull();
	});

	it('rejects inconsistent qualifications and unsupported claims of calculated parity', () => {
		for (const report of [
			{ ...verified, total: 0, passed: 0 },
			{ ...verified, passed: 1, failed: 1 },
			{ ...verified, total: 3 },
			{ ...verified, status: 'partial' },
			{ ...pending, status: 'partial' },
			{ ...partial, passed: 0, failed: partial.total },
			{ ...pending, failed: 1 },
			{ ...pending, passed: 1 },
			{ ...verified, status: 'unsupported' },
			{ ...verified, id: 'X28' },
			{ ...verified, id: 'X29' },
			{ ...partial, id: 'X29' }
		]) expect(parseMatrix([report])).toBeNull();
		expect(matrix([{ ...partial, id: 'X28' }]).rows[27].status).toBe('partial');
	});
});

describe('matrix views', () => {
	const snapshot = matrix([partial, verified, pending, unsupported, { ...partial, id: 'X04', total: 6 }]);
	const initial: MatrixView = { status: 'all', query: '', sort: 'id', direction: 'asc' };
	function ids(changes: Partial<MatrixView>) {
		return visibleRows(snapshot.rows, copy.en.names, { ...initial, ...changes }).map(row => row.id);
	}

	it('combines status and trimmed case-insensitive name or ID filters without touching totals', () => {
		expect(ids({ query: '  ROunDing ', status: 'partial' })).toEqual(['X01']);
		expect(ids({ query: ' x02 ' })).toEqual(['X02']);
		expect(ids({ query: 'x02', status: 'partial' })).toEqual([]);
		expect(ids({ status: 'partial', direction: 'desc' })).toEqual(['X04', 'X01']);
		expect(ids({ sort: 'status' }).slice(0, 4)).toEqual(['X02', 'X01', 'X04', 'X29']);
		expect(snapshot.rows.map(row => row.id)).toEqual(familyIds);
		expect(snapshot.totals).toEqual({ checked: 10, total: 26, passed: 8, failed: 2 });
	});

	it('orders exact coverage ratios, leaves unknowns last and breaks ties by ascending ID', () => {
		expect(ids({ sort: 'coverage' }).slice(0, 4)).toEqual(['X03', 'X01', 'X04', 'X02']);
		expect(ids({ sort: 'coverage', direction: 'desc' }).slice(0, 4)).toEqual(['X02', 'X04', 'X01', 'X03']);
		expect(ids({ sort: 'passed', direction: 'desc' }).slice(0, 5)).toEqual(['X01', 'X04', 'X02', 'X03', 'X29']);
		expect(ids({ sort: 'failed' }).slice(0, 5)).toEqual(['X02', 'X03', 'X29', 'X01', 'X04']);
	});

	it('distinguishes ratios that round to the same floating-point value', () => {
		const n = 1_000_000_000;
		const { rows } = matrix([
			{ ...partial, total: n + 1, passed: n, failed: 0 },
			{ ...partial, id: 'X02', total: n, passed: n - 1, failed: 0 }
		]);
		const sorted = visibleRows(rows, copy.en.names, { ...initial, sort: 'coverage' });
		expect(sorted.slice(0, 2).map(row => row.id)).toEqual(['X02', 'X01']);
	});

	it.each(['en', 'zh', 'de'] as const)('localizes every family and status in %s', language => {
		const { names, status } = copy[language];
		expect(Object.keys(names)).toEqual(familyIds);
		expect(new SvelteSet(Object.values(names)).size).toBe(29);
		expect(Object.keys(status)).toEqual(statuses);
		for (const label of [...Object.values(names), ...Object.values(status)]) {
			expect(label.trim()).not.toBe('');
		}
		const rows = visibleRows(snapshot.rows, names, { ...initial, query: names.X06 });
		expect(rows.map(row => row.id)).toEqual(['X06']);
	});
});

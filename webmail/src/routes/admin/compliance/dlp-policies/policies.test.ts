import { describe, expect, it } from 'vitest';
import { evaluatePolicies, formatBytes, type Policy } from './policies';

const rules: readonly Policy[] = Object.freeze([
	{ id: 1, action: 'allow', priority: 0, matched: true },
	{ id: 2, action: 'audit', priority: 1, matched: true },
	{ id: 3, action: 'quarantine', priority: 2, matched: true },
	{ id: 4, action: 'block', priority: 100, matched: true }
] satisfies Policy[]);

describe('DLP precedence', () => {
	it('ranks every subset of matches independently of input order and numeric priority', () => {
		const strongestFirst = [rules[3], rules[2], rules[1], rules[0]];
		for (let mask = 0; mask < 16; mask++) {
			const matches = (rule: Policy) => Boolean(mask & (1 << (rule.id - 1)));
			const input = rules.map(rule => Object.freeze({ ...rule, matched: matches(rule) }));
			const ordered = strongestFirst.filter(matches);
			const expected = { ok: true, ordered, winner: ordered[0] ?? null };
			expect(evaluatePolicies(Object.freeze(input))).toStrictEqual(expected);
			expect(evaluatePolicies([...input].reverse())).toStrictEqual(expected);
		}
		expect(evaluatePolicies([])).toStrictEqual({ ok: true, ordered: [], winner: null });
	});

	it('breaks equal-action ties by lower number without reordering the source', () => {
		const first = { ...rules[3], id: 5, priority: 50 };
		const input = Object.freeze([rules[3], rules[0], first]);
		expect(evaluatePolicies(input)).toStrictEqual({
			ok: true, winner: first, ordered: [first, rules[3], rules[0]]
		});
	});

	it('rejects all colliding slots, even after a block and across unmatched rules', () => {
		const result = evaluatePolicies([
			...rules, { ...rules[0], id: 5, matched: false }, { ...rules[2], id: 6, priority: 0 },
			{ ...rules[3], id: 7, matched: false }
		]);
		expect(result).toStrictEqual({ ok: false, error: 'duplicatePriority', ids: [1, 5, 6, 4, 7] });
	});

	it.each([-1, 101, 0.1, NaN, Infinity, -Infinity])('rejects invalid priority %s', priority => {
		expect(evaluatePolicies([{ ...rules[0], priority, matched: false }]))
			.toStrictEqual({ ok: false, error: 'invalidPriority', ids: [1] });
	});

	it('rejects an unrecognized action instead of ranking it or defaulting to allow', () => {
		const malformed = { ...rules[0], action: 'unknown' } as unknown as Policy;
		expect(evaluatePolicies([malformed])).toStrictEqual({ ok: false, error: 'invalidRule', ids: [1] });
	});
});

describe('forensic byte dump', () => {
	it('preserves binary data and line endings without interpreting control or non-ASCII bytes', () => {
		const bytes = Uint8Array.of(0, 13, 10, 60, 38, 62, 127, 255, 226, 128, 174);
		expect(formatBytes(bytes)).toBe('00000000  ' + '00 0d 0a 3c 26 3e 7f ff e2 80 ae'.padEnd(47) + '  ...<&>.....');
		expect(formatBytes(new Uint8Array())).toBe('');
	});

	it('represents every byte once at the correct offset, including a partial final row', () => {
		const bytes = Uint8Array.from({ length: 257 }, (_, index) => index % 256);
		const rows = formatBytes(bytes).split('\n');
		expect(rows).toHaveLength(17);
		expect(rows[16]).toBe('00000100  ' + '00'.padEnd(47) + '  .');
		const restored = rows.flatMap((row, index) => {
			expect(row.slice(0, 8)).toBe((index * 16).toString(16).padStart(8, '0'));
			return row.slice(10, 57).trim().split(' ').map(hex => Number.parseInt(hex, 16));
		});
		expect(restored).toStrictEqual(Array.from(bytes));
	});
});

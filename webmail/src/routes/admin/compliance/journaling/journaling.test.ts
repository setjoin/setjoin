import { describe, expect, it } from 'vitest';
import { example, failureModes, previewPolicy, reviewPolicy, validTarget, type Policy } from './journaling';

function review(changes: Partial<Policy>, depth = '0') {
	return reviewPolicy(example, { ...example, ...changes }, depth);
}

describe('journal envelope targets', () => {
	const label = 'a'.repeat(63);
	const longest = `${'b'.repeat(64)}@${label}.${label}.${'c'.repeat(61)}`;

	it.each(['archive+daily.us@journal.example.org', 'A_B@EX-AMple.org', longest])(
		'accepts a single ASCII mailbox %s', address => {
			expect(validTarget(address)).toBe(true);
		}
	);

	it.each([
		'', 'user', '@example.org', 'user@', '.a@example.org', 'a.@example.org', 'a..b@example.org',
		'a@localhost', 'a@-example.org', 'a@example-.org', 'a@example..org', 'a@ex_ample.org',
		'a@example.123', 'a@example.0Xf', 'a@xn--a.example', 'a@例子.org', 'ä@example.org',
		'Mail <a@example.org>', ' a@example.org', 'a@example.org ', 'a@example.org,b@example.org',
		'a@example.org\r\nBcc: b@example.org', 'a\u200b@example.org', 'a@ex\u202eample.org',
		'a@@example.org', 'a@example.org/path', `a@${label}a.org`, `${label}ab@example.org`, longest + 'a'
	])('blocks malformed or oversized addresses in both routes (%j)', address => {
		expect(validTarget(address)).toBe(false);
		for (const field of ['target', 'alternate'] as const) {
			const result = review({ [field]: address, mode: 'defer' });
			expect(result.errors[field]).toBe(true);
			expect(result.delivery).toBe('blocked');
			expect(previewPolicy(result, result)).toBeNull();
		}
	});

	it('rejects equal mailboxes case-insensitively even in fail-closed mode', () => {
		const result = review({ alternate: example.target.toUpperCase() });
		expect(result.errors.duplicate).toBe(true);
		expect(result.delivery).toBe('blocked');
	});
});

describe('dead-letter queue', () => {
	it.each([
		['0', 'below'], ['9', 'below'], ['10', 'warning'], ['49', 'warning'],
		['50', 'critical'], ['51', 'critical'], [String(Number.MAX_SAFE_INTEGER), 'critical']
	])('reports the inclusive threshold at %s without changing the delivery policy', (depth, level) => {
		for (const mode of failureModes) {
			const result = review({ mode }, depth);
			expect(result.queue).toBe(level);
			expect(result.delivery).toBe(mode);
		}
	});

	it.each(['', ' ', '-1', '1.2', '1e2', '0x10', '01', 'NaN', 'Infinity', '9007199254740992'])(
		'never reports a healthy queue for invalid counts (%j)', value => {
			for (const result of [review({}, value), review({ warning: value }), review({ critical: value })]) {
				expect(result.queue).toBe('unknown');
				expect(result.delivery).toBe('blocked');
				expect(previewPolicy(result, result)).toBeNull();
			}
		}
	);

	it.each([['0', '1'], ['1', '0'], ['2', '2'], ['10', '9']])(
		'requires positive ordered limits (%s, %s)', (warning, critical) => {
			expect(review({ warning, critical }).errors.thresholds).toBe(true);
		}
	);
});

describe('rule review', () => {
	it('refuses unrecognized policies, including silent drop, even with consent', () => {
		expect(failureModes).toStrictEqual(['failClosed', 'defer']);
		for (const result of [
			review({ mode: 'drop' as Policy['mode'] }),
			review({ scope: 'unknown' as Policy['scope'] })
		]) {
			expect(result.delivery).toBe('blocked');
			expect(previewPolicy(result, result)).toBeNull();
		}
	});

	it.each(['0', '01', '-1', '2.5', ' ', '9223372036854775808'])('rejects invalid group ID %j', group => {
		expect(review({ group }).errors.group).toBe(true);
	});

	it('keeps exact group IDs and treats removing or changing the filter as widening', () => {
		const group = '9223372036854775807';
		const limited = review({ group });
		expect(previewPolicy(limited)).toStrictEqual({ ...example, group });
		for (const next of ['', '9223372036854775806']) {
			const result = reviewPolicy(limited.policy, { ...example, group: next }, '0');
			expect(result.reasons).toStrictEqual(['group']);
			expect(previewPolicy(result)).toBeNull();
		}
	});

	it('requires confirmation for each newly covered traffic direction', () => {
		for (const scope of ['global', 'external'] as const) {
			const result = review({ scope });
			expect(result.reasons).toStrictEqual(['scope']);
			expect(previewPolicy(result)).toBeNull();
			expect(previewPolicy(result, result)).toEqual({ ...example, scope });
		}
		const reverse = reviewPolicy({ ...example, scope: 'external' }, example, '0');
		expect(reverse.reasons).toStrictEqual(['scope']);
	});

	it('identifies every risk together and cannot reuse consent after edits or reversions', () => {
		const draft: Policy = {
			...example, scope: 'global', mode: 'defer', warning: '11',
			target: 'other@example.org', alternate: 'backup@example.org'
		};
		const first = review(draft);
		expect(first.reasons).toStrictEqual(['scope', 'target', 'alternate', 'mode', 'thresholds']);
		expect(previewPolicy(first)).toBeNull();
		expect(previewPolicy(first, first)).toStrictEqual(draft);
		expect(previewPolicy(review(draft, '50'), first)).toBeNull();
		expect(previewPolicy(review({ ...draft, warning: '12' }), first)).toBeNull();
		expect(previewPolicy(review(draft), first)).toBeNull();
		draft.target = 'changed@example.org';
		expect(first.policy.target).toBe('other@example.org');
	});

	it('requires confirmation for either raised threshold on its own', () => {
		for (const result of [review({ warning: '20' }), review({ critical: '100' })]) {
			expect(result.reasons).toStrictEqual(['thresholds']);
			expect(previewPolicy(result)).toBeNull();
		}
	});

	it('allows tightening without consent and does not accept an unchanged rule', () => {
		const tighter = reviewPolicy({
			...example, mode: 'defer', scope: 'global', warning: '15', critical: '90'
		}, example, '0');
		expect(tighter.reasons).toStrictEqual([]);
		expect(previewPolicy(tighter)).toStrictEqual(example);
		expect(previewPolicy(review({}))).toBeNull();
	});
});

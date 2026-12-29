import { describe, it, expect } from 'vitest';
import { formatMessage } from './icu';

describe('formatMessage argument and selector lookup', () => {
	it.each(['constructor', 'toString', '__proto__'])('treats %s as data only when supplied', (key) => {
		const pattern = '{kind, select, known{Known} other{Unknown}}';
		expect(formatMessage(pattern, { kind: key })).toBe('Unknown');
		expect(formatMessage(`{${key}}`, {})).toBe(`{${key}}`);
		expect(formatMessage(`{${key}}`, { [key]: 'given' })).toBe('given');
		expect(formatMessage(`{kind, select, ${key}{Known} other{Unknown}}`, { kind: key })).toBe('Known');
	});
});

// Regression: `#` inside a plural clause is ICU shorthand for the formatted
// count and must be substituted — found while wiring U3's 'inbox.trackers_blocked'
// (the placeholder was rendering literally as "#" for every existing
// {count, plural, ...} string in the app).
describe('formatMessage plural `#` substitution', () => {
	it('scopes # to the enclosing plural and leaves interpolated hashes alone', () => {
		const pattern = '{groups, plural, other{# groups, {items, plural, =2{# items} other{# more}} in # groups: {name}}}';
		expect(formatMessage(pattern, { groups: 3, items: 2, name: '#1' }))
			.toBe('3 groups, 2 items in 3 groups: #1');
	});

	it('substitutes # with the count in the "other" clause', () => {
		expect(formatMessage('{count, plural, one{# tracker blocked} other{# trackers blocked}}', { count: 3 }))
			.toBe('3 trackers blocked');
	});

	it('substitutes # with the count in the "one" clause', () => {
		expect(formatMessage('{count, plural, one{# tracker blocked} other{# trackers blocked}}', { count: 1 }))
			.toBe('1 tracker blocked');
	});

	it('substitutes # in an exact-match (=0) clause', () => {
		expect(formatMessage('{count, plural, =0{no items} one{# item} other{# items}}', { count: 0 }))
			.toBe('no items');
		expect(formatMessage('{count, plural, =0{no items} one{# item} other{# items}}', { count: 5 }))
			.toBe('5 items');
	});
});

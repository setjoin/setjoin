import { describe, expect, it } from 'vitest';
import { parseGroupId, policyProblem } from './policyFields';

const reservedUriCharacters = [
	'/',
	':',
	'?',
	'#',
	'[',
	']',
	'@',
	'!',
	'$',
	'&',
	"'",
	'(',
	')',
	'*',
	'+',
	',',
	';',
	'=',
	'%',
];

describe('policyProblem', () => {
	it('accepts valid keys and non-empty values', () => {
		expect(policyProblem('require_pin', 'true')).toBeNull();
		expect(policyProblem('A0_-z.9', 'enabled true')).toBeNull();
		expect(policyProblem('_.-', 'value')).toBeNull();
		expect(policyProblem('a.b.c', '  true  ')).toBeNull();
	});

	it('accepts exact key and value length boundaries', () => {
		const keyAtLimit = 'a'.repeat(63) + '.' + 'b'.repeat(64);
		expect(keyAtLimit).toHaveLength(128);
		expect(policyProblem(keyAtLimit, 'v'.repeat(256))).toBeNull();
		expect(policyProblem('a'.repeat(128), 'v'.repeat(254) + '😀')).toBeNull();
		expect(policyProblem('a'.repeat(128), ' ' + 'v'.repeat(254) + ' ')).toBeNull();
	});

	it('reports keyEmpty only for an empty key', () => {
		expect(policyProblem('', 'value')).toBe('keyEmpty');
		expect(policyProblem('', '')).toBe('keyEmpty');
	});

	it('reports keyLength for keys over 128 JS string units', () => {
		expect(policyProblem('a'.repeat(129), 'value')).toBe('keyLength');
		expect(policyProblem('a'.repeat(127) + '😀', 'value')).toBe('keyLength');
		expect(policyProblem(' ' + 'a'.repeat(128), 'value')).toBe('keyLength');
	});

	it('uses JS string units and checks key length before format', () => {
		expect(policyProblem('a'.repeat(126) + '😀', 'value')).toBe('keyFormat');
		expect(policyProblem('!'.repeat(128), 'value')).toBe('keyFormat');
		expect(policyProblem('!'.repeat(129), 'value')).toBe('keyLength');
	});

	it.each([
		'.leading',
		'trailing.',
		'double..dot',
		'.',
		'with space',
		' leading',
		'trailing ',
		'line\nbreak',
		'tab\tkey',
		'   ',
		'unicode-é',
	])('reports keyFormat for malformed key %j', (key: string) => {
		expect(policyProblem(key, 'value')).toBe('keyFormat');
	});

	it.each(reservedUriCharacters)(
		'reports keyFormat for URI-reserved character %j',
		(character: string) => {
			expect(policyProblem(`policy${character}key`, 'value')).toBe('keyFormat');
		}
	);

	it('reports the first matching key problem before value problems', () => {
		expect(policyProblem('a'.repeat(129), '')).toBe('keyLength');
		expect(policyProblem('bad key', '')).toBe('keyFormat');
	});

	it('reports valueEmpty for empty or whitespace-only values', () => {
		expect(policyProblem('require_pin', '')).toBe('valueEmpty');
		expect(policyProblem('require_pin', '   ')).toBe('valueEmpty');
		expect(policyProblem('require_pin', '\t\n\r ')).toBe('valueEmpty');
	});

	it('reports valueLength for values over 256 raw JS string units', () => {
		expect(policyProblem('require_pin', 'v'.repeat(257))).toBe('valueLength');
		expect(policyProblem('require_pin', 'v'.repeat(255) + '😀')).toBe('valueLength');
		expect(policyProblem('require_pin', ' ' + 'v'.repeat(256))).toBe('valueLength');
		expect(policyProblem('require_pin', 'v'.repeat(256) + ' ')).toBe('valueLength');
	});
});

describe('parseGroupId', () => {
	it('accepts canonical positive safe decimal integers', () => {
		expect(parseGroupId('1')).toBe(1);
		expect(parseGroupId('42')).toBe(42);
		expect(parseGroupId('10')).toBe(10);
		expect(parseGroupId('9007199254740990')).toBe(9007199254740990);
		expect(parseGroupId('9007199254740991')).toBe(Number.MAX_SAFE_INTEGER);
	});

	it.each([
		'',
		'0',
		'00',
		'01',
		'00042',
		'09007199254740991',
		'-1',
		'+1',
		' 1',
		'1 ',
		'\t1\n',
		'0x10',
		'1_000',
		'Infinity',
	])('rejects noncanonical group ID %j', (text: string) => {
		expect(parseGroupId(text)).toBeNull();
	});

	it.each([
		'1.0',
		'1.5',
		'.5',
		'1.',
		'1e3',
		'1E3',
		'1e+3',
		'4.2e1',
		'9.007199254740991e15',
	])('rejects fractional or scientific group ID %j', (text: string) => {
		expect(parseGroupId(text)).toBeNull();
	});

	it('rejects values above Number.MAX_SAFE_INTEGER', () => {
		expect(parseGroupId('9007199254740992')).toBeNull();
		expect(parseGroupId('9007199254740993')).toBeNull();
		expect(parseGroupId('999999999999999999999999999999')).toBeNull();
		expect(parseGroupId('1'.repeat(400))).toBeNull();
	});
});

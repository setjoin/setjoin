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
	it('accepts plain keys and non-empty values', () => {
		expect(policyProblem('require_pin', 'true')).toBeNull();
		expect(policyProblem('A0_-z.9', 'enabled true')).toBeNull();
		expect(policyProblem('_.-', 'value')).toBeNull();
		expect(policyProblem('a.b.c', '  true  ')).toBeNull();
	});

	it('accepts keys and values covered by the server contract and conformance oracle', () => {
		// server/crates/domains/devices/src/mam.rs accepts any string-valued policy map;
		// mam_oracle pins the escaped key and the HTML/Unicode value below.
		expect(policyProblem('pin/a+b <&>', 'yes')).toBeNull();
		expect(policyProblem('require_pin', '<b>&é</b>\u2028')).toBeNull();
		expect(policyProblem('ключ', 'значение')).toBeNull();
		expect(policyProblem('with space', 'value with space')).toBeNull();
		expect(policyProblem(' leading', 'trailing ')).toBeNull();
		expect(policyProblem('line\nbreak', 'tab\tvalue')).toBeNull();
	});

	it('does not impose key or value length limits that the service does not define', () => {
		expect(policyProblem('a'.repeat(129), 'value')).toBeNull();
		expect(policyProblem('a'.repeat(512), 'v'.repeat(1024))).toBeNull();
		expect(policyProblem('require_pin', 'v'.repeat(257))).toBeNull();
		expect(policyProblem('require_pin', 'v'.repeat(255) + '😀')).toBeNull();
	});

	it('reports keyEmpty only for an empty key', () => {
		expect(policyProblem('', 'value')).toBe('keyEmpty');
		expect(policyProblem('', '')).toBe('keyEmpty');
	});

	it.each(reservedUriCharacters)(
		'accepts URI-reserved character %j in a key',
		(character: string) => {
			expect(policyProblem(`policy${character}key`, 'value')).toBeNull();
		}
	);

	it('reports valueEmpty only for an empty value', () => {
		expect(policyProblem('require_pin', '')).toBe('valueEmpty');
	});

	it('accepts whitespace values because the service stores values verbatim', () => {
		expect(policyProblem('require_pin', '   ')).toBeNull();
		expect(policyProblem('require_pin', '\t\n\r ')).toBeNull();
	});

	it('reports the key problem before the value problem', () => {
		expect(policyProblem('', '')).toBe('keyEmpty');
	});
});

describe('parseGroupId', () => {
	it('accepts canonical decimal safe integers including zero and negative IDs', () => {
		expect(parseGroupId('0')).toBe(0);
		expect(parseGroupId('1')).toBe(1);
		expect(parseGroupId('42')).toBe(42);
		expect(parseGroupId('-1')).toBe(-1);
		expect(parseGroupId('-5')).toBe(-5);
		expect(parseGroupId('10')).toBe(10);
		expect(parseGroupId('9007199254740990')).toBe(9007199254740990);
		expect(parseGroupId('9007199254740991')).toBe(Number.MAX_SAFE_INTEGER);
		expect(parseGroupId('-9007199254740991')).toBe(Number.MIN_SAFE_INTEGER);
	});

	it.each([
		'',
		'-0',
		'00',
		'01',
		'00042',
		'09007199254740991',
		'-01',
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
		'-1.5',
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

	it('rejects values outside the safe integer range that JSON numbers cannot round-trip', () => {
		expect(parseGroupId('9007199254740992')).toBeNull();
		expect(parseGroupId('9007199254740993')).toBeNull();
		expect(parseGroupId('-9007199254740992')).toBeNull();
		expect(parseGroupId('999999999999999999999999999999')).toBeNull();
		expect(parseGroupId('1'.repeat(400))).toBeNull();
	});
});

import { describe, expect, it } from 'vitest';
import {
	parseVCard,
	reviewVCardMerge,
	selectVCardFields,
	serializeVCard,
	type VCardVersion
} from './vcardExchange';

function card(body: string, version: VCardVersion = '4.0') {
	return ['BEGIN:VCARD', 'VERSION:' + version, body, 'END:VCARD', ''].join('\r\n');
}

const photo = 'https://images.example.test/portrait.jpg';
const website = 'https://example.test/people?team=A,B;C';

describe('single-card preview and exchange', () => {
	for (const version of ['3.0', '4.0'] as const) {
		it('round-trips selected public fields in ' + version, () => {
			const fields = {
				displayName: '陈晓 (Alex Chen)',
				firstName: '晓',
				lastName: '陈',
				additionalName: '',
				prefix: '',
				suffix: '',
				company: 'Example, Inc.; 北京\\上海',
				department: '研究\n开发',
				jobTitle: 'Lead\\nEngineer',
				emails: ['alex@example.test', 'chen@example.test'],
				phones: ['+86 10 5555 0100', '+1-202-555-0111;ext=4'],
				urls: [website],
				photoUrl: photo
			};
			const wire = serializeVCard(fields, version);
			expect(wire).toContain('ORG:Example\\, Inc.\\; 北京\\\\上海;研究\\n开发\r\n');
			expect(wire).toContain((version === '3.0' ? 'PHOTO;VALUE=URI:' : 'PHOTO:') + photo);
			expect(wire).toMatch(/\r\nEND:VCARD\r\n$/);
			expect(wire.replaceAll('\r\n', '')).not.toMatch(/[\r\n]/);
			const preview = parseVCard(wire);
			expect(preview).toEqual({ version, fields, photoAlt: fields.displayName, omitted: 0, duplicates: [] });
			expect(Object.isFrozen(preview)).toBe(true);
			expect(Object.isFrozen(preview.fields)).toBe(true);
			expect(Object.isFrozen(preview.fields.phones)).toBe(true);
			expect(serializeVCard(preview.fields, version)).toBe(wire);
		});
	}

	it('folds at 75 UTF-8 octets including continuation whitespace without splitting scalars', () => {
		const displayName = 'a'.repeat(71) + '王🙂'.repeat(40) + ' ,;\\';
		const wire = serializeVCard({ displayName });
		expect(wire).toContain('a\r\n 王🙂');
		for (const line of wire.split('\r\n')) {
			expect(new TextEncoder().encode(line).length).toBeLessThanOrEqual(75);
		}
		expect(parseVCard(wire).fields.displayName).toBe(displayName);
	});

	it('unfolds exactly one space or tab before parsing grouped names, parameters and escapes', () => {
		const input = [
			'\uFEFFbegin:vcard', 'version:3.0', 'fn;CHARSET=UTF-8:周', '\t明', '  Ming',
			'N:周\\;Z;明;A\\\\;Dr.;Jr.', 'item1.email;type="work:office":ming@example.test',
			'TEL;TYPE=home,voice:tel:+1-202-555-0100', 'TITLE:A\\', ' NB', 'end:vcard'
		].join('\n');
		expect(parseVCard(input).fields).toMatchObject({
			displayName: '周明 Ming', lastName: '周;Z', firstName: '明', additionalName: 'A\\',
			prefix: 'Dr.', suffix: 'Jr.', jobTitle: 'A\nB',
			emails: ['ming@example.test'], phones: ['+1-202-555-0100']
		});
	});

	it('distinguishes quoted parameter text from encoding and charset declarations', () => {
		const preview = parseVCard(card([
			'FN;X-LABEL="desk;ENCODING=b";CHARSET="UTF-8":Lee',
			'EMAIL;X-LABEL="office;CHARSET=other":lee@example.test',
			'EMAIL;X-LABEL="office";CHARSET="other":other@example.test',
			'TEL;X-LABEL="desk";encoding=b:1234'
		].join('\r\n'), '3.0'));
		expect(preview.fields).toMatchObject({ displayName: 'Lee', emails: ['lee@example.test'], phones: [] });
		expect(preview.omitted).toBe(2);
	});

	it('keeps escaped name commas literal and refuses to flatten a list of names', () => {
		const fields = parseVCard(card('FN:Lee\r\nN:Lee;Ann\\,May;;;')).fields;
		expect(fields.firstName).toBe('Ann,May');
		expect(serializeVCard(fields)).toBe(card('FN:Lee\r\nN:Lee;Ann\\,May;;;'));
		for (const part of ['Ann,May', 'Ann\\\\,May']) {
			expect(() => parseVCard(card('FN:Lee\r\nN:Lee;' + part + ';;;')))
				.toThrow('Unsupported vCard name list');
		}
	});

	it('leaves empty fields blank and supplies alt text only for an accepted photo', () => {
		const empty = parseVCard(card('FN:\r\nN:;;;;\r\nORG:;\r\nTEL:\r\nEMAIL:'));
		expect(empty.fields).toMatchObject({ displayName: '', company: '', phones: [], emails: [] });
		expect(empty.photoAlt).toBeNull();
		expect(parseVCard(serializeVCard(empty.fields)).fields).toEqual(empty.fields);
		expect(parseVCard(card('FN:\r\nORG:星河\r\nPHOTO:' + photo)).photoAlt).toBe('星河');
		expect(parseVCard(card('FN:\r\nPHOTO:' + photo), '联系人照片').photoAlt).toBe('联系人照片');
	});

	it('drops private values and parameters, even when given extra keys on export', () => {
		const preview = parseVCard(card([
			'FN;X-PRIVATE=secret:Lee', 'NOTE:secret', ' continued', 'item1.X-NOTE:secret',
			'UID:secret', 'ADR:secret', 'BDAY:2024-06-15', 'PHOTO;ENCODING=b:secret'
		].join('\r\n')));
		expect(preview.omitted).toBe(6);
		expect(JSON.stringify(preview)).not.toContain('secret');
		const source = { ...preview.fields, notes: 'secret', NOTE: 'secret', avatar: 'secret' };
		expect(serializeVCard(source)).toBe(card('FN:Lee\r\nN:;;;;'));
	});

	it('treats markup as literal text and prevents property injection', () => {
		const displayName = '<img src=x onerror="throw 1">\nNOTE:extra';
		const wire = serializeVCard({ displayName });
		expect(wire).not.toContain('\r\nNOTE:');
		expect(parseVCard(wire).fields.displayName).toBe(displayName);
		expect(() => serializeVCard({ company: 'A\r\nNOTE:extra' })).toThrow();
		expect(() => serializeVCard({ phones: ['123\nEMAIL:x@example.test'] })).toThrow();
	});

	it.each([
		'JaVaScRiPt:alert(1)', 'data:image/svg+xml,example', 'http://example.test/img',
		'file:///tmp/photo', '//example.test/photo', '/blobs/example', 'https:///example.test',
		'https://user:pass@example.test/photo', 'https://localhost/photo', 'https://127.1/photo',
		'https://[::1]/photo', 'https://169.254.169.254/', 'https://example.test\\@internal/'
	])('omits disallowed references from preview and rejects direct export of %s', (ref) => {
		const preview = parseVCard(card('FN:A\r\nPHOTO;VALUE=uri:' + ref + '\r\nURL:' + ref));
		expect(preview.fields.photoUrl).toBe('');
		expect(preview.fields.urls).toEqual([]);
		expect(preview.photoAlt).toBeNull();
		expect(preview.omitted).toBe(2);
		expect(() => serializeVCard({ photoUrl: ref })).toThrow();
		expect(() => serializeVCard({ urls: [ref] })).toThrow();
	});

	it('checks references after unfolding and rejects newline smuggling on export', () => {
		const preview = parseVCard(card('FN:A\r\nPHOTO:java\r\n script:example\r\nURL:' + website));
		expect(preview.fields).toMatchObject({ photoUrl: '', urls: [website] });
		expect(() => serializeVCard({ photoUrl: photo + '\r\nNOTE:private' })).toThrow();
	});

	it.each([
		'', ' FN:A', 'BEGIN:VCARD\nFN:A\nEND:VCARD', card('FN:A').replace('4.0', '2.1'),
		card('FN:A') + card('FN:B'), card('FN:A\r\nVERSION:3.0'), card('FN:A\r\nBEGIN:VCARD'),
		card('FN:A').replace('END:VCARD', ''), card('NOTE:private'), card('FN:A\rB'),
		card('FN:A' + String.fromCharCode(0)), card('FN:A\\'), card('FN:A\\x'), card('FN:A\nbroken')
	])('rejects malformed input %#', (input) => {
		expect(() => parseVCard(input)).toThrow();
	});

	it('bounds wire bytes, unfolded size, ignored properties and repeated fields', () => {
		expect(() => parseVCard('界'.repeat(22000))).toThrow(RangeError);
		expect(() => parseVCard(card('FN:' + ('\r\n ' + '界'.repeat(20)).repeat(70)))).toThrow(RangeError);
		expect(() => parseVCard(card('FN:A' + '\r\nNOTE:x'.repeat(128)))).toThrow(RangeError);
		const phones = Array.from({ length: 17 }, (_, i) => String(1000 + i));
		expect(() => parseVCard(card('FN:A\r\nTEL:' + phones.join('\r\nTEL:')))).toThrow(RangeError);
		expect(() => serializeVCard({ phones })).toThrow(RangeError);
		expect(() => serializeVCard({ company: ','.repeat(2048) })).toThrow(RangeError);
		const emails = Array.from({ length: 16 }, (_, i) => 'x'.repeat(4000) + i + '@example.test');
		expect(() => serializeVCard({ emails })).toThrow(RangeError);
	});
});

describe('duplicate and merge review', () => {
	const incoming = parseVCard(card('FN:Li\r\nORG:New\r\nEMAIL:li@example.test\r\nTEL:+1 202 555 0101')).fields;
	const current = parseVCard(card('FN:Lee\r\nORG:Old\r\nEMAIL:LI@example.test')).fields;

	it('reports repeated properties and refuses contradictory singletons', () => {
		const preview = parseVCard(card([
			'FN:Li', 'fn:Li', 'EMAIL:a@example.test', 'EMAIL:A@example.test', 'TEL:1234', 'TEL:12-34'
		].join('\r\n')));
		expect(preview.duplicates).toEqual(['FN', 'EMAIL', 'TEL']);
		expect(preview.fields).toMatchObject({ phones: ['1234'], emails: ['a@example.test'] });
		expect(() => parseVCard(card('FN:Li\r\nFN:Lee'))).toThrow('Ambiguous vCard property: FN');
	});

	it('normalizes local numbers without collapsing distinct phone-context domains', () => {
		const first = '1234;phone-context=one-two.example.test';
		const second = '1234;phone-context=onetwo.example.test';
		const tel = '\r\nTEL;VALUE=uri:tel:';
		const both = parseVCard(card('FN:Li' + tel + first + tel + second));
		expect(both.fields.phones).toEqual([first, second]);
		expect(both.duplicates).toEqual([]);
		const left = parseVCard(card('FN:Li' + tel + first)).fields;
		const right = parseVCard(card('FN:Li' + tel + second)).fields;
		expect(reviewVCardMerge(left, [right])).toEqual({ status: 'new', matches: [] });
		const formatted = parseVCard(card('FN:Li' + tel + '12-34;phone-context=one-two.example.test')).fields;
		expect(reviewVCardMerge(left, [formatted])).toEqual({
			status: 'duplicate', matches: [{ index: 0, matched: ['phones'], conflicts: [] }]
		});
	});

	it('ignores formatting in numeric phone contexts and extensions', () => {
		const preview = parseVCard(card([
			'FN:Li', 'TEL;VALUE=uri:tel:1234;ext=12;phone-context=+1202',
			'TEL;VALUE=uri:tel:12-34;ext=1-2;phone-context=+1-202'
		].join('\r\n')));
		expect(preview.fields.phones).toEqual(['1234;ext=12;phone-context=+1202']);
		expect(preview.duplicates).toEqual(['TEL']);
	});

	it('does not count digits in parameters as a subscriber number', () => {
		const preview = parseVCard(card('FN:Li\r\nTEL;VALUE=uri:tel:;phone-context=+1202'));
		expect(preview.fields.phones).toEqual([]);
		expect(preview.omitted).toBe(1);
		expect(() => serializeVCard({ phones: [';ext=123'] })).toThrow('Invalid vCard contact value');
	});

	it('requires a nonempty match and keeps competing matches separate', () => {
		const namesake = parseVCard(card('FN:Li')).fields;
		const other = parseVCard(card('FN:Lin\r\nTEL;VALUE=uri:tel:+1-202-555-0101')).fields;
		expect(reviewVCardMerge(incoming, [namesake])).toEqual({ status: 'new', matches: [] });
		expect(reviewVCardMerge(namesake, [namesake]).status).toBe('new');
		const review = reviewVCardMerge(incoming, [namesake, current, other]);
		expect(review.status).toBe('ambiguous');
		expect(review.matches).toEqual([
			{ index: 1, matched: ['emails'], conflicts: ['displayName', 'company'] },
			{ index: 2, matched: ['phones'], conflicts: ['displayName'] }
		]);
		expect(Object.isFrozen(review.matches[0].conflicts)).toBe(true);
	});

	it('applies only explicit choices and supports a smaller share without changing either input', () => {
		expect(reviewVCardMerge(incoming, [current]).status).toBe('duplicate');
		const merged = selectVCardFields(incoming, ['company', 'phones'], current);
		expect(merged).toEqual({ ...current, company: 'New', phones: incoming.phones });
		expect(current.company).toBe('Old');
		expect(incoming.displayName).toBe('Li');
		const shared = selectVCardFields(incoming, ['displayName']);
		expect(serializeVCard(shared)).toBe(card('FN:Li\r\nN:;;;;'));
	});

	it('reports differing lists even if a single value matches', () => {
		const another = { ...current, emails: ['li@example.test', 'other@example.test'] };
		expect(reviewVCardMerge(incoming, [another]).matches[0].conflicts).toEqual([
			'displayName', 'company', 'emails'
		]);
	});
});

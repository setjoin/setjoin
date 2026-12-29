import { describe, expect, it } from 'vitest';
import type { MapContext } from '$lib/contacts/orgAddressMap';
import { parseVCard } from '$lib/contacts/vcardExchange';
import { isValidPostalAddress, reviewAddressMap, sanitizeVCard } from './preview';

const mime = 'text/vcard';
const photo = 'https://images.example.test/lee.jpg';

function card(body: string, version = '4.0') {
	return ['BEGIN:VCARD', 'VERSION:' + version, body, 'END:VCARD', ''].join('\r\n');
}

describe('vCard preview and exchange boundary', () => {
	it.each([
		['3.0', 'text/x-vcard; charset=UTF-8', 'PHOTO;VALUE=URI;TYPE=JPEG:'],
		['4.0', 'TEXT/VCARD;CHARSET="utf-8"', 'item1.PHO\r\n TO;MEDIATYPE=image/jpeg:']
	])('regenerates only public %s fields with canonical escaping', (version, contentType, tag) => {
		const input = card([
			'FN;LANGUAGE=en:Lee\\, A.\\nNOTE:literal',
			'ORG:Example\\; Co.;R&D',
			'TITLE:Lead\\\\Editor',
			'EMAIL:lee@example.test',
			'EMAIL:LEE@example.test',
			'TEL:+1 202 555 0102',
			'URL:https://example.test/profile',
			tag + photo,
			'NOTE:omitted',
			'ADR:;;omitted;;;;',
			'X-PRIVATE:omitted'
		].join('\r\n'), version);
		const result = sanitizeVCard(input, contentType);
		expect(result.kind).toBe('ready');
		if (result.kind !== 'ready') throw new Error('Expected sanitized export');
		expect(result.preview.fields).toMatchObject({
			displayName: 'Lee, A.\nNOTE:literal',
			company: 'Example; Co.',
			department: 'R&D',
			jobTitle: 'Lead\\Editor',
			emails: ['lee@example.test'],
			phones: ['+1 202 555 0102'],
			urls: ['https://example.test/profile'],
			photoUrl: photo
		});
		expect(result.preview.duplicates).toEqual(['EMAIL']);
		expect(result.preview.omitted).toBe(3);
		expect(result.wire).toContain('FN:Lee\\, A.\\nNOTE:literal\r\nN:;;;;\r\n');
		expect(result.wire).toContain('ORG:Example\\; Co.;R&D\r\nTITLE:Lead\\\\Editor\r\n');
		expect(result.wire).not.toMatch(/omitted|LANGUAGE|X-PRIVATE|\r\n(?:NOTE|ADR):/);
		expect(parseVCard(result.wire).fields).toEqual(result.preview.fields);
		expect(parseVCard(result.wire).version).toBe(version);
	});

	it('allows an inert PNG reference and omits non-HTTPS website links', () => {
		const url = 'https://images.example.test/portrait.PNG';
		const result = sanitizeVCard(card('FN:李\r\nPHOTO;MEDIATYPE=image/png:' + url +
			'\r\nURL:java\r\n script:void(0)'), mime);
		expect(result).toMatchObject({
			kind: 'ready', preview: { photoAlt: '李', fields: { photoUrl: url, urls: [] } }
		});
		expect(JSON.stringify(result)).not.toContain('script:');
	});

	it.each([
		'', 'text/html', 'text/vcard+xml', 'image/png', 'application/octet-stream',
		'text/vcard;charset=latin1', 'text/vcard; charset=utf-8; charset=utf-8', 'text/vcard\r\nX:extra'
	])('rejects an unapproved attachment MIME type %#', (value) => {
		expect(sanitizeVCard(card('FN:Lee'), value)).toEqual({ kind: 'unsupported' });
	});

	it.each([
		'PHOTO:data:image/png;base64,AAAA',
		'PHOTO;TYPE=PNG;ENCODING=b:AAAA',
		'PHOTO;MEDIATYPE=image/svg+xml:' + photo,
		'item1.PHOTO;MEDIATYPE=image/p\r\n ng:' + photo,
		'PHOTO;TYPE=JPEG;TYPE=JPEG:' + photo,
		'PHOTO;VALUE=URI:https://images.example.test/photo.svg',
		'PHOTO:https://images.example.test/a.svg?name=photo.png',
		'PHOTO:http://images.example.test/lee.jpg',
		'PHOTO:' + photo + '\r\nPHOTO:' + photo,
		'PHOTO:https://images.example.test/../lee.jpg'
	])('fails closed on a disallowed or ambiguous photo %#', (line) => {
		expect(sanitizeVCard(card('FN:Lee\r\n' + line), mime)).toEqual({ kind: 'invalid' });
	});

	it.each([
		'', 'FN:Lee', card('FN:Lee', '2.1'), card('FN:Lee') + card('FN:Lin'),
		card('FN:Lee').replace('END:VCARD', ''), card('NOTE:Lee'), card('FN:  '),
		card('FN:Lee\r\nFN:Lin'), card('FN:Lee\r\nbroken'), card('FN:Lee\\'),
		card('FN:Lee\\x'), card('FN:Lee\rNOTE:added'), card('FN:\u202ELee'),
		card('FN:Lee\u0000'), card('FN:\uD800'), card('FN:\uFFFD'),
		card('FN:Lee\r\nURL:https://example.test/%0Aextra')
	])('returns no partial preview or wire for malformed input %#', (input) => {
		expect(sanitizeVCard(input, mime)).toEqual({ kind: 'invalid' });
	});

	it('rejects an invisible formatted name but preserves joiners within a name', () => {
		expect(sanitizeVCard(card('FN: \u200B\u200D\u2060\uFE0F'), mime)).toEqual({ kind: 'invalid' });
		const name = 'علی\u200Cرضا';
		const result = sanitizeVCard(card('FN:' + name), mime);
		expect(result).toMatchObject({
			kind: 'ready', preview: { fields: { displayName: name } }, wire: expect.stringContaining('FN:' + name)
		});
	});

	it('bounds UTF-8 bytes before and after unfolding and escaping', () => {
		const atLimit = 'FN:' + '界'.repeat(1364) + 'a';
		const result = sanitizeVCard(card(atLimit), mime);
		if (result.kind !== 'ready') throw new Error('Expected 4096-byte name line');
		for (const line of result.wire.split('\r\n')) {
			expect(new TextEncoder().encode(line).length).toBeLessThanOrEqual(75);
		}
		for (const input of [
			card(atLimit + '\r\n b'),
			card('FN:' + ','.repeat(2047)),
			card('FN:Lee' + ('\r\nNOTE:' + '界'.repeat(1300)).repeat(17)),
			card('FN:Lee' + '\r\nNOTE:x'.repeat(128)),
			card('FN:Lee' + Array.from({ length: 17 }, (_, i) => '\r\nTEL:100' + i).join(''))
		]) {
			expect(sanitizeVCard(input, mime)).toEqual({ kind: 'oversized' });
		}
	});
});

const location = { address: 'A&B #7\nMünchen', coordinates: { latitude: 42, longitude: -8 } };
const config = {
	enabled: true,
	template: 'https://maps.example.test/search?q={address}',
	allowedHosts: ['maps.example.test']
};
const ready: MapContext = { config, online: true, serviceAvailable: true };

describe('postal location disclosure', () => {
	it.each([
		undefined, null, { ...ready, config: null }, { ...ready, online: false },
		{ ...ready, serviceAvailable: false }, { ...ready, config: { ...config, enabled: false } },
		{ ...ready, config: { ...config, allowedHosts: [] } }
	])('keeps only the local address without a current approval %#', (context) => {
		expect(reviewAddressMap(location, context)).toEqual({ kind: 'copy-only', copyText: location.address });
	});

	it.each([
		'http://maps.example.test/?q={address}', '//maps.example.test/?q={address}',
		'https://maps.example.test.evil.test/?q={address}', 'https://sub.maps.example.test/?q={address}',
		'https://maps.example.test:443/?q={address}', 'https://maps.example.test./?q={address}',
		'https://maps.example.test/{address}', 'https://maps.example.test/?q={address}#fragment',
		'https://maps.example.test/?q={address}&q=second', 'https://maps.example.test/?q={address}&p={lat},{lon}',
		'https://maps.example.test\\other/?q={address}', 'https://intranet/?q={address}'
	])('rejects disallowed or non-exact destinations %#', (template) => {
		const policy = { ...config, template, allowedHosts: [...config.allowedHosts, '*.example.test', 'intranet'] };
		expect(reviewAddressMap(location, { ...ready, config: policy })?.kind).toBe('copy-only');
	});

	it('discloses a host only until confirmation and revalidates current policy', () => {
		const review = reviewAddressMap(location, ready);
		if (review?.kind !== 'confirm') throw new Error('Expected a review');
		expect(review.notice).toEqual({ destinationHost: 'maps.example.test', shares: 'address' });
		expect(review).not.toHaveProperty('href');
		expect(review.decide('cancel', ready)).toBeNull();
		expect(review.decide('open', { ...ready, online: false })).toBeNull();
		expect(review.decide('open', { ...ready, config: { ...config, allowedHosts: [] } })).toBeNull();
		expect(review.decide('open', ready)).toEqual({
			href: 'https://maps.example.test/search?q=A%26B%20%237%20M%C3%BCnchen',
			rel: 'noopener noreferrer'
		});
	});

	it('validates Unicode before removing postal line breaks and counts them toward the limit', () => {
		const address = 'a'.repeat(1020) + '\r\n\uD840\uDC00';
		expect(isValidPostalAddress(address)).toBe(true);
		expect(isValidPostalAddress(address + 'b')).toBe(false);
		expect(isValidPostalAddress('\uD840\r\n\uDC00')).toBe(false);
	});

	it('rejects invisible postal selections but preserves joiners within an address', () => {
		const blank = ' \u200B\r\n\u200D\u2060\uFE0F';
		expect(isValidPostalAddress(blank)).toBe(false);
		expect(reviewAddressMap({ ...location, address: blank }, ready)).toBeNull();
		const address = 'خیابان ولی\u200Cعصر';
		expect(reviewAddressMap({ address })?.copyText).toBe(address);
	});

	it.each(['', ' ', 'A\u0000B', 'A\rB', '\uD800', '\uD840\n\uDC00', '\u202Eroad', '\uFFFD', 'a'.repeat(1025)])(
		'rejects unusable postal data %#', (address) => {
			expect(reviewAddressMap({ address }, ready)).toBeNull();
		}
	);
});

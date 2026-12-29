import { describe, expect, it } from 'vitest';
import {
	reviewOrgAddressMap,
	type MapContext,
	type MapLocation,
	type OrgAddressMapConfig
} from './orgAddressMap';

const config: OrgAddressMapConfig = {
	enabled: true,
	allowedHosts: ['maps.example.test', 'other.example.test'],
	template: 'https://maps.example.test/search?api=1&q={address}'
};
const ready: MapContext = { config, online: true, serviceAvailable: true };
const location = {
	address: '示例路 7号\n01234 München',
	coordinates: { latitude: 12.34, longitude: -56.78 },
	displayName: 'Synthetic Person',
	email: 'private@example.test',
	notes: 'private-note'
};

function withTemplate(template: string): MapContext {
	return { ...ready, config: { ...config, template } };
}

function confirmation(input: MapLocation, context: MapContext) {
	const review = reviewOrgAddressMap(input, context);
	if (review.kind !== 'confirm') throw new Error('Expected a map confirmation');
	return review;
}

describe('organization address map review', () => {
	const blocked: Record<string, MapContext> = {
		unconfigured: { online: true, serviceAvailable: true },
		disabled: { ...ready, config: { ...config, enabled: false } },
		offline: { ...ready, online: false },
		unavailable: { ...ready, serviceAvailable: false },
		revoked: { ...ready, config: { ...config, allowedHosts: [] } }
	};

	it.each(Object.entries(blocked))('keeps only the local copy when %s', (_reason, context) => {
		const review = reviewOrgAddressMap(location, context);
		expect(review).toEqual({ kind: 'copy-only', copyText: location.address });
		expect(Object.isFrozen(review)).toBe(true);
		expect(confirmation(location, ready).decide('open', context)).toBeNull();
	});

	it('shows a redacted destination and disclosure before opening and keeps copy on cancel', () => {
		const review = confirmation(location, ready);
		expect(review.notice).toEqual({ destinationHost: 'maps.example.test', shares: 'address' });
		expect(Object.isFrozen(review)).toBe(true);
		expect(Object.isFrozen(review.notice)).toBe(true);
		expect(review).not.toHaveProperty('href');
		expect(review.decide('cancel', ready)).toBeNull();
		expect(review.copyText).toBe(location.address);
	});

	it('requires a new review when the template changes, even to another allowed service', () => {
		const review = confirmation(location, ready);
		for (const host of config.allowedHosts) {
			const replacement = withTemplate('https://' + host + '/other?q={address}');
			expect(review.decide('open', replacement)).toBeNull();
			expect(confirmation(location, replacement).notice.destinationHost).toBe(host);
		}
	});

	it('shares only the selected postal address in its original order', () => {
		const link = confirmation(location, ready).decide('open', ready);
		expect(link).toEqual({
			href: 'https://maps.example.test/search?api=1&q=%E7%A4%BA%E4%BE%8B%E8%B7%AF%207%E5%8F%B7%2001234%20M%C3%BCnchen',
			rel: 'noopener noreferrer'
		});
		expect(Object.isFrozen(link)).toBe(true);
	});

	it('encodes reserved characters exactly once as one query value', () => {
		const address = "A &q=2#?/+%20!'()*$";
		const review = confirmation({ address }, ready);
		expect(review.decide('open', ready)?.href).toBe(
			'https://maps.example.test/search?api=1&q=A%20%26q%3D2%23%3F%2F%2B%2520%21%27%28%29%2A%24'
		);
	});

	it.each(['', '  \n ', 'A\u0000B', 'A\ud800'])('refuses empty or malformed address %j', (address) => {
		expect(reviewOrgAddressMap({ address }, ready).kind).toBe('copy-only');
	});

	it.each([
		'javascript:open({address})',
		'http://maps.example.test/?q={address}',
		'//maps.example.test/?q={address}',
		'https://maps.example.test.evil.test/?q={address}',
		'https://sub.maps.example.test/?q={address}',
		'https://maps.example.test@evil.test/?q={address}',
		'https://user:password@maps.example.test/?q={address}',
		'https://maps.example.test:8080/?q={address}',
		'https://maps.example.test\\@evil.test/?q={address}',
		'https://maps.\nexample.test/?q={address}',
		'https://{address}.example.test/?q=here',
		'https://maps.example.test/{address}?q=here',
		'https://maps.example.test/../go?q={address}',
		'https://maps.example.test/?q={address}#here',
		'https://maps.example.test/?q=%7Baddress%7D',
		'https://maps.example.test/?q=prefix{address}',
		'https://maps.example.test/?q={address}&name={displayName}',
		'https://maps.example.test/?q={address}&q=override',
		'https://maps.example.test/?point={lat}&point={lon}',
		'https://maps.example.test/?q={address}&second={address}',
		'https://maps.example.test/?q={address}&p={lat},{lon}',
		'https://maps.example.test/?lat={lat}',
		'https://maps.example.test/?q=static'
	])('refuses a disallowed or ambiguous template %s', (template) => {
		expect(reviewOrgAddressMap(location, withTemplate(template))).toEqual({
			kind: 'copy-only',
			copyText: location.address
		});
	});
});

describe('coordinate templates', () => {
	const context = withTemplate('https://MAPS.example.test/view?point={lat},{lon}');

	it.each([
		[12.34, -56.78, '12.34,-56.78'],
		[90, -180, '90,-180'],
		[-90, 180, '-90,180'],
		[-0, 0, '0,0'],
		[1.25e-7, -1e-8, '0.000000125,-0.00000001']
	] as const)('shares only decimal degrees for %s, %s', (latitude, longitude, expected) => {
		const review = confirmation({ ...location, coordinates: { latitude, longitude } }, context);
		expect(review.notice).toEqual({ destinationHost: 'maps.example.test', shares: 'coordinates' });
		expect(review.decide('open', context)?.href).toBe('https://MAPS.example.test/view?point=' + expected);
	});

	it('binds separate query values by name regardless of parameter order', () => {
		const separate = withTemplate('https://maps.example.test/?x={lon}&y={lat}');
		expect(confirmation(location, separate).decide('open', separate)?.href).toBe(
			'https://maps.example.test/?x=-56.78&y=12.34'
		);
	});

	it.each([
		undefined,
		{ latitude: 90.001, longitude: 0 },
		{ latitude: -90.001, longitude: 0 },
		{ latitude: 0, longitude: 180.001 },
		{ latitude: 0, longitude: -180.001 },
		{ latitude: NaN, longitude: 0 },
		{ latitude: 0, longitude: Infinity }
	])('keeps copy without falling back to address lookup for %j', (coordinates) => {
		expect(reviewOrgAddressMap({ ...location, coordinates }, context)).toEqual({
			kind: 'copy-only',
			copyText: location.address
		});
	});
});

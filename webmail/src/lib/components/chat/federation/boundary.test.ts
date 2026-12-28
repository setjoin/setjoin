import { describe, expect, it } from 'vitest';
import { federationBoundary, type ChannelBoundary } from './boundary';

const shared = {
	channelId: 17,
	state: 'shared',
	externalDomains: ['North.test', 'north.test', 'west.test'],
	canSendMessage: true,
	canShareFile: true,
} as const satisfies ChannelBoundary;

const unknown = {
	state: 'unknown', externalDomains: [], canSendMessage: false, canShareFile: false,
};

describe('federationBoundary', () => {
	it('only labels an explicitly internal channel with no external organizations as internal', () => {
		const internal = { channelId: 17, state: 'internal', externalDomains: [] } as const;
		expect(federationBoundary(17, internal)).toStrictEqual({ ...unknown, state: 'internal' });
		expect(federationBoundary(17, { ...shared, state: 'internal' })).toStrictEqual(unknown);
	});

	it('normalizes and deduplicates domains without granting either operation implicitly', () => {
		const externalDomains = ['north.test', 'west.test'];
		expect(federationBoundary(17, { ...shared, canShareFile: undefined })).toStrictEqual({
			state: 'shared', externalDomains, canSendMessage: true, canShareFile: false,
		});
		expect(federationBoundary(17, { ...shared, canSendMessage: false })).toStrictEqual({
			state: 'shared', externalDomains, canSendMessage: false, canShareFile: true,
		});
		expect(shared.externalDomains).toStrictEqual(['North.test', 'north.test', 'west.test']);
	});

	it('drops stale organizations and permissions on revocation or channel change', () => {
		expect(federationBoundary(17, { ...shared, state: 'revoked' })).toStrictEqual({
			...unknown, state: 'revoked',
		});
		expect(federationBoundary(18, shared)).toStrictEqual(unknown);
		expect(federationBoundary(0, { ...shared, channelId: 0 })).toStrictEqual(unknown);
	});

	it('fails closed for missing, unknown and future classifications even with grants', () => {
		expect(federationBoundary(17)).toStrictEqual(unknown);
		expect(federationBoundary(17, null)).toStrictEqual(unknown);
		expect(federationBoundary(17, { ...shared, state: 'unknown' })).toStrictEqual(unknown);
		const future = { ...shared, state: 'pending' } as unknown as ChannelBoundary;
		expect(federationBoundary(17, future)).toStrictEqual(unknown);
	});

	it.each([
		{ domains: [] },
		{ domains: ['north.test', ''] },
		{ domains: ['west.test', 'broken..test'] },
		{ domains: ['*.test'] },
		{ domains: ['north.test\u202e'] },
		{ domains: ['<b>north.test</b>'] },
	])('rejects the entire shared audience for $domains', ({ domains }) => {
		expect(federationBoundary(17, { ...shared, externalDomains: domains })).toStrictEqual(unknown);
	});

	it('rejects runtime values that only look like grants', () => {
		const malformed = { ...shared, canSendMessage: 'true', canShareFile: 1 } as unknown as ChannelBoundary;
		expect(federationBoundary(17, malformed)).toStrictEqual({
			...unknown, state: 'shared', externalDomains: ['north.test', 'west.test'],
		});
	});
});

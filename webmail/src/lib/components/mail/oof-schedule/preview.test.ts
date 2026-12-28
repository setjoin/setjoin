import { describe, expect, it } from 'vitest';
import type { ExchangeOofSettings } from '../ExchangeOofSchedulePanel.svelte';
import { previewReply, type Sample, type Sender } from './preview';

const startUtc = '2028-02-29T23:59:59.1Z';
const endUtc = '2028-03-01T00:00:00Z';
const settings: ExchangeOofSettings = {
	state: 'Scheduled', startUtc, endUtc,
	internalReply: 'Café\r\nTeam only', externalAudience: 'Known', externalReply: ' Away\non leave. '
};
const sample: Sample = { sender: 'Internal', receivedUtc: startUtc, alreadyReplied: false };
const contact: Sample = { ...sample, sender: 'KnownExternal' };

describe('scheduled out-of-office replies', () => {
	it('requires a scheduled snapshot and strictly increasing instants', () => {
		expect(previewReply(null, sample)).toEqual({ kind: 'unavailable' });
		expect(previewReply({ ...settings, startUtc: null }, sample)).toEqual({ kind: 'invalidStart' });
		expect(previewReply({ ...settings, endUtc: null }, sample)).toEqual({ kind: 'invalidEnd' });
		for (const state of ['Disabled', 'Enabled'] as const) {
			expect(previewReply({ ...settings, state }, sample)).toEqual({ kind: 'notScheduled' });
		}
		for (const end of [startUtc, '2028-02-29T23:59:59.100000000Z', '2028-02-29T23:59:59Z']) {
			expect(previewReply({ ...settings, endUtc: end }, sample)).toEqual({ kind: 'outOfOrder' });
		}
	});

	it.each([
		'', '2028-02-29', '2100-02-29T00:00:00Z', '2028-02-29T24:00:00Z',
		'2028-02-29T23:59:59', '2028-02-29T23:59:59+00:00', '2028-02-29T23:59:59.1234567890Z'
	])('rejects %j for either bound and the test message', value => {
		expect(previewReply({ ...settings, startUtc: value }, sample)).toEqual({ kind: 'invalidStart' });
		expect(previewReply({ ...settings, endUtc: value }, sample)).toEqual({ kind: 'invalidEnd' });
		expect(previewReply(settings, { ...sample, receivedUtc: value })).toEqual({ kind: 'invalidTime' });
	});

	it('includes the exact start and excludes the exact end even for a one-nanosecond interval', () => {
		const oneTick = { ...settings, endUtc: '2028-02-29T23:59:59.100000001Z' };
		const at = (receivedUtc: string) => previewReply(oneTick, { ...sample, receivedUtc });
		expect(at('2028-02-29T23:59:59.099999999Z')).toEqual({ kind: 'beforeStart' });
		expect(at('2028-02-29T23:59:59.100Z')).toEqual({ kind: 'internal', body: settings.internalReply });
		expect(at(oneTick.endUtc)).toEqual({ kind: 'ended' });
		expect(at(endUtc)).toEqual({ kind: 'ended' });
	});

	it('never substitutes internal text for an external reply across the audience matrix', () => {
		const matrix: [ExchangeOofSettings['externalAudience'], Sender, boolean][] = [
			['None', 'KnownExternal', false], ['None', 'UnknownExternal', false],
			['Known', 'KnownExternal', true], ['Known', 'UnknownExternal', false],
			['All', 'KnownExternal', true], ['All', 'UnknownExternal', true]
		];
		for (const [externalAudience, sender, allowed] of matrix) {
			const current = { ...settings, externalAudience };
			expect(previewReply(current, sample)).toEqual({ kind: 'internal', body: settings.internalReply });
			expect(previewReply(current, { ...sample, sender })).toEqual(allowed
				? { kind: 'external', body: settings.externalReply }
				: { kind: 'outsideAudience' });
		}
	});

	it('withholds missing, blank, equivalent and oversized messages', () => {
		expect(previewReply({ ...settings, internalReply: '  ' }, contact)).toEqual({ kind: 'internalRequired' });
		expect(previewReply({ ...settings, externalReply: '\t' }, contact)).toEqual({ kind: 'externalRequired' });
		const equivalent = '  Cafe\u0301\nTeam only\n';
		expect(previewReply({ ...settings, externalReply: equivalent }, contact)).toEqual({ kind: 'sameReply' });
		const limit = 'ü'.repeat(32768);
		expect(previewReply({ ...settings, externalReply: limit }, contact)).toEqual({ kind: 'external', body: limit });
		expect(previewReply({ ...settings, externalReply: limit + 'a' }, contact)).toEqual({ kind: 'tooLong' });
	});

	it('uses supplied sender history without consuming it or returning a duplicate body', () => {
		for (const message of [sample, contact]) {
			const first = previewReply(settings, message);
			expect(first).toHaveProperty('body');
			const repeat = { ...message, alreadyReplied: true };
			expect(previewReply(settings, repeat)).toEqual({ kind: 'alreadyReplied' });
			expect(previewReply(settings, { ...repeat, receivedUtc: endUtc })).toEqual({ kind: 'ended' });
			expect(previewReply(settings, message)).toEqual(first);
		}
	});
});

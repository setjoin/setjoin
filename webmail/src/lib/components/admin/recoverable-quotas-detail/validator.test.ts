import { describe, expect, it } from 'vitest';
import { sample } from './preview';
import {
	inspectChain, inspectHolds, maxMiB, protections, resetOverrides, validateQuota,
	type ItemVersion, type Overrides
} from './validator';

const clear = { legalHold: false, litigationHold: false, inPlaceHold: false, worm: false, dpv: false };

describe('Recoverable Items version evidence', () => {
	it.each(protections)('requires an explicit negative for %s', key => {
		expect(inspectHolds({ ...clear, [key]: true })).toEqual({ blocked: true, active: [key], unknown: [] });
		for (const value of [null, undefined, 0, 'false']) {
			expect(inspectHolds({ ...clear, [key]: value })).toEqual({ blocked: true, active: [], unknown: [key] });
		}
	});

	it('reports all independent reasons, including gaps alongside an active hold', () => {
		expect(inspectHolds(null)).toEqual({ blocked: true, active: [], unknown: protections });
		expect(inspectHolds({ legalHold: true, inPlaceHold: true, worm: true })).toEqual({
			blocked: true, active: ['legalHold', 'inPlaceHold', 'worm'], unknown: ['litigationHold', 'dpv']
		});
		expect(inspectHolds(clear)).toEqual({ blocked: false, active: [], unknown: [] });
	});

	it('keeps protection evidence scoped to its version without changing the source', () => {
		const versions = Object.freeze(sample.versions.map(row => Object.freeze({ ...row })));
		const { rows } = inspectChain(versions);
		expect(rows?.map(row => row.holds.blocked)).toEqual([false, true, true]);
		expect(rows?.[2].holds.active).toEqual(['litigationHold', 'dpv']);
		expect(rows?.[1].holds.unknown).toEqual(['inPlaceHold']);
		expect(versions).toEqual(sample.versions);
	});

	it('withholds the entire inspection for missing, duplicate or disconnected versions', () => {
		const [first, second, last] = sample.versions;
		expect(inspectChain([])).toEqual({ error: 'emptyChain' });
		for (const versions of [
			[second], [first, last], [first, first], [first, second, { ...last, parent: first.revision }],
			[first, { ...second, revision: first.revision }], [first, { ...second, parent: second.revision }]
		]) {
			expect(inspectChain(versions)).toEqual({ error: 'brokenChain' });
		}
	});

	it('rejects invalid sizes, ordinals and timestamps before formatting', () => {
		const [first, second] = sample.versions;
		const changes: Partial<ItemVersion>[] = [
			{ bytes: -1 }, { bytes: Number.MAX_SAFE_INTEGER + 1 }, { revision: 2.1 },
			{ capturedAt: NaN }, { capturedAt: first.capturedAt - 1 }, { capturedAt: Number.MAX_SAFE_INTEGER }
		];
		for (const change of changes) {
			expect(inspectChain([first, { ...second, ...change }])).toEqual({ error: 'brokenChain' });
		}
	});
});

const defaults = { IssueWarning: '10', ProhibitSend: '20', ProhibitSendReceive: '30' };

function preview(used: string, changes: Partial<Overrides> = {}) {
	return validateQuota(defaults, { used, overrides: { ...resetOverrides(), ...changes } });
}

describe('effective mailbox limits in MiB', () => {
	it.each([
		['0', 'normal'], ['9', 'normal'], ['10', 'IssueWarning'], ['19', 'IssueWarning'],
		['20', 'ProhibitSend'], ['29', 'ProhibitSend'], ['30', 'ProhibitSendReceive'],
		[String(maxMiB), 'ProhibitSendReceive']
	])('applies the inclusive limit at %s', (used, level) => {
		expect(preview(used)).toEqual({ level, invalid: [] });
	});

	it('uses the strictest matching tier after resolving individual defaults', () => {
		expect(preview('20', { IssueWarning: '20' }).level).toBe('ProhibitSend');
		expect(preview('20', { IssueWarning: '20', ProhibitSendReceive: '20' }).level)
			.toBe('ProhibitSendReceive');
	});

	it('checks both adjacent pairs and clears a stale result on an inversion', () => {
		expect(preview('31', { IssueWarning: '21' })).toEqual({
			level: 'unordered', invalid: ['IssueWarning', 'ProhibitSend']
		});
		expect(preview('31', { ProhibitSend: '31' })).toEqual({
			level: 'unordered', invalid: ['ProhibitSend', 'ProhibitSendReceive']
		});
		expect(preview('31', { IssueWarning: '21', ProhibitSendReceive: '19' }).invalid)
			.toEqual(['IssueWarning', 'ProhibitSend', 'ProhibitSendReceive']);
	});

	it.each(['', ' ', ' 1', '-1', '+1', '1.0', '1.0000000000000001', '1e2', '0x1', 'NaN', '∞', String(maxMiB + 1)])
		('never coerces %j to usage, a threshold or inheritance', value => {
			expect(preview(value)).toEqual({ level: 'invalid', invalidUsage: true, invalid: [] });
			expect(preview('30', { ProhibitSend: value })).toEqual({
				level: 'invalid', invalidUsage: false, invalid: ['ProhibitSend']
			});
		});

	it('validates only effective limits, and reset clears all overrides without mutating defaults', () => {
		const limits = Object.freeze({ ...defaults, IssueWarning: '0' });
		const overrides = Object.freeze({ IssueWarning: '5', ProhibitSend: '8', ProhibitSendReceive: '9' });
		expect(validateQuota(limits, { used: '8', overrides }).level).toBe('ProhibitSend');
		expect(validateQuota(limits, { used: '8', overrides: resetOverrides() }).invalid).toEqual(['IssueWarning']);
		expect(preview('9', resetOverrides()).level).toBe('normal');
		expect(preview('9', { IssueWarning: '0' }).level).toBe('invalid');
		expect(preview('9', { ProhibitSendReceive: String(maxMiB) }).level).toBe('normal');
	});
});

import { describe, expect, it } from 'vitest';
import { copy } from './copy';
import {
	bytesPerMiB, folders, holdDecision, maxMiB, parseMiB, protections,
	quotaFields, quotaLevel, recoverableTotal, trackingPreview
} from './recoverableQuotas';

const noHolds = { litigationHold: false, inPlaceHold: false, worm: false, dpv: false };
const empty = { Deletions: 0, Versions: 0, Purges: 0, DiscoveryHolds: 0 };
const limits = { warning: 10, prohibitSend: 20, prohibitSendReceive: 30 };
const max = Number.MAX_SAFE_INTEGER;
const invalidSizes = [null, undefined, -1, 1.5, NaN, Infinity, -Infinity, max + 1];

describe('permanent deletion', () => {
	it.each(Array.from({ length: 16 }, (_, mask) => mask))('applies OR for mask %i', mask => {
		const flags = {
			litigationHold: Boolean(mask & 1),
			inPlaceHold: Boolean(mask & 2),
			worm: Boolean(mask & 4),
			dpv: Boolean(mask & 8)
		};
		expect(holdDecision(flags)).toStrictEqual({
			blocked: mask !== 0,
			reason: mask ? 'held' : 'clear',
			active: Object.entries(flags).filter(([, enabled]) => enabled).map(([key]) => key)
		});
	});

	it('requires explicit negatives and keeps known holds ahead of incomplete data', () => {
		const unknown = { blocked: true, reason: 'unknownHold', active: [] };
		expect(holdDecision(null)).toStrictEqual(unknown);
		expect(holdDecision({})).toStrictEqual(unknown);
		for (const key of protections) {
			for (const value of [null, undefined, 'false', 'true', 0, 1]) {
				expect(holdDecision({ ...noHolds, [key]: value })).toStrictEqual(unknown);
			}
			expect(holdDecision({ [key]: true })).toStrictEqual({
				blocked: true, reason: 'held', active: [key]
			});
		}
	});
});

describe('storage accounting', () => {
	it('converts only whole MiB that fit in safe bytes', () => {
		expect(parseMiB('0')).toBe(0);
		expect(parseMiB('001')).toBe(1_048_576);
		expect(parseMiB(String(maxMiB))).toBe(maxMiB * bytesPerMiB);
		expect(parseMiB(String(maxMiB + 1))).toBeNull();
		for (const input of ['', ' ', ' 2', '+1', '-1', '0x10', '1e3', '1.00000000000000001', '1,000', '9x']) {
			expect(parseMiB(input)).toBeNull();
		}
	});

	it('counts each subfolder exactly once, including zero and the safe upper bound', () => {
		expect(recoverableTotal(empty)).toStrictEqual({ total: 0 });
		expect(recoverableTotal({ Deletions: 1, Versions: 2, Purges: 4, DiscoveryHolds: 8 }))
			.toStrictEqual({ total: 15 });
		expect(recoverableTotal({ ...empty, Deletions: max - 1, DiscoveryHolds: 1 }))
			.toStrictEqual({ total: max });
	});

	it.each(folders)('rejects missing or invalid %s without returning partial usage', folder => {
		for (const value of invalidSizes) {
			expect(recoverableTotal({ ...empty, [folder]: value }))
				.toStrictEqual({ error: 'invalidFolder', folder });
		}
	});

	it('rejects overflow even when all sizes are individually safe', () => {
		expect(recoverableTotal({ ...empty, Deletions: max, Versions: 1 }))
			.toStrictEqual({ error: 'overflow' });
		expect(recoverableTotal({ ...empty, Purges: parseMiB(String(maxMiB)), DiscoveryHolds: parseMiB('1') }))
			.toStrictEqual({ error: 'overflow' });
	});
});

describe('mailbox quota', () => {
	it.each([
		[0, 'belowWarning'], [9, 'belowWarning'], [10, 'warned'], [19, 'warned'],
		[20, 'sendBlocked'], [29, 'sendBlocked'], [30, 'sendReceiveBlocked'], [max, 'sendReceiveBlocked']
	] as const)('applies inclusive limits at %i bytes', (used, expected) => {
		expect(quotaLevel({ ...limits, used })).toBe(expected);
	});

	it('selects the most restrictive outcome at every tie', () => {
		expect(quotaLevel({ ...limits, warning: 20, used: 20 })).toBe('sendBlocked');
		expect(quotaLevel({ ...limits, prohibitSendReceive: 20, used: 20 })).toBe('sendReceiveBlocked');
		expect(quotaLevel({ used: max, warning: max, prohibitSend: max, prohibitSendReceive: max }))
			.toBe('sendReceiveBlocked');
	});

	it('rejects each inversion before classifying usage', () => {
		expect(quotaLevel({ ...limits, warning: 21, used: 0 })).toBe('unordered');
		expect(quotaLevel({ ...limits, prohibitSendReceive: 19, used: max })).toBe('unordered');
	});

	it.each(quotaFields)('validates %s before comparing thresholds', field => {
		for (const value of invalidSizes) {
			expect(quotaLevel({ ...limits, used: 0, [field]: value })).toBe('invalidQuota');
		}
		if (field !== 'used') {
			expect(quotaLevel({ ...limits, used: 0, [field]: 0 })).toBe('invalidQuota');
		}
	});
});

describe('per-recipient tracking', () => {
	it('projects only ordinals and allowlisted statuses, preserving order and repeated outcomes', () => {
		const rows = ['bounced', 'delivered', 'deferred', 'queued', 'delivered'].map(status => ({
			status, email: 'redacted@example.invalid', mxHost: 'hidden', lastSmtpText: 'diagnostic',
			attempts: [{ smtpText: 'trace detail' }], messageId: 'private-id'
		}));
		expect(trackingPreview(rows)).toStrictEqual([
			{ ordinal: 1, status: 'bounced' },
			{ ordinal: 2, status: 'delivered' },
			{ ordinal: 3, status: 'deferred' },
			{ ordinal: 4, status: 'queued' },
			{ ordinal: 5, status: 'delivered' }
		]);
	});

	it('uses the localized unknown label for uncertain delivery', () => {
		const [row] = trackingPreview([{ status: 'uncertain' }]);
		expect(row).toStrictEqual({ ordinal: 1, status: 'unknown' });
		for (const messages of Object.values(copy)) {
			expect(messages[row.status]).toBe(messages.unknown);
		}
	});

	it('never echoes an unrecognized status or fabricates a recipient', () => {
		expect(trackingPreview([])).toStrictEqual([]);
		for (const status of ['delivered to redacted@example.invalid', 'constructor', '__proto__', null, {}]) {
			expect(trackingPreview([{ status }])).toStrictEqual([{ ordinal: 1, status: 'unknown' }]);
		}
	});
});

describe('local copy', () => {
	it('has complete localized labels, validation placeholders and formal address', () => {
		for (const messages of Object.values(copy)) {
			expect(Object.keys(messages).sort()).toEqual(Object.keys(copy.en).sort());
			for (const value of Object.values(messages)) expect(value.trim()).not.toBe('');
			expect(messages.range).toContain('{min}');
			expect(messages.range).toContain('{max}');
		}
		expect(copy.zh.preview).toContain('您');
		expect(copy.de.preview).toContain('Sie');
	});
});

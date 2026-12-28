import { describe, expect, it, vi } from 'vitest';
import { validateMapiIcsReport, type ChangeRange, type MapiIcsReport } from './validator';

function range(first: number, last: number, replica = 1): ChangeRange {
	return { replica, first, last };
}

const report: MapiIcsReport = {
	observation: 'commit',
	floor: [range(1, 4)],
	current: [range(1, 5)],
	conflicts: { concurrentEdit: 0, editVsDelete: 0, staleChangeKey: 0, duplicateMessageId: 0 },
	push: { delivered: 6, pending: 0, failed: 0 }
};

describe('durable MAPI ICS watermarks', () => {
	it('allows equal snapshots but detects a repeated commit across adjacent ranges', () => {
		const same = { ...report, current: [range(1, 2), range(3, 4)] };
		expect(validateMapiIcsReport({ ...same, observation: 'snapshot' })).toMatchObject({
			watermark: 'unchanged', health: 'healthy'
		});
		expect(validateMapiIcsReport(same)).toMatchObject({ watermark: 'replay', health: 'critical' });
	});

	it('recognizes new coverage even when the highest change number does not move', () => {
		const floor = Object.freeze([range(1, 2), range(4, 5)]);
		expect(validateMapiIcsReport({ ...report, floor })).toMatchObject({ watermark: 'advanced' });
		expect(validateMapiIcsReport({ ...report, floor: [] })?.watermark).toBe('advanced');
	});

	it('detects lost changes even when a later range or another replica advances', () => {
		for (const current of [
			[], [range(1, 3)], [range(2, 6)], [range(1, 2), range(4, 9)], [range(1, 6, 2)]
		]) {
			expect(validateMapiIcsReport({ ...report, current })).toMatchObject({
				watermark: 'regressed', health: 'critical'
			});
		}
		const floor = [range(1, 5), range(1, 2, 3)];
		const current = [range(1, 5), range(1, 3, 2), range(1, 2, 3)];
		expect(validateMapiIcsReport({ ...report, floor, current })?.watermark).toBe('advanced');
	});

	it('bounds range work and accepts the full 48-bit counter space', () => {
		const max = 0xffff_ffff_ffff;
		const ranges = Array.from({ length: 512 }, (_, i) => range(1, max, i + 1));
		expect(validateMapiIcsReport({ ...report, current: ranges })?.watermark).toBe('advanced');
		for (const current of [
			[...ranges, range(1, 1, 513)], [range(1, max + 1)], [range(0, 1)], [range(2, 1)],
			[range(1, 2, 0)], [range(1, 2, 2), range(1, 2)], [range(1, 3), range(3, 4)],
			new Array<ChangeRange>(1), null, {}
		]) {
			expect(validateMapiIcsReport({ ...report, current })).toBeNull();
		}
	});
});

describe('OST queue and push notification summary', () => {
	it('totals outstanding reasons without counting successful pushes as conflicts', () => {
		const conflicts = { concurrentEdit: 1, editVsDelete: 2, staleChangeKey: 3, duplicateMessageId: 4 };
		expect(validateMapiIcsReport({ ...report, conflicts })).toMatchObject({
			open: 10, delivery: 'successful', health: 'attention'
		});
		expect(validateMapiIcsReport({
			...report, conflicts: { ...conflicts, concurrentEdit: Number.MAX_SAFE_INTEGER }
		})).toBeNull();
	});

	it('separates inactivity, pending work and failures and preserves critical watermark warnings', () => {
		const idle = { delivered: 0, pending: 0, failed: 0 };
		expect(validateMapiIcsReport({ ...report, push: idle })).toMatchObject({
			health: 'idle', delivery: 'inactive'
		});
		expect(validateMapiIcsReport({ ...report, push: { ...idle, pending: 1 } })).toMatchObject({
			health: 'attention', delivery: 'waiting'
		});
		const push = { delivered: 9, pending: 1, failed: 2 };
		expect(validateMapiIcsReport({ ...report, push })).toMatchObject({
			health: 'attention', delivery: 'failures'
		});
		expect(validateMapiIcsReport({ ...report, push, current: [] })).toMatchObject({
			health: 'critical', delivery: 'failures'
		});
	});

	it('rejects invalid counts without coercion and normalizes negative zero', () => {
		for (const n of [-1, 1.1, NaN, Infinity, 2 ** 53, '1', false, null, undefined]) {
			expect(validateMapiIcsReport({ ...report, push: { ...report.push, pending: n } })).toBeNull();
			expect(validateMapiIcsReport({
				...report, conflicts: { ...report.conflicts, editVsDelete: n }
			})).toBeNull();
		}
		const result = validateMapiIcsReport({ ...report, push: { ...report.push, failed: -0 } });
		expect(result?.push.find(row => row.key === 'failed')?.count).toBe(0);
	});

	it('accepts only own fields and returns no partial result for missing or unreadable data', () => {
		const broken = { ...report, get push(): never { throw new Error('unavailable'); } };
		for (const input of [
			null, undefined, [], {}, Object.create(report) as unknown, broken,
			{ ...report, observation: 'other' }, { ...report, floor: null }, { ...report, conflicts: {} }
		]) {
			expect(validateMapiIcsReport(input)).toBeNull();
		}
	});

	it('reads only permitted fields and returns no replica or item details', () => {
		const details = vi.fn(() => { throw new Error('unexpected field'); });
		const input = Object.defineProperty({ ...report }, 'details', { enumerable: true, get: details });
		const result = validateMapiIcsReport(input);
		expect(result).toMatchObject({ health: 'healthy', open: 0 });
		expect(result).not.toHaveProperty('floor');
		expect(result).not.toHaveProperty('current');
		expect(details).not.toHaveBeenCalled();
	});
});

import { describe, expect, it } from 'vitest';
import { externalAudience, replyIssue, validateDateWindow, validateUtcWindow } from './oofSchedule';

describe('OOF UTC windows', () => {
	const start = '2028-02-29T23:59:59Z';
	const end = '2028-03-01T00:00:00Z';

	it('compares across midnight and preserves nanoseconds', () => {
		expect(validateUtcWindow(start, end).valid).toBe(true);
		expect(validateUtcWindow('2028-02-29T23:59:59.1Z', '2028-02-29T23:59:59.100000001Z').valid).toBe(true);
		expect(validateUtcWindow('2028-02-29T23:59:59.100000001Z', '2028-02-29T23:59:59.1Z').outOfOrder).toBe(true);
	});

	it.each([
		[start, start], [end, start], [start, '2028-02-29T23:59:59.000Z'],
		['2028-02-29T23:59:59.100000000Z', '2028-02-29T23:59:59.1Z']
	])('rejects non-increasing bounds %s to %s', (from, to) => {
		expect(validateUtcWindow(from, to)).toEqual({
			valid: false, invalidStart: false, invalidEnd: false, outOfOrder: true
		});
	});

	it.each([
		null, undefined, 0, '', '2028-02-29', '2028-02-29T23:59Z', '2028-02-29T23:59:59',
		'2028-02-29T23:59:59+00:00', '2028-02-29T23:59:59-08:00', '2028-02-29T23:59:59z',
		'0000-01-01T00:00:00Z', '2100-02-29T00:00:00Z', '2028-04-31T00:00:00Z',
		'2028-02-29T24:00:00Z', '2028-02-29T23:60:00Z', '2028-02-29T23:59:60Z',
		'2028-02-29T23:59:59.1234567890Z', '2028-02-29T23:59:59Z\n'
	])('rejects invalid bound %j on either side', value => {
		expect(validateUtcWindow(value, end)).toEqual({
			valid: false, invalidStart: true, invalidEnd: false, outOfOrder: false
		});
		expect(validateUtcWindow(start, value)).toEqual({
			valid: false, invalidStart: false, invalidEnd: true, outOfOrder: false
		});
	});

	it('keeps calendar dates separate from exchange instants and requires two ordered dates', () => {
		expect(validateDateWindow('2000-02-29', '2000-03-01').valid).toBe(true);
		expect(validateDateWindow(start, end).valid).toBe(false);
		expect(validateDateWindow('2028-02-29', '2028-02-29').valid).toBe(false);
		expect(validateDateWindow('2028-03-01', '2028-02-29').valid).toBe(false);
		expect(validateDateWindow(null, null).valid).toBe(false);
	});
});

describe('OOF templates', () => {
	it.each(['all', 'contacts'])('requires active replies to select %s', value => {
		expect(externalAudience(false, value)).toBe('none');
		expect(externalAudience(true, value)).toBe(value);
	});

	it.each([undefined, null, false, 'none', 'All', ' all', 'everyone', ''])(
		'fails closed for %j', value => expect(externalAudience(true, value)).toBe('none')
	);

	it('requires separate nonblank messages', () => {
		expect(replyIssue(' \t')).toBe('required');
		expect(replyIssue('\u0000')).toBe('required');
		expect(replyIssue('', 'Internal')).toBe('required');
		expect(replyIssue(' Internal\n', 'Internal')).toBe('duplicate');
		expect(replyIssue('First\nSecond', 'First\r\nSecond')).toBe('duplicate');
		expect(replyIssue('Away', 'Internal')).toBeNull();
	});
});

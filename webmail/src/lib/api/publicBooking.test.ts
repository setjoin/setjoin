import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	BookingNotFoundError,
	getBookingPage,
	getBookingSlots,
	BookingSlotGoneError,
	BookingTokenInvalidError,
	cancelBooking,
	confirmBooking,
	submitBooking,
} from './publicBooking';

const submission = {
	start: '2026-03-08T08:00:00Z',
	email: 'booker@example.test',
	name: '',
	answers: {},
	website: '',
};
const writes = [
	{
		action: 'submission', url: '/api/public/booking/sample/book',
		run: () => submitBooking('sample', submission),
		ack: { ok: true, verificationSent: true }, invalid: { ok: true, verificationSent: false },
	},
	{
		action: 'confirmation', url: '/api/public/booking/confirm',
		run: () => confirmBooking('sample-verify'),
		ack: { ok: true }, invalid: { ok: false },
	},
	{
		action: 'cancellation', url: '/api/public/booking/cancel',
		run: () => cancelBooking('sample-cancel'),
		ack: { cancelled: true }, invalid: { cancelled: false },
	},
];

describe('public booking write receipts (#897)', () => {
	beforeEach(() => {
		vi.stubGlobal('fetch', vi.fn());
	});
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it.each(writes)('accepts the documented $action receipt', async ({ run, url, ack, action }) => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json(ack));
		const result = await run();
		expect(result).toEqual(action === 'confirmation' ? { ok: true } : undefined);
		expect(fetch).toHaveBeenCalledOnce();
		expect(fetch).toHaveBeenCalledWith(url, expect.objectContaining({ method: 'POST' }));
	});

	it.each(writes)('rejects a negative $action receipt even on HTTP 200', async ({ run, invalid }) => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json(invalid));
		await expect(run()).rejects.toBeInstanceOf(Error);
		expect(fetch).toHaveBeenCalledOnce();
	});

	it.each(writes)('does not report $action success on a missing, unreadable or unexpected response', async ({ run, ack }) => {
		for (const response of [
			Response.json({}),
			new Response('not JSON', { status: 200 }),
			new Response(null, { status: 204 }),
			Response.json(ack, { status: 202 }),
		]) {
			vi.mocked(fetch).mockResolvedValueOnce(response);
			await expect(run()).rejects.toBeInstanceOf(Error);
		}
		expect(fetch).toHaveBeenCalledTimes(4);
	});

	it('requires both submission flags, including the service acknowledgement', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json({ ok: false, verificationSent: true }));
		await expect(submitBooking('sample', submission)).rejects.toBeInstanceOf(Error);
	});

	it('distinguishes a slot lost during confirmation from an invalid link with the same HTTP status', async () => {
		vi.mocked(fetch)
			.mockResolvedValueOnce(Response.json({ code: 'BZ136' }, { status: 409 }))
			.mockResolvedValueOnce(Response.json({ code: 'BZ137' }, { status: 409 }));
		await expect(confirmBooking('sample-verify')).rejects.toBeInstanceOf(BookingSlotGoneError);
		await expect(confirmBooking('sample-verify')).rejects.toBeInstanceOf(BookingTokenInvalidError);
		expect(fetch).toHaveBeenCalledTimes(2);
	});

	it.each(writes)('never repeats a $action with an uncertain outcome', async ({ run }) => {
		vi.mocked(fetch)
			.mockResolvedValueOnce(Response.json({}, { status: 503 }))
			.mockRejectedValueOnce(new TypeError('connection lost'));
		await expect(run()).rejects.toMatchObject({ status: 503 });
		expect(fetch).toHaveBeenCalledOnce();
		await expect(run()).rejects.toBeInstanceOf(Error);
		expect(fetch).toHaveBeenCalledTimes(2);
	});

	it.each(['', '.', '..'])('refuses a missing or relative slug %j before dispatch', async slug => {
		await expect(getBookingPage(slug)).rejects.toBeInstanceOf(BookingNotFoundError);
		await expect(getBookingSlots(slug, '2026-03-07', '2026-03-14')).rejects.toBeInstanceOf(BookingNotFoundError);
		await expect(submitBooking(slug, submission)).rejects.toBeInstanceOf(BookingNotFoundError);
		expect(fetch).not.toHaveBeenCalled();
	});

	it('distinguishes a private or unavailable page from a valid empty response', async () => {
		vi.mocked(fetch)
			.mockResolvedValueOnce(new Response(null, { status: 404 }))
			.mockResolvedValueOnce(Response.json([]))
			.mockResolvedValueOnce(Response.json([{ start: 'broken', end: submission.start }]));
		await expect(getBookingPage('sample')).rejects.toBeInstanceOf(BookingNotFoundError);
		await expect(getBookingSlots('sample', '2026-03-07', '2026-03-14')).resolves.toEqual([]);
		await expect(getBookingSlots('sample', '2026-03-07', '2026-03-14')).rejects.toBeInstanceOf(Error);
		expect(fetch).toHaveBeenCalledTimes(3);
	});

	it.each([
		['2026-03-08T08:00:00', '2026-03-08T08:30:00'],
		['2026-02-30T08:00:00Z', '2026-02-30T08:30:00Z'],
		['2026-03-08', '2026-03-09']
	])('rejects a slot without a valid instant at %s', async (start, end) => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json([{ start, end }]));
		await expect(getBookingSlots('sample', '2026-03-01', '2026-03-09'))
			.rejects.toThrow('Unexpected public booking response');
	});

	it('compares repeated local times by their offsets and retains the wire values', async () => {
		const slots = [{ start: '2026-11-01T01:45:00-04:00', end: '2026-11-01T01:15:00-05:00' }];
		vi.mocked(fetch).mockResolvedValueOnce(Response.json(slots));
		await expect(getBookingSlots('sample', '2026-11-01', '2026-11-02')).resolves.toEqual(slots);
	});

	it('accepts nullable description data and a confirmed booking without a cancellation action', async () => {
		const metadata = {
			slug: 'sample', title: 'Review', description: null, durationMinutes: 30, timezone: 'UTC',
			questions: [], ownerName: '',
		};
		vi.mocked(fetch)
			.mockResolvedValueOnce(Response.json(metadata))
			.mockResolvedValueOnce(Response.json({ ok: true, cancelToken: ' ' }));
		await expect(getBookingPage('sample')).resolves.toEqual({ ...metadata, description: '' });
		await expect(confirmBooking('sample-verify')).resolves.toEqual({ ok: true });
	});

	it('does not redirect the public client when an operation is refused', async () => {
		const before = location.href;
		vi.mocked(fetch).mockResolvedValueOnce(new Response(null, { status: 401 }));
		await expect(cancelBooking('sample-cancel')).rejects.toMatchObject({ status: 401 });
		expect(location.href).toBe(before);
		expect(fetch).toHaveBeenCalledOnce();
	});
});

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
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
});

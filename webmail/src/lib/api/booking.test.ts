import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BookingFeatureOffError, listBookingPages, upsertBookingPage } from './booking';

const config = {
	slug: 'weekly-review', title: 'Review', timezone: 'Europe/Berlin',
	availability: [{ dow: 1, start: '09:15', end: '11:45' }],
};

describe('owner booking receipts (#897)', () => {
	beforeEach(() => {
		vi.stubGlobal('fetch', vi.fn());
	});
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('preserves a decimal-string receipt and sends only page-local configuration', async () => {
		const id = '9007199254740993';
		vi.mocked(fetch)
			.mockResolvedValueOnce(Response.json({ id }))
			.mockResolvedValueOnce(Response.json({ id }));
		await expect(upsertBookingPage(config)).resolves.toEqual({ id });
		await expect(upsertBookingPage({ ...config, id })).resolves.toEqual({ id });
		expect(fetch).toHaveBeenCalledTimes(2);
		const [url, options] = vi.mocked(fetch).mock.calls[0];
		expect(url).toBe('/api/booking/pages');
		expect(options?.method).toBe('PUT');
		expect(JSON.parse(String(options?.body))).toEqual(config);
	});

	it.each([{}, { id: 1 }, { id: '' }, { id: '0' }, { id: '-1' }, { id: '9' }])(
		'rejects a missing, invalid or mismatched update receipt %j',
		async (receipt) => {
			vi.mocked(fetch).mockResolvedValueOnce(Response.json(receipt));
			await expect(upsertBookingPage({ ...config, id: '7' })).rejects.toBeInstanceOf(Error);
			expect(fetch).toHaveBeenCalledOnce();
		},
	);

	it('does not accept a wrong status, broken body or transport loss as a completed save', async () => {
		vi.mocked(fetch)
			.mockResolvedValueOnce(Response.json({ id: '7' }, { status: 202 }))
			.mockResolvedValueOnce(new Response('not JSON', { status: 200 }))
			.mockResolvedValueOnce(Response.json({}, { status: 503 }))
			.mockRejectedValueOnce(new TypeError('connection lost'));
		await expect(upsertBookingPage(config)).rejects.toBeInstanceOf(Error);
		await expect(upsertBookingPage(config)).rejects.toBeInstanceOf(Error);
		await expect(upsertBookingPage(config)).rejects.toMatchObject({ status: 503 });
		await expect(upsertBookingPage(config)).rejects.toBeInstanceOf(Error);
		expect(fetch).toHaveBeenCalledTimes(4);
	});

	it('distinguishes list feature-off from a refused update', async () => {
		vi.mocked(fetch)
			.mockResolvedValueOnce(new Response(null, { status: 404 }))
			.mockResolvedValueOnce(new Response(null, { status: 404 }))
			.mockResolvedValueOnce(Response.json({ detail: 'Invalid fields' }, { status: 400 }));
		await expect(listBookingPages()).rejects.toBeInstanceOf(BookingFeatureOffError);
		await expect(upsertBookingPage({ ...config, id: '7' })).rejects.toMatchObject({ status: 404 });
		await expect(upsertBookingPage(config)).rejects.toMatchObject({ status: 400 });
	});
});

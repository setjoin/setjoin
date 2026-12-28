import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import FleetRentalSchedule from './FleetRentalSchedule.svelte';
import type { Booking, CompanyScope, ScheduleSnapshot } from './schedule';

const scope: CompanyScope = { tenantId: 't1', companyId: 'c1', identityId: 'i1' };
const service: Booking = {
	assetId: 'van',
	kind: 'maintenance',
	startUtc: '2028-02-29T22:00Z',
	endUtc: '2028-02-29T23:30:00.000Z'
};
const nextRental: Booking = {
	assetId: 'van',
	kind: 'rental',
	startUtc: '2028-03-01T00:30Z',
	endUtc: '2028-03-01T02:00Z'
};
const overnight: Booking = {
	assetId: 'van',
	kind: 'rental',
	startUtc: '2028-02-29T23:30:00Z',
	endUtc: '2028-03-01T00:30:00Z'
};
const snapshot = {
	state: 'available',
	scope,
	assets: [{ id: 'van', name: 'Delivery van' }, { id: 'truck', name: 'Box truck' }],
	bookings: [nextRental, service]
} satisfies ScheduleSnapshot;
const fetchSpy = vi.fn();

beforeEach(() => {
	setLocale('en');
	fetchSpy.mockClear();
	vi.stubGlobal('fetch', fetchSpy);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

function openSchedule() {
	const onPreview = vi.fn<(booking: Booking) => void>();
	const { rerender } = render(FleetRentalSchedule, {
		enabled: true, scope, capability: 'schedule', snapshot, onPreview
	});
	return { onPreview, rerender };
}

async function selectAsset(value: string) {
	await fireEvent.change(screen.getByLabelText('Asset'), { target: { value } });
}

async function setEnd(value: string) {
	await fireEvent.input(screen.getByLabelText('End (UTC)'), { target: { value } });
}

async function fillGap(kind: Booking['kind'], assetId = 'van') {
	await selectAsset(assetId);
	await fireEvent.change(screen.getByLabelText('Booking type'), { target: { value: kind } });
	await fireEvent.input(screen.getByLabelText('Start (UTC)'), { target: { value: '2028-02-29T23:30' } });
	await setEnd('2028-03-01T00:30');
}

async function submit() {
	await fireEvent.click(screen.getByRole('button', { name: 'Add to preview' }));
}

describe('Fleet and rental schedule lifecycle (#1984)', () => {
	it('fits a rental exactly between maintenance and the next rental across UTC midnight', async () => {
		const { onPreview } = openSchedule();
		const start = screen.getByLabelText('Start (UTC)');
		const end = screen.getByLabelText('End (UTC)');
		await fillGap('rental');
		await fireEvent.input(start, { target: { value: '2028-02-29T23:29' } });
		await submit();
		expect(start).toHaveAccessibleDescription(/already booked/);
		expect(end).toHaveValue('2028-03-01T00:30');

		await fireEvent.input(start, { target: { value: '2028-02-29T23:30' } });
		await setEnd('2028-03-01T00:31');
		await submit();
		expect(end).toHaveAccessibleDescription(/already booked/);
		expect(onPreview).not.toHaveBeenCalled();
		expect(screen.getAllByRole('listitem')).toHaveLength(2);

		await setEnd('2028-03-01T00:30');
		await submit();
		expect(onPreview.mock.calls).toStrictEqual([[overnight]]);
		const rows = screen.getAllByRole('listitem');
		expect(rows.map((row) => Array.from(row.querySelectorAll('time'), (time) => time.dateTime)))
			.toEqual([
				[service.startUtc, service.endUtc],
				[overnight.startUtc, overnight.endUtc],
				[nextRental.startUtc, nextRental.endUtc]
			]);
		expect(rows[1]).toHaveTextContent(/Rental\s*\(Preview\)/);
	});

	it('releases only local capacity when clearing previews across vehicles', async () => {
		const { onPreview } = openSchedule();
		await fillGap('rental');
		await submit();
		await fillGap('maintenance');
		await submit();
		expect(screen.getByRole('status')).toHaveTextContent('already booked');
		expect(onPreview.mock.calls).toStrictEqual([[overnight]]);

		await selectAsset('truck');
		await submit();
		const repair: Booking = { ...overnight, kind: 'maintenance' };
		expect(onPreview.mock.calls).toStrictEqual([[overnight], [{ ...repair, assetId: 'truck' }]]);
		expect(screen.getAllByText('(Preview)')).toHaveLength(2);
		await fireEvent.click(screen.getByRole('button', { name: 'Clear preview' }));
		expect(screen.queryByText('(Preview)')).not.toBeInTheDocument();
		expect(screen.getAllByRole('listitem')).toHaveLength(2);

		await fillGap('maintenance');
		await setEnd('2028-03-01T01:00');
		await submit();
		expect(screen.getByRole('status')).toHaveTextContent('already booked');
		expect(onPreview).toHaveBeenCalledTimes(2);
		await setEnd('2028-03-01T00:30');
		await submit();
		expect(onPreview).toHaveBeenCalledTimes(3);
		expect(onPreview).toHaveBeenLastCalledWith(repair);
	});

	it('discards previews and drafts and checks the new bookings on a same-company refresh', async () => {
		const { onPreview, rerender } = openSchedule();
		await fillGap('rental');
		await submit();
		expect(screen.getByText('(Preview)')).toBeInTheDocument();
		await fillGap('maintenance', 'truck');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();

		const repair: Booking = { ...overnight, assetId: 'truck', kind: 'maintenance' };
		await rerender({ snapshot: { ...snapshot, bookings: [repair] } });
		expect(screen.getByRole('listitem')).toHaveTextContent('Box truck');
		expect(screen.getByRole('listitem')).toHaveTextContent('Maintenance');
		expect(screen.queryByText('(Preview)')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Asset')).toHaveValue('');
		expect(screen.getByLabelText('Booking type')).toHaveValue('rental');
		expect(screen.getByLabelText('Start (UTC)')).toHaveValue('');
		expect(screen.getByLabelText('End (UTC)')).toHaveValue('');

		await fillGap('rental', 'truck');
		await submit();
		expect(screen.getByRole('status')).toHaveTextContent('already booked');
		expect(onPreview.mock.calls).toStrictEqual([[overnight]]);
		await selectAsset('van');
		await submit();
		expect(onPreview.mock.calls).toStrictEqual([[overnight], [overnight]]);
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
	});
});

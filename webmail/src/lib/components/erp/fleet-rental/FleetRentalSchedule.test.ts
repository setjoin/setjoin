import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import FleetRentalSchedule from './FleetRentalSchedule.svelte';
import type { Booking, CompanyScope } from './schedule';

const scope: CompanyScope = { tenantId: 't1', companyId: 'c1', identityId: 'i1' };
const maintenance: Booking = {
	assetId: 'van',
	kind: 'maintenance',
	startUtc: '2028-03-01T00:00:00Z',
	endUtc: '2028-03-01T01:00:00Z'
};
const snapshot = {
	state: 'available' as const,
	scope,
	assets: [{ id: 'van', name: 'Delivery van' }, { id: 'lift', name: 'Forklift' }],
	bookings: [maintenance]
};
const props = { enabled: true, scope, snapshot, capability: 'schedule' as const };
const fetchSpy = vi.fn();

beforeEach(() => {
	fetchSpy.mockClear();
	vi.stubGlobal('fetch', fetchSpy);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

async function fill(start = '2028-03-01T01:00', end = '2028-03-01T02:00') {
	await fireEvent.change(screen.getByLabelText('Asset'), { target: { value: 'van' } });
	await fireEvent.input(screen.getByLabelText('Start (UTC)'), { target: { value: start } });
	await fireEvent.input(screen.getByLabelText('End (UTC)'), { target: { value: end } });
}

async function submit() {
	await fireEvent.click(screen.getByRole('button', { name: 'Add to preview' }));
}

function expectReset() {
	expect(screen.getByLabelText('Asset')).toHaveValue('');
	expect(screen.getByLabelText('Booking type')).toHaveValue('rental');
	expect(screen.getByLabelText('Start (UTC)')).toHaveValue('');
	expect(screen.getByLabelText('End (UTC)')).toHaveValue('');
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.queryByText('(Preview)')).not.toBeInTheDocument();
}

describe('FleetRentalSchedule', () => {
	it('stays off by default even with a matching schedule capability', () => {
		const { container } = render(FleetRentalSchedule, { scope, snapshot, capability: 'schedule' });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('region')).not.toBeInTheDocument();
	});

	it('distinguishes an empty fleet from an asset with no bookings', async () => {
		const view = render(FleetRentalSchedule, {
			...props,
			snapshot: { ...snapshot, assets: [], bookings: [] }
		});
		expect(screen.getByRole('status')).toHaveTextContent('No assets are available.');
		expect(screen.queryByRole('button')).not.toBeInTheDocument();
		await view.rerender({ snapshot: { ...snapshot, bookings: [] } });
		expect(screen.getByText('There are no scheduled bookings.')).toBeInTheDocument();
		await fill();
		await submit();
		expect(screen.getByRole('listitem')).toHaveTextContent('Delivery van');
		await view.rerender({ enabled: false });
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true });
		expectReset();
	});

	it('resets when the active company and its snapshot change together', async () => {
		const view = render(FleetRentalSchedule, { ...props });
		await fill();
		await submit();
		await fill();
		const next = { ...scope, companyId: 'c2' };
		await view.rerender({ scope: next, snapshot: { ...snapshot, scope: next } });
		expectReset();
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
	});

	it('announces invalid windows and maintenance conflicts without emitting a booking', async () => {
		const onPreview = vi.fn();
		render(FleetRentalSchedule, { ...props, onPreview });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		await submit();
		expect(status).toHaveTextContent('Please select an available asset.');
		await fill('2028-03-01T01:00', '2028-03-01T00:00');
		await submit();
		expect(status).toHaveTextContent('The end must be later than the start.');
		expect(screen.getByLabelText('End (UTC)')).toHaveAccessibleDescription(
			'The end must be later than the start.'
		);
		await fill('2028-02-29T23:00', '2028-03-01T00:30');
		expect(status).toHaveTextContent('This asset is already booked.');
		await submit();
		expect(onPreview).not.toHaveBeenCalled();
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
	});

	it('captures the UTC booking before reset and blocks conflicts with local previews', async () => {
		const onPreview = vi.fn();
		render(FleetRentalSchedule, { ...props, onPreview });
		await fill();
		await submit();
		expect(onPreview).toHaveBeenCalledWith({
			assetId: 'van',
			kind: 'rental',
			startUtc: '2028-03-01T01:00:00Z',
			endUtc: '2028-03-01T02:00:00Z'
		});
		expect(screen.getByRole('status')).toHaveTextContent('Booking added to the preview.');
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(screen.getByLabelText('Asset')).toHaveValue('');
		await fill();
		await fireEvent.change(screen.getByLabelText('Booking type'), { target: { value: 'maintenance' } });
		await submit();
		expect(screen.getByRole('status')).toHaveTextContent('already booked');
		expect(onPreview).toHaveBeenCalledTimes(1);
		await fireEvent.change(screen.getByLabelText('Asset'), { target: { value: 'lift' } });
		await submit();
		expect(onPreview).toHaveBeenLastCalledWith(expect.objectContaining({
			assetId: 'lift', kind: 'maintenance'
		}));
		expect(screen.getAllByRole('listitem')).toHaveLength(3);
		await fireEvent.click(screen.getByRole('button', { name: 'Clear preview' }));
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getByRole('status')).toHaveTextContent('Preview cleared.');
	});

	it.each(['tenantId', 'companyId', 'identityId'] as const)(
		'discards previews and unsent fields on a %s switch, even with reused asset IDs',
		async (key) => {
			const view = render(FleetRentalSchedule, { ...props });
			await fill();
			await submit();
			await fill();
			await fireEvent.change(screen.getByLabelText('Booking type'), { target: { value: 'maintenance' } });
			const next = { ...scope, [key]: 'other' };
			await view.rerender({ scope: next });
			expect(view.container.textContent).toBe('This schedule is unavailable.');
			expect(view.container.innerHTML).not.toContain('Delivery van');
			expect(view.container.innerHTML).not.toContain(maintenance.startUtc);
			await view.rerender({ snapshot: { ...snapshot, scope: next } });
			expectReset();
			expect(screen.getAllByRole('listitem')).toHaveLength(1);
		}
	);

	it('clears previews and drafts when a conflicting refresh makes the schedule unavailable', async () => {
		const onPreview = vi.fn();
		const view = render(FleetRentalSchedule, { ...props, onPreview });
		await fill();
		await submit();
		expect(screen.getByText('(Preview)')).toBeInTheDocument();
		await fill('2028-03-01T02:00', '2028-03-01T03:00');

		await view.rerender({
			snapshot: { ...snapshot, bookings: [maintenance, { ...maintenance, kind: 'rental' }] }
		});
		expect(view.container.textContent).toBe('This schedule is unavailable.');
		expect(screen.queryByRole('region')).not.toBeInTheDocument();
		await view.rerender({ snapshot });
		expectReset();
		expect(screen.getByRole('listitem')).toHaveTextContent('Maintenance');
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('clears drafts on capability loss and renders only an opaque revocation message', async () => {
		const view = render(FleetRentalSchedule, { ...props });
		await fill();
		await submit();
		await fill();
		await view.rerender({ capability: 'read' });
		expect(screen.getByRole('status')).toHaveTextContent('read-only');
		expect(screen.queryByRole('button')).not.toBeInTheDocument();
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		await view.rerender({ capability: 'schedule' });
		expectReset();
		await fill();
		await view.rerender({ capability: 'revoked' });
		expect(view.container.textContent).toBe('This schedule is unavailable.');
		expect(view.container.innerHTML).not.toContain('van');
		await view.rerender({ capability: 'schedule' });
		expectReset();
		await fill();
		await view.rerender({ snapshot: { state: 'revoked' } });
		expect(screen.getByRole('status')).toHaveTextContent('This schedule is unavailable.');
		expect(screen.queryByRole('region')).not.toBeInTheDocument();
		await view.rerender({ snapshot });
		expectReset();
	});

	it('switches language, feedback and UTC dates without remounting or clearing the draft', async () => {
		render(FleetRentalSchedule, props);
		const region = screen.getByRole('region', { name: 'Fleet maintenance and asset rentals' });
		expect(region).toHaveAttribute('lang', 'en');
		await fill('2028-03-01T00:15');
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('already booked');
		for (const [language, title, message, startLabel] of [
			['zh', '车队维护与资产租赁', '请您选择其他时段或资产', '开始时间（UTC）'],
			['de', 'Fuhrparkwartung und Vermietung', 'Bitte wählen Sie einen anderen Zeitraum', 'Beginn (UTC)']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('region', { name: title })).toBe(region);
			expect(region).toHaveAttribute('lang', language);
			expect(screen.getByRole('heading', { name: title })).toBeInTheDocument();
			expect(status).toHaveTextContent(message);
			expect(screen.getByLabelText(startLabel)).toHaveValue('2028-03-01T00:15');
			const expected = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'medium', hourCycle: 'h23'
			}).format(Date.parse(maintenance.startUtc));
			expect(screen.getByText(expected)).toHaveAttribute('datetime', maintenance.startUtc);
		}
	});
});

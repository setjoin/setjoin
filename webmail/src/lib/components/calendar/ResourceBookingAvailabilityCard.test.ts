import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import ResourceBookingAvailabilityCard, {
	type BookingResource,
	type BookingSlot
} from './ResourceBookingAvailabilityCard.svelte';

const resource: BookingResource = {
	id: 'cedar',
	name: 'Cedar',
	resourceType: 'room',
	bookingPolicy: 'auto-accept',
	capacity: 8,
	workingHours: '09:00–17:00',
	timeZone: 'UTC',
	minimumLeadMinutes: 60
};
const nowMs = Date.parse('2026-12-03T08:00:00Z');
const first: BookingSlot = {
	id: 'first',
	start: '2026-12-03T09:00:00Z',
	end: '2026-12-03T09:30:00Z',
	conflictPercentage: 0
};
const second: BookingSlot = {
	...first,
	id: 'second',
	start: '2026-12-03T10:00:00Z',
	end: '2026-12-03T10:30:00Z'
};

function setup(slots: BookingSlot[] = [first], overrides: Partial<BookingResource> = {}) {
	const onSelect = vi.fn<(slot: BookingSlot) => void>();
	const props = { resource: { ...resource, ...overrides }, slots, nowMs, onSelect };
	return { ...render(ResourceBookingAvailabilityCard, props), onSelect };
}

afterEach(() => setLocale('en'));

describe('ResourceBookingAvailabilityCard', () => {
	it('names the room, policy, capacity, working hours and conflict indicator', () => {
		setup();
		const card = within(screen.getByRole('region', { name: 'Cedar' }));
		expect(card.getByRole('heading')).toHaveTextContent('Cedar');
		expect(card.getByText('Room')).toBeVisible();
		expect(card.getByText('Auto-accept')).toBeVisible();
		expect(card.getByText('Capacity 8')).toBeVisible();
		expect(card.getByText('Working hours 09:00–17:00 (UTC)')).toBeVisible();
		expect(card.getByRole('meter', { name: 'Conflicts 0%' })).toHaveProperty('value', 0);
		expect(card.getByRole('radio', { name: /09:00.*09:30.*Available/ })).toBeEnabled();
	});

	it.each([-1, 1.5, NaN, Infinity, 2_147_483_648, Number.MAX_SAFE_INTEGER + 1, '8'])(
		'withholds malformed capacity %s and blocks selection', async (capacity) => {
			const { onSelect } = setup([first], { capacity: capacity as number });
			expect(screen.getByText('Capacity Unknown')).toBeVisible();
			const radio = screen.getByRole('radio', { name: /Unknown/ });
			expect(radio).toBeDisabled();
			await fireEvent.click(radio);
			expect(onSelect).not.toHaveBeenCalled();
		}
	);

	it('clears a selection on invalid capacity and recovers at both bounds', async () => {
		const { rerender, onSelect } = setup([first], { capacity: 0 });
		expect(screen.getByText('Capacity 0')).toBeVisible();
		await fireEvent.click(screen.getByRole('radio', { name: /Available/ }));
		await rerender({ resource: { ...resource, capacity: -1 } });
		expect(screen.getByRole('radio')).not.toBeChecked();
		await rerender({ resource: { ...resource, capacity: 2_147_483_647 } });
		expect(screen.getByText('Capacity 2147483647')).toBeVisible();
		const radio = screen.getByRole('radio', { name: /Available/ });
		expect(radio).not.toBeChecked();
		await fireEvent.click(radio);
		expect(onSelect).toHaveBeenCalledTimes(2);
	});

	it.each([
		['auto-accept', { tentative: true }, 'Tentative', true],
		['manual', { tentative: true }, 'Approval required', true],
		['auto-accept', { approvalRequired: true }, 'Approval required', true],
		['manual', { conflictPercentage: 12.5 }, 'Conflict', false],
		['decline-conflict', { conflictPercentage: 100 }, 'Declined', false],
		['auto-accept', { declined: true, conflictPercentage: 25 }, 'Declined', false]
	] as const)('resolves %s with %j to %s', async (bookingPolicy, flags, status, selectable) => {
		const slot = { ...first, ...flags };
		const { onSelect } = setup([slot], { bookingPolicy });
		const radio = screen.getByRole('radio');
		expect(screen.getByText(status)).toBeVisible();
		expect(radio).toHaveAccessibleName(expect.stringContaining(status));
		expect(screen.getByRole('meter')).toHaveProperty('value', slot.conflictPercentage);
		if (selectable) expect(radio).toBeEnabled();
		else expect(radio).toBeDisabled();
		await fireEvent.click(radio);
		expect(onSelect).toHaveBeenCalledTimes(selectable ? 1 : 0);
		if (selectable) expect(onSelect).toHaveBeenCalledWith(slot);
	});

	it('warns only below the minimum lead time and keeps the warning advisory', async () => {
		const { rerender, onSelect } = setup([first, second]);
		expect(screen.queryByText(/Short notice/)).toBeNull();
		await rerender({ nowMs: nowMs + 1 });
		const short = screen.getByRole('radio', { name: /Short notice.*60 min/ });
		expect(screen.getByRole('radio', { name: /10:00/ })).not.toHaveAccessibleName(/Short notice/);
		await fireEvent.click(short);
		expect(onSelect).toHaveBeenCalledWith(first);
	});

	it('warns about a past start instead of zero minutes of notice, only after the start', async () => {
		const { rerender, onSelect } = setup([first, second], { minimumLeadMinutes: 0 });
		const start = Date.parse(first.start);
		await rerender({ nowMs: start });
		expect(screen.queryByText(/in the past|Short notice/)).toBeNull();
		await rerender({ nowMs: start + 1 });
		const past = screen.getByRole('radio', { name: /09:00.*in the past/ });
		expect(screen.getByRole('radio', { name: /10:00/ })).not.toHaveAccessibleName(/in the past/);
		expect(screen.queryByText(/Short notice/)).toBeNull();
		await fireEvent.click(past);
		expect(onSelect).toHaveBeenCalledWith(first);
		setLocale('zh');
		await tick();
		expect(past).toHaveAccessibleName(/开始时间已过/);
		setLocale('de');
		await tick();
		expect(past).toHaveAccessibleName(/in der Vergangenheit/);
	});

	it('groups native radios per card and clears a selection that becomes conflicted', async () => {
		const { rerender, onSelect } = setup([first, second]);
		setup([first], { name: 'Projector', id: 'projector', resourceType: 'equipment', capacity: null });
		const room = within(screen.getByRole('region', { name: 'Cedar' }));
		const device = within(screen.getByRole('region', { name: 'Projector' }));
		expect(device.getByText('Equipment')).toBeVisible();
		expect(device.getByText('Capacity Unknown')).toBeVisible();
		const group = within(room.getByRole('group', { name: 'Choose a time' }));
		const [early, late] = group.getAllByRole('radio');
		expect(early).toHaveAttribute('name', late.getAttribute('name'));
		early.focus();
		expect(early).toHaveFocus();
		await fireEvent.click(early);
		await fireEvent.click(late);
		await fireEvent.click(device.getByRole('radio'));
		expect(early).not.toBeChecked();
		expect(late).toBeChecked();
		expect(onSelect).toHaveBeenLastCalledWith(second);
		late.focus();
		await rerender({ slots: [{ ...second, conflictPercentage: 25 }, first] });
		expect(screen.getByRole('region', { name: 'Cedar' })).toHaveFocus();
		expect(group.getByRole('radio', { name: /Conflict.*25%/ })).toBeDisabled();
		expect(group.queryByRole('radio', { checked: true })).toBeNull();
		expect(device.getByRole('radio')).toBeChecked();
		expect(onSelect).toHaveBeenCalledTimes(2);
	});

	it('requires a fresh selection when the same time starts requiring approval', async () => {
		const { rerender, onSelect } = setup();
		await fireEvent.click(screen.getByRole('radio'));
		const updated = { ...first, approvalRequired: true };
		await rerender({ slots: [updated] });
		const radio = screen.getByRole('radio', { name: /Approval required/ });
		expect(radio).not.toBeChecked();
		await fireEvent.click(radio);
		expect(onSelect).toHaveBeenCalledTimes(2);
		expect(onSelect).toHaveBeenLastCalledWith(updated);
	});

	it('withholds slots for an unrecognized resource type', async () => {
		const { onSelect } = setup([first], { resourceType: 'other' as BookingResource['resourceType'] });
		expect(screen.queryByText('Equipment')).toBeNull();
		const radio = screen.getByRole('radio', { name: /Unknown/ });
		expect(radio).toBeDisabled();
		await fireEvent.click(radio);
		expect(onSelect).not.toHaveBeenCalled();
	});

	it('retires a selection when its ID becomes ambiguous and leaves unrelated slots usable', async () => {
		const { rerender, onSelect } = setup();
		await fireEvent.click(screen.getByRole('radio'));
		await rerender({ slots: [first, first, { ...first, declined: true }, second] });
		expect(screen.queryByRole('radio', { checked: true })).toBeNull();
		const ambiguous = screen.getAllByRole('radio', { name: /09:00.*Unknown/ });
		expect(ambiguous).toHaveLength(3);
		for (const radio of ambiguous) {
			expect(radio).toBeDisabled();
			await fireEvent.click(radio);
		}
		expect(onSelect).toHaveBeenCalledOnce();
		await fireEvent.click(screen.getByRole('radio', { name: /10:00.*Available/ }));
		expect(onSelect).toHaveBeenLastCalledWith(second);
	});

	it('requires both resource and slot identities and keeps valid neighbors selectable', async () => {
		const { rerender, onSelect } = setup([
			null, { ...first, id: '' }, { ...first, id: ' ' }, { ...first, id: 7 }, second
		] as unknown as BookingSlot[]);
		const invalid = screen.getAllByRole('radio', { name: /Unknown/ });
		expect(invalid).toHaveLength(3);
		for (const radio of invalid) {
			expect(radio).toBeDisabled();
			await fireEvent.click(radio);
		}
		await fireEvent.click(screen.getByRole('radio', { name: /Available/ }));
		expect(onSelect).toHaveBeenCalledExactlyOnceWith(second);
		await rerender({ resource: { ...resource, id: '' }, slots: [second] });
		expect(screen.queryByRole('radio', { checked: true })).toBeNull();
		expect(screen.getByRole('radio', { name: /Unknown/ })).toBeDisabled();
	});

	it('withholds selection when the booking policy is unrecognized', async () => {
		const { onSelect } = setup([first], { bookingPolicy: 'other' as BookingResource['bookingPolicy'] });
		const radio = screen.getByRole('radio', { name: /Unknown/ });
		expect(radio).toBeDisabled();
		await fireEvent.click(radio);
		expect(onSelect).not.toHaveBeenCalled();
	});

	it('rejects a policy that only matches by coercion and non-boolean booking flags', async () => {
		const { onSelect, rerender } = setup([first], {
			bookingPolicy: ['manual'] as unknown as BookingResource['bookingPolicy']
		});
		expect(screen.getByRole('radio', { name: /Unknown/ })).toBeDisabled();
		expect(screen.queryByText('Delegate approval')).toBeNull();
		for (const flags of [{ declined: 0 }, { approvalRequired: null }, { tentative: 'false' }]) {
			await rerender({ resource, slots: [{ ...first, ...flags } as unknown as BookingSlot] });
			const radio = screen.getByRole('radio', { name: /Unknown/ });
			expect(radio).toBeDisabled();
			await fireEvent.click(radio);
		}
		expect(onSelect).not.toHaveBeenCalled();
	});

	it('updates copy and percentage formatting without remounting the selected slot', async () => {
		setup([first, { ...second, conflictPercentage: 12.5 }], { bookingPolicy: 'manual' });
		expect(screen.getByText('Delegate approval')).toBeVisible();
		const radio = screen.getByRole('radio', { name: /Approval required/ });
		await fireEvent.click(radio);
		setLocale('zh');
		await tick();
		expect(screen.getByText('代理人审批')).toBeVisible();
		expect(screen.getByText('容量 8')).toBeVisible();
		expect(radio).toHaveAccessibleName(/需要审批/);
		setLocale('de');
		await tick();
		expect(screen.getByText('Freigabe durch Vertretung')).toBeVisible();
		expect(screen.getByText(/Arbeitszeiten/)).toBeVisible();
		expect(screen.getByRole('meter', { name: /Konflikte 12,5\s*%/ })).toBeVisible();
		expect(radio).toHaveAccessibleName(/Freigabe erforderlich/);
		expect(radio).toBeChecked();
	});

	it('preserves sub-minute endpoints in the room clock', () => {
		setup([
			{ ...first, start: '2026-12-03T09:00:01Z', end: '2026-12-03T09:00:59Z' },
			{ ...second, start: '2026-12-03T10:00:00.250Z', end: '2026-12-03T10:00:00.750Z' }
		]);
		expect(screen.getByRole('radio', { name: /09:00:01.*09:00:59/ })).toBeEnabled();
		expect(screen.getByRole('radio', { name: /10:00:00\.250.*10:00:00\.750/ })).toBeEnabled();
	});

	it('withholds endpoints that would be truncated in the room clock', async () => {
		const exact = { ...first, id: 'exact', start: '2026-12-03T09:00:00.250000Z' };
		const { onSelect } = setup([
			{ ...first, start: '2026-12-03T09:00:00.250001Z' },
			{ ...second, end: '2026-12-03T10:30:00.0000001Z' },
			exact
		]);
		const invalid = screen.getAllByRole('radio', { name: /Invalid time.*Unknown/ });
		expect(invalid).toHaveLength(2);
		for (const radio of invalid) expect(radio).toBeDisabled();
		await fireEvent.click(screen.getByRole('radio', { name: /09:00:00\.250.*Available/ }));
		expect(onSelect).toHaveBeenCalledExactlyOnceWith(exact);
	});

	it('distinguishes the two local times during a daylight saving fallback', () => {
		setup([
			{ ...first, start: '2027-11-07T05:00:00Z', end: '2027-11-07T05:30:00Z' },
			{ ...second, start: '2027-11-07T06:00:00Z', end: '2027-11-07T06:30:00Z' }
		], { timeZone: 'America/New_York' });
		expect(screen.getByRole('radio', { name: /01:00.*01:30 GMT-4/ })).toBeEnabled();
		expect(screen.getByRole('radio', { name: /01:00.*01:30 GMT-5/ })).toBeEnabled();
	});

	it.each(['', '   ', 'Not/AZone', '+05:30', '-08', 'PST', 'CST'])('blocks selection for an invalid resource zone %j', async (timeZone) => {
		const { onSelect, rerender } = setup([first], { timeZone });
		const radio = screen.getByRole('radio', { name: /Invalid time.*Unknown/ });
		expect(radio).toBeDisabled();
		await fireEvent.click(radio);
		expect(onSelect).not.toHaveBeenCalled();
		await rerender({ resource });
		expect(screen.getByRole('radio', { name: /09:00.*Available/ })).toBeEnabled();
	});

	it('rejects normalized and non-ISO times on either endpoint but keeps a valid leap day', async () => {
		const { onSelect } = setup([
			{ ...first, start: '2027-02-29T09:00:00Z', end: '2027-03-01T09:30:00Z' },
			{ ...second, end: '2026-12-03T24:00:00Z' },
			{ ...first, id: 'text', start: 'Dec 03, 2026 09:00:00Z' },
			{ ...first, id: 'leap', start: '2028-02-29T23:45:00.500-02:00', end: '2028-03-01T02:15:00Z' }
		]);
		const invalid = screen.getAllByRole('radio', { name: /Invalid time.*Unknown/ });
		expect(invalid).toHaveLength(3);
		for (const radio of invalid) {
			expect(radio).toBeDisabled();
			await fireEvent.click(radio);
		}
		expect(onSelect).not.toHaveBeenCalled();
		expect(screen.getByRole('radio', { name: /01:45.*02:15.*Available/ })).toBeEnabled();
	});

	it('requires an explicit ISO offset on each endpoint and converts signed offsets to the room zone', () => {
		setup([
			{ ...first, start: '2026-12-03T09:00:00' },
			{ ...second, end: '2026-12-03T10:30:00' },
			{ ...first, id: 'compact', start: '2026-12-03T09:00:00+0000' },
			{ ...second, id: 'offsets', start: '2026-12-03T15:30:00+05:30', end: '2026-12-03T06:30:00-04:00' }
		]);
		const invalid = screen.getAllByRole('radio', { name: /Invalid time.*Unknown/ });
		expect(invalid).toHaveLength(3);
		for (const radio of invalid) expect(radio).toBeDisabled();
		expect(screen.getByRole('radio', { name: /10:00.*10:30.*Available/ })).toBeEnabled();
	});

	it.each([NaN, Infinity, -1])('fails closed for a lead time or clock of %s', async (value) => {
		const { rerender } = setup([first], { minimumLeadMinutes: value });
		expect(screen.getByRole('radio', { name: /Unknown/ })).toBeDisabled();
		expect(screen.queryByText(/Short notice/)).toBeNull();
		await rerender({ resource, nowMs: value });
		expect(screen.getByRole('radio', { name: /Unknown/ })).toBeDisabled();
		expect(screen.queryByText(/Short notice/)).toBeNull();
		await rerender({ resource: { ...resource, minimumLeadMinutes: 0 }, nowMs: 0 });
		expect(screen.getByRole('radio', { name: /Available/ })).toBeEnabled();
	});

	it('never suggests malformed intervals or missing conflict evidence as free', async () => {
		const { rerender } = setup([{ ...first, end: first.start }, { ...second, conflictPercentage: NaN }]);
		for (const radio of screen.getAllByRole('radio')) expect(radio).toBeDisabled();
		expect(screen.queryByText('Available')).toBeNull();
		await rerender({ slots: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No time slots found.');
		expect(screen.queryByRole('radio')).toBeNull();
	});
});

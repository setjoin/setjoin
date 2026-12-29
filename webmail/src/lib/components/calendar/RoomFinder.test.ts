import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { listResources } from '$lib/stores/calendar';
import RoomFinder from './RoomFinder.svelte';

vi.mock('$lib/stores/calendar', () => ({
	listResources: vi.fn(async () => [
		{ id: 'r1', name: 'Small Room', resourceType: 'room', capacity: 4, bookingPolicy: 'auto-accept' },
		{ id: 'r2', name: 'Large Room', resourceType: 'room', capacity: 12, bookingPolicy: 'decline-conflict' }
	])
}));

describe('RoomFinder', () => {
	beforeEach(() => vi.clearAllMocks());

	it('ignores a prior lookup after reopening and applies the new capacity', async () => {
		const stale = Promise.withResolvers<Awaited<ReturnType<typeof listResources>>>();
		vi.mocked(listResources).mockReturnValueOnce(stale.promise);
		const { rerender } = render(RoomFinder, { open: true, onPick: vi.fn(), onClose: vi.fn() });
		await waitFor(() => expect(listResources).toHaveBeenCalledOnce());
		await rerender({ open: false });
		await rerender({ open: true, requiredCapacity: 8 });
		await screen.findByText('Large Room');
		stale.resolve([]);
		await tick();
		expect(screen.getByText('Large Room')).toBeVisible();
		expect(screen.queryByText('Small Room')).toBeNull();
		expect(listResources).toHaveBeenCalledTimes(2);
	});

	it('reports a failed reload without exposing previous room choices', async () => {
		const { rerender } = render(RoomFinder, { open: true, onPick: vi.fn(), onClose: vi.fn() });
		await screen.findByText('Large Room');
		await rerender({ open: false });
		vi.mocked(listResources).mockRejectedValueOnce(new Error('lookup failed'));
		await rerender({ open: true });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load rooms.');
		expect(screen.queryByText('Large Room')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Select' })).toBeNull();
	});

	it('uses the full numeric minimum and withholds choices for fractional seats', async () => {
		render(RoomFinder, { open: true, onPick: vi.fn(), onClose: vi.fn() });
		await screen.findByText('Small Room');
		const input = screen.getByRole('spinbutton');
		await fireEvent.input(input, { target: { value: '1e1' } });
		expect(screen.queryByText('Small Room')).toBeNull();
		expect(screen.getByText('Large Room')).toBeVisible();
		await fireEvent.input(input, { target: { value: '4.5' } });
		expect(screen.queryByRole('button', { name: 'Select' })).toBeNull();
	});

	it('filters rooms below the required capacity and fires onPick with a resource attendee', async () => {
		const onPick = vi.fn();
		render(RoomFinder, { open: true, requiredCapacity: 8, onPick, onClose: () => {} });

		// Only the capacity-12 room should be selectable; the capacity-4 one is filtered out.
		await waitFor(() => {
			expect(screen.getByText('Large Room')).toBeTruthy();
		});
		expect(screen.queryByText('Small Room')).toBeNull();

		// Click the select button on the Large Room row.
		const pickBtn = screen.getByText('Select').closest('button')!;
		await fireEvent.click(pickBtn);

		expect(onPick).toHaveBeenCalledTimes(1);
		const attendee = onPick.mock.calls[0][0];
		expect(attendee.role).toBe('resource');
		expect(attendee.email).toBeTruthy();
		expect(attendee.name).toBe('Large Room');
	});
});

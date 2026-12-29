import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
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

	it('keeps the typed minimum and pending lookup when the same inputs are republished', async () => {
		const state = fromStore(writable({ open: true, minimum: 4 }));
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof listResources>>>();
		vi.mocked(listResources).mockReturnValueOnce(pending.promise);
		render(RoomFinder, { props: {
			get open() { return state.current.open; },
			get requiredCapacity() { return state.current.minimum; },
			onPick: vi.fn(), onClose: vi.fn()
		} });
		const input = await screen.findByRole('spinbutton');
		await fireEvent.input(input, { target: { value: '8' } });
		state.current = { open: true, minimum: 4 };
		await tick();
		expect(input).toHaveValue(8);
		expect(listResources).toHaveBeenCalledOnce();
		pending.resolve([{ id: 'oak', name: 'Oak', email: 'oak@example.test', resourceType: 'room', capacity: 8, bookingPolicy: 'manual' }]);
		expect(await screen.findByText('Oak')).toBeVisible();
		state.current = { open: true, minimum: 10 };
		await tick();
		expect(input).toHaveValue(10);
		expect(screen.queryByText('Oak')).toBeNull();
		expect(listResources).toHaveBeenCalledOnce();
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

	it('reports a missing resource list as a lookup failure', async () => {
		vi.mocked(listResources).mockResolvedValueOnce(null as unknown as Awaited<ReturnType<typeof listResources>>);
		render(RoomFinder, { open: true, onPick: vi.fn(), onClose: vi.fn() });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load rooms.');
		expect(screen.queryByRole('button', { name: 'Select' })).toBeNull();
	});

	it('never counts equipment units as room seats, even without a minimum', async () => {
		vi.mocked(listResources).mockResolvedValueOnce([
			{ id: 'e1', name: 'Projectors', email: 'av@example.test', resourceType: 'equipment', capacity: 20, bookingPolicy: 'auto-accept' },
			{ id: 'r1', name: 'Oak', email: 'oak@example.test', resourceType: 'room', capacity: 8, bookingPolicy: 'auto-accept' }
		]);
		const onPick = vi.fn();
		render(RoomFinder, { open: true, onPick, onClose: vi.fn() });
		await screen.findByText('Oak');
		expect(screen.queryByText('Projectors')).toBeNull();
		const capacity = screen.getByRole('spinbutton');
		await fireEvent.input(capacity, { target: { value: '9' } });
		expect(screen.queryByRole('button', { name: 'Select' })).toBeNull();
		await fireEvent.input(capacity, { target: { value: '8' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Select' }));
		expect(onPick).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ name: 'Oak', role: 'resource' }));
	});

	it('withholds duplicate resource IDs even when only one copy meets the minimum', async () => {
		const room = { id: 'oak', name: 'Oak', email: 'oak@example.test', resourceType: 'room', capacity: 8, bookingPolicy: 'manual' } as const;
		vi.mocked(listResources).mockResolvedValueOnce([
			room, { ...room, capacity: 4 }, { ...room, id: 'elm', name: 'Elm', email: 'elm@example.test' }
		]);
		const onPick = vi.fn();
		render(RoomFinder, { open: true, requiredCapacity: 8, onPick, onClose: vi.fn() });
		await screen.findByText('Elm');
		expect(screen.queryByText('Oak')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Select' }));
		expect(onPick).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ name: 'Elm' }));
	});

	it('withholds missing IDs and ambiguous attendee addresses before filtering by capacity', async () => {
		const room = { id: 'oak', name: 'Oak', email: '', resourceType: 'room', capacity: 8, bookingPolicy: 'manual' } as const;
		vi.mocked(listResources).mockResolvedValueOnce([
			room, { ...room, id: 'alias', email: 'calendar-oak@resources', capacity: 4 },
			{ ...room, id: '', name: 'Missing' }, { ...room, id: 'elm', name: 'Elm' }
		]);
		const onPick = vi.fn();
		render(RoomFinder, { open: true, requiredCapacity: 8, onPick, onClose: vi.fn() });
		await screen.findByText('Elm');
		await fireEvent.click(screen.getByRole('button', { name: 'Select' }));
		expect(onPick).toHaveBeenCalledExactlyOnceWith({
			email: 'calendar-elm@resources', name: 'Elm', role: 'resource'
		});
	});

	it('withholds an attendee address also claimed by a row without a resource ID', async () => {
		const room = { id: 'oak', name: 'Oak', email: 'oak@example.test', resourceType: 'room', capacity: 8, bookingPolicy: 'manual' } as const;
		vi.mocked(listResources).mockResolvedValueOnce([
			room, { ...room, id: '', email: 'OAK@example.test' },
			{ ...room, id: 'elm', name: 'Elm', email: 'elm@example.test' }
		]);
		const onPick = vi.fn();
		render(RoomFinder, { open: true, onPick, onClose: vi.fn() });
		await screen.findByText('Elm');
		expect(screen.queryByText('Oak')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Select' }));
		expect(onPick).toHaveBeenCalledExactlyOnceWith({ email: 'elm@example.test', name: 'Elm', role: 'resource' });
	});

	it('requires one attendee address and a representable seat count even without a minimum', async () => {
		const room = { id: 'oak', name: 'Oak', email: 'oak@example.test', resourceType: 'room', capacity: 8, bookingPolicy: 'manual' } as const;
		vi.mocked(listResources).mockResolvedValueOnce([
			{ ...room, id: 'list', email: 'elm@example.test,ash@example.test' },
			{ ...room, id: 'uri', email: 'mailto:oak@example.test' },
			{ ...room, id: 'port', email: 'oak@example.test:25' },
			{ ...room, id: 'elm@example.test', email: '' },
			{ ...room, id: 'ash', email: 'ash@example.test', capacity: 2_147_483_648 },
			room
		]);
		const onPick = vi.fn();
		render(RoomFinder, { open: true, onPick, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Select' }));
		expect(onPick).toHaveBeenCalledExactlyOnceWith({ email: room.email, name: room.name, role: 'resource' });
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

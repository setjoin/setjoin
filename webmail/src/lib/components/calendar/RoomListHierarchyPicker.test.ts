import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { describe, expect, it, vi } from 'vitest';
import RoomListHierarchyPicker, { type Room, type RoomBuilding } from './RoomListHierarchyPicker.svelte';

const cedar: Room = {
	id: 'cedar',
	name: 'Cedar',
	capacity: 4,
	equipment: ['AV', 'whiteboard'],
	bookingPolicy: 'auto-accept',
	availability: 'available'
};
const buildings: readonly RoomBuilding[] = [
	{
		id: 'north',
		name: 'North Hall',
		floors: [
			{
				id: '1',
				name: 'Ground',
				rooms: [
					cedar,
					{
						id: 'pine',
						name: 'Pine',
						capacity: 10,
						equipment: ['VC', 'whiteboard'],
						bookingPolicy: 'manual',
						availability: 'busy'
					}
				]
			},
			{
				id: '2',
				name: 'Mezzanine',
				rooms: [{
					id: 'oak',
					name: 'Oak',
					capacity: 8,
					equipment: ['AV', 'VC', 'wheelchair-accessible'],
					bookingPolicy: 'decline-conflict',
					availability: 'unknown'
				}]
			}
		]
	},
	{
		id: 'south',
		name: 'South Hall',
		floors: [
			{ id: '1', name: 'Lobby', rooms: [{ ...cedar, id: 'elm', name: 'Elm', equipment: [] }] },
			{
				id: '2',
				name: 'Terrace',
				rooms: [{ ...cedar, id: 'ash', name: 'Ash', capacity: 12, equipment: ['VC', 'AV'] }]
			}
		]
	}
];

function setup(directory = buildings) {
	const onSelect = vi.fn<(room: Room) => void>();
	const { rerender } = render(RoomListHierarchyPicker, { buildings: directory, onSelect });
	return {
		onSelect,
		rerender,
		building: screen.getByRole('combobox', { name: 'Building' }),
		floor: screen.getByRole('combobox', { name: 'Floor' }),
		search: screen.getByRole('searchbox', { name: 'Search rooms' }),
		capacity: screen.getByRole('spinbutton', { name: 'Minimum capacity' }),
		results: within(screen.getByRole('list', { name: 'Rooms' }))
	};
}

describe('RoomListHierarchyPicker', () => {
	it.each([NaN, Infinity, 4.5, 2_147_483_648])('withholds a room with invalid capacity %s', (capacity) => {
		const { results } = setup([{
			...buildings[0],
			floors: [{ ...buildings[0].floors[0], rooms: [{ ...cedar, capacity }] }]
		}]);
		expect(results.queryByRole('button')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('No rooms match these filters.');
	});

	it('withholds malformed room details without losing valid neighbors', async () => {
		const malformed = [
			{ bookingPolicy: ['manual'] }, { bookingPolicy: 'other' }, { availability: ['available'] },
			{ equipment: null }, { equipment: ['other'] }
		].map((details, index) => ({ ...cedar, id: `invalid-${index}`, ...details })) as unknown as Room[];
		const { results, onSelect } = setup([{
			...buildings[0],
			floors: [{ ...buildings[0].floors[0], rooms: [...malformed, cedar] }]
		}]);
		await fireEvent.click(results.getByRole('button'));
		expect(onSelect).toHaveBeenCalledExactlyOnceWith(cedar);
	});

	it('withholds choices until all room lists can be checked for duplicate IDs', async () => {
		const { results, rerender, onSelect } = setup();
		for (const site of [null, { floors: null }, { floors: [null] }, { floors: [{ rooms: null }] }]) {
			await rerender({ buildings: [buildings[0], site] as unknown as RoomBuilding[] });
			expect(results.queryByRole('button')).toBeNull();
			expect(screen.getByRole('status')).toHaveTextContent('Could not load rooms.');
		}
		await rerender({ buildings });
		await fireEvent.click(results.getByRole('button', { name: /Cedar/ }));
		expect(onSelect).toHaveBeenCalledExactlyOnceWith(cedar);
	});

	it('omits available rooms without a usable resource ID', () => {
		const { results } = setup([{
			...buildings[0],
			floors: [{ ...buildings[0].floors[0], rooms: [{ ...cedar, id: ' ' }, cedar] }]
		}]);
		expect(results.getAllByRole('button')).toHaveLength(1);
		expect(results.getByRole('button')).toHaveAttribute('data-room-id', cedar.id);
	});

	it('retires a room when a conflicting copy appears outside the selected building', async () => {
		const { building, results, rerender } = setup();
		await fireEvent.change(building, { target: { value: 'north' } });
		expect(results.getByRole('button', { name: /Cedar/ })).toBeEnabled();
		await rerender({ buildings: [buildings[0], {
			...buildings[1],
			floors: [{ ...buildings[1].floors[0], rooms: [{ ...cedar, availability: 'busy' }] }]
		}] });
		expect(results.queryByText('Cedar')).toBeNull();
		expect(results.getByText('Pine')).toBeVisible();
		await rerender({ buildings });
		expect(results.getByRole('button', { name: /Cedar/ })).toBeEnabled();
	});

	it('withholds ambiguous locations while keeping floor IDs local to each building', async () => {
		const [north, south] = buildings;
		const [lobby, terrace] = south.floors;
		const { building, floor, results } = setup([
			north, { ...north, floors: [] }, { ...north, id: '', floors: [] },
			{ ...south, floors: [lobby, { ...lobby, rooms: [] }, terrace] }
		]);
		expect(within(building).getAllByRole('option')).toHaveLength(2);
		expect(results.getAllByRole('button')).toHaveLength(1);
		expect(results.getByText('Ash')).toBeVisible();
		await fireEvent.change(building, { target: { value: 'south' } });
		expect(within(floor).getAllByRole('option')).toHaveLength(2);
		expect(within(floor).getByText('Terrace')).toBeInTheDocument();
	});

	it('scopes floors to the current building and resets even a shared floor ID', async () => {
		const { building, floor, results } = setup();
		expect(floor).toBeDisabled();
		expect(results.getAllByRole('listitem')).toHaveLength(5);
		await fireEvent.change(building, { target: { value: 'north' } });
		expect(floor).toBeEnabled();
		expect(within(floor).queryByText('Lobby')).toBeNull();
		await fireEvent.change(floor, { target: { value: '2' } });
		expect(results.getAllByRole('listitem')).toHaveLength(1);
		expect(results.getByRole('button', { name: /Oak/ })).toHaveTextContent('North Hall · Mezzanine');
		await fireEvent.change(building, { target: { value: 'south' } });
		expect(floor).toHaveValue('');
		expect(results.getAllByRole('listitem')).toHaveLength(2);
		expect(results.getByText('Elm')).toBeInTheDocument();
		expect(results.getByText('Ash')).toBeInTheDocument();
	});

	it('combines trimmed search, inclusive minimum capacity and all pressed equipment filters', async () => {
		const { search, capacity, results } = setup();
		await fireEvent.input(search, { target: { value: '  hALL  ' } });
		await fireEvent.input(capacity, { target: { value: '8' } });
		expect(results.getAllByRole('listitem')).toHaveLength(3);
		const chip = (name: string) => screen.getByRole('button', { name });
		await fireEvent.click(chip('VC'));
		await fireEvent.click(chip('AV'));
		expect(chip('AV')).toHaveAttribute('aria-pressed', 'true');
		expect(results.getAllByRole('listitem')).toHaveLength(2);
		await fireEvent.click(chip('Wheelchair accessible'));
		expect(results.getAllByRole('listitem')).toHaveLength(1);
		expect(results.getByText('Oak')).toBeInTheDocument();
		await fireEvent.click(chip('Whiteboard'));
		expect(screen.getByRole('status')).toHaveTextContent('No rooms match these filters.');
		await fireEvent.click(chip('Whiteboard'));
		expect(chip('Whiteboard')).toHaveAttribute('aria-pressed', 'false');
		await fireEvent.input(search, { target: { value: 'Ash' } });
		expect(results.queryByRole('button')).toBeNull();
		await fireEvent.click(chip('Clear filters'));
		expect(search).toHaveFocus();
		expect(search).toHaveValue('');
		expect(capacity).toHaveValue(1);
		expect(results.getAllByRole('listitem')).toHaveLength(5);
		expect(screen.getByRole('status')).toHaveTextContent('Rooms (5)');
	});

	it.each(['0', '-1', '1.5', ''])('rejects capacity "%s" and recovers at one seat', async (value) => {
		const { capacity, results } = setup();
		await fireEvent.input(capacity, { target: { value } });
		expect(capacity).toHaveAttribute('aria-invalid', 'true');
		expect(capacity).toHaveAccessibleDescription('Enter a whole number of at least 1.');
		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(results.queryByRole('button')).toBeNull();
		await fireEvent.input(capacity, { target: { value: '1' } });
		expect(capacity).toBeValid();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(results.getByText('Cedar')).toBeInTheDocument();
	});

	it('shows policies and text availability and returns only an available room', async () => {
		const { results, onSelect } = setup();
		const available = results.getByRole('button', { name: /Cedar/ });
		const busy = results.getByRole('button', { name: /Pine/ });
		const unknown = results.getByRole('button', { name: /Oak/ });
		expect(available).toHaveAccessibleName(/Available.*Capacity 4.*Auto-accept/);
		expect(busy).toHaveAccessibleName(/Busy.*Manual approval/);
		expect(unknown).toHaveAccessibleName(/Unknown.*Decline on conflict/);
		expect(busy).toBeDisabled();
		expect(unknown).toBeDisabled();
		await fireEvent.click(busy);
		await fireEvent.click(unknown);
		expect(onSelect).not.toHaveBeenCalled();
		await fireEvent.click(available);
		expect(onSelect).toHaveBeenCalledExactlyOnceWith(cedar);
	});

	it('navigates enabled rooms, then returns to search and clears it on successive Escapes', async () => {
		const { search, results, onSelect } = setup();
		const first = results.getByRole('button', { name: /Cedar/ });
		const middle = results.getByRole('button', { name: /Elm/ });
		const last = results.getByRole('button', { name: /Ash/ });
		search.focus();
		await fireEvent.keyDown(search, { key: 'ArrowDown' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		expect(middle).toHaveFocus();
		await fireEvent.keyDown(middle, { key: 'End' });
		expect(last).toHaveFocus();
		await fireEvent.keyDown(last, { key: 'Home' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'ArrowUp' });
		expect(last).toHaveFocus();
		await fireEvent.keyDown(last, { key: 'Escape' });
		expect(search).toHaveFocus();
		await fireEvent.input(search, { target: { value: '  eLm ' } });
		expect(results.getAllByRole('button')).toHaveLength(1);
		await fireEvent.keyDown(search, { key: 'ArrowUp' });
		expect(middle).toHaveFocus();
		await fireEvent.keyDown(middle, { key: 'Escape' });
		expect(search).toHaveValue('  eLm ');
		await fireEvent.keyDown(search, { key: 'Escape' });
		expect(search).toHaveValue('');
		expect(onSelect).not.toHaveBeenCalled();
	});

	it('returns focus to search when the focused room becomes busy', async () => {
		const { search, results, rerender, onSelect } = setup();
		const button = results.getByRole('button', { name: /Cedar/ });
		button.focus();
		await rerender({
			buildings: [{
				...buildings[0],
				floors: [{ ...buildings[0].floors[0], rooms: [{ ...cedar, availability: 'busy' }] }]
			}]
		});
		expect(button).toBeDisabled();
		expect(search).toHaveFocus();
		await fireEvent.click(button);
		expect(onSelect).not.toHaveBeenCalled();
	});

	it('clears stale location filters when the directory changes and distinguishes an empty directory', async () => {
		const { building, floor, rerender, search, results } = setup();
		await fireEvent.change(building, { target: { value: 'north' } });
		await fireEvent.change(floor, { target: { value: '1' } });
		await rerender({ buildings: buildings.slice(1) });
		expect(building).toHaveValue('');
		expect(floor).toBeDisabled();
		expect(results.getAllByRole('button')).toHaveLength(2);
		await rerender({ buildings: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No rooms listed.');
		search.focus();
		await fireEvent.keyDown(search, { key: 'ArrowDown' });
		expect(search).toHaveFocus();
	});
});

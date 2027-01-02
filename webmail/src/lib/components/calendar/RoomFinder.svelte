<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { Dialog, Button, Input, Spinner, EmptyState } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { listResources } from '$lib/stores/calendar';
	import type { CalendarResource, EventAttendee } from '$lib/types/jmap';
	import { MAX_QUANTITY, validId } from './room-booking/roomBooking';

	let {
		open = false,
		requiredCapacity = 0,
		onPick,
		onClose
	}: {
		open?: boolean;
		requiredCapacity?: number;
		onPick: (attendee: EventAttendee) => void;
		onClose: () => void;
	} = $props();

	let rooms = $state<CalendarResource[]>([]);
	let loading = $state(false);
	let failed = $state(false);
	let capacityFilter = $state(0);

	let prevKey: number | undefined;
	let lookup: symbol | undefined;
	onDestroy(() => { lookup = undefined; });
	$effect(() => {
		const key = open ? requiredCapacity : undefined;
		if (Object.is(key, prevKey)) return;
		prevKey = key;
		if (key === undefined) {
			lookup = undefined;
			rooms = [];
			return;
		}
		capacityFilter = key;
		if (lookup) return;
		const current = Symbol();
		lookup = current;
		loading = true;
		failed = false;
		listResources()
			.then((result) => {
				if (lookup !== current) return;
				if (Array.isArray(result)) rooms = result;
				else failed = true;
			})
			.catch(() => { if (lookup === current) failed = true; })
			.finally(() => { if (lookup === current) loading = false; });
	});

	function address(room: CalendarResource) {
		return room.email == null || room.email === '' ? `calendar-${room.id}@resources` : room.email;
	}

	const uniqueRooms = $derived.by(() => {
		const ids = new SvelteMap<string, number>();
		const addresses = new SvelteMap<string, number>();
		for (const room of rooms) {
			const hasId = validId(room?.id);
			if (hasId) ids.set(room.id, (ids.get(room.id) ?? 0) + 1);
			const email = hasId ? address(room) : room?.email ?? '';
			if (validId(email)) addresses.set(email.toLowerCase(), (addresses.get(email.toLowerCase()) ?? 0) + 1);
		}
		return rooms.filter(room => room?.resourceType === 'room' && ids.get(room.id) === 1 &&
			validId(address(room)) && /^[^\s@,;:<>]+@[^\s@,;:<>]+$/.test(address(room)) &&
			addresses.get(address(room).toLowerCase()) === 1);
	});
	const visibleRooms = $derived(
		Number.isSafeInteger(capacityFilter) && capacityFilter >= 0
			? uniqueRooms.filter((r) => r.capacity == null ? !capacityFilter :
				Number.isSafeInteger(r.capacity) && r.capacity >= capacityFilter && r.capacity <= MAX_QUANTITY)
			: []
	);

	function pick(room: CalendarResource) {
		onPick({
			email: address(room),
			name: room.name,
			role: 'resource'
		});
		onClose();
	}
</script>

<Dialog {open} title={t('calendar.rooms.title')} onClose={onClose}>
	<div class="room-finder">
		<Input
			label={t('calendar.rooms.capacity')}
			type="number"
			min={0}
			value={Number.isNaN(capacityFilter) ? '' : String(capacityFilter)}
			oninput={(e: Event) => (capacityFilter = (e.currentTarget as HTMLInputElement).valueAsNumber)}
		/>
		{#if loading}
			<div class="rf-loading"><Spinner size={16} label={t('calendar.rooms.title')} /></div>
		{:else if failed}
			<p role="alert">{{ en: 'Could not load rooms.', zh: '无法加载会议室。', de: 'Räume konnten nicht geladen werden.' }[$locale]}</p>
		{:else if visibleRooms.length === 0}
			<EmptyState title={t('calendar.rooms.none')} />
		{:else}
			<ul class="rf-list">
				{#each visibleRooms as room (room.id)}
					<li class="rf-row">
						<div class="rf-meta">
							<span class="rf-name">{room.name}</span>
							{#if room.capacity != null}
								<span class="rf-cap">{t('calendar.rooms.capacity_label')}: {room.capacity}</span>
							{/if}
						</div>
						<Button variant="secondary" size="sm" onclick={() => pick(room)}>
							{t('calendar.rooms.pick')}
						</Button>
					</li>
				{/each}
			</ul>
		{/if}
	</div>

	{#snippet footer()}
		<Button variant="secondary" size="md" onclick={onClose}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<style>
	.room-finder {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		min-width: 0;
	}
	.rf-loading {
		display: flex;
		justify-content: center;
		padding: var(--space-4);
	}
	.rf-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.rf-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.rf-meta {
		display: flex;
		flex-direction: column;
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.rf-name {
		font-weight: var(--font-weight-medium);
		color: var(--text-primary);
	}
	.rf-cap {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
</style>

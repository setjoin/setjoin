<svelte:options runes={true} />

<script lang="ts">
	import { Dialog, Button, Input, Spinner, EmptyState } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { listResources } from '$lib/stores/calendar';
	import type { CalendarResource, EventAttendee } from '$lib/types/jmap';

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

	$effect(() => {
		if (open) capacityFilter = requiredCapacity;
	});

	$effect(() => {
		rooms = [];
		if (!open) return;
		let active = true;
		loading = true;
		failed = false;
		listResources()
			.then((result) => { if (active) rooms = result; })
			.catch(() => { if (active) failed = true; })
			.finally(() => { if (active) loading = false; });
		return () => { active = false; };
	});

	const visibleRooms = $derived(
		Number.isSafeInteger(capacityFilter) && capacityFilter >= 0
			? rooms.filter((r) => !capacityFilter || (Number.isSafeInteger(r.capacity) && (r.capacity ?? 0) >= capacityFilter))
			: []
	);

	function pick(room: CalendarResource) {
		onPick({
			email: room.email || `calendar-${room.id}@resources`,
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

<svelte:options runes={true} />

<script module lang="ts">
	import type { CalendarResource } from '$lib/types/jmap';

	const features = ['AV', 'whiteboard', 'wheelchair-accessible', 'VC'] as const;
	type Equipment = (typeof features)[number];

	export interface Room extends Pick<CalendarResource, 'id' | 'name' | 'bookingPolicy'> {
		email?: string;
		capacity: number;
		equipment: readonly Equipment[];
		availability: 'available' | 'busy' | 'unknown';
	}

	// Resource IDs identify rooms across buildings. Floor IDs are local to a building.
	export interface RoomBuilding {
		id: string;
		name: string;
		floors: readonly { id: string; name: string; rooms: readonly Room[] }[];
	}
</script>

<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import { locale, t } from '$lib/i18n';
	import { normalize } from '$lib/validation';
	import { MAX_QUANTITY, validId } from './room-booking/roomBooking';

	let { buildings: directory, onSelect }: {
		buildings: readonly RoomBuilding[];
		onSelect: (room: Room) => void;
	} = $props();

	const uid = $props.id();
	let buildingId = $state('');
	let floorId = $state('');
	let query = $state('');
	let capacity = $state<number | undefined>(1);
	let required = $state<Equipment[]>([]);
	let search: HTMLInputElement;
	let results: HTMLUListElement;

	// Picker-specific labels that have no shared catalog key yet.
	function label(en: string, zh: string, de: string) {
		return { en, zh, de }[$locale];
	}

	const equipment = $derived({
		AV: 'AV',
		whiteboard: label('Whiteboard', '白板', 'Whiteboard'),
		'wheelchair-accessible': label('Wheelchair accessible', '轮椅无障碍', 'Rollstuhlgerecht'),
		VC: 'VC'
	});
	const policy = $derived({
		'auto-accept': label('Auto-accept', '自动接受', 'Automatisch annehmen'),
		manual: label('Manual approval', '人工审批', 'Manuelle Genehmigung'),
		'decline-conflict': label('Decline on conflict', '冲突时拒绝', 'Bei Konflikt ablehnen')
	});
	const availability = $derived({
		available: label('Available', '可用', 'Verfügbar'),
		busy: t('calendar.roster.status_busy'),
		unknown: t('calendar.roster.status_unknown')
	});

	function uniqueLocations<T extends { id: string }>(items: readonly T[]): T[] {
		const counts = new SvelteMap<string, number>();
		for (const item of items) {
			if (validId(item.id)) counts.set(item.id, (counts.get(item.id) ?? 0) + 1);
		}
		return items.filter(item => counts.get(item.id) === 1);
	}

	const buildings = $derived.by((): readonly RoomBuilding[] | null => {
		if (!Array.isArray(directory)) return null;
		for (const site of directory) {
			if (!Array.isArray(site?.floors)) return null;
			for (const floor of site.floors) {
				if (!Array.isArray(floor?.rooms)) return null;
			}
		}
		return directory;
	});
	const sites = $derived(uniqueLocations(buildings ?? []).map(site => ({
		...site, floors: uniqueLocations(site.floors)
	})));
	const building = $derived(sites.find((item) => item.id === buildingId));
	const floors = $derived(building?.floors ?? []);
	const invalid = $derived(!Number.isSafeInteger(capacity) || (capacity ?? 0) < 1);
	const term = $derived(normalize(query).toLowerCase());
	const roomCounts = $derived.by(() => {
		const counts = new SvelteMap<string, number>();
		for (const site of buildings ?? []) {
			for (const floor of site.floors) {
				for (const room of floor.rooms) {
					if (validId(room?.id)) counts.set(room.id, (counts.get(room.id) ?? 0) + 1);
				}
			}
		}
		return counts;
	});
	const rooms = $derived.by(() => {
		if (invalid || capacity === undefined) return [];
		const matches: { room: Room; location: string }[] = [];
		for (const site of sites) {
			if (buildingId && site.id !== buildingId) continue;
			for (const floor of site.floors) {
				if (floorId && floor.id !== floorId) continue;
				const location = `${site.name} · ${floor.name}`;
				for (const room of floor.rooms) {
					if (roomCounts.get(room?.id) !== 1) continue;
					if (!Number.isSafeInteger(room.capacity) || room.capacity < capacity || room.capacity > MAX_QUANTITY) continue;
					if (typeof room.bookingPolicy !== 'string' || !Object.hasOwn(policy, room.bookingPolicy) ||
						typeof room.availability !== 'string' || !Object.hasOwn(availability, room.availability) ||
						!Array.isArray(room.equipment) || !room.equipment.every(feature => features.includes(feature))) continue;
					if (!required.every((feature) => room.equipment.includes(feature))) continue;
					if (term && !normalize(`${room.name} ${location}`).toLowerCase().includes(term)) continue;
					matches.push({ room, location });
				}
			}
		}
		return matches;
	});

	// A refreshed directory can remove the active building or floor.
	let prevKey: readonly RoomBuilding[] | undefined;
	$effect(() => {
		if (prevKey === sites) return;
		prevKey = sites;
		if (buildingId && !building) buildingId = '';
		if (floorId && !floors.some((floor) => floor.id === floorId)) floorId = '';
	});

	// Move focus before the browser drops it from a removed or newly disabled row.
	$effect.pre(() => {
		const visible = rooms;
		const focused = document.activeElement;
		if (!(focused instanceof HTMLButtonElement) || !results?.contains(focused)) return;
		if (!visible.some(({ room }) => room.id === focused.dataset.roomId && room.availability === 'available')) {
			search.focus();
		}
	});

	function reset() {
		buildingId = '';
		floorId = '';
		query = '';
		capacity = 1;
		required = [];
		search.focus();
	}

	function navigate(event: KeyboardEvent) {
		if (event.isComposing || event.altKey || event.metaKey || event.ctrlKey) return;
		const { key, currentTarget } = event;
		if (key === 'Escape') {
			if (currentTarget === search && !query) return;
			event.preventDefault();
			event.stopPropagation();
			if (currentTarget === search) query = '';
			else search.focus();
			return;
		}
		if (currentTarget === search && key !== 'ArrowDown' && key !== 'ArrowUp') return;
		if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(key)) return;
		const buttons = Array.from(results.querySelectorAll<HTMLButtonElement>('button:enabled'));
		if (!buttons.length) return;
		event.preventDefault();
		const index = buttons.findIndex((button) => button === currentTarget);
		const last = buttons.length - 1;
		if (key === 'Home') buttons[0].focus();
		else if (key === 'End') buttons[last].focus();
		else if (key === 'ArrowDown') buttons[index === last ? 0 : index + 1].focus();
		else buttons[index <= 0 ? last : index - 1].focus();
	}
</script>

<section aria-label={t('calendar.rooms.title')}>
	<div class="bar">
		<h2>{t('calendar.rooms.title')}</h2>
		<button type="button" class="btn-ghost" onclick={reset}>
			{label('Clear filters', '清除筛选', 'Filter löschen')}
		</button>
	</div>
	<div class="filters">
		<label class="sj-filter-field" for="{uid}-building">
			{label('Building', '楼宇', 'Gebäude')}
			<select class="input" id="{uid}-building" bind:value={buildingId} onchange={() => (floorId = '')}>
				<option value="">{label('All buildings', '所有楼宇', 'Alle Gebäude')}</option>
				{#each sites as site (site.id)}
					<option value={site.id}>{site.name}</option>
				{/each}
			</select>
		</label>
		<label class="sj-filter-field" for="{uid}-floor">
			{label('Floor', '楼层', 'Etage')}
			<select class="input" id="{uid}-floor" bind:value={floorId} disabled={!floors.length}>
				<option value="">{label('All floors', '所有楼层', 'Alle Etagen')}</option>
				{#each floors as floor (floor.id)}
					<option value={floor.id}>{floor.name}</option>
				{/each}
			</select>
		</label>
		<label class="sj-filter-field" for="{uid}-search">
			{label('Search rooms', '搜索会议室', 'Räume suchen')}
			<input class="input" id="{uid}-search" type="search" bind:this={search} bind:value={query}
				aria-controls="{uid}-results" onkeydown={navigate} />
		</label>
		<label class="sj-filter-field" for="{uid}-capacity">
			{t('calendar.rooms.capacity')}
			<input class="input" id="{uid}-capacity" type="number" min="1" step="1" required
				bind:value={capacity} aria-invalid={invalid} aria-describedby={invalid ? uid + '-error' : undefined} />
		</label>
	</div>
	{#if invalid}
		<p role="alert" id="{uid}-error">
			{label('Enter a whole number of at least 1.', '请输入至少为 1 的整数。', 'Eine ganze Zahl ab 1 eingeben.')}
		</p>
	{/if}
	<fieldset>
		<legend>{label('Equipment', '设备', 'Ausstattung')}</legend>
		<div class="line">
			{#each features as feature (feature)}
				{@const active = required.includes(feature)}
				<button type="button" class="chip" aria-pressed={active}
					onclick={() => (required = active ? required.filter((item) => item !== feature) : [...required, feature])}>
					{#if active}
						<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
							stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
							<path d="m5 12 4 4L19 6" />
						</svg>
					{/if}
					{equipment[feature]}
				</button>
			{/each}
		</div>
	</fieldset>
	<p role="status" aria-live="polite" aria-atomic="true">
		{#if !invalid}
			{#if !buildings}
				{label('Could not load rooms.', '无法加载会议室。', 'Räume konnten nicht geladen werden.')}
			{:else if rooms.length}
				{label('Rooms', '会议室', 'Räume')} ({rooms.length})
			{:else if !buildings.some((site) => site.floors.some((floor) => floor.rooms.length))}
				{label('No rooms listed.', '暂无会议室。', 'Keine Räume eingetragen.')}
			{:else}
				{label('No rooms match these filters.', '没有符合筛选条件的会议室。', 'Keine passenden Räume.')}
			{/if}
		{/if}
	</p>
	<ul id="{uid}-results" bind:this={results} aria-label={label('Rooms', '会议室', 'Räume')}>
		{#each rooms as { room, location } (room.id)}
			{@const selectable = room.availability === 'available'}
			<li>
				<button class="room" type="button" data-room-id={room.id} disabled={!selectable}
					onkeydown={navigate} onclick={selectable ? () => onSelect(room) : undefined}>
					<span class="bar">
						<strong>{room.name}</strong>
						<span class="availability" data-status={room.availability}>{availability[room.availability]}</span>
					</span>
					<span>{location} · {t('calendar.rooms.capacity_label')} {room.capacity}</span>
					<span class="line">
						<span class="policy">{policy[room.bookingPolicy]}</span>
						{room.equipment.map((feature) => equipment[feature]).join(' · ')}
						{#if selectable}
							<span class="select">{t('calendar.rooms.pick')}</span>
						{/if}
					</span>
				</button>
			</li>
		{/each}
	</ul>
</section>

<style>
	section, .filters, ul, .room {
		display: grid;
		min-width: 0;
		gap: var(--space-3);
	}
	section, p, button {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		overflow-wrap: anywhere;
	}
	.filters {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr));
	}
	.bar, .line, .availability {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.bar { justify-content: space-between; }
	fieldset {
		min-width: 0;
		border: 0;
	}
	legend { margin-bottom: var(--space-1); }
	[role='alert'] { color: var(--danger-fg); }
	.chip, .room {
		cursor: pointer;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		font: inherit;
	}
	.chip {
		height: auto;
		min-height: var(--control-height);
		border-radius: var(--radius-full);
	}
	ul {
		list-style: none;
		gap: var(--space-2);
	}
	.room {
		width: 100%;
		text-align: start;
		gap: var(--space-1);
		padding: var(--space-3);
		border-radius: var(--radius-md);
	}
	strong {
		font-size: var(--text-md);
		color: var(--text-primary);
	}
	.policy {
		padding: var(--space-0-5) var(--space-2);
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
	}
	.select {
		margin-inline-start: auto;
		color: var(--text-accent);
		font-weight: var(--weight-medium);
	}
	.availability::before {
		content: '';
		width: var(--tag-dot-size);
		height: var(--tag-dot-size);
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	[data-status='available'] { color: var(--success-fg); }
	[data-status='busy'] { color: var(--warning-fg); }
	:disabled { cursor: not-allowed; }
	button:enabled:hover { background: var(--surface-hover); }
	button:enabled:active { background: var(--accent-subtle-active); }
	.chip[aria-pressed='true'] {
		background: var(--surface-selected);
		border-color: var(--border-accent);
		color: var(--accent-fg-on-subtle);
	}
	button:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (max-width: 767px), (pointer: coarse) {
		button, .input {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.chip[aria-pressed='true'] {
			background: Highlight;
			color: HighlightText;
		}
		button:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>

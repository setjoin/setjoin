<svelte:options runes={true} />

<script module lang="ts">
	import type { TimelineDay, TimelineItem } from '$lib/drive/photoScanTimeline';

	/** Current, preview-authorized versions only. Use a unique, version-scoped id. */
	export interface PhotoTimelineItem {
		readonly id: string | number;
		readonly name: string;
		readonly kind: 'photo' | 'scan';
		/** Recorded YYYY-MM-DD, which can differ from the day of the UTC instant. */
		readonly day: TimelineDay['day'];
		readonly instant: TimelineItem['instant'];
		readonly source?: TimelineItem['source'];
		readonly thumbnailUrl?: string | null;
	}

	type ItemId = PhotoTimelineItem['id'];
	const filters = ['all', 'photo', 'scan'] as const;
	const labels = {
		en: {
			title: 'Photos and scans', all: 'All', photo: 'Photos', scan: 'Scans',
			photoBadge: 'Photo', scanBadge: 'Scan', upload: 'Uploaded', preview: 'Preview',
			newest: 'Newest first', oldest: 'Oldest first', select: 'Select', cancel: 'Cancel',
			selected: 'selected', loading: 'Loading photos and scans', empty: 'No photos or scans yet',
			noPhoto: 'No photos', noScan: 'No scans', showAll: 'Show all',
			keys: 'Use the arrow keys to move between items. Press Escape to cancel selection.',
		},
		zh: {
			title: '照片和扫描件', all: '全部', photo: '照片', scan: '扫描件',
			photoBadge: '照片', scanBadge: '扫描件', upload: '已上传', preview: '预览',
			newest: '最新在前', oldest: '最早在前', select: '选择', cancel: '取消',
			selected: '项已选', loading: '正在加载照片和扫描件', empty: '暂无照片或扫描件',
			noPhoto: '暂无照片', noScan: '暂无扫描件', showAll: '显示全部',
			keys: '使用方向键切换项目。按 Escape 取消选择。',
		},
		de: {
			title: 'Fotos und Scans', all: 'Alle', photo: 'Fotos', scan: 'Scans',
			photoBadge: 'Foto', scanBadge: 'Scan', upload: 'Hochgeladen', preview: 'Vorschau',
			newest: 'Neueste zuerst', oldest: 'Älteste zuerst', select: 'Auswählen', cancel: 'Abbrechen',
			selected: 'ausgewählt', loading: 'Fotos und Scans werden geladen', empty: 'Noch keine Fotos oder Scans',
			noPhoto: 'Keine Fotos', noScan: 'Keine Scans', showAll: 'Alle anzeigen',
			keys: 'Mit den Pfeiltasten navigieren. Escape bricht die Auswahl ab.',
		},
	};
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { SvelteSet, SvelteURL } from 'svelte/reactivity';
	import { Button, ListSkeleton } from '$lib/components/ui';
	import { formatDate, locale } from '$lib/i18n';

	let {
		items,
		loading = false,
		onPreview,
		onSelectionChange,
	}: {
		items: readonly PhotoTimelineItem[];
		loading?: boolean;
		onPreview: (item: PhotoTimelineItem) => void;
		onSelectionChange?: (ids: readonly ItemId[]) => void;
	} = $props();

	const uid = $props.id();
	const copy = $derived(labels[$locale]);
	let filter = $state<(typeof filters)[number]>('all');
	let newest = $state(true);
	let selecting = $state(false);
	let selected = $state<ItemId[]>([]);
	let focusedId = $state<ItemId>();
	let timeline: HTMLElement;
	let modeButton = $state<HTMLButtonElement>();

	const visible = $derived.by(() => {
		if (loading) return [];
		const direction = newest ? -1 : 1;
		return items.filter((item) => filter === 'all' || item.kind === filter)
			.sort((a, b) => direction * (a.day.localeCompare(b.day) || Date.parse(a.instant) - Date.parse(b.instant)));
	});
	const days = $derived.by(() => {
		// formatDate reads the current locale once. Refresh headings on a live switch.
		$locale;
		return Array.from(Map.groupBy(visible, (item) => item.day), ([day, entries]) => ({
			day, entries, heading: formatDate(day, 'long'),
		}));
	});
	const visibleIds = $derived(new SvelteSet(visible.map((item) => item.id)));
	const tabId = $derived(focusedId !== undefined && visibleIds.has(focusedId) ? focusedId : visible[0]?.id);

	function setSelection(ids: ItemId[]) {
		selected = ids;
		onSelectionChange?.([...ids]);
	}

	// Never keep selections from a previous snapshot or a hidden filter.
	$effect(() => {
		if (!selecting) return;
		const remaining = selected.filter((id) => visibleIds.has(id));
		if (remaining.length !== selected.length) setSelection(remaining);
		if (!visible.length) selecting = false;
	});

	function thumbnail(value: PhotoTimelineItem['thumbnailUrl']) {
		if (!value || !/^(?:\/(?!\/)|https?:\/\/)/i.test(value) || /[\\\s]/.test(value)) return null;
		try {
			const url = new SvelteURL(value, location.origin);
			if (url.origin !== location.origin || url.username || url.password) return null;
			return url.href;
		} catch {
			return null;
		}
	}

	async function toggleMode() {
		selecting = !selecting;
		if (!selecting && selected.length) setSelection([]);
		await tick();
		if (selecting) timeline.querySelector<HTMLElement>('[data-media][tabindex="0"]')?.focus();
		else modeButton?.focus();
	}

	function escapeSelection(event: KeyboardEvent) {
		if (event.key !== 'Escape' || !selecting) return;
		event.preventDefault();
		event.stopPropagation();
		void toggleMode();
	}

	function navigate(event: KeyboardEvent) {
		if (event.key === 'Escape') return escapeSelection(event);
		if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		if (!event.key.startsWith('Arrow') && event.key !== 'Home' && event.key !== 'End') return;
		const controls = Array.from(timeline.querySelectorAll<HTMLElement>('[data-media]'));
		const index = controls.findIndex((control) => control === event.currentTarget);
		let next = index;
		switch (event.key) {
			case 'Home': next = 0; break;
			case 'End': next = controls.length - 1; break;
			case 'ArrowLeft': next--; break;
			case 'ArrowRight': next++; break;
			case 'ArrowUp':
			case 'ArrowDown': {
				// Each day starts a new row. Find the closest column in the adjacent
				// visual row, even after resizing or when the last row is incomplete.
				const step = event.key === 'ArrowDown' ? 1 : -1;
				const origin = controls[index].getBoundingClientRect();
				let row: number | undefined;
				let distance = Infinity;
				for (let i = index + step; controls[i]; i += step) {
					const { top, left } = controls[i].getBoundingClientRect();
					if (Math.abs(top - origin.top) < 1) continue;
					row ??= top;
					if (Math.abs(top - row) >= 1) break;
					if (Math.abs(left - origin.left) < distance) {
						next = i;
						distance = Math.abs(left - origin.left);
					}
				}
				break;
			}
			default: return;
		}
		event.preventDefault();
		controls[next]?.focus();
	}
</script>

{#snippet icon(kind: PhotoTimelineItem['kind'])}
	<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none"
		stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
		{#if kind === 'photo'}
			<rect x="3" y="3" width="18" height="18" rx="3" />
			<circle cx="8.5" cy="8.5" r="1.5" />
			<path d="m4 18 5-5 3 3 4-5 5 5" />
		{:else}
			<path d="M5 8V3h10l4 4v1M5 16v5h14v-5M3 12h18M9 8h3m-3 8h6" />
		{/if}
	</svg>
{/snippet}

{#snippet tile(item: PhotoTimelineItem)}
	{@const url = thumbnail(item.thumbnailUrl)}
	<span class="frame" class:scan={item.kind === 'scan'}>
		{@render icon(item.kind)}
		{#if url}
			{#key url}
				<img src={url} alt="" loading="lazy" decoding="async" referrerpolicy="no-referrer"
					onerror={(event) => { if (event.currentTarget instanceof HTMLElement) event.currentTarget.hidden = true; }} />
			{/key}
		{/if}
		<span class="badge">{item.kind === 'photo' ? copy.photoBadge : copy.scanBadge}</span>
	</span>
	<span class="caption">
		<bdi>{item.name}</bdi>
		{#if item.source === 'upload'}<small>{copy.upload}</small>{/if}
	</span>
{/snippet}

<section bind:this={timeline} aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">{copy.title}</h2>
		{#if !loading}
			<span role="status" aria-live="polite" aria-atomic="true">
				{#if selecting}{selected.length} {copy.selected}{:else}{copy[filter]} · {visible.length}{/if}
			</span>
		{/if}
	</header>
	{#if loading}
		<ListSkeleton variant="grid" label={copy.loading} />
	{:else if !items.length}
		<p class="empty">{copy.empty}</p>
	{:else}
		<div class="controls">
			<div class="filters" role="group" aria-label={copy.title}>
				{#each filters as kind (kind)}
					<button type="button" aria-pressed={filter === kind} onclick={() => { filter = kind; }}
						onkeydown={escapeSelection}>
						{#if kind !== 'all'}{@render icon(kind)}{/if}
						{copy[kind]}
					</button>
				{/each}
			</div>
			<Button variant="ghost" onclick={() => { newest = !newest; }} onkeydown={escapeSelection}>
				<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
					stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
					<path d={newest ? 'M6 4v16m-4-4 4 4 4-4M12 5h9m-9 5h6m-6 5h3' : 'M6 20V4L2 8m4-4 4 4m2 11h9m-9-5h6m-6-5h3'} />
				</svg>
				{newest ? copy.newest : copy.oldest}
			</Button>
			<button type="button" bind:this={modeButton} disabled={!visible.length}
				onclick={() => void toggleMode()} onkeydown={escapeSelection}>
				{selecting ? copy.cancel : copy.select}
			</button>
		</div>
		{#if !visible.length}
			<div class="empty">
				{filter === 'photo' ? copy.noPhoto : copy.noScan}
				<Button variant="secondary" onclick={() => {
					filter = 'all';
					timeline.querySelector<HTMLButtonElement>('.filters button')?.focus();
				}}>{copy.showAll}</Button>
			</div>
		{:else}
			<p class="sr-only" id="{uid}-keys">{copy.keys}</p>
			{#each days as { day, entries, heading } (day)}
				<h3 id="{uid}-{day}">
					<time datetime={day}>{heading}</time>
					<small>{entries.length}</small>
				</h3>
				<ul aria-labelledby="{uid}-{day}" aria-describedby="{uid}-keys">
					{#each entries as item, index (item.id)}
						{@const controlId = `${uid}-${day}-${index}`}
						{@const checked = selected.includes(item.id)}
						<li>
							{#if selecting}
								<label class="tile" class:checked for={controlId}>
									<input id={controlId} type="checkbox" data-media {checked}
										aria-label="{copy.select} {item.name}" tabindex={item.id === tabId ? 0 : -1}
										onfocus={() => { focusedId = item.id; }} onkeydown={navigate}
										onchange={() => setSelection(checked
											? selected.filter((id) => id !== item.id) : [...selected, item.id])} />
									{@render tile(item)}
								</label>
							{:else}
								<button class="tile" type="button" data-media aria-label="{copy.preview} {item.name}"
									tabindex={item.id === tabId ? 0 : -1} onfocus={() => { focusedId = item.id; }}
									onkeydown={navigate} onclick={() => onPreview(item)}>
									{@render tile(item)}
								</button>
							{/if}
						</li>
					{/each}
				</ul>
			{/each}
		{/if}
	{/if}
</section>

<style>
	section { color: var(--text-primary); font-size: var(--text-sm); }
	header, .controls, .filters, h3, .caption, .empty {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	header, .controls, .filters, .empty { flex-wrap: wrap; }
	header { margin-bottom: var(--space-3); }
	h2, h3 { margin: 0; font-weight: 600; }
	h2 { font-size: var(--text-lg); }
	h3 { margin: var(--space-6) 0 var(--space-2); font-size: var(--text-md); }
	[role='status'], small { color: var(--text-caption); font-variant-numeric: tabular-nums; }
	small { font-size: var(--text-xs); font-weight: 400; }
	.empty { justify-content: center; padding: var(--space-12) var(--space-2); color: var(--text-secondary); }
	.filters { margin-inline-end: auto; gap: var(--space-1); }
	button, .tile {
		font: inherit;
		color: inherit;
		cursor: pointer;
		border: 1px solid var(--border-default);
		background: var(--surface-card);
		border-radius: var(--radius-md);
		transition: background-color var(--duration-fast) var(--ease-out);
	}
	.controls button {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: var(--space-1);
		min-height: var(--control-height);
		padding: 0 var(--space-3);
		font-weight: 500;
	}
	.filters button { border-radius: var(--radius-full); border-color: transparent; }
	button:hover, .tile:hover { background: var(--surface-hover); border-color: var(--border-hover); }
	button:active, .tile:active { background: var(--surface-pressed); }
	.filters button[aria-pressed='true'], .checked {
		background: var(--surface-selected);
		border-color: var(--accent);
		color: var(--accent-fg-on-subtle);
	}
	button:disabled { color: var(--text-disabled); cursor: not-allowed; background: var(--surface-disabled); }
	button:focus-visible, label:has(:focus-visible) { outline: none; box-shadow: var(--focus-ring); }
	ul {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(min(100%, 10rem), 1fr));
		gap: var(--space-3);
		list-style: none;
		padding: 0;
		margin: 0;
	}
	li { min-width: 0; }
	.tile {
		display: block;
		position: relative;
		overflow: hidden;
		padding: 0;
		width: 100%;
		text-align: start;
	}
	.frame {
		display: grid;
		place-items: center;
		position: relative;
		aspect-ratio: 4 / 3;
		background: var(--surface-sunken);
		color: var(--text-caption);
	}
	.frame > svg { width: var(--space-8); height: var(--space-8); }
	img { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; background: var(--surface-sunken); }
	.scan img { object-fit: contain; }
	.badge {
		position: absolute;
		bottom: var(--space-2);
		inset-inline-start: var(--space-2);
		padding: var(--space-0-5) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-secondary);
		font-size: var(--text-xs);
		font-weight: 500;
	}
	input {
		position: absolute;
		z-index: 1;
		top: var(--space-2);
		inset-inline-end: var(--space-2);
		width: var(--space-5);
		height: var(--space-5);
		margin: 0;
		accent-color: var(--accent);
		cursor: pointer;
	}
	.caption { padding: var(--space-2); justify-content: space-between; }
	bdi { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }

	@media (pointer: coarse), (max-width: 767px) {
		.controls button { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
		ul { grid-template-columns: repeat(auto-fill, minmax(min(100%, 8rem), 1fr)); }
	}

	@media (forced-colors: active) {
		button, .filters button, .tile, .badge { border: 1px solid ButtonBorder; }
		button:focus-visible, label:has(:focus-visible) { outline: 2px solid Highlight; outline-offset: 2px; }
		.filters button[aria-pressed='true'], .checked { border-color: Highlight; text-decoration: underline; }
		button:disabled { color: GrayText; border-color: GrayText; }
	}
</style>

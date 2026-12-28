<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { MAX_QUANTITY, previewRoomBooking, type BookingScope, type BookingSnapshot } from './roomBooking';

	let { scope, booking }: {
		scope: BookingScope | null;
		booking: BookingSnapshot | null;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const preview = $derived(previewRoomBooking(scope, booking));
	const view = $derived('rows' in preview ? preview : null);
	const single = $derived(view?.rows.length === 1 && view.rows[0].kind === 'scheduled');
	const limit = 6;
	const dates = $derived.by(() => {
		const rows = view?.rows.filter(row => single || row.kind !== 'scheduled' || row.conflict) ?? [];
		const disclosure = $state({ expanded: false });
		return { rows, disclosure };
	});
	const visibleDates = $derived(dates.disclosure.expanded ? dates.rows : dates.rows.slice(0, limit));
	const formats = $derived.by(() => {
		void $locale;
		const language = localeCode();
		const day = new Intl.DateTimeFormat(language, { dateStyle: 'medium' });
		const options = {
			hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'shortOffset'
		} as const;
		const minutes = new Intl.DateTimeFormat(language, options);
		const seconds = new Intl.DateTimeFormat(language, { ...options, second: '2-digit' });
		return {
			number: new Intl.NumberFormat(language).format,
			range({ start, end }: { start: number; end: number }) {
				const clock = start % 60_000 || end % 60_000 ? seconds : minutes;
				const from = day.format(start);
				const to = day.format(end);
				return from + ' · ' + clock.format(start) + ' – ' + (from === to ? '' : to + ' ') + clock.format(end);
			}
		};
	});

	let panel: HTMLElement;
	$effect.pre(() => {
		if (dates.rows.length <= limit && panel?.contains(document.activeElement) &&
			document.activeElement instanceof HTMLButtonElement) panel.focus();
	});
</script>

<section aria-label={text.title} lang={$locale} tabindex="-1" bind:this={panel}>
	<Card title={text.title}>
		<div class="preview">
			{#if view}
				<h3>{text[view.resourceType]} · <bdi dir="auto">{view.name}</bdi></h3>
				<dl>
					<div>
						<dt>{view.resourceType === 'room' ? text.attendees : text.units}</dt>
						<dd>{formats.number(view.quantity)}</dd>
					</div>
					<div><dt>{text.capacity}</dt><dd>{formats.number(view.capacity)}</dd></div>
					{#if !single}
						<div><dt>{text.active}</dt><dd>{formats.number(view.activeCount)}</dd></div>
						<div><dt>{text.conflicts}</dt><dd>{formats.number(view.conflictCount)}</dd></div>
					{/if}
				</dl>
			{/if}
			<p role="status" aria-atomic="true" class:clear={preview.status === 'clear'}>
				{preview.status === 'invalidQuantity' ? text.invalidQuantity(formats.number(MAX_QUANTITY)) : text[preview.status]}
				{#if view?.status === 'overCapacity' && view.conflictCount}
					{text.conflict}
				{/if}
			</p>
			{#if dates.rows.length}
				<div class="heading">
					<h3 id="{uid}-dates">{single ? text.requested : text.exceptions}</h3>
					{#if dates.rows.length > limit}
						<Button variant="secondary" aria-controls="{uid}-list" aria-expanded={dates.disclosure.expanded}
							onclick={() => (dates.disclosure.expanded = !dates.disclosure.expanded)}>
							{dates.disclosure.expanded ? text.showLess : text.showAll}
						</Button>
					{/if}
				</div>
				<ul id="{uid}-list" aria-labelledby="{uid}-dates">
					{#each visibleDates as row (row.original.start)}
						<li>
							<div>
								{#if row.kind === 'cancelled'}
									<strong>{text.cancelled}</strong>
								{:else if row.replacement}
									<span>{text.moved}</span>
								{/if}
								{formats.range(row.original)}
								{#if row.replacement}
									<div><strong>{text.replacement}</strong> {formats.range(row.replacement)}</div>
								{/if}
							</div>
							{#if row.conflict}<strong class="overlap">{text.overlap}</strong>{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	</Card>
</section>

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	.preview {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}
	h3, p, dl, dd, ul { margin: 0; }
	h3, dd, strong { font-size: var(--text-sm); font-weight: var(--weight-semibold); }
	.preview > h3 { font-size: var(--text-md); }
	dl, .heading, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}
	dt, li span { color: var(--text-secondary); }
	.heading, li { justify-content: space-between; }
	ul { padding: 0; list-style: none; }
	li { border-top: 1px solid var(--border-default); padding-block: var(--space-2); }
	p, .overlap {
		border-radius: var(--radius-sm);
		background: var(--warning-bg);
		padding: var(--space-2);
	}
	p::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		margin-inline-end: var(--space-2);
		background: var(--warning-solid);
		vertical-align: middle;
	}
	p.clear { background: var(--success-bg); }
	p.clear::before { background: var(--success-solid); }
	.heading :global(button) {
		max-width: 100%;
		height: auto;
		min-height: var(--control-height);
		padding-block: var(--space-1);
		white-space: normal;
	}
	section:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (width < 768px) {
		.heading :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		dt, li span { color: CanvasText; }
		li { border-color: ButtonBorder; }
		p, .overlap { border: 1px solid ButtonBorder; }
		p::before { border: 1px solid currentcolor; }
		section:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; box-shadow: none; }
	}
</style>

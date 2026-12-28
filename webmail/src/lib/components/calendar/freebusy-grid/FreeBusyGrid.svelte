<svelte:options runes={true} />

<script lang="ts">
	import { locale, localeCode } from '$lib/i18n';
	import type { AvailabilityWindow } from '$lib/types/jmap';
	import { GRID_BUCKET_MINUTES } from '$lib/types/scheduling';
	import { copy } from './copy';
	import { buildFreeBusyGrid } from './grid';

	let {
		availability,
		slotMinutes = GRID_BUCKET_MINUTES
	}: {
		availability: AvailabilityWindow | null;
		slotMinutes?: number;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const grid = $derived(buildFreeBusyGrid(availability, slotMinutes));
	const days = $derived.by(() => {
		void $locale;
		const fmt = new Intl.DateTimeFormat(localeCode(), {
			dateStyle: 'full',
			timeZone: 'UTC'
		});
		return grid?.map(day => ({ ...day, label: fmt.format(Date.parse(day.date)) }));
	});
</script>

<section lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{labels.title}</h2>
	{#if days}
		<p>{labels.privacy}</p>
		{#each days as day (day.date)}
			<h3 id="{uid}-{day.date}"><time datetime={day.date}>{day.label}</time></h3>
			<ol aria-labelledby="{uid}-{day.date}">
				{#each day.slots as slot (slot.start)}
					<li class:free={slot.status === 'free'}>
						<span class="range">
							<time datetime={slot.start}>{slot.start.slice(11, 16)}</time>–<time
								datetime={slot.end}>{slot.end.slice(11, 16)}</time>
							{#if slot.end.slice(0, 10) !== day.date}
								({labels.nextDay})
							{/if}
						</span>
						<span class="status">{labels[slot.status]}</span>
					</li>
				{/each}
			</ol>
		{/each}
	{:else}
		<p role="status">{labels.unavailable}</p>
	{/if}
</section>

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	h2,
	h3 {
		margin: 0;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	p {
		margin: var(--space-1) 0 0;
		color: var(--text-secondary);
	}

	h3 {
		margin: var(--space-4) 0 var(--space-2);
		font-size: var(--text-md);
	}

	ol {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(min(100%, 17ch), 1fr));
		gap: var(--space-1);
		margin: 0;
		padding: 0;
		list-style: none;
	}

	li {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
		gap: var(--space-1);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-xs);
		background: var(--surface-sunken);
		color: var(--text-secondary);
	}

	.free {
		background: var(--success-bg);
		color: var(--success-fg);
	}

	.range {
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
	}

	.status {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		font-weight: var(--weight-semibold);
	}

	.status::before {
		content: '';
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: currentcolor;
	}

	@media (forced-colors: active) {
		li {
			border-color: CanvasText;
		}

		.status::before {
			background: CanvasText;
		}
	}
</style>

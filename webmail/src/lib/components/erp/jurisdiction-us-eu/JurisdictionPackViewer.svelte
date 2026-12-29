<svelte:options runes={true} />

<script lang="ts">
	import { Card, Radio } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { baselinePacks, validatePack, type Jurisdiction } from './packs';

	interface Props {
		/** Presentation gate only. This preview never selects or authorizes a company. */
		enabled?: boolean;
		/** Local preview snapshots. A missing entry stays unavailable. */
		packs?: Partial<Record<Jurisdiction, unknown>>;
	}

	let { enabled = false, packs = baselinePacks }: Props = $props();
	const group = $props.id();
	const regions = ['US', 'EU'] as const;
	let selected = $state<Jurisdiction>('US');
	let pack = $derived.by(() => {
		if (enabled !== true) return null;
		let snapshot: unknown;
		try {
			// Track additions to a reactive map without accepting inherited entries.
			if (!(selected in packs) || !Object.hasOwn(packs, selected)) return null;
			snapshot = packs[selected];
		} catch {
			return null;
		}
		return validatePack(selected, snapshot);
	});
	let ui = $derived({
		...copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'long' })
	});
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={ui.title}>
		<Card title={ui.title}>
			<div class="viewer">
				<p>{ui.notice}</p>
				<fieldset>
					<legend>{ui.selector}</legend>
					<div class="choices">
						{#each regions as region (region)}
							<Radio
								name={group}
								value={region}
								label={ui.regions[region]}
								checked={selected === region}
								onchange={() => { selected = region; }}
							/>
						{/each}
					</div>
				</fieldset>
				<p role="status" aria-live="polite" aria-atomic="true">
					{ui.regions[selected]} ·
					{#if pack}
						{ui.revision}
						<time datetime={pack.revisionDate}>{ui.date.format(Date.parse(pack.revisionDate))}</time>
					{:else}
						{ui.unavailable}
					{/if}
				</p>
				{#if pack}
					{@const topics = [pack.tax, pack.workflow] as const}
					<dl>
						{#each topics as topic (topic)}
							{@const item = ui.topics[topic]}
							<div>
								<dt>{item.title}</dt>
								<dd>{item.detail}</dd>
								<dd class="reference">{item.reference}</dd>
							</div>
						{/each}
					</dl>
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		min-inline-size: 0;
		overflow-wrap: anywhere;
	}

	.viewer,
	dl {
		display: grid;
		gap: var(--space-4);
	}

	.viewer {
		color: var(--text-secondary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
	}

	p,
	dl,
	dd,
	fieldset {
		margin: 0;
	}

	fieldset,
	legend {
		padding: 0;
		border: 0;
		min-inline-size: 0;
	}

	legend,
	dt {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}

	.choices {
		display: flex;
		flex-wrap: wrap;
		column-gap: var(--space-5);
	}

	.choices :global(.radio) {
		min-block-size: var(--touch-target-min);
		min-inline-size: var(--touch-target-min);
	}

	[role='status'],
	.reference {
		font-size: var(--text-sm);
	}

	[role='status'] {
		padding: var(--space-2) var(--space-3);
		background: var(--surface-sunken);
		color: var(--text-primary);
		border-radius: var(--radius-sm);
	}

	dd {
		margin-block-start: var(--space-1);
	}

	.reference {
		color: var(--text-caption);
	}
</style>

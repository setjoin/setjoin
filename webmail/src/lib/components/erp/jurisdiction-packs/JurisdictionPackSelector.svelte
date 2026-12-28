<svelte:options runes={true} />

<script lang="ts">
	import { Card, Radio } from '$lib/components/ui';
	import { formatNumber, locale, localeCode } from '$lib/i18n';
	import { packCopy } from './copy';
	import {
		defaultPack,
		jurisdictionPacks,
		validateJurisdictionPack,
		type JurisdictionPack,
	} from './jurisdictionPacks';

	interface Props {
		/** The host supplies the effective ERP capability. This preview never applies a pack. */
		enabled?: boolean;
		onchange?: (code: JurisdictionPack['code']) => void;
	}

	let { enabled = false, onchange }: Props = $props();
	const uid = $props.id();
	let pack = $state.raw<JurisdictionPack>(defaultPack);

	$effect.pre(() => {
		if (enabled !== true) pack = defaultPack;
	});

	// localeCode() reads the store synchronously. Track its subscription here as well.
	const { copy, referenceDate, vatRates } = $derived.by(() => ({
		copy: packCopy[$locale],
		referenceDate: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC',
			dateStyle: 'long',
		}).format(Date.parse(pack.referenceDate)),
		vatRates: pack.code === 'CN'
			? pack.vatRates.map((rate) => formatNumber(rate / 100, 'percent')).join(' / ')
			: '',
	}));

	function selectPack(code: string): void {
		const next = validateJurisdictionPack(code);
		if (enabled !== true || !next || next === pack) return;
		pack = next;
		onchange?.(next.code);
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy.title}>
		<Card title={copy.title}>
			<fieldset>
				<legend>{copy.prompt}</legend>
				<div class="choices">
					{#each jurisdictionPacks as option (option.code)}
						<Radio
							name="jurisdiction-{uid}"
							value={option.code}
							label="{copy.regions[option.code]} ({option.code})"
							checked={pack.code === option.code}
							onchange={selectPack}
						/>
					{/each}
				</div>
			</fieldset>

			<p role="status" aria-live="polite" aria-atomic="true">
				{copy.regions[pack.code]} ({pack.code}) · {copy.tiers[pack.tier]}
			</p>
			<dl>
				{#if vatRates}
					<div>
						<dt>{copy.vatRates}</dt>
						<dd class="rates">{vatRates}</dd>
					</div>
				{/if}
				{#each pack.features as feature (feature)}
					{@const [label, description] = copy.details[feature]}
					<div>
						<dt>{label}</dt>
						<dd>{description}</dd>
					</div>
				{/each}
			</dl>

			<footer>
				<h3>{copy.sources}</h3>
				<p>
					{copy.references[pack.code]}
					<time datetime={pack.referenceDate}>{referenceDate}</time>
				</p>
				<p>{copy.provenance}</p>
			</footer>
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	fieldset, legend, p, dl, dd, h3 {
		margin: 0;
		padding: 0;
	}
	fieldset {
		border: none;
		min-inline-size: 0;
	}
	legend, dt, footer {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.choices {
		display: flex;
		flex-wrap: wrap;
		column-gap: var(--space-5);
		margin-block: var(--space-1) var(--space-3);
	}
	.choices :global(label) {
		min-block-size: var(--touch-target-min);
	}
	[role='status'] {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	dl {
		display: grid;
		gap: var(--space-2);
		margin-block: var(--space-3) var(--space-4);
	}
	dl > div {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-4);
		align-items: baseline;
	}
	dt {
		flex: 0 1 calc(var(--space-16) * 3);
	}
	dd {
		flex: 1 1 calc(var(--space-16) * 4);
	}
	.rates {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-medium);
	}
	footer {
		display: grid;
		gap: var(--space-1);
		border-block-start: thin solid var(--border-subtle);
		padding-block-start: var(--space-3);
	}
	h3 {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
</style>

<svelte:options runes={true} />

<script lang="ts">
	import { Card, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		validateConsolidationPreview,
		type ConsolidationScope,
		type ConsolidationSnapshot
	} from './preview';

	let { enabled = false, scope = null, snapshot = null }: {
		enabled?: boolean;
		scope?: ConsolidationScope | null;
		snapshot?: ConsolidationSnapshot | null;
	} = $props();

	const words = $derived(copy[$locale]);
	const preview = $derived(validateConsolidationPreview(enabled, scope, snapshot));
	const columns = $derived([
		{ key: 'reference', label: words.reference },
		{ key: 'creditor', label: words.creditor },
		{ key: 'debtor', label: words.debtor },
		{ key: 'receivable', label: words.receivable },
		{ key: 'payable', label: words.payable },
		{ key: 'elimination', label: words.elimination }
	]);

	// ISO 4217 minor units can differ from Intl display defaults (e.g. IQD).
	function minorDigits(currency: string): number {
		if ([
			'BIF', 'CLP', 'DJF', 'GNF', 'ISK', 'JPY', 'KMF', 'KRW',
			'PYG', 'RWF', 'UGX', 'UYI', 'VND', 'VUV', 'XAF', 'XOF', 'XPF'
		].includes(currency)) return 0;
		if (['BHD', 'IQD', 'JOD', 'KWD', 'LYD', 'OMR', 'TND'].includes(currency)) return 3;
		if (currency === 'CLF' || currency === 'UYW') return 4;
		return 2;
	}

	const report = $derived.by(() => {
		if (!('rows' in preview)) return null;
		void $locale;
		const date = new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'long'
		}).format(Date.parse(preview.asOf));
		const digits = minorDigits(preview.currency);
		const money = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency: preview.currency, currencyDisplay: 'code',
			minimumFractionDigits: digits, maximumFractionDigits: digits
		});
		const scale = BigInt(10) ** BigInt(digits);
		// Dividing large minor-unit values as floats can lose the last cent.
		function amount(minor: number | bigint): string {
			const value = BigInt(minor);
			const fraction = (value % scale).toString().padStart(digits, '0');
			return money.formatToParts(value / scale)
				.map(part => part.type === 'fraction' ? fraction : part.value).join('');
		}
		return {
			date,
			asOf: preview.asOf,
			message: words[preview.status],
			total: amount(preview.totalMinor),
			reviewCount: new Intl.NumberFormat(localeCode()).format(preview.reviewCount),
			rows: preview.rows.map(row => ({
				reference: row.reference,
				creditor: row.creditorId,
				debtor: row.debtorId,
				receivable: amount(row.receivableMinor),
				payable: amount(row.payableMinor),
				elimination: row.eliminationMinor === null ? words.unmatched : amount(row.eliminationMinor)
			}))
		};
	});
</script>

{#if preview.status !== 'off'}
	<section lang={$locale} aria-label={words.title}>
		<Card title={words.title}>
			<div class="summary" role="status" aria-live="polite" aria-atomic="true">
				{#if report}
					<div class="figures">
						<span>{words.asOf} <time datetime={report.asOf}>{report.date}</time></span>
						{#if report.rows.length}
							<span>{words.total} <strong>{report.total}</strong></span>
						{/if}
						{#if preview.status === 'review'}
							<span>{words.unmatched} <strong>{report.reviewCount}</strong></span>
						{/if}
					</div>
					<p>{report.message}</p>
				{:else}
					<p>{words.unavailable}</p>
				{/if}
			</div>
			{#if report}
				<p class="hint">{words.readOnly}</p>
				{#if report.rows.length}
					<Table {columns} rows={report.rows} rowKey={row => row.reference} scrollLabel={words.table} />
				{/if}
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}
	.summary {
		display: grid;
		gap: var(--space-2);
	}
	.figures {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-5);
		color: var(--text-secondary);
	}
	strong, time {
		display: block;
		color: var(--text-primary);
		font-size: var(--text-md);
	}
	p { margin: 0; }
	.hint {
		color: var(--text-secondary);
		margin-block: var(--space-1) var(--space-3);
	}
	section :global(.sj-table :is(th, td):nth-last-child(-n+3)) {
		text-align: end;
	}
</style>

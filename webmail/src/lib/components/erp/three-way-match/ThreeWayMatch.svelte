<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validateThreeWayMatch, type ThreeWayMatchInput, type ThreeWayMatchResult } from './threeWayMatch';

	let {
		enabled = false,
		match,
		onRequestRelease
	}: {
		enabled?: boolean;
		match?: ThreeWayMatchInput | null;
		/** Local intent only. The host owns authorization, revalidation and execution. */
		onRequestRelease?: (billId: string) => void;
	} = $props();

	const labels = $derived(copy[$locale]);
	const check = $derived(enabled === true ? validateThreeWayMatch(match) : null);
	let requested = $state.raw<ThreeWayMatchResult | null>(null);
	const columns = $derived(Object.entries(labels.columns).map(([key, label]) => ({ key, label })));

	const formats = $derived.by(() => {
		void $locale;
		if (!check?.rows.length || !match) return null;
		const money = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency: match.purchaseOrder.currency, currencyDisplay: 'code'
		});
		const digits = money.resolvedOptions().maximumFractionDigits ?? 0;
		const scale = 10n ** BigInt(digits);
		return {
			date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
			quantity: new Intl.NumberFormat(localeCode()),
			percent: new Intl.NumberFormat(localeCode(), { style: 'percent', maximumFractionDigits: 2 }),
			// Keep the least significant minor unit visible even at the safe-integer limit.
			price(minor: number): string {
				const amount = BigInt(minor);
				const fraction = (amount % scale).toString().padStart(digits, '0');
				return money.formatToParts(amount / scale)
					.map(part => part.type === 'fraction' ? fraction : part.value).join('');
			}
		};
	});

	function requestRelease(): void {
		if (!check?.canRelease || requested === check || !match || !onRequestRelease) return;
		requested = check;
		onRequestRelease(match.vendorBill.id);
	}
</script>

{#if check}
	<section lang={$locale} aria-label={labels.title}>
		<header>
			<h2>{labels.title}</h2>
			{#if formats && match}
				<span>{labels.tolerance} ±{formats.percent.format(match.toleranceBps / 10_000)}</span>
			{/if}
		</header>

		{#if formats && match}
			<dl>
				<div>
					<dt>{labels.order}</dt>
					<dd>{match.purchaseOrder.id}</dd>
				</div>
				<div>
					<dt>{labels.receipt}</dt>
					<dd>{match.receipt.id}</dd>
				</div>
				<div>
					<dt>{labels.bill}</dt>
					<dd>
						{match.vendorBill.id}
						<time datetime={match.vendorBill.issuedOn}>
							{formats.date.format(Date.parse(match.vendorBill.issuedOn + 'T00:00:00Z'))}
						</time>
					</dd>
				</div>
			</dl>

			<Table {columns} rows={check.rows} rowKey={(row) => row.lineId} scrollLabel={labels.table}>
				{#snippet cell(row, column)}
					{@const key = column.key}
					{#if key === 'result'}
						<Badge dot variant={row.result === 'matched' ? 'success' : 'warning'} label={labels.line[row.result]} />
					{:else if key === 'orderPrice' || key === 'billPrice'}
						<span class="number">{formats?.price(row[key])}</span>
					{:else if key === 'ordered' || key === 'received' || key === 'billed'}
						<span class="number">{formats?.quantity.format(row[key])}</span>
					{:else}
						{row.lineId}
					{/if}
				{/snippet}
			</Table>
		{/if}

		<footer>
			<p role="status" aria-live="polite" aria-atomic="true" class:blocked={!check.canRelease}>
				{requested === check ? labels.requested : labels.status[check.result]}
			</p>
			{#if onRequestRelease}
				<Button disabled={!check.canRelease || requested === check} onclick={requestRelease}>
					{labels.request}
				</Button>
			{/if}
		</footer>
	</section>
{/if}

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
	}

	header, dl, footer {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-2) var(--space-5);
	}

	h2, dl, dd, p {
		margin: 0;
	}

	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	header span, dt, time {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	dl {
		justify-content: flex-start;
		overflow-wrap: anywhere;
	}

	dd {
		margin-block-start: var(--space-1);
		font-variant-numeric: tabular-nums;
	}

	time {
		display: inline-block;
		margin-inline-start: var(--space-1);
	}

	.number {
		display: block;
		text-align: end;
		font-variant-numeric: tabular-nums;
	}

	footer {
		align-items: center;
	}

	p {
		color: var(--success-fg);
		font-weight: var(--weight-medium);
	}

	.blocked {
		color: var(--danger-fg);
	}
</style>

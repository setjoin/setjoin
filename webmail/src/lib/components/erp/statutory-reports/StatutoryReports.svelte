<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card, Checkbox, Select, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { previewReports, reportIds, type ReportId } from './preview';

	let { enabled = false }: { enabled?: boolean } = $props();
	let selected = $state<ReportId>('balanceSheet');
	let omitCredit = $state(false);

	$effect.pre(() => {
		if (enabled !== true) {
			selected = 'balanceSheet';
			omitCredit = false;
		}
	});

	const sample = $derived(previewReports(omitCredit));
	// localeCode() reads the store synchronously. Subscribe here so the formats
	// change with the labels without remounting the controls.
	const display = $derived.by(() => {
		const labels = copy[$locale];
		const date = new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC',
			dateStyle: 'medium'
		});
		const currency = new Intl.NumberFormat(localeCode(), {
			minimumFractionDigits: 2,
			maximumFractionDigits: 2
		});
		function amount(fen: bigint) {
			// Split the magnitude so even a negative amount below one yuan keeps its sign.
			const magnitude = fen < 0n ? -fen : fen;
			const fraction = (magnitude % 100n).toString().padStart(2, '0');
			const formatted = currency.formatToParts(magnitude / 100n)
				.map((part) => part.type === 'fraction' ? fraction : part.value)
				.join('');
			return fen < 0n ? `-${formatted}` : formatted;
		}
		return {
			labels,
			start: date.format(Date.UTC(2026, 0, 1)),
			end: date.format(Date.UTC(2026, 11, 31)),
			amount
		};
	});

	const text = $derived(display.labels);
	const options = $derived(reportIds.map((value) => ({ value, label: text[value] })));
	const columns = $derived.by(() => {
		if (selected === 'aging') {
			return [
				{ key: 'item', label: text.age },
				{ key: 'first', label: text.receivables },
				{ key: 'second', label: text.payables }
			];
		}
		if (selected === 'trialBalance') {
			return [
				{ key: 'item', label: text.item },
				{ key: 'first', label: text.debit },
				{ key: 'second', label: text.credit }
			];
		}
		return [
			{ key: 'item', label: text.item },
			{ key: 'first', label: text.amount }
		];
	});
	const rows = $derived(
		sample.reports[selected].map((row) => ({
			id: row[0],
			item: text[row[0]],
			first: display.amount(row[1]),
			second: row.length === 3 ? display.amount(row[2]) : ''
		}))
	);
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			{#snippet actions()}
				<Badge variant="info" label={text.preview} />
			{/snippet}

			<div class="reports">
				<p>{text.guidance}</p>
				<div class="filters">
					<Select label={text.report} {options} bind:value={selected} />
					<p>
						{#if selected === 'profitLoss' || selected === 'cashFlow'}
							<time datetime="2026-01-01">{display.start}</time> –
						{:else}
							{text.asOf}
						{/if}
						<time datetime="2026-12-31">{display.end}</time>
					</p>
				</div>

				<div class="check" role="status" aria-live="polite" aria-atomic="true">
					<span class="sr-only">{text[selected]}</span>
					<Badge
						dot
						variant={sample.check.balanced ? 'success' : 'danger'}
						label={sample.check.balanced ? text.balanced : text.unbalanced}
					/>
					<div>
						<p>{text.equation}</p>
						<strong>
							{display.amount(sample.balance.assets)}
							{sample.check.balanced ? '=' : '≠'}
							{display.amount(sample.balance.liabilities)} + {display.amount(sample.balance.equity)}
						</strong>
					</div>
					<span>{text.difference} <strong>{display.amount(sample.check.difference)}</strong></span>
				</div>

				<Table
					{columns}
					{rows}
					scrollLabel={text[selected]}
					rowKey={(row) => row.id}
					rowClass={(row) => ['assets', 'liabilities', 'equity'].includes(row.id) ? 'subtotal' : ''}
				/>
				<Checkbox label={text.simulate} bind:checked={omitCredit} />
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		min-width: 0;
	}

	.reports {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
	}

	p {
		margin: 0;
		color: var(--text-secondary);
	}

	.filters,
	.check {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
	}

	.filters {
		align-items: end;
	}

	.filters :global(.sj-select-wrap) {
		min-width: 0;
		max-width: 100%;
	}

	.check {
		padding: var(--space-3);
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
	}

	.reports :global(th:not(:first-child)),
	.reports :global(td:not(:first-child)) {
		text-align: end;
	}

	.reports :global(tr.subtotal),
	.reports :global(tbody tr:last-child) {
		font-weight: var(--weight-semibold);
	}

	.reports :global(tbody tr:last-child) {
		background: var(--surface-sunken);
	}
</style>

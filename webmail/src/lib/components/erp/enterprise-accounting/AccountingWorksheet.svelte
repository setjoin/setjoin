<svelte:options runes={true} />

<script lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import { Card, Input, Select, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { exampleDraft, validateAccounting, type AccountingDraft } from './accounting';
	import { copy, errors } from './copy';

	let { fence }: { fence: string } = $props();
	let draft = $state(exampleDraft());
	let currency = $state('CNY');

	$effect.pre(() => {
		// Track only the validated context, so edits and locale changes keep the draft.
		void fence;
		draft = exampleDraft();
		currency = 'CNY';
	});

	const preview = $derived(validateAccounting(draft));
	const asset = $derived(draft.kind === 'asset');
	const budget = $derived(draft.kind === 'budget');
	const view = $derived({
		text: copy[$locale],
		money: new Intl.NumberFormat(localeCode(), { style: 'currency', currency }),
		date: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric'
		})
	});
	const text = $derived(view.text);
	const kinds = ['revenue', 'expense', 'asset', 'budget'] as const;
	const methods = ['straight', 'declining'] as const;

	function money(cents: bigint): string {
		// All supported currencies have two decimal places. Keep the cents exact.
		const fraction = (cents % 100n).toString().padStart(2, '0');
		return view.money.formatToParts(cents / 100n)
			.map((part) => part.type === 'fraction' ? fraction : part.value)
			.join('');
	}

	function date(iso: string): string {
		return view.date.format(SvelteDate.parse(iso + 'T00:00:00Z'));
	}

	function error(field: keyof AccountingDraft): string | undefined {
		return preview.kind === 'invalid' && preview.field === field ? text[errors[field]] : undefined;
	}

	const columns = $derived([
		{ key: 'end', label: text.end },
		{ key: 'charge', label: asset ? text.depreciation : text.recognized },
		{ key: 'accumulated', label: text.accumulated },
		{ key: 'balance', label: asset ? text.book : text.deferred }
	]);
	const rows = $derived.by(() => {
		if (preview.kind === 'invalid' || preview.kind === 'budget') return [];
		return preview.rows.map((row) => ({
			end: date(row.end),
			charge: money(row.charge),
			accumulated: money(row.accumulated),
			balance: money(row.balance)
		}));
	});
</script>

<section lang={$locale} aria-label={text.title}>
	<Card title={text.title}>
		<div class="worksheet">
			<p>{text.intro}</p>
			<div class="fields context">
				<Select label={text.kind} bind:value={draft.kind}
					options={kinds.map((value) => ({ value, label: text[value] }))} />
				<Select label={text.currency} bind:value={currency} options={['CNY', 'EUR', 'USD']} />
			</div>
			<div class="fields">
				<Input label={text.start} type="month" bind:value={draft.start} error={error('start')} />
				{#if asset}
					<Input label={text.years} inputmode="numeric" bind:value={draft.years} error={error('years')} />
				{:else}
					<Input label={text.months} inputmode="numeric" bind:value={draft.months} error={error('months')} />
				{/if}
				{#if budget}
					<Input label={text.account} bind:value={draft.account} error={error('account')} />
					<Input label={text.planned} inputmode="decimal" bind:value={draft.planned} error={error('planned')} />
					<Input label={text.actual} inputmode="decimal" bind:value={draft.actual} error={error('actual')} />
					<Input label={text.committed} inputmode="decimal" bind:value={draft.committed} error={error('committed')} />
				{:else if asset}
					<Input label={text.cost} inputmode="decimal" bind:value={draft.cost} error={error('cost')} />
					<Input label={text.residual} inputmode="decimal" bind:value={draft.residual} error={error('residual')} />
					<Select label={text.method} bind:value={draft.method}
						options={methods.map((value) => ({ value, label: text[value] }))} />
					{#if draft.method === 'declining'}
						<Input label={text.rate} inputmode="decimal" bind:value={draft.rate} error={error('rate')} />
					{/if}
				{:else}
					<Input label={text.amount} inputmode="decimal" bind:value={draft.amount} error={error('amount')} />
				{/if}
			</div>
			<p>
				{budget ? text.budgetRule : asset ? text.annual : text.monthly}
				{#if asset && draft.method === 'declining'}{text.switch}{/if}
			</p>

			<div class="summary" role="status" aria-live="polite" aria-atomic="true">
				{#if preview.kind === 'invalid'}
					<strong>{text[preview.field]}</strong>
					<span>{text[errors[preview.field]]}</span>
				{:else if preview.kind === 'budget'}
					{@const over = preview.remaining < 0n}
					<strong>{preview.account}</strong>
					<span>{text.end} {date(preview.end)}</span>
					<span>{text.used} {money(preview.used)}</span>
					<strong class:over>
						{over ? text.over : text.remaining} {money(over ? -preview.remaining : preview.remaining)}
					</strong>
				{:else}
					<strong>{text[preview.kind]}</strong>
					{#if preview.kind === 'asset'}<span>{text[draft.method]}</span>{/if}
					<span>{text.firstCharge} {rows[0].charge}</span>
					<span>{text.end} {rows[rows.length - 1].end}</span>
					<strong>{text.accumulated} {money(preview.total)}</strong>
				{/if}
			</div>
			{#if rows.length}
				<div class="schedule">
					<Table {columns} {rows} scrollLabel={text[draft.kind]} />
				</div>
			{/if}
		</div>
	</Card>
</section>

<style>
	.worksheet {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
	}

	p {
		margin: 0;
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: var(--text-secondary);
	}

	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
	}

	.context {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 34ch), 1fr));
	}

	.summary {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-2) var(--space-4);
		padding: var(--space-3);
		background: var(--surface-sunken);
		overflow-wrap: anywhere;
	}

	strong {
		font-weight: var(--weight-semibold);
	}

	.over {
		color: var(--danger-fg);
	}

	.schedule :global(.sj-table-scroll) {
		max-block-size: calc(12 * var(--row-height));
		overflow: auto;
	}

	.schedule :global(th) {
		position: sticky;
		inset-block-start: 0;
		background: var(--surface-card);
	}

	.schedule :global(th:not(:first-child)),
	.schedule :global(td:not(:first-child)) {
		text-align: end;
		white-space: nowrap;
	}
</style>

<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card, Input, Table, type TableColumn } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		validateVendorRfq,
		type CompanyScope,
		type EvaluationRow,
		type RevokedRecord,
		type VendorRfqSnapshot
	} from './vendorRfq';

	let { enabled = false, scope, snapshot }: {
		enabled?: boolean;
		scope?: CompanyScope;
		snapshot?: VendorRfqSnapshot | RevokedRecord;
	} = $props();

	const projection = $derived(enabled === true ? validateVendorRfq(scope, snapshot) : null);
	const view = $derived(projection?.revoked === false ? projection : null);
	const formats = $derived({
		text: copy[$locale],
		number: new Intl.NumberFormat(localeCode()),
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
		money: view && new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency: view.currency, currencyDisplay: 'code'
		})
	});
	const text = $derived(formats.text);

	function money(minor: bigint | null) {
		const formatter = formats.money;
		if (minor === null || !formatter) return '—';
		const digits = formatter.resolvedOptions().maximumFractionDigits;
		// Intl accepts exact decimal strings, including totals beyond Number's precision.
		return formatter.format(`${minor}e-${digits}` as `${number}`);
	}

	// A filter can contain a vendor name or contact. Retire it when access changes.
	let query = $state('');
	let previousAccess: string | undefined;
	$effect.pre(() => {
		const access = view && scope ? JSON.stringify([
			scope.tenantId, scope.companyId, scope.identityId, scope.capabilityId,
			view.hasRevokedVendors, view.rows.map(row => row.id)
		]) : undefined;
		if (access !== previousAccess) {
			previousAccess = access;
			query = '';
		}
	});

	const rows = $derived.by(() => {
		const term = query.trim().toLocaleLowerCase($locale);
		if (!term) return view?.rows ?? [];
		return view?.rows.filter(row => [row.name, row.id, row.contact].some(value =>
			value?.toLocaleLowerCase($locale).includes(term)
		)) ?? [];
	});
	const summary = $derived.by(() => {
		if (!view) return projection?.revoked ? text.revoked : text.unavailable;
		if (!view.rows.length) return view.hasRevokedVendors ? text.revoked : text.empty;
		if (!rows.length) return text.noMatch;
		const { number } = formats;
		return text.summary(
			number.format(rows.length),
			number.format(view.rows.length),
			number.format(rows.filter(row => row.bidStatus === 'current').length)
		);
	});

	type Column = 'vendor' | 'state' | 'bid' | 'delta' | 'total' | 'lead' | 'through' | 'contact' | 'catalog';
	function columns(...keys: Column[]): TableColumn[] {
		return keys.map(key => ({ key, label: text[key] }));
	}
</script>

{#snippet comparison(title: string, headers: TableColumn[], bids: boolean)}
	<h3>{title}</h3>
	<Table columns={headers} {rows} rowKey={row => row.id} scrollLabel={title}>
		{#snippet cell(row: EvaluationRow, col: TableColumn)}
			{#if col.key === 'vendor'}
				<strong>{row.name}</strong>
				<small>{row.id}</small>
			{:else if col.key === 'state'}
				{@const state = bids ? row.bidStatus : row.catalogStatus}
				<Badge dot variant={state === 'current' ? 'success' : 'warning'} label={text.reasons[state]} />
			{:else if col.key === 'contact'}
				{row.contact ?? '—'}
			{:else if col.key === 'through'}
				{@const end = bids ? row.bidThrough : row.catalogThrough}
				{#if end}
					<time datetime={end}>{formats.date.format(Date.parse(end))}</time>
				{:else}
					—
				{/if}
			{:else if col.key === 'lead'}
				{row.leadDays === null ? '—' : formats.number.format(row.leadDays)}
			{:else}
				<span class="amount">
					{#if col.key === 'catalog'}{money(row.catalogMinor)}
					{:else if col.key === 'bid'}{money(row.bidMinor)}
					{:else if col.key === 'delta'}{money(row.deltaMinor)}
					{:else if col.key === 'total'}{money(row.totalMinor)}{/if}
				</span>
			{/if}
		{/snippet}
	</Table>
{/snippet}

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={view ? `${text.title} · ${view.rfqId}` : text.title}>
			<div class="review">
				{#if view}
					<p class="terms">
						<strong>{view.sku} · {formats.number.format(view.quantity)} {view.unit} · {view.currency}</strong>
						<span>{text.asOf} <time datetime={view.asOf}>{formats.date.format(Date.parse(view.asOf))}</time> UTC</span>
					</p>
					<p>{text.guidance}</p>
					{#if view.rows.length}
						<Input type="search" label={text.search} bind:value={query} />
					{/if}
				{/if}
				<p role="status" aria-live="polite" aria-atomic="true">
					{summary}
					{#if view?.hasRevokedVendors && view.rows.length} {text.revoked}{/if}
				</p>
				{#if rows.length}
					{@render comparison(text.evaluation, columns('vendor', 'state', 'catalog', 'bid', 'delta', 'total', 'lead', 'through'), true)}
					{@render comparison(text.directory, columns('vendor', 'contact', 'catalog', 'through', 'state'), false)}
				{/if}
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		min-width: 0;
		overflow-wrap: anywhere;
	}

	.review {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-md);
	}

	h3,
	p {
		margin: 0;
	}

	h3 {
		margin-top: var(--space-3);
		font-size: var(--text-lg);
	}

	.terms {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
	}

	p {
		color: var(--text-secondary);
	}

	small {
		display: block;
		color: var(--text-caption);
		font-family: var(--font-mono);
		font-size: var(--text-sm);
	}

	.amount {
		display: block;
		text-align: end;
		font-variant-numeric: tabular-nums;
	}
</style>

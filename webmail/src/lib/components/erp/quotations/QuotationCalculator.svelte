<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import { Button, Card, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { messages, quotationFormat } from './copy';
	import {
		availableLists, discountGate, hasQuotationAccess, validQuote, validateQuotation,
		type DiscountApproval, type DiscountRequest, type DraftLine, type Quotation, type QuotationAccess
	} from './quotation';

	interface Props {
		enabled?: boolean;
		access?: QuotationAccess;
		quote: Quotation;
		approval?: DiscountApproval;
		/** Open native Approvals. Only the host's updated approval can clear the gate. */
		onRequestApproval?: (request: DiscountRequest) => void | Promise<void>;
	}

	let { enabled = false, access, quote, approval, onRequestApproval }: Props = $props();
	const authorized = $derived(enabled === true && hasQuotationAccess(quote, access));
	const scope = $derived(authorized && validQuote(quote) ? JSON.stringify([
		quote.companyId, quote.actorUserId, quote.customerId, quote.quotationId, quote.revision, quote.currency
	]) : undefined);
	const lists = $derived(scope ? availableLists(quote, access) : []);
	const options = $derived(lists.map(list => ({ value: list.id, label: list.name })));
	const initialSku = $derived(lists[0]?.products[0].sku);
	let selectedId = $state<string>();
	const list = $derived(lists.find(item => item.id === selectedId) ?? lists[0]);
	const products = $derived(list?.products.map(item => ({ value: item.sku, label: item.name })) ?? []);
	const display = $derived({
		copy: messages[$locale],
		format: list && quotationFormat(list.currency)
	});
	const copy = $derived(display.copy);
	const format = $derived(display.format);

	interface Row extends DraftLine { key: number }
	function newRow(key: number, sku: string): Row {
		return { key, sku, quantity: '1', discountPercent: '0' };
	}

	// Keep the lines when comparing lists. An unavailable SKU requires
	// explicit replacement and must never silently become a different product.
	let editedRows = $state.raw<Row[]>();
	const rows = $derived(editedRows ?? (initialSku ? [newRow(0, initialSku)] : []));
	let nextKey = 1;
	const result = $derived(validateQuotation({
		enabled, access, quote, priceListId: list?.id ?? '', lines: rows, approval
	}));

	function edit(key: number, change: Partial<DraftLine>) {
		editedRows = rows.map(row => row.key === key ? { ...row, ...change } : row);
	}

	// Edits can return to identical terms while another request is still in flight.
	interface Handoff { notice: 'requesting' | 'requested' | 'failed' }
	const handoffs = new SvelteMap<string, Handoff>();
	const notice = $derived(result.ok && result.gate === 'required'
		? handoffs.get(result.calculation.termsKey)?.notice : undefined);

	// Capability loss and revocation both clear scope, even with the same quote.
	let draftScope: string | undefined;
	$effect.pre(() => {
		if (draftScope === scope) return;
		draftScope = scope;
		selectedId = undefined;
		editedRows = undefined;
		nextKey = 1;
		handoffs.clear();
	});

	// Pin the fallback list across reorders, seeding the product only for a fresh draft.
	$effect.pre(() => {
		if (!list || selectedId === list.id) return;
		selectedId = list.id;
		editedRows ??= [newRow(0, list.products[0].sku)];
	});

	// A native request can supersede its handoff while different terms are visible.
	$effect.pre(() => {
		if (!scope || !approval) return;
		const key = approval.termsKey;
		if (handoffs.has(key) && discountGate(approval, key, quote.actorUserId) !== 'required') {
			handoffs.delete(key);
		}
	});

	async function requestApproval() {
		if (!scope || !result.ok || result.gate !== 'required' || !onRequestApproval
			|| notice === 'requesting' || notice === 'requested') return;
		const request = result.calculation;
		const key = request.termsKey;
		const attempt: Handoff = { notice: 'requesting' };
		handoffs.set(key, attempt);
		try {
			await onRequestApproval(request);
			if (handoffs.get(key) === attempt) handoffs.set(key, { notice: 'requested' });
		} catch {
			if (handoffs.get(key) === attempt) handoffs.set(key, { notice: 'failed' });
		}
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy.title}>
		<Card>
			{#if !authorized}
				<div role="status" aria-live="polite" aria-atomic="true">{copy.unavailable}</div>
			{:else}
				{#key scope}
					{@render calculator()}
				{/key}
			{/if}
		</Card>
	</section>
{/if}

{#snippet calculator()}
	<div class="calculator">
		<header>
			<h2>{copy.title}</h2>
			{#if format}
				<span>{copy.validUntil} <time datetime={quote.validUntil}>{format.day(quote.validUntil)}</time></span>
			{/if}
		</header>

		{#if list && format}
			<div class="terms">
				<Select
					label={copy.priceListLabel}
					{options}
					value={list.id}
					onchange={event => { selectedId = event.currentTarget.value; }}
				/>
				<span>{list.currency} · {copy[list.taxMode]}</span>
				<span>{copy.limit} {format.rate(quote.maxDiscountBps)}</span>
			</div>

			{#each rows as row, index (row.key)}
				{@const error = !result.ok && result.line === index ? result.issue : undefined}
				{@const priced = result.ok ? result.calculation.lines[index] : undefined}
				{@const missing = !products.some(item => item.value === row.sku)}
				<fieldset>
					<legend>{copy.line} {index + 1}</legend>
					<div class="fields">
						<Select
							label={copy.productLabel}
							options={missing ? [{ value: '', label: copy.product }, ...products] : products}
							value={missing ? '' : row.sku}
							aria-invalid={missing}
							onchange={event => edit(row.key, { sku: event.currentTarget.value })}
						/>
						<Input
							label={copy.quantityLabel}
							inputmode="numeric"
							value={row.quantity}
							oninput={event => edit(row.key, { quantity: event.currentTarget.value })}
							error={error === 'quantity' ? copy.quantity : undefined}
						/>
						<Input
							label={copy.discountLabel}
							inputmode="decimal"
							value={row.discountPercent}
							oninput={event => edit(row.key, { discountPercent: event.currentTarget.value })}
							error={error === 'discount' ? copy.discount : undefined}
						/>
					</div>
					<div class="detail">
						{#if priced}
							<span>{copy.unit} {format.amount(priced.unitMinor)}</span>
							<span>{copy.tax} {format.rate(priced.taxBps)}</span>
							<strong>{format.amount(priced.grossMinor)}</strong>
						{/if}
						{#if rows.length > 1}
							<Button
								variant="ghost"
								aria-label={`${copy.remove} ${index + 1}`}
								onclick={() => { editedRows = rows.filter(item => item.key !== row.key); }}
							>{copy.remove}</Button>
						{/if}
					</div>
				</fieldset>
			{/each}
			<div>
				<Button variant="secondary" onclick={() => {
					editedRows = [...rows, newRow(nextKey++, products[0].value)];
				}}>{copy.add}</Button>
			</div>
		{/if}

		{#if result.ok && format}
			{@const totals = result.calculation.totals}
			<dl>
				<dt>{copy.list}</dt><dd>{format.amount(totals.listMinor)}</dd>
				<dt>{copy.discountAmount}</dt><dd>{totals.discountMinor > 0n ? '−' : ''}{format.amount(totals.discountMinor)}</dd>
				<dt>{copy.net}</dt><dd>{format.amount(totals.netMinor)}</dd>
				<dt>{copy.tax}</dt><dd>{format.amount(totals.taxMinor)}</dd>
			</dl>
		{/if}

		<div role="status" aria-live="polite" aria-atomic="true">
			{#if result.ok && format}
				<strong class="total">{copy.total} <span>{format.amount(result.calculation.totals.grossMinor)}</span></strong>
				<span class="gate" class:blocked={!result.canProceed}>{copy[notice ?? result.gate]}</span>
			{:else if !result.ok && result.issue !== 'disabled'}
				<span class="error">
					{#if result.line !== undefined}{copy.line} {result.line + 1} · {/if}{copy[result.issue]}
				</span>
			{/if}
		</div>
		{#if result.ok && result.gate === 'required' && onRequestApproval}
			<div>
				<Button
					disabled={notice === 'requesting' || notice === 'requested'}
					onclick={() => void requestApproval()}
				>{copy.request}</Button>
			</div>
		{/if}
	</div>
{/snippet}

<style>
	.calculator {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		font-size: var(--text-md);
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	header, .terms, .detail, .total {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-2) var(--space-4);
	}
	header, .total {
		justify-content: space-between;
	}
	h2, dl, dd {
		margin: 0;
	}
	h2 {
		font-size: var(--text-xl);
	}
	header span, .terms, .detail {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.terms {
		align-items: end;
	}
	.terms :global(.sj-select-wrap) {
		flex: 1;
		min-width: min(100%, 24ch);
	}
	fieldset, dl, .total {
		border: 0;
		border-top: thin solid var(--border-default);
		margin: 0;
		padding: var(--space-3) 0 0;
		min-width: 0;
	}
	legend {
		padding: 0 var(--space-2) 0 0;
		font-weight: var(--weight-semibold);
	}
	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 18ch), 1fr));
		gap: var(--space-3);
	}
	.detail {
		margin-top: var(--space-2);
		align-items: center;
	}
	.detail strong {
		margin-inline-start: auto;
		color: var(--text-primary);
	}
	dl {
		display: grid;
		grid-template-columns: 1fr minmax(0, auto);
		gap: var(--space-1) var(--space-3);
	}
	dd {
		text-align: end;
	}
	.total {
		font-size: var(--text-lg);
		margin-bottom: var(--space-2);
	}
	.gate::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--success-solid);
	}
	.blocked::before {
		background: var(--warning-solid);
	}
	.error {
		color: var(--danger-fg);
	}
</style>

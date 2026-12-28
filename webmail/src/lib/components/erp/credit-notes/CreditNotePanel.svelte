<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { validateRefund, type CreditNote, type OriginalInvoice } from './reconciliation';

	interface Props {
		/** Effective session capability. Supply null for a revoked or unavailable record. */
		enabled?: boolean;
		invoice?: OriginalInvoice | null;
		creditNote?: CreditNote | null;
	}

	let { enabled = false, invoice = null, creditNote = null }: Props = $props();
	const statusId = $props.id();

	// Replacing either record or losing the grant discards the entire local preview.
	// Locale changes only affect presentation.
	const source = $derived(enabled === true && invoice && creditNote
		? { invoice: { ...invoice }, note: { ...creditNote } }
		: null);
	let draft = $derived(source && { amount: '', previewedMinor: 0 });
	const result = $derived(source && draft && validateRefund(
		source.invoice, source.note, draft.amount, draft.previewedMinor
	));

	const labels = $derived(copy[$locale]);
	const available = $derived(result !== null);
	const formats = $derived.by(() => {
		if (!source || !available) return null;
		// localeCode() reads the store imperatively, so subscribe here as well.
		const language = $locale;
		const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
		const money = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency: source.invoice.currency, currencyDisplay: 'code'
		});
		return {
			date: date.format(Date.parse(source.invoice.issuedOn)),
			money(minor: number) {
				// Preserve the last cent even near the safe-integer boundary.
				return money.formatToParts(Math.floor(minor / 100))
					.map(part => part.type === 'fraction' ? String(minor % 100).padStart(2, '0') : part.value)
					.join('');
			},
			receipt: copy[language].receipts[source.note.receiptStatus] ?? copy[language].receipts.revoked
		};
	});

	function addRefund() {
		if (!draft || result?.status !== 'valid') return;
		draft = { amount: '', previewedMinor: result.nextPreviewMinor };
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			{#if source && draft && result && formats}
				<div class="reconciliation">
					<dl>
						<div>
							<dt>{labels.invoice}</dt>
							<dd>
								<bdi>{source.invoice.id}</bdi>
								<time datetime={source.invoice.issuedOn}>{formats.date}</time>
							</dd>
						</div>
						<div>
							<dt>{labels.note}</dt>
							<dd><bdi>{source.note.id}</bdi></dd>
						</div>
						<div>
							<dt>{labels.invoiceBalance}</dt>
							<dd>{formats.money(result.invoiceRemainingMinor)}</dd>
						</div>
						<div>
							<dt>{labels.creditBalance}</dt>
							<dd>{formats.money(result.creditRemainingMinor)}</dd>
						</div>
						<div aria-live="polite" aria-atomic="true">
							<dt>{labels.receipt}</dt>
							<dd>
								<Badge dot label={formats.receipt}
									variant={source.note.receiptStatus === 'ready' ? 'success'
										: source.note.receiptStatus === 'failed' ? 'danger' : 'info'} />
							</dd>
						</div>
					</dl>

					<Input
						label={labels.refund + ' (' + source.invoice.currency + ')'}
						inputmode="decimal"
						autocomplete="off"
						value={draft.amount}
						oninput={(event) => {
							if (draft) draft = { ...draft, amount: event.currentTarget.value };
						}}
						disabled={result.status === 'exhausted'}
						aria-invalid={result.status === 'invalid' || result.status === 'overLimit'}
						aria-describedby={statusId}
					/>
					<div id={statusId} role="status" aria-live="polite" aria-atomic="true">
						<div class="line">
							<span>{labels.limit}</span>
							<strong>{formats.money(result.limitMinor)}</strong>
						</div>
						{#if draft.previewedMinor > 0}
							<div class="line">
								<span>{labels.previewTotal}</span>
								<strong>{formats.money(draft.previewedMinor)}</strong>
							</div>
						{/if}
						<p class:error={result.status === 'invalid' || result.status === 'overLimit'}>
							{labels.status[result.status]}
						</p>
					</div>
					<div class="actions">
						<Button disabled={result.status !== 'valid'} onclick={addRefund}>{labels.add}</Button>
						<Button variant="secondary" disabled={!draft.amount && !draft.previewedMinor}
							onclick={() => { draft = { amount: '', previewedMinor: 0 }; }}>
							{labels.reset}
						</Button>
					</div>
					<p>{labels.preview}</p>
				</div>
			{:else}
				<p role="status" aria-live="polite">{labels.unavailable}</p>
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	.reconciliation, dl, [role="status"] {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	.reconciliation {
		gap: var(--space-4);
	}
	dl, dd, p {
		margin: 0;
	}
	dl > div, .line, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-3);
	}
	dl > div, .line {
		justify-content: space-between;
	}
	dt, p, time {
		color: var(--text-secondary);
	}
	dd {
		font-weight: var(--weight-medium);
	}
	time {
		margin-inline-start: var(--space-2);
	}
	.error {
		color: var(--danger-fg);
	}
</style>

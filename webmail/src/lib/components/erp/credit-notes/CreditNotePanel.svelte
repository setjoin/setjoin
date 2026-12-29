<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Input } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		isLiveSnapshot, validateRefund, type CreditNote, type OriginalInvoice, type RefundSession, type Snapshot
	} from './reconciliation';

	interface Props {
		/** Effective capability and current scope from the authenticated session. */
		enabled?: boolean;
		session?: Snapshot<RefundSession>;
		invoice?: Snapshot<OriginalInvoice>;
		creditNote?: Snapshot<CreditNote>;
	}

	let { enabled = false, session = null, invoice = null, creditNote = null }: Props = $props();
	const statusId = $props.id();
	let amount = $state('');
	let previewedMinor = $state(0n);

	const source = $derived(enabled === true && isLiveSnapshot(session)
		&& isLiveSnapshot(invoice) && isLiveSnapshot(creditNote)
		? { session: { ...session }, invoice: { ...invoice }, note: { ...creditNote } }
		: null);

	function resetDraft() {
		amount = '';
		previewedMinor = 0n;
	}

	$effect.pre(() => {
		// Track the grant, session and both record snapshots, independent of locale and input.
		void source;
		resetDraft();
	});

	const result = $derived(source && validateRefund(
		source.session, source.invoice, source.note, amount, previewedMinor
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
			money(minor: bigint) {
				return money.formatToParts(minor / 100n)
					.map(part => part.type === 'fraction' ? String(minor % 100n).padStart(2, '0') : part.value)
					.join('');
			},
			receipt: copy[language].receipts[source.note.receiptStatus] ?? copy[language].receipts.revoked
		};
	});

	function addRefund() {
		if (result?.status !== 'valid') return;
		const nextPreviewMinor = result.nextPreviewMinor;
		previewedMinor = nextPreviewMinor;
		amount = '';
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			{#if source && result && formats}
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
						bind:value={amount}
						disabled={result.status === 'exhausted'}
						aria-invalid={result.status === 'invalid' || result.status === 'overLimit'}
						aria-describedby={statusId}
					/>
					<div id={statusId} role="status" aria-live="polite" aria-atomic="true">
						<div class="line">
							<span>{labels.limit}</span>
							<strong>{formats.money(result.limitMinor)}</strong>
						</div>
						{#if previewedMinor > 0n}
							<div class="line">
								<span>{labels.previewTotal}</span>
								<strong>{formats.money(previewedMinor)}</strong>
							</div>
						{/if}
						<p class:error={result.status === 'invalid' || result.status === 'overLimit'}>
							{labels.status[result.status]}
						</p>
					</div>
					<div class="actions">
						<Button disabled={result.status !== 'valid'} onclick={addRefund}>{labels.add}</Button>
						<Button variant="secondary" disabled={!amount && previewedMinor === 0n} onclick={resetDraft}>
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

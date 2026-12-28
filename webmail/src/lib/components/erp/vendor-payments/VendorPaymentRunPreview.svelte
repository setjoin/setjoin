<svelte:options runes={true} />

<script lang="ts">
	import { Button, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { messages } from './messages';
	import { validateVendorPaymentRun, type VendorPaymentRun } from './vendorPaymentRun';

	let { enabled = false, run = null }: {
		/** Explicit opt-in only. The caller supplies an already authorized company snapshot. */
		enabled?: boolean;
		run?: VendorPaymentRun | null;
	} = $props();

	const uid = $props.id();
	const review = $derived(enabled === true ? validateVendorPaymentRun(run) : null);
	const preview = $derived(review?.preview);
	// A new snapshot resets the local check. Changing the language preserves it.
	let checked = $derived(!review?.preview);

	function currencyFormatter(currency: string) {
		const formatter = new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency, currencyDisplay: 'code'
		});
		const digits = formatter.resolvedOptions().maximumFractionDigits ?? 0;
		const scale = 10n ** BigInt(digits);
		// Keep even the largest whole amount exact and let Intl position the fraction.
		return (minor: bigint) => formatter.formatToParts(minor / scale)
			.map(part => part.type === 'fraction'
				? (minor % scale).toString().padStart(digits, '0')
				: part.value)
			.join('');
	}

	const copy = $derived({
		...messages[$locale],
		dateFormat: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric'
		}),
		money: preview ? currencyFormatter(preview.currency) : null
	});
	const columns = $derived([
		{ key: 'vendor', label: copy.vendor },
		{ key: 'invoice', label: copy.invoice, mono: true },
		{ key: 'amount', label: copy.amount }
	]);
	const rows = $derived.by(() => {
		const money = copy.money;
		if (!preview || !money) return [];
		return preview.payments.map(payment => ({
			vendor: payment.vendorName, invoice: payment.invoiceId, amount: money(payment.amountMinor)
		}));
	});
</script>

{#if review}
	<section lang={$locale} aria-labelledby={uid}>
		<header>
			<h2 id={uid}>{copy.title}</h2>
			{#if preview}<bdi>{preview.runId}</bdi>{/if}
		</header>
		<p>{copy.preview}</p>
		{#if preview && copy.money}
			<dl>
				<div>
					<dt>{copy.date}</dt>
					<dd><time datetime={preview.paymentDate}>{copy.dateFormat.format(new Date(preview.paymentDate))}</time></dd>
				</div>
				<div>
					<dt>{copy.preparer}</dt>
					<dd><bdi>{preview.preparerId || copy.missing}</bdi></dd>
				</div>
				<div>
					<dt>{copy.releaser}</dt>
					<dd><bdi>{preview.releaserId || copy.missing}</bdi></dd>
				</div>
			</dl>
			<Table {columns} {rows} scrollLabel={copy.payments} />
			<dl class="totals">
				<div>
					<dt>{copy.declared}</dt>
					<dd>{copy.money(preview.declaredTotalMinor)}</dd>
				</div>
				<div>
					<dt>{copy.calculated}</dt>
					<dd>{copy.money(preview.totalMinor)}</dd>
				</div>
			</dl>
		{/if}
		<footer>
			{#if preview}
				<Button type="button" aria-describedby="{uid}-status" onclick={() => { checked = true; }}>
					{copy.check}
				</Button>
			{/if}
			<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true"
				class:passed={checked && !review.issues.length}
				class:blocked={checked && review.issues.length > 0}>
				{#if !checked}
					{copy.pending}
				{:else if review.issues.length}
					<strong>{copy.blocked}</strong>
					{review.issues.map(issue => copy.issues[issue]).join($locale === 'zh' ? '' : ' ')}
				{:else}
					{copy.passed}
				{/if}
			</p>
		</footer>
	</section>
{/if}

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		min-width: 0;
		padding: var(--space-4);
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	dd { font-weight: var(--weight-semibold); }
	header, footer, dl {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-5);
	}
	header { justify-content: space-between; }
	bdi { font-family: var(--font-mono); }
	section :global(.sj-table :is(th, td):last-child) { text-align: end; }
	.totals {
		justify-content: flex-end;
		text-align: end;
		padding-inline: var(--space-3);
	}
	.totals dd { font-size: var(--text-lg); }
	footer {
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-subtle);
	}
	footer p { flex: 1 1 30ch; }
	footer p::before {
		content: '';
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.passed::before { background: var(--success-solid); }
	.blocked::before { background: var(--danger-solid); }
</style>

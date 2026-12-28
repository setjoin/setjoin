<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		prepareVendorBills, validateVendorBill,
		type VendorBillAccess, type VendorBillContext, type VendorBillDraft, type VendorBillReference,
	} from './vendorBills';

	let { enabled = false, access = null, context = null }: {
		/** Effective capability from the host. This component never authorizes access. */
		enabled?: boolean;
		access?: VendorBillAccess | null;
		context?: VendorBillContext | null;
	} = $props();

	class Draft implements VendorBillDraft {
		kind = $state<VendorBillDraft['kind']>('bill');
		invoiceNumber = $state('');
		originalInvoice = $state('');
		issueDate = $state('');
		amount = $state('');
		pinned = $state.raw<VendorBillReference | null>(null);
	}

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const scope = $derived(enabled === true ? prepareVendorBills(context, access) : null);
	// Keep edits across locale and history refreshes, never across scopes or versions.
	const scopeKey = $derived(scope?.key);
	let editing = $state.raw<{ key: string; draft: Draft } | null>(null);
	$effect.pre(() => {
		editing = scopeKey ? { key: scopeKey, draft: new Draft() } : null;
	});

	// An event can read the new scope before the pre-effect has replaced the old draft.
	const draft = $derived(editing && editing.key === scopeKey ? editing.draft : null);
	const check = $derived(draft && validateVendorBill(scope, draft));
	// A refreshed index must pass validation again before the user can preview it.
	const preview = $derived(draft && draft.pinned === check?.reference ? draft.pinned : null);
	const numberLabel = $derived(draft?.kind === 'debitNote' ? text.noteNumber : text.invoiceNumber);
	const numberInvalid = $derived(check?.issue === 'duplicate'
		|| (check?.issue === 'numberRequired' && !!draft?.invoiceNumber));
	const amountInvalid = $derived(check?.issue === 'amountPrecision'
		|| (check?.issue === 'amountRequired' && !!draft?.amount));

	const message = $derived.by(() => {
		if (!scope || !check) return text.unavailable;
		if (check.issue === 'originalRequired' && !scope.bills.length) return text.noBills;
		if (check.issue) return text[check.issue];
		return preview ? text.linked : text.ready;
	});

	// localeCode reads the store synchronously, so track live switches explicitly.
	const formattedDate = $derived(preview && $locale
		? new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'long' })
			.format(Date.parse(preview.issueDate))
		: '');
	const formattedAmount = $derived($locale === 'de' ? preview?.amount.replace('.', ',') : preview?.amount);

	function togglePreview() {
		const reference = check?.reference;
		if (draft && reference) draft.pinned = preview ? null : reference;
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			<div class="panel">
				{#if scope && draft && check}
					<p>{text.vendor} <strong><bdi>{scope.vendorName}</bdi></strong></p>
					{#if preview}
						<dl class="fields">
							<div><dt>{text.kind}</dt><dd>{text[preview.kind]}</dd></div>
							<div><dt>{numberLabel}</dt><dd><bdi>{preview.invoiceNumber}</bdi></dd></div>
							{#if preview.kind === 'debitNote'}
								<div><dt>{text.original}</dt><dd><bdi>{preview.originalInvoice}</bdi></dd></div>
							{/if}
							<div>
								<dt>{text.date}</dt>
								<dd><time datetime={preview.issueDate}>{formattedDate}</time></dd>
							</div>
							<div><dt>{text.amount}</dt><dd>{formattedAmount} {preview.currency}</dd></div>
						</dl>
					{:else}
						<div class="fields">
							<Select label={text.kind} bind:value={draft.kind} options={[
								{ value: 'bill', label: text.bill },
								{ value: 'debitNote', label: text.debitNote },
							]} />
							<Input label={numberLabel} required autocomplete="off" bind:value={draft.invoiceNumber}
								aria-invalid={numberInvalid} aria-describedby="{uid}-status" />
							{#if draft.kind === 'debitNote'}
								<Select label={text.original} required bind:value={draft.originalInvoice}
									aria-describedby="{uid}-status" options={[
										{ value: '', label: text.selectBill },
										...scope.bills.map(value => ({ value, label: value })),
									]} />
							{/if}
							<Input label={text.date} type="date" required bind:value={draft.issueDate}
								aria-describedby="{uid}-status" />
							<Input label="{text.amount} ({scope.currency})" inputmode="decimal" required
								bind:value={draft.amount} aria-describedby="{uid}-status"
								aria-invalid={amountInvalid} />
						</div>
					{/if}

					<div class="archive">
						<h3>{text.archive}</h3>
						<span>{text.version} {scope.version.id}</span>
						<dl>
							<dt>{text.digest}</dt>
							<dd><code>{scope.version.sha256}</code></dd>
						</dl>
					</div>
				{/if}

				<div class="feedback">
					<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true"
						class:blocked={numberInvalid || amountInvalid} class:ready={!!check?.reference}>
						{message}
					</p>
					{#if check}
						<Button variant={preview ? 'secondary' : 'primary'} disabled={!check.reference}
							aria-describedby="{uid}-status" onclick={togglePreview}>
							{preview ? text.back : text.preview}
						</Button>
					{/if}
				</div>
			</div>
		</Card>
	</section>
{/if}

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.panel, .fields {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
	}

	.fields {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 14rem), 1fr));
		gap: var(--space-3);
	}

	p, h3, dl, dd {
		margin: 0;
	}

	dt, p, span {
		color: var(--text-secondary);
	}

	strong, h3 {
		color: var(--text-primary);
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	dd, strong {
		display: block;
		margin-top: var(--space-1);
		font-variant-numeric: tabular-nums;
	}

	.archive, .feedback {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}

	.archive {
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
	}

	.archive dl {
		flex-basis: 100%;
		min-width: 0;
	}

	code {
		font-family: var(--font-mono);
		user-select: all;
	}

	.feedback p {
		flex: 1 1 16rem;
		display: flex;
		align-items: baseline;
		gap: var(--space-2);
	}

	.feedback p::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: currentColor;
	}

	.blocked {
		color: var(--danger-fg);
	}

	.ready {
		color: var(--success-fg);
	}

	.feedback :global(button) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}

	@media (pointer: coarse), (max-width: 47.9375rem) {
		.feedback :global(button) {
			min-height: var(--touch-target-min);
		}
	}
</style>

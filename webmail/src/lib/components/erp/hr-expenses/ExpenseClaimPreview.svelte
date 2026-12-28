<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		canSubmit, currencies, expenseChoices, validateExpenseClaim,
		type ExpenseClaim, type ExpenseContext
	} from './expenseClaim';

	interface Props {
		enabled?: boolean;
		context?: ExpenseContext | null;
		/** Local preview observer only. No live Approvals request is created. */
		onSubmit?: (claim: ExpenseClaim) => void | Promise<void>;
	}

	let { enabled = false, context = null, onSubmit }: Props = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const active = $derived(enabled && canSubmit(context) ? context : null);
	const scope = $derived(active && JSON.stringify([active.tenantId, active.companyId, active.requesterId]));
	const choices = $derived(expenseChoices(active));

	type Phase = 'editing' | 'pending' | 'submitted' | 'failed';
	function emptyForm(scope: string | null, phase: Phase = 'editing') {
		return {
			scope, phase, purpose: '', expenseDate: '', amount: '', currency: '',
			receiptKey: '', approverId: '', receiptCleared: false, approverCleared: false
		};
	}

	let form = $state(emptyForm(null));

	// A new version of the same file requires a deliberate new selection.
	function receiptKey(link: ExpenseClaim['receipt']) {
		return JSON.stringify([link.fileId, link.sha256]);
	}

	const receipt = $derived(choices.receipts.find(row => receiptKey(row) === form.receiptKey));

	$effect.pre(() => {
		// Replace the draft on access or identity changes, isolating pending submissions.
		if (form.scope !== scope) form = emptyForm(scope);

		// Keep only a generic notice when a selected grant or file version disappears.
		if (form.receiptKey) {
			form.receiptCleared = !receipt;
			if (!receipt) form.receiptKey = '';
		}
		if (form.approverId) {
			const eligible = choices.approvers.some(row => row.userId === form.approverId);
			form.approverCleared = !eligible;
			if (!eligible) form.approverId = '';
		}
	});

	const result = $derived(validateExpenseClaim(active, {
		purpose: form.purpose,
		expenseDate: form.expenseDate,
		amount: form.amount,
		currency: form.currency,
		receipt: receipt ?? null,
		approverId: form.approverId
	}));
	const pending = $derived(form.phase === 'pending');
	const status = $derived.by(() => {
		if (!active) return text.unavailable;
		if (!choices.receipts.length) return text.noReceipts;
		if (!choices.approvers.length) return text.noApprovers;
		if (form.phase === 'failed' && !result.ok) return text[result.issue];
		if (form.phase !== 'editing') return text[form.phase];
		return result.ok ? text.ready : text[result.issue];
	});
	const dateFormat = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
	});

	function edit() {
		if (!pending) form.phase = 'editing';
	}

	async function submit() {
		if (!active || form.scope !== scope || pending || !result.ok) return;
		const current = form;
		const claim = result.claim;
		current.phase = 'pending';
		try {
			await onSubmit?.(claim);
			if (form === current) form = emptyForm(current.scope, 'submitted');
		} catch {
			if (form === current) current.phase = 'failed';
		}
	}
</script>

{#if enabled}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			<form novalidate autocomplete="off" oninput={edit} onchange={edit}
				onsubmit={(event) => { event.preventDefault(); void submit(); }}>
				{#if active}
					<p>{text.intro}</p>
					<Input label={text.purpose} bind:value={form.purpose} disabled={pending} required />
					<div class="fields">
						<Input label={text.expenseDate} type="date" bind:value={form.expenseDate} disabled={pending} required />
						<Input label={text.amount} inputmode="decimal" bind:value={form.amount} disabled={pending} required />
						<Select label={text.currency} bind:value={form.currency} disabled={pending} required
							options={[{ value: '', label: text.currency }, ...currencies]} />
					</div>
					<div class="fields">
						<Select label={text.receipt} bind:value={form.receiptKey} required
							disabled={pending || !choices.receipts.length}
							aria-describedby={receipt ? uid + '-digest' : undefined}
							options={[
								{ value: '', label: text.chooseReceipt },
								...choices.receipts.map(row => ({ value: receiptKey(row), label: row.name }))
							]} />
						<Select label={text.approver} bind:value={form.approverId} required
							disabled={pending || !choices.approvers.length}
							options={[
								{ value: '', label: text.chooseApprover },
								...choices.approvers.map(row => ({ value: row.userId, label: row.name }))
							]} />
					</div>
					{#if receipt}
						<p id="{uid}-digest">SHA-256 <code>{receipt.sha256}</code></p>
					{/if}
				{/if}
				<div class="actions">
					<p role="status" aria-live="polite" aria-atomic="true">
						{#if form.receiptCleared}<span>{text.receiptCleared}</span>{/if}
						{#if form.approverCleared}<span>{text.approverCleared}</span>{/if}
						{status}
						{#if result.ok}
							<time datetime={result.claim.expenseDate}>
								{dateFormat.format(Date.parse(result.claim.expenseDate + 'T00:00:00Z'))}
							</time>
						{/if}
					</p>
					{#if active}
						<Button type="submit" disabled={pending || !result.ok}>{text.submit}</Button>
					{/if}
				</div>
			</form>
		</Card>
	</section>
{/if}

<style>
	form,
	.fields {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
	}

	.fields {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		gap: var(--space-3);
	}

	.fields > :global(*) {
		min-width: 0;
	}

	p {
		margin: 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	code {
		font-family: var(--font-mono);
	}

	.actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
	}

	[role='status'] {
		color: var(--text-primary);
	}
</style>

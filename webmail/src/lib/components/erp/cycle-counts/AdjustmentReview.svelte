<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import type { SvelteSet } from 'svelte/reactivity';
	import { Button, Input, Textarea } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import {
		matchesApproval, validateCycleCount,
		type ApprovalReceipt, type ApproveAdjustment, type InventoryAdjustment, type StockLine
	} from './cycleCount';
	import { messages } from './messages';

	let { count, companyId, identityKey, onApprove, pending }: {
		count: StockLine;
		companyId: string;
		identityKey: string;
		onApprove?: ApproveAdjustment;
		pending: SvelteSet<string>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const format = $derived.by(() => {
		void $locale;
		return {
			quantity: new Intl.NumberFormat(localeCode()),
			delta: new Intl.NumberFormat(localeCode(), { signDisplay: 'exceptZero' }),
			time: new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'medium', hourCycle: 'h23'
			})
		};
	});

	let input = $state('');
	let reason = $state('');
	let request = $state.raw<InventoryAdjustment | null>(null);
	let receipt = $state.raw<ApprovalReceipt | null>(null);
	let phase = $state<'editing' | 'reviewing' | 'pending' | 'approved' | 'unconfirmed'>('editing');
	let status: HTMLParagraphElement;

	const approvalKey = $derived(JSON.stringify([
		identityKey, companyId, count.countId, count.warehouse, count.bin, count.sku
	]));
	const approvalPending = $derived(pending.has(approvalKey));

	// A restored callback starts a new review even if it is the same function as before.
	let active: { count: StockLine; onApprove?: ApproveAdjustment } | null = null;

	function currentReview() {
		return active && active.count === count && active.onApprove === onApprove ? active : null;
	}

	$effect.pre(() => {
		if (currentReview()) return;
		active = { count, onApprove };
		input = '';
		reason = '';
		request = null;
		receipt = null;
		phase = 'editing';
	});
	onDestroy(() => { active = null; });

	const result = $derived(validateCycleCount(count.expected, input, reason));
	const delta = $derived(request?.delta ?? result.delta);
	const variance = $derived(delta === null ? null : format.delta.format(delta));
	const feedback = $derived.by(() => {
		if (phase === 'editing') return copy[result.kind];
		if (phase === 'reviewing' && !onApprove) return copy.preview;
		if (phase === 'reviewing' && approvalPending) return copy.previousPending;
		return copy[phase];
	});

	async function review() {
		if (!currentReview() || phase !== 'editing' || result.kind !== 'ready') return;
		const { counted, delta, reason } = result;
		request = Object.freeze({ ...count, counted, delta, reason });
		phase = 'reviewing';
		await tick();
		status?.focus();
	}

	async function edit() {
		if (phase !== 'reviewing') return;
		request = null;
		phase = 'editing';
		await tick();
		document.getElementById(uid + '-counted')?.focus();
	}

	async function approve() {
		const reviewed = currentReview();
		if (approvalPending || phase !== 'reviewing' || !request || !reviewed?.onApprove) return;
		const adjustment = request;
		const submit = reviewed.onApprove;
		const key = approvalKey;
		pending.add(key);
		phase = 'pending';
		try {
			status.focus();
			if (currentReview() !== reviewed) return;
			const response = await submit(adjustment);
			if (active !== reviewed) return;
			// Validate the displayed copy and reject any conflicting scope on the original receipt.
			const evidence = { ...response };
			if (matchesApproval(adjustment, evidence)
				&& (!('companyId' in response) || response.companyId === companyId)
				&& (!('identityKey' in response) || response.identityKey === identityKey)) {
				receipt = evidence;
				phase = 'approved';
			} else {
				phase = 'unconfirmed';
			}
		} catch {
			// An interrupted response cannot tell us whether the adjustment was committed.
			if (active === reviewed) phase = 'unconfirmed';
		} finally {
			pending.delete(key);
		}
	}
</script>

<div class="review">
	<dl>
		<div><dt>{copy.warehouse}</dt><dd><bdi>{count.warehouse}</bdi></dd></div>
		<div><dt>{copy.bin}</dt><dd><bdi>{count.bin}</bdi></dd></div>
		<div><dt>{copy.sku}</dt><dd><bdi>{count.sku}</bdi></dd></div>
		<div><dt>{copy.countId}</dt><dd><bdi>{count.countId}</bdi></dd></div>
		<div>
			<dt>{copy.asOf}</dt>
			<dd><time datetime={count.asOf}>{format.time.format(Date.parse(count.asOf))} UTC</time></dd>
		</div>
	</dl>

	<div class="quantities">
		<dl>
			<div><dt>{copy.expected}</dt><dd>{format.quantity.format(count.expected)}</dd></div>
			{#if request}
				<div><dt>{copy.counted}</dt><dd>{format.quantity.format(request.counted)}</dd></div>
			{/if}
			<div>
				<dt>{copy.variance}</dt>
				<dd>{variance ?? '—'}</dd>
			</div>
		</dl>
		{#if !request}
			<Input
				id="{uid}-counted"
				label={copy.counted}
				inputmode="numeric"
				autocomplete="off"
				required
				bind:value={input}
				aria-invalid={result.kind === 'invalidCount'}
				aria-describedby="{uid}-status"
			/>
		{/if}
	</div>

	{#if request}
		<dl>
			<div>
				<dt>{copy.reason}</dt>
				<dd class="reason" dir="auto">{request.reason}</dd>
			</div>
		</dl>
	{:else if delta !== null && delta !== 0}
		<Textarea
			label={copy.reason}
			bind:value={reason}
			required
			rows={2}
			error={reason && result.kind === 'reasonRequired' ? copy.reasonRequired : ''}
		/>
	{/if}

	<p
		bind:this={status}
		id="{uid}-status"
		role="status"
		aria-live="polite"
		aria-atomic="true"
		tabindex="-1"
	>
		{#if variance !== null}{copy.variance} {variance}{$locale === 'zh' ? '。' : '. '}{/if}
		{feedback}
	</p>

	{#if receipt}
		<dl>
			<div><dt>{copy.auditId}</dt><dd><bdi>{receipt.auditId}</bdi></dd></div>
			<div><dt>{copy.approvedBy}</dt><dd><bdi>{receipt.approvedBy}</bdi></dd></div>
			<div>
				<dt>{copy.approvedAt}</dt>
				<dd><time datetime={receipt.approvedAt}>{format.time.format(Date.parse(receipt.approvedAt))} UTC</time></dd>
			</div>
		</dl>
	{:else if phase === 'editing'}
		<div class="actions">
			<Button disabled={result.kind !== 'ready'} onclick={() => void review()}>{copy.review}</Button>
		</div>
	{:else if phase !== 'unconfirmed'}
		<div class="actions">
			<Button variant="secondary" disabled={phase === 'pending'} onclick={() => void edit()}>{copy.edit}</Button>
			<Button disabled={!onApprove || approvalPending} onclick={() => void approve()}>{copy.approve}</Button>
		</div>
	{/if}
</div>

<style>
	.review {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
	}

	dl, .quantities, .actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3) var(--space-6);
	}

	dl, dd, p {
		margin: 0;
	}

	dl > div {
		min-width: 0;
	}

	dt, p {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	dd {
		margin-top: var(--space-1);
	}

	.quantities {
		align-items: center;
		justify-content: space-between;
		background: var(--surface-sunken);
		padding: var(--space-3);
		border-radius: var(--radius-sm);
	}

	.quantities dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	.reason {
		white-space: pre-wrap;
	}

	.actions {
		justify-content: flex-end;
		gap: var(--space-2);
	}
</style>

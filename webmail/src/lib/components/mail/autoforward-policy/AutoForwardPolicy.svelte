<svelte:options runes={true} />

<script lang="ts">
	import { Button, Dialog } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';
	import { MAX_FORWARD_HOPS, type AutoForwardLoopReport, type ForwardingCheck } from '$lib/mail/autoForwardLoop';
	import { copy } from './copy';
	import { forwardingPolicy } from './policy';

	let { report, check, onSave }: {
		/** Replace these snapshots when the account, policy or proposed rule changes. */
		report: AutoForwardLoopReport | null;
		check?: ForwardingCheck;
		/** Recheck this proposal on the server and return true only for a confirmed commit. */
		onSave?: () => Promise<boolean>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	let review = $derived({ ...forwardingPolicy(report, check), onSave });

	// Overriding this derived phase lasts only until the reviewed inputs change.
	type Phase = 'blocked' | 'idle' | 'reviewing' | 'saving' | 'saved' | 'failed';
	let phase = $derived<Phase>(review.canReview && typeof review.onSave === 'function' ? 'idle' : 'blocked');
	const canOpen = $derived(phase === 'idle' || phase === 'failed');

	function openReview() {
		if (canOpen) phase = 'reviewing';
	}

	function cancelReview() {
		if (phase === 'reviewing') phase = 'idle';
	}

	async function saveRule() {
		const current = review;
		if (phase !== 'reviewing' || !current.canReview || !current.onSave) return;
		const fresh = forwardingPolicy(report, check);
		if (!fresh.canReview || fresh.external !== current.external || fresh.hops !== current.hops
			|| fresh.limit !== current.limit) {
			review = { ...fresh, onSave };
			return;
		}
		phase = 'saving';
		try {
			const saved = await current.onSave();
			if (current === review) phase = saved === true ? 'saved' : 'failed';
		} catch {
			if (current === review) phase = 'failed';
		}
	}
</script>

{#snippet hopSummary()}
	<dl>
		{#if review.hops !== null}
			<div>
				<dt>{labels.hops}</dt>
				<dd>{formatNumber(review.hops)}</dd>
			</div>
		{/if}
		<div>
			<dt>{review.limit === null ? labels.ceiling : labels.limit}</dt>
			<dd>{formatNumber(review.limit ?? MAX_FORWARD_HOPS)}</dd>
		</div>
	</dl>
{/snippet}

<section class="policy" lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{labels.title}</h2>
	{@render hopSummary()}
	<div id="{uid}-status" role="status" aria-atomic="true"
		class:warning={phase === 'blocked' || phase === 'failed'} class:success={phase === 'saved'}>
		{#each review.blocks as reason (reason)}
			<p>{labels[reason]}</p>
		{/each}
		{#if review.canReview}
			<p>{review.external ? labels.external : labels.internal}</p>
			{#if phase === 'blocked'}
				<p>{labels.readOnly}</p>
			{:else if phase === 'saving' || phase === 'saved' || phase === 'failed'}
				<p>{labels[phase]}</p>
			{/if}
		{/if}
	</div>
	<Button variant="secondary" aria-haspopup="dialog" aria-describedby="{uid}-status"
		aria-disabled={!canOpen} aria-busy={phase === 'saving'} onclick={openReview}>
		{labels.review}
	</Button>

	<Dialog open={phase === 'reviewing'} title={labels.dialog} focusableBody onClose={cancelReview}>
		<p class="impact">{review.external ? labels.externalImpact : labels.internalImpact}</p>
		{@render hopSummary()}
		{#snippet footer()}
			<div class="actions">
				<Button variant="ghost" onclick={cancelReview}>{labels.cancel}</Button>
				<Button onclick={() => void saveRule()}>{labels.save}</Button>
			</div>
		{/snippet}
	</Dialog>
</section>

<style>
	.policy {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		justify-items: start;
		gap: var(--space-3);
		min-width: 0;
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-lg); }
	dl, .actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-5);
	}
	.impact { margin-block-end: var(--space-3); }
	dt { color: var(--text-secondary); }
	dd {
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-lg);
	}
	[role="status"] p::before {
		content: "";
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning p::before { background: var(--warning-solid); }
	.success p::before { background: var(--success-solid); }
	.actions {
		min-width: 0;
		justify-content: flex-end;
		gap: var(--space-2);
	}
	.policy :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.policy :global(button.sj-btn[aria-disabled="true"]) {
		cursor: not-allowed;
		color: var(--text-caption);
		background: var(--surface-card);
		border-color: var(--border-default);
	}

	@media (pointer: coarse), (width < 48em) {
		.policy :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.policy { border-color: ButtonBorder; }
		[role="status"] p::before { border: 1px solid CanvasText; }
		.policy :global(button.sj-btn[aria-disabled="true"]) {
			color: GrayText;
			background: ButtonFace;
			border-color: GrayText;
		}
	}
</style>

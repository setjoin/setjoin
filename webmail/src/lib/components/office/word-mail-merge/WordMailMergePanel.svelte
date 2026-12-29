<svelte:options runes={true} />

<script lang="ts">
	import { Button, Checkbox, Progress, Switch } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		RECIPIENT_CAP, validateMailMerge, type MergePosition, type MergeSnapshot, type StageRequest
	} from './mailMerge';

	let { batch, readOnly = false, onStage }: {
		batch: MergeSnapshot;
		readOnly?: boolean;
		/** Stage locally. Publish a fresh snapshot to acknowledge a transition or reconcile a failure. */
		onStage: (request: StageRequest) => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));

	class Review {
		draftOnly = $state(true);
		reviewed = $state(false);
		readonly key: string;

		constructor(key: string) {
			this.key = key;
		}
	}

	// An equivalent refresh or language change preserves review. Changed evidence starts safe.
	const identity = $derived(JSON.stringify([
		batch.sha256, batch.revision, batch.recipientCount, batch.sender, batch.policy, batch.reviewer,
		batch.approval, batch.delivery, batch.cursor, batch.checkpoint?.sha256,
		batch.checkpoint?.revision, batch.checkpoint?.cursor
	]));
	const review = $derived(new Review(identity));
	// Loss of write access clears consent without unlocking an outstanding request.
	$effect.pre(() => {
		if (readOnly) {
			review.draftOnly = true;
			review.reviewed = false;
		}
	});

	let latest = $state.raw<MergePosition>();
	const observed = $derived(validateMailMerge(batch, {
		draftOnly: review.draftOnly, reviewed: review.reviewed, latest
	}));
	const decision = $derived(readOnly ? { ok: false, reason: 'readOnly' } as const : observed);
	// Remember trusted progress even when the next refresh brings its own matching checkpoint.
	$effect.pre(() => {
		if (!observed.ok && !['review', 'draftOnly', 'complete', 'waiting', 'approvalBlocked', 'deliveryBlocked']
			.includes(observed.reason)) return;
		const { sha256, revision, cursor } = batch;
		if (latest?.sha256 !== sha256 || latest.revision !== revision) latest = { sha256, revision, cursor };
	});
	// Changed review details cannot acknowledge a request at the same batch revision.
	let attempt = $state.raw<{ request: StageRequest; phase: 'working' | 'staged' | 'failed' }>();
	const phase = $derived(attempt && attempt.request.sha256 === batch.sha256 && attempt.request.revision === batch.revision
		? attempt.phase : 'idle');
	const locked = $derived(phase !== 'idle' ||
		(!decision.ok && decision.reason !== 'review' && decision.reason !== 'draftOnly'));
	const progress = $derived((batch.delivery === 'running' || batch.delivery === 'paused') &&
		Number.isSafeInteger(batch.cursor) && batch.cursor >= 0 && batch.cursor <= batch.recipientCount &&
		Number.isSafeInteger(batch.recipientCount) && batch.recipientCount > 0 && batch.recipientCount <= RECIPIENT_CAP);
	const status = $derived(readOnly ? labels.issues.readOnly : phase !== 'idle' ? labels[phase]
		: decision.ok ? labels.ready[decision.request.action] : labels.issues[decision.reason]);

	async function stage() {
		if (locked || !decision.ok) return;
		const { request } = decision;
		attempt = { request, phase: 'working' };
		try {
			await onStage(request);
			if (attempt?.request === request) attempt = { request, phase: 'staged' };
		} catch {
			// An uncertain result must be reconciled before a duplicate can be staged.
			if (attempt?.request === request) attempt = { request, phase: 'failed' };
		}
	}
</script>

<section aria-labelledby={uid} lang={$locale}>
	<header>
		<h2 id={uid}>{labels.title}</h2>
		<p>{labels.notice}</p>
	</header>
	<dl>
		<div>
			<dt>{labels.sender}</dt>
			<dd><bdi>{batch.sender}</bdi></dd>
		</div>
		<div>
			<dt>{labels.recipients}</dt>
			<dd class:exceeded={batch.recipientCount > RECIPIENT_CAP}>
				{Number.isSafeInteger(batch.recipientCount) && batch.recipientCount >= 0
					? numbers.format(batch.recipientCount) : '—'}
				<span>{labels.limit} {numbers.format(RECIPIENT_CAP)}</span>
			</dd>
		</div>
		<div>
			<dt>{labels.approval}</dt>
			<dd>{labels.decisions[batch.approval]}</dd>
		</div>
		{#if batch.policy === 'dualReview'}
			<div>
				<dt>{labels.reviewer}</dt>
				<dd><bdi>{batch.reviewer || '—'}</bdi></dd>
			</div>
		{/if}
		<div class="digest">
			<dt>{labels.digest}</dt>
			<dd><code>{batch.sha256}</code></dd>
		</div>
	</dl>

	{#if progress}
		<Progress value={batch.cursor} max={batch.recipientCount} label={labels.position} />
	{/if}

	{#if batch.delivery === 'unconfirmed' || batch.delivery === 'paused'}
		<Switch label={labels.draftOnly} checked={review.draftOnly} disabled={locked}
			onchange={event => {
				review.draftOnly = event.currentTarget.checked;
				review.reviewed = false;
			}} />
		{#if !review.draftOnly}
			<Checkbox label={labels.reviewed} checked={review.reviewed} disabled={locked}
				onchange={event => { review.reviewed = event.currentTarget.checked; }} />
		{/if}
	{/if}

	<footer>
		<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true"
			class:problem={phase === 'failed' || (!decision.ok && locked && decision.reason !== 'complete'
				&& decision.reason !== 'waiting' && decision.reason !== 'readOnly')}>
			{#if progress}
				<strong>{labels.position} {numbers.format(batch.cursor)} / {numbers.format(batch.recipientCount)}</strong>
			{/if}
			{status}
		</p>
		<Button aria-describedby="{uid}-status" disabled={locked || !decision.ok} onclick={() => void stage()}>
			{decision.ok ? labels.actions[decision.request.action] : labels.stage}
		</Button>
	</footer>
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		color: var(--text-primary);
		background: var(--surface-card);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}

	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); font-weight: var(--weight-semibold); }
	header p { margin-block-start: var(--space-1); }
	p, dt, dd span { color: var(--text-secondary); font-size: var(--text-sm); }

	dl {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3) var(--space-6);
		padding: var(--space-3);
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
	}

	dl div { min-width: 0; flex: 1 1 auto; }
	dd { margin-block-start: var(--space-1); font-weight: var(--weight-semibold); }
	dd span { display: inline-block; margin-inline-start: var(--space-2); font-weight: normal; }
	.digest { flex-basis: 100%; }
	code { font: var(--text-sm) var(--font-mono); }
	dd, strong { font-variant-numeric: tabular-nums; }
	strong { display: block; color: var(--text-primary); }
	.problem, .exceeded { color: var(--danger-fg); }

	footer {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: flex-end;
		gap: var(--space-3);
	}
	footer p { flex: 1 1 50%; }
	footer :global(.sj-btn) {
		white-space: normal;
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
	}

	@media (pointer: coarse), (max-width: 47.9375rem) {
		section :global(.sj-btn), section :global(.sj-switch), section :global(.sj-check) {
			min-height: var(--touch-target-min);
		}
	}
</style>

<svelte:options runes={true} />

<script lang="ts">
	import { Button, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		counters, dispositionPlan, reviewBatch,
		type Batch, type Disposition, type DispositionPlan, type Failures, type SourceDigest
	} from './outlookImport';

	interface Props {
		batch: Batch;
		original: SourceDigest | null;
		failures: Failures | null;
		/** Accept review choices for correction or deferral. Refresh props after a write. */
		onSubmit: (plan: DispositionPlan) => void | Promise<void>;
	}

	let { batch, original, failures, onSubmit }: Props = $props();
	const uid = $props.id();
	const fields = ['totalItems', ...counters] as const;
	const text = $derived(copy[$locale]);
	const review = $derived(reviewBatch(batch, original, failures));
	const options = $derived([
		{ value: '', label: text.later },
		{ value: 'retry', label: text.retry },
		{ value: 'skip', label: text.skip }
	]);

	type DraftState = {
		choices: Partial<Record<number, Disposition>>;
		accepted: Partial<Record<number, Disposition>>;
		phase: 'idle' | 'sending' | 'sent' | 'error';
	};

	function emptyDraft(): DraftState {
		return { choices: {}, accepted: {}, phase: 'idle' };
	}

	// Equivalent reads and language changes preserve choices. A different review
	// resets draft state and bumps generation so late callbacks cannot apply.
	const scope = $derived(JSON.stringify(review));
	const batchScope = $derived(review && JSON.stringify({ ...review, rows: null }));
	let lastScope = '';
	let lastBatchScope: string | null = null;
	let draft = $state<DraftState>(emptyDraft());
	$effect.pre(() => {
		const next = scope;
		// A partial read hides the controls without releasing pending or accepted choices.
		if (review?.verification === 'verified' && batch.invalidCount > 0 && !review.rows
			&& batchScope === lastBatchScope) return;
		if (next !== lastScope) {
			lastScope = next;
			lastBatchScope = batchScope;
			draft = emptyDraft();
		}
	});
	const plan = $derived(dispositionPlan(review, draft.choices));
	const retries = $derived(plan?.items.filter(item => item.disposition === 'retry').length ?? 0);
	const sending = $derived(draft.phase === 'sending');
	let controls: HTMLDivElement | undefined = $state();
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		if (!review?.rows && controls?.contains(document.activeElement)) heading.focus();
	});

	function choose(ordinal: number, value: string) {
		if (sending || draft.accepted[ordinal]) return;
		if (value === 'retry' || value === 'skip') draft.choices[ordinal] = value;
		else delete draft.choices[ordinal];
		draft.phase = 'idle';
	}

	async function submit() {
		if (sending || !plan) return;
		const current = draft;
		current.phase = 'sending';
		try {
			await onSubmit(plan);
			Object.assign(current.accepted, current.choices);
			current.choices = {};
			current.phase = 'sent';
		} catch {
			current.phase = 'error';
		}
	}
</script>

<section aria-labelledby="{uid}-title" lang={$locale}>
	<header>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{text.title}</h2>
		{#if review}
			<span class="status" role="status" data-status={review.status}>{text[review.status]}</span>
		{/if}
	</header>
	{#if !review}
		<p role="alert">{text.batchError}</p>
	{:else}
		<dl>
			{#each fields as key (key)}
				<div><dt>{text[key]}</dt><dd>{batch[key]}</dd></div>
			{/each}
		</dl>
		<div class="source">
			<strong>{text.source}</strong>
			{#if review.verification === 'verified'}
				<span>{text.verified}</span>
			{:else}
				<p role="alert">{text[review.verification]}</p>
			{/if}
			{#if review.packageSha256}
				<code dir="ltr">{review.packageSha256}</code>
			{/if}
		</div>
		{#if review.rows}
			<div class="failures" bind:this={controls}>
				<h3>{text.failures}</h3>
				<p id="{uid}-instructions">{text.instructions}</p>
				<ul>
					{#each review.rows as row (row.itemId)}
						<li>
							<div>
								<strong id="{uid}-note-{row.ordinal}">{text.note} {row.ordinal}</strong>
								<p id="{uid}-reason-{row.ordinal}">{text[row.reason]}</p>
							</div>
							<Select {options} disabled={sending || !!draft.accepted[row.ordinal]}
								aria-labelledby="{uid}-note-{row.ordinal}"
								aria-describedby="{uid}-reason-{row.ordinal} {uid}-instructions"
								value={draft.accepted[row.ordinal] ?? draft.choices[row.ordinal] ?? ''}
								onchange={event => choose(row.ordinal, event.currentTarget.value)} />
						</li>
					{/each}
				</ul>
				<footer>
					<p role="status" aria-atomic="true">
						{#if draft.phase === 'sending' || draft.phase === 'sent'}
							{text[draft.phase]}
						{:else if plan}
							{text.retry} {retries} · {text.skip} {plan.items.length - retries}
						{/if}
					</p>
					<Button disabled={!plan && draft.phase === 'idle'} aria-disabled={sending || !plan}
						onclick={() => void submit()}>{text.submit}</Button>
				</footer>
				{#if draft.phase === 'error'}<p role="alert">{text.error}</p>{/if}
			</div>
		{:else if batch.invalidCount && review.verification === 'verified'}
			<p role="alert">{text.incomplete}</p>
		{/if}
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: break-word;
		font-variant-numeric: tabular-nums;
	}
	h2, h3, dl, dd, p, ul { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	header, footer, li, dl div, .source, .status {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	.status::before {
		content: '';
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}
	[data-status="running"]::before { background: var(--accent); }
	[data-status="completed"]::before { background: var(--success-solid); }
	[data-status="paused"]::before, [data-status="completed_with_errors"]::before {
		background: var(--warning-solid);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 19ch), 1fr));
		gap: var(--space-2) var(--space-6);
	}
	dd, .status { font-weight: var(--weight-semibold); }
	dt, p, .source { color: var(--text-secondary); font-size: var(--text-sm); }
	.source, .failures, li { border-top: 1px solid var(--border-default); }
	.source, .failures { padding-top: var(--space-3); }
	.source { justify-content: flex-start; gap: var(--space-1) var(--space-3); }
	code { flex-basis: 100%; font-family: var(--font-mono); word-break: break-all; }
	[role="alert"] { color: var(--danger-fg); }
	.failures > p, li p { margin-top: var(--space-1); }
	ul { list-style: none; padding: 0; margin-block: var(--space-3); }
	li { padding-block: var(--space-2); }
	li > div { flex: 1 1 28ch; }
	li :global(.sj-select-wrap) { min-width: 0; flex: 0 1 23ch; }
	footer :global(.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		padding-block: var(--space-1);
		max-width: 100%;
		white-space: normal;
	}
	footer :global(.sj-btn[aria-disabled="true"]), footer :global(.sj-btn[aria-disabled="true"]:hover) {
		cursor: not-allowed;
		color: var(--text-secondary);
		background: var(--surface-sunken);
		border-color: var(--border-default);
	}
	h2:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (width < 48em) {
		section :global(.sj-btn), section :global(.sj-select) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.source, .failures, li { border-color: ButtonBorder; }
		h2:focus-visible, section :global(.sj-btn:focus-visible), section :global(.sj-select:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
		footer :global(.sj-btn[aria-disabled="true"]), footer :global(.sj-btn[aria-disabled="true"]:hover) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
	}
</style>

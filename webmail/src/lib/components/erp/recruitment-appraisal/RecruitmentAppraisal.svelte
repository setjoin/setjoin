<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Select, Textarea } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		feedbackLimit, projectReviews, scopeKey, validateReview,
		type PreviewInput, type ReviewDraft, type ReviewError, type ReviewIntent, type ReviewRow
	} from './review';

	interface Props extends PreviewInput {
		/** Synchronous local preview only. No persistence or dispatch. */
		onPreview?: (intent: ReviewIntent) => void;
	}

	let { enabled = false, scope = null, records = [], onPreview }: Props = $props();

	const ui = $derived.by(() => ({
		labels: copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' })
	}));
	const labels = $derived(ui.labels);
	const binding = $derived(scopeKey({ enabled, scope }));
	const view = $derived(projectReviews({ enabled, scope, records }));
	const groups = $derived([
		{ kind: 'candidate', title: labels.candidate, rows: view.rows.filter((item) => item.kind === 'candidate') },
		{ kind: 'appraisal', title: labels.appraisal, rows: view.rows.filter((item) => item.kind === 'appraisal') }
	]);

	function blankDraft(key = ''): ReviewDraft {
		return { key, nextStage: '', audience: 'private', text: '' };
	}

	let draft = $state(blankDraft());
	let message = $state<'ready' | 'checked' | ReviewError>('ready');
	const selected = $derived(view.rows.find((row) => row.key === draft.key));
	let trigger: HTMLButtonElement | undefined;
	let previousBinding: string | undefined;

	$effect.pre(() => {
		// Invalidate even when a new viewer receives identical record IDs.
		const lostSelection = draft.key && !selected;
		if (previousBinding !== binding || lostSelection) {
			previousBinding = binding;
			draft = blankDraft();
			trigger = undefined;
			message = 'ready';
		}
	});

	function toggle(row: ReviewRow, button: HTMLButtonElement) {
		const opening = row.key !== draft.key;
		draft = blankDraft(opening ? row.key : '');
		trigger = opening ? button : undefined;
		message = 'ready';
	}

	function checkReview() {
		if (!selected) return;
		const result = validateReview({ enabled, scope, records }, draft);
		if (!result.ok) {
			message = result.error;
			return;
		}

		// Consume the draft before synchronous callbacks or focus events can re-enter.
		const button = trigger;
		trigger = undefined;
		draft = blankDraft();
		message = 'checked';
		onPreview?.(result.intent);
		button?.focus();
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			{#snippet actions()}
				<Badge variant="info" dot label={labels.preview} />
			{/snippet}
			<div class="reviews">
				<p role="status" aria-live="polite" aria-atomic="true">
					{#if view.revoked}{labels.unavailable}{/if}
					{#if view.rows.length}
						{labels[message]}
					{:else if !view.revoked}
						{labels.empty}
					{/if}
				</p>
				{#each groups as group (group.kind)}
					{#if group.rows.length}
						<div>
							<h3>{group.title}</h3>
							<ul>
								{#each group.rows as row (row.key)}
									{@const open = selected?.key === row.key}
									<li>
										<div class="summary">
											<div class="subject">
												<strong>{row.name}</strong>
												<span>{row.detail}</span>
											</div>
											<span class="stage">{labels.stages[row.stage]}</span>
											<span class="due">
												{labels.due}
												<time datetime={row.dueDate}>{ui.date.format(Date.parse(row.dueDate))}</time>
											</span>
											<Button
												variant="secondary"
												aria-expanded={open}
												aria-label={`${open ? labels.close : labels.review} ${row.name}`}
												onclick={(event) => toggle(row, event.currentTarget)}
											>{open ? labels.close : labels.review}</Button>
										</div>
										{#if open}
											{@render editor(row)}
										{/if}
									</li>
								{/each}
							</ul>
						</div>
					{/if}
				{/each}
			</div>
		</Card>
	</section>
{/if}

{#snippet editor(row: ReviewRow)}
	<div class="editor">
		<h4>{labels.feedback}</h4>
		{#each row.feedback as note, index (index)}
			<div class="note">
				<strong>{labels.audiences[note.audience]}</strong>
				<p>{note.text}</p>
			</div>
		{/each}
		{#if row.feedbackRevoked}
			<p>{labels.unavailable}</p>
		{:else if !row.feedback.length}
			<p>{labels.noFeedback}</p>
		{/if}

		{#if row.nextStages.length || row.audiences.length}
			<div class="fields">
				{#if row.nextStages.length}
					<Select
						label={labels.next}
						bind:value={draft.nextStage}
						options={[
							{ value: '', label: labels.keep },
							...row.nextStages.map((value) => ({ value, label: labels.stages[value] }))
						]}
						onchange={() => (message = 'ready')}
					/>
				{/if}
				{#if row.audiences.length}
					<Select
						label={labels.audience}
						bind:value={draft.audience}
						options={row.audiences.map((value) => ({ value, label: labels.audiences[value] }))}
						onchange={() => (message = 'ready')}
					/>
				{/if}
			</div>
			{#if row.audiences.length}
				<Textarea
					label={labels.note}
					bind:value={draft.text}
					maxlength={feedbackLimit}
					oninput={() => (message = 'ready')}
				/>
			{/if}
			<div><Button onclick={checkReview}>{labels.check}</Button></div>
		{/if}
	</div>
{/snippet}

<style>
	.reviews,
	.editor,
	.subject {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	p,
	h3,
	h4,
	ul {
		margin: 0;
	}

	h3 {
		font-size: var(--text-md);
		margin-bottom: var(--space-2);
	}

	h4,
	strong {
		font-weight: var(--weight-semibold);
	}

	ul {
		padding: 0;
		list-style: none;
	}

	li {
		border-block-start: thin solid var(--border-subtle);
	}

	.summary,
	.fields {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}

	.summary {
		padding-block: var(--space-3);
	}

	.subject,
	.fields > :global(.sj-select-wrap) {
		flex: 1 1 var(--sidebar-width);
		min-width: 0;
	}

	.subject {
		gap: var(--space-1);
	}

	.subject span,
	.due,
	p {
		color: var(--text-secondary);
	}

	.stage {
		font-weight: var(--weight-medium);
	}

	.due {
		font-variant-numeric: tabular-nums;
	}

	.editor {
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-page);
		border-radius: var(--radius-md);
		margin-bottom: var(--space-3);
	}

	.note p {
		white-space: pre-wrap;
		margin-top: var(--space-1);
	}
</style>

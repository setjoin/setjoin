<svelte:options runes={true} />

<script lang="ts">
	import { Button, Radio } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { compareConflict, conflictIntent, type Choice, type ConflictIntent, type ConflictSnapshot } from './comparison';
	import { copy } from './copy';

	let {
		snapshot, canResolve = false, onContinue
	}: {
		snapshot: ConflictSnapshot;
		canResolve?: boolean;
		/** Host owns further review and must recheck access and both heads before writing. */
		onContinue?: (intent: ConflictIntent) => void;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const date = $derived(new Intl.DateTimeFormat($locale, {
		dateStyle: 'medium', timeStyle: 'short', hour12: false
	}));
	const bytes = $derived(new Intl.NumberFormat($locale, { style: 'unit', unit: 'byte' }));
	const comparison = $derived(compareConflict(snapshot));
	const context = $derived(canResolve === true && onContinue && comparison.kind === 'ready'
		? { comparison, onContinue } : null);

	// A refresh or permission change retires the choice, even if the same branch reopens.
	let selection = $state.raw<{ context: typeof context; choice: Choice } | null>(null);
	const choice = $derived(selection && selection.context === context ? selection.choice : null);
	const intent = $derived(conflictIntent(comparison, choice));
	const sides = ['main', 'branch'] as const;
	const choices = ['keep_both', 'ff', 'explicit_resolution'] as const;
	const hints = { keep_both: 'keepHint', ff: 'ffHint', explicit_resolution: 'reviewHint' } as const;

	function proceed() {
		if (!context || !intent) return;
		const payload = intent;
		selection = null;
		context.onContinue(payload);
	}
</script>

<section lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{labels.title}</h2>
	{#if comparison.kind === 'ready'}
		<p>{labels.base} <strong>#{comparison.refs.baseVersionId}</strong></p>
		<div class="versions">
			{#each sides as side (side)}
				{@const version = comparison[side]}
				{@const saved = Date.parse(version.createdAt)}
				<div class="version">
					<h3>{labels[side]}</h3>
					<bdi>{side === 'main' ? snapshot.file.name : snapshot.branch.name}</bdi>
					<p>{labels.version} #{version.id} · {bytes.format(version.size)}</p>
					<p><bdi>{version.authorName?.trim() || labels.unknownAuthor}</bdi></p>
					<p>{Number.isFinite(saved) ? date.format(saved) : labels.noDate}</p>
					{#if version.note?.trim()}
						<p class="note" dir="auto">{version.note}</p>
					{/if}
				</div>
			{/each}
		</div>
		<p role="status">
			{comparison.canFastForward ? labels.unchanged : labels.diverged}
			{labels.safety}
		</p>
		{#if context}
			<fieldset>
				<legend>{labels.choose}</legend>
				{#each choices as option (option)}
					{#if option !== 'ff' || comparison.canFastForward}
						<Radio
							name="{uid}-choice"
							value={option}
							label={labels[option]}
							checked={choice === option}
							onchange={() => (selection = { context, choice: option })}
						/>
					{/if}
				{/each}
			</fieldset>
			{#if choice}
				<p id="{uid}-hint" role="status">{labels[hints[choice]]}</p>
			{/if}
			<Button disabled={!intent} aria-describedby={choice ? `${uid}-hint` : undefined} onclick={proceed}>
				{labels.continue}
			</Button>
		{:else}
			<p>{labels.readOnly}</p>
		{/if}
	{:else}
		<p role="status">{labels[comparison.kind]}</p>
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		justify-items: start;
		gap: var(--space-3);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h2, h3, p, fieldset {
		margin: 0;
	}

	h2 {
		font-size: var(--text-lg);
	}

	h3, legend {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	p {
		color: var(--text-secondary);
	}

	.versions {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		width: 100%;
		gap: 1px;
		background: var(--border-default);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		overflow: hidden;
	}

	.version {
		padding: var(--space-3);
		background: var(--surface-card);
		font-variant-numeric: tabular-nums;
	}

	.version > bdi {
		display: block;
		margin-bottom: var(--space-2);
		font-weight: var(--weight-medium);
	}

	.note {
		margin-top: var(--space-2);
		color: var(--text-primary);
		white-space: pre-wrap;
	}

	fieldset {
		display: grid;
		min-width: 0;
		border: 0;
		padding: 0;
	}

	legend {
		padding: 0;
	}

	fieldset :global(.radio) {
		min-height: var(--control-height);
	}

	@media (pointer: coarse), (width < 768px) {
		fieldset :global(.radio) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.version {
			border: 1px solid ButtonBorder;
		}
	}
</style>

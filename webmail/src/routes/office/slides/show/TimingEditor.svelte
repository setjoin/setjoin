<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Input, Select } from '$lib/components/ui';
	import type { Labels } from './copy';
	import { animations, clock, limits, transitions, validDuration, validTrim, type Timing } from './show';

	let { labels, timing, onedit }: {
		labels: Labels;
		timing: Timing;
		onedit: (value: Timing | null) => void;
	} = $props();

	// Keyed by slide. Keep incomplete input here, outside the playable timeline.
	let draft = $state(untrack(() => ({ ...timing, trim: { ...timing.trim } })));
	const trimFields = ['startMs', 'endMs'] as const;
	const uid = $props.id();
	const trimInvalid = $derived(!validTrim(draft.trim));
	const transitionInvalid = $derived(!validDuration('transition', draft.transitionMs));
	const animationInvalid = $derived(!validDuration('animation', draft.animationMs));

	function publish() {
		onedit(trimInvalid || transitionInvalid || animationInvalid ? null : $state.snapshot(draft));
	}

	function rangeError(kind: keyof typeof limits) {
		return labels.range + ' (' + limits[kind].min + '–' + limits[kind].max + ')';
	}
</script>

<div class="editor">
	<div class="pair">
		<Select label={labels.transition} value={draft.transition}
			options={transitions.map(value => ({ value, label: labels[value] }))}
			onchange={event => {
				const effect = transitions.find(value => value === event.currentTarget.value);
				if (effect) {
					draft.transition = effect;
					publish();
				}
			}} />
		<Input type="number" step="1" required {...limits.transition}
			label={labels.duration} aria-label={labels.transition + ' · ' + labels.duration}
			disabled={draft.transition === 'none' && !transitionInvalid}
			value={Number.isNaN(draft.transitionMs) ? '' : String(draft.transitionMs)}
			error={transitionInvalid ? rangeError('transition') : undefined}
			oninput={event => {
				draft.transitionMs = event.currentTarget.valueAsNumber;
				publish();
			}} />
	</div>
	<div class="pair">
		<Select label={labels.animation} value={draft.animation}
			options={animations.map(value => ({ value, label: labels[value] }))}
			onchange={event => {
				const effect = animations.find(value => value === event.currentTarget.value);
				if (effect) {
					draft.animation = effect;
					publish();
				}
			}} />
		<Input type="number" step="1" required {...limits.animation}
			label={labels.duration} aria-label={labels.animation + ' · ' + labels.duration}
			disabled={draft.animation === 'none' && !animationInvalid}
			value={Number.isNaN(draft.animationMs) ? '' : String(draft.animationMs)}
			error={animationInvalid ? rangeError('animation') : undefined}
			oninput={event => {
				draft.animationMs = event.currentTarget.valueAsNumber;
				publish();
			}} />
	</div>
	<section aria-labelledby="{uid}-trim">
		<h2 id="{uid}-trim">{labels.trim}</h2>
		<p>{labels.source} · {clock(draft.trim.durationMs)}</p>
		<div class="pair">
			{#each trimFields as field (field)}
				<Input label={field === 'startMs' ? labels.start : labels.end}
					type="number" min="0" max={draft.trim.durationMs} step="1" required
					value={Number.isNaN(draft.trim[field]) ? '' : String(draft.trim[field])}
					aria-invalid={trimInvalid} aria-describedby={trimInvalid ? uid + '-error' : undefined}
					oninput={event => {
						draft.trim[field] = event.currentTarget.valueAsNumber;
						publish();
					}} />
			{/each}
		</div>
		<p id="{uid}-error" role="alert">{#if trimInvalid}{labels.trimError}{/if}</p>
	</section>
</div>

<style>
	.editor, .pair {
		display: grid;
		gap: var(--space-3);
	}

	.pair { grid-template-columns: repeat(auto-fit, minmax(min(100%, 14ch), 1fr)); }

	section {
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-3);
	}

	h2 { margin: 0; font-size: var(--text-lg); }

	p {
		margin: var(--space-1) 0 var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	p[role="alert"] { color: var(--danger-fg); }
	p:empty { margin: 0; }
</style>

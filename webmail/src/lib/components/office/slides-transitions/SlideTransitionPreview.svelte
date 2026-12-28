<svelte:options runes={true} />

<script lang="ts">
	import { Button, Checkbox, Input, Select } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';
	import { copy } from './copy';
	import { advanceSeconds, categories, durationSeconds, validateTransition } from './transition';

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const options = $derived(categories.map(value => ({ value, label: labels.samples[value] })));

	let category = $state<string>('subtle');
	let duration = $state('1');
	let automatic = $state(false);
	let delay = $state('5');
	let systemReduced = $state(false);
	let preferStill = $state(false);
	let playing = $state(false);

	const reduced = $derived(systemReduced || preferStill);
	const result = $derived(validateTransition({
		category, duration, advanceAfter: automatic ? delay : null
	}));
	const transition = $derived(result.value);
	const summary = $derived.by(() => {
		if (!transition) {
			return [
				!result.category && labels.categoryError,
				result.invalidDuration && labels.durationError,
				result.invalidAdvance && labels.delayError
			].filter(Boolean).join(' ');
		}
		const timing = labels.timing(
			formatNumber(transition.durationMs / 1000),
			transition.advanceAfterMs === null ? null : formatNumber(transition.advanceAfterMs / 1000)
		);
		return labels.samples[transition.category] + ' ' + timing;
	});
	const status = $derived([
		summary, playing && labels.playing, systemReduced && labels.system, reduced && labels.still
	].filter(Boolean).join(' '));

	function stop() {
		playing = false;
	}

	$effect(() => {
		const media = window.matchMedia?.('(prefers-reduced-motion: reduce)');
		if (!media) return;
		const sync = () => {
			systemReduced = media.matches;
			if (media.matches) stop();
		};
		sync();
		media.addEventListener('change', sync);
		return () => media.removeEventListener('change', sync);
	});
</script>

<section lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{labels.title}</h2>
	<div class="fields">
		<Select label={labels.category} {options} bind:value={category} onchange={stop}
			aria-invalid={!result.category} aria-describedby={result.category ? undefined : uid + '-status'} />
		<Input label={labels.duration} type="number" required step="0.001"
			min={durationSeconds.min} max={durationSeconds.max} bind:value={duration} oninput={stop}
			error={result.invalidDuration ? labels.durationError : undefined} />
	</div>
	<Checkbox label={labels.automatic} bind:checked={automatic} onchange={stop} />
	{#if automatic}
		<Input label={labels.delay} type="number" required step="0.001"
			min={advanceSeconds.min} max={advanceSeconds.max} bind:value={delay} oninput={stop}
			error={result.invalidAdvance ? labels.delayError : undefined} />
	{/if}

	<div class="stage" role="img" aria-label={labels.preview} aria-describedby="{uid}-description"
		class:playing class:still={reduced} data-category={category}
		style:--preview-duration={transition ? transition.durationMs + 'ms' : undefined}
		onanimationend={stop}>
		<div class="slide before"></div>
		<div class="slide after"></div>
	</div>
	<p id="{uid}-description">{result.category ? labels.descriptions[result.category] : labels.categoryError}</p>
	<div class="actions">
		<Checkbox label={labels.reduce} checked={reduced} disabled={systemReduced}
			onchange={event => { preferStill = event.currentTarget.checked; stop(); }} />
		<Button disabled={!transition || reduced} onclick={() => { playing = !playing; }}>
			{playing ? labels.stop : labels.play}
		</Button>
	</div>
	<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true" class:error={!transition}>
		{status}
	</p>
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		font: var(--text-sm)/var(--leading-normal) var(--font-sans);
		overflow-wrap: anywhere;
	}
	h2, p { margin: 0; }
	h2 { font-size: var(--text-lg); font-weight: var(--weight-semibold); }
	p { color: var(--text-secondary); }
	.error { color: var(--danger-fg); }
	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 26ch), 1fr));
		gap: var(--space-3);
	}
	.actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
	}
	.stage {
		display: grid;
		place-items: center;
		overflow: hidden;
		border-radius: var(--radius-md);
		background: var(--surface-page);
	}
	.slide {
		position: relative;
		grid-area: 1 / 1;
		width: 100%;
		aspect-ratio: 16 / 9;
		background: var(--surface-selected);
		border: thin solid var(--border-default);
		border-radius: var(--radius-md);
	}
	.slide::before {
		content: '';
		position: absolute;
		top: 25%;
		left: 60%;
		height: 50%;
		aspect-ratio: 1;
		background: var(--accent);
		border-radius: var(--radius-md);
	}
	.before::before { left: 12%; border-radius: 50%; }
	.still { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-2); }
	.still .after { grid-column: 2; }
	.playing .slide, .playing .after::before {
		animation-duration: var(--preview-duration);
		animation-timing-function: var(--ease-out);
	}
	.playing[data-category='subtle'] .after { animation-name: fade; }
	.playing[data-category='exciting'] .after { animation-name: curtains; }
	.playing[data-category='dynamic'] .before { animation-name: exit; }
	.playing[data-category='dynamic'] .after { animation-name: enter; }
	.playing[data-category='morph'] .after::before { animation-name: morph; }

	@keyframes fade {
		from { opacity: 0; }
	}

	@keyframes curtains {
		from { clip-path: inset(0 50%); }
		to { clip-path: inset(0); }
	}

	@keyframes exit {
		to { transform: translateX(-100%); }
	}

	@keyframes enter {
		from { transform: translateX(100%); }
	}

	@keyframes morph {
		from { left: 12%; border-radius: 50%; }
	}

	@media (prefers-reduced-motion: reduce) {
		.stage.playing[data-category] .slide, .stage.playing[data-category] .slide::before { animation: none; }
	}

	@media (pointer: coarse), (max-width: 47.9375rem) {
		section :global(.sj-check) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.slide::before { border: thin solid; }
	}
</style>

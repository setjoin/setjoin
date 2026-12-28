<svelte:options runes={true} />

<script lang="ts">
	import { Button, Checkbox, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import type { ExchangeOofSettings } from '../ExchangeOofSchedulePanel.svelte';
	import { copy } from './copy';
	import { previewReply, scheduleWindow, senders, type Sender } from './preview';

	let { settings }: { settings: Readonly<ExchangeOofSettings> | null } = $props();

	const id = $props.id();
	const text = $derived(copy[$locale]);
	const options = $derived(senders.map(value => ({ value, label: text.senders[value] })));
	const bounds = $derived(settings && scheduleWindow(settings));
	const start = $derived(bounds?.kind === 'scheduled' ? bounds.start : '');
	const end = $derived(bounds?.kind === 'scheduled' ? bounds.end : '');
	const edges = ['start', 'end'] as const;

	// Body, audience and language edits keep the sample. A new window starts fresh.
	function newTrial(start: string, end: string) {
		const trial = $state({ start, end, receivedUtc: start, alreadyReplied: false });
		return trial;
	}

	const trial = $derived(newTrial(start, end));
	let sender = $state<Sender>('Internal');
	const result = $derived(previewReply(settings, {
		sender, receivedUtc: trial.receivedUtc, alreadyReplied: trial.alreadyReplied
	}));
</script>

<section class="preview" aria-labelledby="{id}-title">
	<header>
		<h2 id="{id}-title">{text.title}</h2>
		<p>{text.intro}</p>
	</header>

	{#if bounds?.kind === 'scheduled'}
		<div class="period">
			<div class="pair">
				{#each edges as edge (edge)}
					{@const instant = trial[edge]}
					<Button variant="secondary" onclick={() => { trial.receivedUtc = instant; }}>
						<span>
							{text[edge]}
							<time datetime={instant}>{instant}</time>
						</span>
					</Button>
				{/each}
			</div>
			<p>{text.range}</p>
		</div>

		<div class="pair">
			<Select label={text.sender} {options} bind:value={sender}
				onchange={() => { trial.alreadyReplied = false; }} />
			<Input label={text.received} mono bind:value={trial.receivedUtc}
				autocomplete="off" spellcheck={false}
				aria-invalid={result.kind === 'invalidTime'}
				aria-describedby={result.kind === 'invalidTime' ? id + '-result' : undefined} />
		</div>
		<Checkbox label={text.prior} bind:checked={trial.alreadyReplied} />
	{/if}

	<div class="result" id="{id}-result" role="status" aria-atomic="true">
		<strong>{text.results[result.kind]}</strong>
	</div>
	{#if 'body' in result}
		<p class="message" dir="auto">{result.body}</p>
	{/if}
</section>

<style>
	.preview,
	.pair {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		min-width: 0;
	}

	.preview {
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	h2 {
		margin: 0;
		font-size: var(--text-lg);
	}

	p {
		margin: var(--space-1) 0 0;
		color: var(--text-secondary);
	}

	.pair {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 32ch), 1fr));
	}

	.pair > :global(*) {
		min-width: 0;
	}

	.period :global(button) {
		height: auto;
		min-height: var(--touch-target-min);
		padding-block: var(--space-2);
		white-space: normal;
		text-align: start;
		justify-content: flex-start;
	}

	time {
		display: block;
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-regular);
	}

	.result {
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-default);
	}

	.message {
		margin: 0;
		max-width: 70ch;
		color: var(--text-primary);
		font-size: var(--text-md);
		white-space: pre-wrap;
	}

	@media (pointer: coarse), (width <= 767px) {
		.preview :global(.sj-check),
		.preview :global(select),
		.preview :global(.sj-input) {
			min-height: var(--touch-target-min);
		}

		.preview :global(.sj-select-caret) {
			bottom: calc(var(--select-chevron-offset) + (var(--touch-target-min) - var(--control-height)) / 2);
		}
	}

	@media (forced-colors: active) {
		.result {
			border-color: CanvasText;
		}
	}
</style>

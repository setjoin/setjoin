<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		aggregations, validateGridPivot,
		type GridPivotConfig, type PivotWorkbook
	} from './validator';

	let { workbook, config, onApply }: {
		workbook: PivotWorkbook;
		config: GridPivotConfig;
		onApply: (config: GridPivotConfig) => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	// A replaced configuration starts a new edit. A refreshed workbook revalidates the draft.
	let draft = $state<GridPivotConfig>({
		source: '', output: '', row: '', column: '', grouping: 'none',
		filter: '', value: '', aggregation: 'SUM', chartValues: '', chartCategories: ''
	});
	function configKey(value: GridPivotConfig) {
		return JSON.stringify([
			value.source, value.output, value.row, value.column, value.grouping,
			value.filter, value.value, value.aggregation, value.chartValues, value.chartCategories
		]);
	}
	let prevKey: string | undefined;
	let prevConfig: GridPivotConfig | undefined;
	let submission = $state.raw<{
		binding: string;
		phase: 'applying' | 'applied' | 'failed';
	} | null>(null);
	$effect.pre(() => {
		if (config === prevConfig) return;
		prevConfig = config;
		const key = configKey(config);
		const current = untrack(() => submission);
		if (current?.binding === key && current.phase === 'failed') submission = null;
		if (key === prevKey) return;
		prevKey = key;
		if (current?.binding !== key) submission = null;
		draft = { ...config };
	});
	const result = $derived(validateGridPivot(workbook, draft));
	const binding = $derived(result.ok ? configKey(result.config) : null);
	const pending = $derived(submission?.phase === 'applying');
	const phase = $derived(submission && (pending || submission.binding === binding) ? submission.phase : null);
	const sources = $derived(workbook.sources.map(item => item.range));

	// Keep an orphaned selection visible until the user explicitly replaces it.
	function options(current: string, choices: readonly string[], empty: string) {
		const values = [...choices, current].filter((v, i, all) => v && all.indexOf(v) === i);
		return [{ value: '', label: empty }, ...values.map(value => ({ value, label: value }))];
	}

	function feedback(key: keyof GridPivotConfig) {
		const invalid = !result.ok && result.field === key;
		return {
			'aria-invalid': invalid,
			'aria-describedby': invalid ? uid + '-status' : undefined
		};
	}

	async function apply() {
		const checked = result;
		if (!checked.ok || !binding || pending || phase === 'applied') return;
		const request = { binding, phase: 'applying' as const };
		submission = request;
		try {
			await onApply({ ...checked.config });
			if (submission === request) submission = { ...request, phase: 'applied' };
		} catch {
			if (submission === request) submission = { ...request, phase: 'failed' };
		}
	}
</script>

{#snippet field(key: 'row' | 'column' | 'filter' | 'value')}
	<Select
		label={labels.labels[key]}
		options={options(draft[key], result.fields, key === 'column' || key === 'filter' ? labels.none : labels.choose)}
		bind:value={draft[key]} disabled={pending || !result.fields.length}
		{...feedback(key)}
	/>
{/snippet}

{#snippet range(key: 'output' | 'chartValues' | 'chartCategories')}
	<Input
		mono label={labels.labels[key]} bind:value={draft[key]} disabled={pending}
		autocomplete="off" spellcheck={false} {...feedback(key)}
	/>
{/snippet}

<section lang={$locale} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{labels.title}</h2>
	<div class="pair">
		<Select
			label={labels.labels.source} options={options(draft.source, sources, labels.none)}
			bind:value={draft.source} disabled={pending} {...feedback('source')}
		/>
		{@render range('output')}
	</div>

	<fieldset>
		<legend>{labels.layout}</legend>
		<div class="pair">
			{@render field('row')}
			{@render field('filter')}
		</div>
		<div class="pair">
			{@render field('column')}
			<Select
				label={labels.labels.grouping}
				options={[{ value: 'none', label: labels.none }, { value: 'month', label: labels.month }]}
				bind:value={draft.grouping} disabled={pending} {...feedback('grouping')}
			/>
		</div>
		<div class="pair">
			{@render field('value')}
			<Select
				label={labels.labels.aggregation}
				options={aggregations.map(value => ({ value, label: labels[value] }))}
				bind:value={draft.aggregation} disabled={pending} {...feedback('aggregation')}
			/>
		</div>
	</fieldset>

	<fieldset>
		<legend>{labels.chart}</legend>
		<p>{labels.hint}</p>
		<div class="pair">
			{@render range('chartValues')}
			{@render range('chartCategories')}
		</div>
	</fieldset>

	<footer>
		<p id="{uid}-status" role="status" aria-live="polite" aria-atomic="true"
			class:invalid={!result.ok || phase === 'failed'}>
			{#if !result.ok}
				<strong>{labels.labels[result.field]}</strong> · {labels.issues[result.code]}
			{:else if phase}
				{labels[phase]}
			{:else}
				{labels.ready} · {labels[draft.aggregation]} ({draft.value}) · <bdi>{draft.chartValues}</bdi>
			{/if}
		</p>
		<Button disabled={!result.ok || pending || phase === 'applied'} aria-describedby="{uid}-status"
			onclick={() => void apply()}>{labels.apply}</Button>
	</footer>
</section>

<style>
	section, fieldset {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-inline-size: 0;
		gap: var(--space-3);
	}
	section {
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	h2, p, fieldset, legend {
		margin: 0;
		padding: 0;
	}
	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	fieldset {
		margin-block-start: var(--space-2);
		border: 0;
	}
	legend {
		padding-block-end: var(--space-2);
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	.pair {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--menu-min-width)), 1fr));
		gap: var(--space-3);
	}
	.pair > :global(*) {
		min-inline-size: 0;
	}
	p {
		color: var(--text-secondary);
	}
	footer {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
		padding-block-start: var(--space-2);
	}
	footer p {
		flex: 1 1 var(--menu-min-width);
	}
	.invalid {
		color: var(--danger-fg);
	}
</style>

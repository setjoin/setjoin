<svelte:options runes={true} />

<script lang="ts">
	import { Button, Checkbox, Input, Select } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';
	import {
		checkCalculation, checkLimits, checkSpill, checkTable, modes, previewSolver, rules
	} from './calc';
	import { copy } from './copy';

	const uid = $props.id();
	const text = $derived(copy[$locale]);

	function examples() {
		return {
			mode: 'auto', iterate: false, count: '100', tolerance: '0.001',
			spill: { anchor: 'B2', rows: '4', columns: '3', occupied: 'E2', reserved: 'B6:D6' },
			table: {
				name: text.exampleName, range: 'A1:B25', headers: text.exampleHeaders,
				kind: 'whole', min: '1', max: '100', choices: text.exampleList
			},
			sheet: { rows: '50000', columns: '20', cells: '1000000', memoryMiB: '128', work: '500000' },
			goal: { base: '20', rate: '5', target: '100', lower: '0', upper: '30' }
		};
	}

	let model = $state(examples());
	const calculation = $derived(checkCalculation(model.mode, model.count, model.tolerance, model.iterate));
	const modeHint = $derived(calculation.mode ? `${calculation.mode}Hint` as const : 'badMode');
	const spill = $derived(checkSpill(model.spill));
	const table = $derived(checkTable(model.table));
	const limits = $derived(checkLimits(model.sheet));
	const solution = $derived(previewSolver(model.goal));
	const objective = ['base', 'rate', 'target'] as const;
	const bounds = ['lower', 'upper'] as const;
</script>

<div class="preview">
	<div class="intro">
		<p>{text.intro}</p>
		<Button variant="secondary" onclick={() => { model = examples(); }}>{text.reset}</Button>
	</div>

	<section aria-labelledby={`${uid}-calc-title`}>
		<div>
			<h2 id={`${uid}-calc-title`}>{text.calculation}</h2>
			<p role="status" aria-atomic="true">{text[modeHint]}</p>
		</div>
		<div class="fields">
			<Select label={text.mode} bind:value={model.mode}
				options={modes.map((value) => ({ value, label: text[value] }))} />
			<Checkbox label={text.iterate} bind:checked={model.iterate} />
			{#if model.iterate}
				<Input label={text.count} bind:value={model.count} inputmode="numeric"
					error={calculation.countValid ? undefined : text.badCount} />
				<Input label={text.tolerance} bind:value={model.tolerance} inputmode="decimal"
					error={calculation.toleranceValid ? undefined : text.badTolerance} />
				<p class="wide">{text.example} · <strong>x = (x + 1) / 2</strong></p>
				<p class="result" class:issue={!calculation.example?.converged} role="status" aria-atomic="true">
					{#if calculation.example}
						{calculation.example.converged ? text.converged : text.notConverged}
						<strong>{formatNumber(calculation.example.step)}</strong>
					{:else}
						{!calculation.countValid ? text.badCount : !calculation.toleranceValid ? text.badTolerance : text.badMode}
					{/if}
				</p>
			{/if}
		</div>
	</section>

	<section aria-labelledby={`${uid}-spill-title`}>
		<div>
			<h2 id={`${uid}-spill-title`}>{text.spill}</h2>
			<p id={`${uid}-spill-help`}>{text.spillHint}</p>
		</div>
		<div class="fields">
			<div class="triple">
				<Input label={text.anchor} bind:value={model.spill.anchor} mono />
				<Input label={text.rows} bind:value={model.spill.rows} inputmode="numeric" />
				<Input label={text.columns} bind:value={model.spill.columns} inputmode="numeric" />
			</div>
			<Input label={text.occupied} bind:value={model.spill.occupied} aria-describedby={`${uid}-spill-help`} mono />
			<Input label={text.reserved} bind:value={model.spill.reserved} aria-describedby={`${uid}-spill-help`} mono />
			<p class="result" class:issue={spill.status !== 'clear'} role="status" aria-atomic="true">
				{#if spill.status === 'clear' || spill.status === 'blocked'}
					<strong>{spill.range}</strong>
				{/if}
				{text[spill.status]}
				{#if spill.status === 'blocked'}<strong>{spill.cell}</strong>{/if}
			</p>
		</div>
	</section>

	<section aria-labelledby={`${uid}-table-title`}>
		<div>
			<h2 id={`${uid}-table-title`}>{text.table}</h2>
			<p>{text.tableHint}</p>
		</div>
		<div class="fields">
			<Input label={text.name} bind:value={model.table.name} />
			<Input label={text.range} bind:value={model.table.range} mono />
			<Input label={text.headers} bind:value={model.table.headers} />
			<Select label={text.kind} bind:value={model.table.kind}
				options={rules.map((value) => ({ value, label: text[value] }))} />
			{#if model.table.kind === 'list'}
				<div class="wide"><Input label={text.choices} bind:value={model.table.choices} /></div>
			{:else}
				<Input label={text.min} bind:value={model.table.min} inputmode="decimal" />
				<Input label={text.max} bind:value={model.table.max} inputmode="decimal" />
			{/if}
			<p class="result" class:issue={table.status !== 'validRule'} role="status" aria-atomic="true">
				{text[table.status]}
				{#if table.status === 'validRule'}<strong>{table.reference}</strong>{/if}
			</p>
		</div>
	</section>

	<section aria-labelledby={`${uid}-limits-title`}>
		<div>
			<h2 id={`${uid}-limits-title`}>{text.limits}</h2>
			<p>{text.limitHint}</p>
		</div>
		<div class="budgets">
			{#each limits as item (item.metric)}
				<div class="budget">
					<Input label={text[item.metric]} bind:value={model.sheet[item.metric]} inputmode="numeric"
						aria-invalid={item.status === 'invalidMetric' || item.status === 'overCap'}
						aria-describedby={`${uid}-limit-${item.metric}`} />
					<p id={`${uid}-limit-${item.metric}`} class:issue={item.status === 'invalidMetric' || item.status === 'overCap'}
						class:warning={item.status === 'atCap'} role="status" aria-atomic="true">
						<span>{text.cap} {formatNumber(item.cap)}</span>
						<b>{text[item.status]}</b>
					</p>
				</div>
			{/each}
		</div>
	</section>

	<section aria-labelledby={`${uid}-solver-title`}>
		<div>
			<h2 id={`${uid}-solver-title`}>{text.solver}</h2>
			<p id={`${uid}-solver-help`}>{text.solverHint}</p>
		</div>
		<div class="fields">
			<p class="wide equation">{text.equation}</p>
			<div class="triple">
				{#each objective as field (field)}
					<Input label={text[field]} bind:value={model.goal[field]} aria-describedby={`${uid}-solver-help`} />
				{/each}
			</div>
			{#each bounds as field (field)}
				<Input label={text[field]} bind:value={model.goal[field]} aria-describedby={`${uid}-solver-help`} />
			{/each}
			<p class="result" class:issue={solution.status !== 'feasible'} role="status" aria-atomic="true">
				{text[solution.status]}
				{#if solution.status === 'feasible'}<strong>{formatNumber(solution.units)}</strong>{/if}
			</p>
		</div>
	</section>
</div>

<style>
	.preview {
		container-type: inline-size;
		font-variant-numeric: tabular-nums;
	}

	.intro {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding-block: var(--space-2) var(--space-5);
	}

	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 2fr);
		gap: var(--space-8);
		padding-block: var(--space-5);
		border-top: 1px solid var(--border-default);
	}

	h2 {
		margin: 0 0 var(--space-2);
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}

	p {
		margin: 0;
		max-width: 65ch;
		line-height: var(--leading-normal);
		color: var(--text-secondary);
	}

	.fields, .triple, .budget, .budgets {
		display: grid;
		gap: var(--space-3);
		align-items: end;
	}

	.fields, .budget { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	.fields > :global(*), .triple > :global(*), .budget > :global(*) { min-width: 0; }
	.fields :global(.sj-check) { min-height: var(--control-height); }
	.triple, .wide, .result { grid-column: 1 / -1; }
	.triple { grid-template-columns: repeat(3, minmax(0, 1fr)); }
	.equation { font-weight: var(--weight-medium); }

	.budget p {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-1) var(--space-2);
		padding-block: var(--space-1);
		font-size: var(--text-sm);
	}

	.budget span { color: var(--text-secondary); }
	.budget b { font-weight: var(--weight-semibold); }

	.result {
		max-width: none;
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		color: var(--success-fg);
		background: var(--success-bg);
	}

	.result::before {
		content: "";
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: currentcolor;
	}

	strong { font-family: var(--font-mono); }
	.issue { color: var(--danger-fg); }
	.result.issue { background: var(--danger-bg); }
	.warning { color: var(--warning-fg); }

	@container (max-width: 46rem) {
		section {
			grid-template-columns: minmax(0, 1fr);
			gap: var(--space-3);
		}
	}

	@container (max-width: 29rem) {
		.fields, .triple { grid-template-columns: minmax(0, 1fr); }
		.budget p { display: grid; }
	}

	@media (pointer: coarse), (max-width: 767px) {
		.fields :global(.sj-check) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		section { border-color: ButtonBorder; }
		.result { border: 1px solid CanvasText; }
	}
</style>

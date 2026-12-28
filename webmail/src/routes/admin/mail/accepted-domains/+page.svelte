<svelte:options runes={true} />

<script lang="ts">
	import { Checkbox, Input, Select, Textarea } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { modes, previewRouting, scenarios, type Draft, type Phase } from './routing';

	const phases = ['before', 'after'] as const;
	const labels = $derived(copy[$locale]);
	const options = $derived([
		{ value: '', label: labels.choose },
		...modes.map((value) => ({ value, label: labels.mode[value] }))
	]);

	let draft = $state.raw<Draft>({
		domains: '',
		before: { mode: '', host: '' },
		after: { mode: '', host: '' }
	});
	let confirmed = $state(false);

	function edit(patch: Partial<Draft>) {
		confirmed = false;
		draft = { ...draft, ...patch };
	}

	function changeMode(phase: Phase, mode: string) {
		// Never carry a previous mode's destination into a new relay policy.
		edit({ [phase]: { mode, host: '' } });
	}

	const preview = $derived(previewRouting(draft, confirmed));
	const domainError = $derived(preview.status === 'invalid' && preview.field === 'domains'
		&& preview.line && draft.domains
		? `${labels.line(preview.line)} · ${labels.errors[preview.problem]}` : '');

	function hostError(phase: Phase) {
		return preview.status === 'invalid' && preview.field === phase && preview.problem !== 'missingMode'
			? labels.errors[preview.problem] : '';
	}
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

<div class="planner" lang={$locale}>
	<header>
		<h1>{labels.title}</h1>
		<p>{labels.intro}</p>
	</header>

	<div class="fields" spellcheck={false}>
		<Textarea
			label={labels.domains}
			hint={labels.hint}
			error={domainError}
			value={draft.domains}
			oninput={(event) => edit({ domains: event.currentTarget.value })}
			required
		/>
		<div class="phases">
			{#each phases as phase (phase)}
				{@const input = draft[phase]}
				{@const mode = modes.find((value) => value === input.mode)}
				<div class="phase">
					<Select
						label={labels[phase]}
						{options}
						value={input.mode}
						onchange={(event) => changeMode(phase, event.currentTarget.value)}
						aria-describedby={mode ? `mode-${phase}` : undefined}
						required
					/>
					{#if mode}
						<p id={`mode-${phase}`}>{labels.explanation[mode]}</p>
						{#if mode !== 'Authoritative'}
							<Input
								label={phase === 'before' ? labels.beforeHost : labels.afterHost}
								value={input.host}
								hint={labels.errors.invalidHost}
								error={input.host ? hostError(phase) : ''}
								oninput={(event) => edit({ [phase]: { ...input, host: event.currentTarget.value } })}
								autocomplete="off"
								spellcheck={false}
								mono
								required
							/>
						{/if}
					{/if}
				</div>
			{/each}
		</div>
		{#if preview.status === 'confirmationRequired' || (preview.status === 'ready' && preview.changed)}
			<Checkbox label={labels.approval} bind:checked={confirmed} />
		{/if}
	</div>

	<section aria-labelledby="preview-heading">
		<h2 id="preview-heading">{labels.preview}</h2>
		<p role="status" aria-atomic="true">
			{#if preview.status === 'invalid'}
				{#if preview.field === 'domains'}
					{domainError || labels.start}
				{:else if preview.problem === 'missingMode'}
					{labels.errors.missingMode}
				{:else}
					{labels[preview.field]} · {labels.errors[preview.problem]}
				{/if}
			{:else if preview.status === 'confirmationRequired'}
				{labels.pending}
			{:else}
				{preview.changed ? labels.ready : labels.unchanged}
			{/if}
		</p>
		{#if preview.status === 'ready'}
			{@const result = preview}
			<p class="domains" id="preview-domains">{result.domains.join(', ')}</p>
			<table aria-labelledby="preview-heading" aria-describedby="preview-domains">
				<thead>
					<tr>
						<th scope="col">{labels.recipient}</th>
						{#each phases as phase (phase)}
							<th scope="col">{labels[phase]}<span>{labels.mode[result[phase].mode]}</span></th>
						{/each}
					</tr>
				</thead>
				<tbody>
					{#each scenarios as scenario (scenario)}
						<tr>
							<th scope="row">{labels.scenario[scenario]}</th>
							{#each phases as phase (phase)}
								{@const policy = result[phase]}
								{@const outcome = policy.delivery[scenario]}
								<td class:changed={phase === 'after' && (outcome !== result.before.delivery[scenario]
									|| (outcome === 'relay' && policy.host !== result.before.host))}>
									{labels.delivery[outcome]}
									{#if outcome === 'relay'}<bdi>{policy.host}</bdi>{/if}
								</td>
							{/each}
						</tr>
					{/each}
				</tbody>
			</table>
		{/if}
	</section>
</div>

<style>
	.planner {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-5);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	h1,
	h2 {
		font-weight: var(--weight-semibold);
		line-height: var(--leading-snug);
		margin-block-end: var(--space-1);
	}
	h1 { font-size: var(--text-2xl); }
	h2 { font-size: var(--text-lg); }
	p { color: var(--text-secondary); }
	.fields {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	.phases {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--sidebar-width)), 1fr));
		gap: var(--space-4);
	}
	.phase {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		min-width: 0;
	}
	.phase p { font-size: var(--text-sm); }
	.phase :global(.sj-field) { margin-block-start: auto; }
	.fields :global(.sj-check) { min-height: var(--touch-target-min); }
	.domains,
	bdi {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
	}
	.domains { margin-block: var(--space-2); }
	bdi { display: block; }
	table {
		width: 100%;
		table-layout: fixed;
		border-collapse: collapse;
		background: var(--surface-card);
		font-size: var(--text-sm);
	}
	th,
	td {
		border-block: 1px solid var(--border-default);
		text-align: start;
		vertical-align: top;
		padding: var(--space-2);
	}
	th { font-weight: var(--weight-medium); }
	thead th { background: var(--surface-sunken); }
	th span {
		display: block;
		font-weight: var(--weight-regular);
		color: var(--text-secondary);
	}
	.changed {
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
		font-weight: var(--weight-semibold);
	}
</style>

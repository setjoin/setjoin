<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		driveCases, teamsCases, mappingCases, ownerCases, previewPreflight,
		type Counts, type Preview
	} from './preflight';

	const labels = $derived(copy[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const dates = $derived(new Intl.DateTimeFormat($locale, { dateStyle: 'medium', timeZone: 'UTC' }));
	let drive = $state<Preview['drive']>('external');
	let teams = $state<Preview['teams']>('partial');
	let mapping = $state<Preview['mapping']>('stable');
	let owner = $state<Preview['owner']>('pending');
	const report = $derived(previewPreflight({ drive, teams, mapping, owner }));
	const identities = $derived(report.identities);
	const item = $derived(identities.dispositions[0]);
	const itemResult = $derived.by(() => {
		if (item.disposition === 'source-read-only') return labels.sourceOnly;
		if (item.issue === 'explicit-block') return labels.explicitBlock;
		if (item.issue === 'invalid-custody') return labels.needsCustody;
		if (item.issue === 'pending') return labels.needsDecision;
		return labels.needsMapping;
	});
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

{#snippet counts(values: Counts | null)}
	{#if values}
		<dl class="counts">
			<div><dt>{labels.blockers}</dt><dd>{numbers.format(values.blockers)}</dd></div>
			<div><dt>{labels.warnings}</dt><dd>{numbers.format(values.warnings)}</dd></div>
		</dl>
	{:else}
		<p>{labels.unavailable}</p>
	{/if}
{/snippet}

{#snippet findings(values: Counts | null, blocker: string, warning: string, clear: string)}
	{#if values}
		{#if values.blockers}
			<p><Badge dot variant="danger" label={labels.blocker} /> {blocker}</p>
		{/if}
		{#if values.warnings}
			<p><Badge dot variant="warning" label={labels.warning} /> {warning}</p>
		{/if}
		{#if !values.blockers && !values.warnings}
			<p>{clear}</p>
		{/if}
	{/if}
{/snippet}

<div class="preflight">
	<h1>{labels.title}</h1>
	<p class="intro">{labels.intro}</p>

	<div class="report">
		<div class="summary" role="status" aria-atomic="true">
			<Badge dot variant={report.blocked ? 'danger' : 'info'}
				label={report.blocked ? labels.blocked : labels.clear} />
			{@render counts(report.totals)}
		</div>

		<section aria-labelledby="drive-heading">
			<header>
				<h2 id="drive-heading">{labels.driveTitle}</h2>
				{@render counts(report.drive)}
			</header>
			<div class="row">
				<Select label={labels.driveLabel} bind:value={drive} aria-describedby="drive-review"
					options={driveCases.map(value => ({ value, label: labels[value] }))} />
				<div id="drive-review">
					{@render findings(report.drive, labels.linkRisk, labels.cloudRisk, labels.driveClear)}
				</div>
			</div>
		</section>

		<section aria-labelledby="teams-heading">
			<header>
				<h2 id="teams-heading">{labels.teamsTitle}</h2>
				{@render counts(report.teams)}
			</header>
			<div class="row">
				<Select label={labels.teamsLabel} bind:value={teams} aria-describedby="teams-review"
					options={teamsCases.map(value => ({ value, label: labels[value] }))} />
				<div id="teams-review">
					{@render findings(report.teams, labels.historyRisk, labels.editRisk, labels.teamsClear)}
				</div>
			</div>
		</section>

		<section aria-labelledby="mapping-heading">
			<header>
				<h2 id="mapping-heading">{labels.identityTitle}</h2>
				{@render counts(identities.counts)}
			</header>
			<div class="row">
				<Select label={labels.mappingLabel} bind:value={mapping} aria-describedby="mapping-review"
					options={mappingCases.map(value => ({ value, label: labels[value] }))} />
				<div>
					<p id="mapping-review">
						{identities.mappings.some(row => row.issue) ? labels.conflict : labels.mapped}
					</p>
					<table aria-labelledby="mapping-heading">
						<thead>
							<tr><th scope="col">{labels.source}</th><th scope="col">{labels.target}</th></tr>
						</thead>
						<tbody>
							{#each identities.mappings as row, slot (slot)}
								<tr>
									<td><code>{row.sourceId}</code></td>
									<td>
										{#if row.targetId}
											<code>{row.targetId}</code>
										{:else}
											<Badge dot variant="danger" label={labels.rejected} />
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
			<h3>{labels.itemTitle}</h3>
			<div class="row">
				<Select label={labels.ownerLabel + ' ' + item.itemId} bind:value={owner}
					aria-describedby="item-review"
					options={ownerCases.map(value => ({ value, label: labels[value] }))} />
				<div id="item-review" aria-live="polite">
					<p>{itemResult}</p>
					{#if item.custody}
						<dl>
							<div><dt>{labels.custodian}</dt><dd>{item.custody.custodianId}</dd></div>
							<div>
								<dt>{labels.review}</dt>
								<dd><time datetime={item.custody.reviewOn}>{dates.format(Date.parse(item.custody.reviewOn))}</time></dd>
							</div>
						</dl>
					{/if}
				</div>
			</div>
		</section>
	</div>
</div>

<style>
	.preflight {
		container-type: inline-size;
		overflow-wrap: anywhere;
	}
	h1, h2, h3, p, dl, dd {
		margin: 0;
	}
	h1, h2, h3 {
		font-weight: var(--weight-semibold);
		line-height: var(--leading-snug);
	}
	h1 {
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-display);
	}
	h2 {
		font-size: var(--text-lg);
	}
	h3 {
		font-size: var(--text-md);
		margin-top: var(--space-5);
	}
	p, dt, th {
		color: var(--text-secondary);
	}
	.intro {
		margin: var(--space-2) 0 var(--space-5);
		max-width: 75ch;
	}
	.report {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	.summary, section {
		padding: var(--space-4) var(--space-5);
	}
	.summary, header, dl, dl div {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-5);
	}
	.summary, header {
		justify-content: space-between;
	}
	section, td {
		border-top: 1px solid var(--border-subtle);
	}
	.row {
		display: grid;
		grid-template-columns: minmax(0, 2fr) minmax(0, 3fr);
		align-items: start;
		gap: var(--space-3) var(--space-6);
		margin-top: var(--space-3);
		font-size: var(--text-sm);
	}
	.row > * {
		min-width: 0;
	}
	p + p, p + dl {
		margin-top: var(--space-1);
	}
	dl, table {
		font-size: var(--text-sm);
	}
	dl div {
		gap: var(--space-2);
	}
	dd, code {
		font-family: var(--font-mono);
		font-variant-numeric: tabular-nums;
	}
	.counts dd {
		font-weight: var(--weight-semibold);
	}
	.summary dd {
		font-size: var(--text-lg);
	}
	table {
		width: 100%;
		border-collapse: collapse;
		margin-top: var(--space-2);
		text-align: start;
	}
	th, td {
		padding: var(--space-1) var(--space-2) var(--space-1) 0;
		text-align: start;
	}
	th {
		font-weight: var(--weight-medium);
	}

	@container (max-width: 680px) {
		.row {
			grid-template-columns: minmax(0, 1fr);
		}
		.summary, section {
			padding: var(--space-3);
		}
	}
</style>

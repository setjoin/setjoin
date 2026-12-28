<svelte:options runes={true} />

<script lang="ts">
	import { Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { previewPolicy, sampleDirectory, sampleTenant, scenarios, type Scenario } from './preview';

	const labels = $derived(copy[$locale]);
	let mailbox = $state('alex');
	let scenario = $state<Scenario>('isolated');
	const directory = $derived(sampleDirectory(scenario));
	const preview = $derived(previewPolicy(directory, sampleTenant, mailbox));
	const mailboxes = $derived([
		{ value: 'alex', label: labels.north },
		{ value: 'lea', label: labels.south }
	]);
	const checks = $derived(scenarios.map(value => ({ value, label: labels.scenarios[value] })));
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

<div class="preview" lang={$locale}>
	<header>
		<h1>{labels.title}</h1>
		<p>{labels.intro}</p>
	</header>

	<div class="controls">
		<Select label={labels.mailbox} options={mailboxes} bind:value={mailbox} />
		<Select label={labels.scenario} options={checks} bind:value={scenario} />
	</div>

	<div class="result">
		<div role="status" aria-atomic="true">
			{#if preview.ok}
				<p class="outcome">{labels.passed}</p>
				<h2>{labels.assignment} <code>{preview.policyId}</code></h2>
			{:else}
				<h2 class="outcome blocked">{labels.blocked}</h2>
				<p>{labels.reasons[preview.reason]}</p>
				<p>{labels.recover}</p>
			{/if}
		</div>

		{#if preview.ok}
			<dl>
				{#each preview.lists as list (list.kind)}
					<div class="list">
						<dt>
							{labels.listNames[list.kind]}
							<code>{list.id}</code>
						</dt>
						<dd>
							{#if list.memberIds.length}
								<ul aria-label={labels.listNames[list.kind]}>
									{#each list.memberIds as id (id)}
										<li>{labels.names[id]}</li>
									{/each}
								</ul>
							{:else}
								{labels.empty}
							{/if}
						</dd>
					</div>
				{/each}
			</dl>
		{/if}
	</div>
</div>

<style>
	.preview {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-5);
		color: var(--text-primary);
		overflow-wrap: anywhere;
		container-type: inline-size;
	}
	h1, h2, p, dl, dd, ul {
		margin: 0;
	}
	h1, h2 {
		font-weight: var(--weight-semibold);
		line-height: var(--leading-snug);
	}
	h1 {
		font-size: var(--text-2xl);
	}
	h2 {
		font-size: var(--text-lg);
	}
	p {
		color: var(--text-secondary);
	}
	header, [role="status"] {
		display: grid;
		gap: var(--space-2);
	}
	header p {
		max-width: 68ch;
	}
	.controls, .list {
		display: grid;
		grid-template-columns: minmax(0, 2fr) minmax(0, 3fr);
		gap: var(--space-4);
	}
	.result {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding-inline: var(--space-5);
	}
	[role="status"] {
		padding-block: var(--space-4);
	}
	.outcome {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		font-weight: var(--weight-medium);
		color: var(--success-fg);
	}
	.outcome::before {
		content: "";
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	.blocked {
		color: var(--danger-fg);
	}
	.list {
		align-items: center;
		padding-block: var(--space-4);
		border-top: 1px solid var(--border-default);
	}
	dt {
		display: grid;
		gap: var(--space-1);
		font-weight: var(--weight-medium);
	}
	code {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
		font-weight: var(--weight-regular);
		color: var(--text-secondary);
	}
	h2 code {
		margin-inline-start: var(--space-2);
		color: var(--text-accent);
	}
	ul {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-5);
		padding: 0;
		list-style: none;
	}

	@container (max-width: 38rem) {
		.controls, .list {
			grid-template-columns: minmax(0, 1fr);
		}
		.list {
			gap: var(--space-2);
		}
		.result {
			padding-inline: var(--space-3);
		}
	}

	@media (forced-colors: active) {
		.result, .list {
			border-color: currentcolor;
		}
	}
</style>

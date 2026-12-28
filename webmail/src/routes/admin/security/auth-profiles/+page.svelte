<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Select, Table } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { previewProfiles, snapshotMs, type Scenario } from './authProfiles';
	import { copy, tlsLabel } from './copy';

	const labels = $derived(copy[$locale]);
	const date = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeZone: 'UTC' });
	});
	let scenario = $state<Scenario>('mixed');
	const options = $derived(Object.entries(labels.scenarios).map(([value, label]) => ({ value, label })));
	const rows = $derived(previewProfiles(scenario));
	const blocked = $derived(rows.filter((row) => row.blockers.length > 0).length);
	const columns = $derived([
		{ key: 'protocol', label: labels.protocol },
		{ key: 'result', label: labels.result, width: '30%' },
		{ key: 'transport', label: labels.transport, width: '24%' },
		{ key: 'expires', label: labels.expires },
		{ key: 'generation', label: labels.generation, mono: true }
	]);
</script>

<svelte:head>
	<title>{labels.title} · {labels.preview}</title>
</svelte:head>

<section lang={$locale} aria-labelledby="profiles-title">
	<header>
		<div class="line">
			<h1 id="profiles-title">{labels.title}</h1>
			<Badge variant="accent" label={labels.preview} />
		</div>
		<p>{labels.intro}</p>
		<p class="policy">{labels.policy}</p>
	</header>

	<div class="report">
		<div class="controls">
			<div>
				<h2>{labels.results}</h2>
				<p>{labels.snapshot} · {date.format(snapshotMs)}</p>
			</div>
			<Select label={labels.scenario} {options} bind:value={scenario} />
		</div>
		<div class="line" role="status" aria-atomic="true">
			<strong>{labels.blocked} {blocked}</strong>
			<span>{labels.passed} {rows.length - blocked}</span>
		</div>
		<p>{labels.generationHint}</p>

		<Table {columns} {rows} rowKey={(row) => row.protocol} scrollLabel={labels.results}>
			{#snippet cell(row, column)}
				{#if column.key === 'protocol'}
					<strong>{labels.protocols[row.protocol]}</strong>
					<p>{labels.mechanisms[row.mechanism]}</p>
				{:else if column.key === 'result'}
					{#if row.blockers.length}
						<Badge dot variant="danger" label={labels.blocked} />
						{#each row.blockers as blocker (blocker)}
							<p class="reason">{labels.blockers[blocker]}</p>
						{/each}
					{:else}
						<Badge dot variant="success" label={labels.passed} />
					{/if}
				{:else if column.key === 'transport'}
					{#if row.tlsVersion === null}
						{labels.plaintext}
					{:else}
						{tlsLabel} {row.tlsVersion}
						<code>{row.cipher ?? labels.unavailable}</code>
					{/if}
				{:else if column.key === 'expires'}
					<span class:expired={row.blockers.includes('certificateExpired')}>
						{row.certificateExpiresAt === null ? labels.unavailable : date.format(row.certificateExpiresAt)}
					</span>
				{:else if column.key === 'generation'}
					{row.sessionGeneration ?? labels.unavailable} / {row.revocationGeneration ?? labels.unavailable}
				{/if}
			{/snippet}
		</Table>
	</div>
</section>

<style>
	section {
		color: var(--text-primary);
		line-height: var(--leading-normal);
	}

	header,
	.report {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}

	.line,
	.controls {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
	}

	.controls {
		justify-content: space-between;
		align-items: end;
	}

	h1,
	h2,
	p {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-display);
		overflow-wrap: anywhere;
	}

	h2 {
		font-size: var(--text-lg);
	}

	p,
	code {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		white-space: normal;
	}

	.policy {
		max-width: 85ch;
		color: var(--text-primary);
		font-size: var(--text-md);
	}

	.report {
		margin-top: var(--space-5);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
	}

	.reason,
	code {
		margin-top: var(--space-1);
		min-width: 16ch;
		overflow-wrap: anywhere;
	}

	code {
		display: block;
		font-family: var(--font-mono);
	}

	.expired {
		color: var(--danger-fg);
		font-weight: var(--weight-semibold);
	}

	@media (forced-colors: active) {
		.report {
			border-color: currentcolor;
		}
	}
</style>

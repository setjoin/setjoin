<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { localize } from './copy';
	import { summarizeDirectory, type DirectorySnapshot, type LeavePreview } from './hrLeave';
	import LeavePlanner from './LeavePlanner.svelte';

	interface Props {
		enabled?: boolean;
		snapshot?: DirectorySnapshot | null;
		/** Local Calendar preview only. This component never submits a request. */
		onpreview?: (entry: LeavePreview) => void;
	}

	let { enabled = false, snapshot = null, onpreview }: Props = $props();
	const copy = $derived(localize($locale));
	const directory = $derived(
		enabled === true && typeof snapshot?.scopeKey === 'string' && snapshot.scopeKey.trim()
			? summarizeDirectory(snapshot.employees)
			: null
	);
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={copy.title}>
		<Card title={copy.title}>
			{#snippet actions()}
				<Badge label={copy.preview} variant="accent" />
			{/snippet}
			{#if !directory || !snapshot}
				<p role="status">{copy.unavailable}</p>
			{:else if !directory.byId.size}
				<p role="status">{copy.empty}</p>
			{:else}
				<dl>
					<div><dt>{copy.employees}</dt><dd>{copy.count(directory.byId.size)}</dd></div>
					<div><dt>{copy.departments}</dt><dd>{copy.count(directory.departmentCount)}</dd></div>
					<div><dt>{copy.managers}</dt><dd>{copy.count(directory.managerCount)}</dd></div>
				</dl>
				{#key snapshot.scopeKey}
					<LeavePlanner {directory} snapshot={enabled === true ? snapshot : null} {copy} {onpreview} />
				{/key}
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	dl, dl div {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-2);
	}

	dl {
		column-gap: var(--space-6);
		margin: 0 0 var(--space-4);
	}

	dt, p {
		color: var(--text-secondary);
	}

	dd, p {
		margin: 0;
	}

	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
	}
</style>

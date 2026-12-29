<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Input, Select } from '$lib/components/ui';
	import type { localize } from './copy';
	import {
		hasBalance, reportingLine, summarizeDirectory, validateLeave,
		type Directory, type DirectorySnapshot, type LeavePreview,
	} from './hrLeave';

	interface Props {
		directory: Directory;
		snapshot: DirectorySnapshot | null;
		copy: ReturnType<typeof localize>;
		onpreview?: (entry: LeavePreview) => void;
	}

	let { directory, snapshot, copy, onpreview }: Props = $props();
	// The parent keys this planner by scope. A pending click belongs to the original scope.
	const draftScope = untrack(() => snapshot?.scopeKey);
	const statusId = $props.id();
	let employeeId = $state('');
	let first = $state('');
	let last = $state('');

	const options = $derived([
		{ value: '', label: copy.choose },
		...Array.from(directory.byId.values(), (person) => ({
			value: person.id,
			label: [person.name, person.department, person.jobTitle].filter(Boolean).join(' · '),
		})),
	]);
	const employee = $derived(directory.byId.get(employeeId));
	const line = $derived(employee && reportingLine(directory, employee.id));
	const reports = $derived(directory.reports.get(employeeId) ?? []);
	const result = $derived(employee && validateLeave(employee, first, last));
	const status = $derived.by(() => {
		if (!result) return '';
		if (result.ok) {
			const { days, remainingDays } = result.preview;
			return copy.valid(copy.days(days), copy.days(remainingDays));
		}
		if (result.reason === 'insufficient') {
			return copy.insufficient(copy.days(result.days), copy.days(result.shortfall));
		}
		return result.reason === 'unavailable' ? copy.noBalance : copy[result.reason];
	});

	function clearDates() {
		first = '';
		last = '';
	}

	$effect.pre(() => {
		if (employeeId && !employee) {
			employeeId = '';
			clearDates();
		}
	});

	function preview() {
		if (!onpreview || !snapshot || snapshot.scopeKey !== draftScope) return;
		const selected = summarizeDirectory(snapshot.employees)?.byId.get(employeeId);
		if (!selected || !result?.ok) return;
		const current = validateLeave(selected, first, last);
		if (current.ok) onpreview(current.preview);
	}
</script>

<Select label={copy.employee} {options} bind:value={employeeId} onchange={clearDates} />

{#if employee}
	<div class="columns">
		<div class="team">
			<h3>{copy.line}</h3>
			{#if line}
				<ol aria-label={copy.line}>
					{#each line as person (person.id)}
						<li>
							<bdi class:selected={person.id === employeeId}>{person.name}</bdi>
							<span>{person.jobTitle}</span>
						</li>
					{/each}
				</ol>
				<h3>{copy.reports}</h3>
				{#if reports.length}
					<ul aria-label={copy.reports}>
						{#each reports as report (report.id)}
							<li><bdi>{report.name}</bdi> <span>{report.jobTitle}</span></li>
						{/each}
					</ul>
				{:else}
					<p>{copy.none}</p>
				{/if}
			{:else}
				<p>{copy.noLine}</p>
			{/if}
		</div>

		<div class="leave">
			<h3>{copy.leave}</h3>
			<p>{copy.policy}</p>
			{#if hasBalance(employee)}
				<p>{copy.available} <strong>{copy.days(employee.availableDays)}</strong></p>
			{/if}
			<div class="dates">
				<Input type="date" label={copy.first} bind:value={first} aria-describedby={statusId} />
				<Input type="date" label={copy.last} bind:value={last} aria-describedby={statusId} />
			</div>
			<div
				id={statusId}
				role="status"
				aria-atomic="true"
				class:invalid={result && !result.ok && result.reason !== 'incomplete'}
			>
				{#if result?.ok}
					<strong>{copy.range(first, last)}</strong>
				{/if}
				{status}
			</div>
			{#if onpreview}
				<div><Button disabled={!result?.ok} onclick={preview}>{copy.action}</Button></div>
			{/if}
		</div>
	</div>
{/if}

<style>
	.columns, .dates {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--datetime-picker-min-width)), 1fr));
		gap: var(--space-3);
	}

	.columns {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--drawer-width-compact)), 1fr));
		gap: var(--space-5);
		margin-block-start: var(--space-5);
	}

	.team, .leave {
		display: grid;
		align-content: start;
		gap: var(--space-2);
		min-inline-size: 0;
	}

	h3, p, ol, ul {
		margin: 0;
	}

	h3, strong, .selected {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	ol, ul {
		padding-inline-start: var(--space-5);
	}

	ol {
		margin-block-end: var(--space-2);
	}

	li + li {
		margin-block-start: var(--space-2);
	}

	span, p {
		color: var(--text-secondary);
	}

	[role='status'] {
		display: grid;
		gap: var(--space-1);
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		font-variant-numeric: tabular-nums;
	}

	.invalid {
		color: var(--danger-fg);
		background: var(--danger-bg);
	}
</style>

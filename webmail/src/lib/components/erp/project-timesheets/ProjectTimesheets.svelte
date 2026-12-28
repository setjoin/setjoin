<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Select } from '$lib/components/ui';
	import { formatNumber, locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		capHundredths,
		taskChoices,
		validateTimesheet,
		type TimesheetEntry,
		type TimesheetProject,
		type TimesheetScope
	} from './timesheet';

	interface Props {
		enabled?: boolean;
		/** Supply the current scope and its authorized project snapshot together. */
		scope?: TimesheetScope | null;
		project?: TimesheetProject | null;
		onPreview?: (entry: TimesheetEntry) => void;
	}

	function emptyDraft(scopeKey: string | null, lostTask = false) {
		return {
			scopeKey,
			lostTask,
			taskId: '',
			workDate: '',
			hours: '',
			billableHours: '0',
			previewed: false
		};
	}

	let { enabled = false, scope, project, onPreview }: Props = $props();
	let draft = $state(emptyDraft(null));
	const statusId = $props.id();
	const labels = $derived(copy[$locale]);
	const scopeKey = $derived.by(() => {
		if (!enabled || !scope || !project) return null;
		const keys = [scope.companyId, scope.identityId, scope.capabilityKey, scope.scopeKey, project.id];
		return keys.every((key) => key?.trim()) ? JSON.stringify(keys) : null;
	});
	const choices = $derived(project && scopeKey ? taskChoices(project) : null);
	const tasks = $derived(choices?.available ?? []);
	const options = $derived([
		{ value: '', label: labels.choose },
		...tasks.map((task) => ({ value: task.id, label: task.title }))
	]);
	const result = $derived(
		project && scopeKey && draft.scopeKey === scopeKey ? validateTimesheet(draft, project) : null
	);
	const error = $derived(result && !result.ok ? result.error : null);
	const billingError = $derived(error === 'billable' || error === 'overHours' || error === 'overCap');
	const capHint = $derived.by(() => {
		const cap = project?.billableCap;
		if (cap === undefined || capHundredths(cap) === null) return undefined;
		return `${labels.cap} ${formatNumber(cap)} h`;
	});
	const status = $derived.by(() => {
		if (!scopeKey) return labels.noProject;
		if (draft.lostTask || (!tasks.length && choices?.hasRevoked)) return labels.revoked;
		if (!tasks.length) return labels.noTasks;
		if (!result) return labels.task;
		if (!result.ok) return labels[result.error];
		if (!draft.previewed) return labels.ready;

		const { workDate, hours, billableHours, noteSetTaskId } = result.entry;
		const task = tasks.find((item) => item.id === noteSetTaskId);
		const day = new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC',
			dateStyle: 'long'
		}).format(Date.parse(`${workDate}T00:00:00Z`));
		return [
			labels.preview,
			task?.title,
			day,
			`${formatNumber(hours)} h`,
			`${formatNumber(billableHours)} ${labels.billableUnit}`
		].join(' · ');
	});

	function edit() {
		draft.previewed = false;
	}

	// A refreshed snapshot in the same scope keeps the draft only while its link is valid.
	$effect.pre(() => {
		if (draft.scopeKey !== scopeKey) {
			draft = emptyDraft(scopeKey);
		} else if (draft.taskId && !tasks.some((task) => task.id === draft.taskId)) {
			draft = emptyDraft(scopeKey, true);
		} else if (!tasks.length && (draft.workDate || draft.hours || draft.billableHours !== '0')) {
			// Hours can be entered before a task is selected.
			draft = emptyDraft(scopeKey);
		} else if (draft.taskId && draft.lostTask) {
			draft.lostTask = false;
		}
	});

	function preview(event: SubmitEvent) {
		event.preventDefault();
		if (!enabled || !result?.ok) return;
		const entry = result.entry;
		draft.previewed = true;
		onPreview?.({ ...entry });
	}
</script>

{#if enabled}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<form novalidate onsubmit={preview} oninput={edit} onchange={edit}>
				{#if project && scopeKey}
					<div>
						<strong>{project.name}</strong>
						<p>{labels.notice}</p>
					</div>
					{#if tasks.length}
						{#if choices?.hasRevoked && !draft.lostTask}
							<p>{labels.revoked}</p>
						{/if}
						<Select
							label={labels.taskLabel}
							{options}
							bind:value={draft.taskId}
							required
							aria-describedby={error === 'task' ? statusId : undefined}
						/>
						<div class="fields">
							<Input
								type="date"
								label={labels.dateLabel}
								bind:value={draft.workDate}
								required
								aria-describedby={error === 'date' ? statusId : undefined}
							/>
							<Input
								inputmode="decimal"
								label={labels.hoursLabel}
								bind:value={draft.hours}
								required
								aria-invalid={error === 'hours' && !!draft.hours}
								aria-describedby={error === 'hours' ? statusId : undefined}
							/>
							<Input
								inputmode="decimal"
								label={labels.billableLabel}
								bind:value={draft.billableHours}
								required
								hint={capHint}
								aria-invalid={billingError}
								aria-describedby={billingError ? statusId : undefined}
							/>
						</div>
					{/if}
				{/if}
				<div class="feedback">
					<p id={statusId} role="status" aria-live="polite" aria-atomic="true">{status}</p>
					{#if tasks.length}
						<Button type="submit" disabled={!result?.ok}>{labels.action}</Button>
					{/if}
				</div>
			</form>
		</Card>
	</section>
{/if}

<style>
	form {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	p {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--datetime-picker-min-width)), 1fr));
		gap: var(--space-3);
	}

	.feedback {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}

	.feedback p {
		flex: 1 1 var(--datetime-picker-min-width);
		font-variant-numeric: tabular-nums;
	}
</style>

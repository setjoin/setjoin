<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Select } from '$lib/components/ui';
	import { formatNumber, locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		availableTasks,
		validateTimesheet,
		type TimesheetEntry,
		type TimesheetProject
	} from './timesheet';

	interface Props {
		enabled?: boolean;
		/** Key the host by session and active company. Supply its authorized snapshot only. */
		project?: TimesheetProject | null;
		onPreview?: (entry: TimesheetEntry) => void;
	}

	class Draft {
		taskId = $state('');
		workDate = $state('');
		hours = $state('');
		billableHours = $state('0');
		previewed = $state(false);
	}

	let { enabled = false, project, onPreview }: Props = $props();
	const statusId = $props.id();
	const labels = $derived(copy[$locale]);
	// A gate or project change discards the draft. A language switch keeps it.
	const projectId = $derived(enabled && project?.id.trim() ? project.id : null);
	const draft = $derived(projectId ? new Draft() : null);
	const tasks = $derived(project && draft ? availableTasks(project) : []);
	const options = $derived([
		{ value: '', label: labels.choose },
		...tasks.map((task) => ({ value: task.id, label: task.title }))
	]);
	const result = $derived(project && draft ? validateTimesheet(draft, project) : null);
	const error = $derived(result && !result.ok ? result.error : null);
	const billingError = $derived(error === 'billable' || error === 'overHours' || error === 'overCap');
	const capHint = $derived.by(() => {
		const cap = project?.billableCap;
		if (cap === undefined || !Number.isFinite(cap) || cap < 0) return undefined;
		return `${labels.cap} ${formatNumber(cap)} h`;
	});
	const status = $derived.by(() => {
		if (!draft || !result) return labels.noProject;
		if (!tasks.length) return labels.noTasks;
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
		if (draft) draft.previewed = false;
	}

	// Removing a link also retires the selection, even if access is later restored.
	$effect.pre(() => {
		if (draft?.taskId && !tasks.some((task) => task.id === draft?.taskId)) {
			draft.taskId = '';
			draft.previewed = false;
		}
	});

	function preview(event: SubmitEvent) {
		event.preventDefault();
		if (!enabled || !draft || !result?.ok) return;
		const entry = result.entry;
		draft.previewed = true;
		onPreview?.({ ...entry });
	}
</script>

{#if enabled}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<form novalidate onsubmit={preview} oninput={edit} onchange={edit}>
				{#if project && draft}
					<div>
						<strong>{project.name}</strong>
						<p>{labels.notice}</p>
					</div>
					{#if tasks.length}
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

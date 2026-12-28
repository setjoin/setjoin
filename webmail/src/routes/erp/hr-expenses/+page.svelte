<svelte:options runes={true} />

<script lang="ts">
	import HrLeavePreview from '$lib/components/erp/hr-leave/HrLeavePreview.svelte';
	import type { DirectorySnapshot } from '$lib/components/erp/hr-leave/hrLeave';
	import ExpenseClaimPreview from '$lib/components/erp/hr-expenses/ExpenseClaimPreview.svelte';
	import type { ExpenseContext } from '$lib/components/erp/hr-expenses/expenseClaim';
	import ProjectTimesheets from '$lib/components/erp/project-timesheets/ProjectTimesheets.svelte';
	import type { TimesheetProject, TimesheetScope } from '$lib/components/erp/project-timesheets/timesheet';

	interface PageData {
		enabled?: unknown;
		snapshot?: DirectorySnapshot | null;
		context?: ExpenseContext | null;
		scope?: TimesheetScope | null;
		project?: TimesheetProject | null;
	}

	let { data = { enabled: false } }: { data?: PageData } = $props();
</script>

{#if data?.enabled === true}
	<div class="previews">
		<HrLeavePreview enabled snapshot={data.snapshot} />
		<ExpenseClaimPreview enabled context={data.context} />
		<ProjectTimesheets enabled scope={data.scope} project={data.project} />
	</div>
{/if}

<style>
	.previews {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		padding: var(--space-4);
	}
</style>

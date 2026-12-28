/** Supplied by the host from the active CompanyTx. The preview grants no access. */
export interface TimesheetProject {
	readonly id: string;
	readonly name: string;
	readonly billableCap?: number;
	readonly tasks: readonly NoteSetTask[];
}

interface AvailableTask {
	available: true;
	projectId: string;
	id: string;
	title: string;
}

export type NoteSetTask = { available: false } | AvailableTask;

export interface TimesheetDraft {
	taskId: string;
	workDate: string;
	hours: string;
	billableHours: string;
}

export interface TimesheetEntry {
	projectId: string;
	noteSetTaskId: string;
	workDate: string;
	hours: number;
	billableHours: number;
}

type Validation =
	| { ok: true; entry: TimesheetEntry }
	| { ok: false; error: 'task' | 'date' | 'hours' | 'billable' | 'overHours' | 'overCap' | 'invalidCap' };

export function availableTasks(project: TimesheetProject): AvailableTask[] {
	// Ambiguous IDs cannot safely identify a task or key a Select option.
	const tasks = new Map<string, AvailableTask | null>();
	for (const task of project.tasks) {
		if (task.available !== true || task.projectId !== project.id || !task.id.trim()) continue;
		tasks.set(task.id, tasks.has(task.id) ? null : task);
	}
	return [...tasks.values()].filter((task): task is AvailableTask => task !== null);
}

function validUtcDay(day: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return false;
	const midnight = Date.parse(`${day}T00:00:00Z`);
	// Date.parse normalizes some impossible days into the following month.
	return Number.isFinite(midnight) && new Date(midnight).toISOString().slice(0, 10) === day;
}

// Accept decimal keyboards in all three locales, without parsing grouping or exponents.
function parseHours(input: string): number {
	const value = input.trim();
	return /^(?:\d+|\d*[.,]\d{1,2})$/.test(value) ? Number(value.replace(',', '.')) : NaN;
}

/** Preview only. A future write must recheck project, task access and limits in CompanyTx. */
export function validateTimesheet(draft: TimesheetDraft, project: TimesheetProject): Validation {
	const task = availableTasks(project).find((item) => item.id === draft.taskId);
	if (!project.id.trim() || !task) return { ok: false, error: 'task' };
	if (!validUtcDay(draft.workDate)) return { ok: false, error: 'date' };

	const hours = parseHours(draft.hours);
	if (!(hours > 0 && hours <= 24)) return { ok: false, error: 'hours' };
	const billableHours = parseHours(draft.billableHours);
	if (!Number.isFinite(billableHours)) return { ok: false, error: 'billable' };
	if (billableHours > hours) return { ok: false, error: 'overHours' };

	const cap = project.billableCap;
	if (cap !== undefined) {
		if (!Number.isFinite(cap) || cap < 0) return { ok: false, error: 'invalidCap' };
		if (billableHours > cap) return { ok: false, error: 'overCap' };
	}

	return {
		ok: true,
		entry: {
			projectId: project.id,
			noteSetTaskId: task.id,
			workDate: draft.workDate,
			hours,
			billableHours
		}
	};
}

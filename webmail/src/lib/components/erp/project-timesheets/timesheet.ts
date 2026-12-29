import { SvelteDate, SvelteMap } from 'svelte/reactivity';

/** Host-supplied draft boundaries. These keys never enter the preview payload. */
export interface TimesheetScope {
	readonly companyId: string;
	readonly identityId: string;
	/** Changes whenever the effective grants change, even if the feature stays enabled. */
	readonly capabilityKey: string;
	/** Changes on tenant, session or other authorization scope changes. */
	readonly scopeKey: string;
}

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

export function taskChoices(project: TimesheetProject) {
	// Ambiguous IDs cannot safely identify a task or key a Select option.
	const tasks = new SvelteMap<string, AvailableTask | null>();
	let hasRevoked = false;
	for (const task of project.tasks) {
		if (task.available !== true) {
			const projectId = 'projectId' in task ? task.projectId : undefined;
			if (typeof projectId === 'string' && projectId.trim() && projectId !== project.id) continue;
			hasRevoked = true;
			// An identified tombstone overrides stale available rows in either order.
			if ('id' in task && typeof task.id === 'string') tasks.set(task.id, null);
			continue;
		}
		if (task.projectId !== project.id || !task.id.trim()) continue;
		tasks.set(task.id, tasks.has(task.id) ? null : task);
	}
	return {
		available: [...tasks.values()].filter((task): task is AvailableTask => task !== null),
		hasRevoked
	};
}

function validUtcDay(day: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return false;
	const midnight = Date.parse(`${day}T00:00:00Z`);
	// Date.parse normalizes some impossible days into the following month.
	return Number.isFinite(midnight) && new SvelteDate(midnight).toISOString().slice(0, 10) === day;
}

// Accept decimal keyboards in all three locales, without parsing grouping or exponents.
function parseHundredths(input: string): bigint | null {
	const value = input.trim();
	if (!/^(?:\d+|\d*[.,]\d{1,2})$/.test(value)) return null;
	const [whole, fraction = ''] = value.split(/[.,]/);
	// Even the largest non-exponential Number cap has only 21 whole digits.
	// Bound pasted values before BigInt conversion without counting leading zeros.
	const digits = whole.replace(/^0+/, '');
	if (digits.length > 21) return null;
	return BigInt(digits + fraction.padEnd(2, '0'));
}

// An omitted limit is uncapped. Never round an invalid limit up for display or billing.
export function capHundredths(cap: number | undefined): bigint | null | undefined {
	if (cap === undefined) return undefined;
	if (!Number.isFinite(cap) || cap < 0) return null;
	return parseHundredths(String(cap));
}

/** Preview only. A future write must recheck project, task access and limits in CompanyTx. */
export function validateTimesheet(draft: TimesheetDraft, project: TimesheetProject): Validation {
	const task = taskChoices(project).available.find((item) => item.id === draft.taskId);
	if (!project.id.trim() || !task) return { ok: false, error: 'task' };
	if (!validUtcDay(draft.workDate)) return { ok: false, error: 'date' };

	const hours = parseHundredths(draft.hours);
	if (hours === null || hours <= 0n || hours > 2400n) return { ok: false, error: 'hours' };
	const billableHours = parseHundredths(draft.billableHours);
	if (billableHours === null) return { ok: false, error: 'billable' };
	if (billableHours > hours) return { ok: false, error: 'overHours' };

	const cap = capHundredths(project.billableCap);
	if (cap === null) return { ok: false, error: 'invalidCap' };
	if (cap !== undefined && billableHours > cap) return { ok: false, error: 'overCap' };

	return {
		ok: true,
		entry: {
			projectId: project.id,
			noteSetTaskId: task.id,
			workDate: draft.workDate,
			hours: Number(hours) / 100,
			billableHours: Number(billableHours) / 100
		}
	};
}

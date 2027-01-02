import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

/** All-day Calendar intervals have an inclusive start and an exclusive end. */
export interface CalendarLeave {
	start: string;
	endExclusive: string;
}

export interface Employee {
	id: string;
	name: string;
	jobTitle: string;
	department: string;
	managerId: string | null;
	/** Whole days available after existing reservations. */
	availableDays: number;
	timeOff: readonly CalendarLeave[];
}

/**
 * One authorized CompanyTx projection. The opaque key changes with the
 * principal, tenant, company or access scope. It only fences local UI state.
 */
export interface DirectorySnapshot {
	scopeKey: string;
	employees: readonly Employee[];
}

function nonblank(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

export function summarizeDirectory(employees: readonly Employee[]) {
	if (!Array.isArray(employees)) return null;
	const byId = new SvelteMap<string, Employee>();
	const departments = new SvelteSet<string>();
	const reports = new SvelteMap<string, Employee[]>();

	for (const employee of employees) {
		if (
			!nonblank(employee?.id) || byId.has(employee.id) || !nonblank(employee.name) ||
			typeof employee.department !== 'string' || typeof employee.jobTitle !== 'string' ||
			(employee.managerId !== null && typeof employee.managerId !== 'string')
		) return null;
		byId.set(employee.id, employee);
		const department = employee.department.trim();
		if (department) departments.add(department);
		if (employee.managerId !== null && employee.managerId !== employee.id) {
			const team = reports.get(employee.managerId) ?? [];
			team.push(employee);
			reports.set(employee.managerId, team);
		}
	}

	return {
		byId,
		reports,
		departmentCount: departments.size,
		managerCount: Array.from(reports.keys()).filter((id) => byId.has(id)).length,
	};
}

export type Directory = NonNullable<ReturnType<typeof summarizeDirectory>>;

/** Root first. Never invent a top-level manager for a truncated or cyclic chain. */
export function reportingLine(directory: Directory, employeeId: string): Employee[] | null {
	const line: Employee[] = [];
	const seen = new SvelteSet<string>();
	let id: string | null = employeeId;
	while (id !== null) {
		const person: Employee | undefined = directory.byId.get(id);
		if (!person || seen.has(id)) return null;
		seen.add(id);
		line.push(person);
		id = person.managerId;
	}
	return line.reverse();
}

export interface LeavePreview extends CalendarLeave {
	employeeId: string;
	days: number;
	remainingDays: number;
}

export type LeaveResult =
	| { ok: true; preview: LeavePreview }
	| { ok: false; reason: 'incomplete' | 'invalidDate' | 'reversed' | 'noWorkdays' | 'unavailable' | 'overlap' }
	| { ok: false; reason: 'insufficient'; days: number; shortfall: number };

const DAY = 86_400_000;

function utcDay(value: string): number | null {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return null;
	const ms = Date.parse(`${value}T00:00:00Z`);
	if (!Number.isFinite(ms) || new SvelteDate(ms).toISOString().slice(0, 10) !== value) return null;
	return ms;
}

function weekdays(start: number, end: number): number {
	const length = (end - start) / DAY;
	let days = Math.floor(length / 7) * 5;
	const mondayBased = (new SvelteDate(start).getUTCDay() + 6) % 7;
	for (let i = 0; i < length % 7; i++) {
		if ((mondayBased + i) % 7 < 5) days++;
	}
	return days;
}

export function hasBalance(employee: Employee): boolean {
	return Number.isSafeInteger(employee.availableDays) && employee.availableDays >= 0;
}

/** Inclusive input dates. Only the preview estimates workdays. Reducers own policy. */
export function validateLeave(employee: Employee, first: string, last: string): LeaveResult {
	const { availableDays, timeOff } = employee;
	if (!hasBalance(employee) || !Array.isArray(timeOff) || !nonblank(employee.id)) {
		return { ok: false, reason: 'unavailable' };
	}
	if (!first || !last) return { ok: false, reason: 'incomplete' };
	const start = utcDay(first);
	const through = utcDay(last);
	if (start === null || through === null || last === '9999-12-31') {
		return { ok: false, reason: 'invalidDate' };
	}
	if (start > through) return { ok: false, reason: 'reversed' };
	const end = through + DAY;
	const days = weekdays(start, end);
	if (!days) return { ok: false, reason: 'noWorkdays' };

	for (const event of timeOff) {
		const from = utcDay(event?.start);
		const until = utcDay(event?.endExclusive);
		if (from === null || until === null || from >= until) {
			return { ok: false, reason: 'unavailable' };
		}
		if (start < until && from < end) return { ok: false, reason: 'overlap' };
	}
	if (days > availableDays) {
		return { ok: false, reason: 'insufficient', days, shortfall: days - availableDays };
	}
	return {
		ok: true,
		preview: {
			employeeId: employee.id,
			start: first,
			endExclusive: new SvelteDate(end).toISOString().slice(0, 10),
			days,
			remainingDays: availableDays - days,
		},
	};
}

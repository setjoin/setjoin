import type { JmapSession, Task } from '$lib/types/jmap';
import { createMyDayPlanner, myDayKey, type MyDaySource } from './myDayPlanner';

/** An explicit offset identifies an instant. A floating value only identifies a calendar day. */
export function myDayDue(value: unknown, timeZone: string) {
	if (typeof value !== 'string') return null;
	const match = /^(\d{4}-\d{2}-\d{2})(?:T([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(?:\.(\d{1,9}))?)?(Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)?)?$/.exec(value);
	if (!match) return null;
	const [, date, hour, minute, second = '00', fraction = '', offset] = match;
	// Date.parse silently rolls some impossible calendar dates into the next month.
	const midnight = Date.parse(date + 'T00:00:00Z');
	if (date.startsWith('0000') || !Number.isFinite(midnight) || new Date(midnight).toISOString().slice(0, 10) !== date) return null;
	if (!offset) return { day: date, utc: null };
	const zone = offset.replace(/^([+-]\d\d)(\d\d)$/, '$1:$2');
	const millis = fraction.slice(0, 3).padEnd(3, '0');
	const instant = Date.parse(date + 'T' + hour + ':' + minute + ':' + second + '.' + millis + zone);
	if (!Number.isFinite(instant)) return null;
	const utc = new Date(instant).toISOString();
	if (!/^\d{4}-/.test(utc) || utc.startsWith('0000')) return null;
	try {
		return { day: timeZone === 'UTC' ? utc.slice(0, 10) : myDayKey(instant, timeZone), utc };
	} catch {
		return null;
	}
}

export type MyDayDetails = Readonly<Pick<Task, 'id' | 'title' | 'dueAt' | 'priority'> & { accountId: string }>;

const TASKS = 'urn:ietf:params:jmap:tasks';

/** Discovery identifies the deployment and fully qualified principal, not a separate tenant ID. */
export function myDayScope(session: JmapSession | null, accountId: string | null) {
	if (!session || !accountId || !session.primaryAccounts || !Object.hasOwn(session, 'username') || typeof session.username !== 'string'
		|| !session.username.trim() || !Object.hasOwn(session, 'apiUrl') || typeof session.apiUrl !== 'string'
		|| !session.apiUrl.trim() || (session.isGuest !== undefined && session.isGuest !== false)
		|| !Object.hasOwn(session.primaryAccounts, TASKS) || session.primaryAccounts[TASKS] !== accountId) return null;
	const caps = session.effectiveCapabilities;
	const apps = caps?.apps;
	if (!caps || !Object.hasOwn(session, 'effectiveCapabilities') || Array.isArray(caps)
		|| !Object.hasOwn(caps, 'apps') || !apps || Array.isArray(apps)
		|| !Object.hasOwn(apps, 'tasks') || apps.tasks !== true) return null;
	return { apiUrl: session.apiUrl, username: session.username, accountId };
}

export type MyDayScope = NonNullable<ReturnType<typeof myDayScope>>;

/** Project only personal Task/get fields. Neither half of the V020 mail reference belongs here. */
export function myDayPreview(
	owner: MyDayScope, source: MyDayScope | null, atMs: number, ids: readonly string[], rows: readonly Task[]
) {
	if (!source || owner.apiUrl !== source.apiUrl || owner.username !== source.username
		|| owner.accountId !== source.accountId || !Array.isArray(rows) || !Array.isArray(ids)
		|| ids.length !== rows.length) return null;
	const { accountId } = owner;
	try {
		const requested = new Set(ids);
		const tasks: (MyDaySource & MyDayDetails)[] = [];
		for (const row of rows) {
			// Personal V020 rows inherit ownership from the verified response. Never
			// accept a shared row or an alternate identity supplied by a row.
			if (row.listId != null || 'userId' in row || 'tenantId' in row || 'accountId' in row
				|| !['id', 'title', 'status', 'priority'].every(key => Object.hasOwn(row, key))
				|| typeof row.title !== 'string' || typeof row.id !== 'string' || !requested.delete(row.id)
				|| !['needs-action', 'in-progress', 'completed', 'cancelled'].includes(row.status)
				|| !Number.isInteger(row.priority) || row.priority < 0 || row.priority > 9) return null;
			const due = myDayDue(row.dueAt, 'UTC');
			tasks.push(Object.freeze({
				accountId, id: row.id, status: row.status, title: row.title, priority: row.priority,
				dueAt: due?.utc ?? null,
			}));
		}
		const planner = createMyDayPlanner(accountId, 'UTC', atMs, tasks);
		return Object.freeze({ planner, tasks: Object.freeze(tasks), atMs });
	} catch {
		// Invalid clocks and ambiguous task IDs invalidate the entire read.
		return null;
	}
}

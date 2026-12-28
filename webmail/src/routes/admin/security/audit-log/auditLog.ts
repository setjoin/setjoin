export const actions = ['signIn', 'grantRole', 'updatePolicy', 'reviewAccess'] as const;
export const outcomes = ['success', 'denied'] as const;
export const pageSizes = [5, 10, 25] as const;
const actors = ['administrator', 'member', 'service'] as const;
const targets = ['account', 'role', 'policy', 'mailbox'] as const;

export type AuditEvent = Readonly<{
	id: number;
	occurredAt: string;
	actor: typeof actors[number];
	action: typeof actions[number];
	target: typeof targets[number];
	outcome: typeof outcomes[number];
}>;

export type Query = Readonly<{
	page: number;
	pageSize: number;
	action: string;
	outcome: string;
}>;

export type AuditPage = Readonly<{
	rows: readonly AuditEvent[];
	total: number;
	page: number;
	pageSize: number;
}>;

// Require an explicit zone. Check the wall time before applying the offset because
// Date.parse silently rolls some invalid calendar dates into the following month.
export function utcTimestamp(value: unknown): string | null {
	if (typeof value !== 'string') return null;
	const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{3})?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
	if (!match) return null;
	const wall = match[1] + (match[2] ?? '.000') + 'Z';
	const wallTime = Date.parse(wall);
	if (!Number.isFinite(wallTime) || new Date(wallTime).toISOString() !== wall) return null;
	const instant = Date.parse(value);
	if (!Number.isFinite(instant)) return null;
	const utc = new Date(instant).toISOString();
	return utc.length === 24 ? utc : null;
}

/** The UTC column names the zone. Keep nonzero fractional seconds visible. */
export function displayTime(row: AuditEvent): string {
	return row.occurredAt.replace('T', ' ').replace(/(?:\.000)?Z$/, '');
}

function allowed<T extends string>(values: readonly T[], input: unknown): T | undefined {
	return values.find(value => value === input);
}

// Only own data properties participate. No free-form fields, string coercion,
// object spreads or traversal of unrelated payloads at the display/export boundary.
export function metadata(input: unknown): AuditEvent | null {
	if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
	const field = (key: keyof AuditEvent): unknown => Object.getOwnPropertyDescriptor(input, key)?.value;
	const id = field('id');
	const occurredAt = utcTimestamp(field('occurredAt'));
	const actor = allowed(actors, field('actor'));
	const action = allowed(actions, field('action'));
	const target = allowed(targets, field('target'));
	const outcome = allowed(outcomes, field('outcome'));
	if (typeof id !== 'number' || !Number.isSafeInteger(id) || id < 1 ||
		!occurredAt || !actor || !action || !target || !outcome) return null;
	return Object.freeze({ id, occurredAt, actor, action, target, outcome });
}

export function auditPage(source: readonly unknown[], query: Query): AuditPage | null {
	const { page, pageSize, action, outcome } = query;
	if (!Number.isSafeInteger(page) || page < 1 || !pageSizes.some(size => size === pageSize)) return null;
	if (action !== 'all' && !allowed(actions, action)) return null;
	if (outcome !== 'all' && !allowed(outcomes, outcome)) return null;

	// Reject an ambiguous or incomplete log instead of silently omitting events.
	const ids = new Set<number>();
	const matches: AuditEvent[] = [];
	for (const input of source) {
		const row = metadata(input);
		if (!row || ids.has(row.id)) return null;
		ids.add(row.id);
		if (action !== 'all' && action !== row.action) continue;
		if (outcome !== 'all' && outcome !== row.outcome) continue;
		matches.push(row);
	}

	const total = matches.length;
	// Bound the one-based page before multiplying, including the empty first page.
	if (page > Math.max(1, Math.ceil(total / pageSize))) return null;
	const start = (page - 1) * pageSize;
	matches.sort((a, b) => {
		if (a.occurredAt === b.occurredAt) return b.id - a.id;
		return a.occurredAt > b.occurredAt ? -1 : 1;
	});
	const rows = Object.freeze(matches.slice(start, start + pageSize));
	return Object.freeze({ rows, total, page, pageSize });
}

// The dialog reviews one immutable page. A new query invalidates its confirmation.
export function confirmedExport(current: AuditPage | null, reviewed: AuditPage | null): string | null {
	if (!current || current !== reviewed || !current.rows.length) return null;
	const rows = current.rows.map(metadata);
	if (rows.includes(null)) return null;
	return JSON.stringify(rows, null, 2) + '\n';
}

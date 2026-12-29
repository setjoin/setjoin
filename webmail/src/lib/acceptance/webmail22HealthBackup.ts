import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import { canIncrement, hasMissingEntry } from './evidenceBounds';
import { compareInstants, instant } from './evidenceTime';

// W22 Stage 0. Synthetic observations only. No timers, transports or product enablement.
export type DisplayContext = Readonly<{ locale: string; timeZone: string }>;

/** Keep the exact offset and fractional seconds for the time element. */
export function displayTime(iso: string | null, context: DisplayContext) {
	if (!iso) return null;
	const ms = instant(iso);
	if (!Number.isFinite(ms)) return null;
	const text = new Intl.DateTimeFormat(context.locale, {
		dateStyle: 'medium', timeStyle: 'long', timeZone: context.timeZone
	}).format(ms);
	return Object.freeze({ dateTime: iso, text });
}

export type ReadState = 'loading' | 'ready' | 'failed' | 'unavailable' | 'restricted' | 'stale';
export type Observation<T> = Readonly<{
	state: ReadState;
	checkedAt: string;
	last: Readonly<{ at: string; value: T }> | null;
}>;

// Each block owns its request state and last successful read. A denial hides cached data.
function observation<T>(read: Observation<T>, context: DisplayContext) {
	const last = read.state === 'restricted' ? null : read.last;
	const checkedAt = displayTime(read.checkedAt, context);
	const dataAt = displayTime(last?.at ?? null, context);
	const current = read.state === 'ready' && dataAt !== null && checkedAt !== null
		&& compareInstants(dataAt.dateTime, checkedAt.dateTime) <= 0;
	const stale = last !== null && !current;
	const retry = !current && read.state !== 'restricted' && read.state !== 'loading';
	return { value: last?.value, meta: { state: read.state, checkedAt, dataAt, stale, retry } };
}

function count(value?: number | null) {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

type Category = 'database' | 'objectStorage' | 'queue' | 'quarantine';
type Metric = Readonly<{ status: string; value?: number }>;
export type Health = Readonly<{
	status: string;
	// The fixture supplies the grouping. Check names alone are not a stable API.
	checks: Readonly<Partial<Record<Category, Metric>>>;
}>;

const tones = Object.freeze({
	healthy: 'success', degraded: 'warning', error: 'danger', unknown: 'neutral',
	failed: 'danger', stale: 'warning', restricted: 'neutral'
});

function verdict(status?: string): 'healthy' | 'degraded' | 'error' | 'unknown' {
	switch (status) {
		case 'ok': return 'healthy';
		case 'warn': return 'degraded';
		case 'error': return 'error';
		default: return 'unknown';
	}
}

export function healthView(read: Observation<Health>, context: DisplayContext) {
	const { value, meta } = observation(read, context);
	const categories = ['database', 'objectStorage', 'queue', 'quarantine'] as const;
	const checks = Object.freeze(categories.map(category => {
		const check = value?.checks[category];
		const number = check?.value;
		return Object.freeze({
			category, status: verdict(check?.status),
			value: typeof number === 'number' && Number.isFinite(number) ? number : null
		});
	}));
	// A valid error verdict (including HTTP 503) is distinct from a failed read.
	const reported = verdict(value?.status);
	const lastStatus = reported === 'error' || checks.some(c => c.status === 'error') ? 'error'
		: reported === 'degraded' || checks.some(c => c.status === 'degraded') ? 'degraded' : reported;
	const status = read.state === 'restricted' ? 'restricted'
		: read.state === 'failed' || read.state === 'unavailable' ? 'failed'
		: meta.stale ? 'stale' : lastStatus;
	return Object.freeze({ ...meta, status, tone: tones[status], lastStatus, checks });
}

type Summary = Readonly<{
	total_devices: number | null;
	by_platform: readonly Readonly<{ platform: string; count?: number | null }>[];
}>;
type Page = Readonly<{ offset: number; deviceIds: readonly number[] }>;

export function fleetView(summary: Observation<Summary>, devices: Observation<Page>, context: DisplayContext) {
	const stats = observation(summary, context);
	const page = observation(devices, context);
	const byPlatform = stats.value?.by_platform ?? [];
	const invalidSummary = hasMissingEntry(byPlatform);
	const platforms = Object.freeze((invalidSummary ? [] : byPlatform).map(row =>
		Object.freeze({ platform: row.platform, count: count(row.count) })));
	const deviceIds = page.value?.deviceIds ?? [];
	const invalidPage = hasMissingEntry(deviceIds) || deviceIds.some(id => !validId(id));
	const ids = Object.freeze(invalidPage ? [] : [...deviceIds]);
	const offset = count(page.value?.offset);
	const end = offset === null ? null : count(offset + ids.length);
	return Object.freeze({
		scope: 'organization-read-only',
		summary: Object.freeze({
			...stats.meta, ...(invalidSummary && { state: 'failed' as const, retry: true }),
			platforms, total: count(stats.value?.total_devices)
		}),
		devices: Object.freeze({
			...page.meta, ...(invalidPage && { state: 'failed' as const, retry: true }), ids, limit: 50, offset,
			first: offset !== null && end !== null && ids.length ? offset + 1 : null,
			last: ids.length ? end : null, nextOffset: ids.length === 50 ? end : null
		})
	});
}

type Version = Readonly<{
	version: string;
	advisory: Readonly<{
		status: 'current' | 'update_available' | 'unknown' | 'stale';
		latestVersion: string | null;
		publishedAt: string | null;
		expiresAt: string | null;
	}>;
}>;

export function versionView(read: Observation<Version>, context: DisplayContext) {
	const { value, meta } = observation(read, context);
	const advisory = value?.advisory;
	const published = displayTime(advisory?.publishedAt ?? null, context);
	const expires = displayTime(advisory?.expiresAt ?? null, context);
	const expired = expires && compareInstants(expires.dateTime, read.checkedAt) <= 0;
	// The release contract supplies no evidence of an unconfigured source.
	const invalidTime = advisory && ((advisory.expiresAt !== null && !expires)
		|| (advisory.publishedAt !== null && !published));
	const status = !advisory || invalidTime || advisory.status === 'unknown' ? 'unknown'
		: meta.stale || expired ? 'stale' : advisory.status;
	return Object.freeze({
		...meta, status, version: value?.version ?? null, latest: advisory?.latestVersion ?? null,
		published, expires, readOnly: true
	});
}

// The list and active poll share one record per id. History selection never writes to it.
export type Run =
	| Readonly<{ kind: 'scan'; id: number; status: 'running' | 'completed' | 'failed'; totalScanned: number }>
	| Readonly<{ kind: 'backup'; id: number; status: 'pending' | 'running' | 'completed' | 'failed';
		created_at: string | null; blob_total_size?: number | null }>;

type RunEvent =
	| Readonly<{ type: 'list'; rows: readonly Run[] }>
	| Readonly<{ type: 'poll'; row: Run }>
	| Readonly<{ type: 'accepted'; id: number | null }>
	| Readonly<{ type: 'start-failed' }>
	| Readonly<{ type: 'list-failed' }>
	| Readonly<{ type: 'poll-failed' }>
	| Readonly<{ type: 'restricted' }>;
type RecordAt = Readonly<{ row: Run; at: string }>;
export type RunList = Readonly<{
	kind: Run['kind'];
	sequence: number;
	state: 'loading' | 'ready' | 'failed' | 'restricted';
	rows: readonly RecordAt[];
	trackedId: number | null;
	start: 'idle' | 'failed' | 'unconfirmed';
	interrupted: boolean;
}>;

export function emptyRuns(kind: Run['kind']): RunList {
	return Object.freeze({
		kind, sequence: 0, state: 'loading', rows: Object.freeze([]),
		trackedId: null, start: 'idle', interrupted: false
	});
}

function active(row: Run) {
	return row.status === 'running' || row.status === 'pending';
}

function validId(id: number | null): id is number {
	return id !== null && Number.isSafeInteger(id) && id > 0;
}

/** Sequence numbers are allocated when requests begin, before responses can reorder. */
export function receiveRuns(previous: RunList, sequence: number, at: string, event: RunEvent): RunList {
	if (event.type === 'restricted') {
		return Object.freeze({
			...emptyRuns(previous.kind), state: 'restricted',
			sequence: validId(sequence) ? Math.max(sequence, previous.sequence) : previous.sequence
		});
	}
	if (!validId(sequence)) {
		return event.type === 'accepted' && previous.state !== 'restricted'
			&& previous.trackedId === null && previous.start !== 'unconfirmed'
			? Object.freeze({ ...previous, start: 'unconfirmed' }) : previous;
	}
	if (sequence <= previous.sequence) return previous;
	if (event.type === 'poll' && !validId(event.row?.id)) {
		return previous.trackedId === null ? previous : Object.freeze({ ...previous, sequence, interrupted: true });
	}
	const validTime = Number.isFinite(instant(at));
	if (!validTime && event.type !== 'accepted') {
		if (previous.trackedId !== null && (event.type === 'poll-failed'
			|| (event.type === 'poll' && event.row.id === previous.trackedId))) {
			return Object.freeze({ ...previous, sequence, interrupted: true });
		}
		if (previous.state === 'restricted' || (event.type !== 'list' && event.type !== 'list-failed')) return previous;
		return Object.freeze({ ...previous, sequence, state: 'failed' });
	}
	if (previous.state === 'restricted' && event.type !== 'list') return previous;
	if (previous.start === 'unconfirmed' && (event.type === 'accepted' || event.type === 'start-failed')) {
		return previous;
	}
	const next = { ...previous, sequence };
	switch (event.type) {
		case 'start-failed': return Object.freeze({ ...next, start: 'failed' });
		case 'accepted': {
			if (previous.trackedId !== null) return previous;
			return validTime && validId(event.id)
				? Object.freeze({ ...next, trackedId: event.id, start: 'idle', interrupted: false })
				: Object.freeze({ ...next, start: 'unconfirmed' });
		}
		case 'list-failed': return Object.freeze({ ...next, state: 'failed' });
		case 'poll-failed': return previous.trackedId === null ? previous : Object.freeze({ ...next, interrupted: true });
		case 'poll':
			if (event.row.id !== previous.trackedId) return previous;
	}
	if (event.type === 'list' && hasMissingEntry(event.rows)) return Object.freeze({ ...next, state: 'failed' });
	const incoming = event.type === 'list' ? [...event.rows] : [event.row];
	const ids = new SvelteSet(incoming.map(row => row?.id));
	const byId = new SvelteMap(previous.rows.map(entry => [entry.row.id, entry.row] as const));
	const invalid = ids.size !== incoming.length || incoming.some(row => {
		if (row?.kind !== previous.kind || !validId(row.id)) return true;
		if (!['running', 'completed', 'failed'].includes(row.status)
			&& !(row.kind === 'backup' && row.status === 'pending')) return true;
		const old = byId.get(row.id);
		if (old && !active(old) && old.status !== row.status) return true;
		if (old?.status === 'running' && row.status === 'pending') return true;
		return row.kind === 'scan' && (count(row.totalScanned) === null
			|| (old?.kind === 'scan' && row.totalScanned < old.totalScanned));
	});
	if (invalid) return event.type === 'list'
		? Object.freeze({ ...next, state: 'failed' })
		: Object.freeze({ ...next, interrupted: true });
	const retained = previous.rows.filter(({ row }) => !ids.has(row.id)
		&& (event.type === 'poll' || row.id === previous.trackedId));
	const rows = Object.freeze([
		...incoming.map(row => Object.freeze({ row: Object.freeze<Run>({ ...row }), at })), ...retained
	]);
	const running = rows.filter(entry => active(entry.row));
	const tracked = previous.trackedId;
	const received = incoming.find(row => row.id === tracked);
	const awaiting = tracked !== null && !received;
	const trackedId = awaiting || (received && active(received)) ? tracked
		: running.length === 1 ? running[0].row.id : null;
	return Object.freeze({
		...next, rows, trackedId, interrupted: awaiting,
		state: event.type === 'list' ? 'ready' : previous.state,
		start: running.length > 0 || (event.type === 'list' && previous.start === 'unconfirmed')
			? 'idle' : previous.start
	});
}

export function clusterView(read: Observation<string>, context: DisplayContext) {
	const { value, meta } = observation(read, context);
	return Object.freeze({ ...meta, lastStatus: value ?? null });
}

export function runView(list: RunList, selectedId: number | null, canWrite: boolean, context: DisplayContext) {
	const history = Object.freeze(list.rows.map(({ row, at }) => Object.freeze({
		id: row.id, status: row.status, updated: displayTime(at, context),
		scanned: row.kind === 'scan' ? row.totalScanned : null,
		indeterminate: row.kind === 'scan' && active(row),
		created: row.kind === 'backup' ? displayTime(row.created_at, context) : null,
		bytes: row.kind === 'backup' ? count(row.blob_total_size) : null
	})));
	const ambiguous = list.trackedId === null && list.rows.some(entry => active(entry.row));
	const busy = list.trackedId !== null || ambiguous || list.start === 'unconfirmed';
	return Object.freeze({
		state: list.state, start: list.start, history, busy, interrupted: list.interrupted,
		empty: list.state === 'ready' && !busy && history.length === 0,
		canStart: canWrite === true && list.state === 'ready' && !busy,
		recheck: list.state === 'failed' || list.interrupted || ambiguous || list.start === 'unconfirmed',
		pollId: list.trackedId, current: history.find(row => row.id === list.trackedId) ?? null,
		selected: history.find(row => row.id === selectedId) ?? null
	});
}

// Application recovery evidence is independent of both the backup job and the DR scan.
// These seven checks follow mailctl backup record-restore-proof.
const requiredChecks = [
	'isolated', 'schema', 'login', 'mail', 'blob', 'protectedConfig', 'productionEndpointsAbsent'
] as const;
export type RecoverySet = Readonly<{
	recoverySetId: string;
	installationId: string;
	verified: boolean;
	createdAt: string;
	expiresAt: string;
}>;
export type RestoreDrill = Readonly<{
	recoverySetId: string;
	targetId: string;
	status: 'running' | 'failed' | 'completed';
	proofId?: string;
	provedAt?: string;
	checks?: Readonly<Partial<Record<typeof requiredChecks[number], boolean>>>;
}>;

function present(id?: string) {
	return !!id && id.trim() === id;
}

export function restoreView(
	set: RecoverySet | null, drill: RestoreDrill | null, asOf: string, context: DisplayContext
) {
	function result(
		status: 'ineligible' | 'unverified' | 'running' | 'failed' | 'stale' | 'passed',
		proved: ReturnType<typeof displayTime> = null
	) {
		return Object.freeze({ status, proved, drillPassed: status === 'passed', liveRestoreEnabled: false });
	}
	if (set?.verified !== true || !present(set.recoverySetId) || !present(set.installationId)
		|| !(compareInstants(set.createdAt, asOf) <= 0 && compareInstants(asOf, set.expiresAt) < 0)) {
		return result('ineligible');
	}
	if (!drill || !present(drill.targetId) || drill.recoverySetId !== set.recoverySetId
		|| drill.targetId.toLowerCase() === set.installationId.toLowerCase()) {
		return result('unverified');
	}
	if (drill.status === 'running' || drill.status === 'failed') return result(drill.status);
	const proved = displayTime(drill.provedAt ?? null, context);
	if (drill.status !== 'completed' || !present(drill.proofId)
		|| !proved || !(compareInstants(set.createdAt, proved.dateTime) <= 0 && compareInstants(proved.dateTime, asOf) <= 0)
		|| !requiredChecks.every(key => drill.checks?.[key] === true)) {
		return result('unverified');
	}
	return result(compareInstants(asOf, proved.dateTime, 90 * 86_400_000) > 0 ? 'stale' : 'passed', proved);
}

type Deployment = Readonly<{
	status: string;
	steps: readonly Readonly<{ name: string; status: string; error?: string }>[] | null;
}>;

function deploymentPhase(status?: string) {
	switch (status) {
		case '': case 'config': return 'empty';
		case 'deploying': case 'verifying': case 'resumed': case 'done': case 'failed': return status;
		default: return 'unknown';
	}
}

export function deploymentView(
	read: Observation<Deployment>, context: DisplayContext,
	options: Readonly<{ mounted: boolean; canUpgrade: boolean; cancel: 'none' | 'rejected' | 'lost' }>
) {
	const { value, meta } = observation(read, context);
	const phase = deploymentPhase(value?.status);
	const activeJob = phase === 'deploying' || phase === 'verifying';
	const reported = value?.steps ?? [];
	const incomplete = hasMissingEntry(reported);
	const mayStart = options.mounted === true && options.canUpgrade === true && !incomplete && !meta.stale && meta.state === 'ready'
		&& (phase === 'empty' || phase === 'done' || phase === 'failed');
	const steps = Object.freeze((incomplete ? [] : reported).map(step => Object.freeze({
		name: step.name, status: step.status, error: step.error ?? null
	})));
	const next = meta.state === 'restricted' ? 'restricted' : meta.state === 'loading' ? 'wait'
		: meta.retry || incomplete || phase === 'unknown' ? 'retry' : activeJob ? 'monitor'
		: phase === 'resumed' || phase === 'failed' ? 'recovery'
		: mayStart ? 'review' : 'view-only';
	return Object.freeze({
		...meta, retry: meta.retry || (incomplete && next === 'retry'), phase, next, mayStart, steps,
		failedStep: steps.find(step => step.status === 'failed') ?? null,
		poll: options.mounted === true && activeJob, cancel: activeJob ? options.cancel : 'none'
	});
}

export function hostingView(phase: string, remedy: string | null, canViewOffice: boolean) {
	return Object.freeze({
		historicalPhase: phase, remedy, runtime: 'unconfirmed', managedInstallEnabled: false,
		officeLink: canViewOffice === true ? '/admin/office' : null
	});
}

// Only metadata is reviewed. No files, node credentials or request bodies are consumed.
type Selection =
	| Readonly<{ kind: 'deploy'; hosts: readonly string[] }>
	| Readonly<{ kind: 'import'; name: string; target: string; scope: string | null; valid: boolean }>
	| Readonly<{ kind: 'delete'; record: ReturnType<typeof runView>['selected'] }>;

export function reviewSelection(selection: Selection, permitted: boolean) {
	if (permitted !== true) return Object.freeze({ kind: 'restricted' } as const);
	switch (selection.kind) {
		case 'deploy': {
			if (hasMissingEntry(selection.hosts)) return Object.freeze({ kind: 'missing-host' } as const);
			const hosts = selection.hosts.map(host => host.trim().toLowerCase());
			if (hosts.length !== 3 || hosts.includes('')) return Object.freeze({ kind: 'missing-host' } as const);
			if (new SvelteSet(hosts).size !== 3) return Object.freeze({ kind: 'duplicate-host' } as const);
			const nodes = Object.freeze(hosts.map((host, i) =>
				Object.freeze({ host, role: i === 0 ? 'primary' : 'standby' })));
			return Object.freeze({ kind: 'deploy', nodes } as const);
		}
		case 'import': {
			const { kind, name, target, scope, valid } = selection;
			if (valid !== true || !name.trim() || !target.trim()) {
				return Object.freeze({ kind: 'invalid-file' } as const);
			}
			return Object.freeze({ kind, name, target, scope, valid });
		}
		case 'delete': {
			const record = selection.record;
			if (!record?.created || (record.status !== 'completed' && record.status !== 'failed')) {
				return Object.freeze({ kind: 'invalid-backup' } as const);
			}
			return Object.freeze({
				kind: 'delete', id: record.id, created: Object.freeze({ ...record.created }), bytes: record.bytes
			} as const);
		}
	}
}

type Review = ReturnType<typeof reviewSelection>;
type Decision = 'confirm' | 'cancel';
export type Confirmation = Readonly<{
	review: Review;
	state: 'review' | 'pending' | 'cancelled' | 'failed' | 'accepted' | 'partial' | 'completed';
	mockSubmissions: number;
	imported: number | null;
	skipped: number | null;
}>;

export function preview(review: Review): Confirmation {
	return Object.freeze({ review, state: 'review', mockSubmissions: 0, imported: null, skipped: null });
}

type MockReceipt = 'failed' | 'accepted' | Readonly<{ imported: number; skipped: number }>;
export function decide(previous: Confirmation, event: Decision | MockReceipt): Confirmation {
	const { review, state } = previous;
	if (event === 'cancel' || event === 'confirm') {
		if (state !== 'review' && state !== 'failed') return previous;
		if (event === 'cancel') return Object.freeze({ ...previous, state: 'cancelled' });
		if (review.kind !== 'deploy' && review.kind !== 'import' && review.kind !== 'delete') return previous;
		if (!canIncrement(previous.mockSubmissions)) return previous;
		return Object.freeze({ ...previous, state: 'pending', mockSubmissions: previous.mockSubmissions + 1 });
	}
	if (state !== 'pending') return previous;
	if (review.kind === 'import' && event !== null && typeof event === 'object'
		&& count(event.imported) !== null && count(event.skipped) !== null) {
		return Object.freeze({
			...previous, imported: event.imported, skipped: event.skipped,
			state: event.skipped > 0 ? 'partial' : 'completed'
		});
	}
	// Only deployment enqueue can acknowledge here. Backup deletion currently returns 501.
	return Object.freeze({
		...previous, state: review.kind === 'deploy' && event === 'accepted' ? 'accepted' : 'failed'
	});
}

type Branding = Readonly<{ name: string; logo: string }>;
export function brandingView(draft: Branding, confirmed: Branding | null) {
	const value = confirmed ?? draft;
	return Object.freeze({ name: value.name, logo: value.logo, saved: confirmed !== null, retry: !confirmed });
}

import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import {
	isRecord, readSimulateEvidence, readTraceRows, safePositiveInt
} from '../components/ca/trace-evidence';
import { hasMissingEntry } from './evidenceBounds';
import { instant } from './evidenceTime';

/** Synthetic observations only. Nothing here grants permission or sends a command. */
export const webmail19 = Object.freeze({
	enabled: false, liveWrites: false, verification: 'pending'
} as const);

type RiskTarget = Readonly<{ user_id: number; updated_at: string; level: string }>;
type RiskCheck = RiskTarget & Readonly<{ permitted: boolean; verifiedIncomplete: boolean }>;
type Attempt = Readonly<{ user_id: number; status: number | null }>;
type ResetKind = 'success' | 'failed' | 'not_found' | 'unknown' | 'denied' | 'skipped';
type Receipt = RiskTarget & Readonly<{ kind: ResetKind; status: number | null }>;

/** Snapshot the reviewed selection before the first request. Never expand a filter to new IDs. */
export function reviewRiskBatch(selection: readonly RiskTarget[], canWrite: boolean) {
	if (canWrite !== true || !selection.length ||
		[...selection].some(row => !row || !safePositiveInt(row.user_id) || !Number.isFinite(instant(row.updated_at)) ||
			!['low', 'medium', 'high'].includes(row.level)) ||
		new SvelteSet(selection.map(row => row.user_id)).size !== selection.length) return null;
	const targets = selection.map(({ user_id, updated_at, level }) =>
		Object.freeze({ user_id, updated_at, level }));
	return Object.freeze({ targets: Object.freeze(targets) });
}

function resetKind(status: number | null): ResetKind {
	if (status === 204) return 'success';
	if (status === 401 || status === 403) return 'denied';
	if (status === 404) return 'not_found';
	if (status !== null && Number.isInteger(status) && status >= 400 && status < 500 && status !== 408 && status !== 425) {
		return 'failed';
	}
	return 'unknown';
}

/** Replay sequential per-user replies. An absent attempt differs from a lost response. */
export function riskDisposition(
	plan: NonNullable<ReturnType<typeof reviewRiskBatch>>,
	attempts: readonly Attempt[]
) {
	let stopped = false;
	const receipts = plan.targets.map((target, index): Receipt => {
		const attempt = attempts[index];
		if (stopped || !attempt || attempt.user_id !== target.user_id) {
			stopped = true;
			return Object.freeze({ ...target, kind: 'skipped', status: null } as const);
		}
		const kind = resetKind(attempt.status);
		if (kind === 'denied') stopped = true;
		return Object.freeze({ ...target, kind, status: attempt.status });
	});
	const ids = (...kinds: ResetKind[]) => Object.freeze(
		receipts.filter(row => kinds.includes(row.kind)).map(row => row.user_id)
	);
	return Object.freeze({
		receipts: Object.freeze(receipts),
		succeeded: ids('success'),
		failed: ids('failed', 'not_found', 'denied'),
		unconfirmed: ids('unknown', 'skipped'),
		// A misplaced denial still retires the batch, even when it cannot identify a receipt.
		accessLost: attempts.some(attempt => resetKind(attempt?.status ?? null) === 'denied')
	});
}

/** Fresh, visible, individually authorized rows only. A denied run is retired as a whole. */
export function riskRetrySelection(
	run: ReturnType<typeof riskDisposition>,
	refreshed: readonly RiskCheck[] | null
): readonly number[] {
	if (run.accessLost !== false || !refreshed || hasMissingEntry(refreshed)) return Object.freeze([]);
	return Object.freeze(run.receipts.flatMap(receipt => {
		if (receipt.kind !== 'failed' && receipt.kind !== 'unknown' && receipt.kind !== 'skipped') return [];
		const matches = refreshed.filter(row => row.user_id === receipt.user_id);
		const [row] = matches;
		return matches.length === 1 && row.permitted === true && row.verifiedIncomplete === true &&
			row.updated_at === receipt.updated_at && row.level === receipt.level
			? [receipt.user_id] : [];
	}));
}

type Device = Readonly<{ id: number; user_id: number; enroll_state: string }>;

export function deviceLookup(
	input: string, submitted: string | null, result: 'loading' | 'failed' | readonly Device[]
) {
	const query = input.trim();
	if (!query && submitted === null) return 'initial';
	if (!query || query !== submitted) return 'unsubmitted';
	if (typeof result === 'string') return result === 'loading' ? 'loading' : 'failed';
	if (!/^[1-9]\d*$/.test(query) || !safePositiveInt(Number(query)) ||
		hasMissingEntry(result) || result.some(row => !safePositiveInt(row.id) || row.user_id !== Number(query))) return 'failed';
	return result.length ? 'results' : 'empty';
}

export function queueCount(matches: number, limit: number, filtered: boolean, total?: number) {
	const validMatches = isCount(matches);
	if (!validMatches || !isCount(limit) || (total !== undefined && (!isCount(total) || total < matches))) {
		return Object.freeze({ matches: validMatches ? matches : null, possiblyTruncated: true, queueTotal: null });
	}
	const known = total !== undefined;
	const truncated = known ? total > matches && (!filtered || matches >= limit) : matches >= limit;
	return Object.freeze({
		matches, possiblyTruncated: truncated,
		queueTotal: known ? total : !filtered && !truncated ? matches : null
	});
}

/** waiting contains only enrolled devices. Never decrement an unrelated queue count. */
export function deviceRevocation(
	target: Device, byUser: readonly Device[], waiting: readonly Device[], status: number, body: unknown
) {
	const confirmed = status === 200 && safePositiveInt(target.id) !== undefined &&
		safePositiveInt(target.user_id) !== undefined && isRecord(body) &&
		body.device_id === target.id && body.state === 'revoked';
	const matches = (row: Device) => row.id === target.id && row.user_id === target.user_id;
	const snapshot = (row: Device) => Object.freeze({
		id: row.id, user_id: row.user_id,
		enroll_state: confirmed && matches(row) ? 'revoked' : row.enroll_state
	});
	return Object.freeze({
		deviceId: target.id, status, confirmed,
		byUser: Object.freeze(byUser.map(snapshot)),
		waiting: Object.freeze(waiting.filter(row => !confirmed || !matches(row)).map(snapshot))
	});
}

type CoverageLink =
	| Readonly<{ kind: 'scope' | 'client_type'; detail: string; severity: 'danger' | 'warning' }>
	| Readonly<{ kind: 'covering' | 'covered'; policy_id: number; shadowed_by_id: number }>;

export function coverageDestination(link: CoverageLink, activeIds: readonly number[], canWrite: boolean) {
	const fallback = Object.freeze({ view: 'diagnostics' } as const);
	if (canWrite !== true) return fallback;
	if ('detail' in link) {
		const detail = link.detail.trim();
		if (!detail || detail === '__no_policies__') return fallback;
		return Object.freeze({
			view: 'draft', source: 'coverage', state: 'off',
			gap_kind: link.kind, gap_value: link.detail, severity: link.severity
		} as const);
	}
	const id = link.kind === 'covering' ? link.shadowed_by_id : link.policy_id;
	return safePositiveInt(id) && activeIds.includes(id)
		? Object.freeze({ view: 'edit', id } as const) : fallback;
}

export function templateState(templates: readonly unknown[] | null, canWrite: boolean) {
	const phase = templates === null || hasMissingEntry(templates) ? 'retry' : templates.length ? 'results' : 'empty';
	return Object.freeze({
		phase, manualCreate: phase === 'empty' && canWrite === true
	} as const);
}

type ImpactCheck = Readonly<{
	actorId: number;
	policyName: string;
	canWrite: boolean;
	currentPreview: boolean;
	remainingAdmins: number | null;
	acknowledged?: boolean;
	typedName?: string;
}>;

function isCount(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function impactAddresses(users: readonly unknown[]) {
	const addresses = new SvelteMap<number, string>();
	for (const user of users) {
		if (!isRecord(user) || typeof user.address !== 'string' || !user.address.trim()) return null;
		const id = safePositiveInt(user.id);
		if (!id || addresses.has(id)) return null;
		addresses.set(id, user.address);
	}
	return addresses;
}

/** The remaining-admin check is separate evidence. A zero-impact preview cannot prove reachability. */
export function promotionReview(check: ImpactCheck, status: number, body: unknown) {
	if (check.canWrite !== true) return 'restricted';
	if (check.currentPreview !== true || !safePositiveInt(check.actorId) || !check.policyName.trim() ||
		!isRecord(body) || body.window !== '7d' || typeof body.self_locked_out !== 'boolean' ||
		!isCount(body.would_block_users) || !isCount(body.would_block_admins) ||
		!Array.isArray(body.blocked_users) || !Array.isArray(body.admin_users)) return 'incomplete';
	const { would_block_users: users, would_block_admins: admins } = body;
	const blocked = impactAddresses(body.blocked_users);
	const privileged = impactAddresses(body.admin_users);
	if (!blocked || !privileged || body.total !== users || body.shown !== blocked.size ||
		privileged.size !== admins || admins > users || blocked.size > users ||
		new SvelteSet([...blocked.keys(), ...privileged.keys()]).size > users ||
		('status' in body && body.status !== status) ||
		(users > 0 ? status !== 409 || body.code !== 'policy_impact' || !blocked.size
			: status !== 200 || 'code' in body)) return 'incomplete';
	for (const row of body.blocked_users as readonly unknown[]) {
		if (!isRecord(row) || typeof row.id !== 'number' ||
			row.is_admin !== privileged.has(row.id) ||
			(row.is_admin && row.address !== privileged.get(row.id))) return 'incomplete';
	}
	if (body.self_locked_out || blocked.has(check.actorId) || privileged.has(check.actorId) ||
		!safePositiveInt(check.remainingAdmins)) return 'lockout';
	if (users > 0 && check.acknowledged !== true) return 'acknowledge';
	if (admins > 0 && check.typedName !== check.policyName) return 'type-name';
	return 'reviewed';
}

type Resource = Readonly<{
	id: number;
	name: string;
	deleted_at?: string | null;
	state?: 'off' | 'report_only' | 'on';
}>;
type Change = 'restore-policy' | 'restore-location' | 'delete-location' | 'delete-strength' | 'delete-terms';

/** Reconcile by ID with a fresh list including tombstones. A policy restore has no JSON body. */
export function resourceReceipt(
	action: Change, target: Resource,
	reply: Readonly<{ status: number; body?: unknown; reason?: string; confirmation?: string }>,
	refreshed: readonly Resource[] | null
) {
	const identity = { action, id: target.id, name: target.name };
	if (action === 'delete-strength' && reply.confirmation !== 'DELETE') {
		return Object.freeze({ ...identity, phase: 'confirm', dialogOpen: true } as const);
	}
	const committed = action === 'restore-location'
		? reply.status === 200 && isRecord(reply.body) && reply.body.id === target.id
		: reply.status === 204;
	if (!committed) return Object.freeze({
		...identity, phase: 'failed', dialogOpen: true, reason: reply.reason, status: reply.status
	} as const);
	if (!safePositiveInt(target.id)) return Object.freeze({ ...identity, phase: 'unconfirmed' } as const);
	if (!refreshed || hasMissingEntry(refreshed) || refreshed.some(row => !safePositiveInt(row.id))) {
		return Object.freeze({ ...identity, phase: 'refresh-failed', committed } as const);
	}
	if (action === 'restore-policy' && new SvelteSet(refreshed.map(row => row.id)).size !== refreshed.length) {
		return Object.freeze({ ...identity, phase: 'unconfirmed' } as const);
	}
	const rows = refreshed.filter(row => row.id === target.id);
	const [row] = rows;
	if (row?.deleted_at != null && !Number.isFinite(instant(row.deleted_at))) {
		return Object.freeze({ ...identity, phase: 'unconfirmed' } as const);
	}
	if (action === 'restore-policy' || action === 'restore-location') {
		if (rows.length === 1 && !row.deleted_at && (action !== 'restore-policy'
			|| row.state === 'off' || row.state === 'report_only' || row.state === 'on')) {
			return Object.freeze({ ...identity, phase: 'restored', name: row.name, state: row.state } as const);
		}
		return Object.freeze({ ...identity, phase: 'unconfirmed' } as const);
	}
	const deleted = action === 'delete-location' ? rows.length === 1 && !!row.deleted_at : !rows.length;
	return Object.freeze({ ...identity, phase: deleted ? 'deleted' : 'retained' } as const);
}

type Lookup = Readonly<{ user?: string; correlation_id?: string; since?: string }>;
type Reply = Readonly<{ status: number; body?: unknown }>;

/** Both the deep link and the form use why-lookup, which supports the intersection. */
export function whyLookup(input: Lookup, reply?: Reply) {
	const user = input.user?.trim() ?? '';
	const correlation_id = input.correlation_id?.trim() ?? '';
	const since = input.since ?? '7d';
	const query = Object.freeze({ user, correlation_id, since });
	const scope = { query, atLimit: since === '30d' };
	if ((!user && !correlation_id) || !['24h', '7d', '30d'].includes(since)) {
		return Object.freeze({ ...scope, phase: 'unsupported' } as const);
	}
	if (!reply) return Object.freeze({ ...scope, phase: 'loading' } as const);
	if (reply.status === 404 && user) return Object.freeze({ ...scope, phase: 'user-not-found' } as const);
	const error = Object.freeze({ ...scope, phase: 'error', status: reply.status } as const);
	const { body } = reply;
	if (reply.status !== 200 || !isRecord(body) || body.found !== true || !Array.isArray(body.rows)) {
		return error;
	}
	const resolved = safePositiveInt(body.user_id);
	if (user && (!resolved || (/^\d+$/.test(user) && Number(user) !== resolved))) return error;
	const records: SignIn[] = [];
	const seen = new Set<number>();
	for (const raw of body.rows as readonly unknown[]) {
		const row = signIn(raw);
		if (!row || (correlation_id && row.correlation_id !== correlation_id) ||
			(user && row.user_id !== resolved) || seen.has(row.id)) return error;
		seen.add(row.id);
		records.push(row);
	}
	return Object.freeze({
		...scope, phase: records.length ? 'results' : 'empty', records: Object.freeze(records)
	} as const);
}

type TraceStep = Readonly<ReturnType<typeof readTraceRows>[number]>;

function traceSnapshot(rows: readonly TraceStep[]) {
	return Object.freeze(rows.map(row => Object.freeze({ ...row })));
}

function signIn(raw: unknown) {
	if (!isRecord(raw) || typeof raw.occurred_at !== 'string' || !Number.isFinite(instant(raw.occurred_at)) ||
		typeof raw.decision !== 'string' || !raw.decision.trim() || typeof raw.report_only !== 'boolean' ||
		!Array.isArray(raw.evaluated)) return null;
	const id = safePositiveInt(raw.id);
	const user_id = safePositiveInt(raw.user_id);
	const matched = raw.matched_policy_id === null ? null : safePositiveInt(raw.matched_policy_id);
	if (!id || matched === undefined || (raw.user_id !== null && !user_id)) return null;
	const text = (value: unknown) => typeof value === 'string' && value.trim() ? value : undefined;
	const trace = readTraceRows(raw.evaluated, matched);
	const ip = text(raw.source_ip);
	const client_type = text(raw.client_type);
	const protocol = text(raw.protocol);
	const country = text(raw.country);
	const seed = Object.freeze({
		...(user_id && { user_id }),
		...(ip && { ip }),
		...(client_type && { client_type }),
		...(protocol && { protocol }),
		...(country && { country })
	});
	return Object.freeze({
		id, user_id, correlation_id: text(raw.correlation_id), occurred_at: raw.occurred_at,
		decision: raw.decision, matched_policy_id: matched, report_only: raw.report_only,
		would_decision: text(raw.would_decision), trace: traceSnapshot(trace), seed
	});
}
type SignIn = NonNullable<ReturnType<typeof signIn>>;

export function simulationPrefill(lookup: ReturnType<typeof whyLookup>, eventId?: number) {
	if (lookup.phase === 'loading') return Object.freeze({ phase: 'loading' } as const);
	if (!('records' in lookup)) return Object.freeze({ phase: 'error' } as const);
	const row = eventId === undefined ? lookup.records[0] : lookup.records.find(item => item.id === eventId);
	if (!row) return Object.freeze({ phase: 'not-found' } as const);
	return Object.freeze({
		phase: 'ready', input: Object.freeze({ from_signin: row.id, ...row.seed }),
		imported: Object.freeze(Object.keys(row.seed))
	} as const);
}

export type SimulationInput = Readonly<{
	from_signin?: number;
	user_id?: number;
	is_guest?: boolean;
	ip?: string;
	client_type?: string;
	protocol?: string;
	country?: string;
	device_fp?: string;
	auth_method?: string;
	device_trust?: string;
	user_agent?: string;
}>;

/** Each edit and each run replaces the snapshot, even if the operator reverts a change. */
export function simulationSnapshot(input: SimulationInput, phase: 'edited' | 'loading') {
	return Object.freeze({ phase, input: Object.freeze({ ...input }) });
}
type Snapshot = ReturnType<typeof simulationSnapshot>;

function simulationResult(input: SimulationInput, reply: Reply) {
	if (reply.status !== 200) return Object.freeze({ input, phase: 'error', status: reply.status } as const);
	const evidence = readSimulateEvidence(reply.body);
	const incomplete = Object.freeze({ input, phase: 'incomplete' } as const);
	if (!evidence || !isRecord(reply.body) || !Array.isArray(reply.body.evaluated) ||
		evidence.trace.length !== reply.body.evaluated.length) return incomplete;
	const { matchedPolicyId, matchedPolicyName, decision, reportOnly, trace } = evidence;
	if (trace.some(row => !safePositiveInt(row.policy_id) || !row.policy_name.trim() || !row.outcome.trim()) ||
		new Set(trace.map(row => row.policy_id)).size !== trace.length) return incomplete;
	const applied = trace.filter(row => row.outcome === 'applied');
	if (matchedPolicyId === null ? applied.length !== 0 :
		applied.length !== 1 || applied[0].policy_id !== matchedPolicyId || !matchedPolicyName?.trim()) {
		return incomplete;
	}
	return Object.freeze({
		input, phase: matchedPolicyId !== null ? 'matched' : reportOnly ? 'report-only' : 'no-match',
		matchedPolicyId, matchedPolicyName, decision, trace: traceSnapshot(trace),
		reportOnly: reportOnly && Object.freeze({ ...reportOnly })
	} as const);
}

type Simulation = Snapshot | ReturnType<typeof simulationResult>;

export function finishSimulation(current: Simulation, request: Snapshot, reply: Reply): Simulation {
	if (current !== request || current.phase !== 'loading') return current;
	return simulationResult(request.input, reply);
}

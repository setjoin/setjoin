import { SvelteSet } from 'svelte/reactivity';
import { hasGrant, hasMissingEntry } from './evidenceBounds';
import { compareInstants, instant } from './evidenceTime';

// W23 Stage 0. Only synthetic, public labels and audit references belong in fixtures.
// No decision here grants access, persists an audit record or changes a live switch.
export const posture = Object.freeze({ enabledByDefault: false, liveVerification: 'pending' });

type Permission = 'system.config' | 'office.manage' | 'office.view';
export type Decision = Readonly<{
	confirmed: boolean;
	permissions: readonly Permission[];
	actor: string;
	reason: string;
}>;

function approval(decision: Decision, permission: Permission) {
	const actor = decision.actor.trim();
	const reason = decision.reason.trim();
	if (decision.confirmed !== true || !hasGrant(decision.permissions, permission) || !actor || !reason) {
		return null;
	}
	return Object.freeze({ actor, reason });
}

function unique(values: readonly string[]) {
	return !hasMissingEntry(values) && values.every(value => typeof value === 'string' && value.trim() !== '')
		&& new SvelteSet(values).size === values.length;
}

// Restrict fixture destinations to public test labels. Never echo credentials or signed URLs.
function fixtureUrl(value: string) {
	if (typeof value !== 'string') return false;
	try {
		const url = new URL(value);
		return url.protocol === 'https:' && url.hostname.endsWith('.test') &&
			url.hostname.split('.').every(label => label.length > 0) &&
			!url.username && !url.password && !url.search && !url.hash;
	} catch {
		return false;
	}
}

type ReadResult<T> = 'loading' | 'failed' | readonly T[];

// T62
export type Feature = Readonly<{
	key: string;
	name: string;
	category: 'protocol' | 'workload' | 'security_policy' | 'unknown';
	storedEnabled: boolean | null;
	defaultEnabled: boolean;
	gatewayEffective: boolean | null;
	gatewaySource: string;
	impact: string;
}>;

function featureRow(row: Feature) {
	const { key, category, storedEnabled, defaultEnabled, gatewayEffective, gatewaySource, impact } = row;
	const name = row.name.replace(/\b(imap|smtp)\b/gi, token => token.toUpperCase());
	const relation = storedEnabled === null || gatewayEffective === null ? 'unknown'
		: storedEnabled === gatewayEffective ? 'match' : 'different';
	return Object.freeze({ key, category, name, storedEnabled, defaultEnabled, gatewayEffective,
		gatewaySource, impact, relation });
}

export function registry(result: ReadResult<Feature>, permissions: readonly Permission[] = []) {
	const features = typeof result === 'string' ? [] : result;
	const valid = typeof result !== 'string' && !hasMissingEntry(features) &&
		unique(features.map(row => row.key)) && features.every(row =>
			['protocol', 'workload', 'security_policy', 'unknown'].includes(row.category) &&
			typeof row.name === 'string' && typeof row.defaultEnabled === 'boolean' &&
			(row.storedEnabled === null || typeof row.storedEnabled === 'boolean') &&
			(row.gatewayEffective === null || typeof row.gatewayEffective === 'boolean'));
	const status = result === 'loading' ? 'loading' : valid ? 'ready' : 'failed';
	const rows = Object.freeze(status === 'ready' ? features.map(featureRow) : []);
	const canEdit = status === 'ready' && hasGrant(permissions, 'system.config');
	return Object.freeze({ status, rows, canEdit, canRetry: status === 'failed',
		canEnforce: canEdit && !rows.some(row => row.category === 'unknown') });
}

type Registry = ReturnType<typeof registry>;

export function findFeatures(view: Registry, query = '', differencesOnly = false) {
	const term = query.trim().toLowerCase();
	return Object.freeze(view.rows.filter(row =>
		(!differencesOnly || row.relation === 'different') &&
		[row.name, row.key].some(value => value.toLowerCase().includes(term))));
}

type Target = Readonly<{ key: string; enabled: boolean }>;

export function previewPreset(view: Registry, targets: readonly Target[], trigger: string) {
	if (!view.canEdit || !targets.length || hasMissingEntry(targets) || !unique(targets.map(item => item.key))) return null;
	const byKey = new Map(view.rows.map(row => [row.key, row]));
	const items = targets.flatMap(({ key, enabled }) => {
		const row = byKey.get(key);
		if (!row || row.category === 'unknown' || key === 'dengbao.sod_mode' || typeof enabled !== 'boolean') return [];
		const current = row.storedEnabled ?? row.defaultEnabled;
		const direction = current === enabled ? 'unchanged' : enabled ? 'enable' : 'disable';
		return [Object.freeze({ row, enabled, direction })];
	});
	if (items.length !== targets.length) return null;
	const enable = items.filter(item => item.direction === 'enable').length;
	const disable = items.filter(item => item.direction === 'disable').length;
	const counts = Object.freeze({ enable, disable, unchanged: items.length - enable - disable });
	return Object.freeze({ source: view, items: Object.freeze(items), counts, trigger });
}

type Preview = NonNullable<ReturnType<typeof previewPreset>>;

export function closePreset(plan: Preview, current: Registry, decision: Decision) {
	const audit = plan.source === current ? approval(decision, 'system.config') : null;
	const writes = Object.freeze(audit ? plan.items
		.filter(item => item.direction !== 'unchanged')
		.map(({ row, enabled }) => Object.freeze({ key: row.key, enabled })) : []);
	return Object.freeze({ restoreFocus: plan.trigger, writes, audit: writes.length ? audit : null });
}

// A rejected write still needs review even if the subsequent read happens to agree.
export function reconcilePreset(submission: ReturnType<typeof closePreset>, reloaded: Registry,
	acceptedKeys: readonly string[]) {
	const rows = new Map(reloaded.rows.map(row => [row.key, row]));
	const accepted = new Set(acceptedKeys);
	const remaining = submission.writes.filter(({ key, enabled }) => {
		const row = rows.get(key);
		return reloaded.status !== 'ready' || !accepted.has(key) ||
			row?.category === 'unknown' || row?.storedEnabled !== enabled;
	});
	const confirmed = submission.writes.length > 0 && !remaining.length &&
		acceptedKeys.length === submission.writes.length;
	return Object.freeze({ confirmed, remaining: Object.freeze(remaining) });
}

// T63. Save and activate are distinct decisions. Release switches use system.config via T62.
export type OfficeDraft = Readonly<{
	providerId: string;
	expectedGeneration: number;
	proofDiscoveryUrl: string;
	wopiPublicBaseUrl: string;
	editorUrl: string;
	buildId: string | null;
	privateAllowHosts: readonly string[];
	privateAllowCidrs: readonly string[];
	reason: string;
}>;

export function reviewOffice(draft: OfficeDraft) {
	const { providerId, expectedGeneration, proofDiscoveryUrl, wopiPublicBaseUrl, editorUrl,
		buildId, privateAllowHosts, privateAllowCidrs, reason } = draft;
	if (!providerId.trim() || !reason.trim() || !Number.isSafeInteger(expectedGeneration) ||
		hasMissingEntry(privateAllowHosts) || hasMissingEntry(privateAllowCidrs) ||
		expectedGeneration < 0 || ![proofDiscoveryUrl, wopiPublicBaseUrl, editorUrl].every(fixtureUrl)) {
		return null;
	}
	const fields = Object.freeze({ providerId, expectedGeneration, proofDiscoveryUrl, wopiPublicBaseUrl,
		editorUrl, buildId, privateAllowHosts: Object.freeze([...privateAllowHosts]),
		privateAllowCidrs: Object.freeze([...privateAllowCidrs]), reason: reason.trim() });
	return Object.freeze({ fields, firstWrite: 'confirm-save', back: 'endpoints' });
}

type OfficeReview = NonNullable<ReturnType<typeof reviewOffice>>;
type Provider = Readonly<{ providerId: string; generation: number; configSha256: string }>;
type SaveReceipt = Provider & Readonly<{ routeState: 'connected_inactive'; qualified: false }>;

export function saveOffice(review: OfficeReview, decision: Decision, receipt: SaveReceipt | null) {
	const audit = approval(decision, 'office.manage');
	const { providerId, expectedGeneration, reason } = review.fields;
	if (!audit || audit.reason !== reason || !receipt || receipt.providerId !== providerId ||
		!Number.isSafeInteger(receipt.generation) || receipt.generation !== expectedGeneration + 1 ||
		typeof receipt.configSha256 !== 'string' || !receipt.configSha256.trim() ||
		receipt.routeState !== 'connected_inactive' || receipt.qualified !== false) return null;
	const { generation, configSha256 } = receipt;
	const edit = Object.freeze({ ...review.fields, expectedGeneration: generation });
	return Object.freeze({ providerId, generation, configSha256, edit, audit, enabled: false });
}

type Saved = NonNullable<ReturnType<typeof saveOffice>>;
export type Qualification = Readonly<{
	providerId: string;
	providerGeneration: number;
	configSha256: string;
	qualificationId: string;
	status: 'passed' | 'failed' | 'expired' | 'pending';
	expiresAt: string;
}>;

export function reviewActivation(saved: Saved, activeId: string | null, check: Qualification | null,
	nowMs: number) {
	const { providerId, generation, configSha256 } = saved;
	const matches = check && check.providerId === providerId && check.providerGeneration === generation &&
		check.configSha256 === configSha256 && typeof activeId === 'string' &&
		activeId.trim() !== '' && check.qualificationId === activeId;
	const status = !check ? 'pending' : !matches ? 'stale' : check.status !== 'passed' ? check.status
		: Number.isSafeInteger(nowMs) && compareInstants(check.expiresAt, nowMs) > 0 ? 'passed' : 'expired';
	const target = status === 'passed' && check ? Object.freeze({ providerId, generation, configSha256,
		qualificationId: check.qualificationId, expiresAt: check.expiresAt,
		buildId: saved.edit.buildId, scope: 'all' as const }) : null;
	return Object.freeze({ status, target });
}

type Activation = NonNullable<ReturnType<typeof reviewActivation>['target']>;
type ActivationReceipt = Readonly<{
	providerId: string;
	generation: number;
	qualificationId: string;
	routeState: string;
	scope: Readonly<{ type: string }>;
}>;

export function activateOffice(target: Activation, decision: Decision, nowMs: number,
	receipt: ActivationReceipt | null, reloaded: (Provider & Readonly<{ routeState: string }>) | null) {
	const audit = approval(decision, 'office.manage');
	if (!audit || !Number.isSafeInteger(nowMs) || !(compareInstants(target.expiresAt, nowMs) > 0)) return null;
	const enabled = receipt !== null && reloaded !== null && receipt.providerId === target.providerId &&
		Number.isSafeInteger(receipt.generation) && receipt.generation === target.generation + 1 &&
		receipt.qualificationId === target.qualificationId &&
		receipt.scope?.type === target.scope && Object.keys(receipt.scope).length === 1 &&
		receipt.routeState === 'active_for_scope' && reloaded.routeState === receipt.routeState &&
		reloaded.providerId === target.providerId && reloaded.generation === receipt.generation &&
		reloaded.configSha256 === target.configSha256;
	return Object.freeze({ target, audit, enabled });
}

// T66
type Destination = Readonly<{ url: string; eventTypes: readonly string[] }>;
export type Subscription = Destination & Readonly<{ id: number; isActive: boolean }>;
export type Delivery = Readonly<{ eventType: string; status: string; createdAt: string }>;
type Log = Readonly<{
	id: number;
	url: string;
	status: 'loading' | 'failed' | 'never-delivered' | 'ready';
	rows: readonly Delivery[];
}>;

export function eventChoices(catalog: readonly string[], selected: readonly string[], toggle?: string) {
	if (hasMissingEntry(catalog) || hasMissingEntry(selected)) {
		return Object.freeze({ choices: Object.freeze([]), eventTypes: Object.freeze([]), count: 0 });
	}
	const pressed = new Set(selected);
	if (toggle && catalog.includes(toggle)) {
		if (pressed.has(toggle)) pressed.delete(toggle);
		else pressed.add(toggle);
	}
	const choices = [...new Set(catalog)].map(name => Object.freeze({ name, pressed: pressed.has(name) }));
	const eventTypes = Object.freeze(choices.filter(item => item.pressed).map(item => item.name));
	return Object.freeze({ choices: Object.freeze(choices), eventTypes, count: eventTypes.length });
}

type Action = (Destination & Readonly<{ kind: 'create' }>) |
	Readonly<{ kind: 'rotate' | 'delete'; id: number }>;
type Review = Destination & Readonly<{
	kind: Action['kind'];
	id: number | null;
	effectiveWhen: 'after-success' | 'verify-on-reload';
	effect: 'check-reloaded-status' | 'replace-receiver-key-before-next-delivery' | 'stop-deliveries';
}>;
type Request = Readonly<{ review: Review; audit: NonNullable<ReturnType<typeof approval>> }>;
type Hooks = Readonly<{
	status: 'loading' | 'failed' | 'empty' | 'ready';
	rows: readonly Subscription[];
	log: Log | null;
	review: Review | null;
	pending: Request | null;
	result: 'failed' | 'active' | 'inactive' | 'unconfirmed' | 'rotated' | 'deleted' | null;
	created: Readonly<{ id: number; url: string; scope: 'self' | 'organization' }> | null;
	oneTimeSecret: '••••' | null;
	lastConfirmed: Request | null;
}>;

function subscription({ id, url, eventTypes, isActive }: Subscription) {
	return Object.freeze({ id, url, isActive, eventTypes: Object.freeze([...eventTypes]) });
}

export function subscriptions(result: ReadResult<Subscription>): Hooks {
	const rows = typeof result === 'string' ? [] : result;
	const valid = typeof result !== 'string' && !hasMissingEntry(rows) &&
		rows.every(row => Number.isSafeInteger(row.id) && row.id > 0 &&
			typeof row.isActive === 'boolean' && fixtureUrl(row.url) && unique(row.eventTypes)) &&
		new SvelteSet(rows.map(row => row.id)).size === rows.length;
	const status: Hooks['status'] = result === 'loading' ? 'loading'
		: !valid ? 'failed' : rows.length ? 'ready' : 'empty';
	return Object.freeze({ status, rows: Object.freeze(valid ? rows.map(subscription) : []), log: null, review: null,
		pending: null, result: null, created: null, oneTimeSecret: null, lastConfirmed: null });
}

// The frozen loading snapshot identifies a request even for A -> B -> A.
export function openLog(state: Hooks, id: number, systemConsole: boolean): Hooks {
	const row = state.rows.find(item => item.id === id);
	const log: Log | null = systemConsole === true && row
		? Object.freeze({ id, url: row.url, status: 'loading', rows: Object.freeze([]) }) : null;
	return Object.freeze({ ...state, log });
}

export function receiveLog(state: Hooks, request: Log, result: readonly Delivery[] | 'failed'): Hooks {
	if (state.log !== request || request.status !== 'loading') return state;
	const failed = result === 'failed' || hasMissingEntry(result)
		|| result.some(row => !Number.isFinite(instant(row.createdAt)));
	const rows = failed ? [] : result.map(({ eventType, status, createdAt }) =>
		Object.freeze({ eventType, status, createdAt }));
	const status: Log['status'] = failed ? 'failed' : rows.length ? 'ready' : 'never-delivered';
	const log: Log = Object.freeze({ ...request, status, rows: Object.freeze(rows) });
	return Object.freeze({ ...state, log });
}

export function reviewWebhook(state: Hooks, action: Action): Hooks {
	if (state.pending || state.status === 'loading' || state.status === 'failed') return state;
	const target = action.kind === 'create' ? action
		: action.kind === 'rotate' || action.kind === 'delete' ? state.rows.find(row => row.id === action.id) : null;
	if (!target || !fixtureUrl(target.url) || !unique(target.eventTypes) ||
		(action.kind === 'create' && !target.eventTypes.length)) {
		return Object.freeze({ ...state, review: null, result: 'failed', created: null, oneTimeSecret: null });
	}
	const effect: Review['effect'] = action.kind === 'create' ? 'check-reloaded-status'
		: action.kind === 'delete' ? 'stop-deliveries' : 'replace-receiver-key-before-next-delivery';
	const review: Review = Object.freeze({ kind: action.kind, id: action.kind === 'create' ? null : action.id,
		effectiveWhen: action.kind === 'create' ? 'verify-on-reload' : 'after-success',
		url: target.url, eventTypes: Object.freeze([...target.eventTypes]), effect });
	return Object.freeze({ ...state, review, result: null, created: null, oneTimeSecret: null });
}

export function submitWebhook(state: Hooks, decision: Decision): Hooks {
	if (state.pending || !state.review) return state;
	if (!decision.confirmed) return Object.freeze({ ...state, review: null, result: null });
	const audit = approval(decision, 'system.config');
	if (!audit) return state;
	const pending = Object.freeze({ review: state.review, audit });
	return Object.freeze({ ...state, pending, result: null });
}

// The request supplies the operation context. Only the create response carries scope.
type HookReceipt =
	| Readonly<{ kind: 'create'; id: number; url: string; scope: 'self' | 'organization';
		secret: string; reloaded: Subscription | null }>
	| Readonly<{ kind: 'rotate'; secret: string }>
	| Readonly<{ kind: 'delete' }>;

export function settleWebhook(state: Hooks, request: Request, receipt: HookReceipt | null): Hooks {
	if (state.pending !== request) return state;
	const { review } = request;
	const failed: Hooks = Object.freeze({ ...state, pending: null, result: 'failed' });
	if (!receipt || receipt.kind !== review.kind) return failed;
	const done = { ...state, review: null, pending: null, lastConfirmed: request };
	if (receipt.kind === 'delete') {
		const rows = Object.freeze(state.rows.filter(row => row.id !== review.id));
		return Object.freeze({ ...done, rows, status: rows.length ? 'ready' : 'empty',
			log: state.log?.id === review.id ? null : state.log, result: 'deleted' });
	}
	if (typeof receipt.secret !== 'string' || !receipt.secret.trim()) return failed;
	const oneTimeSecret: Hooks['oneTimeSecret'] = '••••';
	if (receipt.kind === 'rotate') return Object.freeze({ ...done, result: 'rotated', oneTimeSecret });
	const { id, url, reloaded } = receipt;
	if (!Number.isSafeInteger(id) || id < 1 || state.rows.some(row => row.id === id) ||
		url !== review.url || !['self', 'organization'].includes(receipt.scope)) return failed;
	const created = Object.freeze({ id, url, scope: receipt.scope });
	if (!reloaded || reloaded.id !== id || reloaded.url !== url || typeof reloaded.isActive !== 'boolean' ||
		hasMissingEntry(reloaded.eventTypes) || reloaded.eventTypes.length !== review.eventTypes.length ||
		!review.eventTypes.every(event => reloaded.eventTypes.includes(event))) {
		return Object.freeze({ ...done, created, result: 'unconfirmed', oneTimeSecret });
	}
	const rows = Object.freeze([...state.rows, subscription(reloaded)]);
	return Object.freeze({ ...done, rows, created, status: 'ready', oneTimeSecret,
		result: reloaded.isActive ? 'active' : 'inactive' });
}

export function dismissSecret(state: Hooks): Hooks {
	return Object.freeze({ ...state, oneTimeSecret: null });
}

/** T32 Stage-0 synthetic presentation only. T05 supplies effective grants. */
const posture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
} as const);

interface Identity {
	readonly organizationId: string;
	readonly subjectId: string;
	readonly deviceId: string;
	readonly authGeneration: number;
	readonly selectionGeneration: number;
	readonly revocationGeneration: number;
	readonly catalogRevision: number;
}

interface Scope extends Identity {
	readonly companyId: string;
	readonly membershipRevision: number;
}

export interface WorkbenchGrant extends Scope {
	readonly appId: string;
	readonly receiptId: string;
	readonly action: 'open';
	readonly status: 'granted' | 'revoked';
	readonly expiresAtMs: number;
}

export interface WorkbenchApp {
	readonly appId: string;
	readonly namespace: string;
	readonly path: string;
	readonly version: number;
	readonly contractVersion: number;
	readonly domain: 'erp';
	readonly authorization: 't05';
	readonly switchedOn: boolean;
	readonly dependencies: readonly string[];
}

export interface WorkbenchSnapshot extends Identity {
	readonly host: 'web' | 'online-electron';
	readonly widthPx: number;
	readonly nowMs: number;
	readonly role: 'employee' | 'guest';
	readonly memberships: readonly Readonly<{ companyId: string; revision: number }>[];
	readonly selectedCompanyId: string | null;
	readonly availableDependencies: readonly string[];
	readonly catalog: readonly WorkbenchApp[];
	/** One effective decision per app for this selection. */
	readonly grants: readonly WorkbenchGrant[];
}

/** A reference to recheck against a fresh snapshot. Carries no cached business content. */
export interface WorkbenchEntry extends Scope {
	readonly appId: string;
	readonly path: string;
	readonly version: number;
	readonly contractVersion: number;
	readonly receiptId: string;
}

export type WorkbenchIntent =
	| Readonly<{ kind: 'list' }>
	| Readonly<{
		kind: 'open' | 'deep-link' | 'history' | 'load-complete' | 'load-error';
		entry: WorkbenchEntry;
	}>
	| Readonly<{
		kind: 'key';
		entry: WorkbenchEntry;
		key: 'ArrowDown' | 'ArrowUp' | 'Home' | 'End' | 'Enter' | ' ' | 'Escape';
	}>;

type State = 'invalid' | 'no-permission' | 'no-company' | 'one-entry' | 'multiple-entries'
	| 'upgrade-required' | 'blocked' | 'loading' | 'ready' | 'error';

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function uniqueIds(values: readonly string[]): boolean {
	if (!Array.isArray(values)) return false;
	const seen = new Set<string>();
	for (const value of values) {
		if (!validId(value) || seen.has(value)) return false;
		seen.add(value);
	}
	return true;
}

function validIdentity(input: Identity): boolean {
	return validId(input.organizationId) && validId(input.subjectId) && validId(input.deviceId) &&
		positive(input.authGeneration) && positive(input.selectionGeneration) &&
		positive(input.revocationGeneration) && positive(input.catalogRevision);
}

function validSnapshot(input: WorkbenchSnapshot): boolean {
	if (!input || (input.host !== 'web' && input.host !== 'online-electron') ||
		(input.role !== 'employee' && input.role !== 'guest') ||
		!positive(input.widthPx) || !positive(input.nowMs) || !validIdentity(input) ||
		(input.selectedCompanyId !== null && !validId(input.selectedCompanyId)) ||
		!uniqueIds(input.availableDependencies) || !Array.isArray(input.memberships) ||
		!Array.isArray(input.catalog) || !Array.isArray(input.grants)) return false;

	const { memberships, catalog, grants } = input;
	return uniqueIds(memberships.map((row) => row?.companyId)) &&
		memberships.every((row) => positive(row.revision)) &&
		uniqueIds(catalog.map((app) => app?.appId)) &&
		uniqueIds(catalog.map((app) => app.namespace)) &&
		catalog.every((app) => app.domain === 'erp' && app.authorization === 't05' &&
			app.path === `/erp/${app.namespace}/${app.appId}` &&
			typeof app.switchedOn === 'boolean' && uniqueIds(app.dependencies) &&
			positive(app.version) && positive(app.contractVersion)) &&
		uniqueIds(grants.map((grant) => grant?.appId)) &&
		uniqueIds(grants.map((grant) => grant.receiptId)) &&
		grants.every((grant) => validIdentity(grant) && validId(grant.companyId) &&
			positive(grant.membershipRevision) && grant.action === 'open' && positive(grant.expiresAtMs) &&
			(grant.status === 'granted' || grant.status === 'revoked'));
}

function sameScope(current: Scope, candidate: Scope): boolean {
	return current.organizationId === candidate.organizationId &&
		current.subjectId === candidate.subjectId && current.deviceId === candidate.deviceId &&
		current.authGeneration === candidate.authGeneration &&
		current.companyId === candidate.companyId &&
		current.membershipRevision === candidate.membershipRevision &&
		current.selectionGeneration === candidate.selectionGeneration &&
		current.revocationGeneration === candidate.revocationGeneration &&
		current.catalogRevision === candidate.catalogRevision;
}

/** Reproject on every intent, including late completions and browser history traversal. */
export function projectErpWorkbenchEntryScope(
	input: WorkbenchSnapshot,
	intent: WorkbenchIntent = { kind: 'list' },
) {
	const narrow = positive(input?.widthPx) && input.widthPx < 768;
	const navigation = narrow ? 'drawer' : 'rail';
	const trigger = narrow ? 'drawer-trigger' : 'rail-trigger';
	const entries: WorkbenchEntry[] = [];
	let upgradeRequired = false;

	function result(state: State, entry: WorkbenchEntry | null = null) {
		const opening = state === 'loading' || state === 'ready';
		return Object.freeze({
			...posture,
			state,
			navigation,
			entries: Object.freeze(entries),
			upgradeRequired,
			target: opening ? entry : null,
			discardContent: state !== 'ready',
			focus: opening ? 'main' : entry ? 'entry' : trigger,
			focusedAppId: opening ? null : entry?.appId ?? null,
		} as const);
	}

	if (!validSnapshot(input) || !intent) return result('invalid');
	const denied = () => result(intent.kind === 'list' ? 'no-permission' : 'blocked');
	if (input.role !== 'employee') return denied();
	if (input.selectedCompanyId === null) {
		return result(intent.kind === 'list' ? 'no-company' : 'blocked');
	}
	const member = input.memberships.find((row) => row.companyId === input.selectedCompanyId);
	if (!member) return denied();

	const scope: Scope = {
		organizationId: input.organizationId,
		subjectId: input.subjectId,
		deviceId: input.deviceId,
		authGeneration: input.authGeneration,
		companyId: member.companyId,
		membershipRevision: member.revision,
		selectionGeneration: input.selectionGeneration,
		revocationGeneration: input.revocationGeneration,
		catalogRevision: input.catalogRevision,
	};
	const grants = new Map(input.grants.map((grant) => [grant.appId, grant]));
	for (const app of input.catalog) {
		const grant = grants.get(app.appId);
		if (!grant || !sameScope(scope, grant) || grant.status !== 'granted' ||
			grant.expiresAtMs <= input.nowMs || !app.switchedOn ||
			!app.dependencies.every((id) => input.availableDependencies.includes(id))) continue;
		// Only disclose a compatibility problem after checking entry eligibility.
		if (app.version !== 1 || app.contractVersion !== 1) {
			upgradeRequired = true;
			continue;
		}
		entries.push(Object.freeze({
			...scope,
			appId: app.appId,
			path: app.path,
			version: app.version,
			contractVersion: app.contractVersion,
			receiptId: grant.receiptId,
		}));
	}

	const listState = entries.length === 1 ? 'one-entry' : 'multiple-entries';
	if (intent.kind === 'list') {
		if (!entries.length) return upgradeRequired ? result('upgrade-required') : denied();
		return result(listState, entries[0]);
	}

	const reference = intent.entry;
	const index = entries.findIndex((item) => item.appId === reference?.appId);
	const entry = entries[index];
	if (!entry || !sameScope(entry, reference) || entry.receiptId !== reference.receiptId ||
		entry.path !== reference.path || !positive(reference.version) ||
		!positive(reference.contractVersion)) return result('blocked');
	if (entry.version !== reference.version || entry.contractVersion !== reference.contractVersion) {
		upgradeRequired = true;
		return result('upgrade-required');
	}

	switch (intent.kind) {
		case 'history':
		case 'deep-link':
		case 'open':
			return result('loading', entry);
		case 'load-complete':
			return result('ready', entry);
		case 'load-error':
			return result('error', entry);
		case 'key':
			switch (intent.key) {
				case 'Home': return result(listState, entries[0]);
				case 'End': return result(listState, entries[entries.length - 1]);
				case 'ArrowDown': return result(listState, entries[(index + 1) % entries.length]);
				case 'ArrowUp': return result(listState, entries[(index + entries.length - 1) % entries.length]);
				case 'Enter':
				case ' ': return result('loading', entry);
				case 'Escape': return result(listState);
			}
	}
	return result('blocked');
}

// Stage-0 pure synthetic TypeScript ERP boundary model. No live authority or writes.
export const erpCardT35a = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
} as const);

const sites = [
	['authorization-change', 'grant', 'grant-admin'],
	['authorization-change', 'revoke', 'grant-admin'],
	['cross-app-write', 'write', 'writer'],
	['reversal', 'reverse', 'reverser'],
	['export', 'export', 'exporter'],
	['outbound-send', 'send', 'sender'],
] as const;

type Site = (typeof sites)[number];
type Scope = Readonly<{
	actorId: string;
	organizationId: string;
	companyId: string;
	appId: string;
	category: Site[0];
	action: Site[1];
}>;

type Event = Scope & Readonly<{
	objectKey: string;
	version: number;
	time: string;
	correlationKey: string;
}>;

export type T35aMetadata = Event & Readonly<{
	result: 'admitted' | 'external-accepted' | 'external-unknown';
}>;

type Grant = Scope & Readonly<{
	role: Site[2];
	revision: number;
	state: 'active' | 'revoked';
	validFrom: string;
	expiresAt: string;
}>;

type Receipt = Readonly<{
	id: string;
	grantRevision: number;
	event: Event;
}>;

/** Each fixture covers one attempt and only the evidence for that attempt. */
export type T35aScenario = Readonly<{
	policy: 'minimal' | 'standard';
	phase: 'new' | 'external-submitted';
	event: Event;
	currentVersion: number;
	grantRevision: number;
	currentGrants: readonly Grant[];
	channelReceipts: readonly (Receipt & Readonly<{ status: 'accepted' }>)[];
	auditReceipts: readonly (Receipt & Readonly<{
		status: 'written' | 'failed';
		result: T35aMetadata['result'];
	}>)[];
}>;

// Only canonical synthetic keys can occupy metadata slots.
function key(value: string, prefix: string): boolean {
	return typeof value === 'string' && value.startsWith(prefix + '-') &&
		/^[1-9][0-9]{0,15}$/.test(value.slice(prefix.length + 1));
}

function instant(value: string): boolean {
	if (typeof value !== 'string' || value.length !== 24) return false;
	const ms = Date.parse(value);
	return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

function revision(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function single<T>(entries: readonly T[]): T | undefined {
	return Array.isArray(entries) && entries.length === 1 ? entries[0] : undefined;
}

function sameScope(a: Scope, b: Scope): boolean {
	return a.actorId === b.actorId && a.organizationId === b.organizationId &&
		a.companyId === b.companyId && a.appId === b.appId &&
		a.category === b.category && a.action === b.action;
}

function authorized(scenario: T35aScenario, event: Event): boolean {
	const { currentGrants, grantRevision, currentVersion } = scenario;
	const grant = single(currentGrants);
	return !!grant && sameScope(event, grant) &&
		sites.some(([category, action, role]) =>
			event.category === category && event.action === action && grant.role === role) &&
		grant.state === 'active' && revision(grantRevision) && grant.revision === grantRevision &&
		revision(event.version) && event.version === currentVersion &&
		instant(grant.validFrom) && instant(grant.expiresAt) && instant(event.time) &&
		grant.validFrom <= event.time && event.time < grant.expiresAt;
}

function matches(receipt: Receipt, event: Event, grantRevision: number): boolean {
	const evidence = receipt.event;
	return !!evidence && receipt.grantRevision === grantRevision && sameScope(event, evidence) &&
		evidence.objectKey === event.objectKey && evidence.version === event.version &&
		evidence.time === event.time && evidence.correlationKey === event.correlationKey;
}

const blocked = Object.freeze({ status: 'blocked', auditRecorded: false, metadata: null } as const);

/** Admission models an audit prerequisite only. Submitted effects never re-enter admission. */
export function evaluateErpCardT35a(scenario: T35aScenario) {
	if (!scenario?.event || (scenario.policy !== 'minimal' && scenario.policy !== 'standard') ||
		(scenario.phase !== 'new' && scenario.phase !== 'external-submitted')) return blocked;

	// Read only the exchange fields. Never enumerate the source or retain a caller object.
	const { actorId, organizationId, companyId, appId, category, action,
		objectKey, version, time, correlationKey } = scenario.event;
	const event = { actorId, organizationId, companyId, appId, category, action,
		objectKey, version, time, correlationKey };
	if (!key(actorId, 'actor') || !key(organizationId, 'org') || !key(companyId, 'company') ||
		!key(appId, 'app') || !key(objectKey, 'object') || !key(correlationKey, 'effect') ||
		!authorized(scenario, event)) return blocked;

	const { phase, channelReceipts, auditReceipts, grantRevision } = scenario;
	if (phase === 'new' && (!Array.isArray(channelReceipts) || channelReceipts.length !== 0)) {
		return blocked;
	}
	const channel = single(channelReceipts);
	const accepted = channel && channel.status === 'accepted' && key(channel.id, 'channel') &&
		matches(channel, event, grantRevision);
	const result = phase === 'new' ? 'admitted' : accepted ? 'external-accepted' : 'external-unknown';
	const metadata: T35aMetadata = Object.freeze({ ...event, result });

	const audit = single(auditReceipts);
	const auditRecorded = !!audit && audit.status === 'written' && key(audit.id, 'audit') &&
		audit.result === result && matches(audit, event, grantRevision);
	if (phase === 'new') {
		if (!auditRecorded) return blocked;
		return Object.freeze({ status: 'would-admit', auditRecorded, metadata } as const);
	}
	const status = accepted && auditRecorded ? 'recorded' : 'pending-reconciliation';
	return Object.freeze({ status, auditRecorded, metadata } as const);
}

// T35.AC3. Stage-0 pure synthetic TypeScript ERP boundary model.
const posture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Operation = 'detail' | 'export';
type Scope = Readonly<{
	organizationId: string;
	companyId: string;
	actorId: string;
}>;

type Grant = Scope & Readonly<{
	grantId: string;
	generation: number;
	status: 'active' | 'revoked';
	permissions: readonly Operation[];
	validFrom: string;
	expiresOn: string;
}>;

type Retention = Readonly<{
	occurredAt: string;
	expiresOn: string;
	hold: 'none' | 'active' | 'released';
}>;

type Metadata = Readonly<{
	eventId: string;
	category: 'job' | 'ops';
	action: 'submit' | 'restore';
	organizationId: string;
	companyId: string;
	subjectId: string;
	objectKey: string;
	result: 'success' | 'failure' | 'external-unknown';
	occurredAt: string;
	version: number;
	correlationKey: string;
}>;

type AccessRecord = Scope & Readonly<{
	receiptId: string;
	requestId: string;
	operation: Operation;
	eventIds: readonly string[];
	grantId: string;
	generation: number;
	revision: number;
	recordedAt: string;
}>;

export type ErpCardT35bScenario = Readonly<{
	actor: Scope & Readonly<{ role: 'auditor' | 'viewer' }>;
	grant: Grant;
	currentGeneration: number;
	/** The fixture revision covers the event selection, retention deadlines and holds. */
	revision: number;
	expectedRevision: number;
	requestId: string;
	operation: Operation;
	at: string;
	events: readonly (Metadata & Retention)[];
	receipt: (AccessRecord & Readonly<{ status: 'committed' | 'pending' | 'failed' }>) | null;
}>;

type Block = 'invalid-request' | 'stale-revision' | 'unauthorized' | 'unavailable' | 'unrecorded';
type Decision = typeof posture & (
	| Readonly<{ status: 'blocked'; reason: Block }>
	| Readonly<{ status: 'allowed'; rows: readonly Metadata[]; access: AccessRecord }>
);

function blocked(reason: Block): Decision {
	return Object.freeze({ ...posture, status: 'blocked', reason } as const);
}

// Only opaque, numbered fixture keys can cross this boundary.
function key(value: string, prefix: string): boolean {
	return typeof value === 'string' && value.startsWith(prefix + '-') &&
		/^[1-9][0-9]{0,11}$/.test(value.slice(prefix.length + 1));
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value;
}

function validInstant(value: string): boolean {
	return typeof value === 'string' && validDay(value.slice(0, 10)) &&
		/^T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\dZ$/.test(value.slice(10));
}

/** UTC expiry is exclusive. This classifies a fixture only and never deletes an event. */
export function assessErpAuditRetention(event: Retention, at: string) {
	if (!event || !validInstant(at) || !validInstant(event.occurredAt) ||
		event.occurredAt > at || !validDay(event.expiresOn) ||
		event.expiresOn <= event.occurredAt.slice(0, 10)) return 'blocked';
	if (event.hold === 'active') return 'held';
	if (event.hold !== 'none' && event.hold !== 'released') return 'blocked';
	return at.slice(0, 10) >= event.expiresOn ? 'cleanup-eligible' : 'retained';
}

function authorized({ actor, grant, currentGeneration, operation, at }: ErpCardT35bScenario): boolean {
	if (!actor || actor.role !== 'auditor' || !grant || grant.status !== 'active' ||
		!key(actor.organizationId, 'org') || actor.organizationId !== grant.organizationId ||
		!key(actor.companyId, 'company') || actor.companyId !== grant.companyId ||
		!key(actor.actorId, 'actor') || actor.actorId !== grant.actorId ||
		!key(grant.grantId, 'grant') || !positive(currentGeneration) ||
		grant.generation !== currentGeneration || !validDay(grant.validFrom) ||
		!validDay(grant.expiresOn) || !Array.isArray(grant.permissions)) return false;

	const day = at.slice(0, 10);
	const permissions = new Set<Operation>();
	for (const permission of grant.permissions) {
		if ((permission !== 'detail' && permission !== 'export') || permissions.has(permission)) {
			return false;
		}
		permissions.add(permission);
	}
	return grant.validFrom <= day && day < grant.expiresOn && permissions.has(operation);
}

function project(event: Metadata & Retention, actor: Scope, at: string): Metadata | null {
	const retention = assessErpAuditRetention(event, at);
	if (retention !== 'held' && retention !== 'retained') return null;
	const {
		eventId, category, action, organizationId, companyId, subjectId,
		objectKey, result, occurredAt, version, correlationKey
	} = event;
	if (organizationId !== actor.organizationId || companyId !== actor.companyId ||
		!key(eventId, 'event') || !key(subjectId, 'subject') || !key(objectKey, 'object') ||
		!key(correlationKey, 'correlation') || !positive(version) ||
		!((category === 'job' && action === 'submit') || (category === 'ops' && action === 'restore')) ||
		(result !== 'success' && result !== 'failure' && result !== 'external-unknown')) return null;
	return Object.freeze({
		eventId, category, action, organizationId, companyId, subjectId,
		objectKey, result, occurredAt, version, correlationKey
	});
}

function accessRecord(input: ErpCardT35bScenario, rows: readonly Metadata[]): AccessRecord | null {
	const { receipt, actor, grant, revision, requestId, operation, at } = input;
	const eventIds = rows.map(row => row.eventId);
	if (!receipt || receipt.status !== 'committed' || !key(receipt.receiptId, 'receipt') ||
		receipt.requestId !== requestId || receipt.operation !== operation || receipt.recordedAt !== at ||
		receipt.organizationId !== actor.organizationId || receipt.companyId !== actor.companyId ||
		receipt.actorId !== actor.actorId || receipt.grantId !== grant.grantId ||
		receipt.generation !== grant.generation || receipt.revision !== revision ||
		!Array.isArray(receipt.eventIds) || receipt.eventIds.length !== eventIds.length ||
		eventIds.some((id, index) => id !== receipt.eventIds[index])) return null;
	return Object.freeze({
		receiptId: receipt.receiptId, requestId, operation, recordedAt: at, revision,
		organizationId: actor.organizationId, companyId: actor.companyId, actorId: actor.actorId,
		grantId: grant.grantId, generation: grant.generation, eventIds: Object.freeze(eventIds)
	});
}

/** One detail or one complete export. A supplied receipt models the audit handoff. */
export function erpCardT35b(input: ErpCardT35bScenario): Decision {
	if (!input || !key(input.requestId, 'request') || !validInstant(input.at) ||
		(input.operation !== 'detail' && input.operation !== 'export') ||
		!Array.isArray(input.events) || input.events.length === 0 ||
		(input.operation === 'detail' && input.events.length !== 1)) return blocked('invalid-request');
	if (!positive(input.revision) || input.expectedRevision !== input.revision) {
		return blocked('stale-revision');
	}
	if (!authorized(input)) return blocked('unauthorized');

	const rows: Metadata[] = [];
	const seen = new Set<string>();
	for (const event of input.events) {
		const row = project(event, input.actor, input.at);
		if (!row || seen.has(row.eventId)) return blocked('unavailable');
		seen.add(row.eventId);
		rows.push(row);
	}
	const access = accessRecord(input, rows);
	if (!access) return blocked('unrecorded');
	return Object.freeze({ ...posture, status: 'allowed', rows: Object.freeze(rows), access } as const);
}

// Stage-0 synthetic evidence for matrix row 23. No result authorizes execution.
export const erpCardT19 = Object.freeze({
	card: 'T19',
	matrixRow: 23,
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

export interface RegionScope {
	readonly kind: 'data-only';
	readonly companyId: string;
	readonly regionId: string;
	readonly configurationId: string;
	readonly revision: number;
	readonly currency: string;
	readonly precision: number;
	readonly rounding: 'half-up';
	readonly locale: string;
	readonly providerId: string;
	readonly templateId: string;
	readonly sampleId: string;
}

export interface RegionRecord {
	readonly businessKey: string;
	readonly accountId: string;
	readonly sourceKey: string;
	readonly textRevision: number;
	readonly sourceText: string;
	readonly translation: string | null;
	readonly baseMicros: number;
	readonly rateBps: number;
}

export interface InstalledRecord extends RegionRecord {
	readonly resolvedText: string;
	readonly taxMinor: number;
}

interface Endpoint {
	readonly endpointId: string;
	readonly version: string;
}

export interface Installation extends Endpoint {
	readonly approvalReceiptId: string;
	readonly installationId: string;
	readonly receiptId: string;
	readonly status: 'installed';
	readonly scope: RegionScope;
	readonly records: readonly InstalledRecord[];
}

export interface T19Comparison {
	readonly actorId: string;
	readonly asOf: string;
	readonly grant: Readonly<{
		actorId: string;
		role: 'finance-configurator';
		companyId: string;
		approvalReceiptId: string;
		scopeRevision: number;
		validFrom: string;
		expiresOn: string;
		revoked: boolean;
	}>;
	readonly plan: Readonly<{
		owner: 'locale-owner';
		approvalReceiptId: string;
		scope: RegionScope;
		reference: Endpoint;
		candidate: Endpoint;
		sample: readonly RegionRecord[];
	}>;
	readonly reference: Installation;
	readonly candidate: Installation;
}

function validId(value: unknown): value is string {
	return typeof value === 'string' && value.length <= 128
		&& /^[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*$/.test(value);
}

function validText(value: unknown): value is string {
	return typeof value === 'string' && value.trim().length > 0 && !/\p{Cc}/u.test(value);
}

function validDate(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function validRevision(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function snapshotScope(scope: RegionScope) {
	if (!scope) return null;
	const { kind, companyId, regionId, configurationId, revision, currency, precision,
		rounding, locale, providerId, templateId, sampleId } = scope;
	if (kind !== 'data-only' || rounding !== 'half-up' || !validRevision(revision)
		|| ![companyId, regionId, configurationId, locale, providerId, templateId, sampleId].every(validId)
		|| typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency)
		|| !Number.isInteger(precision) || precision < 0 || precision > 6) return null;
	return Object.freeze({ kind, companyId, regionId, configurationId, revision, currency,
		precision, rounding, locale, providerId, templateId, sampleId });
}

function authorized(input: T19Comparison, scope: RegionScope): boolean {
	const { actorId, grant, asOf, plan } = input;
	return validId(actorId) && grant?.actorId === actorId && grant.role === 'finance-configurator'
		&& grant.companyId === scope.companyId && grant.scopeRevision === scope.revision
		&& grant.approvalReceiptId === plan.approvalReceiptId && grant.revoked === false
		&& validDate(asOf) && validDate(grant.validFrom) && validDate(grant.expiresOn)
		&& grant.validFrom <= asOf && asOf < grant.expiresOn;
}

function snapshotRecord(record: RegionRecord) {
	if (!record) return null;
	const { businessKey, accountId, sourceKey, textRevision, sourceText, translation,
		baseMicros, rateBps } = record;
	if (![businessKey, accountId, sourceKey].every(validId) || !validRevision(textRevision)
		|| !validText(sourceText) || (translation !== null && !validText(translation))
		|| !Number.isSafeInteger(baseMicros) || baseMicros < 0
		|| !Number.isSafeInteger(rateBps) || rateBps < 0 || rateBps > 10_000) return null;
	return Object.freeze({ businessKey, accountId, sourceKey, textRevision, sourceText,
		translation, baseMicros, rateBps });
}

// Convert millionths and basis points directly to minor units, rounding only once.
function expectedRecords(sample: readonly RegionRecord[], precision: number) {
	if (!Array.isArray(sample) || sample.length === 0) return null;
	const divisor = 10n ** BigInt(6 - precision) * 10_000n;
	const expected = new Map<string, InstalledRecord>();
	const sources = new Map<string, RegionRecord>();
	for (const item of sample) {
		const record = snapshotRecord(item);
		if (!record || expected.has(record.businessKey)) return null;
		const prior = sources.get(record.sourceKey);
		if (prior && (prior.sourceText !== record.sourceText || prior.translation !== record.translation
			|| prior.textRevision !== record.textRevision)) return null;
		sources.set(record.sourceKey, record);
		const numerator = BigInt(record.baseMicros) * BigInt(record.rateBps);
		expected.set(record.businessKey, Object.freeze({
			...record,
			resolvedText: record.translation ?? record.sourceText,
			taxMinor: Number((numerator + divisor / 2n) / divisor)
		}));
	}
	return expected;
}

function readInstallation(
	installation: Installation, endpoint: Endpoint, approvalReceiptId: string,
	scope: RegionScope, expected: ReadonlyMap<string, InstalledRecord>
) {
	if (!installation || !validId(endpoint?.endpointId) || !validId(endpoint.version)) return null;
	const { endpointId, version, installationId, receiptId, status, records } = installation;
	if (endpointId !== endpoint.endpointId || version !== endpoint.version || status !== 'installed'
		|| !validId(installationId) || !validId(receiptId) || receiptId === approvalReceiptId
		|| installation.approvalReceiptId !== approvalReceiptId || !Array.isArray(records)) return null;
	const observed = snapshotScope(installation.scope);
	if (!observed || (Object.keys(scope) as (keyof RegionScope)[])
		.some(key => scope[key] !== observed[key])) return null;

	const byKey = new Map<string, InstalledRecord>();
	for (const item of records) {
		const record = snapshotRecord(item);
		if (!record || !expected.has(record.businessKey) || byKey.has(record.businessKey)) return null;
		const { resolvedText, taxMinor }: InstalledRecord = item;
		if (!validText(resolvedText) || !Number.isSafeInteger(taxMinor) || taxMinor < 0) return null;
		byKey.set(record.businessKey, Object.freeze({ ...record, resolvedText, taxMinor }));
	}
	return {
		receipt: Object.freeze({ endpointId, version, installationId, receiptId, status, approvalReceiptId }),
		byKey
	};
}

function compareRecord(expected: InstalledRecord, observed: InstalledRecord | undefined) {
	const differences = observed
		? (Object.keys(expected) as (keyof InstalledRecord)[]).filter(key => expected[key] !== observed[key])
		: ['missing'] as const;
	return Object.freeze({ observed: observed ?? null, differences: Object.freeze(differences) });
}

type BlockReason = 'scope' | 'access' | 'sample' | 'installation' | 'self-comparison';

function blocked(reason: BlockReason) {
	return Object.freeze({ ...erpCardT19, status: 'blocked', reason } as const);
}

export function compareErpCardT19(input: T19Comparison) {
	const plan = input?.plan;
	if (plan?.owner !== 'locale-owner' || !validId(plan.approvalReceiptId)) return blocked('scope');
	const scope = snapshotScope(plan.scope);
	if (!scope) return blocked('scope');
	if (!authorized(input, scope)) return blocked('access');
	const expected = expectedRecords(plan.sample, scope.precision);
	if (!expected) return blocked('sample');

	const reference = readInstallation(input.reference, plan.reference, plan.approvalReceiptId, scope, expected);
	const candidate = readInstallation(input.candidate, plan.candidate, plan.approvalReceiptId, scope, expected);
	if (!reference || !candidate) return blocked('installation');
	const left = reference.receipt;
	const right = candidate.receipt;
	const referenceRecords = new Set(input.reference.records);
	if (left.endpointId === right.endpointId || left.version === right.version
		|| left.installationId === right.installationId || left.receiptId === right.receiptId
		|| input.reference.records === input.candidate.records
		|| input.candidate.records.some(record => referenceRecords.has(record))) return blocked('self-comparison');

	const rows = Array.from(expected, ([businessKey, record]) => Object.freeze({
		businessKey,
		expected: record,
		reference: compareRecord(record, reference.byKey.get(businessKey)),
		candidate: compareRecord(record, candidate.byKey.get(businessKey))
	}));
	const matches = rows.every(row =>
		row.reference.differences.length === 0 && row.candidate.differences.length === 0);
	return Object.freeze({
		...erpCardT19,
		status: matches ? 'match' : 'mismatch',
		scope,
		reference: left,
		candidate: right,
		rows: Object.freeze(rows)
	} as const);
}

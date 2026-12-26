// Stage-0 pure synthetic TypeScript ERP boundary model. No live execution or approval.
export const erpCardT22 = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
	execution: 'hold'
} as const);

type ServiceLine = Readonly<{
	lineId: string;
	serviceId: string;
	kind: 'service';
	invoicePolicy: 'order';
	quantity: number;
	unitCents: number;
	taxCents: number;
}>;

type Quote = Readonly<{
	businessKey: string;
	revision: number;
	state: 'draft' | 'sent' | 'sale';
	invoiceStatus: 'no' | 'to invoice';
	untaxedCents: number;
	taxCents: number;
	totalCents: number;
	lines: readonly ServiceLine[];
}>;

type Grant = Readonly<{
	actorId: string;
	companyId: string;
	role: 'salesperson';
	access: 'read' | 'write';
	validFrom: string;
	expiresOn: string;
	revoked: boolean;
}>;

type Scenario = 'draft' | 'sent' | 'reconfirm' | 'no-write';
type Outcome = 'confirmed' | 'already-confirmed' | 'forbidden';
export type T22Observation = Readonly<{
	scenario: Scenario;
	before: Quote;
	command: Readonly<{
		commandId: string;
		actorId: string;
		companyId: string;
		businessKey: string;
		expectedRevision: number;
	}>;
	receipt: Readonly<{
		receiptId: string;
		commandId: string;
		companyId: string;
		businessKey: string;
		revision: number;
		outcome: Outcome;
	}> | null;
	after: Quote;
}>;

export type T22Side = Readonly<{
	installation: Readonly<{
		receiptId: string;
		entry: 'home(sale)';
		installedModules: readonly string[];
		companyIds: readonly string[];
		currency: 'USD';
		locale: 'en_US';
		demo: false;
	}>;
	grants: readonly Grant[];
	observations: readonly T22Observation[];
}>;

export type T22Comparison = Readonly<{
	attempt: 'initial' | 'correction';
	asOf: string;
	companyId: string;
	sellerId: string;
	readerId: string;
	setjoin: T22Side;
	odoo: T22Side;
}>;

type Readback = Readonly<{
	scenario: Scenario;
	outcome: Outcome;
	commandId: string;
	receiptId: string;
	quote: Quote;
}>;

type Problem = 'scope' | 'installation' | 'grant' | 'scenarios' | 'command' | 'receipt' | 'quote';
type Result =
	| Readonly<{ status: 'synthetic-match'; setjoin: readonly Readback[]; odoo: readonly Readback[] }>
	| Readonly<{ status: 'correct-once' | 'pause'; problem: Problem }>;

// Fixed service fixture. Both sides must independently match every line, even if totals agree.
const lines: readonly ServiceLine[] = Object.freeze([
	Object.freeze({
		lineId: 'L1', serviceId: 'SVC-A', kind: 'service', invoicePolicy: 'order',
		quantity: 2, unitCents: 2499, taxCents: 500
	} as const),
	Object.freeze({
		lineId: 'L2', serviceId: 'SVC-B', kind: 'service', invoicePolicy: 'order',
		quantity: 1, unitCents: 5000, taxCents: 500
	} as const)
]);

function quote(businessKey: string, state: Quote['state']): Quote {
	return Object.freeze({
		businessKey, state, revision: state === 'sale' ? 2 : 1,
		invoiceStatus: state === 'sale' ? 'to invoice' : 'no',
		untaxedCents: 9998, taxCents: 1000, totalCents: 10998, lines
	} as const);
}

const draft = quote('Q-DRAFT', 'draft');
const confirmed = quote('Q-DRAFT', 'sale');
const restricted = quote('Q-READ', 'draft');
const cases = [
	{ scenario: 'draft', before: draft, after: confirmed, outcome: 'confirmed' },
	{ scenario: 'sent', before: quote('Q-SENT', 'sent'), after: quote('Q-SENT', 'sale'), outcome: 'confirmed' },
	{ scenario: 'reconfirm', before: confirmed, after: confirmed, outcome: 'already-confirmed' },
	{ scenario: 'no-write', before: restricted, after: restricted, outcome: 'forbidden' }
] as const;

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const day = new Date(value + 'T00:00:00Z');
	return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function matchesQuote(actual: Quote, expected: Quote): boolean {
	if (actual?.businessKey !== expected.businessKey || actual.revision !== expected.revision ||
		actual.state !== expected.state || actual.invoiceStatus !== expected.invoiceStatus ||
		actual.untaxedCents !== expected.untaxedCents || actual.taxCents !== expected.taxCents ||
		actual.totalCents !== expected.totalCents || !Array.isArray(actual.lines) ||
		actual.lines.length !== lines.length) return false;

	return lines.every((line) => actual.lines.some((row: ServiceLine) =>
		row?.lineId === line.lineId && row.serviceId === line.serviceId &&
		row.kind === line.kind && row.invoicePolicy === line.invoicePolicy &&
		row.quantity === line.quantity && row.unitCents === line.unitCents && row.taxCents === line.taxCents
	));
}

function validInstallation(installation: T22Side['installation'], companyId: string): boolean {
	if (installation?.entry !== 'home(sale)' || installation.currency !== 'USD' ||
		installation.locale !== 'en_US' || installation.demo !== false ||
		!Array.isArray(installation.companyIds) || installation.companyIds.length !== 1 ||
		installation.companyIds[0] !== companyId) return false;
	const modules = installation.installedModules;
	if (!Array.isArray(modules) || !modules.includes('sale')) return false;
	const unique = new Set<string>(modules);
	return unique.size === modules.length && [...unique].every(validId);
}

function validGrants(grants: readonly Grant[], input: T22Comparison): boolean {
	if (!Array.isArray(grants) || grants.length !== 2) return false;
	return [input.sellerId, input.readerId].every((actorId) =>
		grants.some((grant: Grant) => grant?.actorId === actorId &&
			grant.companyId === input.companyId && grant.role === 'salesperson' &&
			grant.access === (actorId === input.sellerId ? 'write' : 'read') &&
			grant.revoked === false && validDay(grant.validFrom) && validDay(grant.expiresOn) &&
			grant.validFrom <= input.asOf && input.asOf < grant.expiresOn)
	);
}

function checkSide(
	side: T22Side, input: T22Comparison, receipts: Set<string>
): readonly Readback[] | Problem {
	if (!validInstallation(side?.installation, input.companyId)) return 'installation';
	const installationId = side.installation.receiptId;
	if (!validId(installationId) || receipts.has(installationId)) return 'receipt';
	receipts.add(installationId);
	if (!validGrants(side.grants, input)) return 'grant';
	const rows = side.observations;
	if (!Array.isArray(rows) || rows.length !== cases.length) return 'scenarios';

	const commands = new Set<string>();
	const readbacks: Readback[] = [];
	for (const { scenario, before, after, outcome } of cases) {
		const row = side.observations.find((item) => item?.scenario === scenario);
		if (!row) return 'scenarios';
		const { command, receipt } = row;
		const actorId = scenario === 'no-write' ? input.readerId : input.sellerId;
		if (!command || !validId(command.commandId) || commands.has(command.commandId) ||
			command.companyId !== input.companyId || command.actorId !== actorId ||
			command.businessKey !== before.businessKey || command.expectedRevision !== before.revision
		) return 'command';
		commands.add(command.commandId);
		if (!receipt || !validId(receipt.receiptId) || receipts.has(receipt.receiptId) ||
			receipt.commandId !== command.commandId || receipt.companyId !== input.companyId ||
			receipt.businessKey !== after.businessKey || receipt.revision !== after.revision ||
			receipt.outcome !== outcome) return 'receipt';
		receipts.add(receipt.receiptId);
		if (!matchesQuote(row.before, before) || !matchesQuote(row.after, after)) return 'quote';
		// Project only validated values. The canonical quote and its lines are already frozen.
		readbacks.push(Object.freeze({
			scenario, outcome, commandId: command.commandId, receiptId: receipt.receiptId, quote: after
		}));
	}
	return Object.freeze(readbacks);
}

export function compareErpCardT22(input: T22Comparison): Result {
	const fail = (problem: Problem): Result => Object.freeze({
		status: input?.attempt === 'initial' ? 'correct-once' : 'pause', problem
	} as const);
	if ((input?.attempt !== 'initial' && input?.attempt !== 'correction') ||
		!validDay(input.asOf) || !validId(input.companyId) || !validId(input.sellerId) ||
		!validId(input.readerId) || input.sellerId === input.readerId) return fail('scope');

	const receipts = new Set<string>();
	const setjoin = checkSide(input.setjoin, input, receipts);
	if (typeof setjoin === 'string') return fail(setjoin);
	const odoo = checkSide(input.odoo, input, receipts);
	if (typeof odoo === 'string') return fail(odoo);
	return Object.freeze({ status: 'synthetic-match', setjoin, odoo });
}

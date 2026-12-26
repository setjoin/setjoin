// Stage-0 pure synthetic TypeScript ERP boundary model. No live authority.
export const erpCardT43 = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Scope = Readonly<{ companyId: string; journalId: string }>;

export type T43Journal = Scope & Readonly<{
	currency: string;
	precision: number;
	accountIds: readonly string[];
}>;

export type T43Context = Readonly<{
	actorId: string;
	asOf: string;
	grant: Scope & Readonly<{
		actorId: string;
		partnerId: string;
		role: 'accountant' | 'viewer';
		canReverse: boolean;
		softLockExceptionId: string | null;
		revoked: boolean;
		expiresOn: string;
	}>;
	period: Scope & Readonly<{
		start: string;
		end: string;
		softThrough: string | null;
		hardThrough: string | null;
	}>;
}>;

// Decimal strings preserve the requested scale before conversion to minor units.
export type T43Line = Readonly<{
	lineId: string;
	accountId: string;
	debit: string;
	credit: string;
}>;

type Header = Scope & Readonly<{
	expectedRevision: number;
	number: string;
	businessDate: string;
	currency: string;
}>;

export type T43Post = Header & Readonly<{
	action: 'post';
	sourceId: string;
	partnerId: string;
	lines: readonly T43Line[];
}>;

export type T43Reverse = Header & Readonly<{
	action: 'reverse';
	originalNumber: string;
	reasonCode: string;
}>;

type Command = T43Post | T43Reverse;

export type T43Receipt = Readonly<{
	receiptId: string;
	auditId: string;
	actorId: string;
	revision: number;
	outcome: 'committed' | 'failed' | 'pending';
	command: Command;
}>;

type EntryLine = Readonly<{
	lineId: string;
	accountId: string;
	debitMinor: number;
	creditMinor: number;
}>;

type Voucher = Scope & Readonly<{
	number: string;
	businessDate: string;
	currency: string;
	precision: number;
	sourceId: string;
	partnerId: string;
	lines: readonly EntryLine[];
	totalMinor: number;
	originalNumber: string | null;
	reasonCode: string | null;
	audit: Readonly<{
		action: Command['action'];
		actorId: string;
		asOf: string;
		receiptId: string;
		auditId: string;
		revision: number;
		softLockExceptionId: string | null;
	}>;
}>;

export type T43Book = typeof erpCardT43 & Readonly<{
	status: 'empty' | 'posted' | 'reversed';
	revision: number;
	original: Voucher | null;
	reversal: Voucher | null;
	apply: (command: Command, context: T43Context, receipt: T43Receipt | null) => T43Book;
}>;

function check(condition: boolean, reason: string): asserts condition {
	if (!condition) throw new Error(reason);
}

function fields(value: object, keys: readonly string[]): void {
	check(value !== null && typeof value === 'object' && !Array.isArray(value) &&
		Reflect.ownKeys(value).length === keys.length &&
		keys.every((key) => {
			const field = Object.getOwnPropertyDescriptor(value, key);
			return field !== undefined && 'value' in field;
		}), 'Invalid record');
}

function checkList(values: readonly unknown[], minimum: number): void {
	check(Array.isArray(values) && values.length >= minimum, 'Invalid list');
}

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) {
		return false;
	}
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function sameScope(left: Scope, right: Scope): boolean {
	return left.companyId === right.companyId && left.journalId === right.journalId;
}

function authorize(context: T43Context, command: Command, partnerId: string): string | null {
	fields(context, ['actorId', 'asOf', 'grant', 'period']);
	const { actorId, asOf, grant, period } = context;
	fields(grant, ['companyId', 'journalId', 'actorId', 'partnerId', 'role', 'canReverse',
		'softLockExceptionId', 'revoked', 'expiresOn']);
	check(id(actorId) && grant.actorId === actorId && grant.role === 'accountant' &&
		sameScope(grant, command) && grant.partnerId === partnerId &&
		grant.revoked === false && day(asOf) && day(grant.expiresOn) && asOf < grant.expiresOn &&
		typeof grant.canReverse === 'boolean' && (command.action === 'post' || grant.canReverse) &&
		(grant.softLockExceptionId === null || id(grant.softLockExceptionId)), 'Unauthorized');

	fields(period, ['companyId', 'journalId', 'start', 'end', 'softThrough', 'hardThrough']);
	const { start, end, softThrough, hardThrough } = period;
	const date = command.businessDate;
	check(sameScope(period, command) && day(start) && day(end) && start <= date && date <= end &&
		(softThrough === null || day(softThrough)) && (hardThrough === null || day(hardThrough)),
		'Invalid period');
	check(hardThrough === null || date > hardThrough, 'Hard lock');
	if (softThrough === null || date > softThrough) return null;
	check(grant.softLockExceptionId !== null, 'Soft lock');
	return grant.softLockExceptionId;
}

function minor(value: string, precision: number): number {
	check(typeof value === 'string' && /^(0|[1-9]\d{0,15})(\.\d+)?$/.test(value), 'Invalid amount');
	const [whole, fraction = ''] = value.split('.');
	check(fraction.length <= precision, 'Excess precision');
	const units = Number(whole + fraction.padEnd(precision, '0'));
	check(Number.isSafeInteger(units), 'Unsafe amount');
	return units;
}

const lineKeys = ['lineId', 'accountId', 'debit', 'credit'] as const;

function balance(lines: readonly T43Line[], accounts: ReadonlySet<string>, precision: number) {
	checkList(lines, 2);
	const ids = new Set<string>();
	const entries = new Set<string>();
	let debit = 0;
	let credit = 0;
	const result: EntryLine[] = [];
	for (const line of lines) {
		fields(line, lineKeys);
		const { lineId, accountId } = line;
		check(id(lineId) && !ids.has(lineId) && accounts.has(accountId), 'Invalid line');
		const debitMinor = minor(line.debit, precision);
		const creditMinor = minor(line.credit, precision);
		check((debitMinor > 0) !== (creditMinor > 0), 'Invalid sides');
		const key = [accountId, debitMinor, creditMinor].join(':');
		check(!entries.has(key), 'Duplicate line');
		ids.add(lineId);
		entries.add(key);
		debit += debitMinor;
		credit += creditMinor;
		check(Number.isSafeInteger(debit) && Number.isSafeInteger(credit), 'Unsafe total');
		result.push(Object.freeze({ lineId, accountId, debitMinor, creditMinor }));
	}
	check(debit === credit, 'Unbalanced');
	return { lines: Object.freeze(result), totalMinor: debit };
}

const headerKeys = ['companyId', 'journalId', 'currency', 'number', 'businessDate',
	'expectedRevision', 'action'] as const;
const postKeys = [...headerKeys, 'sourceId', 'partnerId', 'lines'] as const;
const reverseKeys = [...headerKeys, 'originalNumber', 'reasonCode'] as const;

// Require the complete ordered request, even when two requests reuse a voucher number.
function matches(command: Command, recorded: Command): boolean {
	fields(recorded, command.action === 'post' ? postKeys : reverseKeys);
	if (!headerKeys.every((key) => command[key] === recorded[key])) return false;
	if (command.action === 'reverse') {
		return recorded.action === 'reverse' && command.originalNumber === recorded.originalNumber &&
			command.reasonCode === recorded.reasonCode;
	}
	if (recorded.action !== 'post' || command.sourceId !== recorded.sourceId ||
		command.partnerId !== recorded.partnerId) return false;
	checkList(recorded.lines, 2);
	if (command.lines.length !== recorded.lines.length) return false;
	return command.lines.every((line, index) => {
		const saved = recorded.lines[index];
		fields(saved, lineKeys);
		return lineKeys.every((key) => line[key] === saved[key]);
	});
}

/** One synthetic original and at most one reversal. Only a complete commit returns a new book. */
export function createErpCardT43(journal: T43Journal): T43Book {
	fields(journal, ['companyId', 'journalId', 'currency', 'precision', 'accountIds']);
	const { companyId, journalId, currency, precision, accountIds } = journal;
	check(id(companyId) && id(journalId) && typeof currency === 'string' && /^[A-Z]{3}$/.test(currency) &&
		Number.isInteger(precision) && precision >= 0 && precision <= 6, 'Invalid journal');
	checkList(accountIds, 1);
	const accounts = new Set(accountIds);
	check(accounts.size === accountIds.length && [...accounts].every(id), 'Invalid accounts');

	function snapshot(original: Voucher | null, reversal: Voucher | null): T43Book {
		const revision = reversal ? 2 : original ? 1 : 0;
		function apply(command: Command, context: T43Context, receipt: T43Receipt | null): T43Book {
			fields(command, command?.action === 'post' ? postKeys : reverseKeys);
			check(command.action === 'post' || command.action === 'reverse', 'Invalid action');
			check(command.expectedRevision === revision, 'Stale revision');
			check(sameScope(command, { companyId, journalId }) && command.currency === currency &&
				id(command.number) && day(command.businessDate), 'Invalid header');

			let entry: Pick<Voucher, 'sourceId' | 'partnerId' | 'totalMinor' | 'lines' | 'originalNumber' | 'reasonCode'>;
			if (command.action === 'post') {
				check(!original && id(command.sourceId) && id(command.partnerId), 'Invalid posting');
				entry = {
					sourceId: command.sourceId, partnerId: command.partnerId,
					originalNumber: null, reasonCode: null,
					...balance(command.lines, accounts, precision)
				};
			} else {
				check(original !== null && !reversal && command.originalNumber === original.number &&
					command.number !== original.number && id(command.reasonCode) &&
					command.businessDate >= original.businessDate, 'Invalid reversal');
				entry = {
					sourceId: original.sourceId, partnerId: original.partnerId,
					originalNumber: original.number, reasonCode: command.reasonCode,
					totalMinor: original.totalMinor,
					lines: Object.freeze(original.lines.map(({ lineId, accountId, debitMinor, creditMinor }) =>
						Object.freeze({ lineId, accountId, debitMinor: creditMinor, creditMinor: debitMinor })))
				};
			}
			const softLockExceptionId = authorize(context, command, entry.partnerId);
			check(receipt != null, 'Missing receipt');
			fields(receipt, ['receiptId', 'auditId', 'actorId', 'revision', 'outcome', 'command']);
			const { receiptId, auditId, actorId } = receipt;
			check(receipt.outcome === 'committed' && receipt.revision === revision + 1 &&
				actorId === context.actorId && id(receiptId) && id(auditId) &&
				receiptId !== original?.audit.receiptId && auditId !== original?.audit.auditId &&
				matches(command, receipt.command), 'Invalid receipt');
			const voucher: Voucher = Object.freeze({
				...entry, companyId, journalId, currency, precision,
				number: command.number, businessDate: command.businessDate,
				audit: Object.freeze({
					action: command.action, asOf: context.asOf, actorId, receiptId, auditId,
					revision: receipt.revision, softLockExceptionId
				})
			});
			return command.action === 'post' ? snapshot(voucher, null) : snapshot(original, voucher);
		}
		return Object.freeze<T43Book>({
			...erpCardT43, status: reversal ? 'reversed' : original ? 'posted' : 'empty',
			revision, original, reversal, apply: Object.freeze(apply)
		});
	}
	return snapshot(null, null);
}

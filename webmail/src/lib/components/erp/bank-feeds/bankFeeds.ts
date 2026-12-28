/** Read-only projections of one active CompanyTx. The server owns scope and posting checks. */
export interface BankTransaction {
	readonly externalId: string;
	readonly bookingDate: string;
	readonly currency: string;
	readonly amountMinor: number;
}

export interface BankFeed {
	readonly accountId: string;
	readonly name: string;
	readonly currency: string;
	readonly lastSuccessAt: string | null;
	readonly syncFailed: boolean;
	readonly importedIds: readonly string[];
	readonly transactions: readonly BankTransaction[];
}

export interface BankFeedSnapshot {
	/** UTC instant ending in Z, used for deterministic freshness checks during SSR. */
	readonly asOf: string;
	/** Last closed booking day (YYYY-MM-DD). Only explicit null means no lock. */
	readonly lockDate: string | null;
	readonly feeds: readonly BankFeed[];
}

export interface BankFeedPreview {
	readonly accountId: string;
	readonly transactionIds: readonly string[];
}

export type SyncHealth = 'current' | 'stale' | 'failed' | 'never';
export type Blocker = 'duplicate' | 'locked' | 'currencyMismatch' | 'invalid';

const dayMs = 86_400_000;

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) {
		return false;
	}
	const time = Date.parse(day);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === day;
}

function utcTime(value: string): number {
	if (typeof value !== 'string' || !validDay(value.slice(0, 10)) ||
		!/^T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?Z$/.test(value.slice(10))) {
		return NaN;
	}
	return Date.parse(value);
}

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id.trim() === id;
}

function checkFeed(feed: BankFeed, asOf: number, lockDate: string | null) {
	const last = feed.lastSuccessAt === null ? null : utcTime(feed.lastSuccessAt);
	if (last !== null && (!Number.isFinite(last) || last > asOf)) return null;
	let health: SyncHealth = 'current';
	if (feed.syncFailed) health = 'failed';
	else if (last === null) health = 'never';
	else if (asOf - last >= dayMs) health = 'stale';

	// A bank reference is unique within the account, even if the amount or currency
	// changes. Count first so neither copy of a conflicting pair wins by input order.
	const seen = new Set<string>();
	const duplicates = new Set(feed.importedIds);
	for (const row of feed.transactions) {
		if (!row || typeof row.externalId !== 'string') return null;
		const { externalId } = row;
		if (seen.has(externalId)) duplicates.add(externalId);
		seen.add(externalId);
	}

	const eligibleIds: string[] = [];
	const rows = feed.transactions.map(({ externalId, currency, amountMinor, bookingDate }) => {
		const blockers: Blocker[] = [];
		const day = validDay(bookingDate) ? Date.parse(bookingDate) : null;
		const amount = Number.isSafeInteger(amountMinor) ? amountMinor : null;
		if (!validId(externalId) || day === null || amount === null) blockers.push('invalid');
		if (currency !== feed.currency) blockers.push('currencyMismatch');
		if (duplicates.has(externalId)) blockers.push('duplicate');
		if (day !== null && lockDate !== null && bookingDate <= lockDate) blockers.push('locked');
		const eligible = !blockers.length && health === 'current';
		if (eligible) eligibleIds.push(externalId);
		return { externalId, day, amount: currency === feed.currency ? amount : null, blockers, eligible };
	});

	return {
		accountId: feed.accountId, name: feed.name, currency: feed.currency,
		last, health, rows, eligibleIds
	};
}

/** Fail closed on an ambiguous account, missing history, or invalid snapshot fence. */
export function validateBankFeeds(snapshot: BankFeedSnapshot | null) {
	if (!snapshot) return null;
	const { asOf, lockDate } = snapshot;
	const time = utcTime(asOf);
	if (!Array.isArray(snapshot.feeds) || !Number.isFinite(time) ||
		(lockDate !== null && !validDay(lockDate))) return null;

	const accounts = new Set<string>();
	const currencies = new Set(Intl.supportedValuesOf('currency'));
	const feeds: NonNullable<ReturnType<typeof checkFeed>>[] = [];
	for (const feed of snapshot.feeds) {
		if (!feed || !validId(feed.accountId) || accounts.has(feed.accountId) ||
			!validId(feed.name) || !currencies.has(feed.currency) ||
			typeof feed.syncFailed !== 'boolean' || !Array.isArray(feed.importedIds) ||
			!feed.importedIds.every(validId) || !Array.isArray(feed.transactions)) {
			return null;
		}
		accounts.add(feed.accountId);
		const result = checkFeed(feed, time, lockDate);
		if (!result) return null;
		feeds.push(result);
	}
	return { asOf: time, lockDate: lockDate === null ? null : Date.parse(lockDate), feeds };
}

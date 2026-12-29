import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import { validCurrency, validDate, validId, type StatementLine, type StatementResult } from './statement';

/** Authenticated CompanyTx snapshot. Rotate capabilityKey whenever effective access changes. */
export interface BankScope {
	readonly tenantId: string;
	readonly companyId: string;
	readonly identityId: string;
	readonly capabilityKey: string;
	/** Bank identifier as printed on the statement. */
	readonly accountId: string;
	readonly revoked?: false;
}

/** Revocation replaces the snapshot without carrying protected identifiers. */
export type BankAccess = BankScope | { readonly revoked: true } | null;

export interface LedgerEntry extends BankScope {
	readonly id: string;
	readonly date: string;
	readonly amountMinor: bigint;
	readonly currency: string;
	readonly reference: string;
	readonly status: 'open' | 'reconciled';
}

export interface PreviewMatch {
	readonly statementId: string;
	readonly ledgerId: string;
	readonly confidence: number;
}

interface Candidate {
	entry: LedgerEntry;
	confidence: number;
}

export interface MatchRow {
	line: StatementLine;
	candidates: Candidate[];
	kind: 'suggested' | 'review' | 'ambiguous' | 'unmatched';
}

export function hasScope(scope: BankAccess): scope is BankScope {
	return !!scope && (scope.revoked === undefined || scope.revoked === false)
		&& validId(scope.tenantId) && validId(scope.companyId)
		&& validId(scope.identityId) && validId(scope.capabilityKey) && validId(scope.accountId);
}

function sameScope(entry: LedgerEntry, scope: BankScope): boolean {
	return hasScope(entry) && entry.tenantId === scope.tenantId && entry.companyId === scope.companyId
		&& entry.identityId === scope.identityId && entry.capabilityKey === scope.capabilityKey
		&& entry.accountId === scope.accountId;
}

function reference(text: string): string {
	return text.trim().toUpperCase();
}

function key(line: LedgerEntry | StatementLine): string {
	return line.currency + '/' + line.amountMinor;
}

type Result = { ok: true; rows: MatchRow[] }
	| { ok: false; error: 'duplicate' | 'structure' | 'date' | 'amount' | 'currency'; row: number }
	| { ok: false; error: 'scope' | 'ledger' | 'limit' };

/** Rank open entries only. Scores are evidence weights, never permission to post. */
export function reconcile(
	scope: BankAccess,
	statement: Extract<StatementResult, { ok: true }>,
	ledger: readonly LedgerEntry[]
): Result {
	if (!hasScope(scope) || (statement.accountId !== '' && statement.accountId !== scope.accountId)) {
		return { ok: false, error: 'scope' };
	}
	if (!Array.isArray(ledger)) return { ok: false, error: 'ledger' };
	const ids = new SvelteSet<string>();
	const buckets = new SvelteMap<string, LedgerEntry[]>();
	for (const entry of ledger) {
		if (!sameScope(entry, scope)) continue;
		if (!validId(entry.id) || ids.has(entry.id)) return { ok: false, error: 'ledger' };
		ids.add(entry.id);
		if (entry.status === 'reconciled') continue;
		if (entry.status !== 'open') return { ok: false, error: 'ledger' };
		if (!validDate(entry.date) || !validCurrency(entry.currency) || typeof entry.amountMinor !== 'bigint'
			|| typeof entry.reference !== 'string') return { ok: false, error: 'ledger' };
		const bucket = buckets.get(key(entry)) ?? [];
		bucket.push(entry);
		buckets.set(key(entry), bucket);
	}

	const claims = new SvelteMap<string, number>();
	const statementIds = new SvelteSet<string>();
	const rows: MatchRow[] = [];
	let options = 0;
	for (const line of statement.lines) {
		const row = rows.length + 1;
		if (!validId(line?.id) || typeof line.reference !== 'string') return { ok: false, error: 'structure', row };
		if (statementIds.has(line.id)) return { ok: false, error: 'duplicate', row };
		if (!validDate(line.date)) return { ok: false, error: 'date', row };
		if (!validCurrency(line.currency)) return { ok: false, error: 'currency', row };
		if (typeof line.amountMinor !== 'bigint' || line.amountMinor === 0n) return { ok: false, error: 'amount', row };
		statementIds.add(line.id);
		const candidates: Candidate[] = [];
		const ref = reference(line.reference);
		const day = Date.parse(line.date);
		for (const entry of buckets.get(key(line)) ?? []) {
			const days = Math.abs(day - Date.parse(entry.date)) / 86_400_000;
			if (days > 3) continue;
			if (++options > 2500) return { ok: false, error: 'limit' };
			const sameRef = ref && ref !== 'NOTPROVIDED' && ref === reference(entry.reference);
			const confidence = 60 + (days === 0 ? 10 : 0) + (sameRef ? 30 : 0);
			candidates.push({ entry, confidence });
		}
		candidates.sort((a, b) => b.confidence - a.confidence || (a.entry.id < b.entry.id ? -1 : 1));
		const top = candidates[0];
		for (const candidate of candidates) {
			if (candidate.confidence !== top.confidence) break;
			const id = candidate.entry.id;
			claims.set(id, (claims.get(id) ?? 0) + 1);
		}
		rows.push({ line, candidates, kind: top ? 'review' : 'unmatched' });
	}

	// Check both directions before preselecting. Input order must never break a tie.
	for (const row of rows) {
		const [top, next] = row.candidates;
		if (!top) continue;
		if (top.confidence === next?.confidence || claims.get(top.entry.id) !== 1) {
			row.kind = 'ambiguous';
		} else if (top.confidence >= 90) row.kind = 'suggested';
	}
	return { ok: true, rows };
}

/** Resolve selections against the current candidates, with no duplicate allocation. */
export function validateSelection(rows: readonly MatchRow[], selected: readonly string[]): PreviewMatch[] | null {
	if (rows.length !== selected.length) return null;
	const used = new SvelteSet<string>();
	const statementIds = new SvelteSet<string>();
	const pairs: PreviewMatch[] = [];
	for (const [index, ledgerId] of selected.entries()) {
		const { line, candidates } = rows[index];
		if (statementIds.has(line.id)) return null;
		statementIds.add(line.id);
		if (ledgerId === '') continue;
		const candidate = candidates.find(item => item.entry.id === ledgerId);
		if (!candidate || used.has(ledgerId)) return null;
		used.add(ledgerId);
		pairs.push({ statementId: line.id, ledgerId, confidence: candidate.confidence });
	}
	return pairs;
}

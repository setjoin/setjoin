import { SvelteDate } from 'svelte/reactivity';

/** Local preview for one item in one currency, starting with no stock. */
export type Movement = {
	date: string;
	kind: 'receipt' | 'issue';
	quantity: string;
	unitCostMinor?: string;
};

export type ValuationInput = {
	method: 'fifo' | 'avco' | 'standard';
	standardCostMinor?: string;
	movements: readonly Movement[];
};

export type Posting = {
	account: 'inventory' | 'receiptsClearing' | 'cogs' | 'priceVariance';
	side: 'debit' | 'credit';
	amountMinor: bigint;
};

export type JournalEntry = {
	date: string;
	kind: Movement['kind'];
	lines: readonly Posting[];
};

export type ValuationError =
	| 'invalidMethod'
	| 'invalidStandard'
	| 'empty'
	| 'invalidDate'
	| 'outOfOrder'
	| 'invalidKind'
	| 'invalidQuantity'
	| 'invalidCost'
	| 'insufficientStock';

function parseWhole(value: string | undefined): bigint | undefined {
	if (typeof value !== 'string' || !/^[0-9]{1,40}$/.test(value)) return undefined;
	return BigInt(value);
}

function validDate(date: string): boolean {
	if (typeof date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(date) || date.startsWith('0000')) return false;
	const utc = new SvelteDate(date + 'T00:00:00Z');
	return Number.isFinite(utc.getTime()) && utc.toISOString().slice(0, 10) === date;
}

/** Check every movement independently. Offsetting journal errors must not cancel. */
export function checkPostingBalance(entries: readonly JournalEntry[]) {
	const invalid = { balanced: false, debitMinor: 0n, creditMinor: 0n, inventoryMinor: 0n };
	if (!Array.isArray(entries)) return invalid;
	let debitMinor = 0n;
	let creditMinor = 0n;
	let inventoryMinor = 0n;
	let balanced = entries[0]?.kind === 'receipt';
	let previousDate: string | undefined;
	for (const entry of entries) {
		if (!Array.isArray(entry?.lines)) return invalid;
		if (!validDate(entry.date) || (previousDate !== undefined && entry.date < previousDate)) return invalid;
		previousDate = entry.date;
		if (entry.kind !== 'receipt' && entry.kind !== 'issue') return invalid;
		const debitAccount = entry.kind === 'receipt' ? 'inventory' : 'cogs';
		const creditAccount = entry.kind === 'receipt' ? 'receiptsClearing' : 'inventory';
		let debits = 0n;
		let credits = 0n;
		let hasDebit = false;
		let hasCredit = false;
		let hasVariance = false;
		for (const line of entry.lines) {
			if (typeof line?.amountMinor !== 'bigint') return invalid;
			const { side, account, amountMinor } = line;
			if (side !== 'debit' && side !== 'credit') return invalid;
			if (side === 'debit' && account === debitAccount && !hasDebit) hasDebit = true;
			else if (side === 'credit' && account === creditAccount && !hasCredit) hasCredit = true;
			else if (entry.kind === 'receipt' && account === 'priceVariance' && !hasVariance) hasVariance = true;
			else return invalid;
			if (account === 'priceVariance' && amountMinor === 0n) return invalid;
			if (amountMinor < 0n) balanced = false;
			if (side === 'debit') {
				debits += amountMinor;
				if (account === 'inventory') inventoryMinor += amountMinor;
			} else {
				credits += amountMinor;
				if (account === 'inventory') inventoryMinor -= amountMinor;
			}
		}
		if (!hasDebit || !hasCredit) return invalid;
		if (debits !== credits || inventoryMinor < 0n) balanced = false;
		debitMinor += debits;
		creditMinor += credits;
	}
	return { balanced, debitMinor, creditMinor, inventoryMinor };
}

type Result =
	| { ok: false; error: ValuationError; index?: number }
	| {
			ok: true;
			quantity: bigint;
			valueMinor: bigint;
			cogsMinor: bigint;
			entries: JournalEntry[];
			balance: ReturnType<typeof checkPostingBalance>;
	  };

/** Process in the supplied order, including same-day movements. Never mutate the draft. */
export function validateInventoryValuation(input: ValuationInput): Result {
	if (!input) return { ok: false, error: 'invalidMethod' };
	const { method, movements } = input;
	if (method !== 'fifo' && method !== 'avco' && method !== 'standard') {
		return { ok: false, error: 'invalidMethod' };
	}
	const standard = method === 'standard' ? parseWhole(input.standardCostMinor) : undefined;
	if (method === 'standard' && standard === undefined) {
		return { ok: false, error: 'invalidStandard' };
	}
	if (!Array.isArray(movements) || !movements.length) return { ok: false, error: 'empty' };

	const layers: { remaining: bigint; cost: bigint }[] = [];
	let head = 0;
	const entries: JournalEntry[] = [];
	let quantity = 0n;
	let valueMinor = 0n;
	let cogsMinor = 0n;

	for (const [index, move] of movements.entries()) {
		if (!move) return { ok: false, error: 'invalidKind', index };
		const { date, kind } = move;
		if (!validDate(date)) return { ok: false, error: 'invalidDate', index };
		if (index > 0 && date < movements[index - 1].date) {
			return { ok: false, error: 'outOfOrder', index };
		}
		if (kind !== 'receipt' && kind !== 'issue') {
			return { ok: false, error: 'invalidKind', index };
		}
		const units = parseWhole(move.quantity);
		if (!units) return { ok: false, error: 'invalidQuantity', index };

		if (kind === 'receipt') {
			const cost = parseWhole(move.unitCostMinor);
			if (cost === undefined) return { ok: false, error: 'invalidCost', index };
			const actual = cost * units;
			const capitalized = (standard ?? cost) * units;
			if (method === 'fifo') layers.push({ remaining: units, cost });
			quantity += units;
			valueMinor += capitalized;
			const lines: Posting[] = [
				{ account: 'inventory', side: 'debit', amountMinor: capitalized },
				{ account: 'receiptsClearing', side: 'credit', amountMinor: actual }
			];
			const variance = actual - capitalized;
			if (variance !== 0n) {
				lines.push({
					account: 'priceVariance',
					side: variance > 0n ? 'debit' : 'credit',
					amountMinor: variance > 0n ? variance : -variance
				});
			}
			entries.push({ date, kind, lines });
			continue;
		}

		if (units > quantity) return { ok: false, error: 'insufficientStock', index };
		let issued = 0n;
		if (method === 'fifo') {
			let needed = units;
			while (needed > 0n) {
				const layer = layers[head];
				const taken = needed < layer.remaining ? needed : layer.remaining;
				issued += taken * layer.cost;
				needed -= taken;
				layer.remaining -= taken;
				if (layer.remaining === 0n) head++;
			}
		} else if (standard !== undefined) {
			issued = standard * units;
		} else {
			// Round the extended moving-average cost half up. The last issue
			// consumes the entire residual, including previous rounding differences.
			issued = (valueMinor * units + quantity / 2n) / quantity;
		}
		quantity -= units;
		valueMinor -= issued;
		cogsMinor += issued;
		entries.push({
			date,
			kind,
			lines: [
				{ account: 'cogs', side: 'debit', amountMinor: issued },
				{ account: 'inventory', side: 'credit', amountMinor: issued }
			]
		});
	}

	const balance = checkPostingBalance(entries);
	balance.balanced = balance.balanced && balance.inventoryMinor === valueMinor;
	return { ok: true, quantity, valueMinor, cogsMinor, entries, balance };
}

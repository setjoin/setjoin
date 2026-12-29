// ERP-17 (#1951), ARCH-049. This preview starts empty and tracks whole units
// per SKU and location. Only the server can authorize or persist a stock move.
export const moveKinds = ['receipt', 'delivery', 'transfer'] as const;
export type MoveKind = (typeof moveKinds)[number];

export type StockMoveDraft = Readonly<{
	reference: string;
	kind: string;
	sku: string;
	quantity: string;
	source: string;
	destination: string;
}>;

type Move = Readonly<{
	reference: string;
	kind: MoveKind;
	sku: string;
	quantity: number;
	source: string;
	destination: string;
}>;

export type StockBalance = Readonly<{
	sku: string;
	location: string;
	available: number;
}>;

export type StockLedger = Readonly<{
	balances: readonly StockBalance[];
	moves: readonly (Move & { readonly postedAt: number })[];
}>;

export type MoveError =
	| 'missingReference'
	| 'missingSku'
	| 'invalidKind'
	| 'invalidQuantity'
	| 'invalidLocations'
	| 'sameLocation'
	| 'referenceConflict'
	| 'insufficientStock'
	| 'stockOverflow';

type Validation = { status: 'ready'; move: Move } | { status: 'replayed' | MoveError };

// Reject blank identifiers without stripping joiners from meaningful text.
export function hasIdentifierContent(value: string): boolean {
	return /[^\s\p{Cc}\p{Default_Ignorable_Code_Point}]/u.test(value);
}

export function availableStock(ledger: StockLedger, sku: string, location: string): number {
	return ledger.balances.find((row) => row.sku === sku && row.location === location)?.available ?? 0;
}

export function validateStockMove(ledger: StockLedger, draft: StockMoveDraft): Validation {
	const reference = draft.reference.trim();
	const sku = draft.sku.trim();
	const source = draft.source.trim();
	const destination = draft.destination.trim();
	const kind = moveKinds.find((value) => value === draft.kind);
	if (!hasIdentifierContent(reference)) return { status: 'missingReference' };
	if (!hasIdentifierContent(sku)) return { status: 'missingSku' };
	if (!kind) return { status: 'invalidKind' };

	const units = draft.quantity.trim();
	const quantity = Number(units);
	if (!/^\d+$/.test(units) || !Number.isSafeInteger(quantity) || quantity <= 0) {
		return { status: 'invalidQuantity' };
	}
	if (
		(kind === 'receipt' ? source !== '' : !hasIdentifierContent(source)) ||
		(kind === 'delivery' ? destination !== '' : !hasIdentifierContent(destination))
	) {
		return { status: 'invalidLocations' };
	}
	if (source === destination) return { status: 'sameLocation' };

	// A retry can arrive after the original posting exhausted the source.
	const prior = ledger.moves.find((row) => row.reference === reference);
	if (prior) {
		const same = prior.kind === kind && prior.sku === sku && prior.quantity === quantity
			&& prior.source === source && prior.destination === destination;
		return { status: same ? 'replayed' : 'referenceConflict' };
	}

	if (source && availableStock(ledger, sku, source) < quantity) {
		return { status: 'insufficientStock' };
	}
	if (destination && !Number.isSafeInteger(availableStock(ledger, sku, destination) + quantity)) {
		return { status: 'stockOverflow' };
	}
	return { status: 'ready', move: { reference, kind, sku, quantity, source, destination } };
}

export type PostResult = {
	status: 'posted' | 'replayed' | MoveError;
	ledger: StockLedger;
};

/** Local preview only. A reference identifies one posting within this ledger. */
export function postStockMove(ledger: StockLedger, draft: StockMoveDraft, postedAt: number): PostResult {
	const validation = validateStockMove(ledger, draft);
	if (validation.status !== 'ready') return { status: validation.status, ledger };

	const { move } = validation;
	const { sku, source, destination, quantity } = move;
	const balances = ledger.balances.map((row) => {
		if (row.sku !== sku) return row;
		if (row.location === source) return { ...row, available: row.available - quantity };
		if (row.location === destination) return { ...row, available: row.available + quantity };
		return row;
	});
	if (destination && !balances.some((row) => row.sku === sku && row.location === destination)) {
		balances.push({ sku, location: destination, available: quantity });
	}
	return {
		status: 'posted',
		ledger: { balances, moves: [{ ...move, postedAt }, ...ledger.moves] }
	};
}

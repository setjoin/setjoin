export interface Product {
	sku: string;
	gtin: string;
	category: string;
	trackLots?: boolean;
}

export interface PickLine extends Product {
	bin: string;
	lotId?: string | null;
	required: number;
	picked: number;
}

export interface PickPreview {
	waveId: string;
	batchId: string;
	sku: string;
	bin: string;
	picked: number;
	required: number;
}

export type ScanError = 'empty' | 'format' | 'checksum' | 'mismatch' | 'complete';

type ScanResult =
	| { ok: false; error: ScanError }
	| { ok: true; index: number; line: PickLine };

const gtinFormat = /^(?:[0-9]{8}|[0-9]{12,14})$/;

function matchesGtin(product: Product, gtin14: string): boolean {
	return typeof product.gtin === 'string' && gtinFormat.test(product.gtin)
		&& product.gtin.padStart(14, '0') === gtin14;
}

function untracked(product: Product): boolean {
	return product.trackLots === undefined || product.trackLots === false;
}

function validBin(bin: string): boolean {
	return typeof bin === 'string' && bin.trim().length > 0;
}

/** Check one unit against the next open line of the selected batch. */
export function validateScan(
	raw: string, queue: readonly PickLine[], catalog: readonly Product[] = queue
): ScanResult {
	if (queue.some(line => !Number.isSafeInteger(line.required) || line.required < 1
		|| !Number.isSafeInteger(line.picked) || line.picked < 0 || line.picked > line.required)) {
		return { ok: false, error: 'mismatch' };
	}
	const index = queue.findIndex(line => line.picked < line.required);
	const next = queue[index];
	if (!next) return { ok: false, error: 'complete' };

	const code = raw.trim();
	if (!code) return { ok: false, error: 'empty' };
	if (!gtinFormat.test(code) || /^0+$/.test(code)) {
		return { ok: false, error: 'format' };
	}

	// GS1 modulo 10, starting at the check digit. Keep leading zeroes for comparison.
	let sum = 0;
	for (let i = 0; i < code.length; i++) {
		sum += Number(code[code.length - 1 - i]) * (i % 2 === 0 ? 1 : 3);
	}
	if (sum % 10 !== 0) return { ok: false, error: 'checksum' };
	// A GTIN alone cannot identify a lot or disambiguate two SKUs.
	const gtin14 = code.padStart(14, '0');
	if (!matchesGtin(next, gtin14) || typeof next.sku !== 'string' || !next.sku.trim()
		|| !validBin(next.bin) || !untracked(next) || (next.lotId !== undefined && next.lotId !== null)) {
		return { ok: false, error: 'mismatch' };
	}
	const conflicts = (product: Product) => matchesGtin(product, gtin14)
		&& (product.sku !== next.sku || !untracked(product));
	if (!catalog.some(product => matchesGtin(product, gtin14)) || catalog.some(conflicts)
		|| (catalog !== queue && queue.some(conflicts))) {
		return { ok: false, error: 'mismatch' };
	}
	return { ok: true, index, line: { ...next, picked: next.picked + 1 } };
}

export interface PutawayRule {
	match: { sku: string } | { category: string };
	bin: string;
	available: number;
}

type PutawayResult =
	| { kind: 'invalidQuantity' | 'noSpace' }
	| { kind: 'bySku' | 'byCategory'; bin: string; available: number };

/** Require a single bin. Within each specificity level, use configured rule order. */
export function previewPutaway(
	product: Product,
	quantity: string,
	rules: readonly PutawayRule[]
): PutawayResult {
	const units = Number(quantity);
	if (!/^[0-9]+$/.test(quantity) || !Number.isSafeInteger(units) || units < 1) {
		return { kind: 'invalidQuantity' };
	}

	const fits = rules.filter(rule => validBin(rule.bin)
		&& Number.isSafeInteger(rule.available) && rule.available >= units);
	const exact = fits.find(rule => 'sku' in rule.match && rule.match.sku === product.sku);
	if (exact) return { kind: 'bySku', bin: exact.bin, available: exact.available };

	const group = fits.find(rule => 'category' in rule.match && rule.match.category === product.category);
	if (group) return { kind: 'byCategory', bin: group.bin, available: group.available };
	return { kind: 'noSpace' };
}

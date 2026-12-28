export interface Product {
	sku: string;
	gtin: string;
	category: string;
}

export interface PickLine extends Product {
	bin: string;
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

/** Check one unit against the next open line of the selected batch. */
export function validateScan(raw: string, queue: readonly PickLine[]): ScanResult {
	const index = queue.findIndex(line => line.picked < line.required);
	const next = queue[index];
	if (!next) return { ok: false, error: 'complete' };

	const code = raw.trim();
	if (!code) return { ok: false, error: 'empty' };
	if (!/^(?:[0-9]{8}|[0-9]{12,14})$/.test(code) || /^0+$/.test(code)) {
		return { ok: false, error: 'format' };
	}

	// GS1 modulo 10, starting at the check digit. Keep leading zeroes for comparison.
	let sum = 0;
	for (let i = 0; i < code.length; i++) {
		sum += Number(code[code.length - 1 - i]) * (i % 2 === 0 ? 1 : 3);
	}
	if (sum % 10 !== 0) return { ok: false, error: 'checksum' };
	if (code.padStart(14, '0') !== next.gtin.padStart(14, '0')) {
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

	const fits = rules.filter(rule => rule.available >= units);
	const exact = fits.find(rule => 'sku' in rule.match && rule.match.sku === product.sku);
	if (exact) return { kind: 'bySku', bin: exact.bin, available: exact.available };

	const group = fits.find(rule => 'category' in rule.match && rule.match.category === product.category);
	if (group) return { kind: 'byCategory', bin: group.bin, available: group.available };
	return { kind: 'noSpace' };
}

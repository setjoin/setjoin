/** Exchange GA-3 (#1531). Local review only. The server owns signatures and write authority. */
export interface CutoverBatch {
	readonly batchId: string;
	readonly runId: string;
	readonly authorityEpoch: number;
	/** Independently pinned, signed source checkpoint. Times are Unix seconds. */
	readonly sha256: string;
	readonly cutoverAt: number;
	readonly rollbackUntil: number;
}

interface JournalEntry {
	readonly deliveryId: string;
	/** Server image digest covers the body, ordered attachments, envelope, folder and flags. */
	readonly imageSha256: string;
}

export interface Delivery extends JournalEntry {
	readonly messageId: string;
}

/** Replace the whole snapshot on refresh. Supply opaque IDs, never message bodies. */
export interface CutoverEvidence {
	readonly batchId: string;
	readonly runId: string;
	readonly authorityEpoch: number;
	/** Recomputed from the frozen source and ordered page attempts, independent of the pin. */
	readonly measuredSha256: string;
	readonly phase: 'cutover' | 'postCutover';
	readonly inventoriesComplete: boolean;
	readonly source: readonly Delivery[];
	readonly target: readonly Delivery[];
	/** Independent SMTP acceptances in journal order. Both lists are empty before MX. */
	readonly delta: readonly Delivery[];
	readonly journal: readonly JournalEntry[];
}

export const checks = ['freeze', 'approvals', 'recovery', 'delta'] as const;
export type Check = (typeof checks)[number];
export type Review = Readonly<Partial<Record<Check, boolean>>>;

const maxMessages = 10_000;

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && !/[\s\p{Cc}]/u.test(value);
}

export function validDigest(value: string): boolean {
	return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value) && !/^0+$/.test(value);
}

function sameDigest(a: string, b: string): boolean {
	return validDigest(a) && validDigest(b) && a.toLowerCase() === b.toLowerCase();
}

function validTime(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0 && value <= 8_640_000_000_000;
}

type WindowState = 'invalidWindow' | 'scheduled' | 'open' | 'expired';

export function rollbackWindow(batch: CutoverBatch, now: number): WindowState {
	const { cutoverAt, rollbackUntil } = batch;
	if (!validTime(cutoverAt) || !validTime(rollbackUntil) || !validTime(now) || cutoverAt >= rollbackUntil) {
		return 'invalidWindow';
	}
	if (now < cutoverAt) return 'scheduled';
	return now < rollbackUntil ? 'open' : 'expired';
}

function inventory(rows: readonly Delivery[]) {
	const deliveries = new Map<string, Delivery>();
	const messages = new Set<string>();
	let duplicates = 0;
	for (const row of rows) {
		if (!row || !validId(row.deliveryId) || !validId(row.messageId) || !validDigest(row.imageSha256)) {
			return null;
		}
		if (deliveries.has(row.deliveryId) || messages.has(row.messageId)) duplicates++;
		if (!deliveries.has(row.deliveryId)) deliveries.set(row.deliveryId, row);
		messages.add(row.messageId);
	}
	return { deliveries, duplicates };
}

export const totals = ['source', 'delta', 'target'] as const;
export const discrepancies = ['missing', 'duplicates', 'unexpected', 'changed'] as const;
type Counts = Record<(typeof totals)[number] | (typeof discrepancies)[number], number>;
type Blocker = 'scope' | 'digest' | 'incomplete' | 'journal' | 'differences';

interface Report {
	readonly blocker: Blocker | null;
	readonly counts?: Counts;
	readonly required: readonly Check[];
}

/** Keep the inventory scan independent of clock ticks and operator input. */
export function verifyEvidence(batch: CutoverBatch, evidence: CutoverEvidence): Report {
	const { phase, source, delta, target, journal } = evidence;
	const required = phase === 'postCutover' ? checks : checks.filter((key) => key !== 'delta');
	if (!validId(batch.batchId) || !validId(batch.runId) || !Number.isSafeInteger(batch.authorityEpoch) ||
		batch.authorityEpoch <= 0 || batch.batchId !== evidence.batchId || batch.runId !== evidence.runId ||
		batch.authorityEpoch !== evidence.authorityEpoch) {
		return { required, blocker: 'scope' };
	}
	if (!sameDigest(batch.sha256, evidence.measuredSha256)) {
		return { required, blocker: 'digest' };
	}
	if ((phase !== 'cutover' && phase !== 'postCutover') || evidence.inventoriesComplete !== true ||
		![source, delta, target, journal].every(Array.isArray) ||
		source.length + delta.length > maxMessages || target.length > maxMessages || journal.length > maxMessages) {
		return { required, blocker: 'incomplete' };
	}

	const expected = inventory([...source, ...delta]);
	const actual = inventory(target);
	if (!expected || !actual) return { required, blocker: 'incomplete' };
	const counts: Counts = {
		source: source.length, delta: delta.length, target: target.length,
		missing: 0, duplicates: expected.duplicates + actual.duplicates, unexpected: 0, changed: 0
	};
	for (const [id, row] of expected.deliveries) {
		const found = actual.deliveries.get(id);
		if (!found) counts.missing++;
		else if (row.messageId !== found.messageId || !sameDigest(row.imageSha256, found.imageSha256)) {
			counts.changed++;
		}
	}
	for (const id of actual.deliveries.keys()) {
		if (!expected.deliveries.has(id)) counts.unexpected++;
	}

	if ((phase === 'cutover' && delta.length !== 0) || journal.length !== delta.length ||
		!delta.every((row, i) => row.deliveryId === journal[i]?.deliveryId &&
			sameDigest(row.imageSha256, journal[i].imageSha256))) {
		return { required, counts, blocker: 'journal' };
	}
	const different = discrepancies.some((key) => counts[key] !== 0);
	return { required, counts, blocker: different ? 'differences' : null };
}

export function validateCutover(report: Report, windowState: WindowState, review: Review) {
	const blocker = report.blocker ?? (windowState === 'open' ? null : windowState);
	const completed = report.required.filter((key) => review[key] === true).length;
	return { blocker, completed, ready: blocker === null && completed === report.required.length };
}

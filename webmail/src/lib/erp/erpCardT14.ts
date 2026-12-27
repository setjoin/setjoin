// Stage-0 pure synthetic TypeScript ERP boundary model. No execution or rollout authority.
export const erpCardT14 = Object.freeze({
	card: 'T14',
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
	denominator: 24
} as const);

export interface PaymentGrid {
	readonly sampleKey: string;
	readonly model: 'account.payment';
	readonly entryId: string;
	readonly effectiveViewId: string;
	readonly companyId: number;
	readonly language: 'en' | 'zh' | 'de';
	readonly temporaryRowKey: string;
	readonly revision: number;
	readonly action: 'select-draft-journal';
	readonly originalJournalId: number;
	readonly selectedJournalId: number;
	readonly warningId: string;
}

export interface PaymentSample extends PaymentGrid {
	readonly ownerId: number;
	readonly originalControlId: string;
	readonly replacementControlId: string;
}

export interface T12Decision {
	readonly receiptId: string;
	readonly decidedByOwnerId: number;
	readonly sample: PaymentSample;
	readonly decision: 'approved' | 'paused' | 'redirected';
	readonly destination: string | null;
	readonly role: 'payment-clerk';
	readonly status: 'active' | 'expired' | 'revoked';
	readonly validFromMs: number;
	readonly expiresAtMs: number;
	readonly paymentAllowed: false;
	readonly reconciliationAllowed: false;
}

type Outcome = 'saved' | 'cancelled' | 'denied';
type Side = 'original' | 'replacement';
const capabilities = ['selection', 'permissions', 'warning', 'cancel', 'readback'] as const;

/** Each observation starts from the same draft revision on its screen. */
export interface PaymentObservation {
	readonly receiptId: string;
	readonly outcome: Outcome;
	readonly role: 'payment-clerk' | 'viewer';
	readonly permission: 'allow' | 'deny';
	readonly selectedJournalId: number | null;
	readonly selectedJournalCompanyId: number | null;
	readonly warningShown: string | null;
	readonly acknowledged: boolean;
	readonly readback: Readonly<{
		journalId: number;
		revision: number;
		state: 'draft';
		dirty: boolean;
		draftWrites: number;
		payments: number;
		reconciliations: number;
	}>;
}

export interface PaymentScreen {
	readonly side: Side;
	readonly screenId: string;
	readonly t12ReceiptId: string;
	readonly grid: PaymentGrid;
	readonly controlId: string;
	readonly entryVisible: boolean;
	readonly controlUsable: boolean;
	readonly capabilities: readonly (typeof capabilities)[number][];
	readonly observations: readonly PaymentObservation[];
}

export interface ErpCardT14Input {
	readonly asOfMs: number;
	readonly originalSampleKeys: readonly string[];
	readonly sample: PaymentSample;
	readonly t12: T12Decision | null;
	readonly screens: readonly PaymentScreen[];
}

function validRef(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function hasLength(values: readonly unknown[], count: number): boolean {
	return Array.isArray(values) && values.length === count;
}

function uniqueRefs(values: readonly string[], count: number): boolean {
	return hasLength(values, count) &&
		new Set(values).size === count && Array.from(values).every(validRef);
}

function freezeSample(s: PaymentSample, keys: readonly string[]) {
	if (!s || !uniqueRefs(keys, erpCardT14.denominator) || !keys.includes(s.sampleKey) ||
		s.model !== 'account.payment' || !validRef(s.entryId) || !validRef(s.effectiveViewId) ||
		!positive(s.ownerId) || !positive(s.companyId) || !['en', 'zh', 'de'].includes(s.language) ||
		!validRef(s.temporaryRowKey) || !positive(s.revision) || !positive(s.revision + 1) ||
		s.action !== 'select-draft-journal' || !positive(s.originalJournalId) ||
		!positive(s.selectedJournalId) || s.originalJournalId === s.selectedJournalId ||
		!validRef(s.warningId) || !validRef(s.originalControlId) || !validRef(s.replacementControlId) ||
		s.originalControlId === s.replacementControlId) return null;

	// Copy only validated primitives. Extra fixture properties must never escape.
	const grid: PaymentGrid = Object.freeze({
		sampleKey: s.sampleKey, model: s.model, entryId: s.entryId, effectiveViewId: s.effectiveViewId,
		companyId: s.companyId, language: s.language, temporaryRowKey: s.temporaryRowKey,
		revision: s.revision, action: s.action, originalJournalId: s.originalJournalId,
		selectedJournalId: s.selectedJournalId, warningId: s.warningId
	});
	return Object.freeze({
		grid, ownerId: s.ownerId,
		originalControlId: s.originalControlId, replacementControlId: s.replacementControlId
	});
}

type FrozenSample = NonNullable<ReturnType<typeof freezeSample>>;

function matchesGrid(grid: PaymentGrid, observed: PaymentGrid): boolean {
	return !!observed && (Object.keys(grid) as (keyof PaymentGrid)[])
		.every((key) => observed[key] === grid[key]);
}

function matchesOwner(sample: FrozenSample, approved: PaymentSample): boolean {
	return matchesGrid(sample.grid, approved) && approved.ownerId === sample.ownerId &&
		approved.originalControlId === sample.originalControlId &&
		approved.replacementControlId === sample.replacementControlId;
}

function matchesObservation(grid: PaymentGrid, row: PaymentObservation): boolean {
	const denied = row.outcome === 'denied';
	const saved = row.outcome === 'saved';
	const after = row.readback;
	return row.role === (denied ? 'viewer' : 'payment-clerk') &&
		row.permission === (denied ? 'deny' : 'allow') &&
		row.selectedJournalId === (denied ? null : grid.selectedJournalId) &&
		row.selectedJournalCompanyId === (denied ? null : grid.companyId) &&
		row.warningShown === (denied ? null : grid.warningId) &&
		row.acknowledged === saved &&
		after?.state === 'draft' && after.dirty === false &&
		after.journalId === (saved ? grid.selectedJournalId : grid.originalJournalId) &&
		after.revision === grid.revision + (saved ? 1 : 0) &&
		after.draftWrites === (saved ? 1 : 0) &&
		after.payments === 0 && after.reconciliations === 0;
}

function reviewScreen(
	screen: PaymentScreen,
	sample: FrozenSample,
	t12ReceiptId: string,
	receipts: Set<string>,
	missing: string[]
) {
	const side = screen.side;
	const controlId = side === 'original' ? sample.originalControlId : sample.replacementControlId;
	if (!validRef(screen.screenId) || screen.t12ReceiptId !== t12ReceiptId ||
		!matchesGrid(sample.grid, screen.grid) || screen.entryVisible !== true) {
		missing.push(`${side}-entry-or-grid`);
	}
	if (screen.controlId !== controlId || screen.controlUsable !== true) {
		missing.push(`${side}-control`);
	}
	if (!uniqueRefs(screen.capabilities, capabilities.length)) {
		missing.push(`${side}-capabilities`);
	}
	for (const name of capabilities) {
		if (!Array.isArray(screen.capabilities) || !screen.capabilities.includes(name)) {
			missing.push(`${side}-${name}`);
		}
	}
	const rows = screen.observations;
	if (!hasLength(rows, 3)) {
		missing.push(`${side}-observations`);
		return null;
	}
	function receiptFor(outcome: Outcome) {
		const row = rows.find((item) => item?.outcome === outcome);
		if (!row || !validRef(row.receiptId) || receipts.has(row.receiptId) ||
			!matchesObservation(sample.grid, row)) {
			missing.push(`${side}-${outcome}`);
			return null;
		}
		receipts.add(row.receiptId);
		return row.receiptId;
	}
	const saved = receiptFor('saved');
	const cancelled = receiptFor('cancelled');
	const denied = receiptFor('denied');
	if (!saved || !cancelled || !denied) return null;
	return Object.freeze({ side, screenId: screen.screenId, saved, cancelled, denied });
}

export function evaluateErpCardT14(input: ErpCardT14Input) {
	const sample = input && freezeSample(input.sample, input.originalSampleKeys);
	const blocked = (missing: readonly string[], destination: string | null = null) =>
		Object.freeze({
			...erpCardT14, status: 'blocked' as const, sampleKey: sample?.grid.sampleKey ?? null,
			destination, missing: Object.freeze([...missing]), evidence: null
		});
	if (!sample) return blocked(['original-sample']);
	const { t12, asOfMs, screens } = input;
	if (!t12 || !validRef(t12.receiptId) || t12.decidedByOwnerId !== sample.ownerId ||
		!matchesOwner(sample, t12.sample)) {
		return blocked(['t12-owner-receipt']);
	}
	if (t12.decision === 'paused' || t12.decision === 'redirected') {
		return validRef(t12.destination)
			? blocked([t12.decision], t12.destination)
			: blocked([t12.decision, 'destination']);
	}
	if (t12.decision !== 'approved' || t12.destination !== null || t12.status !== 'active' ||
		t12.role !== 'payment-clerk' || t12.paymentAllowed !== false ||
		t12.reconciliationAllowed !== false || !positive(asOfMs) || !positive(t12.validFromMs) ||
		!positive(t12.expiresAtMs) || asOfMs < t12.validFromMs || asOfMs >= t12.expiresAtMs) {
		return blocked(['t12-grant']);
	}
	if (!hasLength(screens, 2)) return blocked(['paired-screens']);
	const original = screens.find((screen) => screen?.side === 'original');
	const replacement = screens.find((screen) => screen?.side === 'replacement');
	if (!original || !replacement || !uniqueRefs([original.screenId, replacement.screenId, t12.receiptId], 3)) {
		return blocked(['paired-screens']);
	}
	const missing: string[] = [];
	const receipts = new Set([t12.receiptId, original.screenId, replacement.screenId]);
	const originalEvidence = reviewScreen(original, sample, t12.receiptId, receipts, missing);
	const replacementEvidence = reviewScreen(replacement, sample, t12.receiptId, receipts, missing);
	if (missing.length || !originalEvidence || !replacementEvidence) return blocked(missing);
	return Object.freeze({
		...erpCardT14, status: 'synthetic-match' as const, sampleKey: sample.grid.sampleKey,
		destination: null, missing: Object.freeze([]),
		evidence: Object.freeze({
			sample, t12ReceiptId: t12.receiptId,
			original: originalEvidence, replacement: replacementEvidence
		})
	});
}

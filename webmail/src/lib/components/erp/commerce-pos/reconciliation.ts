import { SvelteDate, SvelteSet } from 'svelte/reactivity';

// ARCH-049, #1986. These values fence an in-memory preview of one CompanyTx
// projection. Only the authenticated server session can establish authority.
export interface SessionScope {
	tenantId: string;
	companyId: string;
	identityId: string;
}

export interface CommerceContext extends SessionScope {
	canReconcile: boolean;
}

export interface OfflineQueue extends SessionScope {
	sessionId: string;
	revision: string;
	// Includes unsent, in-flight, failed and conflicting orders until acknowledged.
	outstanding: number;
}

export interface Payment {
	id: string;
	channel: 'pos' | 'online';
	tender: 'cash' | 'nonCash';
	kind: 'sale' | 'refund';
	amountMinor: string;
}

// All postings belong to this drawer and currency. The revision must change
// with payments, cash movements or offline orders. A revoked session or linked
// reference replaces the whole projection with an opaque tombstone.
export interface SessionSnapshot extends SessionScope {
	state: 'open' | 'closed';
	sessionId: string;
	revision: string;
	register: string;
	openedAt: string;
	currency: string;
	minorDigits: number;
	openingMinor: string;
	paidInMinor: string;
	paidOutMinor: string;
	payments: readonly Payment[];
	offlineQueue: OfflineQueue | null;
}

export type CommerceSession = SessionSnapshot | { state: 'revoked' };

export interface ReconciliationPreview {
	sessionId: string;
	revision: string;
	currency: string;
	minorDigits: number;
	expectedMinor: bigint;
	countedMinor: bigint;
}

function present(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function sameScope(context: SessionScope, snapshot: SessionScope): boolean {
	return snapshot.tenantId === context.tenantId &&
		snapshot.companyId === context.companyId &&
		snapshot.identityId === context.identityId;
}

function minor(value: string): bigint | null {
	return typeof value === 'string' && /^(0|[1-9]\d{0,37})$/.test(value) ? BigInt(value) : null;
}

function validUtc(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(value)) {
		return false;
	}
	// Reject dates silently rolled over by Date.parse, such as February 30.
	const time = Date.parse(value);
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 19) === value.slice(0, 19);
}

function drawer(session: SessionSnapshot) {
	const opening = minor(session.openingMinor);
	const paidIn = minor(session.paidInMinor);
	const paidOut = minor(session.paidOutMinor);
	if (opening === null || paidIn === null || paidOut === null || !Array.isArray(session.payments)) {
		return null;
	}

	const cash = { online: 0n, pos: 0n };
	let nonCash = 0n;
	const payments: readonly Payment[] = session.payments;
	const ids = new SvelteSet(payments.map((payment) => payment?.id));
	if (ids.size !== payments.length) return null;
	for (const payment of payments) {
		if (!payment || !present(payment.id)) return null;
		const amount = minor(payment.amountMinor);
		if (amount === null || (payment.channel !== 'pos' && payment.channel !== 'online')) return null;
		if (payment.kind !== 'refund' && payment.kind !== 'sale') return null;
		const net = payment.kind === 'refund' ? -amount : amount;
		if (payment.tender === 'cash') cash[payment.channel] += net;
		else if (payment.tender === 'nonCash') nonCash += net;
		else return null;
	}

	const movements = paidIn - paidOut;
	const expected = opening + movements + cash.pos + cash.online;
	// The count field admits at most 38 whole digits, even after summing postings.
	if (expected < 0n || expected >= 10n ** BigInt(38 + session.minorDigits)) return null;
	return { opening, movements, cash, nonCash, expected };
}

export function inspectSession(context?: CommerceContext, session?: CommerceSession) {
	if (
		context?.canReconcile !== true ||
		!present(context.tenantId) || !present(context.companyId) || !present(context.identityId) ||
		!session || (session.state !== 'open' && session.state !== 'closed') ||
		!sameScope(context, session)
	) return { status: 'unavailable' } as const;

	if (session.state === 'closed') return { status: 'closed' } as const;
	if (
		!present(session.sessionId) || !present(session.revision) || !present(session.register) ||
		!validUtc(session.openedAt) ||
		typeof session.currency !== 'string' || !/^[A-Z]{3}$/.test(session.currency) ||
		!Number.isInteger(session.minorDigits) || session.minorDigits < 0 || session.minorDigits > 4
	) return { status: 'invalid' } as const;

	const queue = session.offlineQueue;
	if (queue && !sameScope(context, queue)) return { status: 'unavailable' } as const;
	if (
		!queue || queue.sessionId !== session.sessionId || queue.revision !== session.revision ||
		!Number.isSafeInteger(queue.outstanding) || queue.outstanding < 0
	) return { status: 'unknownQueue' } as const;
	if (queue.outstanding > 0) return { status: 'queued', count: queue.outstanding } as const;

	const totals = drawer(session);
	if (!totals) return { status: 'invalid' } as const;
	const { register, openedAt, sessionId, revision, currency, minorDigits } = session;
	return {
		status: 'ready', register, openedAt, totals,
		session: { sessionId, revision, currency, minorDigits }
	} as const;
}

type Inspection = ReturnType<typeof inspectSession>;

// Text input avoids rounding through a number control. Accept either decimal
// separator so a live language switch never changes the value of a draft.
export function validateReconciliation(inspection: Inspection, counted: string) {
	if (inspection.status !== 'ready') return inspection;
	if (counted === '') return { status: 'empty' } as const;
	const { session, totals } = inspection;
	const { sessionId, revision, currency, minorDigits } = session;
	const match = typeof counted === 'string' && /^(0|[1-9]\d{0,37})(?:[.,](\d{1,4}))?$/.exec(counted);
	if (!match || (match[2]?.length ?? 0) > minorDigits) return { status: 'invalidCount' } as const;

	const fraction = (match[2] ?? '').padEnd(minorDigits, '0');
	const countedMinor = BigInt(match[1] + fraction);
	const difference = countedMinor - totals.expected;
	if (difference !== 0n) return { status: 'mismatch', difference } as const;
	const preview: ReconciliationPreview = {
		sessionId, revision, currency, minorDigits, expectedMinor: totals.expected, countedMinor
	};
	return { status: 'balanced', preview } as const;
}

// Both list endpoints return windows without a total. The member count and
// admin summary count active items or whole buckets, never matching results.
export const QUARANTINE_WINDOW = 50;
export const LAST_QUARANTINE_OFFSET = 1_000_000;
export type Decision = 'release' | 'reject';
export type DecisionFailure = 'refused' | 'processed' | 'denied' | 'unconfirmed';
export type QuarantineItem = {
	id: number;
	messageId: number;
	subject: string;
	fromAddr: string;
	recipient?: string;
	reason: string;
	virusName?: string;
	quarantinedAt: string;
	status: 'active' | 'released' | 'rejected';
};
export type Counts = Record<QuarantineItem['status'], number>;

function record(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validId(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function timestamp(value: unknown): value is string {
	return typeof value === 'string' && Number.isFinite(Date.parse(value));
}

export function quarantineItems(body: unknown, admin = false): QuarantineItem[] {
	if (!record(body) || !Array.isArray(body.items) || body.items.length > QUARANTINE_WINDOW) {
		throw new Error('Invalid quarantine window');
	}
	const ids = new Set<number>();
	return body.items.map((row: unknown) => {
		if (!record(row) || !validId(row.id) || ids.has(row.id) || !validId(row.messageId) ||
			typeof row.subject !== 'string' || typeof row.fromAddr !== 'string' ||
			typeof row.reason !== 'string' || !timestamp(row.quarantinedAt) ||
			(admin && typeof row.recipient !== 'string') ||
			(row.releasedAt != null && !timestamp(row.releasedAt)) ||
			(row.rejectedAt != null && !timestamp(row.rejectedAt))) {
			throw new Error('Invalid quarantined message');
		}
		ids.add(row.id);
		// Keep the review fields only. A preview value from the list does not
		// authorize viewing content or addressing a write.
		return {
			id: row.id, messageId: row.messageId, subject: row.subject, fromAddr: row.fromAddr,
			reason: row.reason, quarantinedAt: row.quarantinedAt,
			recipient: admin && typeof row.recipient === 'string' ? row.recipient : undefined,
			virusName: typeof row.virusName === 'string' ? row.virusName : undefined,
			status: row.rejectedAt ? 'rejected' : row.releasedAt ? 'released' : 'active'
		};
	});
}

export function quarantineCounts(body: unknown): Counts {
	if (!record(body) || ![body.active, body.released, body.rejected].every((v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0)) {
		throw new Error('Invalid quarantine statistics');
	}
	return { active: Number(body.active), released: Number(body.released), rejected: Number(body.rejected) };
}

export function sameMessage(current: QuarantineItem, reviewed: QuarantineItem): boolean {
	return current.id === reviewed.id && current.messageId === reviewed.messageId &&
		current.subject === reviewed.subject && current.recipient === reviewed.recipient &&
		current.fromAddr === reviewed.fromAddr && current.reason === reviewed.reason &&
		current.virusName === reviewed.virusName && current.quarantinedAt === reviewed.quarantinedAt &&
		current.status === reviewed.status;
}

export function previewContent(body: unknown, item: QuarantineItem): string {
	// Admin preview has no row id. Verify the common metadata, but keep the
	// original list item as the sole target of a decision.
	if (!record(body) || typeof body.html !== 'string' ||
		(body.id !== undefined && body.id !== item.id) ||
		(body.messageId !== undefined && body.messageId !== item.messageId) ||
		(body.recipient !== undefined && body.recipient !== item.recipient) ||
		body.fromAddr !== item.fromAddr || body.subject !== item.subject ||
		!timestamp(body.quarantinedAt) || Date.parse(body.quarantinedAt) !== Date.parse(item.quarantinedAt)) {
		throw new Error('Unconfirmed preview');
	}
	return body.html;
}

export async function accepted(response: Response, command: Decision): Promise<boolean> {
	if (response.status !== 200) return false;
	const data: unknown = await response.json();
	return record(data) && data.status === (command === 'release' ? 'released' : 'rejected');
}

export function responseStatus(error: unknown): number | undefined {
	return record(error) && typeof error.status === 'number' ? error.status : undefined;
}

export function decisionFailure(error: unknown, admin = false): DecisionFailure {
	const status = responseStatus(error);
	if (admin && status === 404) return 'processed';
	if (admin && status === 403) return 'denied';
	if (status === 400 || status === 403 || status === 409 || status === 422) return 'refused';
	return 'unconfirmed';
}

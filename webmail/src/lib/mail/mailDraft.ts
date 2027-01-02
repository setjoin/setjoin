import { jmapCall } from '$lib/jmap/client';
import type { JmapMethodResponse } from '$lib/types/jmap';

export interface MailDraftSession {
	id: string;
	messageId: string;
	receivedAt: string;
	contentRevision: string;
	leaseEpoch: string;
	leaseHolderUserId?: string | null;
	leaseExpiresAt: string;
	finalSenderAddress?: string;
	replayed?: boolean;
}

type ActiveLeaseAction = 'renew' | 'handoff' | 'takeover';

interface LeaseInput {
	accountId: string;
	session: MailDraftSession;
	action: ActiveLeaseAction | 'release';
	targetUserId?: string;
	reason: string;
}

type ReleasedDraft = Omit<MailDraftSession, 'leaseExpiresAt'> & { leaseHolderUserId: null; leaseExpiresAt: null };

export function mailDraftLease(input: LeaseInput & { action: 'release' }): Promise<ReleasedDraft>;
export function mailDraftLease(input: LeaseInput & { action: ActiveLeaseAction }): Promise<MailDraftSession>;
export function mailDraftLease(input: LeaseInput): Promise<MailDraftSession | ReleasedDraft>;
export async function mailDraftLease(input: LeaseInput): Promise<MailDraftSession | ReleasedDraft> {
	const operationId = crypto.randomUUID();
	const { accountId, action, session: { id, messageId, receivedAt, finalSenderAddress } } = input;
	const data = await jmapCall([['MailDraft/lease', {
		accountId,
		operationId,
		id,
		action,
		expectedEpoch: input.session.leaseEpoch,
		...(input.targetUserId ? { targetUserId: input.targetUserId } : {}),
		reason: input.reason,
	}, operationId]]);
	const receipt = receiptOf(data, 'MailDraft/lease', operationId, accountId, id);
	if (receipt.accountId !== accountId ||
		('state' in receipt && !nonEmpty(receipt.state)) ||
		('replayed' in receipt && typeof receipt.replayed !== 'boolean')) {
		throw new Error('Invalid draft response');
	}
	// A lease changes ownership or expiry, never the message tuple or pinned sender.
	const { leaseHolderUserId, leaseExpiresAt } = receipt;
	if (action === 'release') {
		if (leaseHolderUserId !== null || leaseExpiresAt !== null) throw new Error('Invalid draft response');
		return { ...receipt, messageId, receivedAt, finalSenderAddress, leaseHolderUserId, leaseExpiresAt };
	}
	if (!nonEmpty(leaseHolderUserId) || !nonEmpty(leaseExpiresAt)) throw new Error('Invalid draft response');
	return { ...receipt, messageId, receivedAt, finalSenderAddress, leaseHolderUserId, leaseExpiresAt };
}

function nonEmpty(value: unknown): value is string {
	return typeof value === 'string' && !!value.trim();
}

function receiptOf(
	data: Awaited<ReturnType<typeof jmapCall>>, method: string, operationId: string, accountId: string, sessionId?: string,
) {
	const replies = data.methodResponses;
	const reply = replies?.[0];
	if (!Array.isArray(replies) || replies.length !== 1 || !Array.isArray(reply) || reply.length !== 3 ||
		reply[2] !== operationId || (reply[0] !== method && reply[0] !== 'error')) {
		throw new Error('Mismatched draft response');
	}
	const response = reply[1] as JmapMethodResponse & Partial<Omit<MailDraftSession, 'leaseExpiresAt'>> & {
		leaseExpiresAt?: string | null;
	};
	if (typeof response?.type === 'string') {
		throw new Error(response.description || response.type);
	}
	if (reply[0] === 'error' || !response || typeof response !== 'object' || Array.isArray(response) ||
		!nonEmpty(response.id) || !nonEmpty(response.contentRevision) || !nonEmpty(response.leaseEpoch) ||
		(sessionId !== undefined && response.id !== sessionId) ||
		('accountId' in response && response.accountId !== accountId) ||
		('operationId' in response && response.operationId !== operationId)) {
		throw new Error('Invalid draft response');
	}
	return { ...response, id: response.id, contentRevision: response.contentRevision, leaseEpoch: response.leaseEpoch };
}

function sessionOf(
	data: Awaited<ReturnType<typeof jmapCall>>, method: 'MailDraft/open' | 'MailDraft/replace',
	operationId: string, accountId: string, sessionId?: string,
): MailDraftSession {
	const receipt = receiptOf(data, method, operationId, accountId, sessionId);
	const { messageId, receivedAt, leaseExpiresAt } = receipt;
	if (!nonEmpty(messageId) || !nonEmpty(receivedAt) || !nonEmpty(leaseExpiresAt)) {
		throw new Error('Invalid draft response');
	}
	return { ...receipt, messageId, receivedAt, leaseExpiresAt };
}

export async function mailDraftOpen(input: {
	accountId: string;
	messageId: string;
	receivedAt: string;
	finalSenderAddress: string;
}): Promise<MailDraftSession> {
	const operationId = crypto.randomUUID();
	const { accountId } = input;
	const data = await jmapCall([['MailDraft/open', { ...input, operationId }, operationId]]);
	return sessionOf(data, 'MailDraft/open', operationId, accountId);
}

export async function mailDraftReplace(input: {
	accountId: string;
	session: MailDraftSession;
	draft: Record<string, unknown>;
}): Promise<MailDraftSession> {
	const operationId = crypto.randomUUID();
	const { accountId, session: { id } } = input;
	const data = await jmapCall([['MailDraft/replace', {
		accountId,
		operationId,
		id,
		expectedEpoch: input.session.leaseEpoch,
		baseRevision: input.session.contentRevision,
		draft: input.draft,
	}, operationId]]);
	return sessionOf(data, 'MailDraft/replace', operationId, accountId, id);
}

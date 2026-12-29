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

export async function mailDraftLease(input: {
	accountId: string;
	session: MailDraftSession;
	action: 'renew' | 'release' | 'handoff' | 'takeover';
	targetUserId?: string;
	reason: string;
}): Promise<MailDraftSession> {
	const operationId = crypto.randomUUID();
	const { accountId, session: { id } } = input;
	const data = await jmapCall([['MailDraft/lease', {
		accountId,
		operationId,
		id,
		action: input.action,
		expectedEpoch: input.session.leaseEpoch,
		...(input.targetUserId ? { targetUserId: input.targetUserId } : {}),
		reason: input.reason,
	}, operationId]]);
	return resultOf(data, 'MailDraft/lease', operationId, accountId, id);
}

function resultOf(
	data: Awaited<ReturnType<typeof jmapCall>>, method: string, operationId: string, accountId: string, sessionId?: string,
): MailDraftSession {
	const replies = data.methodResponses;
	const reply = replies?.[0];
	if (!Array.isArray(replies) || replies.length !== 1 || !Array.isArray(reply) || reply.length !== 3 ||
		reply[2] !== operationId || (reply[0] !== method && reply[0] !== 'error')) {
		throw new Error('Mismatched draft response');
	}
	const response = reply[1] as JmapMethodResponse & Partial<MailDraftSession>;
	if (typeof response?.type === 'string') {
		throw new Error(response.description || response.type);
	}
	if (reply[0] === 'error' || !response || typeof response !== 'object' || Array.isArray(response) ||
		[response.id, response.messageId, response.receivedAt, response.contentRevision, response.leaseEpoch, response.leaseExpiresAt]
			.some(value => typeof value !== 'string' || !value.trim()) ||
		(sessionId !== undefined && response.id !== sessionId) ||
		('accountId' in response && response.accountId !== accountId) ||
		('operationId' in response && response.operationId !== operationId)) {
		throw new Error('Invalid draft response');
	}
	return response as MailDraftSession;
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
	return resultOf(data, 'MailDraft/open', operationId, accountId);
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
	return resultOf(data, 'MailDraft/replace', operationId, accountId, id);
}

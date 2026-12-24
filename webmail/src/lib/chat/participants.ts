import { jmapCall } from '$lib/jmap/client';

export class DirectoryAccessError extends Error {
	constructor(readonly status: 401 | 403) {
		super('Directory access is no longer available');
	}
}

export type Participant = {
	id: number;
	name: string;
	email?: string;
};

export type ParticipantValidation =
	| { ok: true; people: Participant[] }
	| { ok: false; reason: 'invalid' | 'duplicate' | 'unavailable' };

const SEARCH_LIMIT = 20;
const SEARCH_CALL_ID = 'people';
const SEARCH_METHOD = 'ContactCard/directorySearch';
const CANONICAL_POSITIVE_DECIMAL = /^[1-9][0-9]*$/;

function parseCanonicalUserId(value: unknown): number | null {
	if (typeof value !== 'string' || !CANONICAL_POSITIVE_DECIMAL.test(value)) return null;
	const id = Number(value);
	return Number.isSafeInteger(id) && id > 0 ? id : null;
}
function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function fail(message: string): never { throw new Error(message); }
function isExcludedParticipant(row: Record<string, unknown>): boolean {
	return ['removed', 'external', 'guest', 'isGuest', 'federated'].some(
		(flag) => flag in row && row[flag] !== false,
	);
}

export async function searchParticipants(
	accountId: string,
	query: string,
	self: number,
	signal: AbortSignal,
	current: () => boolean,
): Promise<Participant[]> {
	if (typeof accountId !== 'string' || !CANONICAL_POSITIVE_DECIMAL.test(accountId)) {
		fail('A verified directory account is required');
	}
	if (typeof query !== 'string' || query.trim() === '') {
		fail('A non-empty participant search query is required');
	}
	if (!Number.isSafeInteger(self) || self <= 0) fail('A verified current user is required');
	const normalizedQuery = query.trim();
	if (signal.aborted) fail('Participant search was aborted');
	if (!current()) fail('Participant search is no longer current');
	let response: Awaited<ReturnType<typeof jmapCall>>;
	try {
		response = await jmapCall(
			[[SEARCH_METHOD, { accountId, query: normalizedQuery, limit: SEARCH_LIMIT }, SEARCH_CALL_ID]],
			undefined,
			signal,
			current,
		);
	} catch (error) {
		if (signal.aborted) fail('Participant search was aborted');
		if (!current()) fail('Participant search is no longer current');
		if (isRecord(error) && (error.status === 401 || error.status === 403)) throw new DirectoryAccessError(error.status);
		if (error instanceof Error && error.message === 'device_blocked') throw new DirectoryAccessError(403);
		fail('Participant search failed');
	}
	if (signal.aborted) fail('Participant search was aborted');
	if (!current()) fail('Participant search is no longer current');
	const responses = response?.methodResponses;
	if (!Array.isArray(responses) || responses.length !== 1) {
		fail('Participant search returned an invalid response');
	}
	const reply: unknown = responses[0];
	if (Array.isArray(reply) && reply.length === 3 && reply[0] === 'error' &&
		reply[2] === SEARCH_CALL_ID && isRecord(reply[1]) &&
		(reply[1].type === 'forbidden' ||
			reply[1].type === 'accountNotFound' ||
			reply[1].type === 'unknownMethod')) {
		throw new DirectoryAccessError(403);
	}
	if (!Array.isArray(reply) || reply.length !== 3 || reply[0] !== SEARCH_METHOD ||
		reply[2] !== SEARCH_CALL_ID || !isRecord(reply[1])) {
		fail('Participant search returned an invalid response');
	}
	const body = reply[1];
	if (body.accountId !== accountId || !Array.isArray(body.list) || body.list.length > SEARCH_LIMIT) {
		fail('Participant search returned an invalid response');
	}
	const seen = new Set<number>();
	const people: Participant[] = [];
	for (const row of body.list) {
		if (!isRecord(row)) fail('Participant search returned an invalid response');
		const id = parseCanonicalUserId(row.id);
		if (id === null) fail('Participant search returned an invalid response');
		if (typeof row.displayName !== 'string' || typeof row.email !== 'string' || !row.email.trim()) {
			fail('Participant search returned an invalid response');
		}
		if (seen.has(id)) fail('Participant search returned duplicate participants');
		seen.add(id);
		if (id === self || isExcludedParticipant(row)) continue;
		people.push({ id, name: row.displayName, email: row.email });
	}
	if (signal.aborted) fail('Participant search was aborted');
	if (!current()) fail('Participant search is no longer current');
	return people;
}

export function validateParticipants(
	raw: string,
	choices: readonly Participant[],
	existing: readonly number[],
	self: number,
): ParticipantValidation {
	if (typeof raw !== 'string' || raw.trim() === '') return { ok: false, reason: 'invalid' };
	const ids: number[] = [];
	for (const piece of raw.split(',')) {
		const id = parseCanonicalUserId(piece.trim());
		if (id === null) return { ok: false, reason: 'invalid' };
		ids.push(id);
	}
	const seen = new Set<number>();
	for (const id of ids) {
		if (seen.has(id)) return { ok: false, reason: 'duplicate' };
		seen.add(id);
	}
	const choicesById = new Map<number, Participant>();
	if (!Number.isSafeInteger(self) || self <= 0) return { ok: false, reason: 'unavailable' };
	for (const choice of choices) {
		if (choicesById.has(choice.id)) return { ok: false, reason: 'unavailable' };
		choicesById.set(choice.id, choice);
	}
	const blocked = new Set(existing);
	const people: Participant[] = [];
	for (const id of ids) {
		const choice = choicesById.get(id);
		if (!choice || id === self || blocked.has(id)) return { ok: false, reason: 'unavailable' };
		people.push(choice);
	}
	return { ok: true, people };
}

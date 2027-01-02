import { SvelteMap, SvelteSet } from 'svelte/reactivity';

export type NotificationCommand =
	| { kind: 'focus'; targetUrl: string }
	| { kind: 'archive'; messageId: string; targetUrl: string };

export interface NotificationWindowClient {
	url: string;
	/** Explicit non-sensitive host attestation; never infer idle state from URL. */
	idleInbox?: true;
	focus(): Promise<unknown>;
	navigate?(url: string): Promise<unknown>;
}

export interface NotificationClientsPort {
	matchAll(): Promise<NotificationWindowClient[]>;
	openWindow(url: string): Promise<NotificationWindowClient | null>;
}

export type NotificationFetchPort = (
	input: RequestInfo | URL,
	init?: RequestInit,
) => Promise<Response>;

export type NotificationCommandOutcome =
	| { kind: 'archived' }
	| { kind: 'focused' }
	| { kind: 'opened' }
	| { kind: 'failed'; reason: string; fallback?: 'focused' | 'opened' | 'failed' };

type NotificationNavigationOutcome = Exclude<NotificationCommandOutcome, { kind: 'archived' }>;

type MethodResponse = [string, Record<string, unknown>, string];

const inFlightCommands = new SvelteMap<string, Promise<NotificationCommandOutcome>>();

async function readJsonObject(response: Response): Promise<Record<string, unknown> | null> {
	try {
		const value: unknown = await response.json();
		return value !== null && typeof value === 'object' && !Array.isArray(value)
			? value as Record<string, unknown>
			: null;
	} catch {
		return null;
	}
}

function commandKey(command: NotificationCommand, origin: string): string {
	return JSON.stringify([origin, command.kind, command.kind === 'archive' ? command.messageId : null, command.targetUrl]);
}

function exactMethod(
	responses: unknown,
	methodName: string,
	callId: string,
): Record<string, unknown> | null {
	if (!Array.isArray(responses)) return null;
	const matches = responses.filter(
		(response): response is MethodResponse =>
			Array.isArray(response) &&
			response.length === 3 &&
			response[0] === methodName &&
			response[2] === callId &&
			isRecord(response[1]),
	);
	return matches.length === 1 ? matches[0][1] : null;
}

function safeTarget(targetUrl: string, origin: string): URL | null {
	try {
		const target = new URL(targetUrl, origin);
		if (target.protocol !== 'https:' && target.protocol !== 'http:') return null;
		if (target.username || target.password) return null;
		return target.origin === origin ? target : null;
	} catch {
		return null;
	}
}

function isExactTarget(clientUrl: string, target: URL): boolean {
	try {
		const current = new URL(clientUrl);
		return current.origin === target.origin && current.href === target.href;
	} catch {
		return false;
	}
}

function isIdleInbox(client: NotificationWindowClient, origin: string): boolean {
	if (client.idleInbox !== true) return false;
	try {
		const current = new URL(client.url);
		return (
			current.origin === origin &&
			current.pathname.replace(/\/$/, '').endsWith('/inbox') &&
			current.search === '' &&
			current.hash === ''
		);
	} catch {
		return false;
	}
}

async function focusSafely(
	targetUrl: string,
	clientsPort: NotificationClientsPort,
	origin: string,
): Promise<NotificationNavigationOutcome> {
	const target = safeTarget(targetUrl, origin);
	if (!target) return { kind: 'failed', reason: 'invalid-target' };

	let windows: NotificationWindowClient[];
	try {
		windows = await clientsPort.matchAll();
	} catch {
		windows = [];
	}

	const exact = windows.find((candidate) => isExactTarget(candidate.url, target));
	if (exact) {
		try {
			await exact.focus();
			return { kind: 'focused' };
		} catch {
			// Fall through to one bounded openWindow attempt.
		}
	}

	const idleInbox = windows.find((candidate) => isIdleInbox(candidate, origin));
	if (idleInbox?.navigate) {
		try {
			// WindowClient.navigate can resolve to null after a cross-origin redirect.
			if ((await idleInbox.navigate(target.href)) !== null) {
				await idleInbox.focus();
				return { kind: 'focused' };
			}
		} catch {
			// Fall through to one bounded openWindow attempt.
		}
	}

	try {
		const opened = await clientsPort.openWindow(target.href);
		return opened ? { kind: 'opened' } : { kind: 'failed', reason: 'open-window-failed' };
	} catch {
		return { kind: 'failed', reason: 'open-window-failed' };
	}
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonemptyId(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

// RFC 8620 section 1.2. An Id is also a single, unescaped patch path segment.
function isJmapId(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9_-]{1,255}$/.test(value);
}

function validateSession(sessionBody: Record<string, unknown>, origin: string): { accountId: string; apiUrl: URL } | null {
	const { accounts, primaryAccounts } = sessionBody;
	if (!isRecord(primaryAccounts) || !isRecord(accounts)) return null;
	const accountId = primaryAccounts['urn:ietf:params:jmap:mail'];
	if (!isNonemptyId(accountId) || !/^[1-9]\d*$/.test(accountId) ||
		accountId.length > 19 || (accountId.length === 19 && accountId > '9223372036854775807')) return null;
	if (!Object.hasOwn(accounts, accountId) || !isRecord(accounts[accountId])) return null;
	const target = accounts[accountId];
	const targetCapabilities = target.accountCapabilities;
	if (target.isPersonal !== true || target.isReadOnly !== false || !isRecord(targetCapabilities)) return null;
	if (!isRecord(targetCapabilities['urn:ietf:params:jmap:mail'])) return null;
	const apiUrlValue = sessionBody.apiUrl;
	if (apiUrlValue !== '/jmap' && apiUrlValue !== origin + '/jmap') return null;
	let apiUrl: URL;
	try {
		apiUrl = new URL(apiUrlValue, origin);
	} catch {
		return null;
	}
	if (apiUrl.origin !== origin || apiUrl.username !== '' || apiUrl.password !== '' ||
		apiUrl.pathname !== '/jmap' || apiUrl.search !== '' || apiUrl.hash !== '') return null;
	return { accountId, apiUrl };
}

async function archiveViaJmap(
	messageId: string,
	fetchPort: NotificationFetchPort,
	origin: string,
): Promise<{ ok: true } | { ok: false; reason: string }> {
	if (!isJmapId(messageId)) return { ok: false, reason: 'invalid-message-id' };
	let sessionResponse: Response;
	try {
		sessionResponse = await fetchPort(new URL('/.well-known/jmap', origin).href, { method: 'GET', cache: 'no-store', redirect: 'error' });
	} catch {
		return { ok: false, reason: 'session-request-failed' };
	}
	if (sessionResponse.status !== 200 || sessionResponse.redirected) return { ok: false, reason: 'session-request-failed' };
	const sessionBody = await readJsonObject(sessionResponse);
	if (!sessionBody) return { ok: false, reason: 'invalid-session-json' };
	const target = validateSession(sessionBody, origin);
	if (!target) return { ok: false, reason: 'invalid-session' };
	const { accountId, apiUrl } = target;

	let getResponse: Response;
	try {
		getResponse = await fetchPort(apiUrl.href, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			redirect: 'error',
			body: JSON.stringify({
				using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
				methodCalls: [
					['Email/get', { accountId, ids: [messageId], properties: ['id', 'mailboxIds', 'keywords'] }, 'email'],
					['Mailbox/get', { accountId, properties: ['id', 'role'] }, 'mailboxes'],
				],
			}),
		});
	} catch {
		return { ok: false, reason: 'mail-state-request-failed' };
	}
	if (getResponse.status !== 200 || getResponse.redirected) return { ok: false, reason: 'mail-state-request-failed' };
	const getBody = await readJsonObject(getResponse);
	if (!getBody) return { ok: false, reason: 'invalid-mail-state-json' };
	if (!Array.isArray(getBody.methodResponses) || getBody.methodResponses.length !== 2) return { ok: false, reason: 'invalid-mail-state-response' };
	const emailResponse = exactMethod(getBody.methodResponses, 'Email/get', 'email');
	const mailboxResponse = exactMethod(getBody.methodResponses, 'Mailbox/get', 'mailboxes');
	if (!emailResponse || !mailboxResponse || emailResponse.accountId !== accountId || mailboxResponse.accountId !== accountId) return { ok: false, reason: 'invalid-mail-state-response' };
	const emails = emailResponse.list;
	const mailboxes = mailboxResponse.list;
	if (!Array.isArray(emails) || !Array.isArray(mailboxes)) return { ok: false, reason: 'invalid-mail-state-response' };
	const mailboxIds = new SvelteSet<string>();
	let inboxId: string | null = null;
	for (const mailbox of mailboxes) {
		if (!isRecord(mailbox)) return { ok: false, reason: 'invalid-mail-state-response' };
		const id = mailbox.id;
		const role = mailbox.role;
		if (!isJmapId(id) || (role !== null && !isNonemptyId(role)) || mailboxIds.has(id)) return { ok: false, reason: 'invalid-mail-state-response' };
		mailboxIds.add(id);
		if (role === 'inbox') {
			if (inboxId !== null) return { ok: false, reason: 'invalid-mail-state-response' };
			inboxId = id;
		}
	}
	if (!inboxId) return { ok: false, reason: 'inbox-not-found' };
	if (!emails.length) return { ok: false, reason: 'message-not-found' };
	if (emails.length !== 1) return { ok: false, reason: 'invalid-mail-state-response' };
	// The only requested Email was returned and Mailbox/get requested all IDs.
	for (const { notFound } of [emailResponse, mailboxResponse]) {
		if (notFound != null && (!Array.isArray(notFound) || notFound.length !== 0)) {
			return { ok: false, reason: 'invalid-mail-state-response' };
		}
	}
	const email = emails[0];
	if (!isRecord(email)) return { ok: false, reason: 'invalid-mail-state-response' };
	const emailId = email.id;
	const rawMailboxIds = email.mailboxIds;
	const keywords = email.keywords;
	if (emailId !== messageId || !isRecord(rawMailboxIds) || !isRecord(keywords)) return { ok: false, reason: 'invalid-mail-state-response' };
	for (const [id, member] of Object.entries(rawMailboxIds)) {
		if (member !== true || !mailboxIds.has(id)) return { ok: false, reason: 'invalid-mail-state-response' };
	}
	for (const [keyword, enabled] of Object.entries(keywords)) {
		if (keyword.trim().length === 0 || enabled !== true) return { ok: false, reason: 'invalid-mail-state-response' };
	}
	if (!Object.hasOwn(rawMailboxIds, inboxId)) return { ok: true };
	// Replacing mailboxIds would overwrite label edits made after Email/get.
	const update = { [messageId]: { [`mailboxIds/${inboxId}`]: null } };

	let setResponse: Response;
	try {
		setResponse = await fetchPort(apiUrl.href, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			redirect: 'error',
			body: JSON.stringify({
				using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
				methodCalls: [['Email/set', { accountId, update }, 'set']],
			}),
		});
	} catch {
		return { ok: false, reason: 'archive-request-failed' };
	}
	if (setResponse.status !== 200 || setResponse.redirected) return { ok: false, reason: 'archive-request-failed' };
	const setBody = await readJsonObject(setResponse);
	if (!setBody) return { ok: false, reason: 'invalid-archive-json' };
	if (!Array.isArray(setBody.methodResponses) || setBody.methodResponses.length !== 1) return { ok: false, reason: 'invalid-archive-response' };
	const result = exactMethod(setBody.methodResponses, 'Email/set', 'set');
	if (!result || result.accountId !== accountId || result.type !== undefined) return { ok: false, reason: 'invalid-archive-response' };
	if (result.notUpdated != null) {
		const notUpdated = result.notUpdated;
		if (!isRecord(notUpdated)) return { ok: false, reason: 'invalid-archive-response' };
		for (const [id, failure] of Object.entries(notUpdated)) {
			if (id !== messageId || !isRecord(failure) || !isNonemptyId(failure.type)) return { ok: false, reason: 'invalid-archive-response' };
		}
		if (Object.hasOwn(notUpdated, messageId)) return { ok: false, reason: 'archive-not-updated' };
	}
	const updated = result.updated;
	if (!isRecord(updated)) return { ok: false, reason: 'invalid-archive-response' };
	if (Object.keys(updated).length !== 1 || !Object.hasOwn(updated, messageId) || updated[messageId] !== null) return { ok: false, reason: 'archive-not-confirmed' };
	return { ok: true };
}

function executeNotificationCommand(
	command: NotificationCommand,
	fetchPort: NotificationFetchPort,
	clientsPort: NotificationClientsPort,
	origin: string,
): Promise<NotificationCommandOutcome> {
	if (command.kind === 'focus') return focusSafely(command.targetUrl, clientsPort, origin);
	return archiveViaJmap(command.messageId, fetchPort, origin).then(async (archive) => {
		if (archive.ok) return { kind: 'archived' };
		const fallback = await focusSafely(command.targetUrl, clientsPort, origin);
		return {
			kind: 'failed',
			reason: archive.reason,
			fallback: fallback.kind,
		};
	});
}

export function runNotificationCommand(
	command: NotificationCommand,
	fetchPort: NotificationFetchPort,
	clientsPort: NotificationClientsPort,
	origin: string,
): Promise<NotificationCommandOutcome> {
	const key = commandKey(command, origin);
	const existing = inFlightCommands.get(key);
	if (existing) return existing;
	const promise = executeNotificationCommand(command, fetchPort, clientsPort, origin).finally(() => {
		inFlightCommands.delete(key);
	});
	inFlightCommands.set(key, promise);
	return promise;
}

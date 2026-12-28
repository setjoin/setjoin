import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
	runNotificationCommand,
	type NotificationClientsPort,
	type NotificationWindowClient,
} from './notificationCommand';

const origin = 'https://mail.example.test';

function jmapResponse(methodResponses: unknown[]): Response {
	return new Response(JSON.stringify({ methodResponses }), {
		status: 200,
		headers: { 'content-type': 'application/json' },
	});
}

const mailboxAccount = { isPersonal: true, isReadOnly: false, accountCapabilities: { 'urn:ietf:params:jmap:mail': {} } };

function makeFetch(options: {
	keywords?: Record<string, boolean>;
	notUpdated?: unknown;
	wrongGetCallId?: boolean;
	wrongSetMethod?: boolean;
	mailboxIds?: unknown;
	emailList?: unknown;
	mailboxList?: unknown;
	updated?: unknown;
	session?: Record<string, unknown>;
	readAccount?: string;
	writeAccount?: string;
} = {}) {
	return vi.fn(async function (input: RequestInfo | URL, init?: RequestInit) {
		if (String(input) === origin + '/.well-known/jmap') {
			return new Response(JSON.stringify({
				apiUrl: `${origin}/jmap`,
				primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' },
				accounts: { '71': mailboxAccount },
				...(options.session ?? {}),
			}), { status: 200, headers: { 'content-type': 'application/json' } });
		}
		const body = JSON.parse(String(init?.body ?? '{}'));
		const isSet = body.methodCalls?.some((call: unknown[]) => call[0] === 'Email/set');
		if (isSet) {
			return jmapResponse([
				[
					options.wrongSetMethod ? 'Email/get' : 'Email/set',
					{ accountId: options.writeAccount ?? '71', updated: 'updated' in options ? options.updated : { 'message-a': null }, notUpdated: 'notUpdated' in options ? options.notUpdated : {} },
					'set',
				],
			]);
		}
		return jmapResponse([
			['Email/get', { accountId: options.readAccount ?? '71', list: options.emailList ?? [{ id: 'message-a', mailboxIds: options.mailboxIds ?? { inbox: true }, keywords: options.keywords ?? {} }] }, options.wrongGetCallId ? 'wrong' : 'email'],
			['Mailbox/get', { accountId: options.readAccount ?? '71', list: options.mailboxList ?? [{ id: 'inbox', role: 'inbox' }, { id: 'archive', role: 'archive' }] }, 'mailboxes'],
		]);
	});
}

function client(url: string, overrides: Partial<NotificationWindowClient> = {}): NotificationWindowClient {
	return {
		url,
		focus: vi.fn().mockResolvedValue(undefined),
		navigate: vi.fn().mockResolvedValue(undefined),
		...overrides,
	};
}

function clientsPort(windows: NotificationWindowClient[]) {
	return {
		matchAll: vi.fn().mockResolvedValue(windows),
		openWindow: vi.fn().mockResolvedValue(client(`${origin}/inbox?t=message-a`)),
	} satisfies NotificationClientsPort;
}

describe('runNotificationCommand', () => {
	it('keeps the inline service-worker transaction and unsafe fallback deleted', () => {
		const source = readFileSync(join(process.cwd(), 'src/service-worker.ts'), 'utf8');
		expect(source).toContain('runNotificationCommand');
		expect(source).not.toContain('async function archiveViaJmap');
		expect(source).not.toContain('async function focusOrOpenClient');
	});

	it('requires exact JMAP method names and call ids before navigating', async () => {
		const fetchPort = makeFetch({ wrongGetCallId: true });
		const windows = clientsPort([]);

		const outcome = await runNotificationCommand(
			{ kind: 'archive', messageId: 'message-a', targetUrl: '/inbox?t=message-a' },
			fetchPort,
			windows,
			origin,
		);

		expect(outcome.kind).toBe('failed');
		expect(windows.openWindow).toHaveBeenCalledTimes(1);
	});

	it('treats notUpdated as failure and does not claim or navigate success', async () => {
		const fetchPort = makeFetch({ notUpdated: { 'message-a': { type: 'forbidden' } } });
		const windows = clientsPort([]);

		const outcome = await runNotificationCommand(
			{ kind: 'archive', messageId: 'message-a', targetUrl: '/inbox?t=message-a' },
			fetchPort,
			windows,
			origin,
		);

		expect(outcome).toMatchObject({ kind: 'failed', reason: 'archive-not-updated', fallback: 'opened' });
		expect(windows.openWindow).toHaveBeenCalledTimes(1);
	});

	it('rejects a wrong Email/set method even on HTTP 200 and still opens the safe fallback', async () => {
		const windows = clientsPort([]);
		const outcome = await runNotificationCommand(
			{ kind: 'archive', messageId: 'message-a', targetUrl: '/inbox?t=message-a' },
			makeFetch({ wrongSetMethod: true }),
			windows,
			origin,
		);
		expect(outcome).toMatchObject({ kind: 'failed', reason: 'invalid-archive-response', fallback: 'opened' });
		expect(windows.openWindow).toHaveBeenCalledTimes(1);
	});

	it('distinguishes malformed JSON and uses the same bounded fallback', async () => {
		const fetchPort = vi.fn().mockResolvedValue(new Response('{', { status: 200 }));
		const windows = clientsPort([]);
		const outcome = await runNotificationCommand(
			{ kind: 'archive', messageId: 'malformed-json', targetUrl: '/inbox?t=malformed-json' },
			fetchPort,
			windows,
			origin,
		);
		expect(outcome).toMatchObject({ kind: 'failed', reason: 'invalid-session-json', fallback: 'opened' });
	});

	it('focuses an exact inbox thread without navigating it', async () => {
		const matching = client(`${origin}/inbox?t=message-a`);
		const windows = clientsPort([matching]);

		const outcome = await runNotificationCommand(
			{ kind: 'focus', targetUrl: '/inbox?t=message-a' },
			makeFetch(),
			windows,
			origin,
		);

		expect(outcome.kind).toBe('focused');
		expect(matching.focus).toHaveBeenCalledTimes(1);
		expect(matching.navigate).not.toHaveBeenCalled();
		expect(windows.openWindow).not.toHaveBeenCalled();
	});

	it('navigates only an explicitly attested idle inbox and never overwrites compose, tasks, chat, or settings', async () => {
		for (const protectedPath of ['/compose', '/tasks', '/chat', '/settings']) {
			const protectedClient = client(`${origin}${protectedPath}`);
			const windows = clientsPort([protectedClient]);
			await runNotificationCommand(
				{ kind: 'focus', targetUrl: '/inbox?t=message-a' },
				makeFetch(),
				windows,
				origin,
			);
			expect(protectedClient.navigate).not.toHaveBeenCalled();
			expect(protectedClient.focus).not.toHaveBeenCalled();
			expect(windows.openWindow).toHaveBeenCalledTimes(1);
		}

		const unknownInbox = client(`${origin}/inbox`);
		const unknownWindows = clientsPort([unknownInbox]);
		await runNotificationCommand(
			{ kind: 'focus', targetUrl: '/inbox?t=unattested' },
			makeFetch(),
			unknownWindows,
			origin,
		);
		expect(unknownInbox.navigate).not.toHaveBeenCalled();
		expect(unknownInbox.focus).not.toHaveBeenCalled();
		expect(unknownWindows.openWindow).toHaveBeenCalledTimes(1);

		const idleInbox = client(`${origin}/inbox`, { idleInbox: true });
		const windows = clientsPort([idleInbox]);
		const outcome = await runNotificationCommand(
			{ kind: 'focus', targetUrl: '/inbox?t=message-a' },
			makeFetch(),
			windows,
			origin,
		);
		expect(outcome.kind).toBe('focused');
		expect(idleInbox.navigate).toHaveBeenCalledWith(`${origin}/inbox?t=message-a`);
		expect(idleInbox.focus).toHaveBeenCalledTimes(1);
	});

	it('falls back to one openWindow attempt when navigation fails', async () => {
		const idleInbox = client(`${origin}/inbox`, {
			idleInbox: true,
			navigate: vi.fn().mockRejectedValue(new Error('detached')),
		});
		const windows = clientsPort([idleInbox]);

		const outcome = await runNotificationCommand(
			{ kind: 'focus', targetUrl: '/inbox?t=message-a' },
			makeFetch(),
			windows,
			origin,
		);

		expect(outcome.kind).toBe('opened');
		expect(windows.openWindow).toHaveBeenCalledTimes(1);
	});

	it('returns a bounded failure when openWindow returns null', async () => {
		const windows = clientsPort([]);
		windows.openWindow.mockResolvedValue(null);
		const outcome = await runNotificationCommand(
			{ kind: 'focus', targetUrl: '/inbox?t=message-a' },
			makeFetch(),
			windows,
			origin,
		);
		expect(outcome).toEqual({ kind: 'failed', reason: 'open-window-failed' });
		expect(windows.openWindow).toHaveBeenCalledTimes(1);
	});

	it('coalesces duplicate in-process archive commands into one mutation and no success navigation', async () => {
		const fetchPort = makeFetch();
		const existingInbox = client(`${origin}/inbox`);
		const windows = clientsPort([existingInbox]);
		const command = { kind: 'archive', messageId: 'message-a', targetUrl: '/inbox?t=message-a' } as const;

		const first = runNotificationCommand(command, fetchPort, windows, origin);
		const duplicate = runNotificationCommand(command, fetchPort, windows, origin);
		const [firstOutcome, duplicateOutcome] = await Promise.all([first, duplicate]);

		expect(duplicate).toBe(first);
		expect(firstOutcome).toEqual(duplicateOutcome);
		expect(fetchPort).toHaveBeenCalledTimes(3);
		expect(firstOutcome).toEqual({ kind: 'archived' });
		expect(windows.matchAll).not.toHaveBeenCalled();
		expect(windows.openWindow).not.toHaveBeenCalled();
		expect(existingInbox.navigate).not.toHaveBeenCalled();
		expect(existingInbox.focus).not.toHaveBeenCalled();
	});

	it('skips Email/set when already outside inbox and returns archived without navigation', async () => {
		const fetchPort = makeFetch({ mailboxIds: { archive: true }, keywords: { $seen: true } });
		const windows = clientsPort([]);

		const outcome = await runNotificationCommand(
			{ kind: 'archive', messageId: 'message-a', targetUrl: '/inbox?t=message-a' },
			fetchPort,
			windows,
			origin,
		);

		expect(outcome.kind).toBe('archived');
		expect(fetchPort).toHaveBeenCalledTimes(2);
		expect(windows.matchAll).not.toHaveBeenCalled();
		expect(windows.openWindow).not.toHaveBeenCalled();
	});
	async function archiveFixture(options: NonNullable<Parameters<typeof makeFetch>[0]> = {}, windows = clientsPort([])) {
		const fetchPort = makeFetch(options);
		const outcome = await runNotificationCommand({ kind: 'archive', messageId: 'message-a', targetUrl: '/inbox?t=message-a' }, fetchPort, windows, origin);
		return { fetchPort, windows, outcome };
	}

	it('posts exact JMAP bodies preserving labels, keywords, and unrelated messages', async () => {
		const { fetchPort, windows, outcome } = await archiveFixture({
			keywords: { $flagged: true },
			mailboxIds: { inbox: true, 'label-a': true, 'label-b': true, 'archive-label': true },
			mailboxList: [
				{ id: 'inbox', role: 'inbox' }, { id: 'label-a', role: null }, { id: 'label-b', role: null },
				{ id: 'archive-label', role: 'archive' },
			],
		});
		expect(outcome).toEqual({ kind: 'archived' });
		expect(windows.matchAll).not.toHaveBeenCalled();
		expect(windows.openWindow).not.toHaveBeenCalled();
		const calls = fetchPort.mock.calls;
		expect(calls.map(([url, init]) => [String(url), init?.redirect])).toEqual([
			[`${origin}/.well-known/jmap`, 'error'],
			[`${origin}/jmap`, 'error'],
			[`${origin}/jmap`, 'error'],
		]);
		expect(JSON.parse(String(calls[1]?.[1]?.body))).toEqual({ using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'], methodCalls: [
			['Email/get', { accountId: '71', ids: ['message-a'], properties: ['id', 'mailboxIds', 'keywords'] }, 'email'],
			['Mailbox/get', { accountId: '71', properties: ['id', 'role'] }, 'mailboxes'],
		] });
		expect(JSON.parse(String(calls[2]?.[1]?.body))).toEqual({ using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'], methodCalls: [
			['Email/set', { accountId: '71', update: { 'message-a': { mailboxIds: { 'label-a': true, 'label-b': true, 'archive-label': true } } } }, 'set'],
		] });
	});

	it('requires the exact null acknowledgement and recovers malformed or denied confirms through safe focus', async () => {
		for (const updated of [{}, { 'message-a': false }, { 'message-a': true }, { 'message-b': null }, { 'message-a': null, 'message-b': null }, { 'message-a': { type: 'updated' } }, []]) {
			const { fetchPort, outcome } = await archiveFixture({ updated });
			expect(outcome).toMatchObject({ kind: 'failed', fallback: 'opened' });
			expect(fetchPort).toHaveBeenCalledTimes(3);
		}
		for (const notUpdated of [[], { 'message-b': { type: 'forbidden' } }, { 'message-a': { type: 'forbidden' } }]) {
			const exact = client(`${origin}/inbox?t=message-a`);
			const { windows, outcome } = await archiveFixture({ updated: { 'message-a': null }, notUpdated }, clientsPort([exact]));
			expect(windows.openWindow).not.toHaveBeenCalled();
			if (Array.isArray(notUpdated)) expect(outcome).toMatchObject({ kind: 'failed', fallback: 'focused' });
			else if ('message-a' in notUpdated) expect(outcome).toEqual({ kind: 'failed', reason: 'archive-not-updated', fallback: 'focused' });
			else expect(outcome).toMatchObject({ kind: 'failed', fallback: 'focused' });
			expect(exact.focus).toHaveBeenCalledTimes(outcome.kind === 'failed' ? 1 : 0);
		}
	});

	it('validates membership maps and treats verified absent inbox as a no-op', async () => {
		for (const mailboxIds of [[], { inbox: false }, { inbox: 'true' }, { inbox: 1 }, { inbox: null }]) {
			const { fetchPort, outcome } = await archiveFixture({ mailboxIds });
			expect(outcome).toMatchObject({ kind: 'failed', fallback: 'opened' });
			expect(fetchPort).toHaveBeenCalledTimes(2);
		}
		for (const mailboxIds of [{}, { archive: true }]) {
			const { fetchPort, outcome } = await archiveFixture({ mailboxIds });
			expect(outcome).toEqual({ kind: 'archived' });
			expect(fetchPort).toHaveBeenCalledTimes(2);
		}
	});

	it('rejects mismatched, duplicate, or malformed state responses', async () => {
		for (const options of [
			{ emailList: [{ id: 'message-a', mailboxIds: { inbox: true }, keywords: {} }, { id: 'message-a', mailboxIds: { inbox: true }, keywords: {} }] },
			{ readAccount: '72' },
			{ emailList: [{ id: 'message-b', mailboxIds: { inbox: true }, keywords: {} }] },
			{ mailboxList: [{ id: 'inbox', role: 'inbox' }, { id: 'inbox', role: 'inbox' }] },
			{ mailboxList: [{ id: 'inbox', role: 'inbox' }, null] },
			{ mailboxList: [{ id: '', role: 'inbox' }] },
			{ mailboxList: [{ id: 'inbox', role: 'inbox' }, { id: 'archive', role: 5 }] },
		]) {
			const { fetchPort, outcome } = await archiveFixture(options);
			expect(outcome).toMatchObject({ kind: 'failed', fallback: 'opened' });
			expect(fetchPort).toHaveBeenCalledTimes(2);
		}
	});

	it('binds discovery to a personal writable mail account and exact primary id', async () => {
		for (const options of [
			{ session: { accounts: { '71': { ...mailboxAccount, isPersonal: false } } } },
			{ session: { accounts: { '71': { ...mailboxAccount, isReadOnly: true } } } },
			{ session: { accounts: { '71': { ...mailboxAccount, accountCapabilities: {} } } } },
			{ session: { accounts: { '72': mailboxAccount } } },
			{ session: { accounts: [] } },
			{ session: { primaryAccounts: {} } },
			{ session: { primaryAccounts: { 'urn:ietf:params:jmap:mail': '' } } },
			{ session: { primaryAccounts: { 'urn:ietf:params:jmap:mail': '72' } } },
		]) {
			const { fetchPort, outcome } = await archiveFixture(options);
			expect(outcome).toMatchObject({ kind: 'failed', fallback: 'opened' });
			expect(fetchPort).toHaveBeenCalledTimes(1);
		}
	});

	it('rejects missing, malformed, cross-origin, or wrong-path JMAP endpoints', async () => {
		for (const apiUrl of [undefined, '', '   ', 'not a url', 'https://other.example.test/jmap', `${origin}/not-jmap`, `${origin}/jmap/other`]) {
			const { fetchPort, outcome } = await archiveFixture({ session: { apiUrl } });
			expect(outcome).toMatchObject({ kind: 'failed', fallback: 'opened' });
			expect(fetchPort).toHaveBeenCalledTimes(1);
		}
	});

	it('does not confirm a receipt for a different account', async () => {
		const result = await archiveFixture({ writeAccount: '72' });
		expect(result.outcome).toMatchObject({ kind: 'failed', fallback: 'opened' });
		expect(result.fetchPort).toHaveBeenCalledTimes(3);
	});

	it('rejects redirected discovery, state, and archive replies', async () => {
		for (let redirectedCall = 0; redirectedCall < 3; redirectedCall++) {
			const base = makeFetch();
			let call = 0;
			const fetchPort = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const response = await base(input, init);
				if (call++ === redirectedCall) Object.defineProperty(response, 'redirected', { value: true });
				return response;
			});
			const outcome = await runNotificationCommand({ kind: 'archive', messageId: 'message-a', targetUrl: '/inbox?t=message-a' }, fetchPort, clientsPort([]), origin);
			expect(outcome).toMatchObject({ kind: 'failed', fallback: 'opened' });
			expect(fetchPort).toHaveBeenCalledTimes(redirectedCall + 1);
		}
	});

	it.each([
		[0, 'session-request-failed'],
		[1, 'mail-state-request-failed'],
		[2, 'archive-request-failed'],
	] as const)('opens one fallback and stops on interrupted request %i', async (failingCall, reason) => {
		const base = makeFetch();
		let call = 0;
		const fetchPort = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			if (call++ === failingCall) throw new TypeError('network interrupted');
			return base(input, init);
		});
		const windows = clientsPort([]);
		const command = { kind: 'archive', messageId: 'message-a', targetUrl: '/inbox?t=message-a' } as const;
		const outcome = await runNotificationCommand(command, fetchPort, windows, origin);
		expect(outcome).toEqual({ kind: 'failed', reason, fallback: 'opened' });
		expect(fetchPort).toHaveBeenCalledTimes(failingCall + 1);
		expect(fetchPort.mock.calls[0]).toEqual([
			origin + '/.well-known/jmap', { method: 'GET', cache: 'no-store', redirect: 'error' },
		]);
		expect(windows.openWindow).toHaveBeenCalledTimes(1);
	});

	it('opens the message fallback once without a write when the message is missing', async () => {
		const { fetchPort, windows, outcome } = await archiveFixture({ emailList: [] });
		expect(outcome).toEqual({ kind: 'failed', reason: 'message-not-found', fallback: 'opened' });
		expect(fetchPort).toHaveBeenCalledTimes(2);
		expect(JSON.parse(String(fetchPort.mock.calls[1]?.[1]?.body)).methodCalls.map((c: string[]) => c[0]))
			.toEqual(['Email/get', 'Mailbox/get']);
		expect(windows.openWindow).toHaveBeenCalledTimes(1);
	});
});

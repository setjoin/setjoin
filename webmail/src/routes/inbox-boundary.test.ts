import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { setLocale } from '$lib/i18n';
import { RESTRICTED_FRAME_CSP } from '$lib/sanitize';

const readingCrashState = vi.hoisted(() => ({
	crashEmailId: null as string | null,
}));

vi.mock('$lib/jmap/websocket', () => ({
	connect: vi.fn(),
	disconnect: vi.fn(),
	subscribe: vi.fn(() => () => {}),
	subscribeEvent: vi.fn(() => () => {}),
}));

vi.mock('$lib/logger', () => ({
	logger: { log: vi.fn(), error: vi.fn() },
}));

vi.mock('$lib/offline/network', () => ({
	isOnline: () => true,
	onNetworkChange: vi.fn(),
}));

vi.mock('$lib/components/mail/ReadingPane.svelte', () => ({
	default: (_anchor: unknown, props: { email?: { id: string; subject?: string } }) => {
		const id = props?.email?.id ?? '';
		if (readingCrashState.crashEmailId === id) {
			throw new Error(`ReadingPane crash for ${id}`);
		}
		const el = document.createElement('div');
		el.setAttribute('data-testid', `mock-reading-${id}`);
		el.textContent = props?.email?.subject ?? id;
		if (_anchor && (_anchor as Node).parentNode) {
			(_anchor as Node).parentNode!.insertBefore(el, _anchor as Node);
		}
		return {};
	},
}));

import InboxPage from './inbox/+page.svelte';

const EMAILS = [
	{
		id: 'e1',
		threadId: 't1',
		subject: 'Malformed Message',
		from: [{ email: 'sender@test.com', name: 'Sender' }],
		to: [{ email: 'alice@test.local', name: 'Alice' }],
		receivedAt: '2026-01-01T09:00:00Z',
		mailboxIds: { mb1: true },
		keywords: {},
		preview: 'First preview',
	},
	{
		id: 'e2',
		threadId: 't2',
		subject: 'Healthy Message',
		from: [{ email: 'other@test.com', name: 'Other' }],
		to: [{ email: 'alice@test.local', name: 'Alice' }],
		receivedAt: '2026-01-01T10:00:00Z',
		mailboxIds: { mb1: true },
		keywords: {},
		preview: 'Second preview',
	},
];

function stubInboxFetch() {
	const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input.toString();
		const reqBody = init?.body ? JSON.parse(init.body as string) : {};
		const methodCalls: any[] = reqBody.methodCalls || [];

		if (url.includes('/.well-known/jmap')) {
			return {
				ok: true,
				status: 200,
				json: async () => ({
					apiUrl: '/jmap',
					downloadUrl: '/blobs',
					uploadUrl: '/blobs',
					eventSourceUrl: '',
					state: 's1',
					accounts: { a1: { name: 'alice@test.local', isPersonal: true, accountCapabilities: {} } },
					primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
					username: 'alice@test.local',
					capabilities: { 'urn:ietf:params:jmap:core': {} },
				}),
				text: async () => '',
			};
		}

		if (url.includes('/jmap') && !url.includes('/jmap/ws')) {
			const responses: any[] = [];
			for (const mc of methodCalls) {
				const [name, _args, callId] = mc;
				if (name === 'Mailbox/get') {
					responses.push([
						name,
						{
							accountId: _args.accountId,
							list: [{ id: 'mb1', name: 'Inbox', role: 'inbox', totalEmails: 2, unreadEmails: 1 }],
							state: 's1',
						},
						callId,
					]);
				} else if (name === 'Mailbox/query') {
					responses.push([name, { accountId: _args.accountId, ids: ['mb1'], position: 0, total: 1, state: 's1' }, callId]);
				} else if (name === 'Email/query') {
					responses.push([name, { ids: ['e1', 'e2'], total: 2, position: 2 }, callId]);
				} else if (name === 'Email/get') {
					responses.push([name, { list: EMAILS, state: 's1' }, callId]);
				} else {
					responses.push([name, {}, callId]);
				}
			}
			return {
				ok: true,
				status: 200,
				json: async () => ({ methodResponses: responses }),
				text: async () => '',
			};
		}

		return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
	});
	vi.stubGlobal('fetch', mockFetch);
}

beforeEach(() => {
	setLocale('en');
	resetStores();
	readingCrashState.crashEmailId = null;
	stubInboxFetch();
});

afterEach(() => {
	setLocale('en');
	readingCrashState.crashEmailId = null;
	vi.unstubAllGlobals();
});

describe('inbox/+page.svelte ReadingPane <svelte:boundary>', () => {
	it('contains ReadingPane render crash, keeps list intact, and recovers on Retry or email switch', async () => {
		readingCrashState.crashEmailId = 'e1';
		await renderAsUser(InboxPage);

		await waitFor(() => {
			expect(screen.getByText('Healthy Message')).toBeInTheDocument();
		});

		// Select the crashing email e1
		await fireEvent.click(screen.getByText('Malformed Message'));
		await waitFor(() => {
			expect(screen.getByText('Unable to display this message')).toBeInTheDocument();
		});

		// Message list stays intact
		expect(document.querySelector('.sj-inbox__list')).not.toBeNull();
		expect(screen.getByText('Healthy Message')).toBeInTheDocument();

		// Switching to healthy email e2 renders without needing manual reset
		await fireEvent.click(screen.getByText('Healthy Message'));
		await waitFor(() => {
			expect(screen.getByTestId('mock-reading-e2')).toBeInTheDocument();
		});

		// Switching back to e1 crashes again, then Retry recovers once fixed
		await fireEvent.click(screen.getByText('Malformed Message'));
		await waitFor(() => {
			expect(screen.getByText('Unable to display this message')).toBeInTheDocument();
		});
		readingCrashState.crashEmailId = null;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => {
			expect(screen.getByTestId('mock-reading-e1')).toBeInTheDocument();
		});
	});

	it('preserves layered HTML containment (DOMPurify + iframe sandbox="" + srcdoc) in MessageCard', () => {
		const src = readFileSync(
			join(process.cwd(), 'src/lib/components/mail/MessageCard.svelte'),
			'utf-8'
		);
		expect(src).toContain('renderEmailBodyHTML(email, { allowRemoteImages: allowRemote, loadEverything }, out)');
		expect(src).toMatch(/<iframe\b[^>]*\bsandbox=""\s+srcdoc=\{allowRemote \? displayHTML : RESTRICTED_FRAME_CSP \+ displayHTML\}/);
		expect(src).not.toMatch(/sandbox\s*=\s*["'][^"']*allow-same-origin/);
	});

	it('restricts frame resources before the message body starts', () => {
		const doc = new DOMParser().parseFromString(RESTRICTED_FRAME_CSP + '<p>Message</p>', 'text/html');
		const policy = doc.head.querySelector<HTMLMetaElement>('meta[http-equiv="Content-Security-Policy"]');
		expect(policy?.content.split('; ')).toEqual(expect.arrayContaining([
			"default-src 'none'",
			"img-src 'self' data: blob:",
		]));
		expect(doc.body.textContent).toBe('Message');
	});
});

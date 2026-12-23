import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/svelte/svelte5';
import Page from './+page.svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { sessionResolved } from '$lib/stores/session';

const latestNone = { projection: 'latest', status: 'none' } as const;
const projectionPath = '/auth/me/migration?projection=latest';
const testPath = '/auth/me/migration/test-imap';
const inertCredential = 'x'.repeat(8);
const memberEmail = 'member@example.test';
const alternateEmail = 'other@example.test';

function httpJson(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

let testReply: () => Promise<Response> = async () => httpJson({ success: true });

const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
	const url = String(input);
	if (url === projectionPath) return httpJson(latestNone);
	if (url === testPath && init?.method === 'POST') return testReply();
	throw new Error('Unexpected migration request');
});

function testCalls() {
	return fetchMock.mock.calls.filter(([input]) => String(input) === testPath);
}

async function mountMember() {
	sessionResolved.set(true);
	await renderAsUser(Page, {}, { isAdmin: false, userId: 71, accountType: 'member' });
	expect(await screen.findByLabelText('IMAP server')).toBeVisible();
	expect(fetchMock.mock.calls[0]?.[1]?.method ?? 'GET').toBe('GET');
	expect(String(fetchMock.mock.calls[0]?.[0])).toBe(projectionPath);
	expect(fetchMock.mock.calls.filter(([input]) => String(input) === projectionPath)).toHaveLength(1);
}

async function fillValidImap(customPort?: string) {
	await fireEvent.input(screen.getByLabelText('IMAP server'), { target: { value: 'imap.example.test' } });
	if (customPort !== undefined) {
		await fireEvent.change(screen.getByLabelText('Port'), { target: { value: 'other' } });
		await fireEvent.input(await screen.findByLabelText('Custom port'), { target: { value: customPort } });
	}
	await fireEvent.input(screen.getByLabelText('Username / Email'), { target: { value: memberEmail } });
	await fireEvent.input(screen.getByLabelText('Password'), { target: { value: inertCredential } });
}

async function expectTestSuccess() {
	await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
	expect(await screen.findByText('Connection successful')).toBeVisible();
	expect(screen.getByRole('button', { name: 'Next: Upload data' })).toBeEnabled();
}

function expectInvalidated() {
	expect(screen.queryByText('Connection successful')).not.toBeInTheDocument();
	expect(screen.getByRole('button', { name: 'Next: Upload data' })).toBeDisabled();
}

type InvalidationCase = {
	name: string;
	customPort?: string;
	change: () => Promise<void>;
	revert: () => Promise<void>;
};

const input = (label: string, value: string) => async () => {
	await fireEvent.input(screen.getByLabelText(label), { target: { value } });
};

const select = (label: string, value: string) => async () => {
	await fireEvent.change(screen.getByLabelText(label), { target: { value } });
};

const click = (name: string) => async () => {
	await fireEvent.click(screen.getByRole('button', { name }));
};

const invalidationCases: InvalidationCase[] = [
	{ name: 'port', change: select('Port', '143'), revert: select('Port', '993') },
	{ name: 'TLS mode', change: select('Security', 'starttls'), revert: select('Security', 'tls') },
	{ name: 'username', change: input('Username / Email', alternateEmail), revert: input('Username / Email', memberEmail) },
	{ name: 'custom port', customPort: '1993', change: input('Custom port', '1994'), revert: input('Custom port', '1993') },
	{ name: 'credentials', change: input('Password', 'x'.repeat(9)), revert: input('Password', inertCredential) },
	{
		name: 'source and back',
		change: click('Exchange EWS'),
		revert: async () => {
			await click('IMAP')();
			await screen.findByLabelText('IMAP server');
		},
	},
];

describe('migration IMAP connection test invalidation', () => {
	beforeEach(() => {
		resetStores();
		fetchMock.mockClear();
		testReply = async () => httpJson({ success: true });
		vi.stubGlobal('fetch', fetchMock);
	});

	afterEach(() => {
		resetStores();
		sessionResolved.set(false);
		vi.unstubAllGlobals();
	});

	it.each(invalidationCases)('invalidates a successful test after changing $name and back', async ({ customPort, change, revert }) => {
		await mountMember();
		await fillValidImap(customPort);
		await expectTestSuccess();
		await change();
		expectInvalidated();
		await revert();
		expectInvalidated();
	});

	it('rejects invalid custom ports without testing and offers no plaintext mode', async () => {
		await mountMember();
		const security = screen.getByLabelText('Security');
		const securityOptions = Array.from(security.querySelectorAll('option'), (option) => option.value).sort();
		expect(securityOptions).toEqual(['starttls', 'tls']);
		await fillValidImap('1993');
		for (const value of ['', '0', '65536', '-1', '1.5', '1e3', ' 993', '0993', 'not-a-port']) {
			await fireEvent.input(screen.getByLabelText('Custom port'), { target: { value } });
			await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		}
		expect(testCalls()).toHaveLength(0);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});
});

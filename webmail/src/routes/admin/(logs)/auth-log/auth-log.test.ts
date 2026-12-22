import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import * as client from '$lib/admin/client';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

interface LogEntry {
	id: number;
	userId?: number | null;
	email: string;
	event: string;
	provider: string;
	ipAddress: string;
	occurredAt: string;
}

function response(body: unknown): Response {
	return { ok: true, status: 200, json: async () => body } as Response;
}

const entries: LogEntry[] = [
	{
		id: 1,
		userId: 11,
		email: 'first@example.test',
		event: 'login_success',
		provider: 'password',
		ipAddress: '203.0.113.4',
		occurredAt: '2026-01-02T03:04:05Z',
	},
	{
		id: 2,
		userId: null,
		email: 'second@example.test',
		event: 'mfa_failure',
		provider: 'totp',
		ipAddress: '203.0.113.5',
		occurredAt: '2026-02-03T04:05:06Z',
	},
	{
		id: 3,
		userId: null,
		email: 'third@example.test',
		event: 'vendor_unknown_event',
		provider: 'sso',
		ipAddress: '203.0.113.6',
		occurredAt: '2026-03-04T05:06:07Z',
	},
];

function setAdminSession(consoles: string[], permissions: string[]): void {
	jmapSession.set({
		accounts: {},
		primaryAccounts: {},
		capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } },
		},
	} as never);
}

async function renderPage(consoles: string[] = ['logs'], permissions: string[] = ['audit.read']) {
	setAdminSession(consoles, permissions);
	const rendered = await renderAsUser(Page, {}, { isAdmin: true });
	setAdminSession(consoles, permissions);
	await tick();
	return rendered;
}

function lastCalledUrl(): string {
	const calls = vi.mocked(client.adminFetch).mock.calls;
	return String(calls[calls.length - 1][0]);
}

describe('/admin/auth-log', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		vi.spyOn(client, 'adminFetch').mockResolvedValue(response(entries));
	});

	afterEach(() => {
		vi.restoreAllMocks();
		setLocale('en');
		resetStores();
	});

	it('loads entries and renders mapped table rows', async () => {
		await renderPage();

		expect(await screen.findByText('first@example.test')).toBeInTheDocument();
		expect(screen.getByText('second@example.test')).toBeInTheDocument();
		expect(screen.getByText('third@example.test')).toBeInTheDocument();
		const table = screen.getByRole('table');
		expect(table).toHaveTextContent('Login success');
		expect(table).toHaveTextContent('MFA failure');
		expect(table).toHaveTextContent('vendor_unknown_event');
		expect(table).toHaveTextContent(/TOTP/i);
		expect(table).toHaveTextContent('203.0.113.6');
		expect(screen.getAllByText(/2026/).length).toBe(3);
		expect(screen.getByText(/no since bound/i)).toBeInTheDocument();
		expect(client.adminFetch).toHaveBeenCalledTimes(1);
		expect(lastCalledUrl()).toBe('/admin/auth-log?limit=200');
	});

	it('applies email, event and provider filters when searching', async () => {
		await renderPage();
		await screen.findByText('first@example.test');
		const filteredEntry: LogEntry = { ...entries[1], id: 4, email: 'filtered@example.test' };
		vi.mocked(client.adminFetch).mockResolvedValueOnce(response([filteredEntry]));

		await fireEvent.change(screen.getByLabelText(/provider/i), { target: { value: 'totp' } });
		await fireEvent.change(screen.getByLabelText(/event/i), { target: { value: 'mfa_failure' } });
		await fireEvent.input(screen.getByLabelText(/email/i), {
			target: { value: 'filtered@example.test' },
		});
		await fireEvent.click(screen.getByRole('button', { name: /search/i }));

		await waitFor(() => expect(client.adminFetch).toHaveBeenCalledTimes(2));
		const params = new URLSearchParams(lastCalledUrl().split('?')[1]);
		expect(params.get('email')).toBe('filtered@example.test');
		expect(params.get('event')).toBe('mfa_failure');
		expect(params.get('provider')).toBe('totp');
		expect(params.get('limit')).toBe('200');
		expect(await screen.findByText('filtered@example.test')).toBeInTheDocument();
		expect(screen.queryByText('first@example.test')).toBeNull();
	});

	it('shows the error state and recovers via Retry', async () => {
		vi.mocked(client.adminFetch).mockRejectedValueOnce(new Error('auth log offline'));
		await renderPage();

		expect(await screen.findByText('auth log offline')).toBeInTheDocument();
		expect(screen.queryByText('first@example.test')).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		expect(await screen.findByText('first@example.test')).toBeInTheDocument();
		expect(client.adminFetch).toHaveBeenCalledTimes(2);
	});

	it('renders the empty state when no entries exist', async () => {
		vi.mocked(client.adminFetch).mockResolvedValue(response([]));
		await renderPage();

		expect(await screen.findByText('No auth log entries found.')).toBeInTheDocument();
		expect(screen.queryByRole('table')).not.toBeInTheDocument();
	});

	it('shows the loading state while the request is in flight', async () => {
		let resolveList!: (value: Response) => void;
		vi.mocked(client.adminFetch).mockImplementationOnce(
			() =>
				new Promise((resolve) => {
					resolveList = resolve;
				}),
		);
		const { container } = await renderPage();

		await waitFor(() => expect(container.querySelector('.sj-skeleton')).toBeTruthy());
		expect(screen.getByRole('status')).toBeInTheDocument();
		expect(screen.getByText('Loading authentication events…')).toBeInTheDocument();

		resolveList(response(entries));
		expect(await screen.findByText('first@example.test')).toBeInTheDocument();
	});
});

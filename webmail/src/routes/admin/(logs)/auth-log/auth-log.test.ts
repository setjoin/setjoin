import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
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
		event: 'login',
		provider: 'bcrypt',
		ipAddress: '203.0.113.4',
		occurredAt: '2026-01-02T03:04:05Z',
	},
	{
		id: 2,
		userId: null,
		email: 'second@example.test',
		event: 'login_failed',
		provider: 'webauthn',
		ipAddress: '203.0.113.5',
		occurredAt: '2026-02-03T04:05:06Z',
	},
	{
		id: 3,
		userId: null,
		email: 'third@example.test',
		event: 'login_failed',
		provider: 'threat',
		ipAddress: '203.0.113.6',
		occurredAt: '2026-03-04T05:06:07Z',
	},
];

// Independent oracle: the real auth_event_log CHECK constraints, not the UI's copy.
function authEventLogCheckValues(constraint: 'event' | 'provider'): string[] {
	const baseline = readFileSync(
		resolve(process.cwd(), '../sql/dbschema/V001__baseline.sql'),
		'utf8',
	);
	const matched = baseline.match(
		new RegExp(`CONSTRAINT auth_event_log_${constraint}_check CHECK \\(\\(${constraint} = ANY \\(ARRAY\\[(.*?)\\]\\)\\)\\)`),
	);
	if (!matched) throw new Error(`auth_event_log_${constraint}_check not found`);
	return Array.from(matched[1].matchAll(/'([^']+)'::text/g), (match) => match[1]).sort();
}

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
		expect(table).toHaveTextContent('Bcrypt');
		expect(table).toHaveTextContent('WebAuthn');
		expect(table).toHaveTextContent('Threat protection');
		expect(table).toHaveTextContent('Login');
		expect(table).toHaveTextContent('Login failed');
		expect(table).not.toHaveTextContent('mfa_failure');
		expect(table).toHaveTextContent('203.0.113.6');
		expect(screen.getAllByText(/2026/).length).toBe(3);
		expect(screen.getByText(/no since bound/i)).toBeInTheDocument();
		expect(client.adminFetch).toHaveBeenCalledTimes(1);
		expect(lastCalledUrl()).toBe('/admin/auth-log?limit=200');
	});

	it('applies email, event and provider filters when searching', async () => {
		await renderPage();
		await screen.findByText('first@example.test');
		const filteredEntry: LogEntry = {
			...entries[1],
			id: 4,
			email: 'filtered@example.test',
			provider: 'rate_limit',
		};
		vi.mocked(client.adminFetch).mockResolvedValueOnce(response([filteredEntry]));

		await fireEvent.change(screen.getByLabelText(/^provider$/i), { target: { value: 'rate_limit' } });
		await fireEvent.change(screen.getByLabelText(/^event$/i), { target: { value: 'login_failed' } });
		await fireEvent.input(screen.getByLabelText(/email/i), {
			target: { value: 'filtered@example.test' },
		});
		await fireEvent.click(screen.getByRole('button', { name: /search/i }));

		await waitFor(() => expect(client.adminFetch).toHaveBeenCalledTimes(2));
		const params = new URLSearchParams(lastCalledUrl().split('?')[1]);
		expect(params.get('email')).toBe('filtered@example.test');
		expect(params.get('event')).toBe('login_failed');
		expect(params.get('provider')).toBe('rate_limit');
		expect(params.get('limit')).toBe('200');
		expect(await screen.findByText('filtered@example.test')).toBeInTheDocument();
		expect(screen.queryByText('first@example.test')).toBeNull();
	});

	it('offers exactly the real auth_event_log event and provider values with localized labels', async () => {
		await renderPage();
		await screen.findByText('first@example.test');
		const providerSelect = screen.getByLabelText(/^provider$/i) as HTMLSelectElement;
		const eventSelect = screen.getByLabelText(/^event$/i) as HTMLSelectElement;

		const optionValues = (select: HTMLSelectElement) =>
			Array.from(select.options, (option) => option.value).filter((value) => value !== 'all').sort();
		const optionLabels = (select: HTMLSelectElement) =>
			Array.from(select.options, (option) => option.textContent?.trim() ?? '');

		expect(optionValues(providerSelect)).toEqual(authEventLogCheckValues('provider'));
		expect(optionValues(eventSelect)).toEqual(authEventLogCheckValues('event'));
		for (const option of Array.from(providerSelect.options).filter((item) => item.value !== 'all')) {
			expect(option.textContent?.trim()).not.toBe(option.value);
			expect(option.textContent?.trim()).not.toBe('');
		}
		for (const option of Array.from(eventSelect.options).filter((item) => item.value !== 'all')) {
			expect(option.textContent?.trim()).not.toBe(option.value);
		}
		const englishLabels = optionLabels(providerSelect);
		setLocale('zh');
		await tick();
		const chineseLabels = optionLabels(providerSelect);
		expect(chineseLabels).not.toEqual(englishLabels);
		expect(chineseLabels.every((label) => label !== 'threat' && label !== 'rate_limit' && label !== 'conditional_access')).toBe(true);
		expect(screen.getByRole('option', { name: '威胁防护' })).toBeInTheDocument();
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

	it('reformats auth event time when the active locale changes', async () => {
		await renderPage();
		await screen.findByText('first@example.test');
		const table = screen.getByRole('table');
		expect(table).toHaveTextContent(/Jan/);
		setLocale('zh');
		await tick();
		expect(table).not.toHaveTextContent(/Jan/);
		expect(table).toHaveTextContent(/2026年/);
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

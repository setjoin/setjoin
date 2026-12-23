import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { authGeneration } from '$lib/stores/auth';
import { setLocale } from '$lib/i18n';

const api = vi.hoisted(() => ({ fetch: vi.fn(), download: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: api.download }));

import Page from './+page.svelte';
import StandaloneAuthLogPage from '../../(logs)/auth-log/+page.svelte';

const SYSTEM_UNSUPPORTED = /(?:unavailable|unsupported|not\s+(?:available|supported|registered|enabled|configured|provided)|(?:isn't|aren't)\s+(?:available|supported)|disabled|does\s+not\s+(?:expose|provide|support|offer)|cannot\s+(?:be\s+)?(?:loaded|viewed|shown))/i;

const KNOWN_ENTRY = {
	id: 1,
	userId: 42,
	email: 'known@example.test',
	event: 'login_failed',
	provider: 'threat',
	ipAddress: '203.0.113.4',
	occurredAt: '2026-01-02T03:04:05Z',
};

function response(data: unknown, ok = true, status = ok ? 200 : 500) {
	return { ok, status, json: vi.fn().mockResolvedValue(data) } as unknown as Response;
}

function calledUrls(): string[] {
	return api.fetch.mock.calls.map((call) => String(call[0]));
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

async function renderWithCapabilities(consoles: string[], permissions: string[]) {
	setAdminSession(consoles, permissions);
	const rendered = await renderAsUser(Page, {}, { isAdmin: true });
	setAdminSession(consoles, permissions);
	await tick();
	return rendered;
}


describe('Log availability', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		api.fetch.mockImplementation(async (path: string) => {
			if (path.startsWith('/admin/auth-log')) return response([KNOWN_ENTRY]);
			return response([], false, 404);
		});
	});
	afterEach(() => {
		setLocale('en');
		resetStores();
	});

	it('keeps the system log tab inert and the unavailable state distinct from empty', async () => {
		const { container } = await renderWithCapabilities(['system'], ['system.config']);
		expect(api.fetch).not.toHaveBeenCalled();
		expect(api.download).not.toHaveBeenCalled();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button', { name: /export/i })).toBeNull();
		expect(container).toHaveTextContent(SYSTEM_UNSUPPORTED);
		expect(screen.getByRole('tab', { name: /system/i })).toHaveAttribute('aria-selected', 'true');
		setLocale('zh');
		await tick();
		expect(container).toHaveTextContent(/不可用|无法提供|暂不支持/);
		expect(api.fetch).not.toHaveBeenCalled();
	});

	it('checks the read permission before switching to real authentication events', async () => {
		await renderWithCapabilities(['system'], ['system.config']);
		const unauthorised = screen.queryByRole('tab', { name: /auth/i });
		expect(unauthorised === null || unauthorised.hasAttribute('disabled')
			|| unauthorised.getAttribute('aria-disabled') === 'true').toBe(true);
		expect(calledUrls()).toEqual([]);
		setAdminSession(['system', 'logs'], ['audit.read']);
		await tick();
		const authTab = await screen.findByRole('tab', { name: /auth/i });
		expect(authTab).toBeEnabled();
		await fireEvent.click(authTab);
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
		expect(screen.getByText(KNOWN_ENTRY.ipAddress)).toBeVisible();
		expect(calledUrls()).toEqual([expect.stringMatching(/^\/admin\/auth-log(?:\?|$)/)]);
		expect(api.download).not.toHaveBeenCalled();
	});
	async function renderStandaloneAuthLog(consoles: string[], permissions: string[]) {
		setAdminSession(consoles, permissions);
		const rendered = await renderAsUser(StandaloneAuthLogPage, {}, { isAdmin: true });
		setAdminSession(consoles, permissions);
		await tick();
		return rendered;
	}

	function authLogCalls(): string[] {
		return calledUrls().filter((url) => url.startsWith('/admin/auth-log'));
	}

	function lastAuthLogParams(): URLSearchParams {
		const calls = authLogCalls();
		expect(calls.length).toBeGreaterThan(0);
		return new URL(calls[calls.length - 1], 'https://webmail.test').searchParams;
	}

	function deferredResponse(): { promise: Promise<Response>; resolve: (value: Response) => void } {
		let resolve!: (value: Response) => void;
		const promise = new Promise<Response>((res) => { resolve = res; });
		return { promise, resolve };
	}

	async function flushUi(): Promise<void> {
		await Promise.resolve();
		await tick();
		await Promise.resolve();
		await tick();
	}

	async function openAuthenticationTab(): Promise<void> {
		const authTab = await screen.findByRole('tab', { name: /auth/i });
		expect(authTab).toBeEnabled();
		await fireEvent.click(authTab);
		await vi.waitFor(() => {
			expect(authLogCalls().length).toBeGreaterThan(0);
		});
	}

	function delayedAuthRead() {
		const pending = deferredResponse();
		api.fetch.mockImplementation((path: string) => {
			if (path.startsWith('/admin/auth-log')) return pending.promise;
			return Promise.resolve(response([], false, 404));
		});
		return pending;
	}

	function paramsWithoutLimit(params: URLSearchParams): string[] {
		const items: string[] = [];
		params.forEach((value, key) => {
			if (key !== 'limit') items.push(`${key}=${value}`);
		});
		return items.sort();
	}

	it('requires the logs console and audit.read to read the standalone authentication log', async () => {
		await renderStandaloneAuthLog(['logs'], ['system.config']);
		expect(api.fetch).not.toHaveBeenCalled();
		expect(screen.queryByText(KNOWN_ENTRY.email)).toBeNull();
	});

	it('does not read the standalone authentication log without the logs console', async () => {
		await renderStandaloneAuthLog(['system'], ['audit.read']);
		expect(api.fetch).not.toHaveBeenCalled();
		expect(screen.queryByText(KNOWN_ENTRY.email)).toBeNull();
	});

	it('reads the standalone authentication log for a logs console reader with audit.read', async () => {
		await renderStandaloneAuthLog(['logs'], ['audit.read']);
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
		expect(screen.getByText(KNOWN_ENTRY.ipAddress)).toBeVisible();
		expect(calledUrls()).toEqual([expect.stringMatching(/^\/admin\/auth-log(?:\?|$)/)]);
		expect(api.download).not.toHaveBeenCalled();
	});

	it('never calls the unregistered system log endpoint even when system and audit rights exist', async () => {
		const { container } = await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		expect(api.fetch).not.toHaveBeenCalled();
		expect(api.download).not.toHaveBeenCalled();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button', { name: /export/i })).toBeNull();
		expect(container).toHaveTextContent(SYSTEM_UNSUPPORTED);
		await openAuthenticationTab();
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
		expect(calledUrls().every((url) => url.startsWith('/admin/auth-log'))).toBe(true);
		expect(calledUrls().some((url) => url.includes('/admin/system/logs'))).toBe(false);
	});

	it('requires both the logs console and audit.read for the system route authentication tab', async () => {
		await renderWithCapabilities(['system', 'logs'], ['system.config']);
		const withoutRead = screen.queryByRole('tab', { name: /auth/i });
		expect(withoutRead === null || withoutRead.hasAttribute('disabled')
			|| withoutRead.getAttribute('aria-disabled') === 'true').toBe(true);
		expect(api.fetch).not.toHaveBeenCalled();
		setAdminSession(['system'], ['system.config', 'audit.read']);
		await tick();
		const withoutConsole = screen.queryByRole('tab', { name: /auth/i });
		expect(withoutConsole === null || withoutConsole.hasAttribute('disabled')
			|| withoutConsole.getAttribute('aria-disabled') === 'true').toBe(true);
		expect(api.fetch).not.toHaveBeenCalled();
		setAdminSession(['system', 'logs'], ['system.config', 'audit.read']);
		await tick();
		const authTab = await screen.findByRole('tab', { name: /auth/i });
		expect(authTab).toBeEnabled();
	});

	it('renders authentication rows with localized real labels, visible address and zoned time', async () => {
		const secondEntry = {
			id: 2,
			email: 'unfamiliar@example.test',
			event: 'login',
			provider: 'conditional_access',
			ipAddress: '198.51.100.9',
			occurredAt: '2026-02-03T04:05:06Z',
		};
		api.fetch.mockImplementation(async (path: string) => {
			if (path.startsWith('/admin/auth-log')) return response([KNOWN_ENTRY, secondEntry]);
			return response([], false, 404);
		});
		await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		await openAuthenticationTab();
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
		const table = screen.getByRole('table');
		const tableText = table.textContent ?? '';
		expect(tableText).toContain(secondEntry.email);
		expect(tableText).toContain(KNOWN_ENTRY.ipAddress);
		expect(tableText).toContain(secondEntry.ipAddress);
		expect(tableText).toMatch(/login failed/i);
		expect(tableText).toMatch(/threat protection/i);
		expect(tableText).toMatch(/conditional access/i);
		expect(tableText).not.toContain('mfa_failure');
		expect(tableText).toMatch(/2026/);
		expect(tableText).toMatch(/(?:UTC|GMT|[A-Z]{2,5}T|[+-]\d{2}:?\d{2})/);
		expect(screen.queryByRole('button', { name: /export/i })).toBeNull();
		expect(api.download).not.toHaveBeenCalled();
	});

	it('uses exact selected provider and event keys, email substring and the default 200 row limit on authentication reads', async () => {
		await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		await openAuthenticationTab();
		const initial = lastAuthLogParams();
		expect(initial.get('limit')).toBe('200');
		expect(initial.has('offset')).toBe(false);
		expect(initial.has('total')).toBe(false);

		const providerSelect = screen.getByLabelText(/^provider$/i) as HTMLSelectElement;
		const eventSelect = screen.getByLabelText(/^event$/i) as HTMLSelectElement;
		const providerValue = Array.from(providerSelect.options).map((option) => option.value).find((value) => value && value !== 'all');
		const eventValue = Array.from(eventSelect.options).map((option) => option.value).find((value) => value && value !== 'all');
		if (!providerValue || !eventValue) throw new Error('Expected selectable provider and event filters');
		await fireEvent.change(providerSelect, { target: { value: providerValue } });
		await fireEvent.change(eventSelect, { target: { value: eventValue } });
		const emailInput = screen.getByLabelText(/email/i);
		await fireEvent.input(emailInput, { target: { value: 'known@example.test' } });
		const applyButton = screen.queryByRole('button', { name: /(?:search|apply|filter)/i });
		if (applyButton) await fireEvent.click(applyButton);
		await vi.waitFor(() => {
			const latest = lastAuthLogParams();
			expect(latest.get('provider')).toBe(providerValue);
			expect(latest.get('event')).toBe(eventValue);
			expect(latest.get('email')).toBe('known@example.test');
		});
		const latest = lastAuthLogParams();
		expect(latest.get('limit')).toBe('200');
		expect(latest.has('offset')).toBe(false);
		expect(latest.has('total')).toBe(false);
		expect(latest.has('search')).toBe(false);
		expect(latest.has('message')).toBe(false);
	});

	it('announces earlier authentication entries at the requested limit and performs an explicit larger replacement read', async () => {
		const manyEntries = Array.from({ length: 200 }, (_, index) => ({
			id: index + 1,
			email: `bulk-${index}@example.test`,
			event: 'login_failed',
			provider: 'bcrypt',
			ipAddress: '203.0.113.4',
			occurredAt: '2026-01-02T03:04:05Z',
		}));
		const replacement = {
			id: 1001,
			email: 'replacement@example.test',
			event: 'login',
			provider: 'conditional_access',
			ipAddress: '198.51.100.9',
			occurredAt: '2026-01-03T03:04:05Z',
		};
		api.fetch.mockImplementation(async (path: string) => {
			if (path.startsWith('/admin/auth-log')) return response(manyEntries);
			return response([], false, 404);
		});
		const { container } = await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		await openAuthenticationTab();
		expect(await screen.findByText(manyEntries[0].email)).toBeInTheDocument();
		expect(container).toHaveTextContent('200');
		expect(container).toHaveTextContent(/(?:earlier|older|more entries|more results|may exist|limit)/i);
		const before = lastAuthLogParams();
		const reread = screen.getByRole('button', { name: /(?:larger|more|increase|expand|earlier|re-?read|load|fetch|show|read|10[,.]?000)/i });
		api.fetch.mockImplementation(async (path: string) => {
			if (path.startsWith('/admin/auth-log')) return response([replacement]);
			return response([], false, 404);
		});
		await fireEvent.click(reread);
		expect(await screen.findByText(replacement.email)).toBeInTheDocument();
		expect(screen.queryByText(manyEntries[0].email)).toBeNull();
		const after = lastAuthLogParams();
		expect(Number(after.get('limit'))).toBeGreaterThan(200);
		expect(Number(after.get('limit'))).toBeLessThanOrEqual(10000);
		expect(paramsWithoutLimit(after)).toEqual(paramsWithoutLimit(before));
	});

	it('ignores a delayed authentication response after audit.read is denied', async () => {
		const pending = delayedAuthRead();
		await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		await openAuthenticationTab();
		setAdminSession(['system', 'logs'], ['system.config']);
		await tick();
		pending.resolve(response([KNOWN_ENTRY]));
		await flushUi();
		expect(screen.queryByText(KNOWN_ENTRY.email)).toBeNull();
	});

	it('ignores a delayed authentication response after the logs console is revoked', async () => {
		const pending = delayedAuthRead();
		await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		await openAuthenticationTab();
		setAdminSession(['system'], ['system.config', 'audit.read']);
		await tick();
		pending.resolve(response([KNOWN_ENTRY]));
		await flushUi();
		expect(screen.queryByText(KNOWN_ENTRY.email)).toBeNull();
	});

	it('keeps the newest authentication read when an older delayed response resolves last', async () => {
		const older = deferredResponse();
		const newer = deferredResponse();
		let authCallCount = 0;
		api.fetch.mockImplementation((path: string) => {
			if (path.startsWith('/admin/auth-log')) {
				authCallCount += 1;
				return authCallCount === 1 ? older.promise : newer.promise;
			}
			return Promise.resolve(response([], false, 404));
		});
		await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		await openAuthenticationTab();
		const emailInput = screen.getByLabelText(/email/i);
		await fireEvent.input(emailInput, { target: { value: 'newer@example.test' } });
		const applyButton = screen.queryByRole('button', { name: /(?:search|apply|filter)/i });
		if (applyButton) await fireEvent.click(applyButton);
		await vi.waitFor(() => {
			expect(authCallCount).toBeGreaterThanOrEqual(2);
		});
		const newerEntry = { ...KNOWN_ENTRY, id: 3, email: 'newer@example.test' };
		const olderEntry = { ...KNOWN_ENTRY, id: 4, email: 'older@example.test' };
		newer.resolve(response([newerEntry]));
		await flushUi();
		expect(await screen.findByText(newerEntry.email)).toBeInTheDocument();
		older.resolve(response([olderEntry]));
		await flushUi();
		expect(screen.getByText(newerEntry.email)).toBeInTheDocument();
		expect(screen.queryByText(olderEntry.email)).toBeNull();
	});

	it('re-reads with the applied query when authGeneration changes and access remains', async () => {
		const rotatedEntry = { ...KNOWN_ENTRY, id: 11, email: 'rotated@example.test' };
		const refreshedEntry = { ...KNOWN_ENTRY, id: 12, email: 'refreshed@example.test' };
		const pending = deferredResponse();
		const urls: string[] = [];
		let authCallCount = 0;
		api.fetch.mockImplementation((path: string) => {
			if (path.startsWith('/admin/auth-log')) {
				urls.push(path);
				authCallCount += 1;
				if (authCallCount === 1) return Promise.resolve(response([KNOWN_ENTRY]));
				if (authCallCount === 2) return Promise.resolve(response([rotatedEntry]));
				return pending.promise;
			}
			return Promise.resolve(response([], false, 404));
		});
		await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		await openAuthenticationTab();
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();

		await fireEvent.input(screen.getByLabelText(/email/i), { target: { value: 'rotated@example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: /search/i }));
		expect(await screen.findByText(rotatedEntry.email)).toBeInTheDocument();
		const before = new URL(urls[urls.length - 1], 'https://webmail.test').searchParams;
		expect(before.get('email')).toBe('rotated@example.test');

		authGeneration.update((n) => n + 1);
		await vi.waitFor(() => expect(urls.length).toBe(3));
		await flushUi();
		expect(screen.queryByText(/no auth log entries/i)).toBeNull();
		expect(screen.queryByText(rotatedEntry.email)).toBeNull();
		const after = new URL(urls[2], 'https://webmail.test').searchParams;
		expect(paramsWithoutLimit(after)).toEqual(paramsWithoutLimit(before));

		pending.resolve(response([refreshedEntry]));
		await flushUi();
		expect(await screen.findByText(refreshedEntry.email)).toBeInTheDocument();
		expect(screen.queryByText(/no auth log entries/i)).toBeNull();
	});

	it('discards a delayed authentication read that was superseded by an authGeneration reload', async () => {
		const older = deferredResponse();
		const newer = deferredResponse();
		let authCallCount = 0;
		api.fetch.mockImplementation((path: string) => {
			if (path.startsWith('/admin/auth-log')) {
				authCallCount += 1;
				return authCallCount === 1 ? older.promise : newer.promise;
			}
			return Promise.resolve(response([], false, 404));
		});
		await renderWithCapabilities(['system', 'logs'], ['system.config', 'audit.read']);
		await openAuthenticationTab();
		authGeneration.update((n) => n + 1);
		await vi.waitFor(() => expect(authCallCount).toBe(2));

		const newerEntry = { ...KNOWN_ENTRY, id: 31, email: 'newer-after-rotation@example.test' };
		const olderEntry = { ...KNOWN_ENTRY, id: 32, email: 'older-before-rotation@example.test' };
		newer.resolve(response([newerEntry]));
		await flushUi();
		expect(await screen.findByText(newerEntry.email)).toBeInTheDocument();
		older.resolve(response([olderEntry]));
		await flushUi();
		expect(screen.getByText(newerEntry.email)).toBeInTheDocument();
		expect(screen.queryByText(olderEntry.email)).toBeNull();
		expect(authCallCount).toBe(2);
	});
});

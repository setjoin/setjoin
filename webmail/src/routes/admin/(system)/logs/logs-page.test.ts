import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';

const api = vi.hoisted(() => ({ fetch: vi.fn(), download: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: api.download }));

import Page from './+page.svelte';

const KNOWN_ENTRY = {
	id: 1,
	userId: 42,
	email: 'operator@example.test',
	event: 'login_failed',
	provider: 'webauthn',
	ipAddress: '203.0.113.4',
	occurredAt: '2026-01-02T03:04:05Z',
};

function response(data: unknown, ok = true, status = ok ? 200 : 500): Response {
	return { ok, status, json: vi.fn().mockResolvedValue(data) } as unknown as Response;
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

async function renderPage(
	consoles: string[] = ['system', 'logs'],
	permissions: string[] = ['system.config', 'audit.read'],
) {
	setAdminSession(consoles, permissions);
	const rendered = await renderAsUser(Page, {}, { isAdmin: true });
	setAdminSession(consoles, permissions);
	await tick();
	return rendered;
}

describe('admin logs workflows', () => {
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

	it('shows the system tab as unavailable without fetching, exporting, or rendering a table', async () => {
		const { container } = await renderPage();
		expect(api.fetch).not.toHaveBeenCalled();
		expect(api.download).not.toHaveBeenCalled();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button', { name: /export/i })).toBeNull();
		expect(container).toHaveTextContent(/unavailable|unsupported|not available/i);
		expect(screen.getByLabelText(/search messages/i)).toBeDisabled();
	});

	it('switches to authentication logs and applies exact filters through the supported reader', async () => {
		await renderPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /auth/i }));
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
		expect(screen.getByText(KNOWN_ENTRY.ipAddress)).toBeVisible();

		await fireEvent.change(screen.getByLabelText(/^provider$/i), { target: { value: 'threat' } });
		await fireEvent.change(screen.getByLabelText(/^event$/i), { target: { value: 'login_failed' } });
		await fireEvent.input(screen.getByLabelText(/email/i), {
			target: { value: 'filtered@example.test' },
		});
		await fireEvent.click(screen.getByRole('button', { name: /search/i }));

		let lastUrl = '';
		await waitFor(() => {
			const calls = vi.mocked(api.fetch).mock.calls;
			expect(calls.length).toBeGreaterThanOrEqual(2);
			lastUrl = String(calls[calls.length - 1][0]);
			expect(lastUrl).toContain('provider=threat');
		});
		const params = new URLSearchParams(lastUrl.split('?')[1]);
		expect(params.get('provider')).toBe('threat');
		expect(params.get('event')).toBe('login_failed');
		expect(params.get('email')).toBe('filtered@example.test');
		expect(params.get('limit')).toBe('200');
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
		expect(api.download).not.toHaveBeenCalled();
	});

	it('keeps authentication draft filters, applied filters and results across System/Auth tab switches', async () => {
		await renderPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /auth/i }));
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();

		await fireEvent.change(screen.getByLabelText(/^provider$/i), { target: { value: 'threat' } });
		await fireEvent.change(screen.getByLabelText(/^event$/i), { target: { value: 'login_failed' } });
		await fireEvent.change(screen.getByLabelText(/time scope/i), { target: { value: '24h' } });
		await fireEvent.input(screen.getByLabelText(/email/i), {
			target: { value: 'switch@example.test' },
		});
		await fireEvent.click(screen.getByRole('button', { name: /search/i }));
		await waitFor(() => {
			const calls = vi.mocked(api.fetch).mock.calls;
			expect(calls.length).toBeGreaterThanOrEqual(2);
			const params = new URLSearchParams(String(calls[calls.length - 1][0]).split('?')[1]);
			expect(params.get('provider')).toBe('threat');
			expect(params.get('event')).toBe('login_failed');
			expect(params.get('email')).toBe('switch@example.test');
			expect(params.get('since')).toBe('24h');
		});
		const callsBeforeSwitch = vi.mocked(api.fetch).mock.calls.length;

		await fireEvent.click(screen.getByRole('tab', { name: /system/i }));
		await tick();
		expect(screen.getByLabelText(/search messages/i)).toBeDisabled();
		expect(vi.mocked(api.fetch).mock.calls.length).toBe(callsBeforeSwitch);

		await fireEvent.click(screen.getByRole('tab', { name: /auth/i }));
		await tick();
		expect(screen.getByLabelText(/^provider$/i)).toHaveValue('threat');
		expect(screen.getByLabelText(/^event$/i)).toHaveValue('login_failed');
		expect(screen.getByLabelText(/time scope/i)).toHaveValue('24h');
		expect(screen.getByLabelText(/email/i)).toHaveValue('switch@example.test');
		expect(screen.getByText(KNOWN_ENTRY.email)).toBeVisible();
		expect(vi.mocked(api.fetch).mock.calls.length).toBe(callsBeforeSwitch);

		await fireEvent.click(screen.getByRole('button', { name: /search/i }));
		await waitFor(() => expect(vi.mocked(api.fetch).mock.calls.length).toBe(callsBeforeSwitch + 1));
		const lastUrl = String(vi.mocked(api.fetch).mock.calls[callsBeforeSwitch][0]);
		const params = new URLSearchParams(lastUrl.split('?')[1]);
		expect(params.get('provider')).toBe('threat');
		expect(params.get('event')).toBe('login_failed');
		expect(params.get('email')).toBe('switch@example.test');
		expect(params.get('since')).toBe('24h');
	});

	it('pauses authentication auto-refresh while the System tab is active and resumes it on return', async () => {
		await renderPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /auth/i }));
		await screen.findByText(KNOWN_ENTRY.email);
		const timer = vi.spyOn(globalThis, 'setInterval').mockReturnValue(41 as never);
		const clear = vi.spyOn(globalThis, 'clearInterval').mockImplementation(() => {});
		try {
			await fireEvent.click(screen.getByRole('checkbox', { name: /auto-refresh/i }));
			expect(timer).toHaveBeenCalledWith(expect.any(Function), 5000);

			await fireEvent.click(screen.getByRole('tab', { name: /system/i }));
			await tick();
			expect(clear).toHaveBeenCalledWith(41);

			await fireEvent.click(screen.getByRole('tab', { name: /auth/i }));
			await tick();
			expect(timer).toHaveBeenCalledTimes(2);
		} finally {
			timer.mockRestore();
			clear.mockRestore();
		}
	});

	it('renders a loading announcement while authentication logs load', async () => {
		let resolveRead!: (value: Response) => void;
		const pending = new Promise<Response>((resolve) => {
			resolveRead = resolve;
		});
		api.fetch.mockImplementationOnce(() => pending);

		const { container } = await renderPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /auth/i }));
		await waitFor(() => expect(container.querySelector('.sj-skeleton')).not.toBeNull());
		expect(screen.getByRole('status')).toBeInTheDocument();
		expect(screen.getByText('Loading authentication events…')).toBeInTheDocument();

		resolveRead(response([KNOWN_ENTRY]));
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
	});

	it('shows authentication log failures and recovers via Retry', async () => {
		api.fetch.mockRejectedValueOnce(new Error('auth log offline'));
		await renderPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /auth/i }));

		expect(await screen.findByRole('alert')).toHaveTextContent('auth log offline');
		expect(screen.queryByText(KNOWN_ENTRY.email)).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
		expect(api.fetch).toHaveBeenCalledTimes(2);
	});

	it('renders unavailable auth service states on 404 and 503 with Retry (EN & ZH)', async () => {
		api.fetch.mockRejectedValueOnce(Object.assign(new Error('Request failed (404)'), { status: 404 }));
		const first = await renderPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /auth|认证/i }));
		expect(await screen.findByText('Feature disabled')).toBeInTheDocument();
		expect(screen.getByRole('link', { name: 'Open Feature Registry' })).toHaveAttribute('href', '/admin/features');
		expect(screen.queryByText(/Request failed \(404\)/)).not.toBeInTheDocument();
		first.unmount();

		setLocale('zh');
		api.fetch.mockRejectedValueOnce(
			Object.assign(new Error('Request failed (503)'), { status: 503, requestId: 'req-logs-503' }),
		);
		await renderPage();
		await fireEvent.click(await screen.findByRole('tab', { name: /auth|认证/i }));
		expect(await screen.findByText('服务暂时不可用')).toBeInTheDocument();
		expect(screen.getByText('req-logs-503')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: '重试' }));
		expect(await screen.findByText(KNOWN_ENTRY.email)).toBeInTheDocument();
	});
});

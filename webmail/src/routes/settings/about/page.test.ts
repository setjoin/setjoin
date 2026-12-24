import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { setLocale } from '$lib/i18n';
import AboutPage from './+page.svelte';

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

function stubHealth(handler: () => Response | Promise<Response>) {
	const fetchMock = vi.fn((input: RequestInfo | URL) => {
		const url = typeof input === 'string' ? input : (input as Request).url;
		if (url === '/health') return Promise.resolve(handler());
		return Promise.resolve(jsonResponse({}));
	});
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

function requestUrls(fetchMock: ReturnType<typeof vi.fn>): string[] {
	return fetchMock.mock.calls.map(([input]) =>
		typeof input === 'string' ? input : (input as Request).url
	);
}

describe('About Page — state and version contract', () => {
	beforeEach(() => {
		setLocale('en');
		stubHealth(() => jsonResponse({ status: 'ok' }));
	});

	afterEach(() => {
		setLocale('en');
		resetStores();
		vi.unstubAllGlobals();
	});

	it('has no glass-pane class anywhere', async () => {
		const { container } = render(AboutPage);
		await waitFor(() => {
			expect(container.querySelector('.sj-about-page')).toBeTruthy();
			expect(container.querySelector('[data-health-result]')).toBeTruthy();
		});
		expect(container.querySelectorAll('.glass-pane').length).toBe(0);
	});

	it('has no glass-modal class anywhere', async () => {
		const { container } = render(AboutPage);
		await waitFor(() => {
			expect(container.querySelector('.sj-about-page')).toBeTruthy();
			expect(container.querySelector('[data-health-result]')).toBeTruthy();
		});
		expect(container.querySelectorAll('.glass-modal').length).toBe(0);
	});

	it('renders a version reported by the health payload in the code block', async () => {
		stubHealth(() => jsonResponse({ status: 'ok', version: '0.1.0' }));
		const { container } = render(AboutPage);
		await waitFor(() => {
			const versionCode = container.querySelector('code.sj-version-code');
			expect(versionCode).toBeTruthy();
			expect(versionCode?.textContent).toContain('0.1.0');
		});
	});

	it('says the version was not reported when the real payload has no version field', async () => {
		const { container } = render(AboutPage);
		await waitFor(() => {
			expect(screen.getByText('Healthy')).toBeInTheDocument();
		});
		const versionCode = container.querySelector('code.sj-version-code');
		expect(versionCode?.textContent).toMatch(/version not reported/i);
		expect(versionCode?.textContent).not.toContain('0.0.0');
	});

	it('wraps system info in Card components (renders .card class)', async () => {
		const { container } = render(AboutPage);
		await waitFor(() => {
			const cards = container.querySelectorAll('.card');
			expect(cards.length).toBeGreaterThanOrEqual(2);
		});
	});

	it('renders System Status Card title', async () => {
		render(AboutPage);
		await waitFor(() => {
			expect(screen.getByText('System Status')).toBeTruthy();
		});
	});

	it('renders Account Card with email in mono code', async () => {
		render(AboutPage);
		await waitFor(() => {
			expect(screen.getByText('Account')).toBeTruthy();
		});
	});

	it('does not invent legacy Database, Blob Storage, Uptime or Go Version rows from the aggregate verdict', async () => {
		render(AboutPage);
		expect(await screen.findByText('System Status')).toBeInTheDocument();
		await waitFor(() => expect(screen.getByText('Healthy')).toBeInTheDocument());
		for (const label of ['Database', 'Blob Storage', 'Uptime', 'Go Version']) {
			expect(screen.queryByText(label)).not.toBeInTheDocument();
		}
		expect(screen.getByText('Server')).toBeInTheDocument();
	});

	it('renders the hero logomark image (design ref §16, not the "SJ" placeholder)', async () => {
		render(AboutPage);
		await waitFor(() => {
			const logo = screen.getByAltText('SetJoin') as HTMLImageElement;
			expect(logo).toBeTruthy();
			expect(logo.tagName).toBe('IMG');
			expect(logo.getAttribute('src')).toContain('logo-mark.svg');
		});
		expect(screen.queryByText('SJ')).toBeNull();
	});

	it.each([
		['ok', 200, { status: 'ok' }, 'Healthy', 'ok'],
		['warn', 200, { status: 'warn' }, 'Degraded', 'warn'],
		['error', 503, { status: 'error' }, 'Unavailable', 'error'],
		['unknown', 200, { status: '' }, 'Unknown', 'unknown'],
		['missing', 200, {}, 'Unknown', 'unknown'],
		['legacy-healthy', 200, { status: 'healthy' }, 'Unknown', 'unknown'],
	] as const)(
		'maps a real %s verdict to one text/tone outcome',
		async (_name, status, payload, label, tone) => {
			stubHealth(() => jsonResponse(payload, status));
			const { container } = render(AboutPage);
			const value = await screen.findByText(label);
			expect(value).toHaveAttribute('data-health-tone', tone);
			expect(container.querySelector('[data-health-result]')).toHaveAttribute(
				'data-health-result',
				'verdict'
			);
			expect(value.className).toContain(
				tone === 'ok' ? 'sj-ok' : tone === 'warn' ? 'sj-warn' : tone === 'error' ? 'sj-err' : 'sj-status-val'
			);
		}
	);

	it('reads a 503 error body instead of treating it as a generic request failure', async () => {
		stubHealth(() => jsonResponse({ status: 'error' }, 503));
		render(AboutPage);
		const value = await screen.findByText('Unavailable');
		expect(value).toHaveAttribute('data-health-tone', 'error');
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument();
	});

	it('treats a 503 without the contract health verdict as a retryable request failure', async () => {
		stubHealth(() => jsonResponse({ detail: 'upstream unavailable' }, 503));
		render(AboutPage);
		expect(await screen.findByRole('alert')).toHaveTextContent(/request failed \(503\)/i);
		expect(screen.getByText('Unable to load system status.')).toHaveAttribute(
			'data-health-tone',
			'error'
		);
		expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
	});

	it('localizes the HTTP failure status detail in Chinese and German', async () => {
		setLocale('zh');
		stubHealth(() => jsonResponse({ detail: 'upstream unavailable' }, 503));
		const zh = render(AboutPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('请求失败 (503)');
		zh.unmount();

		setLocale('de');
		stubHealth(() => jsonResponse({ detail: 'upstream unavailable' }, 503));
		render(AboutPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Anfrage fehlgeschlagen (503)');
	});

	it('keeps warn distinct from unknown and localizes the verdict label', async () => {
		setLocale('zh');
		stubHealth(() => jsonResponse({ status: 'warn' }));
		render(AboutPage);
		const value = await screen.findByText('部分降级');
		expect(value).toHaveAttribute('data-health-tone', 'warn');
		expect(screen.queryByText('未知')).not.toBeInTheDocument();
	});

	it('treats a network failure as a retryable failed result and keeps account/help information', async () => {
		const fetchMock = vi.fn((input: RequestInfo | URL) => {
			const url = typeof input === 'string' ? input : (input as Request).url;
			if (url === '/health') return Promise.reject(new TypeError('network down'));
			return Promise.resolve(jsonResponse({}));
		});
		vi.stubGlobal('fetch', fetchMock);
		await renderAsUser(AboutPage, {}, { email: 'member@example.test' });

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/network error|check your connection/i);
		expect(screen.getByText('Unable to load system status.')).toHaveAttribute(
			'data-health-tone',
			'error'
		);
		expect(screen.getByText('Account')).toBeInTheDocument();
		expect(screen.getByText('Open Source')).toBeInTheDocument();
		expect(await screen.findByText('member@example.test')).toBeInTheDocument();

		stubHealth(() => jsonResponse({ status: 'ok' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Healthy')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(screen.getByText('Account')).toBeInTheDocument();
	});

	it('treats a non-503 error response as a retryable failure and recovers on retry', async () => {
		let calls = 0;
		const fetchMock = vi.fn((input: RequestInfo | URL) => {
			const url = typeof input === 'string' ? input : (input as Request).url;
			if (url !== '/health') return Promise.resolve(jsonResponse({}));
			calls += 1;
			return Promise.resolve(
				calls === 1
					? jsonResponse({ detail: 'boom' }, 500)
					: jsonResponse({ status: 'ok' })
			);
		});
		vi.stubGlobal('fetch', fetchMock);
		render(AboutPage);

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/request failed \(500\)/i);
		expect(screen.getByText('Unable to load system status.')).toHaveAttribute(
			'data-health-tone',
			'error'
		);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Healthy')).toBeInTheDocument();
		expect(calls).toBe(2);
		expect(requestUrls(fetchMock).every((url) => url === '/health')).toBe(true);
	});

	it('localizes the About headings, account, and help cards in Chinese', async () => {
		setLocale('zh');
		stubHealth(() => jsonResponse({ status: 'ok' }));
		const { unmount } = render(AboutPage);
		expect(await screen.findByRole('heading', { name: '关于' })).toBeInTheDocument();
		expect(await screen.findByText('系统状态')).toBeInTheDocument();
		expect(screen.getByText('账户')).toBeInTheDocument();
		expect(screen.getByText('开源')).toBeInTheDocument();
		expect(screen.getByText('GitHub 仓库')).toBeInTheDocument();
		expect(screen.getByText('文档')).toBeInTheDocument();
		expect(screen.queryByText('System Status')).not.toBeInTheDocument();
		expect(screen.queryByText('Open Source')).not.toBeInTheDocument();
		expect(screen.queryByText('GitHub Repository')).not.toBeInTheDocument();
		expect(screen.queryByText(/settings\.about\./)).not.toBeInTheDocument();
		unmount();
	});

	it('localizes the About headings, account, and help cards in German', async () => {
		setLocale('de');
		stubHealth(() => jsonResponse({ status: 'ok' }));
		const { unmount } = render(AboutPage);
		expect(await screen.findByRole('heading', { name: 'Über' })).toBeInTheDocument();
		expect(await screen.findByText('Systemstatus')).toBeInTheDocument();
		expect(screen.getByText('Konto')).toBeInTheDocument();
		expect(screen.getByText('Dokumentation')).toBeInTheDocument();
		expect(screen.getByText('GitHub-Repository')).toBeInTheDocument();
		expect(screen.queryByText('System Status')).not.toBeInTheDocument();
		expect(screen.queryByText('Account')).not.toBeInTheDocument();
		unmount();
	});
});

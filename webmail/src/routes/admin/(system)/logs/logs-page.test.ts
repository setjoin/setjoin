import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';

const api = vi.hoisted(() => ({ fetch: vi.fn(), download: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: api.download }));

import Page from './+page.svelte';

function response(data: unknown, ok = true) {
	return { ok, json: vi.fn().mockResolvedValue(data) };
}

describe('admin logs workflows', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		api.fetch.mockImplementation(async (path: string) => {
			if (path.startsWith('/admin/system/logs')) return response([
				{ timestamp: '2026-07-23T01:02:03Z', level: 'error', message: 'disk warning' },
				{ timestamp: '', level: '', message: '' },
			]);
			if (path.startsWith('/admin/auth-log')) return response([
				{ timestamp: '2026-07-23T01:02:03Z', email: 'alice@example.test', provider: 'webauthn', event: 'login', ip: '203.0.113.4' },
				{ timestamp: '', email: '', provider: '', event: 'login_failed', ip: '' },
			]);
			return response([]);
		});
	});
	afterEach(() => { setLocale('en'); resetStores(); });

	it('loads, filters, and exports system logs', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('disk warning')).toBeInTheDocument();
		expect(screen.getAllByText('error')).not.toHaveLength(0);

		await fireEvent.change(screen.getByLabelText('Level'), { target: { value: 'error' } });
		await fireEvent.change(screen.getByLabelText('Time range'), { target: { value: '6h' } });
		await fireEvent.input(screen.getByLabelText('Search'), { target: { value: 'disk' } });
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith(expect.stringContaining('level=error')));
		await fireEvent.click(screen.getByRole('button', { name: 'Export' }));
		await waitFor(() => expect(api.download).toHaveBeenCalledWith(expect.any(Blob), expect.stringMatching(/^logs-.*\.txt$/)));
	});

	it('switches to auth logs and applies auth filters', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		await screen.findByText('disk warning');
		await fireEvent.click(screen.getByRole('tab', { name: 'Auth' }));
		expect(await screen.findByText('alice@example.test')).toBeInTheDocument();
		await fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'webauthn' } });
		await fireEvent.change(screen.getByLabelText('Event'), { target: { value: 'login_failed' } });
		await fireEvent.input(screen.getByLabelText('Email'), { target: { value: 'alice' } });
		await waitFor(() => expect(api.fetch).toHaveBeenCalledWith(expect.stringContaining('provider=webauthn')));
	});

	it('shows load and export failures and empty results', async () => {
		api.fetch.mockRejectedValueOnce(new Error('logs unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByRole('alert')).toHaveTextContent('logs unavailable');

		api.fetch.mockResolvedValueOnce(response([]));
		await fireEvent.click(screen.getByRole('tab', { name: 'System' }));
		expect(await screen.findByText('No log entries found')).toBeInTheDocument();

		api.fetch.mockResolvedValueOnce(response({}, false));
		await fireEvent.click(screen.getByRole('button', { name: 'Export' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Export failed');
	});

	it('renders Feature-OFF on 404 and Service-Unavailable on 503 with Retry (EN & ZH)', async () => {
		api.fetch.mockRejectedValueOnce(Object.assign(new Error('Request failed (404)'), { status: 404 }));
		const { unmount } = await renderAsUser(Page, {}, { isAdmin: true });
		jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['system.config'] } } } } as never);
		expect(await screen.findByText('Feature disabled')).toBeInTheDocument();
		expect(screen.getByRole('link', { name: 'Open Feature Registry' })).toHaveAttribute('href', '/admin/features');
		expect(screen.queryByText(/Request failed \(404\)/)).not.toBeInTheDocument();
		unmount();

		setLocale('zh');
		api.fetch.mockRejectedValueOnce(Object.assign(new Error('Request failed (503)'), { status: 503, requestId: 'req-logs-503' }));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByText('服务暂时不可用')).toBeInTheDocument();
		expect(screen.getByText('req-logs-503')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: '重试' }));
		await waitFor(() => expect(screen.getByText('disk warning')).toBeInTheDocument());
	});

	it('renders ListSkeleton while logs are loading', async () => {
		api.fetch.mockReturnValueOnce(new Promise(() => {}));
		const { container } = await renderAsUser(Page, {}, { isAdmin: true });
		await waitFor(() => expect(container.querySelector('.sj-skeleton')).not.toBeNull());
		expect(screen.getByRole('status', { name: 'Loading records…' }).getAttribute('aria-busy')).toBe('true');
	});
});

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { toasts, clearToasts } from '$lib/components/ui';
import { setLocale } from '$lib/i18n';

const mocks = vi.hoisted(() => ({ fetch: vi.fn(), download: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: mocks.fetch }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: mocks.download }));
import Page from './+page.svelte';

function response(data: unknown = {}, ok = true) {
	return { ok, json: async () => data, text: async () => String(data), blob: async () => new Blob(['config']) };
}

function allowAll() {
	jmapSession.set({
		accounts: { a1: { name: 'admin@example.test', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: { 'urn:ietf:params:jmap:core': {}, 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system', 'mail'], permissions: ['backup.write', 'system.config', 'mail.pipeline', 'system.upgrade'] } } },
	} as never);
}

describe('admin system operations', () => {
	beforeEach(() => {
		vi.clearAllMocks(); clearToasts(); resetStores(); mockSessionLoad();
		vi.stubGlobal('confirm', vi.fn(() => { throw new Error('confirm() must not be called'); }));
		vi.stubGlobal('alert', vi.fn(() => { throw new Error('alert() must not be called'); }));
		vi.stubGlobal('prompt', vi.fn(() => { throw new Error('prompt() must not be called'); }));
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/system/config/import?format=export') return response({ imported: 2, skipped: 1 });
			if (path === '/admin/system/health') return response({ database: 'ok', database_detail: 'ready', storage: 'error', storage_detail: 'offline', queue: { pending: 3 }, quarantine: 2 });
			if (path === '/admin/system/backup/list') return response({ items: [{ id: 5, createdAt: '2026-07-03T12:00:00Z', sizeBytes: 1048576, status: 'complete', resultPath: '/backups/db.sql' }] });
			if (path === '/admin/system/version') return response({ version: '1.2.3', gitHash: 'abc', go: 'go1.25', platform: 'linux', uptime: 172800 });
			if (path === '/admin/system/schema-version') return response({ current: 149, expected: 150, up_to_date: false });
			if (path === '/admin/system/config?prefix=listen.addr') return response([
				{ key: 'listen.addr.extra', value: 'unrelated' },
				{ key: 'listen.addr', value: ':8443' },
			]);
			if (path === '/admin/system/config?prefix=http.mode') return response([{ key: 'http.mode', value: 'serve' }]);
			if (path === '/admin/branding') return response({ name: 'Acme', logoUrl: '/logo.png' });
			return response({});
		});
	});
	afterEach(() => { clearToasts(); setLocale('en'); vi.unstubAllGlobals(); });

	it('renders health, version, schema drift and backup evidence without calling a phantom env endpoint', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByText('ready')).toBeInTheDocument());
		expect(screen.getByText('offline')).toBeInTheDocument();
		expect(screen.getByText('3 pending')).toBeInTheDocument();
		expect(screen.getByText(/v1\.2\.3/)).toBeInTheDocument();
		expect(screen.getByText(/Schema: 149\/150 1 pending/)).toBeInTheDocument();
		expect(screen.getByText('complete')).toBeInTheDocument();
		expect(screen.getByAltText('Logo preview')).toHaveAttribute('src', '/logo.png');
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/system/env');
	});

	it('exports/imports configuration and rejects malformed JSON locally', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await fireEvent.click(screen.getByRole('button', { name: 'Export Config' }));
		await waitFor(() => expect(mocks.download).toHaveBeenCalledWith(expect.any(Blob), 'mailserver-config.json'));
		const exported = '[{"key":"spam_purge_days", "value":9007199254740993, "description":"count"},{"key":"vacation_default_subject","value":"007","description":"literal"},{"key":"smtp_retry_max","value":"[ENCRYPTED]","description":"hidden"}]';
		const fileInput = document.querySelector('input[type="file"][accept=".json"]') as HTMLInputElement;
		await fireEvent.change(fileInput, { target: { files: [new File(['{bad'], 'bad.json', { type: 'application/json' })] } });
		await waitFor(() => expect(screen.getByText('Invalid JSON file')).toBeInTheDocument());
		await fireEvent.change(fileInput, { target: { files: [new File([exported], 'good.json', { type: 'application/json' })] } });
		await waitFor(() => expect(screen.getByText('Imported 2 settings, skipped 1.')).toBeInTheDocument());
		expect(mocks.fetch).toHaveBeenCalledWith('/admin/system/config/import?format=export', expect.objectContaining({ method: 'POST', body: exported }));
	});

	it('displays exact network keys read-only without offering unsupported writes or reloads', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByLabelText('Listen address')).toHaveValue(':8443'));
		expect(screen.getByLabelText('Listen address')).toHaveAttribute('readonly');
		expect(screen.getByLabelText('HTTP port mode')).toHaveValue('serve');
		expect(screen.getByLabelText('HTTP port mode')).toHaveAttribute('readonly');
		expect(screen.queryByRole('button', { name: 'Apply & Reload' })).not.toBeInTheDocument();
		expect(mocks.fetch.mock.calls.map(([path]) => path)).not.toContainEqual(expect.stringMatching(/config\/(get|set)|\/admin\/reload/));
	});

	it('lets a system-only administrator read settings without requesting Mail branding', async () => {
		jmapSession.set({
			accounts: {}, primaryAccounts: {},
			capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['system.config'] } } },
		} as never);
		render(Page);
		await waitFor(() => expect(screen.getByLabelText('Listen address')).toHaveValue(':8443'));
		expect(mocks.fetch.mock.calls.map(([path]) => path)).not.toContain('/admin/branding');
		expect(screen.queryByLabelText('Brand name')).not.toBeInTheDocument();
	});

	it('persists branding, links to transactional updates, and keeps destructive backup confirmation', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByLabelText('Brand name')).toHaveValue('Acme'));
		await fireEvent.input(screen.getByLabelText('Brand name'), { target: { value: 'New Brand' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save Branding' }));
		await waitFor(() => expect(mocks.fetch).toHaveBeenCalledWith('/admin/branding', expect.objectContaining({ method: 'POST', body: expect.any(FormData) })));

		expect(screen.getByText('Transactional update planning and durable progress are available here. Host execution remains fail-closed until the installation passes its recovery and runtime gates.')).toBeInTheDocument();
		expect(screen.getByRole('link', { name: 'Open server updates' })).toHaveAttribute('href', '/admin/updates/server');
		expect(screen.queryByRole('button', { name: 'Analyze' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Apply Upgrade' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Rollback' })).not.toBeInTheDocument();
		expect(mocks.fetch).not.toHaveBeenCalledWith(expect.stringMatching(/\/admin\/system\/upgrade\/(check|apply|rollback)/), expect.anything());

		await fireEvent.click(screen.getByRole('button', { name: 'Del' }));
		const deleteDialog = await screen.findByRole('dialog');
		expect(deleteDialog).toHaveTextContent('Delete this backup? This cannot be undone.');
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Cancel' }));
		expect(mocks.fetch).not.toHaveBeenCalledWith(expect.stringContaining('/admin/system/backup?id=5'), expect.anything());

		await fireEvent.click(screen.getByRole('button', { name: 'Del' }));
		const confirmDeleteDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(confirmDeleteDialog).getByRole('button', { name: 'Delete backup' }));
		await waitFor(() => expect(mocks.fetch).toHaveBeenCalledWith(expect.stringContaining('/admin/system/backup?id=5'), { method: 'DELETE' }));
	});

	it('surfaces config export failure via toast (never alert)', async () => {
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/system/config/export') return response({}, false);
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await fireEvent.click(screen.getByRole('button', { name: 'Export Config' }));
		await waitFor(() => expect(toasts.some((item) => item.message === 'Export failed')).toBe(true));
	});

	it('collects HA cluster config in one validated Dialog with masked non-logged secret cleared on close', async () => {
		const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
		const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();

		await fireEvent.click(screen.getByRole('button', { name: 'Enable HA' }));
		const haDialog = await screen.findByRole('dialog', { name: 'Enable high availability' });
		const keyInput = within(haDialog).getByLabelText('SSH private key') as HTMLInputElement;
		expect(keyInput).toHaveAttribute('type', 'password');
		expect(keyInput).toHaveAttribute('autocomplete', 'off');

		// Validation error on < 2 standby IPs and missing SSH key
		await fireEvent.input(within(haDialog).getByLabelText('Standby server IPs (comma-separated)'), {
			target: { value: '10.0.0.2' },
		});
		await fireEvent.click(within(haDialog).getByRole('button', { name: 'Start deployment' }));
		expect(within(haDialog).getByText('Need at least 2 standby IPs')).toBeInTheDocument();
		expect(within(haDialog).getByText('Enter the SSH private key or key path.')).toBeInTheDocument();
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/deploy/start', expect.anything());

		// Closing clears secret state so reopening starts empty
		await fireEvent.input(keyInput, { target: { value: 'SUPER-SECRET-PEM-KEY' } });
		await fireEvent.click(within(haDialog).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'Enable HA' }));
		const reopened = await screen.findByRole('dialog', { name: 'Enable high availability' });
		const reopenedKey = within(reopened).getByLabelText('SSH private key') as HTMLInputElement;
		expect(reopenedKey.value).toBe('');

		await fireEvent.input(within(reopened).getByLabelText('Primary node IP (this server)'), {
			target: { value: '10.0.0.1' },
		});
		await fireEvent.input(within(reopened).getByLabelText('Standby server IPs (comma-separated)'), {
			target: { value: '10.0.0.2, 10.0.0.3' },
		});
		await fireEvent.input(within(reopened).getByLabelText('SSH user for remote nodes'), {
			target: { value: 'deploy' },
		});
		await fireEvent.input(reopenedKey, { target: { value: 'SUPER-SECRET-PEM-KEY' } });
		await fireEvent.click(within(reopened).getByRole('button', { name: 'Start deployment' }));

		await waitFor(() =>
			expect(mocks.fetch).toHaveBeenCalledWith(
				'/admin/deploy/start',
				expect.objectContaining({
					method: 'POST',
					body: JSON.stringify({
						nodes: [
							{ host: '10.0.0.1', role: 'primary', ssh_user: 'deploy', ssh_key: 'SUPER-SECRET-PEM-KEY' },
							{ host: '10.0.0.2', role: 'standby', ssh_user: 'deploy', ssh_key: 'SUPER-SECRET-PEM-KEY' },
							{ host: '10.0.0.3', role: 'standby', ssh_user: 'deploy', ssh_key: 'SUPER-SECRET-PEM-KEY' },
						],
					}),
				})
			)
		);
		expect(screen.queryByRole('dialog')).toBeNull();
		for (const call of [...logSpy.mock.calls, ...errSpy.mock.calls]) {
			expect(JSON.stringify(call)).not.toContain('SUPER-SECRET-PEM-KEY');
		}
		logSpy.mockRestore();
		errSpy.mockRestore();
	});

	it('resets haDeploying and surfaces an error toast without leaking SSH key when deploy/start rejects', async () => {
		const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
		const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/deploy/start') {
				throw new Error('network down for SUPER-SECRET-PEM-KEY');
			}
			return defaultImpl(path, init);
		});

		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await fireEvent.click(screen.getByRole('button', { name: 'Enable HA' }));
		const dialog = await screen.findByRole('dialog', { name: 'Enable high availability' });

		await fireEvent.input(within(dialog).getByLabelText('Primary node IP (this server)'), {
			target: { value: '10.0.0.1' },
		});
		await fireEvent.input(within(dialog).getByLabelText('Standby server IPs (comma-separated)'), {
			target: { value: '10.0.0.2, 10.0.0.3' },
		});
		await fireEvent.input(within(dialog).getByLabelText('SSH user for remote nodes'), {
			target: { value: 'deploy' },
		});
		await fireEvent.input(within(dialog).getByLabelText('SSH private key'), {
			target: { value: 'SUPER-SECRET-PEM-KEY' },
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Start deployment' }));

		await waitFor(() => {
			expect(screen.getByRole('button', { name: 'Enable HA' })).toBeEnabled();
			expect(screen.getByText('Status: Failed to start deployment')).toBeInTheDocument();
			expect(toasts.some((item) => item.variant === 'danger')).toBe(true);
		});
		expect(document.body.textContent).not.toContain('SUPER-SECRET-PEM-KEY');
		for (const item of toasts) {
			expect(item.message).not.toContain('SUPER-SECRET-PEM-KEY');
		}
		for (const call of [...logSpy.mock.calls, ...errSpy.mock.calls]) {
			expect(JSON.stringify(call)).not.toContain('SUPER-SECRET-PEM-KEY');
		}
		logSpy.mockRestore();
		errSpy.mockRestore();
	});

	it('shows defaults for unset network settings and renders Service-Unavailable on 503 with Retry (EN & ZH)', async () => {
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/system/config/import?format=export') return response({ imported: 2, skipped: 1 });
			if (path === '/admin/system/health') throw Object.assign(new Error('Request failed (503)'), { status: 503, requestId: 'req-sys-503' });
			if (path === '/admin/system/backup/list') return response({ items: [] });
			if (path === '/admin/system/version') return response({ version: '1.0', gitHash: 'abc', go: 'rust', platform: 'linux', uptime: 86400 });
			if (path.includes('listen.addr')) throw Object.assign(new Error('Request failed (404)'), { status: 404 });
			if (path.includes('http.mode')) return response([]);
			return response({});
		});

		const { unmount } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByText('Service temporarily unavailable')).toBeInTheDocument());
		expect(screen.getByText('req-sys-503')).toBeInTheDocument();
		await waitFor(() => expect(screen.getByLabelText('Listen address')).toHaveValue(':80'));
		expect(screen.getByLabelText('HTTP port mode')).toHaveValue('redirect');
		expect(screen.getByText(/server defaults/i)).toBeVisible();
		expect(screen.queryByText(/Request failed \(503\)/)).not.toBeInTheDocument();
		unmount();

		setLocale('zh');
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/system/config/import?format=export') return response({ imported: 2, skipped: 1 });
			if (path === '/admin/system/health') throw Object.assign(new Error('Request failed (404)'), { status: 404 });
			if (path === '/admin/system/backup/list') return response({ items: [] });
			if (path === '/admin/system/version') return response({});
			if (path.includes('config?prefix=')) return response([]);
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByText('功能已关闭')).toBeInTheDocument());
		expect(screen.getByRole('link', { name: '打开功能开关' })).toHaveAttribute('href', '/admin/features');
	});
});

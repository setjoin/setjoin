import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { toasts, clearToasts } from '$lib/components/ui';
import { setLocale } from '$lib/i18n';

const mocks = vi.hoisted(() => ({ fetch: vi.fn(), download: vi.fn() }));
vi.mock('$lib/admin/transport', () => ({ adminFetch: mocks.fetch }));
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: mocks.download }));
import Page from './+page.svelte';

function response(data: unknown = {}, ok = true, status = ok ? 200 : 500) {
	return {
		ok,
		status,
		headers: new Headers(),
		json: async () => data,
		text: async () => (typeof data === 'string' ? data : JSON.stringify(data)),
		blob: async () => new Blob(['config']),
	};
}

function errorResponse(status: number) {
	return response({ detail: `HTTP ${status}` }, false, status);
}

function allowAll() {
	jmapSession.set({
		accounts: { a1: { name: 'admin@example.test', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: { 'urn:ietf:params:jmap:core': {}, 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system', 'mail'], permissions: ['backup.write', 'system.config', 'mail.pipeline', 'system.upgrade'] } } },
	} as never);
}

function setAdminPermissions(permissions: string[]) {
	jmapSession.set({
		accounts: { a1: { name: 'admin@example.test', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: {
					consoles: ['system', 'mail'],
					permissions,
				},
			},
		},
	} as never);
}

const healthPayload = {
	status: 'warn',
	checks: [
		{ check_name: 'db_rls_posture', status: 'ok', details: 'enforced', checked_at: '2026-12-23T10:00:00Z' },
		{ check_name: 'minio_connectivity', status: 'ok', details: 'reachable', checked_at: '2026-12-23T10:00:00Z' },
		{ check_name: 'outbound_queue_depth', status: 'warn', value: 3, threshold: 100, details: 'Messages in outbound queue awaiting delivery', checked_at: '2026-12-23T10:00:00Z' },
	],
};

const completedBackup = {
	id: 5,
	status: 'completed',
	blob_count: 3,
	blob_total_size: 1048576,
	config_size: 2048,
	manifest_timestamp: '2026-07-03T12:00:00Z',
	blobs_copied: 3,
	blobs_skipped: 0,
	started_at: '2026-07-03T11:59:00Z',
	completed_at: '2026-07-03T12:00:00Z',
	created_at: '2026-07-03T11:58:00Z',
};

describe('admin system operations', () => {
	beforeEach(() => {
		vi.clearAllMocks(); clearToasts(); resetStores(); mockSessionLoad();
		vi.stubGlobal('confirm', vi.fn(() => { throw new Error('confirm() must not be called'); }));
		vi.stubGlobal('alert', vi.fn(() => { throw new Error('alert() must not be called'); }));
		vi.stubGlobal('prompt', vi.fn(() => { throw new Error('prompt() must not be called'); }));
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/system/config/import?format=export') return response({ imported: 2, skipped: 1 });
			if (path === '/admin/deploy/status') return response({ status: '' });
			if (path === '/admin/deploy/start') return response({ status: 'deploying' }, true, 202);
			if (path === '/admin/health') return response(healthPayload);
			if (path === '/admin/system/backup/list') return response([completedBackup]);
			if (path === '/admin/system/version') return response({ version: '1.2.3', stagedVersion: '1.3.0', advisory: { status: 'stale', latestVersion: null, publishedAt: null, expiresAt: null } });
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
	afterEach(() => { clearToasts(); setLocale('en'); vi.useRealTimers(); vi.unstubAllGlobals(); });

	it('renders real /admin/health checks, version, schema drift and bare-array backup evidence', async () => {
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByText('enforced')).toBeInTheDocument());
		expect(screen.getByText('db_rls_posture')).toBeInTheDocument();
		expect(screen.getByText('minio_connectivity')).toBeInTheDocument();
		expect(screen.getByText('outbound_queue_depth')).toBeInTheDocument();
		expect(screen.getByText('3 / 100')).toBeInTheDocument();
		expect(screen.getByText('Messages in outbound queue awaiting delivery')).toBeInTheDocument();
		const overall = container.querySelector('[data-health-overall]');
		expect(overall).toHaveAttribute('data-health-overall', 'warn');
		const queueCheck = container.querySelector('[data-health-check="outbound_queue_depth"]');
		expect(queueCheck).toHaveAttribute('data-health-checked-at', '2026-12-23T10:00:00Z');
		expect(queueCheck?.textContent).toContain('warn');
		expect(await screen.findByText('1.2.3')).toBeInTheDocument();
		expect(screen.getByText(/Schema: 149\/150 1 pending/)).toBeInTheDocument();
		expect(screen.getByText('completed')).toBeInTheDocument();
		expect(screen.getByText('1.0 MB')).toBeInTheDocument();
		expect(screen.getByAltText('Logo preview')).toHaveAttribute('src', '/logo.png');
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/system/env');
		const paths = mocks.fetch.mock.calls.map(([path]) => path);
		expect(paths).toContain('/admin/health');
		expect(paths).not.toContain('/admin/system/health');
		// The overview is derived from the real checks: matched categories are
		// confirmed, and a category with no matching check is explicitly unreported.
		const categories = container.querySelectorAll('[data-health-category]');
		expect(categories).toHaveLength(4);
		const dbCategory = container.querySelector('[data-health-category="database"]');
		expect(dbCategory).toHaveAttribute('data-health-category-state', 'ok');
		expect(dbCategory).toHaveAttribute('data-health-category-checks', 'db_rls_posture');
		const storageCategory = container.querySelector('[data-health-category="object_storage"]');
		expect(storageCategory).toHaveAttribute('data-health-category-state', 'ok');
		expect(storageCategory).toHaveAttribute('data-health-category-checks', 'minio_connectivity');
		const queueCategory = container.querySelector('[data-health-category="queue"]');
		expect(queueCategory).toHaveAttribute('data-health-category-state', 'warn');
		expect(queueCategory).toHaveAttribute('data-health-category-checks', 'outbound_queue_depth');
		expect(queueCategory?.textContent).toContain('outbound_queue_depth: 3 / 100');
		const quarantineCategory = container.querySelector('[data-health-category="quarantine"]');
		expect(quarantineCategory).toHaveAttribute('data-health-category-state', 'unreported');
		expect(quarantineCategory).toHaveAttribute('data-health-category-checks', '');
		expect(quarantineCategory?.textContent).toContain('Not reported');
		expect(quarantineCategory).not.toHaveTextContent('0 active');
		expect(screen.queryByText('0 pending')).not.toBeInTheDocument();
		expect(screen.queryByText('0 active')).not.toBeInTheDocument();
	});

	it('shows a loading state, no fabricated zeros, and a real zero value once the health checks arrive', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let resolveHealth!: (value: unknown) => void;
		const pending = new Promise((resolve) => { resolveHealth = resolve; });
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/health') return pending;
			return defaultImpl(path);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(container.querySelector('[data-health-state="loading"]')).toBeTruthy());
		expect(screen.queryByText('0 pending')).not.toBeInTheDocument();
		expect(screen.queryByText('0 active')).not.toBeInTheDocument();
		expect(container.querySelector('[data-health-check]')).toBeNull();

		resolveHealth(response({ status: 'ok', checks: [
			{ check_name: 'work_queue_dead_letters', status: 'ok', value: 0, threshold: 0, details: 'No dead letters', checked_at: '2026-12-23T10:00:00Z' },
		] }));
		const card = await waitFor(() => {
			const node = container.querySelector('[data-health-check="work_queue_dead_letters"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(card.textContent).toContain('0 / 0');
		expect(card.textContent).toContain('No dead letters');
		expect(screen.queryByText('0 pending')).not.toBeInTheDocument();
		// A real zero value is confirmed for its category; unreturned categories stay unknown.
		const queueCategory = container.querySelector('[data-health-category="queue"]');
		expect(queueCategory).toHaveAttribute('data-health-category-state', 'ok');
		expect(queueCategory).toHaveAttribute('data-health-category-checks', 'work_queue_dead_letters');
		expect(queueCategory?.textContent).toContain('work_queue_dead_letters: 0 / 0');
		const dbCategory = container.querySelector('[data-health-category="database"]');
		expect(dbCategory).toHaveAttribute('data-health-category-state', 'unreported');
		expect(dbCategory?.textContent).toContain('Not reported');
		expect(container.querySelector('[data-health-category="quarantine"]')).toHaveAttribute(
			'data-health-category-state',
			'unreported'
		);
	});

	it('presents a 503 health error verdict with its checks instead of discarding the body', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/health') {
				return response({ status: 'error', checks: [
					{ check_name: 'minio_connectivity', status: 'error', details: 'connection refused', checked_at: '2026-12-23T10:00:00Z' },
				] }, false, 503);
			}
			return defaultImpl(path);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('connection refused')).toBeInTheDocument();
		expect(container.querySelector('[data-health-overall]')).toHaveAttribute('data-health-overall', 'error');
		expect(container.querySelector('[data-health-check="minio_connectivity"]')).toBeTruthy();
		expect(container.querySelector('[data-health-category="object_storage"]')).toHaveAttribute(
			'data-health-category-state',
			'error'
		);
		expect(container.querySelector('[data-health-category="database"]')).toHaveAttribute(
			'data-health-category-state',
			'unreported'
		);
		expect(screen.queryByText('Service temporarily unavailable')).not.toBeInTheDocument();
	});

	it('fails closed on a first-read 503 Problem JSON without showing an empty health list', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let problem = true;
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/health') {
				if (problem) {
					return response(
						{
							type: 'about:blank',
							title: 'Service Unavailable',
							status: 503,
							detail: 'gateway could not reach the health endpoint',
						},
						false,
						503
					);
				}
				return defaultImpl(path);
			}
			return defaultImpl(path);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const errorState = await waitFor(() => {
			const node = container.querySelector('[data-health-state="error"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(errorState).toHaveTextContent('Could not load health checks.');
		expect(container.querySelector('[data-health-state="empty"]')).toBeNull();
		expect(screen.queryByText('No health checks reported.')).not.toBeInTheDocument();

		problem = false;
		await fireEvent.click(within(errorState).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('enforced')).toBeInTheDocument();
		expect(container.querySelector('[data-health-overall]')).toHaveAttribute('data-health-overall', 'warn');
	});

	it('keeps confirmed health checks when a refresh receives a 503 Problem JSON', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let problem = false;
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/health') {
				if (problem) {
					return response(
						{
							type: 'about:blank',
							title: 'Service Unavailable',
							status: 503,
							detail: 'gateway could not reach the health endpoint',
						},
						false,
						503
					);
				}
				return defaultImpl(path);
			}
			return defaultImpl(path);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('enforced')).toBeInTheDocument();
		expect(container.querySelector('[data-health-overall]')).toHaveAttribute('data-health-overall', 'warn');

		problem = true;
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		const stale = await waitFor(() => {
			const node = container.querySelector('[data-health-state="stale"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(stale).toHaveTextContent('Could not load health checks.');
		expect(screen.getByText('enforced')).toBeInTheDocument();
		expect(container.querySelector('[data-health-check="db_rls_posture"]')).toBeTruthy();
		expect(container.querySelector('[data-health-overall]')).toHaveAttribute('data-health-overall', 'warn');
		expect(container.querySelector('[data-health-state="empty"]')).toBeNull();
		expect(screen.queryByText('No health checks reported.')).not.toBeInTheDocument();
	});

	it('marks an unrecognised check status as unknown in its category instead of ok', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/health') {
				return response({ status: 'ok', checks: [
					{ check_name: 'db_rls_posture', status: 'mystery', details: 'unexpected value', checked_at: '2026-12-23T10:00:00Z' },
				] });
			}
			return defaultImpl(path);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByText('unexpected value')).toBeInTheDocument());
		const dbCategory = container.querySelector('[data-health-category="database"]');
		expect(dbCategory).toHaveAttribute('data-health-category-state', 'unknown');
		expect(dbCategory?.textContent).toContain('Unknown');
		expect(container.querySelector('[data-health-category="object_storage"]')).toHaveAttribute(
			'data-health-category-state',
			'unreported'
		);
	});

	it('keeps the last successful health checks with their time on refresh failure and recovers', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let failHealth = false;
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/health') {
				if (failHealth) throw new Error('health offline');
				return defaultImpl(path);
			}
			return defaultImpl(path);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('enforced')).toBeInTheDocument();
		expect(container.querySelector('[data-health-loaded-at]')).toBeTruthy();

		failHealth = true;
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		const stale = await waitFor(() => {
			const node = container.querySelector('[data-health-state="stale"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(stale).toHaveTextContent('Could not load health checks.');
		expect(screen.getByText('enforced')).toBeInTheDocument();
		expect(container.querySelector('[data-health-loaded-at]')?.textContent).toMatch(/last successful read/i);

		failHealth = false;
		await fireEvent.click(within(stale).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(container.querySelector('[data-health-state="stale"]')).toBeNull());
		expect(screen.getByText('enforced')).toBeInTheDocument();
	});

	it('dates stale health checks with the last successful read time, not the failed refresh time', async () => {
		vi.useFakeTimers({ toFake: ['Date'] });
		const t1 = new Date('2026-12-23T10:00:00Z').getTime();
		const t2 = new Date('2026-12-23T11:30:00Z').getTime();
		vi.setSystemTime(t1);
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let failHealth = false;
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/health') {
				if (failHealth) throw new Error('health offline');
				return defaultImpl(path);
			}
			return defaultImpl(path);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('enforced')).toBeInTheDocument();
		expect(container.querySelector('[data-health-loaded-at]')?.textContent).toContain(
			new Date(t1).toLocaleString()
		);

		failHealth = true;
		vi.setSystemTime(t2);
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		const stale = await waitFor(() => {
			const node = container.querySelector('[data-health-state="stale"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(stale).toHaveTextContent('Could not load health checks.');
		expect(stale).toHaveTextContent(new Date(t1).toLocaleString());
		expect(stale).not.toHaveTextContent(new Date(t2).toLocaleString());
		expect(screen.getByText('enforced')).toBeInTheDocument();
		expect(container.querySelector('[data-health-check="db_rls_posture"]')).toBeTruthy();
		expect(container.querySelector('[data-health-loaded-at]')?.textContent).toContain(
			new Date(t1).toLocaleString()
		);
	});

	it('fails closed on a malformed health check entry and preserves the last confirmed health state', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let malformed = true;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/health') {
				if (malformed) {
					return response({
						status: 'ok',
						checks: [
							{ check_name: 'db_rls_posture', status: 'ok', details: 'enforced', checked_at: '2026-12-23T10:00:00Z' },
							{ check_name: 'minio_connectivity' },
						],
					});
				}
				return defaultImpl(path, init);
			}
			return defaultImpl(path, init);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const error = await waitFor(() => {
			const node = container.querySelector('[data-health-state="error"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(error).toHaveTextContent('Could not load health checks.');
		expect(container.querySelector('[data-health-check]')).toBeNull();
		expect(container.querySelector('[data-health-overall]')).toBeNull();
		expect(screen.queryByText('enforced')).not.toBeInTheDocument();
		expect(container.querySelector('[data-health-state="empty"]')).toBeNull();

		malformed = false;
		await fireEvent.click(within(error).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('enforced')).toBeInTheDocument();
		expect(container.querySelector('[data-health-overall]')).toHaveAttribute('data-health-overall', 'warn');

		malformed = true;
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		const stale = await waitFor(() => {
			const node = container.querySelector('[data-health-state="stale"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(stale).toHaveTextContent('Could not load health checks.');
		expect(screen.getByText('enforced')).toBeInTheDocument();
		expect(screen.getByText('db_rls_posture')).toBeInTheDocument();
		expect(screen.getByText('minio_connectivity')).toBeInTheDocument();
		expect(screen.getByText('outbound_queue_depth')).toBeInTheDocument();
		expect(container.querySelector('[data-health-overall]')).toHaveAttribute('data-health-overall', 'warn');
		expect(container.querySelector('[data-health-category="database"]')).toHaveAttribute(
			'data-health-category-state',
			'ok'
		);
		expect(container.querySelector('[data-health-check="minio_connectivity"]')).toBeTruthy();
		expect(screen.queryByText('No health checks reported.')).not.toBeInTheDocument();
	});

	it('does not load health checks or show zeros when the admin lacks the Mail console', async () => {
		jmapSession.set({
			accounts: {}, primaryAccounts: {},
			capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['system.config'] } } },
		} as never);
		const { container } = render(Page);
		await waitFor(() => expect(screen.getByLabelText('Listen address')).toHaveValue(':8443'));
		const paths = mocks.fetch.mock.calls.map(([path]) => path);
		expect(paths).not.toContain('/admin/health');
		expect(paths).not.toContain('/admin/branding');
		expect(paths).not.toContain('/admin/system/health');
		expect(paths).toContain('/admin/system/backup/list');
		expect(container.querySelector('[data-health-state="restricted"]')).toHaveTextContent(
			'Health checks are not available for this admin role.'
		);
		expect(container.querySelector('[data-health-category]')).toBeNull();
		expect(screen.queryByText('0 pending')).not.toBeInTheDocument();
		expect(screen.queryByText('0 active')).not.toBeInTheDocument();
		expect(screen.queryByLabelText('Brand name')).not.toBeInTheDocument();
	});

	it('lists the bare backup array with snake_case fields, completed status, no dead download link, and no invented zeros', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/system/backup/list') {
				return response([
					completedBackup,
					{ id: 8, status: 'running', blob_total_size: null, created_at: null },
				]);
			}
			return defaultImpl(path);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('completed')).toBeInTheDocument();
		expect(screen.getByText('running')).toBeInTheDocument();
		expect(screen.getByText('1.0 MB')).toBeInTheDocument();
		expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(2);
		expect(screen.queryByText('0.0 MB')).not.toBeInTheDocument();
		expect(screen.queryByRole('link', { name: 'Download' })).not.toBeInTheDocument();
		expect(screen.queryByText('complete')).not.toBeInTheDocument();
		expect(document.querySelector('[data-backup-delete="5"]')).toBeTruthy();
		expect(document.querySelector('[data-backup-delete="8"]')).toBeTruthy();
		expect(screen.getByText('completed').getAttribute('style') ?? '').toContain('success-bg');
		expect(screen.getByText('running').getAttribute('style') ?? '').toContain('warning-bg');
	});

	it('distinguishes backup loading, failure with Retry, and a confirmed empty list', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let listCalls = 0;
		let rejectList!: (error: unknown) => void;
		const firstList = new Promise<never>((_resolve, reject) => { rejectList = reject; });
		mocks.fetch.mockImplementation(async (path: string) => {
			if (path === '/admin/system/backup/list') {
				listCalls += 1;
				if (listCalls === 1) return firstList;
				return response([]);
			}
			return defaultImpl(path);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(container.querySelector('[data-backups-state="loading"]')).toBeTruthy());
		expect(screen.queryByText('No backups yet')).not.toBeInTheDocument();

		rejectList(new Error('backup list offline'));
		const alert = await waitFor(() => {
			const node = container.querySelector('[data-backups-state="error"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(alert).toHaveTextContent('Could not load backups.');
		expect(screen.queryByText('No backups yet')).not.toBeInTheDocument();

		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('No backups yet')).toBeInTheDocument();
		expect(container.querySelector('[data-backups-state="error"]')).toBeNull();
		expect(listCalls).toBe(2);
	});

	it('fails closed when the backup list contains malformed rows', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/backup/list') {
				return response([completedBackup, { id: 'not-a-number', status: 'completed' }]);
			}
			return defaultImpl(path, init);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const alert = await waitFor(() => {
			const node = container.querySelector('[data-backups-state="error"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(alert).toHaveTextContent('Could not load backups.');
		expect(screen.queryByText('No backups yet')).not.toBeInTheDocument();
		expect(screen.queryByText('completed')).not.toBeInTheDocument();
		expect(container.querySelector('[data-backups-state="loading"]')).toBeNull();
	});

	it('keeps the last confirmed backup rows when a refresh returns malformed rows', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let malformed = false;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/backup/list') {
				if (malformed) {
					return response([completedBackup, { id: null, status: 'completed' }]);
				}
				return defaultImpl(path, init);
			}
			if (path === '/admin/system/backup?id=5' && init?.method === 'DELETE') {
				return response({}, true, 200);
			}
			return defaultImpl(path, init);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('completed')).toBeInTheDocument();
		expect(screen.getByText('1.0 MB')).toBeInTheDocument();

		malformed = true;
		await fireEvent.click(screen.getByRole('button', { name: 'Delete backup #5' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete backup' }));
		const alert = await waitFor(() => {
			const node = document.querySelector('[data-backups-state="error"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(alert).toHaveTextContent('Could not load backups.');
		expect(screen.getByText('completed')).toBeInTheDocument();
		expect(screen.getByText('1.0 MB')).toBeInTheDocument();
		expect(screen.queryByText('No backups yet')).not.toBeInTheDocument();
	});

	it('unlocks the backup trigger after a failed POST and surfaces a retryable error', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let failStart = true;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/backup' && init?.method === 'POST') {
				if (failStart) throw new Error('backup start offline');
				return response({ run_id: 45, status: 'enqueued' }, true, 202);
			}
			if (path === '/admin/system/backup/list') {
				return response([{ id: 45, status: 'completed', blob_total_size: 0, created_at: '2026-07-03T11:58:00Z' }]);
			}
			return defaultImpl(path);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const button = await screen.findByRole('button', { name: 'Backup Now' });
		await fireEvent.click(button);
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not start a backup.');
		expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled();

		failStart = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Backup Now' }));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled());
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(await screen.findByText('0 B')).toBeInTheDocument();
	});

	it('preserves a prior backup-list error and its Retry control when starting a backup fails', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let listCalls = 0;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/backup/list') {
				listCalls += 1;
				if (listCalls === 1) throw new Error('backup list offline');
				return response([completedBackup]);
			}
			if (path === '/admin/system/backup' && init?.method === 'POST') {
				return response({ detail: 'backup start failed' }, false, 500);
			}
			return defaultImpl(path, init);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const listAlert = await waitFor(() => {
			const node = container.querySelector('[data-backups-state="error"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(listAlert).toHaveTextContent('Could not load backups.');

		await fireEvent.click(screen.getByRole('button', { name: 'Backup Now' }));
		const startAlert = await waitFor(() => {
			const node = container.querySelector('[data-backups-state="start-failed"]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(startAlert).toHaveTextContent('Could not start a backup.');
		const preservedListAlert = container.querySelector('[data-backups-state="error"]') as HTMLElement | null;
		expect(preservedListAlert).toBeTruthy();
		expect(preservedListAlert).toHaveTextContent('Could not load backups.');
		const retry = within(preservedListAlert as HTMLElement).getByRole('button', { name: 'Retry' });
		expect(retry).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled();
		expect(listCalls).toBe(1);

		await fireEvent.click(retry);
		await waitFor(() => expect(container.querySelector('[data-backups-state="error"]')).toBeNull());
		expect(listCalls).toBe(2);
		expect(screen.getByText('completed')).toBeInTheDocument();
	});

	it('keeps a running backup busy past 15 seconds and clears only after the list reports completed', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		const runningBackup = { ...completedBackup, id: 45, status: 'running', completed_at: null };
		let listData: unknown[] = [completedBackup];
		let unmount: (() => void) | undefined;
		try {
			mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
				if (path === '/admin/system/backup' && init?.method === 'POST') {
					return response({ run_id: 45, status: 'enqueued' }, true, 202);
				}
				if (path === '/admin/system/backup/list') return response(listData);
				return defaultImpl(path);
			});
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			allowAll();
			await screen.findByText('completed');

			listData = [runningBackup];
			await fireEvent.click(screen.getByRole('button', { name: 'Backup Now' }));
			await waitFor(() => expect(screen.getByRole('button', { name: 'Backing up...' })).toBeDisabled());
			expect(screen.getByText('running')).toBeInTheDocument();

			await vi.advanceTimersByTimeAsync(15000);
			expect(screen.getByRole('button', { name: 'Backing up...' })).toBeDisabled();
			expect(screen.getByText('running')).toBeInTheDocument();
			expect(screen.queryByText('completed')).not.toBeInTheDocument();

			listData = [{ ...completedBackup, id: 45 }];
			await vi.advanceTimersByTimeAsync(2000);
			await waitFor(() => expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled());
			expect(screen.getByText('completed')).toBeInTheDocument();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('keeps the accepted run busy when the list refresh fails and lets the operator check again', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let listCalls = 0;
		let unmount: (() => void) | undefined;
		try {
			mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
				if (path === '/admin/system/backup' && init?.method === 'POST') {
					return response({ run_id: 45, status: 'enqueued' }, true, 202);
				}
				if (path === '/admin/system/backup/list') {
					listCalls += 1;
					if (listCalls === 1) return response([completedBackup]);
					if (listCalls === 2) throw new Error('backup list offline');
					return response([{ ...completedBackup, id: 45 }]);
				}
				return defaultImpl(path);
			});
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			allowAll();
			await screen.findByText('completed');

			await fireEvent.click(screen.getByRole('button', { name: 'Backup Now' }));
			const checkAgain = await screen.findByRole('button', { name: 'Check again' });
			expect(screen.getByRole('button', { name: 'Backing up...' })).toBeDisabled();
			expect(screen.getByRole('alert')).toHaveTextContent('Could not load backups.');

			await fireEvent.click(checkAgain);
			await waitFor(() => expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled());
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
			expect(screen.getByText('completed')).toBeInTheDocument();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('keeps tracking the accepted backup while its run is missing from a delayed list and clears on confirmed completion', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let listData: unknown[] = [completedBackup];
		let unmount: (() => void) | undefined;
		try {
			mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
				if (path === '/admin/system/backup' && init?.method === 'POST') {
					return response({ run_id: 45, status: 'enqueued' }, true, 202);
				}
				if (path === '/admin/system/backup/list') return response(listData);
				return defaultImpl(path, init);
			});
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			allowAll();
			await screen.findByText('completed');

			// The accepted run 45 is absent from the list (only older completed run 5 exists).
			await fireEvent.click(screen.getByRole('button', { name: 'Backup Now' }));
			await waitFor(() => expect(screen.getByRole('button', { name: 'Backing up...' })).toBeDisabled());

			// A delayed empty list and an incomplete list must not clear the accepted backup guard.
			listData = [];
			await vi.advanceTimersByTimeAsync(6000);
			expect(screen.getByRole('button', { name: 'Backing up...' })).toBeDisabled();

			listData = [completedBackup];
			await vi.advanceTimersByTimeAsync(2000);
			expect(screen.getByRole('button', { name: 'Backing up...' })).toBeDisabled();

			// Only the confirmed terminal status of the accepted run clears tracking.
			listData = [{ ...completedBackup, id: 45 }];
			await vi.advanceTimersByTimeAsync(2000);
			await waitFor(() => expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled());
			expect(screen.getByText('completed')).toBeInTheDocument();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('keeps tracking an accepted backup with an unrecognized status until a terminal status is confirmed', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let listData: unknown[] = [completedBackup];
		let unmount: (() => void) | undefined;
		try {
			mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
				if (path === '/admin/system/backup' && init?.method === 'POST') {
					return response({ run_id: 45, status: 'enqueued' }, true, 202);
				}
				if (path === '/admin/system/backup/list') return response(listData);
				return defaultImpl(path, init);
			});
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			allowAll();
			await screen.findByText('completed');

			listData = [{ ...completedBackup, id: 45, status: 'mystery' }];
			await fireEvent.click(screen.getByRole('button', { name: 'Backup Now' }));
			await waitFor(() => expect(screen.getByRole('button', { name: 'Backing up...' })).toBeDisabled());
			expect(screen.getByText('mystery')).toBeInTheDocument();

			// An unrecognized status is unconfirmed, not terminal.
			await vi.advanceTimersByTimeAsync(4000);
			expect(screen.getByRole('button', { name: 'Backing up...' })).toBeDisabled();

			listData = [{ ...completedBackup, id: 45, status: 'failed' }];
			await vi.advanceTimersByTimeAsync(2000);
			await waitFor(() => expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled());
			expect(screen.getByText('failed')).toBeInTheDocument();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('treats a 2xx backup start without a readable run_id as unconfirmed, never polls forever, and leaves refresh recovery', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		const unreadableBody = {
			ok: true,
			status: 202,
			headers: new Headers(),
			json: async () => { throw new Error('invalid json'); },
			text: async () => 'not-json',
			blob: async () => new Blob(['']),
		};
		let postResponse: unknown = unreadableBody;
		let listCalls = 0;
		let unmount: (() => void) | undefined;
		try {
			mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
				if (path === '/admin/system/backup' && init?.method === 'POST') return postResponse;
				if (path === '/admin/system/backup/list') {
					listCalls += 1;
					return response([completedBackup]);
				}
				return defaultImpl(path, init);
			});
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			allowAll();
			await screen.findByText('completed');

			// Case 1: 2xx with an unreadable body.
			const listCallsBeforeFirst = listCalls;
			await fireEvent.click(screen.getByRole('button', { name: 'Backup Now' }));
			let unconfirmed = await waitFor(() => {
				const node = document.querySelector('[data-backups-state="start-unconfirmed"]');
				expect(node).toBeTruthy();
				return node as HTMLElement;
			});
			expect(unconfirmed).toHaveTextContent('could not be confirmed');
			expect(listCalls).toBe(listCallsBeforeFirst + 1);
			expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled();
			expect(screen.queryByRole('button', { name: 'Backing up...' })).not.toBeInTheDocument();

			// No 2s poll interval was started: advancing time must not read the list again.
			await vi.advanceTimersByTimeAsync(10000);
			expect(listCalls).toBe(listCallsBeforeFirst + 1);
			expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled();

			// The operator can refresh to recover; the unconfirmed alert clears on success.
			await fireEvent.click(within(unconfirmed).getByRole('button', { name: 'Refresh' }));
			await waitFor(() =>
				expect(document.querySelector('[data-backups-state="start-unconfirmed"]')).toBeNull()
			);
			expect(listCalls).toBe(listCallsBeforeFirst + 2);

			// Case 2: 2xx with a missing run_id.
			postResponse = response({ status: 'enqueued' }, true, 202);
			const listCallsBeforeSecond = listCalls;
			await fireEvent.click(screen.getByRole('button', { name: 'Backup Now' }));
			unconfirmed = await waitFor(() => {
				const node = document.querySelector('[data-backups-state="start-unconfirmed"]');
				expect(node).toBeTruthy();
				return node as HTMLElement;
			});
			expect(unconfirmed).toHaveTextContent('could not be confirmed');
			expect(listCalls).toBe(listCallsBeforeSecond + 1);
			expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled();
			expect(screen.queryByRole('button', { name: 'Backing up...' })).not.toBeInTheDocument();
			await vi.advanceTimersByTimeAsync(10000);
			expect(listCalls).toBe(listCallsBeforeSecond + 1);
			expect(screen.getByRole('button', { name: 'Backup Now' })).toBeEnabled();
			expect(document.querySelector('[data-backups-state="start-unconfirmed"]')).toBeTruthy();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('shows the delete target and keeps the record when DELETE returns the real 501', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let listCalls = 0;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/backup/list') { listCalls += 1; return response([completedBackup]); }
			if (path === '/admin/system/backup?id=5' && init?.method === 'DELETE') return errorResponse(501);
			return defaultImpl(path, init);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('completed')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Delete backup #5' }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('Delete this backup? This cannot be undone.');
		const target = dialog.querySelector('[data-delete-target="5"]');
		expect(target).toBeTruthy();
		expect(target?.textContent).toContain('Backup #5');
		expect(target?.textContent).toContain('1.0 MB');

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete backup' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(
			'Deleting backups is not available on this server yet.'
		);
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		expect(screen.getByText('completed')).toBeInTheDocument();
		expect(listCalls).toBe(1);
		expect(mocks.fetch).toHaveBeenCalledWith(
			'/admin/system/backup?id=5',
			expect.objectContaining({ method: 'DELETE', allowStatuses: [501] })
		);
	});

	const exportedConfig =
		'[{"key":"spam_purge_days", "value":9007199254740993, "description":"count"},{"key":"vacation_default_subject","value":"007","description":"literal"},{"key":"smtp_retry_max","value":"[ENCRYPTED]","description":"hidden"}]';

	it('exports the configuration and previews a selected import file before any request is sent', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await fireEvent.click(screen.getByRole('button', { name: 'Export Config' }));
		await waitFor(() => expect(mocks.download).toHaveBeenCalledWith(expect.any(Blob), 'mailserver-config.json'));

		const input = (await screen.findByLabelText('Import Config')) as HTMLInputElement;
		await waitFor(() => expect(input).toBeEnabled());
		expect(input).toHaveAttribute('type', 'file');
		expect(input.tabIndex).toBe(0);
		expect(input.getAttribute('style') ?? '').not.toContain('display');
		expect(screen.getByText(/Nothing is sent until you review and confirm/i)).toBeInTheDocument();

		await fireEvent.change(input, {
			target: { files: [new File([exportedConfig], 'good.json', { type: 'application/json' })], },
		});
		const review = await screen.findByRole('region', { name: 'Confirm configuration import' });
		expect(review).toHaveTextContent('good.json');
		expect(review).toHaveTextContent('Target: system configuration (format=export import)');
		expect(review).toHaveTextContent('Scope: keys supported by this server are imported');
		expect(screen.queryByText('Imported 2 settings, skipped 1.')).not.toBeInTheDocument();
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/system/config/import?format=export', expect.anything());

		await fireEvent.click(within(review).getByRole('button', { name: 'Confirm import' }));
		expect(await screen.findByText('Imported 2 settings, skipped 1.')).toBeInTheDocument();
		expect(
			screen.getByText(
				'Some settings were skipped. Correct the file or export a corrected configuration, then choose the file again.'
			)
		).toBeInTheDocument();
		const importCalls = mocks.fetch.mock.calls.filter(
			([path]) => path === '/admin/system/config/import?format=export'
		);
		expect(importCalls).toHaveLength(1);
		expect(importCalls[0][1]).toEqual(expect.objectContaining({ method: 'POST', body: exportedConfig }));
		expect(screen.queryByRole('region', { name: 'Confirm configuration import' })).not.toBeInTheDocument();
		expect(input.value).toBe('');
	});

	it('cancels a pending import without posting and returns focus to the file input', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const input = (await screen.findByLabelText('Import Config')) as HTMLInputElement;
		await waitFor(() => expect(input).toBeEnabled());
		await fireEvent.change(input, {
			target: { files: [new File(['[]'], 'cancel.json', { type: 'application/json' })] },
		});
		const review = await screen.findByRole('region', { name: 'Confirm configuration import' });
		expect(review).toHaveTextContent('cancel.json');
		await fireEvent.click(within(review).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('region', { name: 'Confirm configuration import' })).not.toBeInTheDocument();
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/system/config/import?format=export', expect.anything());
		expect(document.activeElement).toBe(input);
		expect(input.value).toBe('');
	});

	it('rejects malformed JSON locally and lets the corrected file be chosen again', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const input = (await screen.findByLabelText('Import Config')) as HTMLInputElement;
		await waitFor(() => expect(input).toBeEnabled());
		await fireEvent.change(input, {
			target: { files: [new File(['{bad'], 'config.json', { type: 'application/json' })] },
		});
		expect(await screen.findByRole('alert')).toHaveTextContent('Invalid JSON file: config.json');
		expect(screen.queryByRole('region', { name: 'Confirm configuration import' })).not.toBeInTheDocument();
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/system/config/import?format=export', expect.anything());
		// The input is cleared so choosing the same path again still fires change.
		expect(input.value).toBe('');

		await fireEvent.change(input, {
			target: { files: [new File([exportedConfig], 'config.json', { type: 'application/json' })] },
		});
		expect(await screen.findByRole('region', { name: 'Confirm configuration import' })).toHaveTextContent('config.json');
	});

	it('keeps the selected file after a failed import, retries safely, and confirms an all-imported result', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let failImport = true;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/config/import?format=export') {
				if (failImport) throw new Error('Request failed (500): internal stack detail');
				return response({ imported: 3, skipped: 0 });
			}
			return defaultImpl(path, init);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const input = (await screen.findByLabelText('Import Config')) as HTMLInputElement;
		await waitFor(() => expect(input).toBeEnabled());
		await fireEvent.change(input, {
			target: { files: [new File([exportedConfig], 'good.json', { type: 'application/json' })] },
		});
		const review = await screen.findByRole('region', { name: 'Confirm configuration import' });
		await fireEvent.click(within(review).getByRole('button', { name: 'Confirm import' }));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(
			'Import failed. Nothing is confirmed as imported; the selected file is kept so you can try again.'
		);
		expect(alert.textContent).not.toContain('internal stack detail');
		expect(screen.getByRole('region', { name: 'Confirm configuration import' })).toHaveTextContent('good.json');

		failImport = false;
		const retryReview = screen.getByRole('region', { name: 'Confirm configuration import' });
		await fireEvent.click(within(retryReview).getByRole('button', { name: 'Confirm import' }));
		expect(await screen.findByText('Imported 3 settings, skipped 0.')).toBeInTheDocument();
		expect(screen.getByText('All settings in the file were imported.')).toBeInTheDocument();
		expect(screen.queryByRole('region', { name: 'Confirm configuration import' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Confirm import' })).not.toBeInTheDocument();
		const importCalls = mocks.fetch.mock.calls.filter(
			([path]) => path === '/admin/system/config/import?format=export'
		);
		expect(importCalls).toHaveLength(2);
		expect(importCalls[1][1]).toEqual(expect.objectContaining({ method: 'POST', body: exportedConfig }));
	});

	it('keeps a confirmed import single-flight while the request is in flight', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let resolveImport!: (value: unknown) => void;
		const pending = new Promise((resolve) => {
			resolveImport = resolve;
		});
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/config/import?format=export') return pending;
			return defaultImpl(path, init);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const input = (await screen.findByLabelText('Import Config')) as HTMLInputElement;
		await waitFor(() => expect(input).toBeEnabled());
		await fireEvent.change(input, {
			target: { files: [new File([exportedConfig], 'good.json', { type: 'application/json' })] },
		});
		const review = await screen.findByRole('region', { name: 'Confirm configuration import' });
		await fireEvent.click(within(review).getByRole('button', { name: 'Confirm import' }));
		const busy = await within(review).findByRole('button', { name: 'Importing…' });
		expect(busy).toBeDisabled();
		await fireEvent.click(busy);
		resolveImport(response({ imported: 1, skipped: 0 }));
		expect(await screen.findByText('Imported 1 settings, skipped 0.')).toBeInTheDocument();
		expect(
			mocks.fetch.mock.calls.filter(([path]) => path === '/admin/system/config/import?format=export')
		).toHaveLength(1);
	});

	it('keeps the config import input disabled without system.config', async () => {
		await renderAsUser(Page, {}, { isAdmin: true });
		jmapSession.set({
			accounts: { a1: { name: 'admin@example.test', isPrimary: true } },
			primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
			capabilities: {
				'urn:ietf:params:jmap:core': {},
				'urn:setjoin:params:jmap:mail': {
					admin: {
						consoles: ['system', 'mail'],
						permissions: ['backup.write', 'mail.pipeline', 'system.upgrade'],
					},
				},
			},
		} as never);
		const input = await screen.findByLabelText('Import Config');
		await waitFor(() => expect(input).toBeDisabled());
	});

	it('closes the selected import prompt and blocks the POST when system.config is revoked mid-flow', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const input = (await screen.findByLabelText('Import Config')) as HTMLInputElement;
		await waitFor(() => expect(input).toBeEnabled());
		await fireEvent.change(input, {
			target: { files: [new File([exportedConfig], 'good.json', { type: 'application/json' })] },
		});
		const review = await screen.findByRole('region', { name: 'Confirm configuration import' });
		expect(within(review).getByRole('button', { name: 'Confirm import' })).toBeEnabled();

		setAdminPermissions(['backup.write', 'mail.pipeline', 'system.upgrade']);
		await waitFor(() =>
			expect(screen.queryByRole('region', { name: 'Confirm configuration import' })).not.toBeInTheDocument()
		);
		expect(input).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Confirm import' })).not.toBeInTheDocument();
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/system/config/import?format=export', expect.anything());
	});

	it('discards a pending file selection when system.config is revoked before the read resolves', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const input = (await screen.findByLabelText('Import Config')) as HTMLInputElement;
		await waitFor(() => expect(input).toBeEnabled());
		let resolveText!: (value: string) => void;
		const file = new File([''], 'good.json', { type: 'application/json' });
		Object.defineProperty(file, 'text', {
			value: () => new Promise<string>((resolve) => { resolveText = resolve; }),
		});
		await fireEvent.change(input, { target: { files: [file] } });

		setAdminPermissions(['backup.write', 'mail.pipeline', 'system.upgrade']);
		resolveText(exportedConfig);
		await waitFor(() => expect(input).toBeDisabled());
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(screen.queryByRole('region', { name: 'Confirm configuration import' })).not.toBeInTheDocument();
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/system/config/import?format=export', expect.anything());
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

	it('persists branding, shows staged version guidance, and keeps destructive backup confirmation', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByLabelText('Brand name')).toHaveValue('Acme'));
		await fireEvent.input(screen.getByLabelText('Brand name'), { target: { value: 'New Brand' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save Branding' }));
		await waitFor(() => expect(mocks.fetch).toHaveBeenCalledWith('/admin/branding', expect.objectContaining({ method: 'POST', body: expect.any(FormData) })));

		expect(screen.getByText('Advisory expired')).toBeInTheDocument();
		expect(screen.getByText('1.3.0')).toBeInTheDocument();
		expect(screen.getByText(/setjoinctl upgrade/)).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Analyze' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Apply Upgrade' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Rollback' })).not.toBeInTheDocument();
		expect(mocks.fetch.mock.calls.some(([path]) => path.startsWith('/admin/system/upgrade'))).toBe(false);

		await fireEvent.click(screen.getByRole('button', { name: 'Delete backup #5' }));
		const deleteDialog = await screen.findByRole('dialog');
		expect(deleteDialog).toHaveTextContent('Delete this backup? This cannot be undone.');
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Cancel' }));
		expect(mocks.fetch).not.toHaveBeenCalledWith(expect.stringContaining('/admin/system/backup?id=5'), expect.anything());

		await fireEvent.click(screen.getByRole('button', { name: 'Delete backup #5' }));
		const confirmDeleteDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(confirmDeleteDialog).getByRole('button', { name: 'Delete backup' }));
		await waitFor(() => expect(mocks.fetch).toHaveBeenCalledWith(expect.stringContaining('/admin/system/backup?id=5'), expect.objectContaining({ method: 'DELETE' })));
	});

	it('keeps unsaved branding changes on a failed save and confirms the saved value after retry', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let failSave = true;
		let confirmedName = 'Acme';
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/branding' && init?.method === 'POST') {
				if (failSave) throw new Error('Request failed (500)');
				confirmedName = 'New Brand';
				return response({});
			}
			if (path === '/admin/branding') return response({ name: confirmedName, logoUrl: '' });
			return defaultImpl(path, init);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByLabelText('Brand name')).toHaveValue('Acme'));
		await fireEvent.input(screen.getByLabelText('Brand name'), { target: { value: 'New Brand' } });
		expect(document.querySelector('[data-brand-dirty="true"]')).toBeTruthy();

		await fireEvent.click(screen.getByRole('button', { name: 'Save Branding' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(
			'Could not confirm all branding changes. Your edits are still here. Check them and choose Save Branding again.'
		);
		expect(screen.getByLabelText('Brand name')).toHaveValue('New Brand');
		expect(document.querySelector('[data-brand-dirty="true"]')).toBeTruthy();
		expect(screen.queryByText('Branding saved.')).not.toBeInTheDocument();

		failSave = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Save Branding' }));
		expect(await screen.findByText('Branding saved.')).toBeInTheDocument();
		await waitFor(() => expect(screen.getByLabelText('Brand name')).toHaveValue('New Brand'));
		expect(document.querySelector('[data-brand-dirty="true"]')).toBeNull();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('retains a logo-only draft when the old URL survives and resends it on retry', async () => {
		vi.stubGlobal('URL', class extends URL {
			static createObjectURL() { return 'blob:preview'; }
		});
		const original = mocks.fetch.getMockImplementation()!;
		const uploads: FormData[] = [];
		let logoUrl = '/old.png';
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path !== '/admin/branding') return original(path, init);
			if (init?.method === 'POST') uploads.push(init.body as FormData);
			return response({ name: 'Acme', logoUrl });
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByLabelText('Brand name')).toHaveValue('Acme'));
		const logo = new File(['image'], 'new.png', { type: 'image/png' });
		await fireEvent.change(screen.getByLabelText('Logo'), { target: { files: [logo] } });
		const save = screen.getByRole('button', { name: 'Save Branding' });
		await fireEvent.click(save);
		await waitFor(() => expect(document.querySelector('[data-branding-state="save-failed"]')).toBeTruthy());
		expect(document.querySelector('[data-brand-dirty="true"]')).toBeTruthy();
		expect(screen.getByAltText('Logo preview')).toHaveAttribute('src', 'blob:preview');
		expect(screen.queryByText('Branding saved.')).toBeNull();

		logoUrl = '/blob/branding/logo';
		await fireEvent.click(save);
		expect(await screen.findByText('Branding saved.')).toBeInTheDocument();
		expect(uploads.map(form => (form.get('logo') as File).name)).toEqual(['new.png', 'new.png']);
		expect(document.querySelector('[data-brand-dirty="false"]')).toBeTruthy();
		expect(screen.getByAltText('Logo preview')).toHaveAttribute('src', logoUrl);
	});

	it('keeps the branding draft until a valid matching read-back confirms the save', async () => {
		const original = mocks.fetch.getMockImplementation()!;
		let current: unknown = { name: 'Acme', logoUrl: '' };
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path !== '/admin/branding') return original(path, init);
			return response(init?.method === 'POST' ? { status: 'ok' } : current);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const name = await screen.findByLabelText('Brand name');
		await waitFor(() => expect(name).toHaveValue('Acme'));
		await fireEvent.input(name, { target: { value: 'New Brand' } });
		for (const receipt of [current, {}]) {
			current = receipt;
			await fireEvent.click(screen.getByRole('button', { name: 'Save Branding' }));
			await waitFor(() => expect(document.querySelector('[data-branding-state="save-failed"]')).toBeTruthy());
			expect(name).toHaveValue('New Brand');
			expect(document.querySelector('[data-brand-dirty="true"]')).toBeTruthy();
			expect(screen.queryByText('Branding saved.')).toBeNull();
		}
		current = { name: 'New Brand', logoUrl: '' };
		await fireEvent.click(screen.getByRole('button', { name: 'Save Branding' }));
		expect(await screen.findByText('Branding saved.')).toBeInTheDocument();
		await fireEvent.input(name, { target: { value: 'Next draft' } });
		expect(screen.queryByText('Branding saved.')).toBeNull();
	});

	it('reports a branding load failure instead of presenting defaults as confirmed, and retries', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let failLoad = true;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/branding') {
				if (failLoad) throw new Error('Request failed (500)');
				return response({ name: 'Acme', logoUrl: '/logo.png' });
			}
			return defaultImpl(path, init);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(
			'Could not load the current branding. The values shown may be defaults.'
		);
		expect(screen.getByLabelText('Brand name')).toHaveValue('SetJoin');
		failLoad = false;
		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByLabelText('Brand name')).toHaveValue('Acme'));
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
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
		await fireEvent.click(within(haDialog).getByRole('button', { name: 'Review deployment targets' }));
		expect(within(haDialog).getByText('Enter exactly two standby IPs.')).toBeInTheDocument();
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
		await fireEvent.click(within(reopened).getByRole('button', { name: 'Review deployment targets' }));
		expect(reopened).toHaveTextContent('Primary (read/write) · 10.0.0.1');
		expect(reopened).toHaveTextContent('Standby (read-only) · 10.0.0.3');
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/deploy/start', expect.anything());
		await fireEvent.click(within(reopened).getByRole('button', { name: 'Confirm deployment' }));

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

	it('rejects duplicate HA targets and blocks a reviewed start when another job is active', async () => {
		const original = mocks.fetch.getMockImplementation()!;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) =>
			path === '/admin/deploy/status' ? response({ status: 'verifying' }) : original(path, init));
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await fireEvent.click(screen.getByRole('button', { name: 'Enable HA' }));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.input(dialog.getByLabelText('Primary node IP (this server)'), { target: { value: 'a.test' } });
		await fireEvent.input(dialog.getByLabelText('SSH private key'), { target: { value: 'mock-key' } });
		const standby = dialog.getByLabelText('Standby server IPs (comma-separated)');
		const review = dialog.getByRole('button', { name: 'Review deployment targets' });
		await fireEvent.input(standby, { target: { value: 'A.test:22, b.test' } });
		await fireEvent.click(review);
		expect(dialog.getByText(/Duplicate host: A.test:22/)).toBeInTheDocument();
		await fireEvent.input(standby, { target: { value: 'b.test, c.test' } });
		await fireEvent.click(review);
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm deployment' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('Deployment cannot start');
		await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/deploy/start', expect.anything());
	});

	async function reviewHA() {
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await fireEvent.click(screen.getByRole('button', { name: 'Enable HA' }));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.input(dialog.getByLabelText('Primary node IP (this server)'), { target: { value: 'a.test' } });
		await fireEvent.input(dialog.getByLabelText('Standby server IPs (comma-separated)'), {
			target: { value: 'b.test, c.test' },
		});
		await fireEvent.input(dialog.getByLabelText('SSH private key'), { target: { value: 'mock-key' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Review deployment targets' }));
		return dialog;
	}

	it.each(['cancel', 'revoke'])('discards pending HA preflight after %s', async (action) => {
		const dialog = await reviewHA();
		let finish!: (result: ReturnType<typeof response>) => void;
		const pending = new Promise<ReturnType<typeof response>>(resolve => { finish = resolve; });
		mocks.fetch.mockReturnValueOnce(pending);
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm deployment' }));
		expect(mocks.fetch).toHaveBeenLastCalledWith('/admin/deploy/status');
		if (action === 'cancel') await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
		else setAdminPermissions(['system.config']);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		allowAll();
		await fireEvent.click(screen.getByRole('button', { name: 'Enable HA' }));
		finish(response({ status: '' }));
		await new Promise(resolve => setTimeout(resolve, 0));
		expect(screen.getByLabelText('SSH private key')).toHaveValue('');
		expect(mocks.fetch).not.toHaveBeenCalledWith('/admin/deploy/start', expect.anything());
	});

	it('reports a competing start after an idle HA preflight without claiming acceptance', async () => {
		const dialog = await reviewHA();
		mocks.fetch.mockResolvedValueOnce(response({ status: '' })).mockResolvedValueOnce(errorResponse(409));
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm deployment' }));
		expect(await screen.findByText(/Status: Deployment cannot start/)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Enable HA' })).toBeEnabled();
		expect(mocks.fetch.mock.calls.filter(([path]) => path === '/admin/deploy/start')).toHaveLength(1);
	});

	it.each([
		{ code: 200, body: {} },
		{ code: 200, body: { status: 'deploying' } },
		{ code: 204, body: null },
		{ code: 202, body: { status: 'done' } }
	])('checks HA status without claiming acceptance for $code $body', async ({ code, body }) => {
		const dialog = await reviewHA();
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		mocks.fetch.mockResolvedValueOnce(response({ status: '' }))
			.mockResolvedValueOnce(response(body, true, code));
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm deployment' }));
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByText('Status: Deployment status is unknown')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Enable HA' })).toBeDisabled();
		mocks.fetch.mockResolvedValueOnce(response({ status: 'done' }));
		await vi.advanceTimersByTimeAsync(5000);
		expect(screen.getByText('Status: done')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Enable HA' })).toBeEnabled();
	});

	it.each(['done', 'failed', 'resumed'])('tracks HA through idle snapshots until %s', async (outcome) => {
		const dialog = await reviewHA();
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm deployment' }));
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByText('Status: Deployment started')).toBeInTheDocument();
		for (const status of ['', 'config', 'verifying']) {
			mocks.fetch.mockResolvedValueOnce(response({ status }));
			await vi.advanceTimersByTimeAsync(5000);
			expect(screen.getByRole('button', { name: 'Deploying...' })).toBeDisabled();
			expect(screen.getByText(status === 'verifying' ? 'Status: verifying'
				: 'Status: Deployment status is unknown')).toBeInTheDocument();
		}
		mocks.fetch.mockResolvedValueOnce(response({ status: outcome }));
		await vi.advanceTimersByTimeAsync(5000);
		if (outcome === 'resumed') {
			expect(screen.getByText(/Previous deployment was interrupted/)).toHaveTextContent('deployment wizard');
		} else {
			expect(screen.getByText('Status: ' + outcome)).toBeInTheDocument();
		}
		expect(screen.getByRole('button', { name: 'Enable HA' })).toBeEnabled();
		await vi.advanceTimersByTimeAsync(10000);
		expect(mocks.fetch.mock.calls.filter(([path]) => path === '/admin/deploy/status')).toHaveLength(5);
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
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Review deployment targets' }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm deployment' }));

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
			if (path === '/admin/health') return response(healthPayload);
			if (path === '/admin/system/config/import?format=export') return response({ imported: 2, skipped: 1 });
			if (path === '/admin/system/backup/list') throw Object.assign(new Error('Request failed (503)'), { status: 503, requestId: 'req-sys-503' });
			if (path === '/admin/system/version') return response({ version: '1.2.3', stagedVersion: '1.3.0', advisory: { status: 'stale', latestVersion: null, publishedAt: null, expiresAt: null } });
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
			if (path === '/admin/health') return response({ status: 'ok', checks: [] });
			if (path === '/admin/system/config/import?format=export') return response({ imported: 2, skipped: 1 });
			if (path === '/admin/system/backup/list') throw Object.assign(new Error('Request failed (404)'), { status: 404 });
			if (path === '/admin/system/version') return response({});
			if (path.includes('config?prefix=')) return response([]);
			return response({});
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() => expect(screen.getByText('功能已关闭')).toBeInTheDocument());
		expect(screen.getByRole('link', { name: '打开功能开关' })).toHaveAttribute('href', '/admin/features');
	});

	it('keeps the system page usable and retries an embedded server version failure', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let failVersion = true;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/version') {
				if (failVersion) throw new Error('version offline');
				return response({
					version: '1.2.3', stagedVersion: null,
					advisory: { status: 'update_available', latestVersion: '1.3.0', publishedAt: null, expiresAt: null },
				});
			}
			return defaultImpl(path, init);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('Server version unavailable')).toBeVisible();
		expect(await screen.findByText('enforced')).toBeInTheDocument();
		const section = container.querySelector('[data-server-version]') as HTMLElement;
		expect(section).toBeTruthy();

		failVersion = false;
		await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Update available')).toBeVisible();
		expect(screen.queryByText('Server version unavailable')).toBeNull();
	});

	it('rejects a malformed server version payload instead of accepting it as confirmed data', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let malformed = true;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/version') {
				if (malformed) {
					return response({
						version: '1.2.3',
						stagedVersion: null,
						advisory: null,
					});
				}
				return response({
					version: '1.2.3',
					stagedVersion: '1.3.0',
					advisory: { status: 'update_available', latestVersion: '1.3.0', publishedAt: null, expiresAt: null },
				});
			}
			return defaultImpl(path, init);
		});
		const { container } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		const section = await waitFor(() => {
			const node = container.querySelector('[data-server-version]');
			expect(node).toBeTruthy();
			return node as HTMLElement;
		});
		expect(section).toHaveAttribute('data-server-version-state', 'refresh-failed');
		expect(await screen.findByText('Server version unavailable')).toBeVisible();
		expect(container.querySelector('[data-release-data-at]')).toBeNull();

		malformed = false;
		await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Update available')).toBeVisible();
		expect(container.querySelector('[data-release-data-at]')).toBeTruthy();
	});

	it('ignores a pending version response and skips schema drift after unmount', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let resolveVersion!: (value: unknown) => void;
		const pendingVersion = new Promise((resolve) => { resolveVersion = resolve; });
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/version') return pendingVersion;
			return defaultImpl(path, init);
		});
		const { unmount } = await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		await waitFor(() =>
			expect(mocks.fetch.mock.calls.some(([path]) => path === '/admin/system/version')).toBe(true)
		);
		unmount();
		resolveVersion(response({
			version: '1.2.3',
			stagedVersion: null,
			advisory: { status: 'current', latestVersion: '1.2.3', publishedAt: null, expiresAt: null },
		}));
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(mocks.fetch.mock.calls.map(([path]) => path)).not.toContain('/admin/system/schema-version');
	});

	it('keeps the delete target on a rejected DELETE, keeps the original record, and retries the same backup', async () => {
		const defaultImpl = mocks.fetch.getMockImplementation()!;
		let rejectDelete = true;
		let deleteCalls = 0;
		let listCalls = 0;
		mocks.fetch.mockImplementation(async (path: string, init?: RequestInit) => {
			if (path === '/admin/system/backup/list') {
				listCalls += 1;
				return response(listCalls === 1 ? [completedBackup] : []);
			}
			if (path === '/admin/system/backup?id=5' && init?.method === 'DELETE') {
				deleteCalls += 1;
				if (rejectDelete) {
					throw Object.assign(new Error('Request failed (409)'), { status: 409 });
				}
				return response({}, true, 200);
			}
			return defaultImpl(path, init);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowAll();
		expect(await screen.findByText('completed')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Delete backup #5' }));
		const dialog = await screen.findByRole('dialog');
		const target = dialog.querySelector('[data-delete-target="5"]');
		expect(target?.textContent).toContain('Backup #5');
		expect(target?.textContent).toMatch(/2026/);
		expect(target?.textContent).toContain('1.0 MB');

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete backup' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('Failed to delete backup');
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		expect(screen.getByText('completed')).toBeInTheDocument();
		expect(listCalls).toBe(1);

		rejectDelete = false;
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete backup' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(await screen.findByText('No backups yet')).toBeInTheDocument();
		expect(deleteCalls).toBe(2);
		expect(listCalls).toBe(2);
	});
});

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { tick } from 'svelte';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';

const api = vi.hoisted(() => ({ status: vi.fn(), start: vi.fn(), list: vi.fn(), get: vi.fn(), reconcile: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
	adminStorageStatus: api.status, adminStorageDRScanStart: api.start,
	adminStorageDRScanList: api.list, adminStorageDRScanGet: api.get,
	adminStorageDRScanReconcile: api.reconcile
}));
import Page from './+page.svelte';

const status = {
	objects: { count: 1200 }, usage: { size: 4096 }, buckets: { count: 2 },
	mode: 'distributed', version: '4.40', deploymentID: 'dep-1',
	backend: { type: 1, onlineDisks: 3, offlineDisks: 1, standardParity: 2 },
	healing: { scannedItems: 7, healDisks: ['disk-1'] },
	pools: [{ index: 1, objects: 1200, sets: 2, rawUsage: 4096, rawCapacity: 8192 }],
	servers: [{ endpoint: 'storage:9000', state: 'online', poolNumber: 1, drives: [{ endpoint: '/data', state: 'ok', used: 4096, total: 8192 }] }]
};
const completed = {
	id: 4, status: 'completed', totalScanned: 10, orphanedCount: 2, missingCount: 1,
	reimportedCount: 0, startedAt: '2026-07-20T00:00:00Z',
	details: [{ sha256: 'abc', issue: 'orphaned', size: 12 }, { sha256: 'def', issue: 'missing' }]
};

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['reports.read', 'system.config'] } } } } as never);
}
async function renderPage() {
	const r = await renderAsUser(Page, {}, { isAdmin: true }); grant();
	await waitFor(() => expect(screen.queryByText('Loading cluster status…')).not.toBeInTheDocument());
	return r;
}

describe('admin storage workflows', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		api.get.mockReset(); api.list.mockReset();
		api.status.mockResolvedValue(status); api.list.mockResolvedValue([completed]);
		api.start.mockResolvedValue({ id: 9 }); api.get.mockResolvedValue({ ...completed, id: 9, status: 'running', orphanedCount: 0, missingCount: 0, details: [] });
		api.reconcile.mockResolvedValue({ reimported: 2 });
		vi.stubGlobal('confirm', vi.fn(() => { throw new Error('confirm() must not be called'); }));
	});
	afterEach(() => { setLocale('en'); vi.unstubAllGlobals(); resetStores(); });

	it('renders cluster capacity, healing, pools, disks, and refreshes', async () => {
		await renderPage();
		expect(screen.getByText('1,200')).toBeInTheDocument();
		expect(screen.getByText('distributed')).toBeInTheDocument();
		expect(screen.getByText(/disk-1/)).toBeInTheDocument();
		expect(screen.getByText(/storage:9000/)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
	});

	it('shows completed scan evidence, opens details, and reconciles via Dialog confirmation', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
		expect(screen.getByText('#4')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Details' }));
		expect(screen.getByText('abc')).toBeInTheDocument();
		expect(screen.getByText('def')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Reconcile' }));
		const cancelDialog = await screen.findByRole('dialog');
		expect(cancelDialog).toHaveTextContent('Re-import 2 orphaned objects into the blobs table?');
		await fireEvent.click(within(cancelDialog).getByRole('button', { name: 'Cancel' }));
		expect(api.reconcile).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Reconcile' }));
		const confirmDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(confirmDialog).getByRole('button', { name: 'Reconcile' }));
		await waitFor(() => expect(api.reconcile).toHaveBeenCalledWith(4));
	});

	it('starts a DR scan and renders progress while preventing duplicates', async () => {
		const running = { ...completed, id: 9, status: 'running', orphanedCount: 0, missingCount: 0, details: [] };
		api.list.mockResolvedValueOnce([]).mockResolvedValue([running]);
		api.get.mockResolvedValue(running);
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
		const start = screen.getByRole('button', { name: 'Start DR scan' });
		await waitFor(() => expect(start).toBeEnabled());
		await fireEvent.click(start);
		await waitFor(() => expect(api.start).toHaveBeenCalled());
		await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
		expect(start).toBeDisabled();
	});

	it('surfaces status and scan failures', async () => {
		api.status.mockRejectedValueOnce(new Error('status unavailable'));
		api.list.mockRejectedValueOnce(new Error('scan unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('scan unavailable'));
		expect(screen.queryByText('Loading cluster status…')).not.toBeInTheDocument();
	});

	it('renders actionable Service-Unavailable state with Retry and x-request-id on 503 (EN & ZH) without stuck spinner', async () => {
		const err503 = Object.assign(new Error('Request failed (503)'), { status: 503, requestId: 'req-storage-503' });
		api.status.mockRejectedValueOnce(err503);
		api.list.mockResolvedValueOnce([]);
		const { unmount } = await renderAsUser(Page, {}, { isAdmin: true });
		grant();

		await waitFor(() => expect(screen.getByText('Service temporarily unavailable')).toBeInTheDocument());
		expect(screen.queryByText('Loading cluster status…')).not.toBeInTheDocument();
		expect(screen.queryByText(/Request failed \(503\)/)).not.toBeInTheDocument();
		expect(screen.getByText('req-storage-503')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
		unmount();

		setLocale('zh');
		api.status.mockRejectedValueOnce(Object.assign(new Error('Request failed (404)'), { status: 404 }));
		api.list.mockResolvedValueOnce([]);
		await renderAsUser(Page, {}, { isAdmin: true });
		grant();
		await waitFor(() => expect(screen.getByText('功能已关闭')).toBeInTheDocument());
		expect(screen.getByRole('link', { name: '打开功能开关' })).toHaveAttribute('href', '/admin/features');
	});

	it('keeps tracking the running scan when older completed scan details are opened', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running = { ...completed, id: 9, status: 'running', totalScanned: 10, orphanedCount: 0, missingCount: 0, details: [] };
			api.list.mockResolvedValue([completed, running]);
			api.get.mockResolvedValueOnce({ ...running, totalScanned: 25 });
			const rendered = await renderPage();
			unmount = rendered.unmount;
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();

			const oldRow = screen.getByText('#4').closest('tr');
			if (!oldRow) throw new Error('expected completed scan row');
			await fireEvent.click(within(oldRow).getByRole('button', { name: 'Details' }));
			expect(screen.getByText('abc')).toBeInTheDocument();
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			expect(await screen.findByText(/25 objects/)).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
			expect(api.start).not.toHaveBeenCalled();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('keeps a failed scan poll visible after an unrelated status refresh succeeds', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running = { ...completed, id: 9, status: 'running', totalScanned: 40, orphanedCount: 0, missingCount: 0, details: [] };
			api.list.mockResolvedValue([running]);
			api.get.mockRejectedValueOnce(new Error('scan poll interrupted'));
			const rendered = await renderPage();
			unmount = rendered.unmount;
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			await vi.advanceTimersByTimeAsync(3000);
			const pollAlert = await screen.findByRole('alert');
			expect(pollAlert).toHaveTextContent(/scan|poll|refresh|update/i);
			expect(screen.getByText(/40 objects/)).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();

			api.status.mockResolvedValueOnce({ ...status, objects: { count: 1500 } });
			await fireEvent.click(screen.getByRole('tab', { name: 'Cluster status' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			await waitFor(() => expect(screen.getByText('1,500')).toBeInTheDocument());

			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(await screen.findByRole('alert')).toHaveTextContent(/scan|poll|refresh|update/i);
			expect(screen.getByText(/40 objects/)).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	function deferred<T>() {
		let resolve!: (value: T) => void;
		const promise = new Promise<T>((res) => {
			resolve = res;
		});
		return { promise, resolve };
	}

	function getScanRow(id: number): HTMLElement {
		const row = screen.getByText(`#${id}`).closest('tr');
		if (!row) throw new Error(`expected scan row #${id}`);
		return row as HTMLElement;
	}

	function setMailPermissions(permissions: string[]) {
		jmapSession.set({
			accounts: {},
			primaryAccounts: {},
			capabilities: {
				'urn:setjoin:params:jmap:mail': {
					admin: { consoles: ['mail'], permissions }
				}
			}
		} as never);
	}

	it('loads omitted scan details by id and ignores stale responses after switching or closing', async () => {
		const first4 = deferred<typeof completed>();
		const second4 = deferred<typeof completed>();
		const fifth = deferred<typeof completed>();
		let fourthRequests = 0;
		const scan4 = {
			id: 4, status: 'completed', totalScanned: 11, orphanedCount: 2,
			missingCount: 1, reimportedCount: 0, startedAt: '2026-08-01T00:00:00Z'
		};
		const scan5 = {
			id: 5, status: 'completed', totalScanned: 13, orphanedCount: 1,
			missingCount: 0, reimportedCount: 2, startedAt: '2026-08-02T00:00:00Z'
		};
		const detail4 = '4'.repeat(64);
		const detail5 = '5'.repeat(64);
		const lateDetail4 = 'a'.repeat(64);
		api.list.mockResolvedValue([scan4, scan5]);
		api.get.mockImplementation((id: number) => {
			if (id === 4) {
				fourthRequests += 1;
				return fourthRequests === 1 ? first4.promise : second4.promise;
			}
			if (id === 5) return fifth.promise;
			return Promise.reject(new Error(`unexpected scan id ${id}`));
		});

		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
		await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Details' }));
		await waitFor(() => expect(api.get).toHaveBeenNthCalledWith(1, 4));
		expect(screen.getByText('Scan #4 details')).toBeInTheDocument();

		await fireEvent.click(within(getScanRow(5)).getByRole('button', { name: 'Details' }));
		await waitFor(() => expect(api.get).toHaveBeenNthCalledWith(2, 5));
		fifth.resolve({ ...scan5, details: [{ sha256: detail5, issue: 'orphaned', size: 18 }] });
		expect(await screen.findByText(detail5)).toBeInTheDocument();

		first4.resolve({ ...scan4, details: [{ sha256: detail4, issue: 'orphaned', size: 12 }] });
		await tick();
		expect(screen.getByText('Scan #5 details')).toBeInTheDocument();
		expect(screen.getByText(detail5)).toBeInTheDocument();
		expect(screen.queryByText(detail4)).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
		expect(screen.queryByText('Scan #5 details')).not.toBeInTheDocument();
		await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Details' }));
		await waitFor(() => expect(api.get).toHaveBeenNthCalledWith(3, 4));
		await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
		second4.resolve({ ...scan4, details: [{ sha256: lateDetail4, issue: 'missing', size: 9 }] });
		await tick();
		expect(screen.queryByText('Scan #4 details')).not.toBeInTheDocument();
		expect(screen.queryByText(lateDetail4)).not.toBeInTheDocument();
	});

	it('lets reports.read inspect completed scan history while scan start remains tied to system.config', async () => {
		const historyDetail = deferred<typeof completed>();
		const scan4 = {
			id: 4, status: 'completed', totalScanned: 11, orphanedCount: 2,
			missingCount: 1, reimportedCount: 0, startedAt: '2026-08-01T00:00:00Z'
		};
		const detail4 = 'd'.repeat(64);
		api.list.mockResolvedValue([scan4]);
		api.get.mockReturnValue(historyDetail.promise);
		const { unmount } = await renderAsUser(Page, {}, { isAdmin: true });
		setMailPermissions(['reports.read']);
		await waitFor(() => expect(screen.queryByText('Loading cluster status…')).not.toBeInTheDocument());

		await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
		const start = screen.getByRole('button', { name: 'Start DR scan' });
		expect(start).toBeDisabled();
		await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Details' }));
		await waitFor(() => expect(api.get).toHaveBeenCalledWith(4));
		historyDetail.resolve({ ...scan4, details: [{ sha256: detail4, issue: 'missing', size: 7 }] });
		expect(await screen.findByText(detail4)).toBeInTheDocument();
		expect(start).toBeDisabled();

		setMailPermissions(['reports.read', 'system.config']);
		await waitFor(() => expect(start).toBeEnabled());
		unmount();
	});

	it('recovers tracking of running scan 9 after a failed poll and manual retry without starting a scan', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const history = {
				id: 4, status: 'completed', totalScanned: 11, orphanedCount: 2,
				missingCount: 1, reimportedCount: 0, startedAt: '2026-08-01T00:00:00Z'
			};
			const running = {
				id: 9, status: 'running', totalScanned: 40, orphanedCount: 0,
				missingCount: 0, reimportedCount: 0, startedAt: '2026-08-03T00:00:00Z'
			};
			api.list.mockResolvedValue([history, running]);
			api.get
				.mockRejectedValueOnce(new Error('scan poll interrupted'))
				.mockResolvedValueOnce({ ...running, totalScanned: 55 })
				.mockResolvedValueOnce({ ...running, totalScanned: 70 });
			const rendered = await renderPage();
			unmount = rendered.unmount;
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			const start = screen.getByRole('button', { name: 'Start DR scan' });
			expect(screen.getByRole('progressbar')).not.toHaveAttribute('aria-valuenow');
			expect(start).toBeDisabled();

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent(/running/i);
			expect(alert).toHaveTextContent(/updated|confirmed/i);
			expect(screen.getByText(/40 objects/)).toBeInTheDocument();
			expect(start).toBeDisabled();

			await fireEvent.click(within(alert).getByRole('button', { name: /retry/i }));
			await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
			expect(api.get).toHaveBeenNthCalledWith(2, 9);
			expect(await screen.findByText(/55 objects/)).toBeInTheDocument();
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
			expect(start).toBeDisabled();

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledTimes(3));
			expect(api.get).toHaveBeenNthCalledWith(3, 9);
			expect(await screen.findByText(/70 objects/)).toBeInTheDocument();
			expect(api.start).not.toHaveBeenCalled();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it.each(['completed', 'failed'] as const)('stops polling when scan 9 reaches %s and keeps the final result consistent', async (terminalStatus) => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const history = {
				id: 4, status: 'completed', totalScanned: 11, orphanedCount: 2,
				missingCount: 1, reimportedCount: 0, startedAt: '2026-08-01T00:00:00Z'
			};
			const running = {
				id: 9, status: 'running', totalScanned: 21, orphanedCount: 0,
				missingCount: 0, reimportedCount: 0, startedAt: '2026-08-03T00:00:00Z'
			};
			const finalListRow = {
				id: 9, status: terminalStatus, totalScanned: 37, orphanedCount: 3,
				missingCount: 1, reimportedCount: 0, startedAt: running.startedAt
			};
			const finalDetail = {
				...finalListRow,
				details: [{ sha256: '9'.repeat(64), issue: 'orphaned', size: 42 }]
			};
			api.list.mockResolvedValueOnce([history, running]).mockResolvedValue([history, finalListRow]);
			api.get.mockResolvedValue(finalDetail);
			const rendered = await renderPage();
			unmount = rendered.unmount;
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			expect(screen.getByRole('progressbar')).not.toHaveAttribute('aria-valuenow');

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			await waitFor(() => expect(screen.getByText('Scan #9 details')).toBeInTheDocument());
			await waitFor(() => {
				const row9 = getScanRow(9);
				expect(within(row9).getByText(terminalStatus)).toBeInTheDocument();
				expect(within(row9).getByText('37')).toBeInTheDocument();
			});
			expect(screen.getByText('9'.repeat(64))).toBeInTheDocument();
			const callsAtTerminal = api.get.mock.calls.length;

			await vi.advanceTimersByTimeAsync(9000);
			expect(api.get).toHaveBeenCalledTimes(callsAtTerminal);
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});
});

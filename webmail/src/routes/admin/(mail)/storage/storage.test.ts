import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { tick } from 'svelte';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';
import { page } from '$app/state';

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
function setPageSearch(search: string) {
	(page.url as { searchParams: URLSearchParams }).searchParams = new URLSearchParams(search);
}
async function renderPage() {
	const r = await renderAsUser(Page, {}, { isAdmin: true }); grant();
	await waitFor(() => expect(screen.queryByText('Loading cluster status…')).not.toBeInTheDocument());
	return r;
}

describe('admin storage workflows', () => {
	beforeEach(() => {
		resetStores(); vi.clearAllMocks();
		setPageSearch('');
		window.history.replaceState(null, '', '/');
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
		let reject!: (reason?: unknown) => void;
		const promise = new Promise<T>((res, rej) => {
			resolve = res;
			reject = rej;
		});
		return { promise, resolve, reject };
	}

	function makeRunning(id: number, totalScanned = 20) {
		return {
			...completed, id, status: 'running' as const, totalScanned,
			orphanedCount: 0, missingCount: 0, reimportedCount: 0, details: []
		};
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

	it.each([401, 403] as const)('clears sensitive data and stops polling when a closed detail read is rejected with %s', async (statusCode) => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 20);
			const scan4 = {
				id: 4, status: 'completed' as const, totalScanned: 11, orphanedCount: 2,
				missingCount: 1, reimportedCount: 0, startedAt: '2026-08-01T00:00:00Z'
			};
			const pendingDetail = deferred<typeof completed>();
			api.list.mockResolvedValue([scan4, running9]);
			api.get.mockReturnValue(pendingDetail.promise);
			const rendered = await renderPage();
			unmount = rendered.unmount;
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Details' }));
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(4));
			expect(screen.getByText('Scan #4 details')).toBeInTheDocument();

			await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
			expect(screen.queryByText('Scan #4 details')).not.toBeInTheDocument();

			pendingDetail.reject(Object.assign(new Error('access revoked'), { status: statusCode }));
			await waitFor(() => expect(screen.getByText('Access to storage reports is unavailable.')).toBeInTheDocument());
			expect(screen.queryByText('#4')).not.toBeInTheDocument();
			expect(screen.queryByText('Scan #4 details')).not.toBeInTheDocument();
			expect(screen.queryByText('Scan #9 in progress')).not.toBeInTheDocument();
			expect(screen.queryByText('abc')).not.toBeInTheDocument();

			await vi.advanceTimersByTimeAsync(9000);
			expect(api.get).toHaveBeenCalledTimes(1);
			expect(api.get).toHaveBeenCalledWith(4);
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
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

	it('ignores a late status response after a newer refresh succeeds', async () => {
		const older = deferred<typeof status>();
		const newer = deferred<typeof status>();
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			api.status.mockReturnValueOnce(older.promise).mockReturnValueOnce(newer.promise);
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			await waitFor(() => expect(api.status).toHaveBeenCalledTimes(3));

			newer.resolve({ ...status, objects: { count: 2222 } });
			expect(await screen.findByText('2,222')).toBeInTheDocument();
			older.resolve({ ...status, objects: { count: 1111 } });
			await tick();
			expect(screen.getByText('2,222')).toBeInTheDocument();
			expect(screen.queryByText('1,111')).not.toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('keeps a newer status error when an older status refresh resolves or fails late', async () => {
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());

			const lateSuccess = deferred<typeof status>();
			const newerError = deferred<typeof status>();
			api.status.mockReturnValueOnce(lateSuccess.promise).mockReturnValueOnce(newerError.promise);
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			await waitFor(() => expect(api.status).toHaveBeenCalledTimes(3));
			newerError.reject(new Error('newer status failure'));
			await waitFor(() => expect(screen.getByText('newer status failure')).toBeInTheDocument());
			lateSuccess.resolve({ ...status, objects: { count: 1111 } });
			await tick();
			expect(screen.getByText('newer status failure')).toBeInTheDocument();
			expect(screen.queryByText('1,111')).not.toBeInTheDocument();

			const olderError = deferred<typeof status>();
			const newerSuccess = deferred<typeof status>();
			api.status.mockReturnValueOnce(olderError.promise).mockReturnValueOnce(newerSuccess.promise);
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			await waitFor(() => expect(api.status).toHaveBeenCalledTimes(5));
			newerSuccess.resolve({ ...status, objects: { count: 2222 } });
			expect(await screen.findByText('2,222')).toBeInTheDocument();
			olderError.reject(new Error('late status failure'));
			await tick();
			expect(screen.queryByText('late status failure')).not.toBeInTheDocument();
			expect(screen.queryByText('newer status failure')).not.toBeInTheDocument();
			expect(screen.getByText('2,222')).toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('ignores a late scan list success after a newer failure and keeps the newer error', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 21);
			const terminal9 = { ...running9, status: 'completed' as const, totalScanned: 37, details: [] };
			const olderList = deferred<typeof completed[]>();
			const newerList = deferred<typeof completed[]>();
			api.list
				.mockResolvedValueOnce([completed, running9])
				.mockReturnValueOnce(olderList.promise)
				.mockReturnValueOnce(newerList.promise);
			api.get.mockResolvedValue(terminal9);
			api.reconcile.mockResolvedValue({ reimported: 2 });
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());

			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));
			newerList.reject(new Error('newer scan list failure'));
			await waitFor(() => expect(screen.getByText('newer scan list failure')).toBeInTheDocument());

			olderList.resolve([{ ...completed, id: 12, status: 'completed', details: [] }]);
			await tick();
			expect(screen.getByText('newer scan list failure')).toBeInTheDocument();
			expect(screen.queryByText('#12')).not.toBeInTheDocument();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('ignores a late scan list error after a newer success and keeps newer rows', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 21);
			const terminal9 = { ...running9, status: 'completed' as const, totalScanned: 37, details: [] };
			const scan12 = { ...completed, id: 12, status: 'completed' as const, totalScanned: 48, details: [] };
			const olderList = deferred<typeof completed[]>();
			const newerList = deferred<typeof completed[]>();
			api.list
				.mockResolvedValueOnce([completed, running9])
				.mockReturnValueOnce(olderList.promise)
				.mockReturnValueOnce(newerList.promise);
			api.get.mockResolvedValue(terminal9);
			api.reconcile.mockResolvedValue({ reimported: 2 });
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());

			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));
			newerList.resolve([completed, terminal9, scan12]);
			expect(await screen.findByText('#12')).toBeInTheDocument();

			olderList.reject(new Error('late scan list failure'));
			await tick();
			expect(screen.queryByText('late scan list failure')).not.toBeInTheDocument();
			expect(screen.getByText('#12')).toBeInTheDocument();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('retries cluster status independently and keeps the scan list error visible', async () => {
		api.status.mockRejectedValueOnce(new Error('status failed'));
		api.list.mockRejectedValueOnce(new Error('scans failed'));
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await waitFor(() => expect(screen.getByText('status failed')).toBeInTheDocument());
			expect(screen.getByText('scans failed')).toBeInTheDocument();

			api.status.mockResolvedValueOnce({ ...status, objects: { count: 1300 } });
			await fireEvent.click(screen.getByRole('button', { name: 'Retry cluster status' }));
			await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
			expect(api.list).toHaveBeenCalledTimes(1);
			expect(await screen.findByText('1,300')).toBeInTheDocument();
			expect(screen.queryByText('status failed')).not.toBeInTheDocument();
			expect(screen.getByText('scans failed')).toBeInTheDocument();

			api.list.mockResolvedValueOnce([completed]);
			await fireEvent.click(screen.getByRole('button', { name: 'Retry scan list' }));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
			expect(api.status).toHaveBeenCalledTimes(2);
			await waitFor(() => expect(screen.queryByText('scans failed')).not.toBeInTheDocument());
			expect(screen.getByText('1,300')).toBeInTheDocument();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(screen.getByText('#4')).toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('retries the scan list independently and still renders both successful blocks', async () => {
		api.status.mockRejectedValueOnce(new Error('status failed'));
		api.list.mockRejectedValueOnce(new Error('scans failed'));
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await waitFor(() => expect(screen.getByText('status failed')).toBeInTheDocument());
			api.list.mockResolvedValueOnce([completed]);
			await fireEvent.click(screen.getByRole('button', { name: 'Retry scan list' }));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
			expect(api.status).toHaveBeenCalledTimes(1);
			expect(await screen.findByText('status failed')).toBeInTheDocument();
			expect(screen.queryByText('scans failed')).not.toBeInTheDocument();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(screen.getByText('#4')).toBeInTheDocument();
			expect(screen.getByText('status failed')).toBeInTheDocument();

			api.status.mockResolvedValueOnce({ ...status, objects: { count: 1400 } });
			await fireEvent.click(screen.getByRole('tab', { name: 'Cluster status' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Retry cluster status' }));
			await waitFor(() => expect(screen.getByText('1,400')).toBeInTheDocument());
			expect(screen.queryByText('status failed')).not.toBeInTheDocument();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(screen.getByText('#4')).toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('never shows the empty scan state after an initial list failure', async () => {
		api.list.mockRejectedValueOnce(new Error('scan list down'));
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await waitFor(() => expect(screen.getByText('scan list down')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(screen.queryByText(/No DR scans yet/)).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			rendered.unmount();
		}
	});

	it('treats a malformed first scan list as uncertain and keeps start disabled', async () => {
		api.list.mockResolvedValueOnce([{ id: 5, status: 'bogus' }]);
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan status is unconfirmed. Check the scan list before starting another scan.')).toBeInTheDocument());
			expect(screen.queryByText(/No DR scans yet/)).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			rendered.unmount();
		}
	});

	it('clears a stale unavailable scan state when a retried list is malformed', async () => {
		const err503 = Object.assign(new Error('Request failed (503)'), { status: 503, requestId: 'req-scan-503' });
		api.list.mockRejectedValueOnce(err503).mockResolvedValueOnce({ rows: [] });
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Service temporarily unavailable')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(screen.getByText('Scan status is unconfirmed. Check the scan list before starting another scan.')).toBeInTheDocument());
			expect(screen.queryByText('Service temporarily unavailable')).not.toBeInTheDocument();
			expect(screen.queryByText(/No DR scans yet/)).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			rendered.unmount();
		}
	});

	it('keeps valid scan rows and disables start when a refresh returns a malformed list', async () => {
		api.list
			.mockResolvedValueOnce([completed])
			.mockResolvedValueOnce([{ id: 5, status: 'running' }, { id: 'bad', status: 'completed' }]);
		api.reconcile.mockResolvedValue({ reimported: 2 });
		const rendered = await renderPage();
		try {
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(screen.getByText('#4')).toBeInTheDocument();
			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
			await waitFor(() => expect(screen.getByText('Scan status is unconfirmed. Check the scan list before starting another scan.')).toBeInTheDocument());
			expect(screen.getByText('#4')).toBeInTheDocument();
			expect(screen.queryByText('#5')).not.toBeInTheDocument();
			expect(screen.queryByText(/No DR scans yet/)).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			rendered.unmount();
		}
	});

	const malformedScanOverrides: Array<[string, Record<string, unknown>]> = [
		['missing orphanedCount', { orphanedCount: undefined }],
		['string orphanedCount', { orphanedCount: '2' }],
		['negative orphanedCount', { orphanedCount: -1 }],
		['fractional orphanedCount', { orphanedCount: 1.5 }],
		['non-finite orphanedCount', { orphanedCount: Number.NaN }],
		['missing missingCount', { missingCount: undefined }],
		['negative missingCount', { missingCount: -1 }],
		['string reimportedCount', { reimportedCount: '0' }],
		['negative totalScanned', { totalScanned: -1 }],
		['fractional totalScanned', { totalScanned: 1.5 }],
		['missing startedAt', { startedAt: undefined }],
		['numeric startedAt', { startedAt: 123 }],
		['invalid startedAt', { startedAt: 'not-a-date' }],
		['impossible calendar startedAt', { startedAt: '2026-02-30T00:00:00Z' }],
		['impossible calendar completedAt', { completedAt: '2026-04-31T00:00:00Z' }],
		['non-leap-year startedAt', { startedAt: '2025-02-29T00:00:00Z' }],
		['invalid hour startedAt', { startedAt: '2026-07-20T24:00:00Z' }],
		['bogus positive offset', { startedAt: '2026-07-20T00:00:00+24:00' }],
		['bogus negative offset', { completedAt: '2026-07-20T00:00:00-25:00' }],
		['bogus offset minutes', { startedAt: '2026-07-20T00:00:00+00:60' }],
		['numeric completedAt', { completedAt: 123 }],
		['invalid completedAt', { completedAt: '2026-13-01T00:00:00Z' }],
		['object details', { details: { sha256: 'abc', issue: 'orphaned' } }],
		['string details', { details: 'none' }],
		['null detail entry', { details: [null] }],
		['detail missing sha256', { details: [{ issue: 'orphaned' }] }],
		['detail empty sha256', { details: [{ sha256: '', issue: 'orphaned' }] }],
		['detail non-string issue', { details: [{ sha256: 'abc', issue: 7 }] }],
		['detail string size', { details: [{ sha256: 'abc', issue: 'orphaned', size: '12' }] }],
		['detail negative size', { details: [{ sha256: 'abc', issue: 'orphaned', size: -1 }] }],
		['detail null size', { details: [{ sha256: 'abc', issue: 'orphaned', size: null }] }],
	];

	it.each(malformedScanOverrides)('treats a scan with %s as uncertain and never renders it', async (_label, override) => {
		api.list.mockResolvedValueOnce([{ ...completed, ...override }] as never);
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan status is unconfirmed. Check the scan list before starting another scan.')).toBeInTheDocument());
			expect(screen.queryByText('#4')).not.toBeInTheDocument();
			expect(screen.queryByText(/No DR scans yet/)).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			rendered.unmount();
		}
	});

	it('accepts list rows with optional fields omitted and get rows with null completedAt/details', async () => {
		const listRow = {
			id: 4, status: 'completed' as const, totalScanned: 10, orphanedCount: 2,
			missingCount: 1, reimportedCount: 0, startedAt: '2026-07-20T00:00:00.125Z'
		};
		api.list.mockResolvedValueOnce([{ ...listRow, completedAt: '2026-07-20T00:01:00Z' }]);
		api.get.mockResolvedValueOnce({ ...listRow, completedAt: null, details: null });
		const rendered = await renderPage();
		try {
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(screen.getByText('#4')).toBeInTheDocument();
			await fireEvent.click(screen.getByRole('button', { name: 'Details' }));
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(4));
			expect(await screen.findByText('Scan #4 details')).toBeInTheDocument();
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('accepts valid backend RFC3339 timestamps with leap day, fractional seconds, and offsets', async () => {
		api.list.mockResolvedValueOnce([{
			...completed,
			startedAt: '2024-02-29T23:59:59.123456Z',
			completedAt: '2024-03-01T05:30:00+05:30'
		}]);
		const rendered = await renderPage();
		try {
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(screen.getByText('#4')).toBeInTheDocument();
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('accepts backend scan details without size and with refcount drift fields', async () => {
		const listRow = {
			id: 4, status: 'completed' as const, totalScanned: 10, orphanedCount: 2,
			missingCount: 1, reimportedCount: 0, startedAt: '2026-07-20T00:00:00Z'
		};
		const driftSha = 'd'.repeat(64);
		const missingSha = 'e'.repeat(64);
		api.list.mockResolvedValueOnce([listRow]);
		api.get.mockResolvedValueOnce({
			...listRow,
			completedAt: null,
			details: [
				{ sha256: driftSha, issue: 'refcount_drift', refCountExpected: 2, refCountActual: 1 },
				{ sha256: missingSha, issue: 'missing' }
			]
		});
		const rendered = await renderPage();
		try {
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await fireEvent.click(screen.getByRole('button', { name: 'Details' }));
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(4));
			expect(await screen.findByText(driftSha)).toBeInTheDocument();
			expect(screen.getByText(missingSha)).toBeInTheDocument();
			expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('shows denied, clears loaded data, stops polling on 401 status and recovers after session restoration', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 20);
			api.list.mockResolvedValueOnce([completed, running9]).mockResolvedValue([completed]);
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Details' }));
			expect(screen.getByText('abc')).toBeInTheDocument();
			await fireEvent.click(screen.getByRole('tab', { name: 'Cluster status' }));
			expect(screen.getByText('1,200')).toBeInTheDocument();

			api.status.mockRejectedValueOnce(Object.assign(new Error('unauthorized'), { status: 401 }));
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			await waitFor(() => expect(screen.getByText('Access to storage reports is unavailable.')).toBeInTheDocument());
			expect(screen.queryByText('1,200')).not.toBeInTheDocument();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			expect(screen.queryByText('#4')).not.toBeInTheDocument();
			expect(screen.queryByText('Scan #4 details')).not.toBeInTheDocument();
			expect(screen.queryByText('abc')).not.toBeInTheDocument();
			expect(screen.queryByText('Scan #9 in progress')).not.toBeInTheDocument();
			await vi.advanceTimersByTimeAsync(6000);
			expect(api.get).not.toHaveBeenCalled();

			await grant();
			await waitFor(() => expect(screen.queryByText('Access to storage reports is unavailable.')).not.toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Cluster status' }));
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('#4')).toBeInTheDocument());
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('shows denied, clears loaded data, stops polling on 403 scan list failure and recovers after session restoration', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 20);
			const forbidden = Object.assign(new Error('forbidden'), { status: 403 });
			api.list
				.mockResolvedValueOnce([completed, running9])
				.mockRejectedValueOnce(forbidden)
				.mockResolvedValue([completed]);
			api.reconcile.mockResolvedValue({ reimported: 2 });
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Details' }));
			expect(screen.getByText('abc')).toBeInTheDocument();

			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(screen.getByText('Access to storage reports is unavailable.')).toBeInTheDocument());
			expect(screen.queryByText('Scan #9 in progress')).not.toBeInTheDocument();
			expect(screen.queryByText('#4')).not.toBeInTheDocument();
			expect(screen.queryByText('Scan #4 details')).not.toBeInTheDocument();
			expect(screen.queryByText('abc')).not.toBeInTheDocument();
			await fireEvent.click(screen.getByRole('tab', { name: 'Cluster status' }));
			expect(screen.queryByText('1,200')).not.toBeInTheDocument();
			await vi.advanceTimersByTimeAsync(6000);
			expect(api.get).not.toHaveBeenCalled();

			await grant();
			await waitFor(() => expect(screen.queryByText('Access to storage reports is unavailable.')).not.toBeInTheDocument());
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('#4')).toBeInTheDocument());
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('shows denied and stops polling when a tracked scan poll is rejected with 403', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 20);
			api.list.mockResolvedValueOnce([completed, running9]).mockResolvedValue([completed]);
			api.get.mockRejectedValueOnce(Object.assign(new Error('poll forbidden'), { status: 403 }));
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(screen.getByText('Access to storage reports is unavailable.')).toBeInTheDocument());
			expect(screen.queryByText('Scan #9 in progress')).not.toBeInTheDocument();
			expect(screen.queryByText('#4')).not.toBeInTheDocument();
			expect(api.get).toHaveBeenCalledTimes(1);
			await vi.advanceTimersByTimeAsync(6000);
			expect(api.get).toHaveBeenCalledTimes(1);
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('keeps tracking scan 9 across list refreshes when scans 9 and 10 are both running', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 20);
			const running10 = makeRunning(10, 5);
			const polled9 = { ...running9, totalScanned: 33 };
			setPageSearch('scan=9');
			api.list
				.mockResolvedValueOnce([completed, running9, running10])
				.mockResolvedValue([running10, running9, completed]);
			api.get.mockResolvedValue(polled9);
			api.reconcile.mockResolvedValue({ reimported: 2 });
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			expect(screen.getByText('#10')).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();

			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();

			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Details' }));
			expect(screen.getByText('Scan #4 details')).toBeInTheDocument();
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledTimes(1));
			expect(api.get).toHaveBeenCalledWith(9);
			expect(await screen.findByText(/33 objects/)).toBeInTheDocument();
			expect(screen.getByText(/Last updated /)).toBeInTheDocument();
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
			expect(api.get).toHaveBeenNthCalledWith(2, 9);
			expect(api.get.mock.calls.every(([id]) => id === 9)).toBe(true);
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('restores a persisted tracked scan id across reload when multiple scans are running', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let first: (() => void) | undefined;
		let second: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 20);
			const running10 = makeRunning(10, 5);
			api.get.mockResolvedValue({ ...running9, totalScanned: 33 });

			// First mount with a single running scan records the tracked id in the URL.
			setPageSearch('');
			api.list.mockResolvedValueOnce([running9]);
			const renderedFirst = await renderPage();
			first = renderedFirst.unmount;
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			expect(new URLSearchParams(window.location.search).get('scan')).toBe('9');
			first();
			first = undefined;
			resetStores();

			// Reload with both scans running and scan 10 listed first: the persisted id wins.
			setPageSearch('scan=9');
			api.list.mockResolvedValue([running10, running9]);
			const renderedSecond = await renderPage();
			second = renderedSecond.unmount;
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			expect(screen.queryByText('Scan #10 in progress')).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			expect(api.get.mock.calls.every(([id]) => id === 9)).toBe(true);
			expect(await screen.findByText(/33 objects/)).toBeInTheDocument();
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();
		} finally {
			first?.();
			second?.();
			vi.useRealTimers();
		}
	});

	it('flags ambiguity instead of picking an arbitrary running scan after reload and tracks an explicit choice', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 20);
			const running10 = makeRunning(10, 5);
			setPageSearch('');
			api.list.mockResolvedValue([running9, running10]);
			api.get.mockResolvedValue({ ...running9, totalScanned: 33 });
			const rendered = await renderPage();
			unmount = rendered.unmount;
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Multiple DR scans are running. Select a scan to track before reloading.')).toBeInTheDocument());
			expect(screen.queryByText('Scan #9 in progress')).not.toBeInTheDocument();
			expect(screen.queryByText('Scan #10 in progress')).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
			await vi.advanceTimersByTimeAsync(6000);
			expect(api.get).not.toHaveBeenCalled();

			await fireEvent.click(within(getScanRow(9)).getByRole('button', { name: 'Track scan' }));
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();
			expect(screen.queryByText('Multiple DR scans are running. Select a scan to track before reloading.')).not.toBeInTheDocument();
			expect(new URLSearchParams(window.location.search).get('scan')).toBe('9');
			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			expect(api.get.mock.calls.every(([id]) => id === 9)).toBe(true);
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('keeps a confirmed terminal result when the refreshed list still returns a stale running row', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 21);
			const finalDetail = {
				...running9, status: 'completed' as const, totalScanned: 37,
				orphanedCount: 3, missingCount: 1,
				details: [{ sha256: '9'.repeat(64), issue: 'orphaned', size: 42 }]
			};
			api.list
				.mockResolvedValueOnce([completed, running9])
				.mockResolvedValue([completed, running9]);
			api.get.mockResolvedValue(finalDetail);
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			await waitFor(() => expect(screen.queryByText('Scan #9 in progress')).not.toBeInTheDocument());
			await waitFor(() => {
				const row9 = getScanRow(9);
				expect(within(row9).getByText('completed')).toBeInTheDocument();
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

	it('keeps tracking scan 9 when a refresh omits it and only lists running scan 10', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 20);
			const running10 = makeRunning(10, 5);
			setPageSearch('scan=9');
			api.list
				.mockResolvedValueOnce([completed, running9, running10])
				.mockResolvedValue([completed, running10]);
			api.get.mockResolvedValue({ ...running9, totalScanned: 33 });
			api.reconcile.mockResolvedValue({ reimported: 2 });
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());

			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));

			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();
			expect(screen.queryByText('Scan #10 in progress')).not.toBeInTheDocument();

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			expect(await screen.findByText(/33 objects/)).toBeInTheDocument();
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();
			expect(api.get.mock.calls.every(([id]) => id === 9)).toBe(true);
			expect(api.start).not.toHaveBeenCalled();
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('keeps a confirmed terminal scan terminal across later reconciliation refreshes', async () => {
		vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
		let unmount: (() => void) | undefined;
		try {
			const running9 = makeRunning(9, 21);
			const finalDetail = {
				...running9, status: 'completed' as const, totalScanned: 37,
				orphanedCount: 3, missingCount: 1,
				details: [{ sha256: '9'.repeat(64), issue: 'orphaned', size: 42 }]
			};
			api.list
				.mockResolvedValueOnce([completed, running9])
				.mockResolvedValue([completed, running9]);
			api.get.mockResolvedValue(finalDetail);
			api.reconcile.mockResolvedValue({ reimported: 2 });
			const rendered = await renderAsUser(Page, {}, { isAdmin: true });
			unmount = rendered.unmount;
			grant();
			await waitFor(() => expect(screen.getByText('1,200')).toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());

			await vi.advanceTimersByTimeAsync(3000);
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));
			await waitFor(() => expect(screen.queryByText('Scan #9 in progress')).not.toBeInTheDocument());
			await waitFor(() => {
				const row9 = getScanRow(9);
				expect(within(row9).getByText('completed')).toBeInTheDocument();
				expect(within(row9).getByText('37')).toBeInTheDocument();
			});
			const callsAtTerminal = api.get.mock.calls.length;

			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(api.list).toHaveBeenCalledTimes(3));

			const row9 = getScanRow(9);
			expect(within(row9).getByText('completed')).toBeInTheDocument();
			expect(within(row9).getByText('37')).toBeInTheDocument();
			expect(screen.queryByText('Scan #9 in progress')).not.toBeInTheDocument();

			await vi.advanceTimersByTimeAsync(9000);
			expect(api.get).toHaveBeenCalledTimes(callsAtTerminal);
		} finally {
			unmount?.();
			vi.useRealTimers();
		}
	});

	it('treats null rows and scans without a finite totalScanned as uncertain without TypeError', async () => {
		api.list.mockResolvedValueOnce([null] as never);
		const first = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan status is unconfirmed. Check the scan list before starting another scan.')).toBeInTheDocument());
			expect(document.body.textContent).not.toMatch(/TypeError|Cannot read propert/i);
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			first.unmount();
		}
		resetStores();

		const missingTotal = {
			id: 9, status: 'completed', orphanedCount: 0, missingCount: 0,
			reimportedCount: 0, startedAt: '2026-08-03T00:00:00Z'
		};
		api.list.mockResolvedValueOnce([missingTotal] as never);
		const second = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await waitFor(() => expect(screen.getByText('Scan status is unconfirmed. Check the scan list before starting another scan.')).toBeInTheDocument());
			expect(document.body.textContent).not.toMatch(/TypeError|Cannot read propert/i);
			expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled();
		} finally {
			second.unmount();
		}
	});

	it('tracks an accepted start scan id even when system.config is revoked while the request is in flight', async () => {
		const start = deferred<{ id: number }>();
		const running9 = makeRunning(9, 20);
		api.list.mockResolvedValue([]);
		api.start.mockReturnValue(start.promise);
		api.get.mockResolvedValue(running9);
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await waitFor(() => expect(screen.queryByText('Loading cluster status…')).not.toBeInTheDocument());
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			const button = screen.getByRole('button', { name: 'Start DR scan' });
			await waitFor(() => expect(button).toBeEnabled());
			await fireEvent.click(button);
			await waitFor(() => expect(api.start).toHaveBeenCalledTimes(1));

			setMailPermissions(['reports.read']);
			await waitFor(() => expect(button).toBeDisabled());
			start.resolve({ id: 9 });

			await waitFor(() => expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument());
			await waitFor(() => expect(api.get).toHaveBeenCalledWith(9));

			setMailPermissions(['reports.read', 'system.config']);
			await waitFor(() => expect(screen.getByRole('button', { name: 'Start DR scan' })).toBeDisabled());
			expect(screen.getByText('Scan #9 in progress')).toBeInTheDocument();
			expect(api.start).toHaveBeenCalledTimes(1);
		} finally {
			rendered.unmount();
		}
	});

	it('retries post-reconcile detail refresh when the scan already has cached details', async () => {
		const refreshed = {
			...completed, reimportedCount: 2,
			details: [{ sha256: 'stale-detail', issue: 'orphaned', size: 12 }]
		};
		const finalDetail = {
			...completed, reimportedCount: 2,
			details: [{ sha256: 'fresh-detail', issue: 'missing', size: 24 }]
		};
		api.list.mockResolvedValueOnce([completed]).mockResolvedValue([refreshed]);
		api.get
			.mockRejectedValueOnce(new Error('detail unavailable'))
			.mockResolvedValueOnce(finalDetail);
		const rendered = await renderPage();
		try {
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Details' }));
			expect(screen.getByText('abc')).toBeInTheDocument();
			expect(api.get).not.toHaveBeenCalled();

			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));

			await waitFor(() => expect(api.get).toHaveBeenCalledTimes(1));
			expect(api.get).toHaveBeenCalledWith(4);
			await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Scan details unavailable.'));
			expect(screen.queryByText('fresh-detail')).not.toBeInTheDocument();

			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
			expect(api.get).toHaveBeenNthCalledWith(2, 4);
			expect(await screen.findByText('fresh-detail')).toBeInTheDocument();
			expect(screen.queryByText('stale-detail')).not.toBeInTheDocument();
			expect(screen.queryByText('Scan details unavailable.')).not.toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('closes the reconcile confirmation when system.config is revoked while reconcile settles', async () => {
		const reconcile = deferred<{ reimported: number }>();
		api.reconcile.mockReturnValue(reconcile.promise);
		const rendered = await renderPage();
		try {
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(api.reconcile).toHaveBeenCalledWith(4));

			setMailPermissions(['reports.read']);
			await waitFor(() => expect(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' })).toBeDisabled());
			reconcile.resolve({ reimported: 2 });

			await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
			expect(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' })).toBeDisabled();
			expect(api.list).toHaveBeenCalledTimes(1);
		} finally {
			rendered.unmount();
		}
	});

	it('closes the reconcile confirmation when system.config is revoked and reconcile rejects', async () => {
		const reconcile = deferred<{ reimported: number }>();
		api.reconcile.mockReturnValue(reconcile.promise);
		const rendered = await renderPage();
		try {
			await fireEvent.click(screen.getByRole('tab', { name: 'Disaster recovery' }));
			await fireEvent.click(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'Reconcile' }));
			await waitFor(() => expect(api.reconcile).toHaveBeenCalledWith(4));

			setMailPermissions(['reports.read']);
			await waitFor(() => expect(within(getScanRow(4)).getByRole('button', { name: 'Reconcile' })).toBeDisabled());
			reconcile.reject(new Error('reconcile failed'));

			await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
			expect(screen.queryByText('reconcile failed')).not.toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});

	it('renders the independent recovery retry actions in zh', async () => {
		setLocale('zh');
		api.status.mockRejectedValueOnce(new Error('status down'));
		api.list.mockRejectedValueOnce(new Error('scans down'));
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		try {
			grant();
			await waitFor(() => expect(screen.getByRole('button', { name: '重试集群状态' })).toBeInTheDocument());
			expect(screen.getByRole('button', { name: '重试扫描列表' })).toBeInTheDocument();
		} finally {
			rendered.unmount();
		}
	});
});

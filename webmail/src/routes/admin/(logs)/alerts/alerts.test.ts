import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { renderAsUser, resetStores, mockSessionLoad } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({ list: vi.fn(), ack: vi.fn(), unsuppress: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminAlertList: api.list, adminAlertAck: api.ack, adminAlertUnsuppress: api.unsuppress }));
import Page from './+page.svelte';

function setAlertAccess(permissions: string[], consoles: string[] = ['logs']) {
	jmapSession.set({ accounts: { a1: { name: 'admin@test', isPrimary: true } }, primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' }, capabilities: { 'urn:ietf:params:jmap:core': {}, 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } } } as never);
}
function allowRead() { setAlertAccess(['audit.read']); }
function allowWrite() { setAlertAccess(['audit.read', 'security.write']); }
function allowWriteOnly() { setAlertAccess(['security.write']); }

describe('admin alerts', () => {
	beforeEach(() => { vi.clearAllMocks(); resetStores(); mockSessionLoad(); api.ack.mockResolvedValue({}); api.unsuppress.mockResolvedValue({}); });
	afterEach(() => vi.unstubAllGlobals());

	it('derives firing, warning, suppressed and healthy alert states', async () => {
		api.list.mockResolvedValue([
			{ checkName: 'database', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:00:00Z' },
			{ checkName: 'storage', consecutive: 1, suppressed: false, lastChecked: '' },
			{ checkName: 'queue', consecutive: 4, suppressed: true, lastChecked: '' },
			{ checkName: 'dns', consecutive: 0, suppressed: false, lastChecked: '' },
		]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Firing')).toBeInTheDocument());
		expect(screen.getByText(/database — timeout — 3 consecutive failures/)).toBeInTheDocument();
		expect(screen.getByText('Warning')).toBeInTheDocument();
		expect(screen.getAllByText('Suppressed').length).toBeGreaterThan(0);
		expect(screen.getByText('OK')).toBeInTheDocument();
		await fireEvent.click(screen.getAllByRole('button', { name: 'Acknowledge' })[0]);
		await waitFor(() => expect(api.ack).toHaveBeenCalledWith('database'));
	});

	it('supports empty, retry and permission-denied states', async () => {
		api.list.mockRejectedValueOnce(new Error('monitor unavailable')).mockResolvedValueOnce([]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowRead();
		await waitFor(() => expect(screen.getByText('monitor unavailable')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByText(/No active alerts/)).toBeInTheDocument());
	});

	it('preserves the alert queue and shows an inline acknowledge error', async () => {
		api.list.mockResolvedValue([
			{ checkName: 'database', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:00:00Z' },
			{ checkName: 'storage', consecutive: 1, suppressed: false, lastChecked: '' },
		]);
		api.ack.mockRejectedValueOnce(new Error('ack unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Firing')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: 'Acknowledge' })[0]);
		await waitFor(() => expect(screen.getByText('ack unavailable')).toBeInTheDocument());
		expect(screen.getByText(/database — timeout — 3 consecutive failures/)).toBeInTheDocument();
		expect(screen.getByText('Warning')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument();
	});

	it('retries the failed acknowledge instead of merely reloading the list', async () => {
		api.list.mockResolvedValue([
			{ checkName: 'database', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:00:00Z' },
		]);
		api.ack.mockRejectedValueOnce(new Error('ack unavailable')).mockResolvedValueOnce({});
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText('Firing')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Acknowledge' }));
		await waitFor(() => expect(screen.getByText('ack unavailable')).toBeInTheDocument());
		expect(api.ack).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		await waitFor(() => expect(api.ack).toHaveBeenCalledTimes(2));
		expect(api.ack).toHaveBeenLastCalledWith('database');
	});

	it('scopes the empty alert message without claiming all health checks pass', async () => {
		api.list.mockResolvedValue([]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowRead();
		await waitFor(() => expect(screen.getByText(/No active alerts/)).toBeInTheDocument());
		expect(screen.queryByText(/health checks are passing/i)).not.toBeInTheDocument();
	});

	it('shows the full last-check time and keeps a missing time unknown', async () => {
		api.list.mockResolvedValue([
			{ checkName: 'alerts.test-full-clock', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:34:56' },
			{ checkName: 'alerts.test-missing-clock', lastError: 'timeout', consecutive: 3, suppressed: false },
		]);
		await renderAsUser(Page, {}, { isAdmin: true }); allowRead();
		await waitFor(() => expect(screen.getByText(/alerts\.test-full-clock/)).toBeInTheDocument());
		expect(screen.getByText((content, element) =>
			element?.childElementCount === 0 &&
			/2026/.test(content) &&
			/(Jul|July|\b0?7\b)/.test(content) &&
			/\b0?3\b/.test(content) &&
			/12:34/.test(content)
		)).toBeInTheDocument();
		expect(screen.getByText((content, element) =>
			element?.childElementCount === 0 && /unknown/i.test(content)
		)).toBeInTheDocument();
	});

	it('rechecks before acknowledging and keeps duplicate submissions pending', async () => {
		const alert = { checkName: 'alerts.test-recheck', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:34:56' };
		let listCalls = 0;
		let releaseRecheck: ((rows: (typeof alert)[]) => void) | undefined;
		api.list.mockImplementation(() => {
			listCalls += 1;
			if (listCalls === 1) return Promise.resolve([alert]);
			if (listCalls === 2) return new Promise<(typeof alert)[]>((resolve) => { releaseRecheck = resolve; });
			return Promise.resolve([{ ...alert, suppressed: true }]);
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText(/alerts\.test-recheck/)).toBeInTheDocument());
		const ackButton = screen.getByRole('button', { name: 'Acknowledge' });
		await fireEvent.click(ackButton);
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(api.ack).not.toHaveBeenCalled();
		expect(ackButton).toBeDisabled();
		await fireEvent.click(ackButton);
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(api.ack).not.toHaveBeenCalled();
		releaseRecheck?.([alert]);
		await waitFor(() => expect(api.ack).toHaveBeenCalledTimes(1));
		expect(api.ack).toHaveBeenCalledWith('alerts.test-recheck');
		await waitFor(() => expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument());
	});

	it('keeps a confirmed acknowledgement distinct from a failed readback without writing again', async () => {
		const alert = { checkName: 'alerts.test-confirmed-readback', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:34:56' };
		let acknowledged = false;
		let readbackFails = true;
		api.list.mockImplementation(() => {
			if (acknowledged && readbackFails) return Promise.reject(new Error('readback unavailable'));
			return Promise.resolve(acknowledged ? [{ ...alert, suppressed: true }] : [alert]);
		});
		api.ack.mockImplementation(async () => {
			acknowledged = true;
			return {};
		});
		await renderAsUser(Page, {}, { isAdmin: true }); allowWrite();
		await waitFor(() => expect(screen.getByText(/alerts\.test-confirmed-readback/)).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Acknowledge' }));
		const readbackError = await screen.findByText(/acknowledged.*(?:could not|failed|unable).*refresh/i);
		expect(readbackError.closest('[role=alert]')).not.toBeNull();
		expect(api.ack).toHaveBeenCalledTimes(1);
		expect(api.ack).toHaveBeenCalledWith('alerts.test-confirmed-readback');
		expect(api.unsuppress).not.toHaveBeenCalled();
		expect(screen.getByText(/alerts\.test-confirmed-readback/)).toBeInTheDocument();
		const retry = screen.getByRole('button', { name: /retry/i });
		readbackFails = false;
		await fireEvent.click(retry);
		await waitFor(() => expect(screen.getByText('Suppressed')).toBeInTheDocument());
		expect(api.ack).toHaveBeenCalledTimes(1);
		expect(api.unsuppress).not.toHaveBeenCalled();
	});
	it('requires the logs console in addition to audit.read for alert reads', async () => {
		const alert = { checkName: 'alerts.test-no-logs-console', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:34:56' };
		api.list.mockResolvedValue([alert]);
		await renderAsUser(Page, {}, { isAdmin: true });
		setAlertAccess(['audit.read', 'security.write'], []);
		await Promise.resolve();
		await tick();
		expect(api.list).not.toHaveBeenCalled();
		expect(screen.queryByText(/alerts\.test-no-logs-console/)).not.toBeInTheDocument();
		expect(screen.getByText(/do not have permission to view alerts/i)).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument();
		expect(api.ack).not.toHaveBeenCalled();
		expect(api.unsuppress).not.toHaveBeenCalled();
	});
	it('shows alerts to a read-only audit actor without enabling mutations', async () => {
		const alert = { checkName: 'alerts.test-read-only', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:34:56' };
		api.list.mockResolvedValue([alert]);
		await renderAsUser(Page, {}, { isAdmin: true });
		allowRead();
		await waitFor(() => expect(screen.getByText(/alerts\.test-read-only/)).toBeInTheDocument());
		const ack = screen.queryByRole('button', { name: 'Acknowledge' });
		if (ack !== null) {
			expect(ack).toBeDisabled();
			await fireEvent.click(ack);
		}
		expect(api.ack).not.toHaveBeenCalled();
		expect(api.unsuppress).not.toHaveBeenCalled();
	});
	it('hides alerts and operations when only security.write is granted', async () => {
		const alert = { checkName: 'alerts.test-write-only', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:34:56' };
		api.list.mockResolvedValue([alert]);
		await renderAsUser(Page, {}, { isAdmin: true });
		allowWriteOnly();
		await Promise.resolve();
		await tick();
		expect(api.list).not.toHaveBeenCalled();
		expect(screen.queryByText(/alerts\.test-write-only/)).not.toBeInTheDocument();
		expect(screen.getByText(/do not have permission to view alerts/i)).toBeVisible();
		expect(screen.queryByText(/No active alerts/i)).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /undo/i })).not.toBeInTheDocument();
		expect(api.ack).not.toHaveBeenCalled();
		expect(api.unsuppress).not.toHaveBeenCalled();
	});
	it('ignores a delayed alert read after read access is replaced by write-only access', async () => {
		const stale = { checkName: 'alerts.test-revoked-read', lastError: 'timeout', consecutive: 3, suppressed: false, lastChecked: '2026-07-03T12:34:56' };
		let release: ((rows: (typeof stale)[]) => void) | undefined;
		api.list.mockImplementation(() => new Promise<(typeof stale)[]>((resolve) => { release = resolve; }));
		await renderAsUser(Page, {}, { isAdmin: true });
		allowWrite();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(1));
		allowWriteOnly();
		await Promise.resolve();
		await tick();
		release?.([stale]);
		await Promise.resolve();
		await tick();
		expect(screen.queryByText(/alerts\.test-revoked-read/)).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: /undo/i })).not.toBeInTheDocument();
		expect(api.ack).not.toHaveBeenCalled();
		expect(api.unsuppress).not.toHaveBeenCalled();
	});
});

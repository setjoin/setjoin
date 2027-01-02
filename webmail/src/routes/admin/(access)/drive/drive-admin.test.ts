import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { jmapSession } from '$lib/stores/session';
import { setLocale, t } from '$lib/i18n';
import DriveAdminPage from './+page.svelte';
import { DriveError, type DriveSpace, type DriveLockRow } from '$lib/drive/api';

const listSpacesAdmin = vi.fn();
const listLocks = vi.fn();
const unlockFile = vi.fn();
const verifyAuditChain = vi.fn();

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		listSpacesAdmin: (...a: unknown[]) => listSpacesAdmin(...a),
		listLocks: (...a: unknown[]) => listLocks(...a),
		unlockFile: (...a: unknown[]) => unlockFile(...a),
		verifyAuditChain: (...a: unknown[]) => verifyAuditChain(...a),
	};
});

const SPACES: DriveSpace[] = [
	{ id: 1, name: 'My Drive', isPersonal: true, classification: 'regular', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
];

function lockRow(overrides: Partial<DriveLockRow> = {}): DriveLockRow {
	return {
		nodeId: 501,
		name: 'report.docx',
		holderId: 9,
		holderName: 'Bob',
		mode: 'hard',
		branchId: null,
		acquiredAt: new Date(Date.now() - 60000).toISOString(),
		expiresAt: new Date(Date.now() + 60000).toISOString(),
		deviceLabel: null,
		...overrides,
	};
}

async function renderWithPerms(perms: string[]) {
	const result = await renderAsUser(DriveAdminPage, {}, { isAdmin: true });
	jmapSession.set({
		accounts: { a1: { name: 'alice@test.local', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['mail', 'system', 'logs', 'auth'], permissions: perms },
			},
		},
	} as any);
	return result;
}

describe('Admin Drive page — lock list (P4 Task 15)', () => {
	beforeEach(() => {
		resetStores();
		listSpacesAdmin.mockReset();
		listLocks.mockReset();
		unlockFile.mockReset();
		verifyAuditChain.mockReset();
	});

	afterEach(() => {
		setLocale('en');
		vi.restoreAllMocks();
	});

	it('renders nothing (gated) without drive.view', async () => {
		listSpacesAdmin.mockResolvedValue(SPACES);
		await renderWithPerms([]);
		await new Promise((r) => setTimeout(r, 10));
		expect(listSpacesAdmin).not.toHaveBeenCalled();
	});

	it('lists active checkouts for the first (auto-selected) space and shows Break for drive.manage', async () => {
		listSpacesAdmin.mockResolvedValue(SPACES);
		listLocks.mockResolvedValue({ locks: [lockRow()] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('report.docx')).toBeInTheDocument());
		expect(screen.getByText('Bob')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: t('drive.admin.lockList.break') })).toBeInTheDocument();
	});

	it('hides the Break action for drive.view-only (no drive.manage)', async () => {
		listSpacesAdmin.mockResolvedValue(SPACES);
		listLocks.mockResolvedValue({ locks: [lockRow()] });
		await renderWithPerms(['drive.view']);
		await waitFor(() => expect(screen.getByText('report.docx')).toBeInTheDocument());
		expect(screen.queryByRole('button', { name: t('drive.admin.lockList.break') })).not.toBeInTheDocument();
	});

	it('disables breaking a checkout with an impossible acquisition date', async () => {
		listSpacesAdmin.mockResolvedValue(SPACES);
		listLocks.mockResolvedValue({ locks: [lockRow({ acquiredAt: '2021-02-29T00:00:00Z' })] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		expect(await screen.findByRole('button', { name: t('drive.admin.lockList.break') })).toBeDisabled();
	});

	it('refreshes instead of breaking a checkout that expired during confirmation', async () => {
		const lock = lockRow();
		listSpacesAdmin.mockResolvedValue(SPACES);
		listLocks.mockResolvedValueOnce({ locks: [lock] }).mockResolvedValue({ locks: [] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		const name = t('drive.admin.lockList.break');
		await fireEvent.click(await screen.findByRole('button', { name }));
		vi.spyOn(Date, 'now').mockReturnValue(Date.parse(lock.expiresAt));
		await fireEvent.click(screen.getAllByRole('button', { name })[1]);
		expect(unlockFile).not.toHaveBeenCalled();
		expect(listLocks).toHaveBeenCalledTimes(2);
		expect(listLocks).toHaveBeenLastCalledWith(1);
	});

	it('refuses to break a checkout when the fresh read has an impossible expiry date', async () => {
		const lock = lockRow();
		listSpacesAdmin.mockResolvedValue(SPACES);
		listLocks.mockResolvedValueOnce({ locks: [lock] })
			.mockResolvedValueOnce({ locks: [{ ...lock, expiresAt: '2099-02-29T00:00:00Z' }] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		const name = t('drive.admin.lockList.break');
		await fireEvent.click(await screen.findByRole('button', { name }));
		await fireEvent.click(screen.getAllByRole('button', { name })[1]);
		await screen.findByText(t('drive.admin.lockList.changed'));
		expect(unlockFile).not.toHaveBeenCalled();
	});

	it.each(['holder', 'acquisition'])('refuses a replacement checkout with a different %s', async field => {
		const lock = lockRow();
		const replacement = field === 'holder' ? { ...lock, holderId: 10 } :
			{ ...lock, acquiredAt: new Date(Date.parse(lock.acquiredAt) + 1).toISOString() };
		listSpacesAdmin.mockResolvedValue(SPACES);
		listLocks.mockResolvedValueOnce({ locks: [lock] }).mockResolvedValueOnce({ locks: [replacement] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		const name = t('drive.admin.lockList.break');
		await fireEvent.click(await screen.findByRole('button', { name }));
		expect(screen.getByText(t('drive.admin.lockList.race'))).toBeInTheDocument();
		await fireEvent.click(screen.getAllByRole('button', { name })[1]);
		await screen.findByText(t('drive.admin.lockList.changed'));
		expect(unlockFile).not.toHaveBeenCalled();
	});

	it('breaking a checkout confirms then calls unlockFile with break:true', async () => {
		listSpacesAdmin.mockResolvedValue(SPACES);
		listLocks.mockResolvedValue({ locks: [lockRow()] });
		unlockFile.mockResolvedValue(undefined);
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('report.docx')).toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: t('drive.admin.lockList.break') }));
		expect(screen.getByText(t('drive.admin.lockList.confirmBreak', { name: 'report.docx' }))).toBeInTheDocument();
		await fireEvent.click(screen.getAllByRole('button', { name: t('drive.admin.lockList.break') })[1]);
		await waitFor(() => expect(unlockFile).toHaveBeenCalledWith(501, { break: true }));
	});

	it('shows the spaces table with a classification badge and a wormPending count, and mounts the compliance panel for the selected space', async () => {
		listSpacesAdmin.mockResolvedValue([
			{ id: 1, name: 'Quality Records', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0, wormPending: 2 },
		]);
		listLocks.mockResolvedValue({ locks: [] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('Quality Records')).toBeInTheDocument());
		expect(screen.getByText('GxP')).toBeInTheDocument();
		// One "2" in the spaces-table wormPending column, one in the
		// compliance panel's own worm-pending row (same count, two renders).
		expect(screen.getAllByText('2').length).toBeGreaterThanOrEqual(1);
		// The compliance panel auto-mounts for the first space (auto-selected).
		expect(screen.getByText('Compliance')).toBeInTheDocument();
	});

	it('clicking Manage on a different row switches the selected space', async () => {
		listSpacesAdmin.mockResolvedValue([
			{ id: 1, name: 'My Drive', isPersonal: true, classification: 'regular', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
			{ id: 2, name: 'Quality Records', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
		]);
		listLocks.mockResolvedValue({ locks: [] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('Quality Records')).toBeInTheDocument());
		const manageButtons = screen.getAllByRole('button', { name: t('drive.compliance.spacesTable.manage') });
		await fireEvent.click(manageButtons[1]);
		await waitFor(() => expect(listLocks).toHaveBeenCalledWith(2));
	});

	it('routes non-BZ 404/503 DriveError to AdminUnavailableState with status/requestId instead of An error occurred (EN & ZH)', async () => {
		listSpacesAdmin.mockRejectedValueOnce(new DriveError({ status: 404, code: '', detail: 'not found', requestId: 'req-drv-admin-404' }));
		const { unmount } = await renderWithPerms(['drive.view', 'system.config']);
		await waitFor(() => expect(screen.getByText('Feature disabled')).toBeInTheDocument());
		expect(screen.getByRole('link', { name: 'Open Feature Registry' })).toHaveAttribute('href', '/admin/features');
		expect(screen.queryByText('An error occurred')).not.toBeInTheDocument();
		unmount();

		setLocale('zh');
		listSpacesAdmin.mockRejectedValueOnce(new DriveError({ status: 503, code: '', detail: 'unavailable', requestId: 'req-drv-admin-503' }));
		listSpacesAdmin.mockResolvedValueOnce(SPACES);
		listLocks.mockResolvedValueOnce({ locks: [] });
		await renderWithPerms(['drive.view']);
		await waitFor(() => expect(screen.getByText('服务暂时不可用')).toBeInTheDocument());
		expect(screen.getByText('req-drv-admin-503')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: '重试' }));
		await waitFor(() => expect(screen.getByText('My Drive')).toBeInTheDocument());
	});

	it('renders ListSkeleton while locks table loads', async () => {
		listSpacesAdmin.mockResolvedValueOnce(SPACES);
		listLocks.mockReturnValueOnce(new Promise(() => {}));
		const { container } = await renderWithPerms(['drive.view']);
		await waitFor(() => expect(container.querySelector('.sj-skeleton')).not.toBeNull());
		expect(screen.getByRole('status', { name: 'Loading records…' }).getAttribute('aria-busy')).toBe('true');
		expect(screen.queryByText(t('drive.admin.lockList.empty'))).not.toBeInTheDocument();
	});

	it('shows skeleton while spaces load, empty state only after empty resolve, and retry on 500', async () => {
		const pending = Promise.withResolvers<DriveSpace[]>();
		listSpacesAdmin.mockReturnValueOnce(pending.promise);
		const view = await renderWithPerms(['drive.view']);
		await waitFor(() => expect(view.container.querySelector('.sj-skeleton')).not.toBeNull());
		expect(screen.queryByText(t('drive.compliance.spacesTable.empty'))).not.toBeInTheDocument();
		pending.resolve([]);
		await waitFor(() => expect(screen.getByText(t('drive.compliance.spacesTable.empty'))).toBeInTheDocument());
		view.unmount();

		listSpacesAdmin.mockRejectedValueOnce(new DriveError({ status: 500, code: '', detail: 'boom' }));
		listSpacesAdmin.mockResolvedValueOnce(SPACES);
		listLocks.mockResolvedValueOnce({ locks: [] });
		await renderWithPerms(['drive.view']);
		await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
		expect(screen.queryByText(t('drive.compliance.spacesTable.empty'))).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: t('common.retry') }));
		await waitFor(() => expect(screen.getByText('My Drive')).toBeInTheDocument());
	});

	it('keeps the current space locks when an earlier space read resolves last', async () => {
		const first = Promise.withResolvers<{ locks: DriveLockRow[] }>();
		const second = Promise.withResolvers<{ locks: DriveLockRow[] }>();
		listSpacesAdmin.mockResolvedValue([
			{ id: 1, name: 'Space One', isPersonal: false, classification: 'regular', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
			{ id: 2, name: 'Space Two', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
		]);
		listLocks.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(listLocks).toHaveBeenCalledWith(1));
		await fireEvent.click(screen.getAllByRole('button', { name: t('drive.compliance.spacesTable.manage') })[1]);
		await waitFor(() => expect(listLocks).toHaveBeenCalledWith(2));
		second.resolve({ locks: [lockRow({ nodeId: 602, name: 'current-space.docx' })] });
		await waitFor(() => expect(screen.getByText('current-space.docx')).toBeInTheDocument());
		first.resolve({ locks: [lockRow({ nodeId: 501, name: 'stale-space.docx' })] });
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.getByText('current-space.docx')).toBeInTheDocument();
		expect(screen.queryByText('stale-space.docx')).not.toBeInTheDocument();
	});

	it('does not show the previous space locks or empty-locks when the new space lock read fails', async () => {
		listSpacesAdmin.mockResolvedValue([
			{ id: 1, name: 'Space One', isPersonal: false, classification: 'regular', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
			{ id: 2, name: 'Space Two', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
		]);
		listLocks
			.mockResolvedValueOnce({ locks: [lockRow({ nodeId: 501, name: 'one.docx' })] })
			.mockRejectedValueOnce(new DriveError({ status: 500, code: '', detail: 'lock error' }));
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('one.docx')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: t('drive.compliance.spacesTable.manage') })[1]);
		await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
		expect(screen.queryByText('one.docx')).not.toBeInTheDocument();
		expect(screen.queryByText(t('drive.admin.lockList.empty'))).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: t('drive.admin.lockList.break') })).not.toBeInTheDocument();

		listSpacesAdmin.mockClear();
		listLocks.mockResolvedValueOnce({ locks: [lockRow({ nodeId: 602, name: 'two.docx' })] });
		await fireEvent.click(screen.getByRole('button', { name: t('common.retry') }));
		await waitFor(() => expect(screen.getByText('two.docx')).toBeInTheDocument());
		expect(listSpacesAdmin).not.toHaveBeenCalled();
	});

	it('scopes single-space lock 503 to the lock card, preserves space table, and routes Retry only to listLocks', async () => {
		listSpacesAdmin.mockResolvedValue([
			{ id: 1, name: 'Space One', isPersonal: false, classification: 'regular', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
			{ id: 2, name: 'Space Two', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
		]);
		listLocks
			.mockRejectedValueOnce(new DriveError({ status: 503, code: '', detail: 'locks down', requestId: 'req-lock-503' }))
			.mockResolvedValueOnce({ locks: [lockRow({ nodeId: 501, name: 'recovered.docx' })] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('req-lock-503')).toBeInTheDocument());
		expect(screen.getByText('Space One')).toBeInTheDocument();
		expect(screen.getByText('Space Two')).toBeInTheDocument();
		expect(screen.queryByText(t('drive.admin.lockList.empty'))).not.toBeInTheDocument();

		listSpacesAdmin.mockClear();
		await fireEvent.click(screen.getByRole('button', { name: t('common.retry') }));
		await waitFor(() => expect(screen.getByText('recovered.docx')).toBeInTheDocument());
		expect(listSpacesAdmin).not.toHaveBeenCalled();
	});

	it('clears lock unavailable error when switching spaces and re-checks space list on lock 404 retry', async () => {
		listSpacesAdmin
			.mockResolvedValueOnce([
				{ id: 1, name: 'Space One', isPersonal: false, classification: 'regular', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
				{ id: 2, name: 'Space Two', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
			])
			.mockResolvedValueOnce([
				{ id: 1, name: 'Space One', isPersonal: false, classification: 'regular', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
				{ id: 2, name: 'Space Two', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
			]);
		listLocks
			.mockRejectedValueOnce(new DriveError({ status: 404, code: '', detail: 'missing' }))
			.mockResolvedValueOnce({ locks: [lockRow({ nodeId: 702, name: 's1-recovered.docx' })] })
			.mockResolvedValueOnce({ locks: [lockRow({ nodeId: 703, name: 's2.docx' })] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('Feature disabled')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: t('common.retry') }));
		await waitFor(() => expect(listSpacesAdmin).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.getByText('s1-recovered.docx')).toBeInTheDocument());
		expect(screen.queryByText('Feature disabled')).not.toBeInTheDocument();
		await fireEvent.click(screen.getAllByRole('button', { name: t('drive.compliance.spacesTable.manage') })[1]);
		await waitFor(() => expect(screen.getByText('s2.docx')).toBeInTheDocument());
	});

	it('clears locks and break target when selected space disappears after a lock 404 space refresh', async () => {
		listSpacesAdmin
			.mockResolvedValueOnce([
				{ id: 1, name: 'Space One', isPersonal: false, classification: 'regular', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
				{ id: 2, name: 'Space Two', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
			])
			.mockResolvedValueOnce([
				{ id: 2, name: 'Space Two', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
			]);
		listLocks
			.mockRejectedValueOnce(new DriveError({ status: 404, code: '', detail: 'missing' }))
			.mockResolvedValueOnce({ locks: [lockRow({ nodeId: 501, name: 's2-only.docx' })] });
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('Feature disabled')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: t('common.retry') }));
		await waitFor(() => expect(listSpacesAdmin).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByText('Space One')).not.toBeInTheDocument());
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByText(t('drive.admin.lockList.title'))).not.toBeInTheDocument();
	});

	it('handles unknown-outcome unlock failure by re-reading authoritative locks and keeping refreshed table visible', async () => {
		listSpacesAdmin.mockResolvedValue(SPACES);
		const lock = lockRow();
		listLocks
			.mockResolvedValueOnce({ locks: [lock] })
			.mockResolvedValueOnce({ locks: [lock] })
			.mockResolvedValueOnce({ locks: [lockRow({ nodeId: 999, name: 'still-locked.docx' })] });
		unlockFile.mockRejectedValueOnce(new DriveError({ status: 504, code: '', detail: 'gateway timeout' }));
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('report.docx')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: t('drive.admin.lockList.break') }));
		await fireEvent.click(screen.getAllByRole('button', { name: t('drive.admin.lockList.break') })[1]);
		await waitFor(() => expect(listLocks).toHaveBeenCalledTimes(3));
		expect((await screen.findByRole('alert')).textContent).toContain(t('drive.errors.unknownOutcome'));
		expect(screen.getByText('still-locked.docx')).toBeInTheDocument();
	});
});

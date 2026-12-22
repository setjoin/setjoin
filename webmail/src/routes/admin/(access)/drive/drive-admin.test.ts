import { tick } from 'svelte';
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
		acquiredAt: '2026-07-10T07:00:00Z',
		expiresAt: '2026-07-10T15:00:00Z',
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
	});

	it('keeps the current space locks when an earlier space read resolves last', async () => {
		let resolveFirst!: (value: { locks: DriveLockRow[] }) => void;
		let resolveSecond!: (value: { locks: DriveLockRow[] }) => void;
		const first = new Promise<{ locks: DriveLockRow[] }>((resolve) => {
			resolveFirst = resolve;
		});
		const second = new Promise<{ locks: DriveLockRow[] }>((resolve) => {
			resolveSecond = resolve;
		});
		listSpacesAdmin.mockResolvedValue([
			SPACES[0],
			{ id: 2, name: 'Quality Records', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
		]);
		listLocks.mockImplementation((id: number) => (id === 1 ? first : second));
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(listLocks).toHaveBeenCalledWith(1));

		const manage = screen.getAllByRole('button', { name: t('drive.compliance.spacesTable.manage') });
		expect(manage).toHaveLength(2);
		await fireEvent.click(manage[1]);
		await waitFor(() => expect(listLocks).toHaveBeenCalledWith(2));

		resolveSecond({ locks: [lockRow({ nodeId: 502, name: 'current.docx' })] });
		await waitFor(() => expect(screen.getByText('current.docx')).toBeInTheDocument());

		resolveFirst({ locks: [lockRow({ nodeId: 501, name: 'stale.docx' })] });
		await first;
		await tick();

		expect(screen.getByText('current.docx')).toBeInTheDocument();
		expect(screen.queryByText('stale.docx')).not.toBeInTheDocument();
	});

	it('does not show the previous space locks when the new space lock read fails', async () => {
		listSpacesAdmin.mockResolvedValue([
			SPACES[0],
			{ id: 2, name: 'Quality Records', isPersonal: false, classification: 'gxp', role: 'admin', usedBytes: 0, quotaBytes: null, changeSeq: 0 },
		]);
		listLocks.mockResolvedValueOnce({ locks: [lockRow()] });
		listLocks.mockRejectedValueOnce(new Error('Lock list temporarily unavailable'));
		await renderWithPerms(['drive.view', 'drive.manage']);
		await waitFor(() => expect(screen.getByText('report.docx')).toBeInTheDocument());

		const manageButtons = screen.getAllByRole('button', { name: t('drive.compliance.spacesTable.manage') });
		await fireEvent.click(manageButtons[1]);
		await waitFor(() => expect(listLocks).toHaveBeenLastCalledWith(2));
		await waitFor(() => expect(screen.queryAllByRole('alert').length).toBeGreaterThan(0));

		expect(screen.queryByText('report.docx')).not.toBeInTheDocument();
	});
});

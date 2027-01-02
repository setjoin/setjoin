import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import DriveApp from '$lib/components/drive/DriveApp.svelte';
import { t } from '$lib/i18n';
import * as api from '$lib/drive/api';
import type { DriveNode, DriveNodeMeta, DriveSpace, DriveVersion } from '$lib/drive/api';
import { user } from '$lib/stores/auth';
import { uploadFile as transfer } from '$lib/drive/upload';
import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';

const ALL_CAPABILITIES = [
	'traverse', 'list_children', 'read_metadata', 'preview', 'download',
	'create_child', 'modify_content', 'rename', 'move', 'delete', 'manage_acl', 'view_audit',
] as const;

const SPACES: DriveSpace[] = [
	{ id: 1, name: 'My Drive', isPersonal: true, classification: 'regular', role: 'manager', usedBytes: 100, quotaBytes: null, changeSeq: 0, rootCapabilities: [...ALL_CAPABILITIES] },
	{ id: 2, name: 'Compliance', isPersonal: false, classification: 'secure', role: 'manager', usedBytes: 500, quotaBytes: 1000, changeSeq: 0, rootCapabilities: [...ALL_CAPABILITIES] },
	{ id: 3, name: 'Quality Records', isPersonal: false, classification: 'gxp', role: 'manager', usedBytes: 0, quotaBytes: null, changeSeq: 0, rootCapabilities: [...ALL_CAPABILITIES] },
];

const FOLDER_NODES: DriveNode[] = [{ id: 601, parentId: null, kind: 'folder', name: 'Docs', branchCount: 0, lock: null, capabilities: [...ALL_CAPABILITIES], traverseOnly: false }];

const LISTING: DriveNode[] = [
	{ ...FOLDER_NODES[0] },
	{
		id: 501,
		parentId: null,
		kind: 'file',
		name: 'report.pdf',
		size: 2048,
		contentType: 'application/pdf',
		headVersionId: 701,
		branchCount: 0,
		lock: null,
		capabilities: [...ALL_CAPABILITIES],
		traverseOnly: false,
	},
];

const VERSIONS: DriveVersion[] = [
	{ id: 702, parentVersionId: 701, conflictOf: 701, sha256: 'b'.repeat(64), size: 120, author: 2, previewStatus: 'ready', createdAt: new Date().toISOString(), branchId: null, labels: [] },
	{ id: 701, parentVersionId: null, conflictOf: null, sha256: 'a'.repeat(64), size: 100, author: 1, previewStatus: 'ready', createdAt: new Date().toISOString(), branchId: null, labels: [] },
];

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		listSpaces: vi.fn(async () => SPACES),
		createSpace: vi.fn(),
		patchSpace: vi.fn(),
		listMembers: vi.fn(async () => []),
		grantMember: vi.fn(),
		revokeMember: vi.fn(),
		// DriveTree calls tree(spaceId, {}) / ({parent}); DriveApp always passes
		// an explicit `deleted` key — that's the cheapest way to tell the two
		// call sites apart from a single mock.
		tree: vi.fn(async (_spaceId: number, opts: { parent?: number | null; deleted?: boolean }) =>
			'deleted' in opts ? LISTING : FOLDER_NODES,
		),
		changes: vi.fn(async () => ({ changed: [] })),
		createNode: vi.fn(async () => ({ id: 999 })),
		getNodesMeta: vi.fn(),
		renameNode: vi.fn(),
		moveNode: vi.fn(),
		trashNode: vi.fn(),
		restoreNode: vi.fn(),
		destroyNode: vi.fn(),
		headChunk: vi.fn(async () => false),
		putChunk: vi.fn(async () => undefined),
		putVersion: vi.fn(async () => ({ versionId: 703, conflict: false, branchId: null, headVersionId: 703, wormPending: false })),
		listVersions: vi.fn(async () => VERSIONS),
		// P4: BranchPanel/VersionDrawer self-fetch branches on mount.
		listBranches: vi.fn(async () => []),
		createBranch: vi.fn(async () => ({ branchId: 42 })),
		setWatch: vi.fn(),
		removeWatch: vi.fn(),
		listWatches: vi.fn(async () => []),
	};
});

vi.mock('$lib/drive/upload', () => ({
	uploadFile: vi.fn(),
}));

describe('Drive App', () => {
	let reservation: DriveNodeMeta;
	const receipt = { versionId: 703, conflict: false, branchId: null, headVersionId: 703, wormPending: false };
	const quota = () => new api.DriveError({ status: 413, code: 'BZ148', detail: 'space quota exceeded' });

	async function pick(container: HTMLElement, file: File) {
		const input = container.querySelector('input[type="file"][multiple]') as HTMLInputElement;
		Object.defineProperty(input, 'files', { value: [file], configurable: true });
		await fireEvent.change(input);
	}

	async function startFile() {
		const view = await renderAsUser(DriveApp);
		await screen.findByText('report.pdf');
		const file = new File(['payload'], 'new.txt', { type: 'text/plain' });
		await pick(view.container, file);
		return { ...view, file };
	}

	function retryButton() {
		return screen.findByRole('button', { name: t('common.retry') });
	}

	// ponytail: real timers — DriveApp's 30s change-poll interval is cleared
	// on unmount by its own $effect cleanup (testing-library unmounts after
	// each test), so there's no dangling-timer risk here; fake timers would
	// only fight waitFor's own internal setTimeout-based polling loop.
	beforeEach(async () => {
		resetStores();
		vi.mocked(api.listSpaces).mockReset().mockResolvedValue(SPACES);
		vi.mocked(api.createNode).mockReset().mockImplementation(async body => {
			reservation = {
				nodeId: 999, spaceId: body.spaceId, parentId: body.parentId, kind: body.kind, name: body.name,
				deletedAt: null, headVersionId: null, contentSha256: null, sizeBytes: 0,
				contentType: body.contentType ?? null, branchCount: 0, capabilities: [...ALL_CAPABILITIES], traverseOnly: false,
			};
			return { id: reservation.nodeId };
		});
		vi.mocked(api.getNodesMeta).mockReset().mockImplementation(async () => [reservation]);
		vi.mocked(api.trashNode).mockClear();
		vi.mocked(api.destroyNode).mockClear();
		// Clear module mock history between branch, watch and upload journeys.
		const { createBranch, setWatch, removeWatch } = await import('$lib/drive/api');
		vi.mocked(transfer).mockReset().mockResolvedValue(receipt);
		vi.mocked(createBranch).mockClear();
		vi.mocked(setWatch).mockClear();
		vi.mocked(removeWatch).mockClear();
	});

	afterEach(() => {
		vi.restoreAllMocks();
	});

	it('renders the space list with the personal space pinned first and a classification badge (icon + text)', async () => {
		const { container } = await renderAsUser(DriveApp);
		await waitFor(() => expect(container.querySelector('.sp-list__items')).toBeTruthy());
		const rows = container.querySelectorAll('.sp-row__name');
		expect(rows[0]).toHaveTextContent('My Drive');
		expect(rows[1]).toHaveTextContent('Compliance');
		// classification badge: icon + TEXT together, never color alone.
		expect(screen.getByText(t('drive.space.classification.secure'))).toBeInTheDocument();
	});

	it('the folder tree exposes role=tree / role=treeitem with aria-expanded', async () => {
		const { container } = await renderAsUser(DriveApp);
		const tree = await waitFor(() => {
			const el = container.querySelector('[role="tree"]');
			expect(el).toBeTruthy();
			return el as HTMLElement;
		});
		const items = tree.querySelectorAll('[role="treeitem"]');
		expect(items.length).toBeGreaterThan(0);
		const docsRow = Array.from(items).find((el) => el.textContent?.includes('Docs'));
		expect(docsRow?.getAttribute('aria-expanded')).toBe('false');
	});

	it('selecting a file opens the VersionDrawer listing versions, with a conflict badge on the conflicting one', async () => {
		await renderAsUser(DriveApp);
		await waitFor(() => expect(screen.getByText('report.pdf')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('report.pdf'));
		await waitFor(() => expect(screen.getByText(t('drive.version.conflict'))).toBeInTheDocument());
		// Only the conflicting version (id 702) carries the badge — the earlier
		// clean version (701) shows Current instead (it renders first in the
		// mocked newest-first list).
		expect(screen.getByText(t('drive.version.current'))).toBeInTheDocument();
	});

	it('renders a quota bar with aria-valuenow when a space has quotaBytes set', async () => {
		const { container } = await renderAsUser(DriveApp);
		await waitFor(() => expect(screen.getByText('Compliance')).toBeInTheDocument());
		const bars = container.querySelectorAll('[role="progressbar"]');
		const quotaBar = Array.from(bars).find((b) => b.getAttribute('aria-valuenow') === '500');
		expect(quotaBar).toBeTruthy();
	});

	it('reports a BZ148 quota error outside the polite notice banner and retries the confirmed node exactly once', async () => {
		const { uploadFile } = await import('$lib/drive/upload');
		const { DriveError } = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
		vi.mocked(uploadFile).mockRejectedValueOnce(new DriveError({ status: 413, code: 'BZ148', detail: 'space quota exceeded' }));

		const { container } = await renderAsUser(DriveApp);
		await waitFor(() => expect(container.querySelector('input[type="file"][multiple]')).toBeTruthy());

		const fileInput = container.querySelector('input[type="file"][multiple]') as HTMLInputElement;
		expect(fileInput).toBeTruthy();
		const file = new File(['x'.repeat(10)], 'big.bin', { type: 'application/octet-stream' });
		Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });
		await fireEvent.change(fileInput);

		// The per-file upload tray also shows the error. Check the page alert.
		await waitFor(() => {
			const alert = container.querySelector('.drive-app__error [role="alert"]');
			expect(alert).toHaveTextContent(t('drive.upload.quotaExceeded'));
			expect(alert?.closest('[aria-live="polite"]')).toBeNull();
		});
		const retry = await retryButton();
		expect(retry).toHaveAccessibleDescription('big.bin');
		await pick(container, new File(['different'], 'big.bin'));
		expect(api.createNode).toHaveBeenCalledOnce();
		expect(uploadFile).toHaveBeenCalledOnce();
		const pending = Promise.withResolvers<DriveNodeMeta[]>();
		vi.mocked(api.getNodesMeta).mockReturnValueOnce(pending.promise);
		retry.click();
		retry.click();
		await tick();
		expect(api.getNodesMeta).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
		pending.resolve([reservation]);
		await screen.findByText(t('drive.upload.complete'));
		expect(uploadFile).toHaveBeenCalledTimes(2);
		expect(uploadFile).toHaveBeenLastCalledWith(1, 999, file, expect.objectContaining({
			baseVersionId: null, contentType: file.type, signal: expect.any(AbortSignal),
		}));
		expect(vi.mocked(uploadFile).mock.calls[1][2]).toBe(file);
		expect(api.createNode).toHaveBeenCalledOnce();
		expect(container.querySelector('.drive-app__error')).toBeNull();
		expect(api.trashNode).not.toHaveBeenCalled();
		expect(api.destroyNode).not.toHaveBeenCalled();
	});

	it('keeps an interrupted retry after offline metadata reads and reports a replay without another create', async () => {
		vi.mocked(transfer).mockRejectedValueOnce(quota())
			.mockRejectedValueOnce(new TypeError('offline'))
			.mockResolvedValueOnce({ ...receipt, replayed: true, headVersionId: 704 });
		const { file } = await startFile();
		const retry = await retryButton();
		vi.mocked(api.getNodesMeta).mockResolvedValueOnce([reservation]).mockRejectedValueOnce(new TypeError('offline'));
		await fireEvent.click(retry);
		await waitFor(() => expect(transfer).toHaveBeenCalledTimes(2));
		await fireEvent.click(await retryButton());
		await screen.findByText(t('drive.version.replayed'));
		expect(transfer).toHaveBeenCalledTimes(3);
		expect(api.createNode).toHaveBeenCalledOnce();
		expect(vi.mocked(transfer).mock.calls.map(([space, node, source]) => [space, node, source])).toEqual([
			[1, 999, file], [1, 999, file], [1, 999, file],
		]);
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
	});

	it('refreshes after an uncertain create without adopting an existing same-name file or deleting it', async () => {
		vi.mocked(api.createNode).mockRejectedValueOnce(new DOMException('timeout', 'TimeoutError'));
		const { container } = await renderAsUser(DriveApp);
		await screen.findByText('report.pdf');
		vi.mocked(api.tree).mockClear();
		await pick(container, new File(['new'], 'report.pdf'));
		await screen.findByText(t('drive.errors.unknownOutcome'));
		expect(api.tree).toHaveBeenCalledWith(1, { parent: null, deleted: false });
		expect(api.getNodesMeta).not.toHaveBeenCalled();
		expect(transfer).not.toHaveBeenCalled();
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
		expect(api.trashNode).not.toHaveBeenCalled();
		expect(api.destroyNode).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])('refuses a malformed node receipt %s', async id => {
		vi.mocked(api.createNode).mockResolvedValueOnce({ id });
		await startFile();
		await screen.findByText(t('drive.errors.unknownOutcome'));
		expect(api.getNodesMeta).not.toHaveBeenCalled();
		expect(transfer).not.toHaveBeenCalled();
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
	});

	it('sees a committed version after a lost response and never resubmits or deletes it', async () => {
		vi.mocked(transfer).mockImplementationOnce(async () => {
			reservation = { ...reservation, headVersionId: 703, contentSha256: 'a'.repeat(64), sizeBytes: 7 };
			throw new api.DriveError({ status: 503, code: '', detail: 'commit outcome unknown' });
		});
		await startFile();
		await screen.findByText(t('drive.office.conflict'));
		expect(api.getNodesMeta).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
		expect(screen.queryByText(t('drive.upload.complete'))).toBeNull();
		expect(transfer).toHaveBeenCalledOnce();
		expect(api.trashNode).not.toHaveBeenCalled();
		expect(api.destroyNode).not.toHaveBeenCalled();
	});

	it.each([
		['wrong node', { nodeId: 998 }], ['wrong space', { spaceId: 2 }], ['moved', { parentId: 601 }],
		['renamed', { name: 'other.txt' }], ['deleted', { deletedAt: '2026-01-01' }], ['folder', { kind: 'folder' }],
		['new head', { headVersionId: 703 }], ['branch', { branchCount: 1 }], ['content', { sizeBytes: 1 }],
		['MIME type', { contentType: 'text/csv' }], ['digest', { contentSha256: 'b'.repeat(64) }],
		['path only', { traverseOnly: true }], ['revoked write', { capabilities: ['read_metadata'] }],
	] satisfies Array<[string, Partial<DriveNodeMeta>]>)('retires a changed reservation on retry (%s)', async (_reason, patch) => {
		vi.mocked(transfer).mockRejectedValueOnce(quota());
		await startFile();
		const retry = await retryButton();
		reservation = { ...reservation, ...patch };
		await fireEvent.click(retry);
		await waitFor(() => expect(screen.queryByText('new.txt')).toBeNull());
		expect(transfer).toHaveBeenCalledOnce();
		expect(api.createNode).toHaveBeenCalledOnce();
		expect(api.trashNode).not.toHaveBeenCalled();
		expect(api.destroyNode).not.toHaveBeenCalled();
	});

	it('uses the selected ACL epoch on the original transfer and stops when it changes before commit', async () => {
		const aclSpace: DriveSpace = { ...SPACES[0], aclMode: 'acl', aclEpoch: 7 };
		vi.mocked(api.listSpaces).mockResolvedValue([aclSpace]);
		vi.mocked(transfer).mockImplementationOnce(async (_space, _node, _file, options) => {
			vi.mocked(api.listSpaces).mockResolvedValue([{ ...aclSpace, aclEpoch: 8 }]);
			await options.beforeCommit?.();
			return receipt;
		});
		const { file } = await startFile();
		await screen.findByText(t('drive.access.changedWhileEditing'));
		expect(transfer).toHaveBeenCalledWith(1, 999, file, expect.objectContaining({ aclEpoch: 7 }));
		expect(screen.queryByText(t('drive.upload.complete'))).toBeNull();
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
	});

	it('does not reserve a name after the selected ACL epoch has expired', async () => {
		const aclSpace: DriveSpace = { ...SPACES[0], aclMode: 'acl', aclEpoch: 7 };
		vi.mocked(api.listSpaces).mockResolvedValueOnce([aclSpace]).mockResolvedValue([{ ...aclSpace, aclEpoch: 8 }]);
		await startFile();
		await screen.findByText(t('drive.access.changedWhileEditing'));
		expect(api.createNode).not.toHaveBeenCalled();
		expect(transfer).not.toHaveBeenCalled();
	});

	it.each([
		[401, '', 'drive.errors.sessionExpired'],
		[403, 'BZ140', 'drive.errors.BZ140'],
		[409, 'BZ254', 'drive.access.changedWhileEditing'],
	] as const)('retires a reservation on a %s response from the upload endpoint', async (status, code, key) => {
		vi.mocked(transfer).mockRejectedValueOnce(new api.DriveError({ status, code, detail: 'private diagnostic' }));
		await startFile();
		await screen.findByText(t(key));
		expect(screen.queryByText('private diagnostic')).toBeNull();
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
		expect(api.trashNode).not.toHaveBeenCalled();
	});

	it('rejects stale grants before retrying even if the old capabilities are still displayed', async () => {
		const aclSpace: DriveSpace = { ...SPACES[0], aclMode: 'acl', aclEpoch: 7 };
		vi.mocked(api.listSpaces).mockResolvedValue([aclSpace]);
		vi.mocked(transfer).mockRejectedValueOnce(quota());
		await startFile();
		const retry = await retryButton();
		vi.mocked(api.listSpaces).mockResolvedValue([{ ...aclSpace, aclEpoch: 8 }]);
		await fireEvent.click(retry);
		await screen.findByText(t('drive.access.changedWhileEditing'));
		expect(transfer).toHaveBeenCalledOnce();
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
	});

	it('requires create access to the exact parent as well as write access to the new file', async () => {
		const { container } = await renderAsUser(DriveApp);
		await screen.findByText('report.pdf');
		await fireEvent.keyDown(await screen.findByRole('treeitem', { name: /Docs/ }), { key: 'Enter' });
		await waitFor(() => expect(api.tree).toHaveBeenCalledWith(1, { parent: 601, deleted: false }));
		const parent: DriveNodeMeta = {
			nodeId: 601, parentId: null, spaceId: 1, kind: 'folder', name: 'Docs', capabilities: [...ALL_CAPABILITIES],
			traverseOnly: false, deletedAt: null, headVersionId: null, contentSha256: null, branchCount: 0,
			sizeBytes: null, contentType: null,
		};
		vi.mocked(api.getNodesMeta).mockImplementation(async () => [parent, reservation]);
		vi.mocked(transfer).mockRejectedValueOnce(quota());
		await pick(container, new File(['new'], 'private.txt'));
		const retry = await retryButton();
		expect(api.getNodesMeta).toHaveBeenCalledWith([999, 601], expect.any(AbortSignal));
		parent.capabilities = ['read_metadata'];
		await fireEvent.click(retry);
		await screen.findByText(t('drive.errors.BZ140'));
		expect(transfer).toHaveBeenCalledOnce();
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
	});

	it('blocks a guest even with an old writable projection', async () => {
		const { container } = await renderAsUser(DriveApp, {}, { accountType: 'guest' });
		await screen.findByText('report.pdf');
		expect(container.querySelector('input[type="file"][multiple]')).toBeNull();
		expect(api.createNode).not.toHaveBeenCalled();
	});

	it('pauses a transfer when switching spaces and only resumes in the original space', async () => {
		const pending = Promise.withResolvers<api.PutVersionResult>();
		vi.mocked(transfer).mockReturnValueOnce(pending.promise);
		const { file } = await startFile();
		await waitFor(() => expect(transfer).toHaveBeenCalledOnce());
		const first = vi.mocked(transfer).mock.calls[0][3];
		await fireEvent.click(screen.getByText('Compliance'));
		expect(first.signal?.aborted).toBe(true);
		expect(screen.queryByText(file.name)).toBeNull();
		pending.resolve({ ...receipt, wormPending: true });
		await pending.promise;
		await tick();
		expect(screen.queryByText(t('drive.version.wormPendingBanner'))).toBeNull();
		await fireEvent.click(screen.getByText('My Drive', { selector: '.sp-row__name' }));
		await fireEvent.click(await retryButton());
		await screen.findByText(t('drive.upload.complete'));
		expect(transfer).toHaveBeenLastCalledWith(1, 999, file, expect.objectContaining({ baseVersionId: null }));
		expect(vi.mocked(transfer).mock.calls[1][3].signal?.aborted).toBe(false);
		expect(api.createNode).toHaveBeenCalledOnce();
	});

	it('keeps the creation receipt on navigation, without starting a transfer in another space', async () => {
		const pending = Promise.withResolvers<{ id: number }>();
		vi.mocked(api.createNode).mockReturnValueOnce(pending.promise);
		const { file } = await startFile();
		await fireEvent.click(screen.getByText('Compliance'));
		pending.resolve({ id: 999 });
		await pending.promise;
		await tick();
		expect(transfer).not.toHaveBeenCalled();
		expect(screen.queryByText(file.name)).toBeNull();
		await fireEvent.click(screen.getByText('My Drive', { selector: '.sp-row__name' }));
		await retryButton();
		expect(api.createNode).toHaveBeenCalledOnce();
		expect(transfer).not.toHaveBeenCalled();
	});

	it('retires a paused reservation if its space is revoked while another space is active', async () => {
		vi.mocked(transfer).mockRejectedValueOnce(quota());
		const { file } = await startFile();
		await retryButton();
		await fireEvent.click(screen.getByText('Compliance'));
		await getWebmailSyncCoordinator('member').handleScopeRevoked({ scopeKind: 'space', scopeId: '1' });
		await fireEvent.click(screen.getByText('My Drive', { selector: '.sp-row__name' }));
		await screen.findByText('report.pdf');
		expect(screen.queryByText(file.name)).toBeNull();
		expect(screen.queryByRole('button', { name: t('common.retry') })).toBeNull();
		expect(transfer).toHaveBeenCalledOnce();
	});

	it.each(['account change', 'revocation', 'unmount'])('aborts an in-flight retry on %s and drops late responses', async action => {
		vi.mocked(transfer).mockRejectedValueOnce(quota());
		const { file, authUser, unmount } = await startFile();
		const retry = await retryButton();
		const pending = Promise.withResolvers<DriveNodeMeta[]>();
		vi.mocked(api.getNodesMeta).mockReturnValueOnce(pending.promise);
		await fireEvent.click(retry);
		const signal = vi.mocked(api.getNodesMeta).mock.calls.at(-1)?.[1];
		expect(signal?.aborted).toBe(false);
		if (action === 'account change') user.set({ ...authUser, email: 'new@test.local', userId: 9 });
		else if (action === 'revocation') {
			await getWebmailSyncCoordinator('member').handleScopeRevoked({ scopeKind: 'space', scopeId: '1' });
		} else await unmount();
		expect(signal?.aborted).toBe(true);
		pending.resolve([reservation]);
		await pending.promise;
		await tick();
		expect(screen.queryByText(file.name)).toBeNull();
		expect(transfer).toHaveBeenCalledOnce();
		expect(api.createNode).toHaveBeenCalledOnce();
	});

	it('dismissing a failed upload forgets the local file without trashing its reservation', async () => {
		vi.mocked(transfer).mockRejectedValueOnce(quota());
		await startFile();
		await retryButton();
		const tray = within(screen.getByRole('region', { name: t('drive.upload.progress') }));
		await fireEvent.click(tray.getByRole('button', { name: t('common.close') }));
		expect(screen.queryByText('new.txt')).toBeNull();
		expect(api.trashNode).not.toHaveBeenCalled();
		expect(api.destroyNode).not.toHaveBeenCalled();
	});

	it('a BZ149 hard-lock error on "upload new version" offers save-as-branch; confirming creates a branch then re-uploads with its id', async () => {
		const { uploadFile } = await import('$lib/drive/upload');
		const { DriveError, createBranch } = await import('$lib/drive/api');
		vi.mocked(uploadFile)
			.mockRejectedValueOnce(new DriveError({ status: 423, code: 'BZ149', detail: 'file is locked', extensions: { holderId: 9 } }))
			.mockResolvedValueOnce({ versionId: 900, conflict: false, branchId: 42, headVersionId: 703, wormPending: false });

		const { container } = await renderAsUser(DriveApp);
		await waitFor(() => expect(screen.getByText('report.pdf')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('report.pdf'));
		await waitFor(() => expect(container.querySelector('.vd__file-input')).toBeTruthy());

		const versionInput = container.querySelector('.vd__file-input') as HTMLInputElement;
		const file = new File(['x'], 'report.pdf', { type: 'application/pdf' });
		Object.defineProperty(versionInput, 'files', { value: [file], configurable: true });
		await fireEvent.change(versionInput);

		await waitFor(() => expect(screen.getByText(t('drive.lock.saveAsBranchPrompt', { name: '#9' }))).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: t('drive.lock.saveAsBranch') }));

		await waitFor(() => expect(createBranch).toHaveBeenCalledWith(501, expect.any(String), 701));
		await waitFor(() => expect(uploadFile).toHaveBeenCalledTimes(2));
		expect(uploadFile).toHaveBeenLastCalledWith(1, 501, file, expect.objectContaining({ branchId: 42 }));
		expect(screen.queryByText(t('drive.lock.saveAsBranchPrompt', { name: '#9' }))).not.toBeInTheDocument();
	});

	it('canceling the save-as-branch prompt sends nothing further', async () => {
		const { uploadFile } = await import('$lib/drive/upload');
		const { DriveError, createBranch } = await import('$lib/drive/api');
		vi.mocked(uploadFile).mockRejectedValueOnce(new DriveError({ status: 423, code: 'BZ149', detail: 'file is locked', extensions: { holderId: 9 } }));

		const { container } = await renderAsUser(DriveApp);
		await waitFor(() => expect(screen.getByText('report.pdf')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('report.pdf'));
		await waitFor(() => expect(container.querySelector('.vd__file-input')).toBeTruthy());

		const versionInput = container.querySelector('.vd__file-input') as HTMLInputElement;
		const file = new File(['x'], 'report.pdf', { type: 'application/pdf' });
		Object.defineProperty(versionInput, 'files', { value: [file], configurable: true });
		await fireEvent.change(versionInput);

		await waitFor(() => expect(screen.getByText(t('drive.lock.saveAsBranchPrompt', { name: '#9' }))).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: t('common.cancel') }));

		expect(createBranch).not.toHaveBeenCalled();
		expect(uploadFile).toHaveBeenCalledTimes(1); // only the original failed attempt
	});

	it('P5: a gxp space requires a change note before a new-file upload proceeds, then uploads with it', async () => {
		const { uploadFile } = await import('$lib/drive/upload');
		vi.mocked(uploadFile).mockRejectedValueOnce(quota())
			.mockResolvedValue({ versionId: 900, conflict: false, branchId: null, headVersionId: 900, wormPending: false });

		const { container } = await renderAsUser(DriveApp);
		await waitFor(() => expect(screen.getByText('Quality Records')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Quality Records'));
		await waitFor(() => expect(container.querySelector('input[type="file"][multiple]')).toBeTruthy());

		const fileInput = container.querySelector('input[type="file"][multiple]') as HTMLInputElement;
		const file = new File(['x'], 'protocol.pdf', { type: 'application/pdf' });
		Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });
		await fireEvent.change(fileInput);

		// The upload must NOT start until the note is supplied — the dialog gates it.
		expect(uploadFile).not.toHaveBeenCalled();
		expect(api.createNode).not.toHaveBeenCalled();
		await fireEvent.input(screen.getByLabelText(t('drive.version.changeNotePrompt')), {
			target: { value: 'Initial protocol upload' },
		});
		await fireEvent.click(screen.getByRole('button', { name: t('drive.version.changeNoteSave') }));

		await waitFor(() =>
			expect(uploadFile).toHaveBeenCalledWith(3, 999, file, expect.objectContaining({ note: 'Initial protocol upload' })),
		);
		await fireEvent.click(await retryButton());
		await screen.findByText(t('drive.upload.complete'));
		expect(api.createNode).toHaveBeenCalledOnce();
		expect(uploadFile).toHaveBeenCalledTimes(2);
		expect(uploadFile).toHaveBeenLastCalledWith(3, 999, file, expect.objectContaining({ note: 'Initial protocol upload' }));
	});

	it('P5: cancelling the change-note dialog uploads nothing', async () => {
		const { uploadFile } = await import('$lib/drive/upload');
		const { container } = await renderAsUser(DriveApp);
		await waitFor(() => expect(screen.getByText('Quality Records')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Quality Records'));
		await waitFor(() => expect(container.querySelector('input[type="file"][multiple]')).toBeTruthy());

		const fileInput = container.querySelector('input[type="file"][multiple]') as HTMLInputElement;
		const file = new File(['x'], 'protocol.pdf', { type: 'application/pdf' });
		Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });
		await fireEvent.change(fileInput);

		await waitFor(() => expect(screen.getByLabelText(t('drive.version.changeNotePrompt'))).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: t('common.cancel') }));

		expect(screen.queryByLabelText(t('drive.version.changeNotePrompt'))).not.toBeInTheDocument();
		expect(uploadFile).not.toHaveBeenCalled();
	});

	it('P5: a wormPending:true save result shows a passive notice, never an error', async () => {
		const { uploadFile } = await import('$lib/drive/upload');
		vi.mocked(uploadFile).mockResolvedValue({ versionId: 900, conflict: false, branchId: null, headVersionId: 900, wormPending: true });

		const { container } = await renderAsUser(DriveApp);
		const banner = container.querySelector('.drive-app__banner[aria-live="polite"]');
		expect(banner).toBeInTheDocument();
		expect(banner?.textContent).toBe('');
		await waitFor(() => expect(screen.getByText('Quality Records')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Quality Records'));
		await waitFor(() => expect(container.querySelector('input[type="file"][multiple]')).toBeTruthy());

		const fileInput = container.querySelector('input[type="file"][multiple]') as HTMLInputElement;
		const file = new File(['x'], 'protocol.pdf', { type: 'application/pdf' });
		Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });
		await fireEvent.change(fileInput);
		await fireEvent.input(screen.getByLabelText(t('drive.version.changeNotePrompt')), { target: { value: 'note' } });
		await fireEvent.click(screen.getByRole('button', { name: t('drive.version.changeNoteSave') }));

		await waitFor(() => expect(banner).toHaveTextContent(t('drive.version.wormPendingBanner')));
		expect(screen.getByRole('status')).toBe(banner);
		expect(container.querySelector('.drive-app__error')).toBeNull();
	});
});

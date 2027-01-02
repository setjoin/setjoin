import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { writable } from 'svelte/store';
import { authenticated, user } from '$lib/stores/auth';
import { t } from '$lib/i18n';
import DriveApp from './DriveApp.svelte';

const h = vi.hoisted(() => ({
	getNodeAccess: vi.fn(), getNodesMeta: vi.fn(), listDriveQuickView: vi.fn(), history: vi.fn(), listSpaces: vi.fn(), tree: vi.fn(), changesPage: vi.fn(), treePage: vi.fn(), listVersions: vi.fn(), changes: vi.fn(), createSpace: vi.fn(), createNode: vi.fn(),
	renameNode: vi.fn(), trashNode: vi.fn(), restoreNode: vi.fn(), restoreVersion: vi.fn(), destroyNode: vi.fn(), spaceAsOf: vi.fn(),
	fetchVersionContent: vi.fn(), searchNodes: vi.fn(), listBranches: vi.fn(), lockFile: vi.fn(), unlockFile: vi.fn(),
	listMembers: vi.fn(), revokeMember: vi.fn(),
	watch: vi.fn(), unwatch: vi.fn(), loadWatches: vi.fn(), showToast: vi.fn(), subscribeEvent: vi.fn(),
	watchHandler: undefined as undefined | ((event: { nodeId?: number; op?: string }) => void),
}));

vi.mock('$lib/drive/api', async () => ({
	...(await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api')),
	getNodeAccess: h.getNodeAccess, getNodesMeta: h.getNodesMeta, listDriveQuickView: h.listDriveQuickView,
	history: h.history, listSpaces: h.listSpaces, tree: h.tree, changesPage: h.changesPage, treePage: h.treePage, listVersions: h.listVersions, changes: h.changes,
	createSpace: h.createSpace, createNode: h.createNode, renameNode: h.renameNode, trashNode: h.trashNode,
	restoreNode: h.restoreNode, restoreVersion: h.restoreVersion, destroyNode: h.destroyNode, spaceAsOf: h.spaceAsOf,
	fetchVersionContent: h.fetchVersionContent, searchNodes: h.searchNodes, listBranches: h.listBranches,
	activity: async () => ({ items: [] }), listMembers: h.listMembers, revokeMember: h.revokeMember,
	lockFile: h.lockFile, unlockFile: h.unlockFile,
}));
vi.mock('$lib/drive/watches.svelte', () => ({
	driveWatches: { load: h.loadWatches, watch: h.watch, unwatch: h.unwatch, toggle: h.watch, isWatched: (nodeId: number) => nodeId === 12, list: () => [{ nodeId: 12, nodeName: 'Roadmap.docx', ops: null }] },
}));
vi.mock('$lib/jmap/websocket', () => ({ subscribeEvent: h.subscribeEvent }));
vi.mock('$lib/components/ui', async () => ({ ...(await vi.importActual<typeof import('$lib/components/ui')>('$lib/components/ui')), showToast: h.showToast }));
vi.mock('$lib/drive/uploadOrchestrator.svelte', () => ({
	uploadOrchestrator: { uploads: [], start: vi.fn(), remove: vi.fn() }, uploadErrorMessage: () => 'Upload failed',
}));
vi.mock('$lib/drive/opener.svelte', () => ({ inAppRenderer: { current: null, open: vi.fn(), close: vi.fn() } }));

const allCaps = ['traverse', 'list_children', 'read_metadata', 'preview', 'download', 'create_child', 'modify_content', 'rename', 'move', 'delete', 'manage_acl', 'view_audit'] as const;
const space = { id: 7, name: 'Product', isPersonal: false, classification: 'regular' as const, role: 'manager' as const, usedBytes: 2048, quotaBytes: 10240, changeSeq: 2, rootCapabilities: [...allCaps] };
const folder = { id: 11, spaceId: 7, parentId: null, kind: 'folder' as const, name: 'Plans', size: null, branchCount: 0, lock: null, capabilities: [...allCaps], traverseOnly: false };
const file = { id: 12, spaceId: 7, parentId: null, kind: 'file' as const, name: 'Roadmap.docx', size: 4096, headVersionId: 21, branchCount: 1, lock: null, capabilities: [...allCaps], traverseOnly: false };
const version = { id: 21, parentVersionId: null, conflictOf: null, sha256: 'a'.repeat(64), size: 4096, contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', author: 1, createdAt: '2026-07-20T10:00:00Z', note: 'Initial', previewStatus: 'ready', branchId: null, labels: [] };

describe('DriveApp', () => {
	beforeEach(() => {
		for (const mock of Object.values(h)) if (typeof mock === 'function' && 'mockReset' in mock) (mock as ReturnType<typeof vi.fn>).mockReset();
		h.history.mockRejectedValue({ status: 404 });
		h.listMembers.mockResolvedValue([]);
		h.listSpaces.mockResolvedValue([space]); h.tree.mockResolvedValue([folder, file]); h.listVersions.mockResolvedValue([version]);
		h.changes.mockResolvedValue({ changed: [], newState: 2 }); h.createSpace.mockResolvedValue({ id: 8 }); h.createNode.mockResolvedValue({ id: 30 });
		h.renameNode.mockResolvedValue(undefined); h.trashNode.mockResolvedValue(undefined); h.restoreNode.mockResolvedValue(undefined); h.destroyNode.mockResolvedValue(undefined);
		h.spaceAsOf.mockResolvedValue({ items: [] }); h.searchNodes.mockResolvedValue({ items: [] }); h.listBranches.mockResolvedValue([]);
		h.lockFile.mockResolvedValue({ status: 'acquired', mode: 'soft' }); h.unlockFile.mockResolvedValue(undefined);
		h.watch.mockResolvedValue(undefined); h.unwatch.mockResolvedValue(undefined); h.loadWatches.mockResolvedValue(undefined);
		h.subscribeEvent.mockImplementation((_type, handler) => { h.watchHandler = handler; return vi.fn(); });
	});
	afterEach(() => vi.useRealTimers());

	it('owns the Drive page with one level-1 heading while loading and after the listing resolves', async () => {
		render(DriveApp);
		expect(screen.getByRole('heading', { level: 1, name: 'Drive' })).toBeInTheDocument();
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
	});

	it('continues ACL-filtered changes pages and installs one complete folder snapshot on a coordinator wakeup', async () => {
		const { getWebmailSyncCoordinator } = await import('$lib/sync/webmail/runtime.svelte');
		const view = render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		h.changesPage.mockResolvedValueOnce({ changed: [], newState: 65, hasMore: true, bytes: 90 })
			.mockResolvedValueOnce({ changed: [{seq: 66}], newState: 66, hasMore: false, bytes: 110 });
		const second = Promise.withResolvers<{nodes: typeof file[]; hasMore: boolean; head: number; bytes: number}>();
		h.treePage.mockResolvedValueOnce({nodes: [{...file, id: 20, name: 'first part'}], hasMore: true, head: 66, bytes: 150})
			.mockImplementationOnce(() => second.promise);
		const coordinator = getWebmailSyncCoordinator('member');
		coordinator.handleWakeup({scopeKind: 'space', scopeId: '7', seq: 66});
		try {
			await vi.waitFor(() => expect(h.treePage).toHaveBeenCalledTimes(2));
			expect(h.changesPage.mock.calls[1][1]).toBe(65);
			expect(screen.queryByText('first part')).toBeNull();
			second.resolve({nodes: [{...file, id: 21, name: 'second part'}], hasMore: false, head: 66, bytes: 160});
			await coordinator.flush();
			await vi.waitFor(() => expect(screen.getByText('second part')).toBeTruthy());
			expect(screen.getByText('first part')).toBeTruthy();
			expect(screen.queryByText('Roadmap.docx')).toBeNull();
			expect(h.changes).not.toHaveBeenCalled();
		} finally { await view.unmount(); }
	});

	it('keeps a branch draft when sync replaces the selected file with a fresh row', async () => {
		const { getWebmailSyncCoordinator } = await import('$lib/sync/webmail/runtime.svelte');
		const view = render(DriveApp);
		try {
			await fireEvent.click(await screen.findByText(file.name));
			await fireEvent.click(await screen.findByRole('button', { name: 'Branches' }));
			await fireEvent.input(screen.getByLabelText('Branch name'), { target: { value: 'Review' } });
			h.changesPage.mockResolvedValueOnce({ changed: [{ seq: 9 }], newState: 9, hasMore: false, bytes: 60 });
			h.treePage.mockResolvedValueOnce({ nodes: [{ ...file, name: 'Revised.docx' }], head: 9, hasMore: false, bytes: 80 });
			const coordinator = getWebmailSyncCoordinator('member');
			coordinator.handleWakeup({ scopeKind: 'space', scopeId: '7', seq: 9 });
			await screen.findByText('Word document (DOCX) · Revised.docx');
			await coordinator.flush();
			expect(screen.getByLabelText('Branch name')).toHaveValue('Review');
		} finally { await view.unmount(); }
	});

	it('replays an uncommitted sync from the previous cursor after failed folder navigation', async () => {
		const { getWebmailSyncCoordinator } = await import('$lib/sync/webmail/runtime.svelte');
		const view = render(DriveApp);
		const coordinator = getWebmailSyncCoordinator('member');
		const scope = { kind: 'space', id: '7' } as const;
		const wakeup = { scopeKind: 'space', scopeId: '7', seq: 8 };
		const navigation = Promise.withResolvers<typeof file[]>();
		try {
			await screen.findByText(file.name);
			h.tree.mockReturnValueOnce(navigation.promise);
			await fireEvent.click(screen.getAllByRole('button', { name: /Plans/ })[0]);
			expect(h.tree).toHaveBeenLastCalledWith(7, { parent: 11, deleted: false });
			h.changesPage.mockResolvedValue({ changed: [{ seq: 8 }], newState: 8, hasMore: false, bytes: 60 });
			h.treePage.mockResolvedValueOnce({ nodes: [{ ...file, name: 'Discarded.docx' }], head: 8, hasMore: false, bytes: 80 })
				.mockResolvedValueOnce({ nodes: [{ ...file, name: 'Updated.docx' }], head: 8, hasMore: false, bytes: 80 });

			coordinator.handleWakeup(wakeup);
			await vi.waitFor(() => expect(h.treePage).toHaveBeenCalledOnce());
			await coordinator.flush();
			expect(coordinator.getState('drive-online:7', scope)?.lastAppliedSeq).toBe(0);
			navigation.reject(new Error('folder down'));
			await screen.findByText(/Could not open "Plans"/);
			expect(screen.getByText(file.name)).toBeInTheDocument();
			expect(screen.queryByText('Discarded.docx')).toBeNull();

			coordinator.handleWakeup(wakeup);
			await screen.findByText('Updated.docx');
			await coordinator.flush();
			expect(h.changesPage.mock.calls.map(call => call[1])).toEqual([space.changeSeq, space.changeSeq]);
			expect(h.treePage.mock.calls.map(call => call[3])).toEqual([0, 0]);
			expect(coordinator.getState('drive-online:7', scope)?.lastAppliedSeq).toBe(8);
		} finally { await view.unmount(); }
	});

	it('aborts an active listing on critical activity and discards the late folder response', async () => {
		const { getWebmailSyncCoordinator } = await import('$lib/sync/webmail/runtime.svelte');
		const { getSharedCriticalActivity } = await import('$lib/offline/criticalScope');
		const view = render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		const late = Promise.withResolvers<{nodes: typeof file[]; head: number; hasMore: boolean; bytes: number}>();
		h.changesPage.mockResolvedValue({changed: [{seq: 8}], newState: 8, hasMore: false, bytes: 60});
		h.treePage.mockImplementationOnce(() => late.promise)
			.mockResolvedValue({nodes: [{...file, name: 'resumed folder'}], head: 8, hasMore: false, bytes: 80});
		const coord = getWebmailSyncCoordinator('member');
		coord.handleWakeup({scopeKind: 'space', scopeId: '7', seq: 8});
		await vi.waitFor(() => expect(h.treePage).toHaveBeenCalledOnce());
		const signal = h.treePage.mock.calls[0][5] as AbortSignal;
		const critical = getSharedCriticalActivity().begin();
		try {
			expect(signal.aborted).toBe(true);
			late.resolve({nodes: [{...file, name: 'late result'}], head: 8, hasMore: false, bytes: 80});
			await coord.flush();
			expect(screen.queryByText('late result')).toBeNull();
			expect(coord.getState('drive-online:7', {kind:'space',id:'7'})?.lastAppliedSeq).toBe(0);
		} finally { critical.end(); }
		try {
			await coord.flush();
			await vi.waitFor(() => expect(screen.getByText('resumed folder')).toBeTruthy());
			expect(h.changes).not.toHaveBeenCalled();
		} finally { await view.unmount(); }
	});

	it('loads a writable space and performs folder, rename, trash, and watch journeys', async () => {
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		expect(h.listSpaces).toHaveBeenCalled();
		expect(h.tree).toHaveBeenCalledWith(7, { parent: null, deleted: false });

		await fireEvent.click(screen.getByRole('button', { name: 'New folder' }));
		await fireEvent.input(screen.getAllByLabelText('New folder').at(-1)!, { target: { value: 'Evidence' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.waitFor(() => expect(h.createNode).toHaveBeenCalledWith({ spaceId: 7, parentId: null, kind: 'folder', name: 'Evidence' }));

		await fireEvent.click(screen.getAllByLabelText('Rename')[1]);
		const rename = document.querySelector('.fl-row__rename') as HTMLInputElement;
		await fireEvent.input(rename, { target: { value: 'Roadmap-final.docx' } });
		await fireEvent.keyDown(rename, { key: 'Enter' });
		await vi.waitFor(() => expect(h.renameNode).toHaveBeenCalledWith(12, 'Roadmap-final.docx'));

		await fireEvent.click(screen.getAllByLabelText('Move to trash')[1]);
		await vi.waitFor(() => expect(h.trashNode).toHaveBeenCalledWith(12));
		await fireEvent.click(screen.getAllByLabelText('Watch this')[0]);
		await vi.waitFor(() => expect(h.watch).toHaveBeenCalledWith(11));
		expect(h.showToast).toHaveBeenCalledWith(expect.stringContaining('Plans'), expect.objectContaining({ actionLabel: 'Undo' }));
	});

	it('clears the listing and upload controls when rename reports an expired session', async () => {
		h.renameNode.mockRejectedValueOnce({ status: 401 });
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.click(screen.getAllByLabelText('Rename')[1]);
		const rename = screen.getByRole('textbox', { name: 'Rename' });
		await fireEvent.input(rename, { target: { value: 'Revised.docx' } });
		await fireEvent.keyDown(rename, { key: 'Enter' });
		expect(await screen.findByRole('alert')).toHaveTextContent(/session has expired/);
		expect(screen.queryByText(file.name)).toBeNull();
		expect(screen.queryByRole('button', { name: 'Upload' })).toBeNull();
	});

	it.each(['Rename', 'Move to trash'])('ignores a late %s receipt after folder access is lost', async action => {
		const pending = Promise.withResolvers<void>();
		const write = action === 'Rename' ? h.renameNode : h.trashNode;
		write.mockReturnValueOnce(pending.promise);
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.click(screen.getAllByLabelText(action)[1]);
		if (action === 'Rename') {
			const rename = screen.getByRole('textbox', { name: 'Rename' });
			await fireEvent.input(rename, { target: { value: 'Revised.docx' } });
			await fireEvent.keyDown(rename, { key: 'Enter' });
		}
		expect(write).toHaveBeenCalledOnce();
		h.tree.mockRejectedValueOnce({ status: 403 });
		await fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
		await screen.findByRole('alert');
		h.tree.mockClear();
		pending.resolve();
		await pending.promise;
		await tick();
		expect(h.tree).not.toHaveBeenCalled();
		expect(screen.queryByText(/Roadmap\.docx/)).toBeNull();
		expect(screen.queryByRole('tree')).toBeNull();
	});

	it('keeps creation tied to the confirmed folder during navigation', async () => {
		const navigation = Promise.withResolvers<unknown[]>();
		render(DriveApp);
		await screen.findByText(file.name);
		const create = screen.getByRole('button', { name: 'New folder' });
		const upload = screen.getByRole('button', { name: 'Upload' });
		await fireEvent.click(create);
		await fireEvent.input(screen.getByLabelText('New folder', { selector: 'input' }), { target: { value: 'Root draft' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

		h.tree.mockReturnValueOnce(navigation.promise);
		await fireEvent.click(screen.getAllByRole('button', { name: /Plans/ })[0]);
		expect(create).toBeDisabled();
		expect(upload).toBeDisabled();
		await fireEvent.click(create);
		expect(screen.queryByRole('dialog', { name: 'New folder' })).toBeNull();

		navigation.resolve([]);
		await screen.findByText('This folder is empty');
		expect(upload).toBeEnabled();
		await fireEvent.click(create);
		const input = screen.getByLabelText('New folder', { selector: 'input' });
		expect(input).toHaveValue('');
		await fireEvent.input(input, { target: { value: 'Evidence' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(h.createNode).toHaveBeenCalledExactlyOnceWith({ spaceId: space.id, parentId: folder.id, kind: 'folder', name: 'Evidence' });
	});

	it.each(['Move to trash', 'Restore'])('locks only the pending row for %s and allows retry after rejection', async action => {
		const { DriveError } = await import('$lib/drive/api');
		const pending = Promise.withResolvers<void>();
		const write = action === 'Restore' ? h.restoreNode : h.trashNode;
		write.mockReturnValueOnce(pending.promise);
		render(DriveApp);
		await screen.findByText(file.name);
		if (action === 'Restore') await fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
		const [other, target] = await screen.findAllByRole('button', { name: action });
		if (action === 'Move to trash') {
			await fireEvent.keyDown(screen.getByRole('button', { name: /Roadmap.docx/ }), { key: 'Delete', repeat: true });
			expect(write).not.toHaveBeenCalled();
		}
		await fireEvent.click(target);
		expect(target).toBeDisabled();
		expect(other).toBeEnabled();
		await fireEvent.click(target);
		if (action === 'Restore') {
			expect(screen.getAllByRole('button', { name: 'Delete permanently' })[1]).toBeDisabled();
		} else {
			await fireEvent.keyDown(screen.getByRole('button', { name: /Roadmap.docx/ }), { key: 'Delete' });
		}
		expect(write).toHaveBeenCalledExactlyOnceWith(file.id);
		pending.reject(new DriveError({ status: 409, code: 'BZ145', detail: 'locked' }));
		await screen.findByRole('alert');
		expect(target).toBeEnabled();
		await fireEvent.click(target);
		expect(write).toHaveBeenCalledTimes(2);
	});

	it('keeps the new account’s trash request locked when an old request for the same node settles', async () => {
		const old = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		h.tree.mockResolvedValue([file]);
		h.trashNode.mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		const view = renderSignedIn();
		try {
			await fireEvent.click(await screen.findByRole('button', { name: 'Move to trash' }));
			await view.switchAccount();
			const trash = screen.getByRole('button', { name: 'Move to trash' });
			await fireEvent.click(trash);
			expect(h.trashNode).toHaveBeenCalledTimes(2);
			old.resolve();
			await old.promise;
			await tick();
			expect(trash).toBeDisabled();
			current.resolve();
			await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Move to trash' })).toBeEnabled());
		} finally { await view.close(); }
	});

	it('keeps a pending folder navigation when a trash receipt arrives from the previous folder', async () => {
		const write = Promise.withResolvers<void>();
		const navigation = Promise.withResolvers<unknown[]>();
		h.trashNode.mockReturnValueOnce(write.promise);
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.click(screen.getAllByLabelText('Move to trash')[1]);
		expect(h.trashNode).toHaveBeenCalledWith(file.id);
		h.tree.mockClear().mockReturnValueOnce(navigation.promise);
		await fireEvent.click(screen.getAllByRole('button', { name: /Plans/ })[0]);
		expect(h.tree).toHaveBeenCalledWith(space.id, { parent: folder.id, deleted: false });

		write.resolve();
		await write.promise;
		await tick();
		navigation.resolve([{ ...file, id: 99, parentId: folder.id, name: 'InsidePlans.docx' }]);
		await screen.findByText('InsidePlans.docx');
		expect(h.tree).toHaveBeenCalledOnce();
		expect(screen.queryByText(/Roadmap\.docx/)).toBeNull();
	});

	it.each(['receipt', 'refresh', 'access loss'])('keeps pending folder navigation across a late restore %s', async stage => {
		const receipt = Promise.withResolvers<void>();
		const refresh = Promise.withResolvers<typeof version[]>();
		const navigation = Promise.withResolvers<unknown[]>();
		h.restoreVersion.mockReturnValueOnce(receipt.promise.then(() => ({
			versionId: 22, headVersionId: 22, conflict: false, replayed: false, wormPending: false,
		})));
		h.listVersions.mockResolvedValueOnce([version, { ...version, id: 20 }]).mockReturnValueOnce(refresh.promise);
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: /Roadmap.docx/ }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore as new version' }));
		if (stage !== 'receipt') {
			receipt.resolve();
			await vi.waitFor(() => expect(h.listVersions).toHaveBeenCalledTimes(2));
		}
		h.tree.mockClear().mockReturnValueOnce(navigation.promise);
		await fireEvent.click(screen.getAllByRole('button', { name: /Plans/ })[0]);
		expect(h.tree).toHaveBeenCalledWith(space.id, { parent: folder.id, deleted: false });
		if (stage === 'receipt') {
			receipt.resolve();
			await vi.waitFor(() => expect(h.listVersions).toHaveBeenCalledTimes(2));
		}
		if (stage === 'access loss') {
			refresh.reject({ status: 404 });
			await screen.findByText(/Not found/);
		} else {
			refresh.resolve([{ ...version, id: 22 }, version]);
			await screen.findByLabelText('Version 22');
		}
		navigation.resolve([{ ...file, id: 99, parentId: folder.id, name: 'InsidePlans.docx' }]);
		await screen.findByText('InsidePlans.docx');
		expect(h.tree).toHaveBeenCalledOnce();
	});

	it('retires an old trash receipt after leaving and returning to the same space', async () => {
		const write = Promise.withResolvers<void>();
		h.trashNode.mockReturnValueOnce(write.promise);
		h.listSpaces.mockResolvedValue([space, { ...space, id: 8, name: 'Design' }]);
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.click(screen.getAllByLabelText('Move to trash')[1]);
		expect(h.trashNode).toHaveBeenCalledWith(file.id);
		h.tree.mockResolvedValue([{ ...file, name: 'Design.docx' }]);
		await fireEvent.click(screen.getByRole('button', { name: 'Design' }));
		await screen.findByText('Design.docx');
		h.tree.mockResolvedValue([{ ...file, name: 'Current.docx' }]);
		await fireEvent.click(screen.getByRole('button', { name: space.name }));
		await screen.findByText('Current.docx');

		h.tree.mockClear();
		write.resolve();
		await write.promise;
		await tick();
		expect(h.tree).not.toHaveBeenCalled();
		expect(screen.queryByText(/Roadmap\.docx/)).toBeNull();
	});

	function renderSignedIn() {
		const signedIn = vi.spyOn(authenticated, 'subscribe').mockImplementation(writable(true).subscribe);
		user.set({ email: 'first@example.test', userId: 1, isAdmin: false, hasMailbox: true });
		const view = render(DriveApp);
		return {
			async switchAccount() {
				h.tree.mockResolvedValue([{ ...file, name: 'Current.docx' }]);
				user.set({ email: 'second@example.test', userId: 2, isAdmin: false, hasMailbox: true });
				await screen.findByText('Current.docx');
			},
			async close() {
				await view.unmount();
				signedIn.mockRestore();
				user.set(null);
			},
		};
	}

	it('discards a space after leaving even when refreshing the space list fails', async () => {
		h.listSpaces.mockResolvedValueOnce([{ ...space, role: 'editor' }]).mockRejectedValueOnce(new Error('offline'));
		h.listMembers.mockResolvedValue([{ userId: 1, email: 'first@example.test', role: 'editor', grantedAt: version.createdAt }]);
		h.revokeMember.mockResolvedValueOnce(undefined);
		const view = renderSignedIn();
		try {
			await screen.findByText(file.name);
			await fireEvent.click(screen.getByRole('button', { name: t('drive.members.title') }));
			await fireEvent.click(await screen.findByRole('button', { name: 'Leave space' }));
			await screen.findByRole('alert');
			expect(h.revokeMember).toHaveBeenCalledWith(space.id, 1);
			expect(h.listSpaces).toHaveBeenCalledTimes(2);
			expect(screen.queryByText(file.name)).toBeNull();
			expect(screen.queryByText(space.name)).toBeNull();
			expect(screen.queryByRole('button', { name: 'Upload' })).toBeNull();
		} finally { await view.close(); }
	});

	it.each(['drive.watch.title', 'drive.members.title', 'drive.activity.title', 'drive.asof.title'])(
		'closes %s when another account opens the same space', async key => {
			const view = renderSignedIn();
			try {
				const name = t(key);
				await fireEvent.click(await screen.findByRole('button', { name }));
				expect(screen.getByRole('dialog', { name })).toBeInTheDocument();
				if (key === 'drive.asof.title') {
					await fireEvent.input(screen.getByLabelText(name, { selector: 'input' }), { target: { value: '2024-06-15T12:00' } });
				}
				await view.switchAccount();
				expect(screen.queryByRole('dialog')).toBeNull();
				if (key === 'drive.asof.title') {
					await fireEvent.click(screen.getByRole('button', { name }));
					expect(screen.getByLabelText(name, { selector: 'input' })).toHaveValue('');
				}
			} finally { await view.close(); }
		}
	);

	it.each(['New space', 'New folder'])('retires the %s draft and pending receipt across accounts in the same space', async title => {
		const pending = Promise.withResolvers<{ id: number }>();
		const create = title === 'New space' ? h.createSpace : h.createNode;
		create.mockReturnValueOnce(pending.promise);
		const view = renderSignedIn();
		try {
			await screen.findByText(file.name);
			await fireEvent.click(screen.getByRole('button', { name: title }));
			const dialog = screen.getByRole('dialog', { name: title });
			await fireEvent.input(dialog.querySelector('input')!, { target: { value: 'Private draft' } });
			await fireEvent.click(dialog.querySelector('.sj-btn--primary')!);
			expect(create).toHaveBeenCalledOnce();

			await view.switchAccount();
			expect(dialog).not.toBeInTheDocument();
			await fireEvent.click(screen.getByRole('button', { name: title }));
			const current = screen.getByRole('dialog', { name: title }).querySelector('input')!;
			expect(current).toHaveValue('');
			await fireEvent.input(current, { target: { value: 'New draft' } });
			pending.resolve({ id: 8 });
			await pending.promise;
			await tick();
			expect(current).toBeInTheDocument();
			expect(current).toHaveValue('New draft');
			expect(h.listSpaces).toHaveBeenCalledTimes(2);
		} finally { await view.close(); }
	});

	it.each([
		['Move to trash', h.trashNode], ['Restore', h.restoreNode], ['Delete permanently', h.destroyNode],
		['Watch this', h.watch],
	] as const)('ignores a late %s result after another account opens the same space', async (action, write) => {
		const pending = Promise.withResolvers<void>();
		write.mockReturnValueOnce(pending.promise);
		h.tree.mockResolvedValue([file]);
		const view = renderSignedIn();
		try {
			await screen.findByText(file.name);
			if (action === 'Restore' || action === 'Delete permanently') {
				await fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
			}
			await fireEvent.click(await screen.findByRole('button', { name: action }));
			if (action === 'Delete permanently') {
				const dialog = screen.getByRole('dialog', { name: action });
				await fireEvent.click(dialog.querySelector('.sj-btn--danger')!);
			}
			expect(write).toHaveBeenCalledWith(file.id);
			await view.switchAccount();
			h.tree.mockClear();
			pending.resolve();
			await pending.promise;
			await tick();
			expect(h.tree).not.toHaveBeenCalled();
			expect(h.showToast).not.toHaveBeenCalled();
			expect(screen.queryByText(/Roadmap\.docx/)).toBeNull();
		} finally { await view.close(); }
	});

	it.each([
		{ kind: 'folder', nodeId: '91', spaceId: '7', nodeKind: 'folder' },
		{ kind: 'file', nodeId: '11', spaceId: '8', nodeKind: 'folder' },
		{ kind: 'file', nodeId: '11', spaceId: '7', nodeKind: 'file' },
	])('rejects a $kind search result with mismatched folder access ($spaceId/$nodeId, $nodeKind)', async ({ kind, ...detail }) => {
		h.searchNodes.mockResolvedValue({ items: [kind === 'folder' ? folder : { ...file, parentId: folder.id }] });
		h.getNodeAccess.mockResolvedValueOnce({ ...detail, nodeName: 'Other folder', capabilities: ['create_child'] });
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.input(screen.getByRole('searchbox', { name: 'Search files' }), {
			target: { value: kind === 'folder' ? 'plans' : 'road' },
		});
		await vi.waitFor(() => expect(document.querySelector('.drive-app__search-row')).toBeTruthy());
		h.tree.mockClear();
		await fireEvent.click(document.querySelector('.drive-app__search-row')!);
		await screen.findByRole('alert');
		expect(h.getNodeAccess).toHaveBeenCalledWith(folder.id);
		expect(h.tree).not.toHaveBeenCalled();
		expect(screen.queryByText('Other folder')).toBeNull();
		expect(screen.queryByRole('button', { name: 'New folder' })).toBeNull();
	});

	it.each(['folder', 'file'])('stops a pending %s search navigation before reading a folder under another login', async kind => {
		const pending = Promise.withResolvers<{ nodeId: string; spaceId: string; nodeKind: 'folder'; capabilities: string[] }>();
		h.getNodeAccess.mockReturnValueOnce(pending.promise);
		h.searchNodes.mockResolvedValue({ items: [
			kind === 'folder' ? folder : { ...file, parentId: folder.id, sizeBytes: file.size },
		] });
		const view = renderSignedIn();
		try {
			await screen.findByText(file.name);
			await fireEvent.input(screen.getByRole('searchbox', { name: 'Search files' }), {
				target: { value: kind === 'folder' ? 'plans' : 'road' },
			});
			await vi.waitFor(() => expect(document.querySelector('.drive-app__search-row')).toBeTruthy());
			await fireEvent.click(document.querySelector('.drive-app__search-row')!);
			expect(h.getNodeAccess).toHaveBeenCalledWith(folder.id);
			await view.switchAccount();
			h.tree.mockClear();
			pending.resolve({ nodeId: String(folder.id), spaceId: String(space.id), nodeKind: 'folder', capabilities: ['list_children'] });
			await pending.promise;
			await tick();
			expect(h.tree).not.toHaveBeenCalled();
			expect(screen.getByText('Current.docx')).toBeInTheDocument();
		} finally { await view.close(); }
	});

	it('prevents an earlier account’s watch notification from undoing the current account’s watch', async () => {
		h.tree.mockResolvedValue([file]);
		const view = renderSignedIn();
		try {
			await fireEvent.click(await screen.findByRole('button', { name: 'Watch this' }));
			expect(h.showToast).toHaveBeenCalledOnce();
			const undo = h.showToast.mock.calls[0][1].onAction;
			await view.switchAccount();
			await undo();
			expect(h.unwatch).not.toHaveBeenCalled();
		} finally { await view.close(); }
	});

	it('retains a rejected space name and submits the corrected name once', async () => {
		const { DriveError } = await import('$lib/drive/api');
		const pending = Promise.withResolvers<{ id: number }>();
		h.createSpace.mockReturnValueOnce(pending.promise);
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'New space' }));
		const dialog = screen.getByRole('dialog', { name: 'New space' });
		const input = screen.getByLabelText('Name');
		await fireEvent.input(input, { target: { value: 'Product' } });
		const save = dialog.querySelector('.sj-btn--primary') as HTMLButtonElement;
		await fireEvent.click(save);
		await fireEvent.click(save);
		expect(h.createSpace).toHaveBeenCalledOnce();
		pending.reject(new DriveError({ status: 422, code: 'BZ141', detail: 'invalid space name' }));
		await vi.waitFor(() => expect(dialog.querySelector('[role="alert"]')).toHaveTextContent(/not available/));
		expect(input).toHaveValue('Product');
		await fireEvent.input(input, { target: { value: 'Product 2' } });
		await fireEvent.click(save);
		expect(h.createSpace).toHaveBeenCalledTimes(2);
		expect(h.createSpace).toHaveBeenLastCalledWith({ name: 'Product 2', classification: 'regular' });
	});

	it('creates a classified space through the warning dialog', async () => {
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getAllByText('Product').length).toBeGreaterThan(0));
		await fireEvent.click(screen.getByRole('button', { name: 'New space' }));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Regulated' } });
		const selects = screen.getAllByLabelText('Spaces');
		await fireEvent.change(selects.at(-1)!, { target: { value: 'gxp' } });
		expect(screen.getByRole('alert').textContent).toMatch(/never be lowered/i);
		const buttons = screen.getAllByRole('button', { name: 'New space' });
		await fireEvent.click(buttons.at(-1)!);
		await vi.waitFor(() => expect(h.createSpace).toHaveBeenCalledWith({ name: 'Regulated', classification: 'gxp' }));
	});

	it.each(['trash view', 'removed row'])('closes live sharing controls on %s', async change => {
		h.tree.mockResolvedValue([file]);
		h.getNodeAccess.mockResolvedValue({
			nodeId: String(file.id), spaceId: String(space.id), epoch: '8', canManage: true,
			writesEnabled: true, grants: [], sources: [], capabilities: ['manage_acl'], presets: ['viewer'],
		});
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Properties and permissions' }));
		const add = await screen.findByRole('button', { name: 'Add people' });
		if (change === 'trash view') {
			await fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
			await screen.findByRole('button', { name: 'Restore' });
		} else {
			h.tree.mockResolvedValue([{ ...file, id: 13, name: 'Other.docx' }]);
			await fireEvent.click(screen.getByRole('button', { name: 'Move to trash' }));
			await screen.findByText('Other.docx');
		}
		expect(add).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Add people' })).toBeNull();
	});

	it('switches to deleted items, restores with notice, and confirms permanent deletion before calling destroyNode', async () => {
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
		await vi.waitFor(() => expect(h.tree).toHaveBeenLastCalledWith(7, { parent: null, deleted: true }));
		await fireEvent.click(screen.getAllByLabelText('Restore')[0]);
		await vi.waitFor(() => expect(h.restoreNode).toHaveBeenCalledWith(11));
		await vi.waitFor(() => expect(screen.getByText(/Restored "Plans"/)).toBeTruthy());

		await fireEvent.click(screen.getAllByLabelText('Delete permanently')[0]);
		expect(h.destroyNode).not.toHaveBeenCalled();
		const dialog = await screen.findByRole('dialog', { name: 'Delete permanently' });
		expect(dialog.textContent).toContain('Plans');
		expect(dialog.textContent).toContain('everything inside it');
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		await vi.waitFor(() => expect(screen.queryByRole('dialog', { name: 'Delete permanently' })).toBeNull());
		expect(h.destroyNode).not.toHaveBeenCalled();

		await fireEvent.click(screen.getAllByLabelText('Delete permanently')[0]);
		const confirmDialog = await screen.findByRole('dialog', { name: 'Delete permanently' });
		await fireEvent.click(confirmDialog.querySelector('.sj-btn--danger') as HTMLButtonElement);
		await vi.waitFor(() => expect(h.destroyNode).toHaveBeenCalledWith(11));
	});

	it.each(['permission loss', 'rename during deletion'])('dismisses a permanent deletion confirmation after sync reports %s', async change => {
		const { getWebmailSyncCoordinator } = await import('$lib/sync/webmail/runtime.svelte');
		const write = Promise.withResolvers<void>();
		h.tree.mockResolvedValue([file]);
		const view = render(DriveApp);
		try {
			await screen.findByText(file.name);
			await fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
			await fireEvent.click(await screen.findByRole('button', { name: 'Delete permanently' }));
			const dialog = screen.getByRole('dialog', { name: 'Delete permanently' });
			const renamed = change === 'rename during deletion';
			if (renamed) {
				h.destroyNode.mockReturnValueOnce(write.promise);
				await fireEvent.click(dialog.querySelector('.sj-btn--danger')!);
				expect(h.destroyNode).toHaveBeenCalledWith(file.id);
			}
			const fresh = renamed ? { ...file, name: 'Revised.docx' } : { ...file, capabilities: ['read_metadata'] };
			h.changesPage.mockResolvedValueOnce({ changed: [{ seq: 9 }], newState: 9, hasMore: false, bytes: 60 });
			h.treePage.mockResolvedValueOnce({ nodes: [fresh], head: 9, hasMore: false, bytes: 80 });
			const coordinator = getWebmailSyncCoordinator('member');
			coordinator.handleWakeup({ scopeKind: 'space', scopeId: '7', seq: 9 });
			await vi.waitFor(() => expect(h.treePage).toHaveBeenCalledOnce());
			await coordinator.flush();
			await vi.waitFor(() => expect(dialog).not.toBeInTheDocument());
			expect(screen.getByText(fresh.name)).toBeInTheDocument();
			if (renamed) {
				await fireEvent.click(screen.getByRole('button', { name: 'Delete permanently' }));
				const next = screen.getByRole('dialog', { name: 'Delete permanently' });
				expect(next.querySelector('.sj-btn--danger')).toBeEnabled();
				write.resolve();
				await write.promise;
				await tick();
				expect(next).toBeInTheDocument();
				expect(next).toHaveTextContent(fresh.name);
			} else {
				expect(h.destroyNode).not.toHaveBeenCalled();
			}
		} finally { await view.unmount(); }
	});

	it('runs a scoped search, opens a file result, and clears the search', async () => {
		h.searchNodes.mockResolvedValue({ items: [{ id: 12, spaceId: 7, parentId: null, kind: 'file', name: 'Roadmap.docx', sizeBytes: 4096 }] });
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		await fireEvent.input(screen.getByRole('searchbox', { name: 'Search files' }), { target: { value: 'road' } });
		await new Promise((resolve) => setTimeout(resolve, 320));
		await vi.waitFor(() => expect(h.searchNodes).toHaveBeenCalledWith('road', expect.objectContaining({ spaceId: 7 })));
		await fireEvent.click(document.querySelector('.drive-app__search-row') as HTMLButtonElement);
		await vi.waitFor(() => expect(h.listVersions).toHaveBeenCalledWith(12));
		expect((screen.getByRole('searchbox', { name: 'Search files' }) as HTMLInputElement).value).toBe('');
	});

	it('enters and exits an as-of view and reports API failures', async () => {
		h.spaceAsOf.mockResolvedValue({ items: [{ id: 12, parentId: null, kind: 'file', name: 'Historic roadmap', versionId: 21, versionCreatedAt: '2026-07-01T00:00:00Z', sizeBytes: 4096, contentType: 'application/pdf', liveNow: false }] });
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getAllByText('Product').length).toBeGreaterThan(0));
		await fireEvent.click(screen.getByRole('button', { name: 'View as of…' }));
		const asOfInputs = screen.getAllByLabelText('View as of…');
		await fireEvent.input(asOfInputs.at(-1)!, { target: { value: '2026-07-01T12:00' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await vi.waitFor(() => expect(screen.getByText('Historic roadmap')).toBeTruthy());
		expect(screen.getByText('Not in current space')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Exit' }));
		expect(screen.queryByText('Historic roadmap')).toBeNull();

		h.tree.mockRejectedValueOnce(new Error('tree failed'));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Product' })[0]);
		await vi.waitFor(() => expect(screen.getByRole('alert').textContent).toContain('An error occurred'));
	});

	it('ignores a late historical listing after selecting another space', async () => {
		const late = Promise.withResolvers<{ items: unknown[] }>();
		h.spaceAsOf.mockReturnValueOnce(late.promise);
		h.listSpaces.mockResolvedValue([space, { ...space, id: 8, name: 'Design' }]);
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'View as of…' }));
		await fireEvent.input(screen.getByLabelText('View as of…', { selector: 'input' }), { target: { value: '2024-06-15T12:00' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Design' }));
		late.resolve({ items: [{ ...file, name: 'Old snapshot', versionId: 18, liveNow: true }] });
		await late.promise;
		await tick();
		expect(screen.queryByText('Old snapshot')).toBeNull();
	});

	async function applySnapshot(value: string) {
		await fireEvent.click(await screen.findByRole('button', { name: 'View as of…' }));
		await fireEvent.input(screen.getByLabelText('View as of…', { selector: 'input' }), { target: { value } });
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
	}

	it('keeps pending historical restore locks separate across accounts in the same space', async () => {
		const receipt = { versionId: 22, headVersionId: 22, conflict: false, wormPending: false };
		const old = Promise.withResolvers<typeof receipt>();
		const current = Promise.withResolvers<typeof receipt>();
		h.restoreVersion.mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		h.spaceAsOf.mockResolvedValue({ items: [{ ...file, name: 'Earlier draft', versionId: 18, liveNow: true }] });
		const view = renderSignedIn();
		try {
			await applySnapshot('2024-06-15T12:00');
			await fireEvent.click(await screen.findByRole('button', { name: 'Restore this version' }));
			await view.switchAccount();
			await applySnapshot('2024-06-15T12:00');
			const restore = await screen.findByRole('button', { name: 'Restore this version' });
			await fireEvent.click(restore);
			expect(h.restoreVersion).toHaveBeenCalledTimes(2);
			old.resolve(receipt);
			await old.promise;
			await tick();
			expect(restore).toBeDisabled();
			current.resolve(receipt);
			await vi.waitFor(() => expect(restore).not.toBeInTheDocument());
		} finally { await view.close(); }
	});

	it('discards a restore receipt after reopening the same historical timestamp', async () => {
		const timestamp = '2024-06-15T12:00';
		const receipt = { versionId: 22, headVersionId: 22, conflict: false, wormPending: true };
		const late = Promise.withResolvers<typeof receipt>();
		h.restoreVersion.mockReturnValueOnce(late.promise);
		h.spaceAsOf.mockResolvedValue({ items: [{ ...file, versionId: 18, liveNow: true }] });
		render(DriveApp);
		await applySnapshot(timestamp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore this version' }));
		expect(h.restoreVersion).toHaveBeenCalledOnce();
		await fireEvent.click(screen.getByRole('button', { name: 'Exit' }));
		await applySnapshot(timestamp);
		const current = await screen.findByRole('button', { name: 'Restore this version' });
		late.resolve(receipt);
		await late.promise;
		await tick();
		expect(current).toBeInTheDocument();
		expect(current).toBeEnabled();
		expect(screen.queryByText(/Restored as a new version/)).toBeNull();
	});

	it.each([403, 404])('discards the previous snapshot and restore action after historical access loss (%s)', async status => {
		h.spaceAsOf.mockResolvedValueOnce({ items: [{ ...file, name: 'Earlier draft', versionId: 18, liveNow: true }] })
			.mockRejectedValueOnce({ status });
		render(DriveApp);
		await applySnapshot('2024-06-15T12:00');
		await screen.findByRole('button', { name: 'Restore this version' });
		await applySnapshot('2024-06-16T12:00');
		await screen.findByRole('alert');
		expect(screen.queryByText('Earlier draft')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Restore this version' })).toBeNull();
		expect(h.restoreVersion).not.toHaveBeenCalled();
	});

	it('removes the previous snapshot when a historical read reports session expiry', async () => {
		h.spaceAsOf.mockResolvedValueOnce({ items: [{ ...file, versionId: 18, liveNow: true }] })
			.mockRejectedValueOnce({ status: 401 });
		render(DriveApp);
		await applySnapshot('2024-06-15T12:00');
		await screen.findByRole('button', { name: 'Restore this version' });
		await applySnapshot('2024-06-16T12:00');
		expect(await screen.findByRole('alert')).toHaveTextContent(/session has expired/);
		expect(screen.queryByRole('button', { name: 'Restore this version' })).toBeNull();
		expect(screen.queryByText(file.name)).toBeNull();
	});

	it('announces named and generic live watch events', async () => {
		render(DriveApp);
		await vi.waitFor(() => expect(h.watchHandler).toBeTypeOf('function'));
		h.watchHandler?.({ nodeId: 12, op: 'updated' });
		h.watchHandler?.({ nodeId: 999, op: 'updated' });
		h.watchHandler?.({ nodeId: 0, op: 'updated' });
		expect(h.showToast).toHaveBeenCalledTimes(2);
		expect(h.showToast.mock.calls[0][0]).not.toBe('Something changed in a watched location.');
	});

	it('renders ListSkeleton while spaces are loading', () => {
		h.listSpaces.mockReturnValue(new Promise(() => {}));
		const { container } = render(DriveApp);
		expect(container.querySelector('.sj-skeleton')).not.toBeNull();
		expect(container.querySelector('.sj-spinner')).toBeNull();
		expect(screen.getByRole('status', { name: 'Loading files…' }).getAttribute('aria-busy')).toBe('true');
	});

	it('keeps the original file button mounted during restore as new version and returns focus on Escape', async () => {
		h.listVersions.mockResolvedValue([version, { ...version, id: 20 }]);
		h.restoreVersion.mockResolvedValue({ versionId: 22, headVersionId: 22, conflict: false, replayed: false, wormPending: false });
		render(DriveApp);
		const trigger = await screen.findByRole('button', { name: /Roadmap.docx/ });
		trigger.focus();
		await fireEvent.click(trigger);
		const refresh = Promise.withResolvers<typeof file[]>();
		h.tree.mockClear().mockReturnValueOnce(refresh.promise);
		const restore = await screen.findByRole('button', { name: 'Restore as new version' });
		restore.focus();
		await fireEvent.click(restore);
		await vi.waitFor(() => expect(h.tree).toHaveBeenCalledOnce());
		expect(h.restoreVersion).toHaveBeenCalledWith(file.id, 20, expect.objectContaining({ baseVersionId: 21 }));
		expect(trigger).toBeInTheDocument();
		refresh.resolve([{ ...file, headVersionId: 22 }]);
		await vi.waitFor(() => expect(document.querySelector('[data-drive-node-id="11"]')).toBeNull());
		expect(restore).toHaveFocus();
		await fireEvent.keyDown(restore, { key: 'Escape' });
		expect(trigger).toHaveFocus();
	});

	it('drops late shared items after switching to my shares', async () => {
		const late = Promise.withResolvers<unknown[]>();
		h.listDriveQuickView.mockReturnValueOnce(late.promise).mockResolvedValueOnce([]);
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Shared with me' }));
		await fireEvent.click(screen.getByRole('button', { name: 'My shares' }));
		const empty = await screen.findByText('You have not shared any items yet.');
		late.resolve([{ kind: 'shared', nodeId: '32', spaceId: '7', name: 'Shared.docx', spaceName: 'Product', nodeKind: 'file' }]);
		await late.promise;
		await tick();
		expect(empty).toBeInTheDocument();
	});

	it.each([['0x20', '7'], ['32', '7e0'], ['0', '7'], ['32', '-7']])(
		'rejects malformed shared file identifiers (%s, %s) before metadata lookup',
		async (nodeId, spaceId) => {
			h.listDriveQuickView.mockResolvedValue([{
				kind: 'shared', nodeId, spaceId, name: 'Shared.docx', spaceName: 'Product', nodeKind: 'file',
			}]);
			render(DriveApp);
			await screen.findByText(file.name);
			await fireEvent.click(screen.getByRole('button', { name: 'Shared with me' }));
			await fireEvent.click(await screen.findByRole('button', { name: /Shared\.docx/ }));
			expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
			expect(h.getNodesMeta).not.toHaveBeenCalled();
			expect(h.listVersions).not.toHaveBeenCalled();
		},
	);

	it('keeps root sync rows out while shared folder access is pending', async () => {
		const { getWebmailSyncCoordinator } = await import('$lib/sync/webmail/runtime.svelte');
		const access = Promise.withResolvers<unknown>();
		h.listDriveQuickView.mockResolvedValue([{
			kind: 'shared', nodeId: '32', spaceId: '7', name: 'Design', spaceName: 'Product', nodeKind: 'folder',
		}]);
		h.getNodeAccess.mockReturnValueOnce(access.promise);
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Shared with me' }));
		await fireEvent.click(await screen.findByRole('button', { name: /Design/ }));
		h.changesPage.mockResolvedValueOnce({ changed: [{seq: 67}], newState: 67, hasMore: false, bytes: 100 });
		h.treePage.mockResolvedValueOnce({ nodes: [file], head: 67, hasMore: false, bytes: 150 });
		const coordinator = getWebmailSyncCoordinator('member');
		coordinator.handleWakeup({ scopeKind: 'space', scopeId: '7', seq: 67 });
		await vi.waitFor(() => expect(h.treePage).toHaveBeenCalledOnce());
		await coordinator.flush();
		expect(screen.queryByText(file.name)).toBeNull();
		h.tree.mockResolvedValueOnce([{ ...file, parentId: 32, name: 'Shared child' }]);
		access.resolve({ nodeId: '32', spaceId: '7', nodeKind: 'folder', capabilities: [] });
		await screen.findByText('Shared child');
		expect(h.tree).toHaveBeenLastCalledWith(7, { parent: 32, deleted: false });
	});

	it('keeps the shared folder title and active breadcrumb together across a rename and retry', async () => {
		const shared = { nodeId: '32', spaceId: '7', nodeKind: 'folder' };
		const access = { ...shared, capabilities: ['traverse', 'list_children'] };
		const child = { ...folder, id: 33, parentId: 32, name: 'Sketches' };
		h.listDriveQuickView.mockResolvedValue([{ ...shared, kind: 'shared', name: 'Old design', spaceName: space.name }]);
		h.getNodeAccess.mockResolvedValueOnce({ ...access, nodeName: 'Design' })
			.mockResolvedValueOnce({ ...access, nodeName: 'Design team' })
			.mockResolvedValueOnce({ ...access, nodeName: 'Design 设计' });
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Shared with me' }));
		h.tree.mockResolvedValueOnce([child])
			.mockResolvedValueOnce([{ ...file, id: 34, parentId: child.id, name: 'Outline.docx' }])
			.mockRejectedValueOnce(new Error('offline'))
			.mockResolvedValueOnce([]);
		await fireEvent.click(await screen.findByRole('button', { name: /Old design/ }));
		const row = await screen.findByRole('button', { name: child.name });
		expect(screen.getByText('Shared with me › Design')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Design' })).toHaveAttribute('aria-current', 'page');

		await fireEvent.click(row);
		await screen.findByText('Outline.docx');
		await fireEvent.click(screen.getByRole('button', { name: 'Design' }));
		await screen.findByText(/Could not open "Design team"/);
		expect(screen.getByRole('button', { name: child.name })).toHaveAttribute('aria-current', 'page');
		expect(screen.getByText('Shared with me › Design')).toBeInTheDocument();
		expect(screen.getByText('Outline.docx')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await screen.findByText('This folder is empty');
		expect(h.tree).toHaveBeenLastCalledWith(7, { parent: 32, deleted: false });
		expect(screen.getByRole('button', { name: 'Design 设计' })).toHaveAttribute('aria-current', 'page');
		expect(screen.getByText('Shared with me › Design 设计')).toBeInTheDocument();
	});

	it('discards the previous listing before opening a shared folder', async () => {
		h.listDriveQuickView.mockResolvedValue([{
			kind: 'shared', nodeId: '32', spaceId: '7', name: 'Design', spaceName: 'Product', nodeKind: 'folder',
		}]);
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Shared with me' }));
		h.getNodeAccess.mockResolvedValueOnce({ nodeId: '32', spaceId: '7', nodeKind: 'folder', capabilities: [] });
		h.tree.mockRejectedValueOnce(new Error('offline'));
		await fireEvent.click(await screen.findByRole('button', { name: /Design/ }));
		await screen.findByRole('alert');
		expect(screen.queryByText(file.name)).toBeNull();
		expect(screen.queryByRole('button', { name: 'New folder' })).toBeNull();
	});

	it.each(['search', 'breadcrumb'])('resumes root sync after leaving a shared file via %s', async route => {
		const { getWebmailSyncCoordinator } = await import('$lib/sync/webmail/runtime.svelte');
		h.listDriveQuickView.mockResolvedValue([{
			kind: 'shared', nodeId: '32', spaceId: '7', name: 'Shared.docx', spaceName: space.name, nodeKind: 'file',
		}]);
		h.getNodesMeta.mockResolvedValue([{ ...file, nodeId: 32, name: 'Shared.docx', parentId: 31 }]);
		h.searchNodes.mockResolvedValue({ items: [{ ...file, sizeBytes: file.size }] });
		const view = render(DriveApp);
		try {
			await fireEvent.click(await screen.findByRole('button', { name: 'Shared with me' }));
			await fireEvent.click(await screen.findByRole('button', { name: /Shared.docx/ }));
			await screen.findByRole('heading', { name: 'Word document (DOCX) · Shared.docx' });
			if (route === 'search') {
				await fireEvent.input(screen.getByRole('searchbox', { name: 'Search files' }), { target: { value: 'road' } });
			} else {
				await fireEvent.click(screen.getByRole('button', { name: space.name, current: 'page' }));
			}
			await fireEvent.click(await screen.findByRole('button', { name: /Roadmap.docx/ }));
			await screen.findByRole('heading', { name: 'Word document (DOCX) · Roadmap.docx' });
			expect(screen.getByRole('tree')).toBeInTheDocument();
			h.changesPage.mockResolvedValueOnce({ changed: [{ seq: 9 }], newState: 9, hasMore: false, bytes: 60 });
			h.treePage.mockResolvedValueOnce({ nodes: [folder], head: 9, hasMore: false, bytes: 80 });
			const coordinator = getWebmailSyncCoordinator('member');
			coordinator.handleWakeup({ scopeKind: 'space', scopeId: '7', seq: 9 });
			await vi.waitFor(() => expect(h.treePage).toHaveBeenCalledOnce());
			await coordinator.flush();
			expect(screen.queryByRole('heading', { name: /Roadmap.docx/ })).toBeNull();
			expect(screen.queryByRole('button', { name: /Roadmap.docx/ })).toBeNull();
		} finally { await view.unmount(); }
	});

	it('uses the authorized main head for shared files even when a branch is newer', async () => {
		h.listDriveQuickView.mockResolvedValue([{
			kind: 'shared', nodeId: '32', spaceId: '7', name: 'Shared.docx', spaceName: 'Product', nodeKind: 'file',
		}]);
		const meta = { ...file, nodeId: 32, name: 'Shared.docx', parentId: 31 };
		h.getNodesMeta.mockResolvedValueOnce([meta]).mockResolvedValueOnce([]);
		h.listVersions.mockResolvedValue([{ ...version, id: 25, branchId: 3 }, version]);
		h.restoreVersion.mockResolvedValue({ versionId: 26, headVersionId: 26, replayed: false });
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'Shared with me' }));
		await fireEvent.click(await screen.findByRole('button', { name: /Shared.docx/ }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore as new version' }));
		expect(h.restoreVersion).toHaveBeenCalledWith(32, 25, expect.objectContaining({ baseVersionId: 21 }));
		expect(await screen.findByText(/Not found/)).toBeTruthy();
		expect(screen.queryByLabelText('Version 25')).toBeNull();
	});

	it('removes the trash action when a pending storage lock replaces the trash notice', async () => {
		h.listVersions.mockResolvedValue([version, { ...version, id: 20 }]);
		h.restoreVersion.mockResolvedValue({ versionId: 22, headVersionId: 22, conflict: false, wormPending: true });
		render(DriveApp);
		await screen.findByText(file.name);
		await fireEvent.click(screen.getAllByLabelText('Move to trash')[0]);
		const action = await screen.findByRole('button', { name: t('drive.tree.viewTrash') });
		await fireEvent.click(await screen.findByRole('button', { name: /Roadmap.docx/ }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore as new version' }));
		await screen.findByText(t('drive.version.wormPendingBanner'));
		expect(action).not.toBeInTheDocument();
	});

	it('uses the receipt head immediately and the refreshed head for the next restore', async () => {
		const old = { ...version, id: 20 };
		const restored = { ...version, id: 22 };
		const newer = { ...version, id: 23 };
		h.listVersions.mockResolvedValueOnce([version, old]).mockResolvedValue([newer, restored, version, old]);
		h.restoreVersion.mockResolvedValueOnce({ versionId: 22, headVersionId: 22, conflict: false, replayed: false })
			.mockResolvedValueOnce({ versionId: 24, headVersionId: 23, conflict: true, replayed: false });
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: /Roadmap.docx/ }));
		const listing = Promise.withResolvers<typeof file[]>();
		h.tree.mockReturnValueOnce(listing.promise).mockResolvedValue([{ ...file, headVersionId: 23 }]);
		const restore = await screen.findByRole('button', { name: 'Restore as new version' });
		await fireEvent.click(restore);
		expect(await screen.findByText('Restored as a new version.')).toBeTruthy();
		await vi.waitFor(() => expect(screen.getByLabelText('Version 22')).toHaveAttribute('aria-current', 'true'));
		listing.resolve([{ ...file, headVersionId: 23 }]);
		await vi.waitFor(() => expect(screen.getByLabelText('Version 23')).toHaveAttribute('aria-current', 'true'));
		await fireEvent.click(restore);
		expect(h.restoreVersion).toHaveBeenLastCalledWith(file.id, 20, expect.objectContaining({ baseVersionId: 23 }));
		expect(await screen.findByText(/Conflicting changes saved separately/)).toBeTruthy();
		expect(screen.getByLabelText('Version 23')).toHaveAttribute('aria-current', 'true');
	});

	it.each([401, 403, 404, 504])('handles restore failure %s without a blind retry', async (status) => {
		h.listVersions.mockResolvedValue([version, { ...version, id: 20 }]);
		h.restoreVersion.mockRejectedValue({ status });
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: /Roadmap.docx/ }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore as new version' }));
		const message = status === 401 ? /session has expired/ : status === 403 ? /permission/
			: status === 404 ? /Not found/ : /before confirmation/;
		expect(await screen.findByText(message)).toBeTruthy();
		if (status === 504) expect(h.listVersions).toHaveBeenCalledTimes(2);
		else expect(screen.queryByText('Initial')).toBeNull();
		expect(h.restoreVersion).toHaveBeenCalledOnce();
	});

	it.each([401, 404])('clears stale versions when the post-save refresh returns %s', async (status) => {
		h.listVersions.mockResolvedValueOnce([version, { ...version, id: 20 }]).mockRejectedValue({ status });
		h.restoreVersion.mockResolvedValue({ versionId: 22, headVersionId: 22, replayed: true });
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: /Roadmap.docx/ }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore as new version' }));
		expect(await screen.findByText(status === 401 ? /session has expired/ : /Not found/)).toBeTruthy();
		expect(screen.queryByText('Initial')).toBeNull();
	});

	it.each([401, 504, 201])('reports the actual point-in-time restore outcome %s', async (status) => {
		h.spaceAsOf.mockResolvedValue({ items: [{ ...file, versionId: 18, liveNow: true }] });
		if (status === 201) h.restoreVersion.mockResolvedValue({ versionId: 22, headVersionId: 22, replayed: true });
		else h.restoreVersion.mockRejectedValue({ status });
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: 'View as of…' }));
		await fireEvent.input(screen.getByLabelText('View as of…', { selector: 'input' }), {
			target: { value: '2024-06-15T12:00' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Restore this version' }));
		expect(await screen.findByText(status === 201 ? /already saved/ :
			status === 401 ? /session has expired/ : /before confirmation/)).toBeTruthy();
		expect(h.restoreVersion).toHaveBeenCalledOnce();
	});

	it.each([false, true])('restores focus after zoom changes inline history to an overlay (row replaced: %s)', async (replaceRow) => {
		const media = Object.assign(new EventTarget(), { matches: false });
		vi.stubGlobal('matchMedia', (query: string) => query.includes('1279') ? media : new EventTarget());
		try {
			render(DriveApp);
			const trigger = await screen.findByRole('button', { name: /Roadmap.docx/ });
			trigger.focus();
			await fireEvent.click(trigger);
			expect(screen.getByRole('heading', { name: /Roadmap.docx/ })).toHaveFocus();
			media.matches = true;
			media.dispatchEvent(Object.assign(new Event('change'), { matches: true }));
			const overlay = await screen.findByRole('dialog', { name: /Roadmap.docx/ });
			expect(overlay).toHaveFocus();
			const target = replaceRow ? trigger.cloneNode(true) as HTMLButtonElement : trigger;
			if (replaceRow) trigger.replaceWith(target);
			await fireEvent.keyDown(overlay, { key: 'Escape' });
			expect(overlay).not.toBeInTheDocument();
			expect(target).toHaveFocus();
		} finally {
			vi.unstubAllGlobals();
		}
	});

	it('clears the previous file trigger when opening a search result', async () => {
		h.searchNodes.mockResolvedValue({ items: [{ ...file, sizeBytes: file.size }] });
		render(DriveApp);
		const trigger = await screen.findByRole('button', { name: /Roadmap.docx/ });
		await fireEvent.click(trigger);
		const search = screen.getByRole('searchbox', { name: 'Search files' });
		await fireEvent.input(search, { target: { value: 'road' } });
		await vi.waitFor(() => expect(document.querySelector('.drive-app__search-row')).toBeTruthy());
		await fireEvent.click(document.querySelector('.drive-app__search-row')!);
		await vi.waitFor(() => expect(h.listVersions).toHaveBeenCalledTimes(2));
		const row = await screen.findByRole('button', { name: /Roadmap.docx/ });
		expect(row).not.toBe(trigger);
		const heading = screen.getByRole('heading', { name: /Roadmap.docx/ });
		heading.focus();
		await fireEvent.keyDown(heading, { key: 'Escape' });
		expect(heading).not.toBeInTheDocument();
		expect(row).not.toHaveFocus();
		expect(search).toHaveFocus();
	});

	it('on narrow viewports (<=1279px), opens VersionDrawer as overlay and opens BranchPanel on demand with stacked Escape', async () => {
		vi.stubGlobal(
			'matchMedia',
			vi.fn((query: string) => ({
				matches: query.includes('1279'),
				media: query,
				onchange: null,
				addEventListener: () => {},
				removeEventListener: () => {},
				addListener: () => {},
				removeListener: () => {},
				dispatchEvent: () => true,
			})),
		);
		try {
			render(DriveApp);
			await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
			await fireEvent.click(screen.getByText('Roadmap.docx'));

			const versionDialog = await screen.findByRole('dialog', { name: 'Version history · Word document (DOCX) · Roadmap.docx' });
			expect(versionDialog).toBeTruthy();
			expect(screen.queryByRole('dialog', { name: 'Branches' })).toBeNull();

			await fireEvent.click(screen.getByRole('button', { name: 'Branches' }));
			const branchDialog = await screen.findByRole('dialog', { name: 'Branches' });
			expect(branchDialog).toBeTruthy();

			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.queryByRole('dialog', { name: 'Branches' })).toBeNull();
			expect(screen.getByRole('dialog', { name: 'Version history · Word document (DOCX) · Roadmap.docx' })).toBeTruthy();

			await fireEvent.keyDown(document, { key: 'Escape' });
			expect(screen.queryByRole('dialog', { name: 'Version history · Word document (DOCX) · Roadmap.docx' })).toBeNull();
		} finally {
			vi.unstubAllGlobals();
		}
	});

	it('clears currentFolderCapabilities on listing 403/404 and 401 so New folder and Upload vanish', async () => {
		const { DriveError } = await import('$lib/drive/api');
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'New folder' })).toBeTruthy());
		expect(screen.getByRole('button', { name: 'Upload' })).toBeTruthy();

		h.tree.mockRejectedValueOnce(new DriveError({ status: 403, code: 'BZ140', detail: 'forbidden' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
		await vi.waitFor(() => expect(screen.queryByRole('button', { name: 'New folder' })).toBeNull());
		expect(screen.queryByRole('button', { name: 'Upload' })).toBeNull();
	});

	it.each(['refresh', 'navigation'])('focuses the error Close button when a folder %s removes the drawer', async (path) => {
		const { DriveError } = await import('$lib/drive/api');
		h.listVersions.mockResolvedValue([version, { ...version, id: 20 }]);
		h.restoreVersion.mockResolvedValue({ versionId: 22, headVersionId: 22, conflict: false });
		render(DriveApp);
		await fireEvent.click(await screen.findByRole('button', { name: /Roadmap.docx/ }));
		const restore = await screen.findByRole('button', { name: 'Restore as new version' });
		h.tree.mockRejectedValueOnce(new DriveError({ status: 403, code: 'BZ140', detail: 'forbidden' }));
		await fireEvent.click(path === 'refresh' ? restore : screen.getAllByRole('button', { name: /Plans/ })[0]);
		await vi.waitFor(() => expect(restore).not.toBeInTheDocument());
		expect(document.activeElement).toHaveAccessibleName('Close');
		expect(document.activeElement).toHaveAccessibleDescription(/permission/);
	});

	it('fails closed on 401 session expiry by clearing listing and write abilities', async () => {
		const { DriveError } = await import('$lib/drive/api');
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		h.tree.mockRejectedValueOnce(new DriveError({ status: 401, code: '', detail: 'unauthorized' }));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Product' })[0]);
		await vi.waitFor(() => expect(screen.getByRole('alert').textContent).toContain('session has expired'));
		expect(screen.queryByText('Roadmap.docx')).toBeNull();
		expect(screen.queryByRole('button', { name: 'New folder' })).toBeNull();
	});

	it('keeps confirmed folder D1 on failed navigation to D2, shows D2 error + retry, and commits D2 on success (T23-2 & T23-4)', async () => {
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getAllByText('Plans').length).toBeGreaterThan(0));
		const upBtn = screen.getByTestId('drive-breadcrumb-up') as HTMLButtonElement;
		expect(upBtn.disabled).toBe(true);

		h.tree.mockRejectedValueOnce(new Error('folder down'));
		await fireEvent.click(screen.getAllByRole('button', { name: /Plans/ })[0]);
		await vi.waitFor(() => expect(screen.getByText(/Could not open "Plans"/)).toBeTruthy());
		expect(screen.getByText('Roadmap.docx')).toBeTruthy();
		expect(upBtn.disabled).toBe(true);

		h.getNodeAccess.mockResolvedValueOnce({ nodeId: '11', spaceId: '7', nodeKind: 'folder', capabilities: [] });
		h.tree.mockResolvedValueOnce([{ ...file, id: 99, parentId: 11, name: 'InsidePlans.docx' }]);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await vi.waitFor(() => expect(screen.getByText('InsidePlans.docx')).toBeTruthy());
		expect(upBtn.disabled).toBe(false);
		expect(document.querySelector('.drive-app__crumb[aria-current="page"]')?.textContent).toContain('Plans');

		h.tree.mockResolvedValueOnce([folder, file]);
		await fireEvent.click(upBtn);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		expect(upBtn.disabled).toBe(true);
	});

	it('drops late listVersions responses from an earlier file during selectFile and refreshSelectedFile (T23-1)', async () => {
		const f2 = { ...file, id: 13, name: 'Second.docx', headVersionId: 31 };
		h.tree.mockResolvedValue([folder, file, f2]);
		const v1 = Promise.withResolvers<typeof version[]>();
		const v2 = Promise.withResolvers<typeof version[]>();
		h.listVersions.mockImplementation((id: number) => (id === 12 ? v1.promise : v2.promise));
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Second.docx')).toBeTruthy());
		await fireEvent.click(screen.getByText('Roadmap.docx'));
		await fireEvent.click(screen.getByText('Second.docx'));
		v2.resolve([{ ...version, id: 31, note: 'Fresh v31' }]);
		await vi.waitFor(() => expect(screen.getByText(/Fresh v31/)).toBeTruthy());
		v1.resolve([{ ...version, id: 21, note: 'Stale v21' }]);
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.getByText(/Fresh v31/)).toBeTruthy();
		expect(screen.queryByText(/Stale v21/)).toBeNull();
	});

	it('retries the failed second file without exposing the first version', async () => {
		h.tree.mockResolvedValue([file, { ...file, id: 13, name: 'Second.docx', headVersionId: 31 }]);
		h.listVersions.mockResolvedValueOnce([version]).mockRejectedValueOnce(new Error('offline'))
			.mockResolvedValueOnce([{ ...version, id: 31, note: 'Recovered' }]);
		render(DriveApp);
		await fireEvent.click(await screen.findByText(file.name));
		await screen.findByText(/Initial/);
		await fireEvent.click(screen.getByText('Second.docx'));
		await screen.findByText(/Could not load versions for "Second.docx"/);
		expect(screen.queryByText(/Initial/)).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await screen.findByText(/Recovered/);
		expect(h.listVersions).toHaveBeenLastCalledWith(13);
	});

	it('keeps new-folder error inside the dialog, retains the name, and prevents duplicate submit', async () => {
		const pendingCreate = Promise.withResolvers<{ id: number }>();
		h.createNode.mockReturnValueOnce(pendingCreate.promise);
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'New folder' })).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'New folder' }));
		const dialog = screen.getByRole('dialog', { name: 'New folder' });
		const input = dialog.querySelector('input') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'DuplicateMe' } });
		const saveBtn = dialog.querySelector('.sj-btn--primary') as HTMLButtonElement;
		await fireEvent.click(saveBtn);
		await fireEvent.click(saveBtn);
		expect(h.createNode).toHaveBeenCalledTimes(1);
		const { DriveError } = await import('$lib/drive/api');
		pendingCreate.reject(new DriveError({ status: 409, code: 'BZ147', detail: 'duplicate' }));
		await vi.waitFor(() => expect(dialog.querySelector('[role="alert"]')).toBeTruthy());
		expect(input.value).toBe('DuplicateMe');
		expect(dialog.querySelector('[role="alert"]')).toHaveTextContent(/already exists/);
		await fireEvent.input(input, { target: { value: 'Unique' } });
		await fireEvent.click(saveBtn);
		expect(h.createNode).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'Unique' }));
	});

	it('exposes distinct accessible names for search input and scope selector and shows scope clarity (T23-5)', async () => {
		h.searchNodes.mockResolvedValue({ items: [{ id: 12, spaceId: 7, parentId: null, kind: 'file', name: 'Roadmap.docx', sizeBytes: 4096 }] });
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		const input = screen.getByRole('searchbox', { name: 'Search files' });
		const scopeSelect = screen.getByRole('combobox', { name: 'Search scope' });
		expect(input).not.toBe(scopeSelect);
		await fireEvent.input(input, { target: { value: 'road' } });
		await vi.waitFor(() => expect(screen.getByText(/Results from: Current space: Product/)).toBeTruthy());
		await vi.waitFor(() => expect(h.searchNodes).toHaveBeenCalledWith('road', expect.objectContaining({ spaceId: 7 })));
		h.searchNodes.mockResolvedValue({ items: [{ ...file, name: 'Other space result', spaceId: 8 }] });
		await fireEvent.change(scopeSelect, { target: { value: 'all' } });
		await screen.findByText('Other space result');
		expect(h.searchNodes).toHaveBeenLastCalledWith('road', expect.objectContaining({ spaceId: null }));
	});

	it('re-reads listing and shows unknown-outcome error when destroyNode times out with 502', async () => {
		const { DriveError } = await import('$lib/drive/api');
		h.destroyNode.mockRejectedValueOnce(new DriveError({ status: 502, code: '', detail: 'bad gateway' }));
		render(DriveApp);
		await vi.waitFor(() => expect(screen.getByText('Roadmap.docx')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
		await vi.waitFor(() => expect(h.tree).toHaveBeenLastCalledWith(7, { parent: null, deleted: true }));
		const before = h.tree.mock.calls.length;
		await fireEvent.click(screen.getAllByLabelText('Delete permanently')[0]);
		const dialog = await screen.findByRole('dialog', { name: 'Delete permanently' });
		await fireEvent.click(dialog.querySelector('.sj-btn--danger') as HTMLButtonElement);
		await vi.waitFor(() => expect(h.tree.mock.calls.length).toBeGreaterThan(before));
		await vi.waitFor(() => expect(dialog.querySelector('[role="alert"]')?.textContent).toContain('timed out'));
	});
});

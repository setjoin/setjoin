import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import type { DriveMirrorStatus } from '$lib/native/types';
import SelectiveSyncSheet from './SelectiveSyncSheet.svelte';

const apiMocks = vi.hoisted(() => ({ listSpaces: vi.fn(), tree: vi.fn() }));
const bridge = await vi.hoisted(async () => {
	const { fromStore, writable } = await import('svelte/store');
	const status = fromStore(writable<DriveMirrorStatus>());
	return {
		available: true,
		get status() { return status.current; },
		set status(value: DriveMirrorStatus) { status.current = value; },
		configure: vi.fn(),
		configured: new Map<number, string[]>(),
		openRoot: vi.fn(),
		resync: vi.fn(),
		setPaused: vi.fn(),
	};
});

vi.mock('$lib/drive/api', () => apiMocks);
vi.mock('$lib/drive/mirrorBridge.svelte', () => {
	const { configured } = bridge;
	return { mirrorBridge: {
		...bridge,
		get status() { return bridge.status; },
		async readSelection() {
			return {
				...bridge.status, selectionRevision: 0,
				perSpace: bridge.status.perSpace.map(row => ({ ...row, excludes: configured.get(row.spaceId) ?? [] })),
			};
		},
		async configure(spaces: Array<{ spaceId: number; excludes: string[] }>) {
			await bridge.configure(spaces);
			configured.clear();
			for (const space of spaces) configured.set(space.spaceId, [...space.excludes]);
		},
	} };
});

const regular = { classification: 'regular', aclMode: 'acl' };

describe('SelectiveSyncSheet behavior', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		bridge.configured.clear();
		apiMocks.listSpaces.mockResolvedValue([{ id: 1, name: 'Team files', ...regular }, { id: 2, name: 'Archive', ...regular }]);
		apiMocks.tree.mockResolvedValue([{ name: 'Design', kind: 'folder' }, { name: 'readme.txt', kind: 'file' }]);
		bridge.configure.mockResolvedValue(undefined);
		bridge.openRoot.mockResolvedValue(undefined);
		bridge.resync.mockResolvedValue(undefined);
		bridge.setPaused.mockResolvedValue(undefined);
		bridge.status = {
			running: true,
			paused: false,
			perSpace: [{
				spaceId: 1, name: 'Team files', state: 'syncing', pendingUploads: 2, lastSyncMs: 0, issues: 1,
			}],
			issues: [{ code: 'name-collision', relPath: 'Design/plan.docx', detail: '', atMs: 1 }],
		};
	});

	it('loads configured spaces, exposes status/issues, and saves folder exclusions', async () => {
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		expect(await screen.findByText('Team files')).toBeInTheDocument();
		expect(screen.getByText('2 waiting to upload')).toBeInTheDocument();
		expect(screen.getByText('Design/plan.docx')).toBeInTheDocument();
		const design = screen.getByRole('checkbox', { name: 'Design' });
		await fireEvent.click(design);
		await waitFor(() => expect(bridge.configure).toHaveBeenCalledWith([
			{ spaceId: 1, excludes: ['Design'], acceptUnmanagedAclRisk: false },
		]));

		await fireEvent.click(screen.getByRole('button', { name: 'Open folder' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Re-check all files' }));
		expect(bridge.openRoot).toHaveBeenCalledWith(1);
		expect(bridge.resync).toHaveBeenCalledWith(1);
	});

	it('preserves exclusions by space across reopen, status refresh and an unrelated save', async () => {
		const { rerender } = render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('checkbox', { name: 'Design' }));
		await rerender({ open: false });
		bridge.status = {
			...bridge.status,
			perSpace: [{ ...bridge.status.perSpace[0], state: 'idle' }],
		};
		await rerender({ open: true });
		expect(await screen.findByRole('checkbox', { name: 'Design' })).not.toBeChecked();
		expect(bridge.configure).toHaveBeenCalledOnce();

		await fireEvent.click(screen.getByRole('checkbox', { name: 'Archive' }));
		const archive = within(screen.getByRole('group', { name: 'Archive' }));
		expect(await archive.findByRole('checkbox', { name: 'Design' })).toBeChecked();
		expect(bridge.configure).toHaveBeenLastCalledWith([
			{ spaceId: 1, excludes: ['Design'], acceptUnmanagedAclRisk: false },
			{ spaceId: 2, excludes: [], acceptUnmanagedAclRisk: false },
		]);
	});

	it.each(['accepted', 'rejected'])('reopens with the confirmed exclusions after a pending removal is %s', async outcome => {
		const { rerender } = render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		const design = await screen.findByRole('checkbox', { name: 'Design' });
		await fireEvent.click(design);
		await waitFor(() => expect(design).toBeEnabled());
		const save = Promise.withResolvers<void>();
		bridge.configure.mockReturnValueOnce(save.promise);
		await fireEvent.click(design);
		expect(design).toBeDisabled();
		await rerender({ open: false });
		apiMocks.tree.mockResolvedValueOnce([]);
		await rerender({ open: true });
		await waitFor(() => expect(apiMocks.listSpaces).toHaveBeenCalledTimes(2));
		expect(apiMocks.tree).toHaveBeenCalledOnce();
		if (outcome === 'accepted') save.resolve();
		else save.reject(new Error('Rejected'));

		await fireEvent.click(await screen.findByRole('checkbox', { name: /I accept that residual copies/ }));
		expect(bridge.configure).toHaveBeenCalledTimes(3);
		expect(bridge.configure).toHaveBeenLastCalledWith([{
			spaceId: 1, excludes: outcome === 'accepted' ? [] : ['Design'], acceptUnmanagedAclRisk: true,
		}]);
	});

	it('rolls back rejected copy acceptance before a pending inclusion saves the whole configuration', async () => {
		const folders = Promise.withResolvers<{ name: string; kind: string }[]>();
		const save = Promise.withResolvers<void>();
		bridge.configure.mockReturnValueOnce(save.promise);
		const { rerender } = render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		const archive = await screen.findByRole('checkbox', { name: 'Archive' });
		apiMocks.tree.mockReturnValueOnce(folders.promise);
		await fireEvent.click(archive);
		const team = within(screen.getByRole('group', { name: 'Team files' }));
		const risk = team.getByRole('checkbox', { name: /I accept that residual copies/ });
		await fireEvent.click(risk);
		expect(bridge.configure).toHaveBeenCalledWith([{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }]);
		await rerender({ onClose: vi.fn() });
		expect(risk).toBeDisabled();
		expect(team.getByRole('checkbox', { name: 'Design' })).toBeDisabled();
		folders.resolve([{ name: 'Records', kind: 'folder' }]);
		await folders.promise;
		await tick();
		expect(bridge.configure).toHaveBeenCalledOnce();
		save.reject(new Error('Rejected'));
		expect(await team.findByRole('alert')).toHaveTextContent('Could not save sync settings');
		expect(risk).not.toBeChecked();
		await waitFor(() => expect(archive).toBeEnabled());
		expect(bridge.configure).toHaveBeenCalledTimes(2);
		expect(bridge.configure).toHaveBeenLastCalledWith([
			{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: false },
			{ spaceId: 2, excludes: [], acceptUnmanagedAclRisk: false },
		]);
	});

	it.each(['Design', 'Team files'])('restores %s after a rejected sync change and permits retry', async name => {
		bridge.configure.mockRejectedValueOnce(new Error('Rejected'));
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		const checkbox = await screen.findByRole('checkbox', { name });
		await fireEvent.click(checkbox);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save sync settings');
		expect(checkbox).toBeChecked();
		await fireEvent.click(checkbox);
		expect(bridge.configure).toHaveBeenCalledTimes(2);
		expect(checkbox).not.toBeChecked();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('includes a new space and pauses the mirror from the footer', async () => {
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		const archive = await screen.findByRole('checkbox', { name: 'Archive' });
		await fireEvent.click(archive);
		await waitFor(() => expect(apiMocks.tree).toHaveBeenCalledWith(2, { parent: null }));
		expect(bridge.configure).toHaveBeenCalledWith(expect.arrayContaining([{ spaceId: 2, excludes: [], acceptUnmanagedAclRisk: false }]));
		const group = within(screen.getByRole('group', { name: 'Archive' }));
		expect(group.queryByRole('button', { name: 'Open folder' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Pause sync' }));
		expect(bridge.setPaused).toHaveBeenCalledWith(true);
	});

	it('refreshes just the checked space and preserves exclusions made before and during the read', async () => {
		bridge.status.perSpace.push({ ...bridge.status.perSpace[0], spaceId: 2, name: 'Archive' });
		bridge.status.perSpace[0].unmanagedAclRiskAccepted = true;
		const folder = (name: string) => ({ name, kind: 'folder' });
		const sync = Promise.withResolvers<void>();
		const listing = Promise.withResolvers<ReturnType<typeof folder>[]>();
		bridge.resync.mockReturnValueOnce(sync.promise);
		apiMocks.tree.mockResolvedValueOnce([folder('Design'), folder('Plans'), folder('Old')])
			.mockResolvedValueOnce([folder('Design')])
			.mockReturnValueOnce(listing.promise);

		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		const team = within(await screen.findByRole('group', { name: 'Team files' }));
		const archive = within(screen.getByRole('group', { name: 'Archive' }));
		await fireEvent.click(team.getByRole('checkbox', { name: 'Design' }));
		const recheck = team.getByRole('button', { name: 'Re-check all files' });
		await fireEvent.click(recheck);
		await fireEvent.click(recheck);
		expect(recheck).toHaveAttribute('aria-busy', 'true');
		expect(bridge.configure).toHaveBeenCalledOnce();
		expect(apiMocks.tree).toHaveBeenCalledTimes(2);
		expect(archive.getByRole('button', { name: 'Re-check all files' })).toHaveAttribute('aria-busy', 'false');

		const copy = 'plan (conflict Laptop 2026-07-09).docx';
		bridge.status = {
			...bridge.status,
			issues: [{ code: 'name-collision', relPath: 'plan.docx', detail: copy, atMs: 2 }],
		};
		sync.resolve();
		await waitFor(() => expect(apiMocks.tree).toHaveBeenCalledTimes(3));
		await fireEvent.click(recheck);
		expect(bridge.resync.mock.calls).toEqual([[1]]);
		await fireEvent.click(team.getByRole('checkbox', { name: 'Plans' }));
		listing.resolve([folder('Plans'), { name: copy, kind: 'file' }, folder('Design'), folder('合同')]);
		const added = await team.findByRole('checkbox', { name: '合同' });
		expect(added).toBeChecked();
		expect(team.getByRole('checkbox', { name: 'Design' })).not.toBeChecked();
		expect(team.getByRole('checkbox', { name: 'Plans' })).not.toBeChecked();
		expect(team.queryByRole('checkbox', { name: 'Old' })).toBeNull();
		expect(team.queryByRole('checkbox', { name: copy })).toBeNull();
		expect(archive.getByRole('checkbox', { name: 'Design' })).toBeChecked();
		expect(screen.getByText('Name already in use')).toBeVisible();
		expect(screen.getByText('plan.docx')).toBeVisible();
		await waitFor(() => expect(recheck).toHaveAttribute('aria-busy', 'false'));
		expect(apiMocks.listSpaces).toHaveBeenCalledOnce();
		expect(apiMocks.tree.mock.calls).toEqual([[1, { parent: null }], [2, { parent: null }], [1, { parent: null }]]);
		expect(bridge.configure).toHaveBeenCalledTimes(2);
		await fireEvent.click(added);
		expect(bridge.configure).toHaveBeenLastCalledWith([
			{ spaceId: 1, excludes: ['Design', 'Plans', '合同'], acceptUnmanagedAclRisk: true },
			{ spaceId: 2, excludes: [], acceptUnmanagedAclRisk: false },
		]);
	});

	it.each(['mirror', 'folders'])('retains choices after a %s failure and retries to an empty folder list', async (failure) => {
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('checkbox', { name: 'Design' }));
		const failed = failure === 'mirror' ? bridge.resync : apiMocks.tree;
		failed.mockRejectedValueOnce(new Error('Synthetic failure'));
		await fireEvent.click(screen.getByRole('button', { name: 'Re-check all files' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Team files · Sync issue');
		expect(screen.getByRole('checkbox', { name: 'Design' })).not.toBeChecked();
		expect(apiMocks.tree).toHaveBeenCalledTimes(failure === 'mirror' ? 1 : 2);

		apiMocks.tree.mockResolvedValueOnce([]);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.queryByRole('checkbox', { name: 'Design' })).toBeNull());
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('checkbox', { name: 'Team files' })).toBeChecked();
		expect(bridge.configure).toHaveBeenCalledOnce();
		expect(bridge.resync).toHaveBeenCalledTimes(2);
	});

	it.each(['reopen', 'disable', 'unmount'])('drops a pending re-check on %s', async (action) => {
		const sync = Promise.withResolvers<void>();
		bridge.resync.mockReturnValueOnce(sync.promise);
		const { rerender, unmount } = render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Re-check all files' }));
		if (action === 'reopen') {
			await rerender({ open: false });
			await rerender({ open: true });
			await screen.findByRole('checkbox', { name: 'Design' });
		} else if (action === 'disable') {
			const space = screen.getByRole('checkbox', { name: 'Team files' });
			await fireEvent.click(space);
			await fireEvent.click(space);
		} else {
			await unmount();
		}
		sync.resolve();
		await sync.promise;
		await tick();
		expect(apiMocks.tree).toHaveBeenCalledTimes(action === 'reopen' ? 2 : 1);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('ignores a late native error after disabling the space and starting a new re-check', async () => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		bridge.resync.mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Re-check all files' }));
		const space = screen.getByRole('checkbox', { name: 'Team files' });
		await fireEvent.click(space);
		await fireEvent.click(space);
		const recheck = screen.getByRole('button', { name: 'Re-check all files' });
		await fireEvent.click(recheck);
		old.reject(new Error('Previous re-check'));
		await expect(old.promise).rejects.toThrow('Previous re-check');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(recheck).toHaveAttribute('aria-busy', 'true');
		next.resolve();
		await waitFor(() => expect(recheck).toHaveAttribute('aria-busy', 'false'));
		expect(apiMocks.tree).toHaveBeenCalledTimes(2);
	});

	it.each(['policy-blocked', 'vault-locked', 'auth-expired', 'unavailable'] as const)(
		'ignores late folder results and failures if status becomes %s', async (state) => {
			render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
			const recheck = await screen.findByRole('button', { name: 'Re-check all files' });
			const listing = Promise.withResolvers<{ name: string; kind: string }[]>();
			apiMocks.tree.mockReturnValueOnce(listing.promise);
			await fireEvent.click(recheck);
			await waitFor(() => expect(apiMocks.tree).toHaveBeenCalledTimes(2));
			const initial = bridge.status;
			bridge.status = {
				...initial,
				perSpace: state === 'unavailable' ? [] : [{ ...initial.perSpace[0], state }],
			};
			await tick();
			expect(recheck).not.toBeInTheDocument();
			bridge.status = initial;
			await tick();
			if (state === 'unavailable' || state === 'vault-locked') {
				listing.reject(new Error('Late failure'));
				await expect(listing.promise).rejects.toThrow('Late failure');
			} else {
				listing.resolve([{ name: 'Stale', kind: 'folder' }]);
				await listing.promise;
			}
			await tick();
			expect(screen.queryByRole('alert')).toBeNull();
			expect(screen.queryByText('Stale')).toBeNull();
			expect(screen.getByRole('checkbox', { name: 'Design' })).toBeChecked();
			expect(screen.getByRole('button', { name: 'Re-check all files' })).toHaveAttribute('aria-busy', 'false');
			expect(bridge.configure).not.toHaveBeenCalled();
		}
	);

	it.each(['spaces', 'folders'])('retries a failed %s read on reopen before allowing a fresh re-check', async (stage) => {
		const { rerender } = render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		await screen.findByRole('checkbox', { name: 'Design' });
		await rerender({ open: false });
		const failed = stage === 'spaces' ? apiMocks.listSpaces : apiMocks.tree;
		failed.mockRejectedValueOnce(new Error('Temporary failure'));
		await rerender({ open: true });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load Drive spaces and folders');
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Re-check all files' })).toBeNull();

		const next = Promise.withResolvers<{ id: number; name: string }[]>();
		apiMocks.listSpaces.mockReturnValueOnce(next.promise);
		apiMocks.tree.mockClear().mockResolvedValueOnce([{ name: 'Renewed', kind: 'folder' }])
			.mockResolvedValueOnce([{ name: 'Checked', kind: 'folder' }]);
		const retry = screen.getByRole('button', { name: 'Retry' });
		await fireEvent.click(retry);
		await fireEvent.click(retry);
		expect(apiMocks.listSpaces).toHaveBeenCalledTimes(3);
		expect(screen.queryByRole('checkbox')).toBeNull();
		next.resolve([{ id: 1, name: 'Updated space', ...regular }]);
		expect(await screen.findByRole('checkbox', { name: 'Renewed' })).toBeChecked();
		expect(screen.getByRole('checkbox', { name: 'Updated space' })).toBeChecked();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(bridge.resync).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: 'Re-check all files' }));
		expect(await screen.findByRole('checkbox', { name: 'Checked' })).toBeChecked();
		expect(bridge.resync.mock.calls).toEqual([[1]]);
		expect(apiMocks.tree.mock.calls).toEqual([[1, { parent: null }], [1, { parent: null }]]);
		expect(bridge.configure).not.toHaveBeenCalled();
	});

	it('does not replace a recovered sheet with a late load error', async () => {
		const old = Promise.withResolvers<never>();
		apiMocks.listSpaces.mockReturnValueOnce(old.promise);
		const { rerender } = render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		await waitFor(() => expect(apiMocks.listSpaces).toHaveBeenCalledOnce());
		await rerender({ open: false });
		await rerender({ open: true });
		await screen.findByRole('checkbox', { name: 'Design' });
		old.reject(new Error('Previous opening'));
		await expect(old.promise).rejects.toThrow('Previous opening');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('checkbox', { name: 'Design' })).toBeChecked();
	});

	it.each([
		['pending', 'success'], ['pending', 'failure'], ['failed', 'success'], ['failed', 'failure'],
	])('keeps a %s replacement load separate from the prior inclusion %s', async (state, outcome) => {
		const old = Promise.withResolvers<{ name: string; kind: string }[]>();
		const next = Promise.withResolvers<{ id: number; name: string }[]>();
		const { rerender } = render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		const archive = await screen.findByRole('checkbox', { name: 'Archive' });
		apiMocks.tree.mockReturnValueOnce(old.promise);
		await fireEvent.click(archive);
		expect(archive).toBeDisabled();
		await rerender({ open: false });
		apiMocks.listSpaces.mockReturnValueOnce(next.promise);
		await rerender({ open: true });
		await waitFor(() => expect(apiMocks.listSpaces).toHaveBeenCalledTimes(2));
		if (state === 'failed') {
			next.reject(new Error('List unavailable'));
			await expect(next.promise).rejects.toThrow('List unavailable');
			await screen.findByRole('alert');
		}
		if (outcome === 'failure') {
			old.reject(new Error('Old folder request'));
			await expect(old.promise).rejects.toThrow('Old folder request');
		} else {
			old.resolve([{ name: 'Old folder', kind: 'folder' }]);
			await old.promise;
		}
		await tick();
		if (state === 'failed') {
			expect(screen.getByRole('alert')).toHaveTextContent('Could not load Drive spaces and folders');
		} else {
			expect(screen.queryByRole('checkbox')).toBeNull();
			next.resolve([{ id: 1, name: 'Current', ...regular }]);
			await screen.findByRole('checkbox', { name: 'Current' });
			expect(screen.queryByRole('alert')).toBeNull();
		}
		expect(bridge.configure).not.toHaveBeenCalled();
		expect(screen.queryByText('Old folder')).toBeNull();
	});

	it('keeps a failed first inclusion out of other changes until the user retries', async () => {
		const first = Promise.withResolvers<never>();
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		const archive = await screen.findByRole('checkbox', { name: 'Archive' });
		apiMocks.tree.mockReturnValueOnce(first.promise);
		await fireEvent.click(archive);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Design' }));
		const team = { spaceId: 1, excludes: ['Design'], acceptUnmanagedAclRisk: false };
		expect(bridge.configure).toHaveBeenCalledOnce();
		expect(bridge.configure).toHaveBeenCalledWith([team]);
		first.reject(new Error('Folder read failed'));
		await expect(first.promise).rejects.toThrow('Folder read failed');
		expect(await screen.findByRole('alert')).toHaveTextContent('Archive · Could not load the folders in this space');
		expect(archive).not.toBeChecked();
		expect(archive).toBeEnabled();
		try {
			setLocale('zh');
			await tick();
			expect(screen.getByRole('alert')).toHaveTextContent('无法加载此空间中的文件夹');
			expect(screen.getByRole('button', { name: '重试' })).toBeVisible();
			setLocale('de');
			await tick();
			expect(screen.getByRole('alert')).toHaveTextContent('Die Ordner in diesem Bereich konnten nicht geladen werden');
		} finally {
			setLocale('en');
			await tick();
		}
		expect(bridge.configure).toHaveBeenCalledOnce();

		apiMocks.tree.mockResolvedValueOnce([{ name: 'Records', kind: 'folder' }]);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('checkbox', { name: 'Records' })).toBeChecked();
		expect(archive).toBeChecked();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(bridge.configure).toHaveBeenLastCalledWith([
			team, { spaceId: 2, excludes: [], acceptUnmanagedAclRisk: false },
		]);
	});

	it.each(['unchanged', 'rejected'])('reports an %s expired retry without refreshing folders or changing pause', async (outcome) => {
		bridge.status = {
			...bridge.status, running: false, paused: true,
			perSpace: [{ ...bridge.status.perSpace[0], state: 'auth-expired' }],
		};
		if (outcome === 'rejected') {
			bridge.resync.mockRejectedValueOnce(new Error('Unknown space'));
		} else {
			bridge.status.perSpace[0].aclMode = 'acl';
			bridge.status.perSpace[0].unmanagedAclRiskAccepted = true;
		}
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not re-check the files in this space');
		expect(bridge.resync.mock.calls).toEqual([[1]]);
		expect(apiMocks.tree).toHaveBeenCalledOnce();
		expect(bridge.configure).not.toHaveBeenCalled();
		expect(bridge.setPaused).not.toHaveBeenCalled();
		expect(screen.getByRole('button', { name: 'Retry' })).toHaveAttribute('aria-busy', 'false');
	});

	it.each(['mirror', 'folders'])('retires old %s work when a paused space expires and a new pass succeeds', async (stage) => {
		bridge.status = { ...bridge.status, paused: true, running: false };
		const active = bridge.status;
		const old = Promise.withResolvers<{ name: string; kind: string }[]>();
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		const check = await screen.findByRole('button', { name: 'Re-check all files' });
		if (stage === 'mirror') bridge.resync.mockImplementationOnce(async () => { await old.promise; });
		else apiMocks.tree.mockReturnValueOnce(old.promise);
		await fireEvent.click(check);
		await waitFor(() => expect(apiMocks.tree).toHaveBeenCalledTimes(stage === 'mirror' ? 1 : 2));
		bridge.status = { ...active, perSpace: [{ ...active.perSpace[0], state: 'auth-expired' }] };
		const retry = await screen.findByRole('button', { name: 'Retry' });
		bridge.resync.mockImplementationOnce(async () => { bridge.status = active; });
		apiMocks.tree.mockResolvedValueOnce([{ name: 'Current', kind: 'folder' }]);
		await fireEvent.click(retry);
		await screen.findByRole('checkbox', { name: 'Current' });
		old.resolve([{ name: 'Obsolete', kind: 'folder' }]);
		await old.promise;
		await tick();
		expect(screen.queryByText('Obsolete')).toBeNull();
		expect(screen.getByRole('checkbox', { name: 'Current' })).toBeChecked();
		expect(apiMocks.tree).toHaveBeenCalledTimes(stage === 'mirror' ? 2 : 3);
		expect(bridge.configure).not.toHaveBeenCalled();
		expect(bridge.setPaused).not.toHaveBeenCalled();
	});

	it('requires explicit residual-copy acceptance before configuring an ACL-mode folder mirror', async () => {
		apiMocks.listSpaces.mockResolvedValue([{ id: 1, name: 'Restricted', ...regular, aclEpoch: 3 }]);
		bridge.status.perSpace = [{
			spaceId: 1,
			name: 'Restricted',
			issues: 0,
			state: 'policy-blocked',
			pendingUploads: 0,
			lastSyncMs: null,
			aclMode: 'acl',
			unmanagedAclRiskAccepted: false,
		}];
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });

		expect(await screen.findByText('This folder mirror is an unmanaged export')).toBeInTheDocument();
		const acceptance = screen.getByRole('checkbox', {
			name: 'I accept that residual copies may remain on this computer',
		});
		await fireEvent.click(acceptance);
		await waitFor(() => expect(bridge.configure).toHaveBeenCalledWith([{
			spaceId: 1,
			excludes: [],
			acceptUnmanagedAclRisk: true,
		}]));
		expect(screen.queryByRole('button', { name: 'Open folder' })).not.toBeInTheDocument();
	});
});

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import NodeAccessDrawer from './NodeAccessDrawer.svelte';
import { user } from '$lib/stores/auth';
import { DriveError, type DriveNodeAccess } from '$lib/drive/api';

const h = vi.hoisted(() => ({
	get: vi.fn(), search: vi.fn(), preview: vi.fn(), grant: vi.fn(), revoke: vi.fn(),
	previewInheritance: vi.fn(), setInheritance: vi.fn(), previewRequest: vi.fn(), createRequest: vi.fn(),
}));

vi.mock('$lib/drive/api', async () => ({
	...(await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api')),
	getNodeAccess: h.get, searchACLSubjects: h.search, previewNodeGrant: h.preview,
	grantNodeAccess: h.grant, revokeNodeGrant: h.revoke,
	previewNodeInheritance: h.previewInheritance, setNodeInheritance: h.setInheritance,
	previewDriveAccessRequest: h.previewRequest, createDriveAccessRequest: h.createRequest,
}));

const node = { id: 12, parentId: 11, kind: 'file' as const, name: 'Roadmap.docx', branchCount: 0, lock: null, capabilities: ['read_metadata' as const] };

function detail(overrides: Partial<DriveNodeAccess> = {}): DriveNodeAccess {
	return {
		nodeId: '12', spaceId: '7', nodeName: 'Roadmap.docx', nodeKind: 'file', aclMode: 'acl', epoch: '8',
		capabilities: ['traverse', 'read_metadata', 'manage_acl'], traverseOnly: false, canManage: true,
		writesEnabled: true, governanceEnabled: true, inheritanceBroken: false,
		presets: ['viewer', 'contributor', 'editor', 'folder_manager'],
		grants: [
			{ grantId: '31', anchorNodeId: '12', anchorName: 'Roadmap.docx', subjectKind: 'user', subjectId: '22', subjectLabel: 'Alice', subjectSecondary: 'alice@example.test', preset: 'viewer', capabilities: ['preview'], propagation: 'self', source: 'direct', relation: 'direct', usedCount: 0, createdAt: '2026-08-03T10:00:00Z' },
			{ grantId: '32', anchorNodeId: '11', anchorName: 'Plans', subjectKind: 'group', subjectId: '4', subjectLabel: 'Finance', preset: 'editor', capabilities: ['modify_content'], propagation: 'subtree', source: 'group', relation: 'inherited', usedCount: 0, createdAt: '2026-08-02T10:00:00Z' },
		],
		sources: [{ capability: 'read_metadata', sourceKind: 'space_role', sourceId: '7', anchorNodeId: null }],
		...overrides,
	};
}

function grantPreview(preset: 'viewer' | 'editor' = 'viewer', propagation: 'self' | 'subtree' = 'subtree') {
	const capabilities = ['traverse', 'list_children', 'read_metadata', 'preview', 'download'];
	if (preset === 'editor') capabilities.push('create_child', 'modify_content', 'rename', 'move', 'delete');
	return {
		nodeId: '12', spaceId: '7', subjectKind: 'user', subjectUserId: '23', subjectGroupId: null,
		subjectGeneration: null, preset, propagation, capabilities, startsAt: null, expiresAt: null, maxUses: null,
	};
}

async function selectBob() {
	const view = render(NodeAccessDrawer, { node, onClose: vi.fn() });
	await fireEvent.click(await screen.findByRole('button', { name: 'Add people' }));
	await fireEvent.input(screen.getByLabelText('Person or group'), { target: { value: 'Bo' } });
	await fireEvent.click(await screen.findByRole('button', { name: /Bob/ }));
	return view;
}

describe('NodeAccessDrawer', () => {
	beforeEach(() => {
		user.set({ email: 'manager@example.test', userId: 1, isAdmin: false, hasMailbox: true });
		h.get.mockReset().mockResolvedValue(detail());
		h.search.mockReset().mockResolvedValue([{ kind: 'user', id: '23', label: 'Bob', secondary: 'bob@example.test' }]);
		h.preview.mockReset().mockResolvedValue(grantPreview());
		h.grant.mockReset().mockResolvedValue({ grantId: '33', epoch: '9', replayed: false });
		h.revoke.mockReset().mockResolvedValue({ grantId: '31', epoch: '9', state: 'revoked' });
		h.previewInheritance.mockReset().mockResolvedValue({ nodeId: '12', spaceId: '7', epoch: '8', requestedBreak: true, currentBreak: false, changed: true, affectedNodeCount: 5, affectedPrincipalCount: 2, currentManagerSourceCount: 1, mayRemoveOfflineContent: true });
		h.setInheritance.mockReset().mockResolvedValue({ epoch: '9', changed: true });
		h.previewRequest.mockReset().mockResolvedValue({ requestable: true });
		h.createRequest.mockReset().mockResolvedValue({ requestId: '90', status: 'pending', replayed: false });
		vi.spyOn(globalThis.crypto, 'randomUUID').mockReturnValue('00000000-0000-4000-8000-000000000001');
	});

	it('renders direct and inherited sources and exposes exactly four public presets', async () => {
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		expect(screen.getByText('Finance')).toBeTruthy();
		expect(screen.getByText('Inherited (1)')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Add people' }));
		for (const label of ['Viewer', 'Contributor', 'Editor', 'Folder manager']) {
			expect(screen.getByRole('radio', { name: new RegExp(label) })).toBeTruthy();
		}
		expect(screen.queryByRole('radio', { name: /Custom/ })).toBeNull();
	});

	it('previews then submits the exact preset grant and refreshes authority', async () => {
		h.preview.mockResolvedValueOnce(grantPreview('editor', 'self'));
		await selectBob();
		await fireEvent.click(screen.getByRole('radio', { name: /Editor/ }));
		await fireEvent.click(screen.getByRole('radio', { name: /This item only/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		await vi.waitFor(() => expect(h.preview).toHaveBeenCalledWith(12, { subjectKind: 'user', subjectId: '23', preset: 'editor', scope: 'self' }));
		expect(screen.getByText(/Grant Bob Editor access/)).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Grant access' }));
		await vi.waitFor(() => expect(h.grant).toHaveBeenCalledWith(12, {
			subjectKind: 'user', subjectId: '23', preset: 'editor', scope: 'self',
			expectedEpoch: '8', idempotencyKey: '00000000-0000-4000-8000-000000000001',
		}));
		expect(h.get).toHaveBeenCalledTimes(2);
	});

	it('preserves a pending grant review across a same-node metadata refresh', async () => {
		const pending = Promise.withResolvers<ReturnType<typeof grantPreview>>();
		h.preview.mockReturnValueOnce(pending.promise);
		const view = await selectBob();
		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		await view.rerender({ node: { ...node, name: 'Revised.docx' } });
		expect(h.get).toHaveBeenCalledOnce();
		pending.resolve(grantPreview());
		await fireEvent.click(await screen.findByRole('button', { name: 'Grant access' }));
		expect(h.grant).toHaveBeenCalledWith(12, expect.objectContaining({ subjectId: '23', expectedEpoch: '8' }));
	});

	it('requires an offered preset after a conflict withdraws the selected one', async () => {
		h.get.mockResolvedValueOnce(detail()).mockResolvedValueOnce(detail({ epoch: '9', presets: ['viewer'] }));
		h.preview.mockResolvedValueOnce(grantPreview('editor'));
		h.grant.mockRejectedValueOnce(new DriveError({ status: 409, code: 'BZ254', detail: 'epoch conflict' }));
		await selectBob();
		await fireEvent.click(screen.getByRole('radio', { name: /Editor/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Grant access' }));
		const review = await screen.findByRole('button', { name: 'Review grant' });
		expect(review).toBeDisabled();
		expect(screen.queryByRole('radio', { name: /Editor/ })).toBeNull();
		await fireEvent.click(screen.getByRole('radio', { name: /Viewer/ }));
		expect(review).toBeEnabled();
		await fireEvent.click(review);
		expect(h.preview).toHaveBeenLastCalledWith(12, expect.objectContaining({ preset: 'viewer' }));
	});

	it('requires a fresh preview when the preset changes while review is pending', async () => {
		const pending = Promise.withResolvers<ReturnType<typeof grantPreview>>();
		h.preview.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(grantPreview('editor'));
		await selectBob();
		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		expect(h.preview).toHaveBeenCalledWith(12, expect.objectContaining({ preset: 'viewer' }));
		await fireEvent.click(screen.getByRole('radio', { name: /Editor/ }));
		pending.resolve(grantPreview());
		expect(await screen.findByRole('alert')).toHaveTextContent('Permissions changed while you were editing');
		expect(screen.queryByRole('button', { name: 'Grant access' })).toBeNull();
		expect(h.grant).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Grant access' }));
		expect(h.preview).toHaveBeenCalledTimes(2);
		expect(h.grant).toHaveBeenCalledWith(12, expect.objectContaining({ preset: 'editor' }));
	});

	it.each([
		{ nodeId: '13' }, { spaceId: '8' }, { subjectKind: 'group' }, { subjectUserId: '50' },
		{ subjectGroupId: '4' }, { preset: 'editor' }, { propagation: 'self' }, { maxUses: 1 },
	])('blocks a grant when the preview differs from the draft %o', async override => {
		h.preview.mockResolvedValueOnce({ ...grantPreview(), ...override });
		await selectBob();
		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		await screen.findByRole('alert');
		expect(screen.queryByRole('button', { name: 'Grant access' })).toBeNull();
		expect(h.grant).not.toHaveBeenCalled();
	});

	it('fails closed when manage_acl is absent but still explains the caller effective source', async () => {
		h.get.mockResolvedValue(detail({ canManage: false, writesEnabled: false, grants: [] }));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('No custom permissions. Space access applies.')).toBeTruthy());
		expect(screen.queryByRole('button', { name: 'Add people' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Why this access?' }));
		expect(screen.getByText('Read properties')).toBeTruthy();
		expect(screen.getByText('Space role')).toBeTruthy();
	});

	it('retains the grant draft and forces review after a stale epoch conflict', async () => {
		h.grant.mockRejectedValueOnce(new DriveError({ status: 409, code: 'BZ254', detail: 'epoch conflict' }));
		await selectBob();
		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		await vi.waitFor(() => screen.getByRole('button', { name: 'Grant access' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Grant access' }));
		await vi.waitFor(() => expect(screen.getByRole('alert').textContent).toContain('Permissions changed while you were editing'));
		expect(screen.getByText('Bob')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Review grant' })).toBeTruthy();
	});

	it('fails closed on an access-load error and retries the authoritative read', async () => {
		h.get.mockRejectedValueOnce(new DriveError({ status: 503, code: 'BZ100', detail: 'temporarily unavailable' }));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
		expect(screen.queryByRole('button', { name: 'Add people' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		expect(h.get).toHaveBeenCalledTimes(2);
	});

	it('handles short and failed subject searches without retaining stale results', async () => {
		h.search.mockRejectedValueOnce(new Error('directory unavailable'));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Add people' }));
		const search = screen.getByLabelText('Person or group');
		await fireEvent.input(search, { target: { value: 'B' } });
		expect(h.search).not.toHaveBeenCalled();
		await fireEvent.input(search, { target: { value: 'Bo' } });
		await vi.waitFor(() => expect(screen.getByText('Could not search for people. Try again.')).toBeTruthy());
		expect(screen.queryByRole('option')).toBeNull();
	});

	it('removes old recipients while a replacement search is pending', async () => {
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Add people' }));
		const input = screen.getByLabelText('Person or group');
		await fireEvent.input(input, { target: { value: 'Bo' } });
		await screen.findByRole('button', { name: /Bob/ });
		const next = Promise.withResolvers<unknown[]>();
		h.search.mockReturnValueOnce(next.promise);
		await fireEvent.input(input, { target: { value: 'Ca' } });
		expect(screen.queryByRole('option')).toBeNull();
		next.resolve([{ kind: 'user', id: '24', label: 'Casey' }]);
		expect(await screen.findByRole('button', { name: /Casey/ })).toBeEnabled();
	});

	it('rejects a direct grant anchored to another node before offering removal', async () => {
		h.get.mockResolvedValueOnce(detail({ grants: [{ ...detail().grants[0], anchorNodeId: '11' }] }));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		const error = await screen.findByRole('alert');
		expect(screen.queryByRole('button', { name: 'Remove access' })).toBeNull();
		expect(screen.queryByText('Alice')).toBeNull();
		await fireEvent.click(within(error).getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('button', { name: 'Remove access' })).toBeEnabled();
		expect(screen.getByText('Inherited (1)')).toBeTruthy();
		expect(h.revoke).not.toHaveBeenCalled();
	});

	it('requires typed confirmation, revokes a direct grant, and refreshes access', async () => {
		const onChanged = vi.fn();
		render(NodeAccessDrawer, { node, onClose: vi.fn(), onChanged });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Remove access' }));
		const dialog = screen.getByRole('dialog', { name: 'Remove access' });
		await fireEvent.input(within(dialog).getByLabelText(/type Alice to confirm/i), { target: { value: 'Alice' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove access' }));
		await vi.waitFor(() => expect(h.revoke).toHaveBeenCalledWith('31', '8', expect.any(String)));
		expect(h.get).toHaveBeenCalledTimes(2);
		expect(onChanged).toHaveBeenCalledTimes(1);
		expect(screen.getByText('Access removed from Alice.')).toBeTruthy();
	});

	it('does not reload the parent listing after the drawer closes during a revoke refresh', async () => {
		const refresh = Promise.withResolvers<DriveNodeAccess>();
		h.get.mockResolvedValueOnce(detail()).mockReturnValueOnce(refresh.promise);
		const onChanged = vi.fn();
		const view = render(NodeAccessDrawer, { node, onClose: vi.fn(), onChanged });
		await fireEvent.click(await screen.findByRole('button', { name: 'Remove access' }));
		const dialog = within(screen.getByRole('dialog', { name: 'Remove access' }));
		await fireEvent.input(dialog.getByLabelText(/type Alice to confirm/i), { target: { value: 'Alice' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Remove access' }));
		await vi.waitFor(() => expect(h.get).toHaveBeenCalledTimes(2));
		await view.unmount();
		refresh.resolve(detail({ epoch: '9', grants: [] }));
		await refresh.promise;
		await Promise.resolve();
		expect(onChanged).not.toHaveBeenCalled();
	});

	it('keeps the destructive confirmation open and authority unchanged when revoke fails', async () => {
		const onChanged = vi.fn();
		h.revoke.mockRejectedValueOnce(new DriveError({ status: 503, code: 'BZ100', detail: 'temporarily unavailable' }));
		render(NodeAccessDrawer, { node, onClose: vi.fn(), onChanged });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Remove access' }));
		const dialog = screen.getByRole('dialog', { name: 'Remove access' });
		await fireEvent.input(within(dialog).getByLabelText(/type Alice to confirm/i), { target: { value: 'Alice' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove access' }));
		await vi.waitFor(() => expect(h.revoke).toHaveBeenCalledOnce());
		expect(screen.getByRole('dialog', { name: 'Remove access' })).toBeTruthy();
		expect(h.get).toHaveBeenCalledOnce();
		expect(onChanged).not.toHaveBeenCalled();
	});

	it('refreshes authoritative access and keeps confirmation explicit after a revoke conflict', async () => {
		h.revoke.mockRejectedValueOnce(new DriveError({ status: 409, code: 'BZ254', detail: 'epoch conflict' }));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Remove access' }));
		const dialog = screen.getByRole('dialog', { name: 'Remove access' });
		await fireEvent.input(within(dialog).getByLabelText(/type Alice to confirm/i), { target: { value: 'Alice' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove access' }));
		await vi.waitFor(() => expect(within(dialog).getByRole('alert').textContent).toContain('Permissions changed while you were editing'));
		expect(h.get).toHaveBeenCalledTimes(2);
	});

	it.each([
		{ canManage: false }, { writesEnabled: false }, { grants: [] },
		{ grants: [{ ...detail().grants[0], subjectId: '24' }] },
	])('retires revoke confirmation when the conflict refresh changes authority or target %o', async override => {
		h.get.mockResolvedValueOnce(detail()).mockResolvedValueOnce(detail({ ...override, epoch: '9' }));
		h.revoke.mockRejectedValueOnce(new DriveError({ status: 409, code: 'BZ254', detail: 'epoch conflict' }));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Remove access' }));
		const dialog = screen.getByRole('dialog', { name: 'Remove access' });
		await fireEvent.input(within(dialog).getByLabelText(/type Alice to confirm/i), { target: { value: 'Alice' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove access' }));
		await vi.waitFor(() => expect(dialog).not.toBeInTheDocument());
		expect(h.get).toHaveBeenCalledTimes(2);
		expect(h.revoke).toHaveBeenCalledOnce();
		expect(screen.getByText(/Permissions changed while you were editing/)).toBeInTheDocument();
	});

	it('previews and confirms an inheritance break with the current epoch', async () => {
		const onChanged = vi.fn();
		render(NodeAccessDrawer, { node, onClose: vi.fn(), onChanged });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Stop inheriting' }));
		await vi.waitFor(() => expect(h.previewInheritance).toHaveBeenCalledWith(12, true));
		const dialog = screen.getByRole('dialog', { name: 'Stop inheriting' });
		expect(within(dialog).getByText(/5/)).toBeTruthy();
		await fireEvent.input(within(dialog).getByLabelText(/type Roadmap\.docx to confirm/i), { target: { value: 'Roadmap.docx' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Stop inheriting' }));
		await vi.waitFor(() => expect(h.setInheritance).toHaveBeenCalledWith(12, true, '8'));
		expect(onChanged).toHaveBeenCalledTimes(1);
		expect(screen.getByText('Inherited access stopped.')).toBeTruthy();
	});

	it('resumes inheritance using the preview epoch and the narrower no-offline-impact copy', async () => {
		const onChanged = vi.fn();
		h.get.mockResolvedValue(detail({ inheritanceBroken: true, epoch: '12' }));
		h.previewInheritance.mockResolvedValue({ nodeId: '12', spaceId: '7', epoch: '12', requestedBreak: false, currentBreak: true, changed: true, affectedNodeCount: 3, affectedPrincipalCount: 1, currentManagerSourceCount: 1, mayRemoveOfflineContent: false });
		render(NodeAccessDrawer, { node, onClose: vi.fn(), onChanged });
		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Resume inheriting' })).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Resume inheriting' }));
		const dialog = await screen.findByRole('dialog', { name: 'Resume inheriting' });
		await fireEvent.input(within(dialog).getByLabelText(/type Roadmap\.docx to confirm/i), { target: { value: 'Roadmap.docx' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Resume inheriting' }));
		await vi.waitFor(() => expect(h.setInheritance).toHaveBeenCalledWith(12, false, '12'));
		expect(onChanged).toHaveBeenCalledOnce();
		expect(screen.getByText('Current parent access now applies.')).toBeTruthy();
	});

	it.each(['open', 'pending'])('retires the %s inheritance preview when a concurrent grant reloads access', async state => {
		const grant = Promise.withResolvers<void>();
		const impact = Promise.withResolvers<void>();
		h.grant.mockReturnValueOnce(grant.promise);
		h.get.mockResolvedValueOnce(detail()).mockResolvedValueOnce(detail({ epoch: '9' }));
		h.previewInheritance.mockReturnValueOnce(impact.promise.then(() => ({
			nodeId: '12', spaceId: '7', epoch: '8', requestedBreak: true, currentBreak: false,
			changed: true, affectedNodeCount: 5, affectedPrincipalCount: 2, mayRemoveOfflineContent: true,
		})));
		await selectBob();
		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'Grant access' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Stop inheriting' }));
		expect(h.previewInheritance).toHaveBeenCalledOnce();
		if (state === 'open') {
			impact.resolve();
			await screen.findByRole('dialog', { name: 'Stop inheriting' });
		}
		grant.resolve();
		await vi.waitFor(() => expect(h.get).toHaveBeenCalledTimes(2));
		if (state === 'pending') impact.resolve();
		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Stop inheriting' })).toBeEnabled());
		expect(screen.queryByRole('dialog', { name: 'Stop inheriting' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
		expect(h.setInheritance).not.toHaveBeenCalled();
	});

	it('refreshes access and re-previews inheritance impact after an epoch conflict', async () => {
		h.setInheritance.mockRejectedValueOnce(new DriveError({ status: 409, code: 'BZ254', detail: 'epoch conflict' }));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Stop inheriting' }));
		const dialog = await screen.findByRole('dialog', { name: 'Stop inheriting' });
		await fireEvent.input(within(dialog).getByLabelText(/type Roadmap\.docx to confirm/i), { target: { value: 'Roadmap.docx' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Stop inheriting' }));
		await vi.waitFor(() => expect(within(dialog).getByRole('alert').textContent).toContain('Permissions changed while you were editing'));
		expect(h.get).toHaveBeenCalledTimes(2);
		expect(h.previewInheritance).toHaveBeenCalledTimes(2);
	});

	it('drops inheritance confirmation when a conflict refresh disables writes', async () => {
		h.get.mockResolvedValueOnce(detail()).mockResolvedValueOnce(detail({ writesEnabled: false, epoch: '9' }));
		h.setInheritance.mockRejectedValueOnce(new DriveError({ status: 409, code: 'BZ254', detail: 'epoch conflict' }));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Stop inheriting' }));
		const dialog = await screen.findByRole('dialog', { name: 'Stop inheriting' });
		await fireEvent.input(within(dialog).getByLabelText(/type Roadmap\.docx to confirm/i), { target: { value: node.name } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Stop inheriting' }));
		await vi.waitFor(() => expect(dialog).not.toBeInTheDocument());
		expect(h.previewInheritance).toHaveBeenCalledOnce();
		expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
	});

	it.each(['unmount', 'user change'])('does not submit a pending access preview after %s', async change => {
		const pending = Promise.withResolvers<{ requestable: boolean }>();
		h.previewRequest.mockReturnValueOnce(pending.promise);
		const view = render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Request access' }));
		await fireEvent.input(screen.getByLabelText('Business reason'), { target: { value: 'Quarterly review' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
		expect(h.previewRequest).toHaveBeenCalledOnce();
		if (change === 'unmount') await view.unmount();
		else user.set({ email: 'other@example.test', userId: 2, isAdmin: false, hasMailbox: true });
		pending.resolve({ requestable: true });
		await pending.promise;
		expect(h.createRequest).not.toHaveBeenCalled();
	});

	it('retires the request form and its pending preview when an access refresh disables requests', async () => {
		const pending = Promise.withResolvers<{ requestable: boolean }>();
		h.previewRequest.mockReturnValueOnce(pending.promise);
		h.get.mockResolvedValueOnce(detail()).mockResolvedValueOnce(detail({ governanceEnabled: false, epoch: '9' }));
		await selectBob();
		await fireEvent.click(screen.getByRole('button', { name: 'Review grant' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Request access' }));
		await fireEvent.input(screen.getByLabelText('Business reason'), { target: { value: 'Quarterly review' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
		expect(h.previewRequest).toHaveBeenCalledOnce();

		await fireEvent.click(screen.getByRole('button', { name: 'Grant access' }));
		await vi.waitFor(() => expect(h.get).toHaveBeenCalledTimes(2));
		await screen.findByRole('button', { name: 'Add people' });
		pending.resolve({ requestable: true });
		await pending.promise;
		expect(h.createRequest).not.toHaveBeenCalled();
		expect(screen.queryByRole('button', { name: 'Request access' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Submit request' })).toBeNull();
		expect(screen.queryByLabelText('Business reason')).toBeNull();
	});

	it('locks the submitted reason through preview and restores it after a failed request', async () => {
		const preview = Promise.withResolvers<{ requestable: boolean }>();
		const write = Promise.withResolvers<never>();
		h.previewRequest.mockReturnValueOnce(preview.promise);
		h.createRequest.mockReturnValueOnce(write.promise);
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		const toggle = await screen.findByRole('button', { name: 'Request access' });
		await fireEvent.click(toggle);
		const reason = screen.getByLabelText('Business reason');
		await fireEvent.input(reason, { target: { value: 'Quarterly review' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
		expect(reason).toBeDisabled();
		expect(toggle).toBeDisabled();
		preview.resolve({ requestable: true });
		await vi.waitFor(() => expect(h.createRequest).toHaveBeenCalledOnce());
		expect(reason).toBeDisabled();
		write.reject(new Error('offline'));
		await screen.findByRole('alert');
		expect(reason).toBeEnabled();
		expect(reason).toHaveValue('Quarterly review');
		expect(toggle).toBeEnabled();
	});

	it('previews and submits a bounded self download request', async () => {
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Request access' }));
		await fireEvent.input(screen.getByLabelText('Business reason'), { target: { value: 'Need this for quarterly review' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
		const expected = {
			subjectKind: 'user', subjectId: '1', capabilities: ['download'],
			propagation: 'self', durationMinutes: 60, reason: 'Need this for quarterly review',
		};
		await vi.waitFor(() => expect(h.previewRequest).toHaveBeenCalledWith(12, expect.objectContaining(expected)));
		expect(h.createRequest).toHaveBeenCalledWith(12, expect.objectContaining({
			...expected,
			idempotencyKey: '00000000-0000-4000-8000-000000000001',
		}));
		expect(screen.getByText('Access request submitted.')).toBeTruthy();
	});

	it('does not create a request when the authoritative preview says it is not requestable', async () => {
		h.previewRequest.mockResolvedValueOnce({ requestable: false });
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Request access' }));
		await fireEvent.input(screen.getByLabelText('Business reason'), { target: { value: 'Need this for quarterly review' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Submit request' }));
		await vi.waitFor(() => expect(h.previewRequest).toHaveBeenCalledOnce());
		expect(h.createRequest).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toBeTruthy();
	});

	it('derives the self-permission subtitle only from capabilities/sources, never from grants[0] presets (D7)', async () => {
		h.get.mockResolvedValue(detail({
			capabilities: ['read_metadata'],
			sources: [{ capability: 'read_metadata', sourceKind: 'space_role', sourceId: '7', anchorNodeId: null }],
			grants: [
				{ grantId: '31', anchorNodeId: '12', anchorName: 'Roadmap.docx', subjectKind: 'user', subjectId: '22', subjectLabel: 'Alice', preset: 'editor', capabilities: ['modify_content'], propagation: 'self', source: 'direct', relation: 'direct', usedCount: 0, createdAt: '2026-08-03T10:00:00Z' },
				{ grantId: '32', anchorNodeId: '11', anchorName: 'Plans', subjectKind: 'group', subjectId: '4', subjectLabel: 'Finance', preset: 'viewer', capabilities: ['preview'], propagation: 'subtree', source: 'group', relation: 'inherited', usedCount: 0, createdAt: '2026-08-02T10:00:00Z' },
			],
		}));
		const { container } = render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		const subtitle = container.querySelector('.nad__heading span')?.textContent ?? '';
		expect(subtitle).toContain('Your access: Read properties (Space role)');
		expect(subtitle).not.toContain('Editor');
		expect(subtitle).not.toContain('Viewer');
		// Inherited row shows real source label + anchorName (no fake ChevronRight).
		expect(screen.getByText(/Group grant · Plans · Viewer/)).toBeTruthy();
	});

	it('falls back to neutral effectiveSummary placeholder when capabilities are absent', async () => {
		h.get.mockResolvedValue(detail({ capabilities: [] }));
		const { container } = render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		const subtitle = container.querySelector('.nad__heading span')?.textContent ?? '';
		expect(subtitle).toBe('Effective access');
		expect(subtitle).not.toContain('Your access');
	});

	it('includes both person and object in revoke confirmation and restores focus on Add people toggle', async () => {
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		const addBtn = screen.getByRole('button', { name: 'Add people' });
		expect(addBtn.getAttribute('aria-expanded')).toBe('false');
		expect(addBtn.getAttribute('aria-controls')).toBe('drive-access-add-panel');
		await fireEvent.click(addBtn);
		expect(addBtn.getAttribute('aria-expanded')).toBe('true');
		const input = screen.getByLabelText('Person or group');
		await vi.waitFor(() => expect(document.activeElement).toBe(input));
		await fireEvent.keyDown(input, { key: 'Escape' });
		await vi.waitFor(() => expect(addBtn.getAttribute('aria-expanded')).toBe('false'));
		await vi.waitFor(() => expect(document.activeElement).toBe(addBtn));

		await fireEvent.click(screen.getByRole('button', { name: 'Remove access' }));
		const dialog = screen.getByRole('dialog', { name: 'Remove access' });
		expect(dialog.textContent).toContain('Alice');
		expect(dialog.textContent).toContain('Roadmap.docx');
	});

	it('shows search hint, empty state, and retryable error while using searchACLSubjects(nodeId, q)', async () => {
		h.search.mockResolvedValueOnce([]).mockRejectedValueOnce(new Error('down')).mockResolvedValueOnce([{ kind: 'user', id: '23', label: 'Bob', secondary: 'bob@example.test' }]);
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Add people' }));
		expect(screen.getByText('Type at least 2 characters to search.')).toBeTruthy();

		const input = screen.getByLabelText('Person or group');
		await fireEvent.input(input, { target: { value: 'zz' } });
		await vi.waitFor(() => expect(screen.getByText('No matching people or groups found.')).toBeTruthy());
		expect(h.search).toHaveBeenCalledWith(12, 'zz');

		await fireEvent.input(input, { target: { value: 'Bo' } });
		await vi.waitFor(() => expect(screen.getByText('Could not search for people. Try again.')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await vi.waitFor(() => expect(screen.getByRole('button', { name: /Bob/ })).toBeTruthy());
	});

	it('shows request summary and trimmed <8 character validation reason', async () => {
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Request access' }));
		expect(screen.getByText(/Roadmap\.docx.*60 minutes/)).toBeTruthy();
		await fireEvent.input(screen.getByLabelText('Business reason'), { target: { value: '   abc   ' } });
		expect(screen.getByText('Enter at least 8 characters after trimming leading and trailing spaces.')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Submit request' })).toBeDisabled();
		await fireEvent.input(screen.getByLabelText('Business reason'), { target: { value: '  abcdef😀  ' } });
		expect(screen.getByRole('button', { name: 'Submit request' })).toBeDisabled();
	});

	it.each([
		{ nodeId: '13' }, { epoch: '12' }, { currentBreak: true }, { changed: false },
		{ mayRemoveOfflineContent: undefined }, { mayRemoveOfflineContent: null },
		{ affectedNodeCount: -1 }, { affectedPrincipalCount: 1.5 }, { affectedNodeCount: Number.MAX_SAFE_INTEGER + 1 }
	])('rejects a stale or invalid inheritance preview %o', async (override) => {
		h.previewInheritance.mockResolvedValueOnce({
			nodeId: '12', spaceId: '7', requestedBreak: true, epoch: '8', currentBreak: false,
			changed: true, affectedNodeCount: 5, affectedPrincipalCount: 2, mayRemoveOfflineContent: true, ...override
		});
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Stop inheriting' }));
		await screen.findByRole('alert');
		expect(screen.queryByRole('dialog', { name: 'Stop inheriting' })).toBeNull();
		expect(h.setInheritance).not.toHaveBeenCalled();
	});

	it('surfaces initial inheritance preview failure inline with retry and clears stale preview', async () => {
		h.previewInheritance.mockRejectedValueOnce(new DriveError({ status: 503, code: '', detail: 'down' }));
		render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Alice')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Stop inheriting' }));
		await vi.waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
		expect(screen.queryByRole('dialog', { name: 'Stop inheriting' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await vi.waitFor(() => expect(screen.getByRole('dialog', { name: 'Stop inheriting' })).toBeTruthy());
	});

	it('resets state on node switch and drops late getNodeAccess responses (T24-X)', async () => {
		const node1 = Promise.withResolvers<DriveNodeAccess>();
		const node2 = Promise.withResolvers<DriveNodeAccess>();
		h.get.mockReturnValueOnce(node1.promise).mockReturnValueOnce(node2.promise);
		const view = render(NodeAccessDrawer, { node, onClose: vi.fn() });
		await vi.waitFor(() => expect(h.get).toHaveBeenCalledWith(12));
		await view.rerender({ node: { ...node, id: 99, name: 'Budget.xlsx' }, onClose: vi.fn() });
		await vi.waitFor(() => expect(h.get).toHaveBeenCalledWith(99));
		node2.resolve(detail({
			nodeId: '99',
			nodeName: 'Budget.xlsx',
			grants: [{ grantId: '91', anchorNodeId: '99', anchorName: 'Budget.xlsx', subjectKind: 'user', subjectId: '50', subjectLabel: 'CurrentUser99', preset: 'viewer', capabilities: ['preview'], propagation: 'self', source: 'direct', relation: 'direct', usedCount: 0, createdAt: '2026-08-03T10:00:00Z' }],
		}));
		await vi.waitFor(() => expect(screen.getByText('CurrentUser99')).toBeTruthy());
		node1.resolve(detail({
			nodeId: '12',
			nodeName: 'Roadmap.docx',
			grants: [{ grantId: '31', anchorNodeId: '12', anchorName: 'Roadmap.docx', subjectKind: 'user', subjectId: '22', subjectLabel: 'StaleUser12', preset: 'editor', capabilities: ['modify_content'], propagation: 'self', source: 'direct', relation: 'direct', usedCount: 0, createdAt: '2026-08-03T10:00:00Z' }],
		}));
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.getByText('CurrentUser99')).toBeTruthy();
		expect(screen.queryByText('StaleUser12')).toBeNull();
	});
});

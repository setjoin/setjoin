import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import * as api from '$lib/drive/api';
import { user } from '$lib/stores/auth';
import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
import DriveApp from './DriveApp.svelte';
import NodeAccessDrawer from './NodeAccessDrawer.svelte';

vi.mock('$lib/jmap/websocket', () => ({ subscribeEvent: () => () => {} }));

const file: api.DriveNode = {
	id: 12, parentId: null, kind: 'file', name: 'Proposal.txt', branchCount: 0,
	lock: null, capabilities: ['read_metadata', 'manage_acl'],
};

afterEach(() => {
	user.set(null);
	vi.restoreAllMocks();
});

it('removes rows and write controls on space revocation even if a folder page arrives late', async () => {
	vi.spyOn(api, 'listSpaces').mockResolvedValue([{
		id: 7, name: 'Plans', isPersonal: false, classification: 'regular', role: 'manager',
		usedBytes: 0, quotaBytes: null, changeSeq: 2,
		rootCapabilities: ['traverse', 'list_children', 'read_metadata', 'create_child'],
	}]);
	vi.spyOn(api, 'listWatches').mockResolvedValue([]);
	vi.spyOn(api, 'tree').mockResolvedValue([file, { ...file, id: 42, kind: 'folder', name: 'Private folder' }]);
	vi.spyOn(api, 'changesPage').mockResolvedValue({
		changed: [{ seq: 3 }], newState: 3, hasMore: false, bytes: 80,
	});
	const late = Promise.withResolvers<Awaited<ReturnType<typeof api.treePage>>>();
	const page = vi.spyOn(api, 'treePage').mockReturnValue(late.promise);
	render(DriveApp);
	await screen.findByText(file.name);
	await screen.findByRole('treeitem', { name: /Private folder/ });
	const actions = ['Upload', 'New folder'];
	for (const name of actions) expect(screen.getByRole('button', { name })).toBeInTheDocument();

	const coordinator = getWebmailSyncCoordinator('member');
	coordinator.handleWakeup({ scopeKind: 'space', scopeId: '7', seq: 3 });
	await vi.waitFor(() => expect(page).toHaveBeenCalledOnce());
	function expectRevoked() {
		expect(screen.queryByText('Private folder')).toBeNull();
		expect(screen.queryByText(file.name)).toBeNull();
		for (const name of actions) expect(screen.queryByRole('button', { name })).toBeNull();
	}
	try {
		await coordinator.handleScopeRevoked({ scopeKind: 'space', scopeId: '7' });
		expect(page.mock.calls[0][5].aborted).toBe(true);
		expectRevoked();
	} finally {
		late.resolve({ nodes: [file], head: 3, hasMore: false, bytes: 100 });
		await coordinator.flush();
	}
	expectRevoked();
});

it('refreshes a rejected revoke and uses the new epoch only on explicit confirmation', async () => {
	user.set({ email: 'manager@example.test', userId: 1, isAdmin: false, hasMailbox: true });
	const access: api.DriveNodeAccess = {
		nodeId: '12', spaceId: '7', nodeName: file.name, nodeKind: 'file', aclMode: 'acl', epoch: '8',
		capabilities: ['read_metadata', 'manage_acl'], traverseOnly: false, canManage: true,
		writesEnabled: true, governanceEnabled: true, inheritanceBroken: false,
		presets: ['viewer'], sources: [],
		grants: [{
			grantId: '31', anchorNodeId: '12', anchorName: file.name, subjectKind: 'user',
			subjectId: '22', subjectLabel: 'Alice', preset: 'viewer', capabilities: ['preview'],
			propagation: 'self', source: 'direct', relation: 'direct', usedCount: 0,
			createdAt: '2026-08-03T10:00:00Z',
		}],
	};
	const read = vi.spyOn(api, 'getNodeAccess')
		.mockResolvedValueOnce(access)
		.mockResolvedValueOnce({ ...access, epoch: '9' })
		.mockResolvedValueOnce({ ...access, epoch: '10', grants: [] });
	const revoke = vi.spyOn(api, 'revokeNodeGrant')
		.mockRejectedValueOnce(new api.DriveError({ status: 409, code: 'BZ254', detail: 'Epoch conflict' }))
		.mockResolvedValueOnce({ grantId: '31', epoch: '10', state: 'revoked' });
	const onChanged = vi.fn();
	render(NodeAccessDrawer, { node: file, onClose: vi.fn(), onChanged });
	await fireEvent.click(await screen.findByRole('button', { name: 'Remove access' }));
	const dialog = within(screen.getByRole('dialog', { name: 'Remove access' }));
	await fireEvent.input(dialog.getByLabelText(/type Alice to confirm/i), { target: { value: 'Alice' } });
	const confirm = () => fireEvent.click(dialog.getByRole('button', { name: 'Remove access' }));
	await confirm();
	expect(await dialog.findByRole('alert')).toHaveTextContent('Permissions changed while you were editing');
	expect(read.mock.calls).toEqual([[12], [12]]);
	expect(revoke).toHaveBeenCalledOnce();
	expect(revoke).toHaveBeenCalledWith('31', '8', expect.any(String));
	expect(onChanged).not.toHaveBeenCalled();

	await confirm();
	await screen.findByText('No custom permissions. Space access applies.');
	expect(revoke).toHaveBeenCalledTimes(2);
	expect(revoke).toHaveBeenLastCalledWith('31', '9', expect.any(String));
	expect(read.mock.calls).toEqual([[12], [12], [12]]);
	expect(onChanged).toHaveBeenCalledOnce();
});

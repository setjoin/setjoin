import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { expect, it, vi } from 'vitest';
import { mirrorBridge } from '$lib/drive/mirrorBridge.svelte';
import type { DriveMirrorStatus } from '$lib/native/types';
import SelectiveSyncSheet from './SelectiveSyncSheet.svelte';

const native = vi.hoisted(() => ({ status: vi.fn(), resync: vi.fn(), setPaused: vi.fn(), configure: vi.fn() }));
const tree = vi.hoisted(() => vi.fn());

vi.mock('$lib/native', async () => {
	const { DRIVE_MIRROR_VERSION } = await import('$lib/native/types');
	return {
		hasCapability: (name: string) => name === 'driveMirror',
		getNative: () => ({ driveMirror: { version: DRIVE_MIRROR_VERSION, ...native } }),
	};
});
vi.mock('$lib/http', () => ({
	typedFetch: async () => ({ token: 'fresh', expiresAt: '2099-01-01T00:00:00Z' }),
}));
vi.mock('$lib/drive/api', () => ({
	listSpaces: async () => [{ id: 1, name: 'Team files', classification: 'regular', aclMode: 'acl' }],
	tree,
}));

function paused(state: 'idle' | 'auth-expired'): DriveMirrorStatus {
	return {
		paused: true, running: false, issues: [], selectionRevision: 1, selectionCount: 1,
		perSpace: [{
			spaceId: 1, name: 'Team files', state, pendingUploads: 0, lastSyncMs: 1,
			issues: 0, aclMode: 'acl', unmanagedAclRiskAccepted: true, excludes: [],
		}],
	};
}

it('can re-check a paused mirror after handoff while its last reported state is still expired', async () => {
	const handoff = Promise.withResolvers<void>();
	const resumed = Promise.withResolvers<void>();
	const renew = vi.spyOn(mirrorBridge, 'mintAndSendToken').mockReturnValue(handoff.promise);
	// A paused service keeps reporting expiry until the next explicit pass.
	native.resync.mockResolvedValueOnce(undefined).mockReturnValueOnce(resumed.promise);
	native.status.mockResolvedValueOnce(paused('idle')).mockResolvedValueOnce(paused('auth-expired'))
		.mockResolvedValueOnce(paused('idle'));
	tree.mockResolvedValueOnce([{ name: 'Design', kind: 'folder' }])
		.mockResolvedValueOnce([{ name: 'New folder', kind: 'folder' }]);
	try {
		render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Re-check all files' }));
		await waitFor(() => expect(renew).toHaveBeenCalledOnce());
		expect(tree).toHaveBeenCalledOnce();
		handoff.resolve();
		await handoff.promise;
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(mirrorBridge.status.perSpace[0].state).toBe('auth-expired');
		expect(native.resync.mock.calls).toEqual([[1]]);
		await fireEvent.click(retry);
		await fireEvent.click(retry);
		expect(native.resync.mock.calls).toEqual([[1], [1]]);
		expect(tree).toHaveBeenCalledOnce();
		resumed.resolve();
		expect(await screen.findByRole('checkbox', { name: 'New folder' })).toBeChecked();
		expect(screen.queryByRole('checkbox', { name: 'Design' })).toBeNull();
		expect(native.resync.mock.calls).toEqual([[1], [1]]);
		expect(tree.mock.calls).toEqual([[1, { parent: null }], [1, { parent: null }]]);
		expect(native.setPaused).not.toHaveBeenCalled();
		expect(native.configure).not.toHaveBeenCalled();
		expect(screen.getByRole('button', { name: 'Resume sync' })).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
	} finally {
		handoff.resolve();
		resumed.resolve();
		renew.mockRestore();
	}
});

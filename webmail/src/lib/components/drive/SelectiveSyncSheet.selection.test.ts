import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { beforeEach, expect, it, vi } from 'vitest';
import { mirrorBridge } from '$lib/drive/mirrorBridge.svelte';
import { rotateLoginActivity } from '$lib/offline/mailLogin';
import SelectiveSyncSheet from './SelectiveSyncSheet.svelte';

const native = vi.hoisted(() => ({ status: vi.fn(), configure: vi.fn(), refreshToken: vi.fn(), resync: vi.fn() }));
const listSpaces = vi.hoisted(() => vi.fn());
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
	listSpaces,
	tree,
}));

function snapshot(excludes = ['Design', 'Hidden/drafts'], selectionRevision = 4) {
	const row = { state: 'idle', pendingUploads: 0, lastSyncMs: 1, issues: 0, aclMode: 'acl', unmanagedAclRiskAccepted: true };
	return {
		paused: false, running: true, issues: [], selectionRevision, selectionCount: 2,
		perSpace: [
			{ ...row, spaceId: 1, name: 'Team', excludes },
			{ ...row, spaceId: 2, name: 'Archive', excludes: [] },
		],
	};
}

function openSheet() {
	return render(SelectiveSyncSheet, { open: true, onClose: vi.fn() });
}

beforeEach(() => {
	vi.resetAllMocks();
	listSpaces.mockResolvedValue([
		{ id: 1, name: 'Team', classification: 'regular', aclMode: 'acl' },
		{ id: 2, name: 'Archive', classification: 'regular', aclMode: 'acl' },
	]);
	tree.mockImplementation(async (id: number) => [{ name: id === 1 ? 'Design' : 'Invoices', kind: 'folder' }]);
	native.status.mockResolvedValue(snapshot());
});

it('restores native exclusions on a new Drive mount and preserves hidden prefixes on unrelated edits', async () => {
	await mirrorBridge.refresh();
	const first = openSheet();
	await screen.findByRole('checkbox', { name: 'Design' });
	await first.unmount();

	const next = openSheet();
	const invoices = await screen.findByRole('checkbox', { name: 'Invoices' });
	await fireEvent.click(invoices);
	await waitFor(() => expect(native.configure).toHaveBeenCalledWith({
		serverOrigin: window.location.origin, expectedRevision: 4,
		spaces: [
			{ spaceId: 1, excludes: ['Design', 'Hidden/drafts'], acceptUnmanagedAclRisk: true },
			{ spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: true },
		],
	}));
	const design = screen.getByRole('checkbox', { name: 'Design' });
	await waitFor(() => expect(design).toBeEnabled());
	expect(design).not.toBeChecked();
	await fireEvent.click(design);
	expect(native.configure).toHaveBeenLastCalledWith({
		serverOrigin: window.location.origin, expectedRevision: 5,
		spaces: [
			{ spaceId: 1, excludes: ['Hidden/drafts'], acceptUnmanagedAclRisk: true },
			{ spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: true },
		],
	});
	await next.unmount();
	const confirmed = snapshot(['Hidden/drafts'], 6);
	confirmed.perSpace[1].excludes = ['Invoices'];
	native.status.mockResolvedValue(confirmed);
	openSheet();
	expect(await screen.findByRole('checkbox', { name: 'Design' })).toBeChecked();
	expect(screen.getByRole('checkbox', { name: 'Invoices' })).not.toBeChecked();
});

it.each(['accepted', 'rejected'])('waits across unmount for a pending removal that is %s', async outcome => {
	const save = Promise.withResolvers<void>();
	native.status.mockResolvedValue(snapshot(['Design']));
	native.configure.mockReturnValueOnce(save.promise);
	const previous = openSheet();
	await fireEvent.click(await screen.findByRole('checkbox', { name: 'Design' }));
	await waitFor(() => expect(native.configure).toHaveBeenCalledOnce());
	await previous.unmount();
	openSheet();
	expect(screen.queryByRole('checkbox')).toBeNull();
	if (outcome === 'accepted') {
		native.status.mockResolvedValue(snapshot([], 5));
		save.resolve();
	} else {
		save.reject(new Error('Rejected'));
	}
	await fireEvent.click(await screen.findByRole('checkbox', { name: 'Invoices' }));
	expect(native.configure).toHaveBeenLastCalledWith({
		serverOrigin: window.location.origin, expectedRevision: outcome === 'accepted' ? 5 : 4,
		spaces: [
			{ spaceId: 1, excludes: outcome === 'accepted' ? [] : ['Design'], acceptUnmanagedAclRisk: true },
			{ spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: true },
		],
	});
});

it.each(['offline', 'missing', 'duplicate', 'unknown', 'truncated', 'malformed', 'legacy'])(
	'blocks replacement on %s settings and retries with a fresh native read', async fault => {
		const bad = snapshot();
		if (fault === 'offline') native.status.mockRejectedValueOnce(new Error('Unavailable'));
		else {
			if (fault === 'missing') Reflect.deleteProperty(bad.perSpace[0], 'excludes');
			if (fault === 'duplicate') bad.perSpace[1].spaceId = 1;
			if (fault === 'unknown') bad.perSpace[0].spaceId = 3;
			if (fault === 'malformed') bad.perSpace[0].excludes = ['Design', ''];
			if (fault === 'truncated') bad.perSpace.pop();
			if (fault === 'legacy') Reflect.deleteProperty(bad, 'selectionRevision');
			native.status.mockResolvedValueOnce(bad);
		}
		openSheet();
		await screen.findByRole('alert');
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(native.configure).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('checkbox', { name: 'Design' })).not.toBeChecked();
		expect(native.configure).not.toHaveBeenCalled();
	},
);

it('retries the list without starting transfers on paused spaces until a member chooses one', async () => {
	listSpaces.mockRejectedValueOnce(new Error('Offline'));
	const expired = { ...snapshot(), paused: true, running: false };
	for (const row of expired.perSpace) row.state = 'auth-expired';
	native.status.mockResolvedValueOnce(expired);
	openSheet();
	await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
	expect(await screen.findByRole('checkbox', { name: 'Design' })).not.toBeChecked();
	expect(native.resync).not.toHaveBeenCalled();
	const archive = within(screen.getByRole('group', { name: 'Archive' }));
	await fireEvent.click(archive.getByRole('button', { name: 'Retry' }));
	expect(native.resync).toHaveBeenCalledExactlyOnceWith(2);
	expect(native.configure).not.toHaveBeenCalled();
});

it('offers only regular ACL spaces for a first inclusion', async () => {
	listSpaces.mockResolvedValue([
		{ id: 1, name: 'Team', classification: 'regular', aclMode: 'acl' },
		{ id: 2, name: 'Secure', classification: 'secure', aclMode: 'acl' },
		{ id: 3, name: 'GxP', classification: 'gxp', aclMode: 'acl' },
		{ id: 4, name: 'Unknown' },
		{ id: 5, name: 'Legacy', classification: 'regular', aclMode: 'legacy' },
	]);
	native.status.mockResolvedValue({ ...snapshot([], 0), selectionCount: 0, perSpace: [] });
	openSheet();
	const team = await screen.findByRole('checkbox', { name: 'Team' });
	expect(screen.getAllByRole('checkbox')).toEqual([team]);
	await fireEvent.click(team);
	expect(tree).toHaveBeenCalledExactlyOnceWith(1, { parent: null });
	expect(native.configure).toHaveBeenCalledExactlyOnceWith({
		serverOrigin: window.location.origin, expectedRevision: 0,
		spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: false }],
	});
});

it.each(['secure', 'gxp', 'absent', 'blocked'])('edits a regular sibling without submitting a %s selection', async kind => {
	const response = snapshot();
	const unavailable = response.perSpace[0];
	Reflect.deleteProperty(unavailable, 'excludes');
	Object.assign(unavailable, { selectionUnavailable: true, state: 'policy-blocked', unmanagedAclRiskAccepted: false });
	native.status.mockResolvedValue(response);
	listSpaces.mockResolvedValue([
		{ id: 2, name: 'Archive', classification: 'regular', aclMode: 'acl' },
		...(kind === 'absent' ? [] : [
			{ id: 1, name: 'Team', classification: kind === 'blocked' ? 'regular' : kind, aclMode: 'acl' },
		]),
	]);
	openSheet();
	const invoices = await screen.findByRole('checkbox', { name: 'Invoices' });
	expect(screen.queryByRole('checkbox', { name: 'Team' })).toBeNull();
	expect(tree).toHaveBeenCalledExactlyOnceWith(2, { parent: null });
	await fireEvent.click(invoices);
	expect(native.configure).toHaveBeenCalledExactlyOnceWith({
		serverOrigin: window.location.origin, expectedRevision: 4,
		spaces: [{ spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: true }],
	});
});

it.each(['inconsistent', 'unmarked', 'missing consent', 'changed membership'])(
	'blocks a replacement when a protected selection is %s', async fault => {
		const response = snapshot();
		const row = response.perSpace[0];
		if (fault === 'changed membership') {
			listSpaces.mockResolvedValue([
				{ id: 1, name: 'Team', classification: 'secure', aclMode: 'acl' },
				{ id: 2, name: 'Archive', classification: 'regular', aclMode: 'acl' },
			]);
		} else {
			Object.assign(row, { selectionUnavailable: true, state: 'policy-blocked', unmanagedAclRiskAccepted: false });
			if (fault !== 'inconsistent') Reflect.deleteProperty(row, 'excludes');
			if (fault === 'unmarked') Reflect.deleteProperty(row, 'selectionUnavailable');
			if (fault === 'missing consent') Reflect.deleteProperty(row, 'unmanagedAclRiskAccepted');
		}
		native.status.mockResolvedValue(response);
		openSheet();
		await screen.findByRole('alert');
		expect(tree).not.toHaveBeenCalled();
		expect(native.configure).not.toHaveBeenCalled();
	},
);

it('allows a genuinely empty first selection', async () => {
	native.status.mockResolvedValue({ ...snapshot([], 0), selectionCount: 0, perSpace: [] });
	openSheet();
	await fireEvent.click(await screen.findByRole('checkbox', { name: 'Team' }));
	expect(native.configure).toHaveBeenCalledExactlyOnceWith({
		serverOrigin: window.location.origin, expectedRevision: 0,
		spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: false }],
	});
});

it('ignores a late status poll after saving another selection', async () => {
	const old = Promise.withResolvers<ReturnType<typeof snapshot>>();
	native.status.mockReturnValueOnce(old.promise);
	const poll = mirrorBridge.refresh();
	openSheet();
	const design = await screen.findByRole('checkbox', { name: 'Design' });
	native.status.mockResolvedValue(snapshot(['Hidden/drafts'], 5));
	await fireEvent.click(design);
	await waitFor(() => expect(design).toBeEnabled());
	old.resolve(snapshot());
	await poll;
	expect(mirrorBridge.status.selectionRevision).toBe(5);
	expect(design).toBeChecked();
});

it('discards a prior login read when the new owner uses the same space ID', async () => {
	const old = Promise.withResolvers<ReturnType<typeof snapshot>>();
	native.status.mockReturnValueOnce(old.promise);
	openSheet();
	await waitFor(() => expect(native.status).toHaveBeenCalledOnce());
	native.status.mockResolvedValue(snapshot([], 0));
	rotateLoginActivity()(1);
	const team = within(await screen.findByRole('group', { name: 'Team' }));
	old.resolve(snapshot());
	await old.promise;
	await fireEvent.click(team.getByRole('checkbox', { name: 'Design' }));
	expect(native.configure).toHaveBeenCalledExactlyOnceWith({
		serverOrigin: window.location.origin, expectedRevision: 0,
		spaces: [
			{ spaceId: 1, excludes: ['Design'], acceptUnmanagedAclRisk: true },
			{ spaceId: 2, excludes: [], acceptUnmanagedAclRisk: true },
		],
	});
});

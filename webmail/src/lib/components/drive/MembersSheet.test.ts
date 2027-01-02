import { describe, it, expect, vi, beforeEach } from 'vitest';
import { tick } from 'svelte';
import { render, screen, fireEvent, within } from '@testing-library/svelte/svelte5';
import MembersSheet from './MembersSheet.svelte';
import type { DriveMember } from '$lib/drive/api';
import type { DirectoryMember } from '$lib/stores/directory';

const listMembers = vi.fn();
const grantMember = vi.fn();
const revokeMember = vi.fn();
const directorySearch = vi.fn();
const setDirectoryAccountId = vi.fn();

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		listMembers: (...a: unknown[]) => listMembers(...a),
		grantMember: (...a: unknown[]) => grantMember(...a),
		revokeMember: (...a: unknown[]) => revokeMember(...a),
	};
});

vi.mock('$lib/stores/directory', () => ({
	directorySearch: (...a: unknown[]) => directorySearch(...a),
	setDirectoryAccountId: (...a: unknown[]) => setDirectoryAccountId(...a),
}));

function member(overrides: Partial<DriveMember> = {}): DriveMember {
	return { userId: 7, role: 'editor', email: 'bob@example.com', displayName: 'Bob', grantedAt: '2026-07-01T00:00:00Z', ...overrides };
}

function candidate(overrides: Partial<DirectoryMember> = {}): DirectoryMember {
	return {
		id: '9',
		email: 'alice@example.com',
		displayName: 'Alice',
		firstName: 'Alice',
		lastName: null,
		phone: null,
		jobTitle: null,
		department: null,
		isManager: false,
		avatar: null,
		...overrides,
	};
}

describe('MembersSheet (Task 15: self-fetch)', () => {
	beforeEach(() => {
		listMembers.mockReset();
		grantMember.mockReset();
		revokeMember.mockReset();
		directorySearch.mockReset();
		setDirectoryAccountId.mockReset();
	});

	it('self-fetches the member list on open, keyed on spaceId', async () => {
		listMembers.mockResolvedValue([member()]);
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		await vi.waitFor(() => expect(listMembers).toHaveBeenCalledWith(3));
		await vi.waitFor(() => expect(screen.getByText('Bob')).toBeTruthy());
	});

	it('searches by directory identity, grants the selected member, and reloads', async () => {
		listMembers.mockResolvedValueOnce([]).mockResolvedValueOnce([member()]);
		grantMember.mockResolvedValue({ status: 'granted' });
		directorySearch.mockResolvedValue([candidate()]);
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		await vi.waitFor(() => expect(listMembers).toHaveBeenCalledWith(3));
		const input = screen.getByPlaceholderText('Search by name or email');
		await fireEvent.input(input, { target: { value: 'alice@' } });
		await vi.waitFor(() => expect(directorySearch).toHaveBeenCalledWith('alice@', 8));
		expect(setDirectoryAccountId).toHaveBeenCalledWith('-1');
		await fireEvent.click(await screen.findByRole('button', { name: /Alice/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Add member' }));
		await vi.waitFor(() => expect(grantMember).toHaveBeenCalledWith(3, 9, 'viewer'));
		await vi.waitFor(() => expect(listMembers).toHaveBeenCalledTimes(2));
		// A grant can be revoked before the refresh. Only the returned roster counts.
		expect(await screen.findByText('Bob')).toBeVisible();
		expect(screen.queryByText('Alice')).toBeNull();
	});

	it('filters current members from directory results', async () => {
		listMembers.mockResolvedValue([member()]);
		directorySearch.mockResolvedValue([
			candidate({ id: '7', email: 'bob@example.com', displayName: 'Bob' }),
			candidate({ id: '9', email: 'carol@example.com', displayName: 'Carol' }),
		]);
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Bob')).toBeTruthy());
		await fireEvent.input(screen.getByPlaceholderText('Search by name or email'), { target: { value: 'example' } });
		const results = await screen.findByRole('list', { name: 'Search results' });
		expect(within(results).queryByText('Bob')).toBeNull();
		expect(within(results).getByText('Carol')).toBeTruthy();
	});

	it('does not search until the query has at least two characters', async () => {
		listMembers.mockResolvedValue([]);
		directorySearch.mockResolvedValue([]);
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		const input = screen.getByPlaceholderText('Search by name or email');
		await fireEvent.input(input, { target: { value: 'a' } });
		await fireEvent.input(input, { target: { value: ' \u{20000} ' } });
		expect(directorySearch).not.toHaveBeenCalled();
		await fireEvent.input(input, { target: { value: ' \u{20000}a ' } });
		expect(directorySearch.mock.calls).toEqual([['\u{20000}a', 8]]);
	});

	it('only offers decimal directory IDs after the current roster excludes existing members', async () => {
		const roster = Promise.withResolvers<DriveMember[]>();
		listMembers.mockReturnValue(roster.promise);
		directorySearch.mockResolvedValue([
			candidate({ id: '7', displayName: 'Existing' }),
			candidate({ id: '1e2', displayName: 'Exponent' }),
			candidate({ id: '0xA', displayName: 'Hex' }),
			candidate(),
		]);
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		await fireEvent.input(screen.getByPlaceholderText('Search by name or email'), { target: { value: 'example' } });
		await tick();
		expect(screen.queryByRole('list', { name: 'Search results' })).toBeNull();
		roster.resolve([member()]);
		const results = within(await screen.findByRole('list', { name: 'Search results' }));
		expect(results.getAllByRole('button')).toHaveLength(1);
		expect(results.getByRole('button', { name: /Alice/ })).toBeTruthy();
	});

	it('cannot revoke a stale roster entry in another space, even after a failed reload', async () => {
		const old = Promise.withResolvers<DriveMember[]>();
		listMembers.mockReturnValueOnce(old.promise).mockResolvedValueOnce([member({ displayName: 'Current' })])
			.mockRejectedValueOnce(new Error('offline'));
		const props = { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() };
		const { rerender } = render(MembersSheet, props);
		await rerender({ ...props, spaceId: 4 });
		await screen.findByText('Current');
		old.resolve([member()]);
		await tick();
		expect(screen.queryByText('Bob')).toBeNull();
		expect(screen.getByText('Current')).toBeTruthy();
		await rerender({ ...props, spaceId: 5 });
		await screen.findByRole('alert');
		expect(screen.queryByText('Current')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Remove member' })).toBeNull();
	});

	it('does not clear another space’s selection or refresh its roster after a late grant', async () => {
		const grant = Promise.withResolvers<void>();
		listMembers.mockResolvedValue([]);
		grantMember.mockReturnValue(grant.promise);
		directorySearch.mockResolvedValueOnce([candidate()]).mockResolvedValueOnce([candidate({ id: '10', displayName: 'Carol' })]);
		const props = { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() };
		const { rerender } = render(MembersSheet, props);
		await fireEvent.input(screen.getByPlaceholderText('Search by name or email'), { target: { value: 'alice' } });
		await fireEvent.click(await screen.findByRole('button', { name: /Alice/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Add member' }));
		expect(grantMember).toHaveBeenCalledWith(3, 9, 'viewer');
		await rerender({ ...props, spaceId: 4 });
		await fireEvent.input(screen.getByPlaceholderText('Search by name or email'), { target: { value: 'carol' } });
		await fireEvent.click(await screen.findByRole('button', { name: /Carol/ }));
		grant.resolve();
		await tick();
		expect(screen.getByText('Carol')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Add member' })).toBeEnabled();
		expect(listMembers).toHaveBeenCalledTimes(2);
	});

	it('ignores a stale search response after a newer query resolves', async () => {
		listMembers.mockResolvedValue([]);
		let resolveOld!: (value: DirectoryMember[]) => void;
		let resolveNew!: (value: DirectoryMember[]) => void;
		directorySearch
			.mockImplementationOnce(() => new Promise<DirectoryMember[]>((resolve) => { resolveOld = resolve; }))
			.mockImplementationOnce(() => new Promise<DirectoryMember[]>((resolve) => { resolveNew = resolve; }));
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		const input = screen.getByPlaceholderText('Search by name or email');
		await fireEvent.input(input, { target: { value: 'al' } });
		await fireEvent.input(input, { target: { value: 'ali' } });
		resolveNew([candidate({ displayName: 'Newest Alice' })]);
		await vi.waitFor(() => expect(screen.getByText('Newest Alice')).toBeTruthy());
		resolveOld([candidate({ id: '10', email: 'old@example.com', displayName: 'Old Alice' })]);
		await Promise.resolve();
		expect(screen.queryByText('Old Alice')).toBeNull();
		expect(screen.getByText('Newest Alice')).toBeTruthy();
	});

	it('shows a localized error when directory search fails', async () => {
		listMembers.mockResolvedValue([]);
		directorySearch.mockRejectedValue(new Error('offline'));
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		await fireEvent.input(screen.getByPlaceholderText('Search by name or email'), { target: { value: 'alice' } });
		await vi.waitFor(() => expect(screen.getByRole('alert').textContent).toContain('Could not search the directory'));
	});

	it('clears the pending person and role when the sheet closes and reopens', async () => {
		listMembers.mockResolvedValue([]);
		directorySearch.mockResolvedValue([candidate()]);
		const onClose = vi.fn();
		const props = { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose };
		const { rerender } = render(MembersSheet, props);
		await fireEvent.input(screen.getByPlaceholderText('Search by name or email'), { target: { value: 'alice' } });
		await fireEvent.click(await screen.findByRole('button', { name: /Alice/ }));
		await fireEvent.change(screen.getByLabelText('Role'), { target: { value: 'editor' } });
		expect((screen.getByLabelText('Role') as HTMLSelectElement).value).toBe('editor');

		await fireEvent.click(screen.getByLabelText('Close'));
		expect(onClose).toHaveBeenCalledTimes(1);
		await rerender({ ...props, open: false });
		await rerender({ ...props, open: true });

		await vi.waitFor(() => expect(listMembers).toHaveBeenCalledTimes(2));
		expect((screen.getByPlaceholderText('Search by name or email') as HTMLInputElement).value).toBe('');
		expect((screen.getByLabelText('Role') as HTMLSelectElement).value).toBe('viewer');
		expect(screen.queryByText('alice@example.com')).toBeNull();
		expect((screen.getByRole('button', { name: 'Add member' }) as HTMLButtonElement).disabled).toBe(true);
	});

	it('clears the pending grant context when spaceId changes while open', async () => {
		listMembers.mockResolvedValue([]);
		directorySearch.mockResolvedValue([candidate()]);
		const props = { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() };
		const { rerender } = render(MembersSheet, props);
		await fireEvent.input(screen.getByPlaceholderText('Search by name or email'), { target: { value: 'alice' } });
		await fireEvent.click(await screen.findByRole('button', { name: /Alice/ }));
		await fireEvent.change(screen.getByLabelText('Role'), { target: { value: 'manager' } });

		await rerender({ ...props, spaceId: 4 });

		await vi.waitFor(() => expect(listMembers).toHaveBeenCalledWith(4));
		expect((screen.getByPlaceholderText('Search by name or email') as HTMLInputElement).value).toBe('');
		expect((screen.getByLabelText('Role') as HTMLSelectElement).value).toBe('viewer');
		expect(screen.queryByText('alice@example.com')).toBeNull();
		expect((screen.getByRole('button', { name: 'Add member' }) as HTMLButtonElement).disabled).toBe(true);
	});

	it.each([0, 1.5, Number.MAX_SAFE_INTEGER + 1, 7])('rejects an invalid or duplicate roster identity %s before enabling changes', async userId => {
		listMembers.mockResolvedValue([member(), member({ userId, email: 'me@example.com', displayName: 'Me' })]);
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		await screen.findByRole('alert');
		expect(screen.queryByRole('button', { name: 'Remove member' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Leave space' })).toBeNull();
		expect(screen.getByRole('button', { name: 'Add member' })).toBeDisabled();
	});

	it('revokes a member', async () => {
		listMembers.mockResolvedValue([member()]);
		revokeMember.mockResolvedValue(undefined);
		render(MembersSheet, { open: true, spaceId: 3, isManager: true, selfEmail: 'me@example.com', onClose: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('Bob')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Remove member' }));
		await vi.waitFor(() => expect(revokeMember).toHaveBeenCalledWith(3, 7));
	});

	it('keeps a rejected leave open for retry and submits only once while pending', async () => {
		const leave = Promise.withResolvers<void>();
		listMembers.mockResolvedValue([member({ email: 'me@example.com' })]);
		revokeMember.mockReturnValueOnce(leave.promise).mockResolvedValueOnce(undefined);
		const onClose = vi.fn();
		const onLeft = vi.fn();
		render(MembersSheet, { open: true, spaceId: 3, isManager: false, selfEmail: 'me@example.com', onClose, onLeft });
		const button = await screen.findByRole('button', { name: 'Leave space' });
		await fireEvent.click(button);
		await fireEvent.click(button);
		expect(revokeMember).toHaveBeenCalledTimes(1);
		leave.reject(new Error('offline'));
		await screen.findByRole('alert');
		expect(onClose).not.toHaveBeenCalled();
		expect(onLeft).not.toHaveBeenCalled();
		await fireEvent.click(button);
		await vi.waitFor(() => expect(onLeft).toHaveBeenCalledOnce());
		expect(onClose).toHaveBeenCalledOnce();
		expect(listMembers).toHaveBeenCalledOnce();
	});

	it('leaving calls onClose and onLeft after revoking self', async () => {
		const leave = Promise.withResolvers<void>();
		listMembers.mockResolvedValue([member({ userId: 1, email: 'me@example.com', role: 'editor' })]);
		revokeMember.mockReturnValueOnce(leave.promise);
		const onClose = vi.fn();
		const onLeft = vi.fn();
		render(MembersSheet, { open: true, spaceId: 3, isManager: false, selfEmail: 'me@example.com', onClose, onLeft });
		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Leave space' })).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Leave space' }));
		await vi.waitFor(() => expect(revokeMember).toHaveBeenCalledWith(3, 1));
		await fireEvent.click(screen.getByLabelText('Close'));
		expect(onClose).not.toHaveBeenCalled();
		leave.resolve();
		await vi.waitFor(() => expect(onClose).toHaveBeenCalled());
		expect(onLeft).toHaveBeenCalled();
	});
});

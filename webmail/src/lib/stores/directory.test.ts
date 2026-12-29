import { beforeEach, describe, expect, it, vi } from 'vitest';
import { endMailLogin } from '$lib/offline/personalSession';

const { getAccountId, jmapCall } = vi.hoisted(() => ({
	getAccountId: vi.fn(),
	jmapCall: vi.fn(),
}));

vi.mock('$lib/jmap/client', () => ({ getAccountId, jmapCall }));

import { directoryMembers, directorySearch, directoryTree, setDirectoryAccountId } from './directory';

describe('directory account resolution', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		setDirectoryAccountId('-1');
		getAccountId.mockResolvedValue('42');
		jmapCall.mockResolvedValue({
			methodResponses: [['ContactCard/directorySearch', { accountId: '42', list: [] }, 's']],
		});
	});

	it('resolves the current-account sentinel to the primary JMAP account', async () => {
		await directorySearch('bob', 8);

		expect(getAccountId).toHaveBeenCalledOnce();
		expect(jmapCall).toHaveBeenCalledWith([
			['ContactCard/directorySearch', { accountId: '42', query: 'bob', limit: 8 }, 's'],
		], undefined, expect.any(AbortSignal));
	});

	it('preserves an explicitly selected address-book account', async () => {
		setDirectoryAccountId('73');
		jmapCall.mockResolvedValueOnce({
			methodResponses: [['ContactCard/directorySearch', { accountId: '73', list: [] }, 's']],
		});
		await directorySearch('alice', 5);

		expect(getAccountId).not.toHaveBeenCalled();
		expect(jmapCall).toHaveBeenCalledWith([
			['ContactCard/directorySearch', { accountId: '73', query: 'alice', limit: 5 }, 's'],
		], undefined, expect.any(AbortSignal));
	});

	it('accepts the tree sentinel or the selected account but rejects another account (#2129)', async () => {
		setDirectoryAccountId('73');
		const list = [{ id: '1', name: 'Support', parentId: null, path: 'Support', depth: 0, memberCount: 2, hasManagers: false }];
		const reply = (accountId: string) => ({
			methodResponses: [['ContactCard/directoryTree', { accountId, list }, 't']],
		});
		jmapCall.mockResolvedValueOnce(reply('-1')).mockResolvedValueOnce(reply('73')).mockResolvedValueOnce(reply('42'));
		await expect(directoryTree()).resolves.toEqual(list);
		await expect(directoryTree()).resolves.toEqual(list);
		await expect(directoryTree()).rejects.toThrow('Failed to load directory');
	});

	it.each(['-1', '42', undefined])('rejects mismatched member and search account %s', async (accountId) => {
		setDirectoryAccountId('73');
		const body = { accountId, departmentId: '1', offset: 0, total: 0, list: [] };
		jmapCall.mockResolvedValueOnce({ methodResponses: [['ContactCard/directoryMembers', body, 'm']] })
			.mockResolvedValueOnce({ methodResponses: [['ContactCard/directorySearch', body, 's']] });
		await expect(directoryMembers(1)).rejects.toThrow('Failed to load members');
		await expect(directorySearch('bob')).rejects.toThrow('Search failed');
	});

	it('binds member pages to the requested department and offset', async () => {
		const body = { accountId: '42', departmentId: '1', offset: 0, total: 0, list: [] };
		jmapCall.mockResolvedValue({ methodResponses: [['ContactCard/directoryMembers', body, 'm']] });
		await expect(directoryMembers(1)).resolves.toEqual(body);
		await expect(directoryMembers(2)).rejects.toThrow('Failed to load members');
		await expect(directoryMembers(1, 50)).rejects.toThrow('Failed to load members');
		const page = { ...body, offset: 50, total: 50, list: [{ id: '1' }] };
		jmapCall.mockResolvedValueOnce({ methodResponses: [['ContactCard/directoryMembers', page, 'm']] });
		await expect(directoryMembers(1, 50)).rejects.toThrow('Failed to load members');
	});

	it.each([null, 1, 'row'])('rejects a malformed directory row %j as a failed read', async (row) => {
		jmapCall.mockResolvedValueOnce({
			methodResponses: [['ContactCard/directoryTree', { accountId: '-1', list: [row] }, 't']],
		});
		await expect(directoryTree()).rejects.toThrow('Failed to load directory');
	});

	it('rejects a mismatched call ID and malformed or ambiguous success replies', async () => {
		const body = { accountId: '42', list: [] };
		const reply = ['ContactCard/directorySearch', body, 's'];
		for (const methodResponses of [
			[['ContactCard/directorySearch', body, 't']], [reply, reply],
			[['ContactCard/directorySearch', null, 's']], [['ContactCard/directorySearch', 1, 's']],
			[['ContactCard/directorySearch', { ...body, type: 'forbidden' }, 's']],
		]) {
			jmapCall.mockResolvedValueOnce({ methodResponses });
			await expect(directorySearch('bob')).rejects.toThrow('Search failed');
		}
	});

	it('retires the selected account and its delayed member response across logins', async () => {
		setDirectoryAccountId('73');
		const late = Promise.withResolvers<unknown>();
		jmapCall.mockReturnValueOnce(late.promise);
		const members = directoryMembers(1);
		await vi.waitFor(() => expect(jmapCall).toHaveBeenCalledOnce());
		endMailLogin();
		expect(jmapCall.mock.calls[0][2].aborted).toBe(true);
		late.resolve({ methodResponses: [['ContactCard/directoryMembers', { list: [] }, 'm']] });
		await expect(members).rejects.toMatchObject({ name: 'AbortError' });
		await directorySearch('bob');
		expect(jmapCall.mock.calls[1][0][0][1].accountId).toBe('42');
	});

	it('stops before sending a tree request when the account changes during discovery', async () => {
		const tree = directoryTree();
		setDirectoryAccountId('73');
		await expect(tree).rejects.toMatchObject({ name: 'AbortError' });
		expect(jmapCall).not.toHaveBeenCalled();
	});

	it('fails before JMAP when no primary account is available', async () => {
		getAccountId.mockResolvedValue(null);

		await expect(directorySearch('bob')).rejects.toThrow('No primary JMAP account');
		expect(jmapCall).not.toHaveBeenCalled();
	});
});

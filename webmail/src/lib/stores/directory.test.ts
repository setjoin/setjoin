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
			methodResponses: [['ContactCard/directorySearch', { list: [] }, 's']],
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
		await directorySearch('alice', 5);

		expect(getAccountId).not.toHaveBeenCalled();
		expect(jmapCall).toHaveBeenCalledWith([
			['ContactCard/directorySearch', { accountId: '73', query: 'alice', limit: 5 }, 's'],
		], undefined, expect.any(AbortSignal));
	});

	it.each([
		{ method: 'directoryTree', id: 't', read: directoryTree },
		{ method: 'directoryMembers', id: 'm', read: () => directoryMembers(1) },
		{ method: 'directorySearch', id: 's', read: () => directorySearch('alice') },
	])('rejects mismatched or ambiguous $method replies', async ({ method, id, read }) => {
		setDirectoryAccountId('73');
		const name = `ContactCard/${method}`;
		const body = { accountId: '73', list: [] };
		for (const methodResponses of [
			[[name, { ...body, accountId: '42' }, id]],
			[[name, body, 'other']],
			[[name, body, id], [name, body, id]],
			[[name, { ...body, list: null }, id]],
			[[name, { ...body, type: 'forbidden' }, id]],
		]) {
			jmapCall.mockResolvedValueOnce({ methodResponses });
			await expect(read()).rejects.toThrow();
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

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';
import { endMailLogin, rotateMailCredentials } from '$lib/offline/personalSession';

vi.mock('$lib/jmap/client', () => ({
  contactGroupQuery: vi.fn().mockResolvedValue({ ids: ['1'] }),
  contactGroupGet: vi
    .fn()
    .mockResolvedValue([{ id: '1', name: 'Team', memberCount: 2, members: [] }]),
  contactGroupExpand: vi.fn().mockResolvedValue([{ name: 'A', email: 'a@x.test' }]),
  contactGroupSet: vi.fn().mockResolvedValue({ created: { k1: { id: '9' } } })
}));

import {
  contactGroups,
  loadGroups,
  createGroup,
  renameGroup,
  deleteGroup,
  setMembers,
  expandGroup,
  resetGroups
} from './contactGroups';
import * as client from '$lib/jmap/client';

describe('contactGroups store', () => {
  beforeEach(() => {
    resetGroups();
    vi.clearAllMocks();
  });

  it('loadGroups populates the store (query → get)', async () => {
    await loadGroups();
    expect(client.contactGroupQuery).toHaveBeenCalled();
    expect(client.contactGroupGet).toHaveBeenCalledWith(['1']);
    expect(get(contactGroups)).toHaveLength(1);
    expect(get(contactGroups)[0].name).toBe('Team');
  });

  it('loadGroups with no ids clears the store without a get call', async () => {
    (client.contactGroupQuery as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ ids: [] });
    await loadGroups();
    expect(client.contactGroupGet).not.toHaveBeenCalled();
    expect(get(contactGroups)).toHaveLength(0);
  });

  it('retires groups and outstanding lookups even when only another app has loaded this store', async () => {
    await loadGroups();
    rotateMailCredentials();
    expect(get(contactGroups)[0].name).toBe('Team');
    const details = Promise.withResolvers<Awaited<ReturnType<typeof client.contactGroupGet>>>();
    vi.mocked(client.contactGroupGet).mockReturnValueOnce(details.promise);
    const pending = loadGroups();
    await vi.waitFor(() => expect(client.contactGroupGet).toHaveBeenCalledTimes(2));
    endMailLogin();
    const afterLogout = get(contactGroups);
    contactGroups.set([{ id: '1', name: 'Second owner', memberCount: 1 }]);
    details.resolve([{ id: '1', name: 'First owner', memberCount: 2 }]);
    await pending;
    expect(afterLogout).toEqual([]);
    expect(get(contactGroups)).toEqual([{ id: '1', name: 'Second owner', memberCount: 1 }]);
  });

  it.each(['create', 'rename', 'members', 'delete'])('does not refresh groups for another login after late %s', async (kind) => {
    const receipt = Promise.withResolvers<Awaited<ReturnType<typeof client.contactGroupSet>>>();
    vi.mocked(client.contactGroupSet).mockReturnValueOnce(receipt.promise);
    const pending = kind === 'create' ? createGroup('First owner') :
      kind === 'rename' ? renameGroup('1', 'First owner') :
      kind === 'members' ? setMembers('1', [{ email: 'member@example.test' }], []) : deleteGroup('1');
    endMailLogin();
    contactGroups.set([{ id: '1', name: 'Second owner', memberCount: 1 }]);
    receipt.resolve(kind === 'create' ? { created: { k1: { id: '7' } } } : kind === 'delete' ? { destroyed: ['1'] } : {});
    await pending;
    expect(client.contactGroupQuery).not.toHaveBeenCalled();
    expect(get(contactGroups)).toEqual([{ id: '1', name: 'Second owner', memberCount: 1 }]);
  });

  it('createGroup returns the new id and reloads', async () => {
    const id = await createGroup('New');
    expect(id).toBe('9');
    expect(client.contactGroupSet).toHaveBeenCalledWith({ k1: { name: 'New' } }, null, null);
  });

  it('renameGroup sends an update patch', async () => {
    await renameGroup('1', 'Renamed');
    expect(client.contactGroupSet).toHaveBeenCalledWith(null, { '1': { name: 'Renamed' } }, null);
  });

  it('deleteGroup sends a destroy', async () => {
    vi.mocked(client.contactGroupSet).mockResolvedValueOnce({ destroyed: ['1'] });
    vi.mocked(client.contactGroupQuery).mockResolvedValueOnce({ ids: [] });
    await deleteGroup('1');
    expect(client.contactGroupSet).toHaveBeenCalledWith(null, null, ['1']);
    expect(get(contactGroups)).toEqual([]);
  });

  it('does not accept missing, mismatched or rejected group deletion receipts', async () => {
    for (const reply of [
      {}, { destroyed: [2] }, { destroyed: ['1'], notDestroyed: { '1': { type: 'notFound' } } }
    ]) {
      vi.mocked(client.contactGroupSet).mockResolvedValueOnce(reply as never);
      await expect(deleteGroup('1')).rejects.toThrow();
    }
    expect(client.contactGroupQuery).not.toHaveBeenCalled();
  });

  it('retires the confirmed group even if reloading groups fails, without replaying deletion', async () => {
    await loadGroups();
    vi.mocked(client.contactGroupSet).mockResolvedValueOnce({ destroyed: [1] } as never);
    vi.mocked(client.contactGroupQuery).mockRejectedValueOnce(new Error('offline'));
    await expect(deleteGroup('1')).resolves.toEqual({ refreshFailed: true });
    expect(get(contactGroups)).toEqual([]);
    expect(client.contactGroupSet).toHaveBeenCalledTimes(1);
  });

  it('does not refresh another session after a late group receipt', async () => {
    const receipt = Promise.withResolvers<{ destroyed: string[] }>();
    vi.mocked(client.contactGroupSet).mockReturnValueOnce(receipt.promise);
    const deleting = deleteGroup('1');
    resetGroups();
    receipt.resolve({ destroyed: ['1'] });
    await deleting;
    expect(client.contactGroupQuery).not.toHaveBeenCalled();
  });

  it('setMembers sends a members patch', async () => {
    await setMembers('1', [{ email: 'b@x.test' }], []);
    expect(client.contactGroupSet).toHaveBeenCalledWith(null, null, null, {
      groupId: '1',
      add: [{ email: 'b@x.test' }],
      remove: []
    });
  });

  it('expandGroup returns recipients', async () => {
    const out = await expandGroup('1');
    expect(out[0].email).toBe('a@x.test');
  });

  it('loadGroups drops stale out-of-order responses and resetGroups invalidates pending reads', async () => {
    let releaseQueryA!: (res: { ids: string[] }) => void;
    let releaseQueryB!: (res: { ids: string[] }) => void;
    vi.mocked(client.contactGroupQuery)
      .mockImplementationOnce(() => new Promise((res) => { releaseQueryA = res; }))
      .mockImplementationOnce(() => new Promise((res) => { releaseQueryB = res; }));
    vi.mocked(client.contactGroupGet).mockImplementation(async (ids: string[] = []) =>
      ids.map((id) => ({ id, name: `Group-${id}`, memberCount: 0, members: [] }))
    );

    const loadA = loadGroups();
    const loadB = loadGroups();
    releaseQueryB({ ids: ['fresh'] });
    await loadB;
    expect(get(contactGroups).map((g) => g.id)).toEqual(['fresh']);

    releaseQueryA({ ids: ['stale'] });
    await loadA;
    expect(get(contactGroups).map((g) => g.id)).toEqual(['fresh']);

    let releaseQueryC!: (res: { ids: string[] }) => void;
    vi.mocked(client.contactGroupQuery).mockImplementationOnce(
      () => new Promise((res) => { releaseQueryC = res; })
    );
    const loadC = loadGroups();
    resetGroups();
    releaseQueryC({ ids: ['after-reset'] });
    await loadC;
    expect(get(contactGroups)).toEqual([]);
  });
});

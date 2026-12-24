import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  adminOfflinePolicyCreate,
  adminOfflinePolicyDelete,
  adminOfflinePolicyUpdate,
  adminUserList,
  type AdminUser,
  type OfflinePolicyInput
} from '$lib/admin/client';
import { httpRequest } from '$lib/http';

vi.mock('$lib/http', async (importOriginal) => {
  const actual = await importOriginal<typeof import('$lib/http')>();
  return { ...actual, httpRequest: vi.fn() };
});

const requestMock = vi.mocked(httpRequest);

const policyInput: OfflinePolicyInput = {
  name: 'Example offline policy',
  scope_type: 'global',
  scope_id: null,
  enabled: true,
  max_offline_days: 7,
  require_approval: false,
  background_sync_allowed: true,
  automatic_network_max: 'unmetered',
  attachment_prefetch_max: 'never',
  wipe_on_logout: 'admin_default',
  priority: 10
};

const listedUser: AdminUser = {
  id: 41,
  email: 'user@example.test',
  displayName: 'Example User',
  enabled: true,
  isLocalAdmin: false,
  departmentId: null,
  createdAt: '2026-01-01T00:00:00Z',
  mailboxId: 82,
  manageable: true,
  isSelf: false
};

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function bodylessResponse(status: number): Response {
  return new Response(null, { status });
}

describe('offline policy mutation transport', () => {
  beforeEach(() => {
    requestMock.mockReset();
  });

  it('returns only the id from the exact 201 create receipt and forwards stillCurrent', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(201, { id: 41 }));
    const stillCurrent = () => true;

    await expect(adminOfflinePolicyCreate(policyInput, stillCurrent)).resolves.toEqual({ id: 41 });

    expect(requestMock).toHaveBeenCalledTimes(1);
    expect(requestMock).toHaveBeenCalledWith(
      '/api/admin/offline/policies',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify(policyInput),
        stillCurrent
      })
    );
  });

  it('rejects create receipts with the wrong status or a malformed id', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(200, { id: 41 }));
    await expect(adminOfflinePolicyCreate(policyInput)).rejects.toThrow();

    requestMock.mockResolvedValueOnce(jsonResponse(201, { id: '41' }));
    await expect(adminOfflinePolicyCreate(policyInput)).rejects.toThrow();

    requestMock.mockResolvedValueOnce(jsonResponse(201, {}));
    await expect(adminOfflinePolicyCreate(policyInput)).rejects.toThrow();

    expect(requestMock).toHaveBeenCalledTimes(3);
  });

  it.each([0, -1, 1.25, Number.MAX_SAFE_INTEGER + 1])('rejects invalid receipt id %s', async (id) => {
    requestMock.mockResolvedValueOnce(jsonResponse(201, { id }));
    await expect(adminOfflinePolicyCreate(policyInput)).rejects.toThrow();
    requestMock.mockResolvedValueOnce(jsonResponse(200, { id }));
    await expect(adminOfflinePolicyUpdate(41, policyInput)).rejects.toThrow();
    expect(requestMock).toHaveBeenCalledTimes(2);
  });

  it.each([0, -1, 1.25, Number.MAX_SAFE_INTEGER + 1, Number.NaN, Number.POSITIVE_INFINITY])(
    'does not dispatch a policy mutation for invalid target %s',
    async (id) => {
      await expect(adminOfflinePolicyUpdate(id, policyInput)).rejects.toThrow();
      await expect(adminOfflinePolicyDelete(id)).rejects.toThrow();
      expect(requestMock).not.toHaveBeenCalled();
    },
  );

  it('returns only the id from the exact 200 update receipt and forwards stillCurrent', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(200, { id: 41 }));
    const stillCurrent = () => true;

    await expect(adminOfflinePolicyUpdate(41, policyInput, stillCurrent)).resolves.toEqual({ id: 41 });

    expect(requestMock).toHaveBeenCalledTimes(1);
    expect(requestMock).toHaveBeenCalledWith(
      '/api/admin/offline/policies/41',
      expect.objectContaining({
        method: 'PUT',
        body: JSON.stringify(policyInput),
        stillCurrent
      })
    );
  });

  it('rejects update receipts with the wrong status or a mismatched id', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(201, { id: 41 }));
    await expect(adminOfflinePolicyUpdate(41, policyInput)).rejects.toThrow();

    requestMock.mockResolvedValueOnce(jsonResponse(200, { id: 42 }));
    await expect(adminOfflinePolicyUpdate(41, policyInput)).rejects.toThrow();

    expect(requestMock).toHaveBeenCalledTimes(2);
  });

  it('resolves void only for the exact 200 deleted receipt and forwards stillCurrent', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(200, { status: 'deleted' }));
    const stillCurrent = () => true;

    await expect(adminOfflinePolicyDelete(41, stillCurrent)).resolves.toBeUndefined();

    expect(requestMock).toHaveBeenCalledTimes(1);
    expect(requestMock).toHaveBeenCalledWith(
      '/api/admin/offline/policies/41',
      expect.objectContaining({
        method: 'DELETE',
        stillCurrent
      })
    );
  });

  it('rejects delete receipts with the wrong status or deleted marker', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(201, { status: 'deleted' }));
    await expect(adminOfflinePolicyDelete(41)).rejects.toThrow();

    requestMock.mockResolvedValueOnce(jsonResponse(200, { status: 'kept' }));
    await expect(adminOfflinePolicyDelete(41)).rejects.toThrow();

    expect(requestMock).toHaveBeenCalledTimes(2);
  });

  it('rejects array and absent payloads for every policy mutation', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(201, []));
    await expect(adminOfflinePolicyCreate(policyInput)).rejects.toThrow();
    requestMock.mockResolvedValueOnce(bodylessResponse(201));
    await expect(adminOfflinePolicyCreate(policyInput)).rejects.toThrow();

    requestMock.mockResolvedValueOnce(jsonResponse(200, []));
    await expect(adminOfflinePolicyUpdate(41, policyInput)).rejects.toThrow();
    requestMock.mockResolvedValueOnce(jsonResponse(200, null));
    await expect(adminOfflinePolicyUpdate(41, policyInput)).rejects.toThrow();

    requestMock.mockResolvedValueOnce(jsonResponse(200, []));
    await expect(adminOfflinePolicyDelete(41)).rejects.toThrow();
    requestMock.mockResolvedValueOnce(bodylessResponse(200));
    await expect(adminOfflinePolicyDelete(41)).rejects.toThrow();

    expect(requestMock).toHaveBeenCalledTimes(6);
  });
});

describe('admin user list transport', () => {
  beforeEach(() => {
    requestMock.mockReset();
  });

  it('normalizes a null legacy payload and forwards the query and abort signal', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(200, null));
    const controller = new AbortController();

    await expect(adminUserList('needle', 20, 0, controller.signal)).resolves.toEqual([]);

    expect(requestMock).toHaveBeenCalledTimes(1);
    expect(requestMock).toHaveBeenCalledWith(
      '/api/admin/users?q=needle&limit=20&offset=0',
      expect.objectContaining({ signal: controller.signal })
    );
  });

  it('returns typed rows from an array payload unchanged', async () => {
    requestMock.mockResolvedValueOnce(jsonResponse(200, [listedUser]));

    await expect(adminUserList('needle', 20, 0)).resolves.toEqual([listedUser]);

    expect(requestMock).toHaveBeenCalledTimes(1);
    expect(requestMock.mock.calls[0][0]).toBe('/api/admin/users?q=needle&limit=20&offset=0');
  });
});

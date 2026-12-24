import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  adminMAMGetDeviceEvents, adminMAMListDevices, adminMAMLockDevice,
  adminMAMSetPerDevicePolicy, adminMAMUnlockDevice, type MAMDeviceEvent,
} from './client';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status, headers: { 'Content-Type': 'application/json' },
  });
}
function stubJsonFetch() {
  const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) =>
    jsonResponse({}),
  );
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

describe('MAM admin client receipts', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('returns device list wire fields including null dates', async () => {
    const device = {
      id: 17, user_id: 9, platform: 'ios', device_name: 'Synthetic 915 device',
      os_version: '18.0', app_version: '1.2.3', compliance_status: 'compliant',
      last_checkin_at: null, wipe_requested: false, created_at: null,
    };
    const fetchMock = stubJsonFetch();
    fetchMock.mockResolvedValue(jsonResponse({ devices: [device], total: 1 }));

    const result = await adminMAMListDevices();

    expect(result).toEqual({ devices: [device], total: 1 });
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe('/api/admin/mam/devices');
    expect(call?.[1]?.method ?? 'GET').toBe('GET');
  });

  it('returns event history without inventing id or details', async () => {
    const event: MAMDeviceEvent = {
      device_id: 716, event_type: 'lock', severity: 'warning',
      occurred_at: '2026-02-03T04:05:06Z',
    };
    const fetchMock = stubJsonFetch();
    fetchMock.mockResolvedValue(jsonResponse({ events: [event], total: 1 }));

    const result = await adminMAMGetDeviceEvents(41);

    expect(result).toEqual({ events: [event], total: 1 });
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe('/api/admin/mam/devices/41/events?limit=50');
    expect(call?.[1]?.method ?? 'GET').toBe('GET');
  });

  it('returns string registry ids and statuses for device receipts', async () => {
    const fetchMock = stubJsonFetch();
    fetchMock
      .mockResolvedValueOnce(jsonResponse({ device_id: '41', status: 'locked' }))
      .mockResolvedValueOnce(jsonResponse({ device_id: '41', status: 'unlocked' }))
      .mockResolvedValueOnce(jsonResponse({ device_id: '41', status: 'ok' }));

    await expect(adminMAMLockDevice(41)).resolves.toEqual({ device_id: '41', status: 'locked' });
    await expect(adminMAMUnlockDevice(41)).resolves.toEqual({ device_id: '41', status: 'unlocked' });
    await expect(adminMAMSetPerDevicePolicy(41, { camera: 'disabled' })).resolves.toEqual({
      device_id: '41', status: 'ok',
    });
    expect(fetchMock.mock.calls[2]?.[1]?.body).toBe(JSON.stringify({ policies: { camera: 'disabled' } }));
    expect(fetchMock.mock.calls).toEqual([
      ['/api/admin/mam/devices/41/lock', expect.objectContaining({ method: 'POST' })],
      ['/api/admin/mam/devices/41/unlock', expect.objectContaining({ method: 'POST' })],
      ['/api/admin/mam/devices/41/policy', expect.objectContaining({ method: 'PUT' })],
    ]);
  });

  it('rejects a device action when the admin request has an HTTP error', async () => {
    const fetchMock = stubJsonFetch();
    fetchMock.mockResolvedValue(jsonResponse({ error: 'device not found' }, 404));

    await expect(adminMAMUnlockDevice(41)).rejects.toThrow();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/admin/mam/devices/41/unlock', expect.objectContaining({ method: 'POST' }),
    );
  });
});

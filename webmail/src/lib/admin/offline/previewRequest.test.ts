import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadOfflinePreview } from './previewRequest';

import { get } from 'svelte/store';
import { touRemediation } from '$lib/stores/touRemediation';
import { riskRemediation } from '$lib/stores/riskRemediation';

function jsonResponse(status: number, body: unknown, contentType = 'application/json'): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': contentType } });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => { resolve = r; });
  return { promise, resolve };
}

async function expectSuppressed(request: Promise<unknown>): Promise<void> {
  const outcome = await request.then(
    (value) => ({ value }),
    (error: unknown) => ({ error }),
  );
  if ('value' in outcome) expect(outcome.value).toBeNull();
  else expect(outcome.error).toMatchObject({ name: 'AbortError' });
}

const target = { targetUserId: '71', deviceId: '92' };
const signal = new AbortController().signal;
const fetchMock = vi.fn(async (_url: string, _init?: RequestInit): Promise<Response> => jsonResponse(200, {}));

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockImplementation(async () => jsonResponse(200, {}));
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  touRemediation.set({ pending: false });
  riskRemediation.set({ pending: false });
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('loadOfflinePreview transport', () => {
  it('posts the exact target and returns the current JSON body', async () => {
    const payload = { mailboxId: '81', deviceId: '92', projection: {} };
    fetchMock.mockResolvedValueOnce(jsonResponse(200, payload));
    const current = vi.fn(() => true);
    const deny = vi.fn();
    await expect(loadOfflinePreview(target, signal, current, deny)).resolves.toEqual(payload);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/admin/offline/policy-preview');
    expect(init?.method).toBe('POST');
    expect(new Headers(init?.headers).get('content-type')).toBe('application/json');
    expect(init?.cache).toBe('no-store');
    expect(init?.credentials).toBe('include');
    expect(JSON.parse(String(init?.body))).toEqual({ targetUserId: '71', deviceId: '92' });
    expect(current).toHaveBeenCalled();
    expect(deny).not.toHaveBeenCalled();
  });

  it('maps 400 to invalidTarget without denying', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(400, { code: 'BZ099' }, 'application/problem+json'));
    const deny = vi.fn();
    await expect(loadOfflinePreview(target, signal, () => true, deny)).rejects.toEqual({ invalidTarget: true });
    expect(deny).not.toHaveBeenCalled();
  });

  it('maps a scoped problem 403 to forbidden without denying', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(403, {
      type: 'https://setjoin.com/problems/reducer/bz002', title: 'Forbidden', status: 403,
      detail: 'access denied', code: 'BZ002', instance: '/admin/offline/policy-preview',
      retryable: false, remediation: 'Complete the required authorization, approval, or recovery step before retrying.',
    }, 'application/problem+json'));
    const deny = vi.fn();
    await expect(loadOfflinePreview(target, signal, () => true, deny)).rejects.toEqual({ forbidden: true });
    expect(deny).not.toHaveBeenCalled();
  });

  it('denies and throws a safe error on a current 401', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { detail: 'raw-body-marker' }));
    const deny = vi.fn();
    const error = await loadOfflinePreview(target, signal, () => true, deny).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toEqual({ forbidden: true });
    expect(String(error)).not.toContain('raw-body-marker');
    expect(deny).toHaveBeenCalledTimes(1);
  });

  it('denies and throws a safe error on a generic 403', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(403, { detail: 'raw-body-marker' }));
    const deny = vi.fn();
    const error = await loadOfflinePreview(target, signal, () => true, deny).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toEqual({ forbidden: true });
    expect(String(error)).not.toContain('raw-body-marker');
    expect(deny).toHaveBeenCalledTimes(1);
  });

  it('routes risk and terms 403s through the standard handler', async () => {
    for (const remediation of ['terms', 'risk'] as const) {
      fetchMock.mockResolvedValueOnce(jsonResponse(403, { remediation }));
      const deny = vi.fn();
      await expect(loadOfflinePreview(target, signal, () => true, deny)).rejects.toThrow();
      expect(deny).toHaveBeenCalledTimes(1);
      if (remediation === 'terms') expect(get(touRemediation).pending).toBe(true);
      else expect(get(riskRemediation).pending).toBe(true);
    }
  });

  it('returns null for a non-object or malformed 200 receipt', async () => {
    const deny = vi.fn();
    fetchMock.mockResolvedValueOnce(jsonResponse(200, 'not-an-object'));
    await expect(loadOfflinePreview(target, signal, () => true, deny)).resolves.toBeNull();
    fetchMock.mockResolvedValueOnce(new Response('{', { status: 200, headers: { 'Content-Type': 'application/json' } }));
    await expect(loadOfflinePreview(target, signal, () => true, deny)).resolves.toBeNull();
    expect(deny).not.toHaveBeenCalled();
  });

  it('suppresses a late 200 after current flips', async () => {
    const pending = deferred<Response>();
    fetchMock.mockReturnValueOnce(pending.promise);
    let current = true;
    const deny = vi.fn();
    const request = loadOfflinePreview(target, signal, () => current, deny);
    current = false;
    pending.resolve(jsonResponse(200, { mailboxId: '81' }));
    await expectSuppressed(request);
    expect(deny).not.toHaveBeenCalled();
  });

  it('suppresses a late 401 without denying', async () => {
    const pending = deferred<Response>();
    fetchMock.mockReturnValueOnce(pending.promise);
    let current = true;
    const deny = vi.fn();
    const request = loadOfflinePreview(target, signal, () => current, deny);
    current = false;
    pending.resolve(jsonResponse(401, { detail: 'expired' }));
    await expectSuppressed(request);
    expect(deny).not.toHaveBeenCalled();
  });

  it('forwards the abort signal and does not deny on abort', async () => {
    const controller = new AbortController();
    fetchMock.mockImplementationOnce((_url, init) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
    }));
    const deny = vi.fn();
    const request = loadOfflinePreview(target, controller.signal, () => true, deny);
    controller.abort();
    await expect(request).rejects.toMatchObject({ name: 'AbortError' });
    expect(deny).not.toHaveBeenCalled();
  });
});

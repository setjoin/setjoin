import { cleanup, fireEvent, render } from '@testing-library/svelte';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import OfflinePolicyPreview from './OfflinePolicyPreview.svelte';
type E5Target = { targetUserId: string; deviceId: string };
type Load = (target: E5Target, signal: AbortSignal, current: () => boolean) => Promise<unknown>;
type View = ReturnType<typeof render<typeof OfflinePolicyPreview>>;
const envelope = (deviceId: string, policyId: string) => ({
  mailboxId: '42', deviceId,
  projection: {
    allowed: true, approvalState: 'approved', maxOfflineDays: 30,
    syncQoS: {
      schemaVersion: 1, backgroundAllowed: true,
      requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'unmetered' },
      effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
      sources: { automaticNetwork: { policyId, scope: 'group' }, attachmentPrefetch: {} },
    },
  },
});
const setup = (load: Load): View => render(OfflinePolicyPreview, { load, isCurrent: () => true });
async function fill(r: View, user: string, device: string): Promise<void> {
  await fireEvent.input(r.getByTestId('e5-preview-user'), { target: { value: user } });
  await fireEvent.input(r.getByTestId('e5-preview-device'), { target: { value: device } });
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
describe('OfflinePolicyPreview inputs and lifetime', () => {
  it('accepts canonical positive int64 strings and rejects invalid text without a request', async () => {
    const reply = deferred<unknown>();
    const load = vi.fn<Load>(() => reply.promise);
    const r = setup(load);
    const user = r.getByTestId('e5-preview-user');
    const device = r.getByTestId('e5-preview-device');
    await fireEvent.input(device, { target: { value: '2002' } });
    for (const invalid of ['0', '01', ' 2', '-1', '1.5', 'abc', '9223372036854775808']) {
      await fireEvent.input(user, { target: { value: invalid } });
      await fireEvent.click(r.getByTestId('e5-preview-run'));
    }
    expect(load).not.toHaveBeenCalled();
    await fireEvent.input(user, { target: { value: '9223372036854775807' } });
    await fireEvent.input(device, { target: { value: '9223372036854775807' } });
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    expect(load).toHaveBeenCalledTimes(1);
    expect(load.mock.calls[0][0]).toEqual({ targetUserId: '9223372036854775807', deviceId: '9223372036854775807' });
    expect(load.mock.calls[0][1].aborted).toBe(false);
    expect(load.mock.calls[0][2]()).toBe(true);
    reply.resolve(envelope('9223372036854775807', 'pol-max'));
    await vi.waitFor(() => expect(r.queryByTestId('e5-preview-facts')).not.toBeNull());
  });
  it('clears a slow load on field clear, keeps an editable focused field, and drops late data', async () => {
    const pending = deferred<unknown>();
    const load = vi.fn<Load>(() => pending.promise);
    const r = setup(load);
    await fill(r, '1', '2002');
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(1));
    const signal = load.mock.calls[0][1];
    expect(signal.aborted).toBe(false);
    expect(r.container.contains(document.activeElement)).toBe(true);
    const user = r.getByTestId('e5-preview-user');
    (user as HTMLInputElement).focus();
    expect((user as HTMLInputElement).disabled).toBe(false);
    await fireEvent.input(user, { target: { value: '' } });
    expect(signal.aborted).toBe(true);
    expect(document.activeElement).toBe(user);
    expect((r.getByTestId('e5-preview-device') as HTMLInputElement).disabled).toBe(false);
    pending.resolve(envelope('2002', 'pol-abandoned'));
    await tick();
    expect(r.queryByTestId('e5-preview-facts')).toBeNull();
    expect(r.getByTestId('e5-preview-live').textContent).not.toBe('Preview loaded.');
  });
  it('never applies an obsolete A-B-A load when the same target is submitted again', async () => {
    const first = deferred<unknown>();
    const second = deferred<unknown>();
    const load = vi.fn<Load>()
      .mockImplementationOnce(() => first.promise)
      .mockImplementationOnce(() => second.promise);
    const r = setup(load);
    await fill(r, '1', '2002');
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(1));
    const firstSignal = load.mock.calls[0][1];
    const user = r.getByTestId('e5-preview-user');
    await fireEvent.input(user, { target: { value: '2' } });
    await fireEvent.input(user, { target: { value: '1' } });
    expect(firstSignal.aborted).toBe(true);
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(2));
    first.resolve(envelope('2002', 'pol-stale'));
    await tick();
    expect(r.queryByTestId('e5-preview-facts')).toBeNull();
    second.resolve(envelope('2002', 'pol-current'));
    await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-current'));
    expect(r.getByTestId('e5-preview-facts').textContent).not.toContain('pol-stale');
  });
  it('binds retained facts to the actor even when the device ID is unchanged', async () => {
    const oldActor = deferred<unknown>();
    const newActor = deferred<unknown>();
    const load = vi.fn<Load>()
      .mockImplementationOnce(() => oldActor.promise)
      .mockImplementationOnce(() => newActor.promise);
    const r = setup(load);
    await fill(r, '1', '2002');
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(1));
    await fireEvent.input(r.getByTestId('e5-preview-user'), { target: { value: '2' } });
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(2));
    expect(load.mock.calls[1][0]).toEqual({ targetUserId: '2', deviceId: '2002' });
    oldActor.resolve(envelope('2002', 'pol-old-actor'));
    await tick();
    expect(r.queryByTestId('e5-preview-facts')).toBeNull();
    newActor.resolve(envelope('2002', 'pol-new-actor'));
    await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-new-actor'));
    expect(r.getByTestId('e5-preview-facts').textContent).not.toContain('pol-old-actor');
  });
  it('clears retained facts on invalidTarget and malformed responses, then retries explicitly', async () => {
    const load = vi.fn<Load>();
    load.mockImplementationOnce(async () => envelope('2002', 'pol-kept'));
    const r = setup(load);
    await fill(r, '1', '2002');
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(r.queryByTestId('e5-preview-facts')).not.toBeNull());
    load.mockRejectedValueOnce({ invalidTarget: true });
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(r.queryByTestId('e5-preview-facts')).toBeNull());
    expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
    expect(r.getByTestId('e5-preview-live').textContent).not.toBe('Preview is unavailable right now.');
    expect(r.getByTestId('e5-preview-live').textContent).not.toBe('Preview loaded.');
    const focused = document.activeElement;
    expect(focused === r.getByTestId('e5-preview-user') || focused === r.getByTestId('e5-preview-device')).toBe(true);
    load.mockImplementationOnce(async () => envelope('2002', 'pol-retried'));
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(r.getByTestId('e5-preview-facts').textContent).toContain('pol-retried'));
    load.mockImplementationOnce(async () => ({ mailboxId: '42', deviceId: '2002' }));
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(r.queryByTestId('e5-preview-facts')).toBeNull());
    expect((r.getByTestId('e5-preview-run') as HTMLButtonElement).disabled).toBe(false);
  });
  it('aborts and drops a late result when unmounted with active focus', async () => {
    const pending = deferred<unknown>();
    const load = vi.fn<Load>(() => pending.promise);
    const r = setup(load);
    await fill(r, '1', '2002');
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(1));
    const signal = load.mock.calls[0][1];
    const device = r.getByTestId('e5-preview-device') as HTMLInputElement;
    device.focus();
    expect(document.activeElement).toBe(device);
    r.unmount();
    expect(signal.aborted).toBe(true);
    pending.resolve(envelope('2002', 'pol-late'));
    await tick();
    expect(document.body.contains(device)).toBe(false);
    expect(r.container).toBeEmptyDOMElement();
  });
});

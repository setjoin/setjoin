import { cleanup, fireEvent, render } from '@testing-library/svelte';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AdminUser } from '$lib/admin/client';
import PolicyUserSearch from './PolicyUserSearch.svelte';
type ListUsers = (query: string, limit: number, offset: number, signal: AbortSignal) => Promise<unknown>;
type View = ReturnType<typeof setup>['r'];
type Options = { signal?: AbortSignal; isCurrent?: () => boolean; disabled?: boolean };
const listUsers = vi.hoisted(() => vi.fn<ListUsers>());
vi.mock('$lib/admin/client', () => ({ adminUserList: listUsers }));
function user(id: number, email: string, displayName = `User ${id}`): AdminUser {
  return {
    id, email, displayName, enabled: true, isLocalAdmin: false,
    createdAt: '2026-01-01T00:00:00Z', manageable: true, isSelf: false,
  };
}
function failure(status: number, message = 'backend detail'): Error {
  return Object.assign(new Error(message), { status, statusCode: status, response: { status } });
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
function setup(options: Options = {}) {
  const onSelect = vi.fn<(id: string) => void>();
  const onDenied = vi.fn<() => void>();
  const r = render(PolicyUserSearch, {
    signal: options.signal ?? new AbortController().signal,
    isCurrent: options.isCurrent ?? (() => true), onSelect, onDenied, disabled: options.disabled,
  });
  return { r, onSelect, onDenied };
}
async function fill(r: View, query: string): Promise<void> {
  await fireEvent.input(r.getByLabelText('Find a user'), { target: { value: query } });
}
async function submit(r: View): Promise<void> {
  await fireEvent.click(r.getByRole('button', { name: 'Search users' }));
}
async function search(r: View, query: string): Promise<void> {
  await fill(r, query);
  await submit(r);
}
afterEach(() => { cleanup(); vi.resetAllMocks(); });
describe('PolicyUserSearch', () => {
  it('searches the trimmed query only on explicit search', async () => {
    listUsers.mockResolvedValueOnce([]);
    const { r } = setup();
    await fill(r, '  ada  ');
    expect(listUsers).not.toHaveBeenCalled();
    await submit(r);
    await vi.waitFor(() => expect(listUsers).toHaveBeenCalledTimes(1));
    expect(listUsers).toHaveBeenCalledWith('ada', 20, 0, expect.any(AbortSignal));
    expect(listUsers.mock.calls[0][3].aborted).toBe(false);
    expect((r.getByRole('button', { name: 'Search users' }) as HTMLButtonElement).type).toBe('button');
    expect(await r.findByText('No matching users')).toBeTruthy();
  });
  it('keeps same-name users distinct, falls back to email, and retires after choice', async () => {
    listUsers.mockResolvedValueOnce([
      user(41, 'alex.one@example.test', 'Alex Rivera'),
      user(42, 'alex.two@example.test', 'Alex Rivera'),
      user(43, 'blank.name@example.test', ''),
    ]);
    const { r, onSelect } = setup();
    await search(r, 'alex');
    const first = await r.findByRole('button', { name: /alex\.one@example\.test/ });
    const second = r.getByRole('button', { name: /alex\.two@example\.test/ });
    const blank = r.getByRole('button', { name: /blank\.name@example\.test/ });
    expect(first.textContent).toContain('Alex Rivera');
    expect(first.textContent).toContain('41');
    expect(second.textContent).toContain('Alex Rivera');
    expect(second.textContent).toContain('42');
    expect(blank.textContent).toContain('blank.name@example.test');
    expect(blank.textContent).toContain('43');
    expect(onSelect).not.toHaveBeenCalled();
    await fireEvent.click(second);
    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect).toHaveBeenCalledWith('42');
    await fireEvent.click(first);
    expect(onSelect).toHaveBeenCalledTimes(1);
  });
  it('caps selectable users at 20', async () => {
    listUsers.mockResolvedValueOnce(Array.from({ length: 21 }, (_, i) => user(i + 1, `user${i + 1}@example.test`)));
    const { r } = setup();
    await search(r, 'user');
    expect(await r.findAllByRole('button', { name: /@example\.test/ })).toHaveLength(20);
  });
  it('aborts on edit and ignores an A-B-A response', async () => {
    const first = deferred<unknown>(), second = deferred<unknown>();
    listUsers.mockImplementationOnce(() => first.promise).mockImplementationOnce(() => second.promise);
    const { r } = setup();
    await search(r, 'ada');
    await vi.waitFor(() => expect(listUsers).toHaveBeenCalledTimes(1));
    const firstSignal = listUsers.mock.calls[0][3];
    await fill(r, 'grace');
    expect(firstSignal.aborted).toBe(true);
    await fill(r, 'ada');
    await submit(r);
    await vi.waitFor(() => expect(listUsers).toHaveBeenCalledTimes(2));
    const secondSignal = listUsers.mock.calls[1][3];
    first.resolve([user(1, 'stale.ada@example.test', 'Stale Ada')]);
    await tick();
    expect(r.queryByRole('button', { name: /stale\.ada@example\.test/ })).toBeNull();
    second.resolve([user(2, 'fresh.ada@example.test', 'Fresh Ada')]);
    const current = await r.findByRole('button', { name: /fresh\.ada@example\.test/ });
    expect(current.textContent).toContain('Fresh Ada');
    expect(current.textContent).toContain('2');
    expect(secondSignal.aborted).toBe(false);
  });
  it('retires the transport synchronously with its editor, even before unmount', async () => {
    const lifetime = new AbortController();
    const pending = deferred<AdminUser[]>();
    listUsers.mockReturnValueOnce(pending.promise);
    const { r, onDenied } = setup({ signal: lifetime.signal });
    await search(r, 'old');
    const request = listUsers.mock.calls[0][3];
    expect(request.aborted).toBe(false);
    lifetime.abort();
    expect(request.aborted).toBe(true);
    pending.reject(failure(401));
    await tick();
    expect(onDenied).not.toHaveBeenCalled();
    expect(r.container.textContent).not.toContain('backend detail');
  });

  it('neither submits an empty query nor repeats a pending keyboard lookup', async () => {
    const pending = deferred<AdminUser[]>();
    listUsers.mockReturnValueOnce(pending.promise);
    const { r } = setup();
    const field = r.getByLabelText('Find a user');
    await fill(r, '  ');
    await fireEvent.keyDown(field, { key: 'Enter' });
    expect(listUsers).not.toHaveBeenCalled();
    await fill(r, 'member');
    await fireEvent.keyDown(field, { key: 'Enter' });
    await fireEvent.keyDown(field, { key: 'Enter' });
    expect(listUsers).toHaveBeenCalledTimes(1);
    pending.resolve([]);
    expect(await r.findByText('No matching users')).toBeTruthy();
  });

  it('aborts on unmount and drops late publication', async () => {
    const pending = deferred<unknown>();
    listUsers.mockImplementationOnce(() => pending.promise);
    const { r, onSelect, onDenied } = setup();
    await search(r, 'ada');
    await vi.waitFor(() => expect(listUsers).toHaveBeenCalledTimes(1));
    const signal = listUsers.mock.calls[0][3];
    r.unmount();
    expect(signal.aborted).toBe(true);
    pending.resolve([user(1, 'late@example.test', 'Late')]);
    await tick();
    expect(onSelect).not.toHaveBeenCalled();
    expect(onDenied).not.toHaveBeenCalled();
  });
  it.each([401, 403])('ignores a superseded %i response', async (status) => {
    const first = deferred<unknown>(), second = deferred<unknown>();
    listUsers.mockImplementationOnce(() => first.promise).mockImplementationOnce(() => second.promise);
    const { r, onDenied } = setup();
    await search(r, 'ada');
    await vi.waitFor(() => expect(listUsers).toHaveBeenCalledTimes(1));
    await fill(r, 'grace');
    await submit(r);
    await vi.waitFor(() => expect(listUsers).toHaveBeenCalledTimes(2));
    first.reject(failure(status, 'raw stale detail'));
    await tick();
    expect(onDenied).not.toHaveBeenCalled();
    expect(r.queryByText('User list unavailable')).toBeNull();
    expect(r.container.textContent).not.toContain('raw stale detail');
    second.resolve([user(5, 'grace@example.test', 'Grace')]);
    expect(await r.findByRole('button', { name: /grace@example\.test/ })).toBeTruthy();
  });
  it('calls onDenied for a current 401 without raw errors', async () => {
    listUsers.mockRejectedValueOnce(failure(401, 'raw unauthorized detail'));
    const { r, onDenied, onSelect } = setup();
    await search(r, 'ada');
    await vi.waitFor(() => expect(onDenied).toHaveBeenCalledTimes(1));
    expect(onSelect).not.toHaveBeenCalled();
    expect(r.container.textContent).not.toContain('raw unauthorized detail');
  });
  it('clears suggestions on 403 and retries only on explicit search', async () => {
    listUsers
      .mockResolvedValueOnce([user(3, 'old@example.test', 'Old')])
      .mockRejectedValueOnce(failure(403, 'raw forbidden detail'))
      .mockResolvedValueOnce([user(4, 'new@example.test', 'New')]);
    const { r, onDenied } = setup();
    await search(r, 'find');
    expect(await r.findByRole('button', { name: /old@example\.test/ })).toBeTruthy();
    await submit(r);
    await vi.waitFor(() => expect(listUsers).toHaveBeenCalledTimes(2));
    expect(await r.findByText('User list unavailable')).toBeTruthy();
    expect(r.queryByRole('button', { name: /old@example\.test/ })).toBeNull();
    expect(r.container.textContent).not.toContain('raw forbidden detail');
    expect(onDenied).not.toHaveBeenCalled();
    await tick();
    expect(listUsers).toHaveBeenCalledTimes(2);
    await submit(r);
    await vi.waitFor(() => expect(listUsers).toHaveBeenCalledTimes(3));
    expect(await r.findByRole('button', { name: /new@example\.test/ })).toBeTruthy();
    expect(r.queryByText('User list unavailable')).toBeNull();
  });
  const valid = user(1, 'valid@example.test', 'Valid');
  const bad: [string, unknown][] = [
    ['non-array', { rows: [valid] }],
    ['zero id', [valid, user(0, 'zero@example.test')]],
    ['negative id', [valid, user(-1, 'negative@example.test')]],
    ['fractional id', [valid, Object.assign(user(2, 'fraction@example.test'), { id: 1.5 })]],
    ['unsafe id', [valid, Object.assign(user(3, 'unsafe@example.test'), { id: Number.MAX_SAFE_INTEGER + 1 })]],
    ['duplicate id', [valid, user(1, 'duplicate@example.test', 'Duplicate')]],
    ['non-string email', [valid, Object.assign(user(4, 'email@example.test'), { email: 42 })]],
    ['blank email', [valid, user(5, '   ')]],
    ['non-string displayName', [valid, Object.assign(user(6, 'name@example.test'), { displayName: null })]],
  ];
  it.each(bad)('rejects %s before showing any row', async (_label, payload) => {
    listUsers.mockResolvedValueOnce(payload);
    const { r, onSelect } = setup();
    await search(r, 'find');
    expect(await r.findByText('Unable to verify the user list')).toBeTruthy();
    expect(r.queryByRole('button', { name: /@example\.test/ })).toBeNull();
    expect(onSelect).not.toHaveBeenCalled();
  });
  it('suppresses search while disabled and selection once no longer current', async () => {
    const disabled = setup({ disabled: true });
    await search(disabled.r, 'guard');
    expect(listUsers).not.toHaveBeenCalled();
    cleanup();
    listUsers.mockResolvedValueOnce([user(7, 'guard@example.test', 'Guard')]);
    let current = true;
    const active = setup({ isCurrent: () => current });
    await search(active.r, 'guard');
    const row = await active.r.findByRole('button', { name: /guard@example\.test/ });
    current = false;
    await fireEvent.click(row);
    expect(active.onSelect).not.toHaveBeenCalled();
    current = true;
    await fireEvent.click(row);
    expect(active.onSelect).toHaveBeenCalledTimes(1);
    expect(active.onSelect).toHaveBeenCalledWith('7');
  });
});

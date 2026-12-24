import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { setDeviceAccess } from '../deviceTestSession';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { t } from '$lib/i18n';
import type { MAMDevice } from '$lib/admin/client';

const api = vi.hoisted(() => ({
  listDevices: vi.fn(),
  getEvents: vi.fn(),
  lock: vi.fn(),
  unlock: vi.fn(),
  setPolicy: vi.fn(),
}));
const pageState = vi.hoisted(() => ({ set: null as ((value: { params: { id: string } }) => void) | null }));

vi.mock('$app/stores', async () => {
  const { readable } = await import('svelte/store');
  return { page: readable({ params: { id: '101' } }, (set) => { pageState.set = set; }) };
});

vi.mock('$lib/admin/client', () => ({
  adminMAMListDevices: api.listDevices,
  adminMAMGetDeviceEvents: api.getEvents,
  adminMAMLockDevice: api.lock,
  adminMAMUnlockDevice: api.unlock,
  adminMAMSetPerDevicePolicy: api.setPolicy,
}));

import Page from './+page.svelte';

const device: MAMDevice = {
  id: 101,
  user_id: 9207,
  platform: 'ios',
  device_name: 'Alder Consent Phone',
  os_version: '18.4',
  app_version: '2.0.0',
  compliance_status: 'compliant',
  last_checkin_at: null,
  wipe_requested: false,
  created_at: '2026-01-01T00:00:00Z',
};

type CommandReceipt = { status: 'locked' | 'unlocked' | 'ok' | 'unknown'; device_id: string };

const replacement: MAMDevice = {
  ...device,
  id: 102,
  user_id: 9208,
  device_name: 'Birch Replacement Phone',
  platform: 'android',
};

function deferred<T>() {
  let resolve: (value: T) => void = () => {};
  let reject: (reason?: unknown) => void = () => {};
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

function detailLabel(action: 'lock' | 'unlock'): string {
  return t(action === 'lock' ? 'admin.device_review.detail_lock' : 'admin.device_review.detail_unlock');
}

function confirmLabel(action: 'lock' | 'unlock' | 'policy'): string {
  return t(action === 'lock' ? 'admin.device_review.list_confirm_lock'
    : action === 'unlock' ? 'admin.device_review.list_confirm_unlock'
    : 'admin.device_review.list_confirm_policy');
}

function receiptFor(action: 'lock' | 'unlock' | 'policy', id: number): string {
  return t(action === 'lock' ? 'admin.device_review.lock_received'
    : action === 'unlock' ? 'admin.device_review.unlock_received'
    : 'admin.device_review.policy_received', { id: String(id) });
}

function confirmation() {
  return screen.queryByRole('dialog') ?? screen.queryByRole('alertdialog');
}

async function findConfirmation() {
  return await waitFor(() => {
    const dialog = confirmation();
    if (!dialog) throw new Error('confirmation is not visible');
    return dialog;
  });
}

async function renderReady() {
  await renderAsUser(Page, {}, { isAdmin: true });
  setDeviceAccess();
  await screen.findByText('Alder Consent Phone');
  await waitFor(() => {
    expect((screen.getByRole('button', { name: 'Lock device' }) as HTMLButtonElement).disabled).toBe(false);
  });
}

async function confirm(dialog: HTMLElement, pattern = /confirm|apply|continue/i) {
  await fireEvent.click(within(dialog).getByRole('button', { name: pattern }));
}

function overrideInputs() {
  const key = (screen.queryByRole('textbox', { name: /policy key/i }) ?? screen.getByPlaceholderText(/policy key/i)) as HTMLInputElement;
  const value = (screen.queryByRole('textbox', { name: /value/i }) ?? screen.getByPlaceholderText(/value/i)) as HTMLInputElement;
  return { key, value };
}

async function fillOverride(key: string, value: string) {
  const inputs = overrideInputs();
  await fireEvent.input(inputs.key, { target: { value: key } });
  await fireEvent.input(inputs.value, { target: { value } });
}

describe('device confirmation', () => {
  beforeEach(() => {
    resetStores(); pageState.set?.({ params: { id: '101' } });
    vi.clearAllMocks();
    api.listDevices.mockResolvedValue({ devices: [device], total: 1 });
    api.getEvents.mockResolvedValue({ events: [], total: 0 });
    api.lock.mockResolvedValue({ status: 'locked', device_id: '101' });
    api.unlock.mockResolvedValue({ status: 'unlocked', device_id: '101' });
    api.setPolicy.mockResolvedValue({ status: 'ok', device_id: '101' });
  });

  afterEach(() => {cleanup(); resetStores();});

  it('requires one bound confirmation before locking and cancel leaves the device unchanged', async () => {
    await renderReady();
    await fireEvent.click(screen.getByRole('button', { name: 'Lock device' }));
    expect(api.lock).not.toHaveBeenCalled();
    const dialog = await findConfirmation();
    expect(dialog.textContent ?? '').toContain('Alder Consent Phone');
    expect(dialog.textContent ?? '').toContain('101');
    await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));
    expect(confirmation()).toBeNull();
    expect(api.lock).not.toHaveBeenCalled();
  });
  it('cancels with Escape and submits the confirmed device only once', async () => {
    await renderReady();
    await fireEvent.click(screen.getByRole('button', { name: 'Lock device' }));
    const first = await findConfirmation();
    await fireEvent.keyDown(first, { key: 'Escape', code: 'Escape', keyCode: 27 });
    expect(confirmation()).toBeNull();
    expect(api.lock).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Lock device' }));
    const second = await findConfirmation();
    await confirm(second, /confirm|^lock|proceed|continue/i);
    await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(1));
    expect(api.lock).toHaveBeenCalledWith(101, expect.any(Function));
    expect(confirmation()).toBeNull();
  });
  it('keeps only one pending confirmation and never runs the competing action', async () => {
    await renderReady();
    await fireEvent.click(screen.getByRole('button', { name: 'Lock device' }));
    const dialog = await findConfirmation();
    const unlock = screen.queryByRole('button', { name: 'Unlock device' });
    if (unlock) await fireEvent.click(unlock);
    expect(screen.queryAllByRole('dialog').length + screen.queryAllByRole('alertdialog').length).toBe(1);
    expect(api.unlock).not.toHaveBeenCalled();
    await confirm(dialog, /confirm|^lock|proceed|continue/i);
    await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(1));
    expect(api.unlock).not.toHaveBeenCalled();
  });
  it('keeps the device visible when a confirmed lock returns not found', async () => {
    await renderReady();
    api.lock.mockRejectedValueOnce(Object.assign(new Error('Fixture'), { status: 404 }));
    await fireEvent.click(screen.getByRole('button', { name: 'Lock device' }));
    const dialog = await findConfirmation();
    await confirm(dialog, /confirm|^lock|proceed|continue/i);
    await waitFor(() => expect(screen.queryAllByText(/no actionable state/i).length).toBeGreaterThan(0));
    expect(screen.getAllByText('Alder Consent Phone').length).toBeGreaterThan(0);
    expect(screen.queryByText('Device not found.')).toBeNull();
  });
  it.each([
    ['key', '', 'true'],
    ['value', 'valid', ''],
  ] as const)('links empty %s text to guidance without opening a write', async (field, key, value) => {
    await renderReady();
    await fillOverride(key, value);
    await fireEvent.click(screen.getByRole('button', { name: /^add$/i }));
    const input = overrideInputs()[field];
    await waitFor(() => expect(input).toHaveFocus());
    expect(input).toHaveValue(field === 'key' ? key : value);
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription(/.+/);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(api.setPolicy).not.toHaveBeenCalled();
  });

  it('sends service-legal override keys and values verbatim', async () => {
    await renderReady();
    const key = 'pin/a+b <&>';
    const value = '<b>&é</b>\u2028' + 'v'.repeat(280);
    await fillOverride(key, value);
    await fireEvent.click(screen.getByRole('button', { name: 'Add' }));
    const dialog = await findConfirmation();
    expect(dialog.textContent ?? '').toContain(key);
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel('policy') }));
    await waitFor(() => expect(api.setPolicy).toHaveBeenCalledTimes(1));
    expect(api.setPolicy).toHaveBeenCalledWith(101, { [key]: value }, expect.any(Function));
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(receiptFor('policy', 101)));
  });

  it('retains override inputs when a confirmed policy submission fails', async () => {
    await renderReady();
    api.setPolicy.mockRejectedValueOnce(Object.assign(new Error('Request refused'), {status: 422}));
    await fillOverride('require_pin_915', 'true');
    await fireEvent.click(screen.getByRole('button', { name: /^add$/i }));
    const dialog = await findConfirmation();
    expect(dialog.textContent ?? '').toContain('Alder Consent Phone');
    expect(dialog.textContent ?? '').toContain('101');
    expect(dialog.textContent ?? '').toContain('require_pin_915');
    await confirm(dialog, /confirm|apply|save|proceed|continue/i);
    await waitFor(() => expect(api.setPolicy).toHaveBeenCalledTimes(1));
    expect(api.setPolicy).toHaveBeenCalledWith(101, { require_pin_915: 'true' }, expect.any(Function));
    await waitFor(() => expect(screen.queryAllByText(/rejected/i).length).toBeGreaterThan(0));
    expect(overrideInputs().key.value).toBe('require_pin_915');
    expect(overrideInputs().value.value).toBe('true');
  });
  it('blocks ambiguous policy resubmission while preserving input until explicit exit', async () => {
    await renderReady();
    api.setPolicy.mockResolvedValueOnce({ status: 'unknown', device_id: '101' });
    await fillOverride('require_pin_915', 'true');
    await fireEvent.click(screen.getByRole('button', { name: /^add$/i }));
    const dialog = await findConfirmation();
    await confirm(dialog, /confirm|apply|save|proceed|continue/i);
    await waitFor(() => expect(api.setPolicy).toHaveBeenCalledTimes(1));
    expect(screen.queryAllByText(/unconfirmed/i).length).toBeGreaterThan(0);
    expect(screen.queryByText(/successfully enforced|enforcement complete/i)).toBeNull();
    expect(overrideInputs().key.value).toBe('require_pin_915');
    expect(overrideInputs().value.value).toBe('true');
    const add = screen.getByRole('button', { name: /^add$/i });
    expect(add).toBeDisabled();
    await fireEvent.click(add);
    expect(api.setPolicy).toHaveBeenCalledTimes(1);
    expect(confirmation()).toBeNull();
  });

  it.each(['unlock', 'policy'] as const)('retains the verified registry identity on a %s 404', async (kind) => {
    await renderReady();
    const fn = kind === 'unlock' ? api.unlock : api.setPolicy;
    fn.mockRejectedValueOnce(Object.assign(new Error('Registry only'), {status: 404}));
    if (kind === 'policy') await fillOverride('require_pin_915', 'true');
    await fireEvent.click(screen.getByRole('button', {name: kind === 'unlock' ? 'Unlock device' : 'Add'}));
    await confirm(await findConfirmation());
    expect(await screen.findByText(/no actionable state/i)).toBeVisible();
    expect(screen.getAllByText('Alder Consent Phone').length).toBeGreaterThan(0);
    expect(fn).toHaveBeenCalledTimes(1);
    if (kind === 'policy') expect(overrideInputs().value.value).toBe('true');
  });

  it.each([
    ['lock', { status: 'locked', device_id: '101' }],
    ['unlock', { status: 'unlocked', device_id: '101' }],
  ] as const)('shows the typed %s receipt and sends the confirmed device once', async (action, reply) => {
    await renderReady();
    const fn = action === 'lock' ? api.lock : api.unlock;
    const other = action === 'lock' ? api.unlock : api.lock;
    fn.mockResolvedValueOnce(reply);
    await fireEvent.click(screen.getByRole('button', { name: detailLabel(action) }));
    const dialog = await findConfirmation();
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel(action) }));
    await waitFor(() => expect(fn).toHaveBeenCalledTimes(1));
    expect(fn).toHaveBeenCalledWith(101, expect.any(Function));
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(receiptFor(action, 101)));
    expect(confirmation()).toBeNull();
    expect(other).not.toHaveBeenCalled();
  });

  it('ignores double click, Enter, and opposite unlock while lock is pending', async () => {
    await renderReady();
    const pending = deferred<CommandReceipt>();
    api.lock.mockReturnValueOnce(pending.promise);
    await fireEvent.click(screen.getByRole('button', { name: detailLabel('lock') }));
    const dialog = await findConfirmation();
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel('lock') }));
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel('lock') }));
    const busyConfirm = within(dialog).getByRole('button', { name: confirmLabel('lock') });
    await fireEvent.keyDown(busyConfirm, { key: 'Enter', code: 'Enter' });
    const unlock = screen.queryByRole('button', { name: detailLabel('unlock') });
    if (unlock) await fireEvent.click(unlock);
    expect(api.lock).toHaveBeenCalledTimes(1);
    expect(api.unlock).not.toHaveBeenCalled();
    expect(busyConfirm).toBeDisabled();
    expect(within(dialog).getByRole('status')).toHaveTextContent(t('admin.device_review.list_sending'));
    pending.resolve({ status: 'locked', device_id: '101' });
    await pending.promise;
    await tick();
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(receiptFor('lock', 101)));
    expect(api.lock).toHaveBeenCalledTimes(1);
    expect(api.unlock).not.toHaveBeenCalled();
    expect(confirmation()).toBeNull();
  });

  it.each(['mam.read', 'mam.write'] as const)('closes an open confirmation when %s is removed', async (removed) => {
    await renderReady();
    await fireEvent.click(screen.getByRole('button', { name: detailLabel('lock') }));
    await findConfirmation();
    setDeviceAccess(removed === 'mam.read' ? ['mam.write'] : ['mam.read']);
    await waitFor(() => expect(confirmation()).toBeNull());
    expect(api.lock).not.toHaveBeenCalled();
    expect(api.unlock).not.toHaveBeenCalled();
    if (removed === 'mam.read') {
      expect(await screen.findByText(t('admin.device_review.detail_denied_title'))).toBeVisible();
    } else {
      await waitFor(() => expect(screen.getByRole('button', { name: detailLabel('lock') })).toBeDisabled());
      expect(screen.getByRole('button', { name: detailLabel('unlock') })).toBeDisabled();
    }
  });

  it.each(['mam.read', 'mam.write'] as const)('ignores a completed lock after %s is removed while pending', async (removed) => {
    await renderReady();
    const pending = deferred<CommandReceipt>();
    api.lock.mockReturnValueOnce(pending.promise);
    await fireEvent.click(screen.getByRole('button', { name: detailLabel('lock') }));
    const dialog = await findConfirmation();
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel('lock') }));
    expect(api.lock).toHaveBeenCalledTimes(1);
    setDeviceAccess(removed === 'mam.read' ? ['mam.write'] : ['mam.read']);
    await waitFor(() => expect(confirmation()).toBeNull());
    pending.resolve({ status: 'locked', device_id: '101' });
    await pending.promise;
    await tick();
    await tick();
    expect(screen.queryByText(receiptFor('lock', 101))).toBeNull();
    expect(api.lock).toHaveBeenCalledTimes(1);
    expect(api.unlock).not.toHaveBeenCalled();
    if (removed === 'mam.read') {
      expect(await screen.findByRole('alert')).toHaveTextContent(t('admin.device_review.detail_denied_title'));
      expect(screen.queryByRole('button', { name: detailLabel('lock') })).toBeNull();
    } else {
      expect(screen.queryByRole('alert')).toBeNull();
      await waitFor(() => expect(screen.getByRole('button', { name: detailLabel('lock') })).toBeDisabled());
      expect(screen.getByRole('button', { name: detailLabel('unlock') })).toBeDisabled();
    }
  });

  it.each([401, 403] as const)('revokes access when a background read returns %i during confirmation', async (status) => {
    const pending = deferred<never>();
    api.getEvents.mockReturnValueOnce(pending.promise);
    await renderReady();
    await fireEvent.click(screen.getByRole('button', { name: detailLabel('lock') }));
    await findConfirmation();
    pending.reject(Object.assign(new Error('Fixture'), { status }));
    expect(await screen.findByText(t('admin.device_review.detail_denied_title'))).toBeVisible();
    expect(confirmation()).toBeNull();
    expect(api.lock).not.toHaveBeenCalled();
    expect(screen.queryByText(receiptFor('lock', 101))).toBeNull();
  });

  it.each([401, 403] as const)('revokes access when a confirmed lock returns %i while pending', async (status) => {
    await renderReady();
    const pending = deferred<CommandReceipt>();
    api.lock.mockReturnValueOnce(pending.promise);
    await fireEvent.click(screen.getByRole('button', { name: detailLabel('lock') }));
    const dialog = await findConfirmation();
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel('lock') }));
    expect(api.lock).toHaveBeenCalledTimes(1);
    expect(within(dialog).getByRole('status')).toHaveTextContent(t('admin.device_review.list_sending'));
    pending.reject(Object.assign(new Error('Fixture'), { status }));
    expect(await screen.findByText(t('admin.device_review.detail_denied_title'))).toBeVisible();
    expect(confirmation()).toBeNull();
    expect(screen.queryByText(receiptFor('lock', 101))).toBeNull();
    expect(api.lock).toHaveBeenCalledTimes(1);
    expect(api.unlock).not.toHaveBeenCalled();
  });

  it('ignores an old completion after the route moves to its replacement', async () => {
    await renderReady();
    const pending = deferred<CommandReceipt>();
    api.lock.mockReturnValueOnce(pending.promise);
    await fireEvent.click(screen.getByRole('button', { name: detailLabel('lock') }));
    const dialog = await findConfirmation();
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel('lock') }));
    expect(api.lock).toHaveBeenCalledTimes(1);
    api.listDevices.mockResolvedValueOnce({ devices: [replacement], total: 1 });
    pageState.set?.({ params: { id: '102' } });
    expect(await screen.findByText('Birch Replacement Phone')).toBeVisible();
    await waitFor(() => expect(screen.getByRole('button', { name: detailLabel('lock') })).toBeEnabled());
    pending.resolve({ status: 'locked', device_id: '101' });
    await pending.promise;
    await tick();
    await tick();
    expect(screen.queryByText(receiptFor('lock', 101))).toBeNull();
    expect(screen.queryByText(receiptFor('lock', 102))).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(confirmation()).toBeNull();
    expect(screen.getByRole('button', { name: detailLabel('lock') })).toBeEnabled();
    expect(api.lock).toHaveBeenCalledTimes(1);
  });

  it('sends the current per-device policy override and renders its accepted receipt', async () => {
    await renderReady();
    api.setPolicy.mockResolvedValueOnce({ status: 'ok', device_id: '101' });
    await fillOverride('require_pin_915', 'true');
    await fireEvent.click(screen.getByRole('button', { name: 'Add' }));
    const dialog = await findConfirmation();
    expect(dialog.textContent ?? '').toContain('require_pin_915');
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel('policy') }));
    await waitFor(() => expect(api.setPolicy).toHaveBeenCalledTimes(1));
    expect(api.setPolicy).toHaveBeenCalledWith(101, { require_pin_915: 'true' }, expect.any(Function));
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(receiptFor('policy', 101)));
    expect(confirmation()).toBeNull();
    expect(overrideInputs().key.value).toBe('');
    expect(overrideInputs().value.value).toBe('');
    expect(api.lock).not.toHaveBeenCalled();
    expect(api.unlock).not.toHaveBeenCalled();
  });

  it.each(['lock', 'unlock'] as const)('blocks both directions after an unconfirmed %s', async (action) => {
    await renderReady();
    const fn = action === 'lock' ? api.lock : api.unlock;
    const other = action === 'lock' ? api.unlock : api.lock;
    fn.mockResolvedValueOnce({ status: 'unknown', device_id: '101' });
    await fireEvent.click(screen.getByRole('button', { name: detailLabel(action) }));
    const dialog = await findConfirmation();
    await fireEvent.click(within(dialog).getByRole('button', { name: confirmLabel(action) }));
    await waitFor(() => expect(fn).toHaveBeenCalledTimes(1));
    expect(fn).toHaveBeenCalledWith(101, expect.any(Function));
    expect(await screen.findByRole('alert')).toHaveTextContent(t('admin.device_review.detail_action_unconfirmed'));
    expect(screen.queryByText(receiptFor(action, 101))).toBeNull();
    const lockButton = screen.getByRole('button', { name: detailLabel('lock') });
    const unlockButton = screen.getByRole('button', { name: detailLabel('unlock') });
    expect(lockButton).toBeDisabled();
    expect(unlockButton).toBeDisabled();
    await fireEvent.click(lockButton);
    await fireEvent.click(unlockButton);
    expect(api.lock).toHaveBeenCalledTimes(action === 'lock' ? 1 : 0);
    expect(api.unlock).toHaveBeenCalledTimes(action === 'unlock' ? 1 : 0);
    expect(other).not.toHaveBeenCalled();
    expect(confirmation()).toBeNull();
  });
});

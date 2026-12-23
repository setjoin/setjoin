import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { setDeviceAccess } from '../deviceTestSession';
import { renderAsUser, resetStores } from '$lib/test-utils';
import type { MAMDevice } from '$lib/admin/client';

const api = vi.hoisted(() => ({
  listDevices: vi.fn(),
  getEvents: vi.fn(),
  lock: vi.fn(),
  unlock: vi.fn(),
  setPolicy: vi.fn(),
}));

vi.mock('$app/stores', async () => {
  const { readable } = await import('svelte/store');
  return { page: readable({ params: { id: '101' } }) };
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
    expect((screen.getByRole('button', { name: 'Lock Device' }) as HTMLButtonElement).disabled).toBe(false);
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
    resetStores();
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
    await fireEvent.click(screen.getByRole('button', { name: 'Lock Device' }));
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
    await fireEvent.click(screen.getByRole('button', { name: 'Lock Device' }));
    const first = await findConfirmation();
    await fireEvent.keyDown(first, { key: 'Escape', code: 'Escape', keyCode: 27 });
    expect(confirmation()).toBeNull();
    expect(api.lock).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Lock Device' }));
    const second = await findConfirmation();
    await confirm(second, /confirm|^lock|proceed|continue/i);
    await waitFor(() => expect(api.lock).toHaveBeenCalledTimes(1));
    expect(api.lock).toHaveBeenCalledWith(101, expect.any(Function));
    expect(confirmation()).toBeNull();
  });
  it('keeps only one pending confirmation and never runs the competing action', async () => {
    await renderReady();
    await fireEvent.click(screen.getByRole('button', { name: 'Lock Device' }));
    const dialog = await findConfirmation();
    const unlock = screen.queryByRole('button', { name: 'Unlock Device' });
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
    await fireEvent.click(screen.getByRole('button', { name: 'Lock Device' }));
    const dialog = await findConfirmation();
    await confirm(dialog, /confirm|^lock|proceed|continue/i);
    await waitFor(() => expect(screen.queryAllByText(/no actionable state/i).length).toBeGreaterThan(0));
    expect(screen.getAllByText('Alder Consent Phone').length).toBeGreaterThan(0);
    expect(screen.queryByText('Device not found.')).toBeNull();
  });
  it.each([
    ['key', 'unsafe/key', 'true'],
    ['key', 'k'.repeat(129), 'true'],
    ['value', 'valid', '   '],
    ['value', 'valid', 'a'.repeat(257)],
  ] as const)('links invalid %s text to guidance without opening a write', async (field, key, value) => {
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
    await fireEvent.click(screen.getByRole('button', {name: kind === 'unlock' ? 'Unlock Device' : 'Add'}));
    await confirm(await findConfirmation());
    expect(await screen.findByText(/no actionable state/i)).toBeVisible();
    expect(screen.getAllByText('Alder Consent Phone').length).toBeGreaterThan(0);
    expect(fn).toHaveBeenCalledTimes(1);
    if (kind === 'policy') expect(overrideInputs().value.value).toBe('true');
  });
});

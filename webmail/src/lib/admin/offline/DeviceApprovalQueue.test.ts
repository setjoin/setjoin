import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, fireEvent, within } from '@testing-library/svelte';
import DeviceApprovalQueue from './DeviceApprovalQueue.svelte';
import * as client from '$lib/admin/client';
import type { OfflinePendingDevice } from '$lib/admin/client';

const dev = (over: Partial<OfflinePendingDevice> = {}): OfflinePendingDevice => ({
  id: 5, user_id: 7, user_email: 'alice@corp.example', platform: 'desktop',
  device_name: 'Alice MacBook', offline_approval: 'pending',
  last_seen_at: new Date().toISOString(), ...over,
});

const actionButtons = /approve offline|deny offline|revoke offline|remote wipe/i;

const typedConflict = () =>
  Object.assign(new Error('raw backend conflict detail'), { status: 409, statusCode: 409 });

const accessibleLabel = (el: HTMLElement): string =>
  el.getAttribute('aria-label') ?? el.textContent ?? '';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('DeviceApprovalQueue', () => {
  async function expectReadOnlySurface(canWrite?: boolean) {
    const calls = [
      vi.spyOn(client, 'adminOfflineApproveDevice').mockResolvedValue(undefined),
      vi.spyOn(client, 'adminOfflineDenyDevice').mockResolvedValue(undefined),
      vi.spyOn(client, 'adminOfflineRevokeDevice').mockResolvedValue(undefined),
      vi.spyOn(client, 'adminOfflineWipeDevice').mockResolvedValue(undefined),
    ];
    const onChanged = vi.fn();
    const devices = [
      dev(),
      dev({
        id: 6, user_id: 8, user_email: 'history@example.test',
        device_name: 'History Laptop', offline_approval: 'approved',
      }),
    ];
    const props = canWrite === undefined
      ? { devices, loading: false, error: '', onChanged }
      : { devices, loading: false, error: '', onChanged, canWrite };
    const page = render(DeviceApprovalQueue, props);

    expect(page.getByText('alice@corp.example')).toBeTruthy();
    expect(page.getByText('History Laptop')).toBeTruthy();
    expect(page.queryByRole('button', { name: actionButtons })).toBeNull();

    await fireEvent.keyDown(
      page.getByText('alice@corp.example').closest('tr') ?? page.getByText('alice@corp.example'),
      { key: 'Enter' },
    );
    await fireEvent.keyDown(
      page.getByText('History Laptop').closest('tr') ?? page.getByText('History Laptop'),
      { key: 'Enter' },
    );
    calls.forEach((call) => expect(call).not.toHaveBeenCalled());
    expect(onChanged).not.toHaveBeenCalled();
  }

  it('EMPTY: shows the EmptyState when no pending devices', () => {
    const { getByText } = render(DeviceApprovalQueue, { devices: [], loading: false, error: '' });
    expect(getByText(/no devices awaiting approval/i)).toBeTruthy();
  });

  it('LOADING: disables refresh + shows skeleton', () => {
    const { getByRole } = render(DeviceApprovalQueue, { devices: [], loading: true, error: '' });
    expect((getByRole('button', { name: /refresh/i }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('ERROR: inline alert + retry suppresses stale rows and actions', async () => {
    const onRetry = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: 'nope', onRetry, canWrite: true,
    });
    expect(page.getByRole('alert').textContent).toMatch(/nope/i);
    expect(page.queryByText(/alice@corp.example/)).toBeNull();
    expect(page.queryByRole('button', { name: /approve offline/i })).toBeNull();
    await fireEvent.click(page.getByRole('button', { name: /retry/i }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('renders a row per pending device with descriptive action aria', () => {
    const { getByLabelText } = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: '', canWrite: true,
    });
    expect(getByLabelText(/approve offline.*alice/i)).toBeTruthy();
  });

  it('keeps every missing device read-only until the list is replaced', async () => {
    const approve = vi.spyOn(client, 'adminOfflineApproveDevice').mockRejectedValue({ status: 404 });
    const devices = [dev(), dev({ id: 6, user_id: 8, user_email: 'bob@example.test', device_name: 'Bob Pixel' })];
    const props = { devices, loading: false, error: '', canWrite: true };
    const page = render(DeviceApprovalQueue, props);

    await fireEvent.click(page.getByLabelText(/approve offline.*alice/i));
    await vi.waitFor(() => expect(page.queryByLabelText(/approve offline.*alice/i)).toBeNull());
    await fireEvent.click(page.getByLabelText(/approve offline.*bob/i));
    await vi.waitFor(() => expect(page.queryAllByRole('button', { name: actionButtons })).toHaveLength(0));
    expect(approve.mock.calls.map(([id]) => id)).toEqual([5, 6]);

    await page.rerender({ ...props, devices: [...devices] });
    expect(page.getAllByRole('button', { name: actionButtons })).toHaveLength(4);
  });

  it('REVOKE: confirm button stays disabled until the device name is typed exactly', async () => {
    const { getByRole, getByLabelText } = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved' })], loading: false, error: '', canWrite: true,
    });
    await fireEvent.click(getByRole('button', { name: /revoke offline.*alice/i }));
    const confirm = getByRole('button', { name: /revoke & wipe/i }) as HTMLButtonElement;
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    await fireEvent.input(getByLabelText(/type the device name/i), { target: { value: 'Alice MacBook' } });
    expect(confirm.getAttribute('aria-disabled')).toBe('false');
  });

  it('DENY: opens a light confirm dialog (no type-to-confirm)', async () => {
    const { getByRole, queryByLabelText } = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: '', canWrite: true,
    });
    await fireEvent.click(getByRole('button', { name: /deny offline.*alice/i }));
    expect(getByRole('button', { name: /^deny$/i })).toBeTruthy();
    expect(queryByLabelText(/type the device name/i)).toBeNull();
  });

  it('TRUNCATION: long names are exposed as full accessible text and remain keyboard reachable', () => {
    const long = 'a-really-long-device-name-that-overflows-the-column-x'.repeat(2);
    const { getByText } = render(DeviceApprovalQueue, {
      devices: [dev({ device_name: long })], loading: false, error: '',
    });
    const full = getByText(long, { exact: false });
    expect(full.textContent).toContain(long);
    const reachable = full.closest<HTMLElement>('[tabindex], button, a, [role="button"]') ?? full;
    reachable.focus();
    expect(document.activeElement).toBe(reachable);
  });

  it('PAGINATION: shows pager + "Showing 25 of N" when devices exceed page size', () => {
    const many = Array.from({ length: 412 }, (_, i) => dev({ id: i + 1, device_name: 'd' + i }));
    const { getByRole, getByText } = render(DeviceApprovalQueue, {
      devices: many, loading: false, error: '', pageSize: 25,
    });
    expect(getByRole('navigation', { name: /pagination/i })).toBeTruthy();
    expect(getByText(/showing 25 of 412/i)).toBeTruthy();
  });

  it.each([0, -1, 0.5, NaN])('uses the default page size for %s', (pageSize) => {
    const devices = Array.from({ length: 26 }, (_, i) => dev({ id: i + 1 }));
    const page = render(DeviceApprovalQueue, { devices, loading: false, error: '', pageSize });
    expect(page.getByText(/showing 25 of 26/i)).toBeTruthy();
    expect(page.getAllByText('alice@corp.example')).toHaveLength(25);
  });

  it('COUNT plural: one device uses the singular ICU form', () => {
    const { getByText } = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: '',
    });
    expect(getByText(/1 device awaiting approval/i)).toBeTruthy();
  });

  it('ARIA-LIVE: a successful approve announces the outcome in a polite status region', async () => {
    const approve = vi.spyOn(client, 'adminOfflineApproveDevice').mockResolvedValue(undefined);
    const onChanged = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: '', canWrite: true, onChanged,
    });
    await fireEvent.click(page.getByLabelText(/approve offline.*alice/i));
    await vi.waitFor(() => {
      const statuses = page.getAllByRole('status');
      expect(statuses.some((el) => /approved offline mail for alice/i.test(el.textContent ?? ''))).toBe(true);
    });
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect(onChanged).toHaveBeenCalledWith(expect.any(String));
    expect(approve).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function));
  });

  it('ARIA-LIVE: a typed 409 revoke rejection announces assertively AND shows an in-dialog alert', async () => {
    const revoke = vi.spyOn(client, 'adminOfflineRevokeDevice').mockRejectedValue(typedConflict());
    const onChanged = vi.fn();
    const onUnconfirmed = vi.fn();
    const onDenied = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved' })],
      loading: false, error: '', canWrite: true, onChanged, onUnconfirmed, onDenied,
    });
    await fireEvent.click(page.getByLabelText(/revoke offline.*alice/i));
    await fireEvent.input(page.getByLabelText(/type the device name/i), { target: { value: 'Alice MacBook' } });
    await fireEvent.click(page.getByRole('button', { name: /revoke & wipe/i }));
    await vi.waitFor(() => {
      const alerts = page.getAllByRole('alert').map((el) => el.textContent ?? '').join(' ');
      expect(alerts).toMatch(/was not wiped/i);
      expect(alerts).not.toMatch(/raw backend conflict detail/i);
    });
    expect(onChanged).not.toHaveBeenCalled();
    expect(onUnconfirmed).not.toHaveBeenCalled();
    expect(onDenied).not.toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function));
  });

  it('UNCONFIRMED: an untyped approve error requires an explicit unknown result', async () => {
    vi.spyOn(client, 'adminOfflineApproveDevice').mockRejectedValue(new Error('socket closed raw detail'));
    const onChanged = vi.fn();
    const onUnconfirmed = vi.fn();
    const onDenied = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: '', canWrite: true, onChanged, onUnconfirmed, onDenied,
    });
    await fireEvent.click(page.getByLabelText(/approve offline.*alice/i));
    await vi.waitFor(() => expect(onUnconfirmed).toHaveBeenCalledTimes(1));
    const message = onUnconfirmed.mock.calls[0][0];
    expect(typeof message).toBe('string');
    expect(message.length).toBeGreaterThan(0);
    expect(message).not.toMatch(/socket closed|raw detail/i);
    expect(onChanged).not.toHaveBeenCalled();
    expect(onDenied).not.toHaveBeenCalled();
    const alerts = page.getAllByRole('alert').map((el) => el.textContent ?? '').join(' ');
    expect(alerts).not.toMatch(/socket closed|raw detail/i);
    const statuses = page.queryAllByRole('status').map((el) => el.textContent ?? '').join(' ');
    expect(statuses).not.toMatch(/approved offline mail/i);
  });

  it('UNCONFIRMED: an interrupted deny network reply requires an explicit unknown result', async () => {
    vi.spyOn(client, 'adminOfflineDenyDevice').mockRejectedValue(new TypeError('Failed to fetch'));
    const onChanged = vi.fn();
    const onUnconfirmed = vi.fn();
    const onDenied = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: '', canWrite: true, onChanged, onUnconfirmed, onDenied,
    });
    await fireEvent.click(page.getByLabelText(/deny offline.*alice/i));
    await fireEvent.click(page.getByRole('button', { name: /^deny$/i }));
    await vi.waitFor(() => expect(onUnconfirmed).toHaveBeenCalledTimes(1));
    expect(onChanged).not.toHaveBeenCalled();
    expect(onDenied).not.toHaveBeenCalled();
    const alerts = page.getAllByRole('alert').map((el) => el.textContent ?? '').join(' ');
    expect(alerts).not.toMatch(/failed to fetch/i);
    const statuses = page.queryAllByRole('status').map((el) => el.textContent ?? '').join(' ');
    expect(statuses).not.toMatch(/denied offline mail/i);
  });

  it('READ-ONLY (canWrite omitted): shows identification without mutable controls or Enter actions', async () => {
    await expectReadOnlySurface();
  });

  it('READ-ONLY (canWrite=false): shows identification without mutable controls or Enter actions', async () => {
    await expectReadOnlySurface(false);
  });

  it('READ-ONLY HISTORY: denied row renders status and wipe state without write controls', () => {
    const page = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'denied', wipe_requested: true })],
      loading: false, error: '',
    });
    expect(page.getByText(/^denied$/i)).toBeTruthy();
    expect(page.getByText(/^wipe pending$/i)).toBeTruthy();
    expect(page.queryByRole('button', { name: actionButtons })).toBeNull();
  });

  it('EMAIL FALLBACK: absent or blank email identifies the user by id in rows and accessible actions', async () => {
    vi.spyOn(client, 'adminOfflineApproveDevice').mockResolvedValue(undefined);
    const onChanged = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [
        dev({ id: 5, user_id: 7, user_email: undefined, device_name: 'Alice MacBook' }),
        dev({ id: 6, user_id: 8, user_email: '', device_name: 'Bob Pixel', platform: 'ios' }),
      ],
      loading: false, error: '', canWrite: true, onChanged,
    });

    expect(page.getAllByText(/user #7/i).length).toBeGreaterThan(0);
    expect(page.getAllByText(/user #8/i).length).toBeGreaterThan(0);

    const approveButtons = page.getAllByRole('button', { name: /approve offline/i });
    const aliceApprove = approveButtons.find((b) => /alice macbook/i.test(accessibleLabel(b)));
    const bobApprove = approveButtons.find((b) => /bob pixel/i.test(accessibleLabel(b)));
    expect(aliceApprove).toBeTruthy();
    expect(bobApprove).toBeTruthy();
    expect(accessibleLabel(aliceApprove!)).toMatch(/user #7/i);
    expect(accessibleLabel(bobApprove!)).toMatch(/user #8/i);

    await fireEvent.click(aliceApprove!);
    await vi.waitFor(() => {
      const statuses = page.queryAllByRole('status').map((el) => el.textContent ?? '').join(' ');
      expect(statuses).toMatch(/approved offline mail for user #7/i);
    });
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it('EMPTY NAME: approves and denies a pending device through its Device #id fallback', async () => {
    const approve = vi.spyOn(client, 'adminOfflineApproveDevice').mockResolvedValue(undefined);
    const deny = vi.spyOn(client, 'adminOfflineDenyDevice').mockResolvedValue(undefined);
    const onChanged = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [dev({ device_name: '', user_email: undefined })],
      loading: false, error: '', canWrite: true, onChanged,
    });

    expect(page.getAllByText(/device.*#?5/i).length).toBeGreaterThan(0);
    expect(page.getAllByText(/user #7/i).length).toBeGreaterThan(0);

    const approveButton = page.getByRole('button', { name: /approve offline/i }) as HTMLButtonElement;
    const denyButton = page.getByRole('button', { name: /deny offline/i }) as HTMLButtonElement;
    for (const button of [approveButton, denyButton]) {
      expect(button.disabled || button.getAttribute('aria-disabled') === 'true').toBe(false);
    }
    expect(accessibleLabel(approveButton)).toMatch(/device #5/i);
    expect(accessibleLabel(approveButton)).toMatch(/user #7/i);
    expect(accessibleLabel(denyButton)).toMatch(/device #5/i);
    expect(accessibleLabel(denyButton)).toMatch(/user #7/i);

    await fireEvent.click(approveButton);
    await vi.waitFor(() => expect(approve).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function)));
    expect(onChanged).toHaveBeenCalledTimes(1);
    await vi.waitFor(() => {
      const statuses = page.queryAllByRole('status').map((el) => el.textContent ?? '').join(' ');
      expect(statuses).toMatch(/approved offline mail for user #7/i);
    });

    await fireEvent.click(page.getByRole('button', { name: /deny offline/i }));
    const dialog = page.getByRole('dialog');
    await fireEvent.click(within(dialog).getByRole('button', { name: /^deny$/i }));
    await vi.waitFor(() => expect(deny).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function)));
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalledTimes(2));
  });

  it('EMPTY NAME: revoke and wipe type-to-confirm accept the Device #id fallback', async () => {
    const revoke = vi.spyOn(client, 'adminOfflineRevokeDevice').mockResolvedValue(undefined);
    const wipe = vi.spyOn(client, 'adminOfflineWipeDevice').mockResolvedValue(undefined);
    const page = render(DeviceApprovalQueue, {
      devices: [dev({ device_name: '', user_email: undefined, offline_approval: 'approved' })],
      loading: false, error: '', canWrite: true,
    });

    await fireEvent.click(page.getByRole('button', { name: /revoke offline/i }));
    const revokeDialog = page.getByRole('dialog');
    const revokeConfirm = within(revokeDialog).getByRole('button', { name: /revoke & wipe/i });
    expect(revokeConfirm.getAttribute('aria-disabled')).toBe('true');
    await fireEvent.input(within(revokeDialog).getByLabelText(/type the device name/i), {
      target: { value: 'Device #5' },
    });
    expect(revokeConfirm.getAttribute('aria-disabled')).toBe('false');
    await fireEvent.click(revokeConfirm);
    await vi.waitFor(() => expect(revoke).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function)));

    await fireEvent.click(page.getByRole('button', { name: /remote wipe/i }));
    const wipeDialog = page.getByRole('dialog');
    const wipeConfirm = within(wipeDialog).getByRole('button', { name: /wipe this device/i });
    expect(wipeConfirm.getAttribute('aria-disabled')).toBe('true');
    await fireEvent.input(within(wipeDialog).getByLabelText(/confirm device name to wipe/i), {
      target: { value: 'Device #5' },
    });
    expect(wipeConfirm.getAttribute('aria-disabled')).toBe('false');
    await fireEvent.click(wipeConfirm);
    await vi.waitFor(() => expect(wipe).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function)));
  });

  it('PAGE CLAMP: clamps to the last valid page when the authoritative queue shrinks', async () => {
    const many = Array.from({ length: 26 }, (_, i) => dev({
      id: i + 1, user_id: i + 10, user_email: `u${i + 1}@example.test`, device_name: `d${i + 1}`,
    }));
    const page = render(DeviceApprovalQueue, {
      devices: many, loading: false, error: '', pageSize: 25,
    });
    expect(page.getByText(/showing 25 of 26/i)).toBeTruthy();
    const nav = page.getByRole('navigation', { name: /pagination/i });
    const navButtons = within(nav).getAllByRole('button');
    await fireEvent.click(navButtons[navButtons.length - 1]);
    await vi.waitFor(() => expect(page.getByText('d26')).toBeTruthy());

    await page.rerender({ devices: many.slice(0, 25), loading: false, error: '', pageSize: 25 });
    await vi.waitFor(() => {
      expect(page.getByText('d1')).toBeTruthy();
      expect(page.queryByText('d26')).toBeNull();
    });
  });

  it('A11Y: focusable controls carry the focus-ring token (focus-visible not removed)', () => {
    const { getByLabelText } = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: '', canWrite: true,
    });
    const btn = getByLabelText(/approve offline.*alice/i);
    btn.focus();
    expect(getComputedStyle(btn).getPropertyValue('box-shadow') || btn.className).toBeTruthy();
  });

  it('EDGE 47-char: a long device name keeps its full value in accessible text and type-to-confirm matches the full name', async () => {
    const long = 'Alice-Engineering-MacBook-Pro-16-inch-M3-Max-2026';
    vi.spyOn(client, 'adminOfflineRevokeDevice').mockResolvedValue(undefined);
    const page = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved', device_name: long })],
      loading: false, error: '', canWrite: true,
    });
    const full = page.getByText(long, { exact: false });
    expect(full.textContent).toContain(long);
    const reachable = full.closest<HTMLElement>('[tabindex], button, a, [role="button"]') ?? full;
    reachable.focus();
    expect(document.activeElement).toBe(reachable);

    await fireEvent.click(page.getByRole('button', { name: /revoke offline/i }));
    const confirm = page.getByRole('button', { name: /revoke & wipe/i }) as HTMLButtonElement;
    await fireEvent.input(page.getByLabelText(/type the device name/i), { target: { value: long.slice(0, 30) } });
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    await fireEvent.input(page.getByLabelText(/type the device name/i), { target: { value: long } });
    expect(confirm.getAttribute('aria-disabled')).toBe('false');
  });

  it('WIPE: confirm button stays disabled until device name is typed exactly', async () => {
    const { getByRole, getByLabelText } = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved' })], loading: false, error: '', canWrite: true,
    });
    await fireEvent.click(getByRole('button', { name: /remote wipe.*alice/i }));
    const confirm = getByRole('button', { name: /wipe this device/i }) as HTMLButtonElement;
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    await fireEvent.input(getByLabelText(/confirm device name to wipe/i), { target: { value: 'Alice MacBook' } });
    expect(confirm.getAttribute('aria-disabled')).toBe('false');
  });

  it('WIPE: calls adminOfflineWipeDevice on confirm and shows toast', async () => {
    const wipe = vi.spyOn(client, 'adminOfflineWipeDevice').mockResolvedValue(undefined);
    const onChanged = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved' })],
      loading: false, error: '', canWrite: true, onChanged,
    });
    await fireEvent.click(page.getByRole('button', { name: /remote wipe.*alice/i }));
    await fireEvent.input(page.getByLabelText(/confirm device name to wipe/i), { target: { value: 'Alice MacBook' } });
    await fireEvent.click(page.getByRole('button', { name: /wipe this device/i }));
    await vi.waitFor(() => {
      expect(wipe).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function));
      expect(onChanged).toHaveBeenCalledTimes(1);
    });
  });

  it('WIPE EDGE 47-char: full label required for type-to-confirm (truncated does not enable)', async () => {
    const long = 'Alice-Engineering-MacBook-Pro-16-inch-M3-Max-2026';
    const { getByRole, getByLabelText } = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved', device_name: long })],
      loading: false, error: '', canWrite: true,
    });
    await fireEvent.click(getByRole('button', { name: /remote wipe/i }));
    const confirm = getByRole('button', { name: /wipe this device/i }) as HTMLButtonElement;
    await fireEvent.input(getByLabelText(/confirm device name to wipe/i), { target: { value: long.slice(0, 30) } });
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    await fireEvent.input(getByLabelText(/confirm device name to wipe/i), { target: { value: long } });
    expect(confirm.getAttribute('aria-disabled')).toBe('false');
  });

  it('WIPE A11Y: initial focus is on Cancel, not danger Confirm', async () => {
    const { getByRole } = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved' })], loading: false, error: '', canWrite: true,
    });
    await fireEvent.click(getByRole('button', { name: /remote wipe.*alice/i }));
    const cancel = getByRole('button', { name: /^cancel$/i });
    const confirm = getByRole('button', { name: /wipe this device/i });
    await vi.waitFor(() => expect(document.activeElement).toBe(cancel));
    expect(document.activeElement).not.toBe(confirm);
  });

  it('WIPE: wipe_pending badge shown for revoked device with wipe_requested', () => {
    const { getByText } = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'revoked', wipe_requested: true })], loading: false, error: '',
    });
    expect(getByText(/wipe pending/i)).toBeTruthy();
  });

  it('WIPE: wiped badge shown when wipe_acked_at is set', () => {
    const { getByText } = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'revoked', wipe_requested: true, wipe_acked_at: '2026-06-27T00:00:00Z' })],
      loading: false, error: '',
    });
    expect(getByText(/wiped/i)).toBeTruthy();
  });

  it.each([
    { label: 'wipe queued', overrides: { wipe_requested: true }, badge: /wipe pending/i },
    { label: 'wipe acknowledged', overrides: { wipe_acked_at: '2026-06-27T00:00:00Z' }, badge: /wiped/i },
  ])('APPROVED HISTORY ($label): preserves the wipe badge with canWrite and blocks a repeat wipe', ({ overrides, badge }) => {
    const wipe = vi.spyOn(client, 'adminOfflineWipeDevice').mockResolvedValue(undefined);
    const page = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved', ...overrides })],
      loading: false, error: '', canWrite: true,
    });
    expect(page.getByText(badge)).toBeTruthy();
    expect(page.queryByRole('button', { name: /remote wipe/i })).toBeNull();
    expect(wipe).not.toHaveBeenCalled();
  });
  it('WIPE announce: success toast text matches wipe_requested key', async () => {
    vi.spyOn(client, 'adminOfflineWipeDevice').mockResolvedValue(undefined);
    const page = render(DeviceApprovalQueue, {
      devices: [dev({ offline_approval: 'approved' })], loading: false, error: '', canWrite: true,
    });
    await fireEvent.click(page.getByRole('button', { name: /remote wipe.*alice/i }));
    await fireEvent.input(page.getByLabelText(/confirm device name to wipe/i), { target: { value: 'Alice MacBook' } });
    await fireEvent.click(page.getByRole('button', { name: /wipe this device/i }));
    await vi.waitFor(() => {
      const statuses = page.getAllByRole('status');
      expect(statuses.some((el) => /remote wipe requested/i.test(el.textContent ?? ''))).toBe(true);
    });
  });

  it('REDUCED-MOTION: keeps the row until an authoritative empty read and applies no delayed removal animation', async () => {
    vi.stubGlobal('matchMedia', (q: string) => ({
      matches: /prefers-reduced-motion: reduce/.test(q), media: q,
      addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false,
    }));
    let resolveAction: () => void = () => {};
    const action = new Promise<void>((resolve) => { resolveAction = resolve; });
    vi.spyOn(client, 'adminOfflineApproveDevice').mockReturnValue(action);
    const onChanged = vi.fn();
    const page = render(DeviceApprovalQueue, {
      devices: [dev()], loading: false, error: '', canWrite: true, onChanged,
    });

    expect(page.getByText('alice@corp.example')).toBeTruthy();
    await fireEvent.click(page.getByLabelText(/approve offline.*alice/i));
    expect(page.queryByText('alice@corp.example')).toBeTruthy();
    expect(onChanged).not.toHaveBeenCalled();

    resolveAction();
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
    expect(page.queryByText('alice@corp.example')).toBeTruthy();

    await page.rerender({ devices: [], loading: false, error: '', canWrite: true, onChanged });
    await vi.waitFor(() => expect(page.queryByText('alice@corp.example')).toBeNull());
  });

  it('keeps focus and rejects repeated gestures or dismissal during a denial', async () => {
    let reject: (reason: Error) => void = () => {};
    const deny = vi.spyOn(client, 'adminOfflineDenyDevice')
      .mockImplementationOnce(() => new Promise<void>((_resolve, fail) => { reject = fail; }));
    const view = render(DeviceApprovalQueue, {
      devices: [dev()], canWrite: true, loading: false, error: ''
    });
    await fireEvent.click(view.getByRole('button', { name: /deny offline/i }));
    const dialog = view.getByRole('dialog');
    const cancel = within(dialog).getByRole('button', { name: /^cancel$/i });
    await vi.waitFor(() => expect(cancel).toHaveFocus());
    const submit = within(dialog).getByRole('button', { name: /^deny$/i });
    await fireEvent.click(submit);
    await vi.waitFor(() => expect(dialog).toHaveFocus());
    expect(within(dialog).queryByRole('button', { name: /^close$/i })).toBeNull();
    await fireEvent.keyDown(dialog, { key: 'Escape' });
    const backdrop = dialog.parentElement;
    if (!backdrop) throw new Error('missing backdrop');
    await fireEvent.mouseDown(backdrop);
    submit.click();
    expect(deny).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function));
    expect(view.getByRole('dialog')).toBeVisible();
    reject(typedConflict());
    expect(await within(dialog).findByRole('alert')).toBeVisible();
    await vi.waitFor(() => expect(cancel).toHaveFocus());
  });
  it('late caller change before resolution invalidates the trailing guard and suppresses the outcome', async () => {
    let resolveAction: () => void = () => {};
    const action = new Promise<void>((resolve) => { resolveAction = resolve; });
    let guard: (() => boolean) | undefined;
    const approve = vi.spyOn(client, 'adminOfflineApproveDevice').mockImplementation(
      (_id: number, stillCurrent?: () => boolean) => {
        guard = stillCurrent;
        return action;
      },
    );
    const onChanged = vi.fn();
    const onUnconfirmed = vi.fn();
    const onDenied = vi.fn();
    const onBusyChange = vi.fn();
    const props = {
      devices: [dev()], loading: false, error: '', canWrite: true,
      isCurrent: () => true, onChanged, onUnconfirmed, onDenied, onBusyChange,
    };
    const page = render(DeviceApprovalQueue, props);
    await fireEvent.click(page.getByLabelText(/approve offline.*alice/i));
    expect(approve).toHaveBeenCalledExactlyOnceWith(5, expect.any(Function));
    expect(typeof guard).toBe('function');
    expect(guard?.()).toBe(true);

    await page.rerender({ ...props, isCurrent: () => false });
    expect(guard?.()).toBe(false);

    resolveAction();
    await vi.waitFor(() => expect(onBusyChange).toHaveBeenLastCalledWith(false));
    expect(onChanged).not.toHaveBeenCalled();
    expect(onUnconfirmed).not.toHaveBeenCalled();
    expect(onDenied).not.toHaveBeenCalled();
    const statuses = page.queryAllByRole('status').map((el) => el.textContent ?? '').join(' ');
    expect(statuses).not.toMatch(/approved offline mail/i);
  });
});

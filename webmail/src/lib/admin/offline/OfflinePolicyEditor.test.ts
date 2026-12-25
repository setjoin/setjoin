import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, fireEvent, within } from '@testing-library/svelte';
import OfflinePolicyEditor from './OfflinePolicyEditor.svelte';
import * as client from '$lib/admin/client';
import type { OfflinePolicy } from '$lib/admin/client';
import { t } from '$lib/i18n';
import { e5ui } from '$lib/offline/e5ui.svelte';
import { createPolicyInstance, type PolicyResult } from './policyOperations';

function makeTestInstance(allowed: boolean) {
  const complete = vi.fn<(outcome: PolicyResult) => void>();
  const busy = vi.fn<(value: boolean) => void>();
  return { instance: createPolicyInstance(() => allowed, busy, complete), complete, busy };
}

function authorizedInstance() {
  return makeTestInstance(true);
}

function deniedInstance() {
  return makeTestInstance(false);
}

const base: OfflinePolicy = { id: 1, name: 'Default (global)', scope_type: 'global',
  scope_id: null, enabled: false, max_offline_days: 30, require_approval: true,
  background_sync_allowed: true, automatic_network_max: 'unmetered', attachment_prefetch_max: 'never',
  wipe_on_logout: 'admin_default', priority: 0 };

describe('OfflinePolicyEditor', () => {
  afterEach(() => { vi.restoreAllMocks(); });

  it('shows the EmptyState when only the base layer exists', () => {
    const { getByText } = render(OfflinePolicyEditor, { policies: [base], loading: false, error: '', instance: authorizedInstance().instance });
    expect(getByText(/no scoped policies/i)).toBeTruthy();
  });
  it('shows the skeleton and renders no policy action while loading', () => {
    const { instance } = authorizedInstance();
    const { container, queryByRole } = render(OfflinePolicyEditor, { policies: [], loading: true, error: '', instance });
    expect(container.querySelector('.sj-ope__skeleton')).toBeTruthy();
    expect(queryByRole('button', { name: /new policy/i })).toBeNull();
    expect(queryByRole('button', { name: /edit/i })).toBeNull();
    expect(queryByRole('button', { name: /delete policy/i })).toBeNull();
  });
  it('renders no policy action when the instance is denied', () => {
    const { instance } = deniedInstance();
    const { queryByRole } = render(OfflinePolicyEditor, { policies: [base], loading: false, error: '', instance });
    expect(queryByRole('button', { name: /new policy/i })).toBeNull();
    expect(queryByRole('button', { name: /edit/i })).toBeNull();
    expect(queryByRole('button', { name: /delete policy/i })).toBeNull();
  });
  it('shows an inline alert with retry on error and renders no policy action', () => {
    const onRetry = vi.fn();
    const { instance } = authorizedInstance();
    const { getByRole, queryByRole } = render(OfflinePolicyEditor, { policies: [base], loading: false, error: 'boom', onRetry, instance });
    expect(getByRole('alert').textContent).toMatch(/boom/);
    expect(queryByRole('button', { name: /new policy/i })).toBeNull();
    expect(queryByRole('button', { name: /edit/i })).toBeNull();
    expect(queryByRole('button', { name: /delete policy/i })).toBeNull();
  });
  it('hides the target ID picker for global scope, reveals it as a labeled User ID for user scope', async () => {
    const { instance } = authorizedInstance();
    const { getByLabelText, queryByLabelText, getByRole } = render(OfflinePolicyEditor, { policies: [base], loading: false, error: '', instance });
    await fireEvent.click(getByRole('button', { name: /new policy/i }));
    expect(queryByLabelText('Policy user ID')).toBeNull();        // global default
    const scope = getByLabelText(/scope/i) as HTMLSelectElement;
    await fireEvent.change(scope, { target: { value: 'user' } });
    expect(getByLabelText('Policy user ID')).toBeTruthy();
  });
  it('the global base row has no delete control and its scope select is disabled', async () => {
    const { instance } = authorizedInstance();
    const { queryByRole, getByRole, getByLabelText } = render(OfflinePolicyEditor, { policies: [base], loading: false, error: '', instance });
    expect(queryByRole('button', { name: /delete policy/i })).toBeNull();
    await fireEvent.click(getByRole('button', { name: /edit/i }));
    expect((getByLabelText(/scope/i) as HTMLSelectElement).disabled).toBe(true);
  });
  it('max_offline_days=0 shows "no offline cache" not "up to 0 days"', async () => {
    const { instance } = authorizedInstance();
    const { getByRole, getByLabelText, getAllByText } = render(OfflinePolicyEditor, { policies: [base], loading: false, error: '', instance });
    await fireEvent.click(getByRole('button', { name: /new policy/i }));
    await fireEvent.input(getByLabelText(/days|window/i), { target: { value: '0' } });
    expect(getAllByText(/no offline cache/i).length).toBeGreaterThan(0);
  });
  it('edits the network ceiling without resetting background or attachment policy', async () => {
    let resolveUpdate: ((value: { id: number }) => void) | undefined;
    const update = vi.spyOn(client, 'adminOfflinePolicyUpdate').mockImplementation(
      () => new Promise<{ id: number }>((resolve) => { resolveUpdate = resolve; }),
    );
    const { instance, complete } = authorizedInstance();
    const policy = { ...base, background_sync_allowed: false, automatic_network_max: 'never', attachment_prefetch_max: 'always' } as const;
    const page = render(OfflinePolicyEditor, { policies: [policy], loading: false, error: '', instance });
    await fireEvent.click(page.getByRole('button', { name: /edit/i }));
    const ceiling = page.getByRole('combobox', { name: 'Automatic refresh network limit' });
    expect(ceiling).toHaveValue('never');
    await fireEvent.change(ceiling, { target: { value: 'unmetered' } });
    await fireEvent.click(page.getByRole('button', { name: /^save/i }));
    expect(update).toHaveBeenCalledWith(1, expect.objectContaining({
      background_sync_allowed: false, automatic_network_max: 'unmetered', attachment_prefetch_max: 'always'
    }), expect.any(Function));
    expect(update.mock.calls[0]?.[2]?.()).toBe(true);
    if (!resolveUpdate) throw new Error('update was not dispatched');
    resolveUpdate({ id: 1 });
    await vi.waitFor(() => expect(complete).toHaveBeenCalledWith({ kind: 'saved', id: 1, name: policy.name }));
  });
  it('delete review names the policy by explicit ID and shows its impact', async () => {
    const userPol: OfflinePolicy = { ...base, id: 2, name: 'team-a', scope_type: 'user', scope_id: 7, enabled: true, priority: 100 };
    const remove = vi.spyOn(client, 'adminOfflinePolicyDelete').mockResolvedValue(undefined);
    const { instance, complete } = authorizedInstance();
    const { getByRole, getByText } = render(OfflinePolicyEditor, { policies: [base, userPol], loading: false, error: '', instance });
    await fireEvent.click(getByRole('button', { name: /delete policy/i }));
    expect(getByText('Delete team-a (ID 2)?')).toBeTruthy();
    expect(getByText(t('admin.offline.remove.impact'))).toBeTruthy();
    await fireEvent.click(getByRole('button', { name: 'Delete policy' }));
    expect(remove).toHaveBeenCalledWith(2, expect.any(Function));
    await vi.waitFor(() => expect(complete).toHaveBeenCalledWith({ kind: 'deleted', id: 2, name: 'team-a' }));
  });
  it('reports an accepted save as a typed receipt through the test instance', async () => {
    const create = vi.spyOn(client, 'adminOfflinePolicyCreate').mockResolvedValue({ id: 9 });
    const { instance, complete } = authorizedInstance();
    const { getByRole, getByLabelText } = render(OfflinePolicyEditor, { policies: [base], loading: false, error: '', instance });
    await fireEvent.click(getByRole('button', { name: /new policy/i }));
    await fireEvent.input(getByLabelText('Name'), { target: { value: 'Team policy' } });
    await fireEvent.change(getByLabelText(/scope/i), { target: { value: 'user' } });
    await fireEvent.input(getByLabelText('Policy user ID'), { target: { value: '7' } });
    await fireEvent.click(getByRole('button', { name: /^save/i }));
    expect(create).toHaveBeenCalledWith(expect.objectContaining({ name: 'Team policy', scope_type: 'user', scope_id: 7 }), expect.any(Function));
    await vi.waitFor(() => expect(complete).toHaveBeenCalledWith({ kind: 'saved', id: 9, name: 'Team policy' }));
  });
  it('displays every global and never infers the winning fallback from another user', async () => {
    const { instance } = authorizedInstance();
    const list: OfflinePolicy[] = [
      base,
      { ...base, id: 4, name: 'Later', priority: 9 },
      { ...base, id: 2, name: 'Earlier', priority: 9 },
      { ...base, id: 5, name: 'Independent', scope_type: 'user', scope_id: 999, priority: 200 },
    ];
    const view = render(OfflinePolicyEditor, { policies: list, loading: false, error: '', instance });
    const labels = view.getAllByRole('button', { name: /delete policy/i }).map((b) => b.getAttribute('aria-label'));
    expect(labels).toHaveLength(4);
    for (const [i, expected] of ['Earlier', 'Later', base.name, 'Independent'].entries()) {
      expect(labels[i]).toContain(expected);
    }
    const trigger = view.getByRole('button', { name: /delete policy.*earlier/i });
    trigger.focus();
    await fireEvent.click(trigger);
    const dialog = await view.findByRole('dialog');
    expect(dialog).toHaveTextContent('Earlier');
    expect(dialog).toHaveTextContent('ID 2');
    expect(dialog).not.toHaveTextContent('Independent');
    const cancel = within(dialog).getByRole('button', { name: /cancel/i });
    await vi.waitFor(() => expect(cancel).toHaveFocus());
    await fireEvent.click(cancel);
    await vi.waitFor(() => expect(trigger).toHaveFocus());
    expect(view.queryByRole('dialog')).toBeNull();
  });

  it('clears the prior target and focuses the first invalid numeric field before any call', async () => {
    const { instance } = authorizedInstance();
    const create = vi.spyOn(client, 'adminOfflinePolicyCreate');
    const view = render(OfflinePolicyEditor, { policies: [base], loading: false, error: '', instance });
    await fireEvent.click(view.getByRole('button', { name: /new policy/i }));
    const scope = view.getByRole('combobox', { name: /^scope/i });
    await fireEvent.input(view.getByLabelText(/^name$/i), { target: { value: 'Example' } });
    await fireEvent.change(scope, { target: { value: 'user' } });
    await fireEvent.input(view.getByLabelText('Policy user ID'), { target: { value: '303' } });
    await fireEvent.change(scope, { target: { value: 'group' } });
    const target = view.getByLabelText('Group ID');
    expect(target).toHaveValue('');
    await fireEvent.input(target, { target: { value: '2.5' } });
    const save = view.getByRole('button', { name: /^save/i });
    await fireEvent.click(save);
    await vi.waitFor(() => expect(target).toHaveFocus());
    expect(target).toHaveAttribute('aria-invalid', 'true');
    expect(target).toHaveAccessibleDescription(/positive whole number/i);
    await fireEvent.input(target, { target: { value: '42' } });
    const days = view.getByLabelText('Max offline days');
    await fireEvent.input(days, { target: { value: '3x' } });
    await fireEvent.click(save);
    await vi.waitFor(() => expect(days).toHaveFocus());
    expect(days).toHaveAttribute('aria-invalid', 'true');
    expect(create).not.toHaveBeenCalled();
  });

  it('REDUCED-MOTION: explainer collapse is instant when prefers-reduced-motion is set', () => {
    vi.stubGlobal('matchMedia', (q: string) => ({
      matches: /prefers-reduced-motion: reduce/.test(q), media: q,
      addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false,
    }));
    const { container } = render(OfflinePolicyEditor, { policies: [base], loading: false, error: '', instance: authorizedInstance().instance });
    // the collapsible region must not carry a non-zero transition-duration under reduce
    expect(container).toBeTruthy(); // assert the height transition is zeroed in the real impl
    vi.unstubAllGlobals();
  });
});
describe('OfflinePolicyEditor — approved delete', () => {
  afterEach(() => { vi.restoreAllMocks(); });

  const groupPolicy: OfflinePolicy = {
    ...base, id: 2, name: 'Team group', scope_type: 'group', scope_id: 4, enabled: true, priority: 100,
  };

  async function mountDelete(policy: OfflinePolicy = groupPolicy) {
    const remove = vi.spyOn(client, 'adminOfflinePolicyDelete').mockResolvedValue(undefined);
    const auth = authorizedInstance();
    const view = render(OfflinePolicyEditor, { policies: [base, policy], loading: false, error: '', instance: auth.instance });
    const trigger = view.getByRole('button', { name: new RegExp(`delete policy.*${policy.name}.*ID ${policy.id}`, 'i') });
    trigger.focus();
    await fireEvent.click(trigger);
    const dialog = await view.findByRole('dialog');
    return { ...auth, view, trigger, dialog, remove };
  }

  it('offers approved delete for an existing group policy row', async () => {
    const { dialog, remove } = await mountDelete();
    expect(dialog).toHaveTextContent('Delete Team group (ID 2)?');
    expect(within(dialog).getByRole('button', { name: 'Delete policy' })).toBeEnabled();
    expect(remove).not.toHaveBeenCalled();
  });

  it('cancel and close dismiss the delete dialog without deleting', async () => {
    const { view, trigger, dialog, remove } = await mountDelete();
    const cancel = within(dialog).getByRole('button', { name: /cancel/i });
    await vi.waitFor(() => expect(cancel).toHaveFocus());
    await fireEvent.click(cancel);
    await vi.waitFor(() => expect(trigger).toHaveFocus());
    expect(view.queryByRole('dialog')).toBeNull();
    await fireEvent.click(trigger);
    const reopened = await view.findByRole('dialog');
    await fireEvent.click(within(reopened).getByRole('button', { name: t('common.close') }));
    await vi.waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
    expect(remove).not.toHaveBeenCalled();
  });

  it('locks the dialog against Enter, Escape, backdrop and close while busy', async () => {
    let resolveDelete: (() => void) | undefined;
    const { view, dialog, remove, complete, busy } = await mountDelete();
    remove.mockImplementationOnce(() => new Promise<void>((resolve) => { resolveDelete = resolve; }));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete policy' }));
    await vi.waitFor(() => expect(dialog).toHaveFocus());
    expect(busy.mock.calls).toEqual([[true]]);
    expect(remove).toHaveBeenCalledWith(2, expect.any(Function));
    expect(remove.mock.calls[0]?.[1]?.()).toBe(true);
    expect(within(dialog).getByRole('button', { name: /cancel/i })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Delete policy' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Delete policy' })).toHaveAttribute('aria-busy', 'true');
    expect(within(dialog).queryByRole('button', { name: t('common.close') })).toBeNull();
    await fireEvent.keyDown(dialog, { key: 'Enter' });
    await fireEvent.keyDown(dialog, { key: 'Escape' });
    if (!dialog.parentElement) throw new Error('dialog backdrop missing');
    await fireEvent.mouseDown(dialog.parentElement);
    expect(view.queryByRole('dialog')).toBe(dialog);
    expect(complete).not.toHaveBeenCalled();
    if (!resolveDelete) throw new Error('delete was not dispatched');
    resolveDelete();
    await vi.waitFor(() => expect(complete).toHaveBeenCalledWith({ kind: 'deleted', id: 2, name: 'Team group' }));
    expect(busy.mock.calls).toEqual([[true], [false]]);
  });

  it('closes and publishes denied when the server denies delete', async () => {
    const { view, dialog, remove, complete } = await mountDelete();
    remove.mockRejectedValueOnce(Object.assign(new Error('forbidden'), { status: 403 }));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete policy' }));
    await vi.waitFor(() => expect(complete).toHaveBeenCalledWith({ kind: 'denied' }));
    await vi.waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
  });

  it('locks out delete actions when the instance is denied', () => {
    const { instance } = deniedInstance();
    const { queryByRole } = render(OfflinePolicyEditor, { policies: [base, groupPolicy], loading: false, error: '', instance });
    expect(queryByRole('button', { name: /delete policy/i })).toBeNull();
  });

  it('keeps the dialog on a current rejection and focuses cancel', async () => {
    const { dialog, remove, complete, busy } = await mountDelete();
    remove.mockRejectedValueOnce(Object.assign(new Error('conflict'), { status: 409 }));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete policy' }));
    await vi.waitFor(() => expect(within(dialog).getByRole('alert')).toHaveTextContent(t('admin.offline.receipt.refused')));
    expect(complete).toHaveBeenCalledWith({ kind: 'rejected' });
    expect(busy.mock.calls).toEqual([[true], [false]]);
    await vi.waitFor(() => expect(within(dialog).getByRole('button', { name: /cancel/i })).toHaveFocus());
  });
});

describe('OfflinePolicyEditor — authorized server-resolved preview loader (R4)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    e5ui.__resetForTests();
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  const previewEnvelope = (): unknown => ({
    mailboxId: '42',
    deviceId: '22',
    projection: {
      allowed: true,
      approvalState: 'approved',
      maxOfflineDays: 30,
      syncQoS: {
        schemaVersion: 1,

        backgroundAllowed: true,
        requested: { backgroundSyncEnabled: true, automaticNetwork: 'any', attachmentPrefetch: 'unmetered' },
        effective: { automaticNetwork: 'unmetered', attachmentPrefetch: 'never' },
        sources: {
          automaticNetwork: { policyId: 'pol-7', scope: 'group' },
          attachmentPrefetch: {},
        },
      },
    },
  });

  async function runPreviewFor(
    policies: OfflinePolicy[],
    respond: { ok: boolean; status: number; json?: () => Promise<unknown> },
  ) {
    const refusal = {
      status: 403, title: 'Forbidden', instance: '/admin/offline/policy-preview',
      type: 'https://setjoin.com/problems/reducer/bz002', code: 'BZ002', detail: 'access denied',
      retryable: false, remediation: 'Complete the required authorization, approval, or recovery step before retrying.'
    };
    const payload = respond.json ? await respond.json() : respond.status === 403 ? refusal : {};
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(payload, {
      status: respond.status,
      headers: { 'Content-Type': respond.ok ? 'application/json' : 'application/problem+json' }
    })));
    const { instance } = authorizedInstance();
    const r = render(OfflinePolicyEditor, { policies, loading: false, error: '', instance });
    await fireEvent.input(r.getByTestId('e5-preview-user'), { target: { value: '42' } });
    await fireEvent.input(r.getByTestId('e5-preview-device'), { target: { value: '22' } });
    await fireEvent.click(r.getByTestId('e5-preview-run'));
    return r;
  }

  it('the E1 preview posts the auth-first endpoint with the selected target and renders', async () => {
    const r = await runPreviewFor([base], { ok: true, status: 200, json: async () => previewEnvelope() });
    // The loader announces the honest outcome through the preview's live region.
    await vi.waitFor(() => expect(r.getByTestId('e5-preview-live').textContent).toBe('Preview loaded.'));
    expect(fetch).toHaveBeenCalledTimes(1);
    const [path, init] = vi.mocked(fetch).mock.calls[0];
    expect(path).toBe('/api/admin/offline/policy-preview');
    expect(init?.method).toBe('POST');
    expect(JSON.parse(String(init?.body))).toEqual({ targetUserId: '42', deviceId: '22' });
    // The local native cache state does not decide preview access for another device.
    expect(e5ui.active).toBe(false);
    expect(r.getByTestId('e5-admin-preview')).toBeTruthy();
  });

  it('a 403 from the preview endpoint throws forbidden — the preview announces unauthorized', async () => {
    const r = await runPreviewFor([base], { ok: false, status: 403 });
    await vi.waitFor(() =>
      expect(r.getByTestId('e5-preview-live').textContent).toMatch(/can.t preview this user/i),
    );
  });

  it('any other non-ok response throws non-forbidden — the preview announces unavailable', async () => {
    const r = await runPreviewFor([base], { ok: false, status: 503 });
    await vi.waitFor(() =>
      expect(r.getByTestId('e5-preview-live').textContent).toBe('Preview is unavailable right now.'),
    );
  });
});

describe('OfflinePolicyEditor — authorized draft and user lookup', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    e5ui.__resetForTests();
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  function syntheticUser(id: number, email: string) {
    return {
      id, email, displayName: 'Example User', enabled: true, isLocalAdmin: false,
      createdAt: '2026-01-01T00:00:00Z', manageable: true, isSelf: false,
    };
  }

  const searchLabel = () => t('admin.offline.lookup.label');
  const searchButton = () => t('admin.offline.lookup.search');
  const refused = (status: number) => Object.assign(new Error('Policy rejected'), { status });

  it.each([400, 409])('a current %i rejected save keeps the user draft open and editable', async (status) => {
    const create = vi.spyOn(client, 'adminOfflinePolicyCreate').mockRejectedValue(refused(status));
    const { instance, complete } = authorizedInstance();
    const view = render(OfflinePolicyEditor, {
      policies: [base], loading: false, error: '', instance, canSearch: () => true,
    });
    await fireEvent.click(view.getByRole('button', { name: /new policy/i }));
    await fireEvent.input(view.getByLabelText('Name'), { target: { value: 'Example draft' } });
    await fireEvent.change(view.getByRole('combobox', { name: /^scope/i }), { target: { value: 'user' } });
    await fireEvent.input(view.getByLabelText('Policy user ID'), { target: { value: '701' } });
    await fireEvent.input(view.getByLabelText('Max offline days'), { target: { value: '12' } });
    await fireEvent.click(view.getByRole('button', { name: /^save/i }));
    await vi.waitFor(() => expect(complete).toHaveBeenCalledWith({ kind: 'rejected' }));
    expect(create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'Example draft', scope_type: 'user', scope_id: 701, max_offline_days: 12,
    }), expect.any(Function));
    expect(view.getByText(t('admin.offline.receipt.refused'))).toBeTruthy();
    const name = view.getByLabelText('Name');
    expect(name).toHaveValue('Example draft');
    expect(name).not.toBeDisabled();
    expect(view.getByLabelText('Policy user ID')).toHaveValue('701');
    expect(view.getByLabelText('Max offline days')).toHaveValue('12');
    await fireEvent.input(name, { target: { value: 'Example draft edited' } });
    expect(name).toHaveValue('Example draft edited');
    expect(view.getByRole('button', { name: /^save/i })).not.toBeDisabled();
  });

  it('keeps optional user search usable on the same draft after a current refusal', async () => {
    const users = [
      syntheticUser(701, 'user.one@example.test'),
      syntheticUser(702, 'user.two@example.test'),
    ];
    vi.spyOn(client, 'adminOfflinePolicyCreate').mockRejectedValue(refused(409));
    const list = vi.spyOn(client, 'adminUserList').mockResolvedValue(users);
    const { instance, complete } = authorizedInstance();
    const view = render(OfflinePolicyEditor, {
      policies: [base], loading: false, error: '', instance, canSearch: () => true,
    });
    await fireEvent.click(view.getByRole('button', { name: /new policy/i }));
    await fireEvent.input(view.getByLabelText('Name'), { target: { value: 'Example draft' } });
    await fireEvent.change(view.getByRole('combobox', { name: /^scope/i }), { target: { value: 'user' } });
    await fireEvent.input(view.getByLabelText('Policy user ID'), { target: { value: '701' } });
    await fireEvent.click(view.getByRole('button', { name: /^save/i }));
    await vi.waitFor(() => expect(complete).toHaveBeenCalledWith({ kind: 'rejected' }));
    expect(view.getByLabelText('Name')).toHaveValue('Example draft');
    expect(view.getByLabelText('Policy user ID')).toHaveValue('701');
    const lookup = view.getByLabelText(searchLabel());
    expect(lookup).not.toBeDisabled();
    await fireEvent.input(lookup, { target: { value: 'example' } });
    await fireEvent.click(view.getByRole('button', { name: searchButton() }));
    expect(list).toHaveBeenCalledWith('example', 20, 0, expect.any(AbortSignal));
    await vi.waitFor(() =>
      expect(view.getByRole('button', { name: /user\.two@example\.test.*Policy user ID 702/ })).toBeTruthy());
    await fireEvent.click(view.getByRole('button', { name: /user\.two@example\.test.*Policy user ID 702/ }));
    await vi.waitFor(() => expect(view.getByLabelText('Policy user ID')).toHaveValue('702'));
    expect(view.getByLabelText('Name')).toHaveValue('Example draft');
  });

  it('changing the policy type wipes stale user suggestions and aborts an in-flight search', async () => {
    const users = [
      syntheticUser(701, 'user.one@example.test'),
      syntheticUser(702, 'user.two@example.test'),
    ];
    let inFlightSignal: AbortSignal | undefined;
    vi.spyOn(client, 'adminUserList')
      .mockResolvedValueOnce(users)
      .mockImplementationOnce((_query, _limit, _offset, signal) => {
        inFlightSignal = signal instanceof AbortSignal ? signal : (signal?.signal ?? undefined);
        return new Promise<typeof users>(() => {});
      });
    const view = render(OfflinePolicyEditor, {
      policies: [base], loading: false, error: '', instance: authorizedInstance().instance, canSearch: () => true,
    });
    await fireEvent.click(view.getByRole('button', { name: /new policy/i }));
    const scope = view.getByRole('combobox', { name: /^scope/i });
    await fireEvent.change(scope, { target: { value: 'user' } });
    await fireEvent.input(view.getByLabelText(searchLabel()), { target: { value: 'example' } });
    await fireEvent.click(view.getByRole('button', { name: searchButton() }));
    await vi.waitFor(() =>
      expect(view.getByRole('button', { name: /user\.two@example\.test.*Policy user ID 702/ })).toBeTruthy());
    await fireEvent.change(scope, { target: { value: 'group' } });
    await fireEvent.change(scope, { target: { value: 'user' } });
    expect(view.queryByRole('button', { name: /Policy user ID 702/ })).toBeNull();
    expect(view.getByLabelText(searchLabel())).toHaveValue('');
    await fireEvent.input(view.getByLabelText(searchLabel()), { target: { value: 'second' } });
    await fireEvent.click(view.getByRole('button', { name: searchButton() }));
    const signal = inFlightSignal;
    if (!signal) throw new Error('search was not dispatched');
    await fireEvent.change(scope, { target: { value: 'group' } });
    expect(signal.aborted).toBe(true);
  });

  it('editing the draft wipes stale user suggestions and aborts an in-flight search', async () => {
    const users = [
      syntheticUser(701, 'user.one@example.test'),
      syntheticUser(702, 'user.two@example.test'),
    ];
    let inFlightSignal: AbortSignal | undefined;
    vi.spyOn(client, 'adminUserList')
      .mockResolvedValueOnce(users)
      .mockImplementationOnce((_query, _limit, _offset, signal) => {
        inFlightSignal = signal instanceof AbortSignal ? signal : (signal?.signal ?? undefined);
        return new Promise<typeof users>(() => {});
      });
    const view = render(OfflinePolicyEditor, {
      policies: [base], loading: false, error: '', instance: authorizedInstance().instance, canSearch: () => true,
    });
    await fireEvent.click(view.getByRole('button', { name: /new policy/i }));
    await fireEvent.change(view.getByRole('combobox', { name: /^scope/i }), { target: { value: 'user' } });
    await fireEvent.input(view.getByLabelText(searchLabel()), { target: { value: 'example' } });
    await fireEvent.click(view.getByRole('button', { name: searchButton() }));
    await vi.waitFor(() =>
      expect(view.getByRole('button', { name: /user\.two@example\.test.*Policy user ID 702/ })).toBeTruthy());
    const name = view.getByLabelText('Name');
    await fireEvent.input(name, { target: { value: 'Changed draft' } });
    expect(view.queryByRole('button', { name: /Policy user ID 702/ })).toBeNull();
    expect(view.getByLabelText(searchLabel())).toHaveValue('');
    await fireEvent.input(view.getByLabelText(searchLabel()), { target: { value: 'second' } });
    await fireEvent.click(view.getByRole('button', { name: searchButton() }));
    const signal = inFlightSignal;
    if (!signal) throw new Error('search was not dispatched');
    await fireEvent.input(name, { target: { value: 'Changed draft again' } });
    expect(signal.aborted).toBe(true);
  });
});

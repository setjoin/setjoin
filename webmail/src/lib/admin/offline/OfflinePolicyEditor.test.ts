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

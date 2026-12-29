import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';

const api = vi.hoisted(() => ({ registry: vi.fn(), projects: vi.fn(), runs: vi.fn(), createProject: vi.fn(), createRun: vi.fn(), transitionRun: vi.fn(), decision: vi.fn(), attest: vi.fn(), resolve: vi.fn(), audit: vi.fn(), publish: vi.fn(), delete: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
  adminExchangeRegistry: api.registry,
  adminExchangeProjects: api.projects,
  adminExchangeRuns: api.runs,
  adminCreateExchangeProject: api.createProject,
  adminCreateExchangeRun: api.createRun,
  adminExchangeDecision: api.decision,
  adminExchangeTransitionRun: api.transitionRun,
  adminExchangeAttest: api.attest,
  adminExchangeResolveClaims: api.resolve,
  adminExchangeAudit: api.audit,
  adminExchangePublish: api.publish,
  adminExchangeDelete: api.delete,
}));
import Page from './+page.svelte';

const registry = { schemaVersion: 'setjoin.exchange.projection/v1', registryVersion: 1, catalogVersion: 1, sourceDigest: 'b'.repeat(64), capabilities: [{ id: 'EX-CALENDAR-VISIBILITY', category: 'calendar', outcome: { zh: '日历忙闲可见性', en: 'Calendar visibility' }, mappingMaximum: 'native', claimMaximum: 'experimental', phaseImpacts: [] }], supportCells: [{ id: 'EX2019-ONPREM-INITIAL', productFamily: 'Exchange 2019', topology: 'on_premises', admission: 'unassessed', digest: 'a'.repeat(64), collectorVersion: '1' }] };
const project = { id: 9, domainId: 1, name: 'Project nine', state: 'active', retentionUntil: null, createdAt: '2026-08-23T00:00:00Z', updatedAt: '2026-08-23T00:00:00Z' };
const secondProject = { ...project, id: 10, name: 'Project ten' };
const run = { id: 17, projectId: 9, generation: 2, state: 'partial', supportCellId: 'EX2019-ONPREM-INITIAL', supportCellDigest: 'a'.repeat(64), registryVersion: 1, registryDigest: 'b'.repeat(64), catalogVersion: 1, collectorVersion: '1', errorCode: null, createdAt: '2026-08-23T00:00:00Z', updatedAt: '2026-08-23T00:00:00Z', completedAt: null };
const historicalRun = { ...run, id: 14, generation: 1, state: 'ready' };
const secondRun = { ...run, id: 31, projectId: 10, generation: 1, state: 'failed' };
const resolution = { run_id: 17, run_generation: 2, projection_digest: 'd'.repeat(64) };
const auditFor = (runId: number) => ({ claims: [{ run_id: runId }], attestations: [], publications: [], evidence: [{ run_id: runId }, { run_id: runId }] });
const permissions = ['exchange.assessment.read', 'exchange.assessment.audit', 'exchange.assessment.decide'];
function grant(perms = permissions) {
  jmapSession.update((current) => {
    if (!current) throw new Error('Expected a mounted member session');
    return { ...current, capabilities: { ...current.capabilities,
      'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: perms } }
    } };
  });
}

function replaceJmapSession() {
  jmapSession.update((current) => {
    if (!current) throw new Error('Expected a mounted member session');
    return { ...current, username: 'successor@example.test' };
  });
}
let mounted: { unmount: () => void } | null = null;
async function mount() {
  mounted = await renderAsUser(Page, {}, { isAdmin: true, userId: 71 });
  grant();
  await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#17 · partial'));
  await fireEvent.click(screen.getByRole('button', { name: 'Documents' }));
}

beforeEach(() => {
  resetStores(); vi.clearAllMocks(); setLocale('en'); sessionResolved.set(true);
  api.registry.mockResolvedValue(registry);
  api.projects.mockResolvedValue([project, secondProject]);
  api.runs.mockImplementation((projectId: number) => Promise.resolve(projectId === 10 ? [secondRun] : [run, historicalRun]));
});
afterEach(() => { mounted?.unmount(); mounted = null; resetStores(); sessionResolved.set(false); });

describe('Exchange T52 assessment selection', () => {
  it('starts in English with latest and historical runs and reads audit only on demand', async () => {
    await mount();
    expect(screen.getByRole('combobox', { name: 'Project' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#17 · partial');
    expect(screen.getByRole('button', { name: 'Mappings' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Documents' })).toBeInTheDocument();
    expect(api.audit).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Resolve claim snapshot' })).toBeEnabled();
    const runSelect = screen.getByRole('combobox', { name: 'Run' });
    await fireEvent.change(runSelect, { target: { value: '14' } });
    await waitFor(() => expect(runSelect).toHaveDisplayValue('#14 · ready'));
    api.audit.mockResolvedValue(auditFor(14));
    await fireEvent.click(screen.getByRole('button', { name: 'View audit' }));
    await waitFor(() => expect(api.audit).toHaveBeenCalledTimes(1));
    expect(api.audit.mock.calls[0]?.[0]).toBe(14);
    expect(await screen.findByText('1 claim snapshot(s) · 2 evidence row(s)')).toBeInTheDocument();
  });

  it('commits resolution before reading audit and shows the receipt', async () => {
    const { promise, resolve } = Promise.withResolvers<typeof resolution>();
    api.resolve.mockReturnValueOnce(promise);
    api.audit.mockResolvedValue(auditFor(17));
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    await waitFor(() => expect(api.resolve).toHaveBeenCalledTimes(1));
    expect(api.resolve.mock.calls[0]?.[0]).toBe(17);
    expect(api.resolve.mock.calls[0]?.[1]).toBe(2);
    expect(api.audit).not.toHaveBeenCalled();
    resolve(resolution);
    await waitFor(() => expect(api.audit).toHaveBeenCalledTimes(1));
    expect(api.audit.mock.calls[0]?.[0]).toBe(17);
    expect(await screen.findByText('Claim snapshot resolved')).toBeInTheDocument();
    expect(await screen.findByText('1 claim snapshot(s) · 2 evidence row(s)')).toBeInTheDocument();
  });

  it('keeps the resolution notice when audit is forbidden and hides evidence', async () => {
    api.resolve.mockResolvedValue(resolution);
    api.audit.mockRejectedValueOnce(Object.assign(new Error('Forbidden'), { status: 403 }));
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    expect(await screen.findByText('Claim snapshot resolved')).toBeInTheDocument();
    await waitFor(() => expect(api.audit).toHaveBeenCalledTimes(1));
    expect(await screen.findByRole('alert')).toHaveTextContent(/audit/i);
    expect(screen.queryByText('1 claim snapshot(s) · 2 evidence row(s)')).not.toBeInTheDocument();
  });

  it('rechecks audit alone after a committed resolution and a read outage', async () => {
    api.resolve.mockResolvedValue(resolution);
    api.audit.mockRejectedValueOnce(new Error('raw provider detail')).mockResolvedValueOnce(auditFor(17));
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    expect(await screen.findByRole('alert')).not.toHaveTextContent('raw provider detail');
    expect(screen.getByText('Claim snapshot resolved')).toBeVisible();
    await fireEvent.click(screen.getByRole('button', { name: 'View audit' }));
    expect(await screen.findByText('1 claim snapshot(s) · 2 evidence row(s)')).toBeVisible();
    expect(api.resolve).toHaveBeenCalledTimes(1);
    expect(api.audit).toHaveBeenCalledTimes(2);
  });

  it('ignores a late audit after switching to another run and project', async () => {
    const { promise, resolve } = Promise.withResolvers<ReturnType<typeof auditFor>>();
    api.audit.mockReturnValueOnce(promise);
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'View audit' }));
    await waitFor(() => expect(api.audit).toHaveBeenCalledTimes(1));
    await fireEvent.change(screen.getByRole('combobox', { name: 'Run' }), { target: { value: '14' } });
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#14 · ready'));
    await fireEvent.change(screen.getByRole('combobox', { name: 'Project' }), { target: { value: '10' } });
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#31 · failed'));
    resolve(auditFor(17));
    await promise;
    await tick();
    expect(api.audit).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('1 claim snapshot(s) · 2 evidence row(s)')).not.toBeInTheDocument();
  });

  it('drops missing runs after a failed switch and retries explicitly', async () => {
    api.runs.mockReset();
    api.runs.mockResolvedValueOnce([run, historicalRun]).mockRejectedValueOnce(new Error('Run lookup failed')).mockResolvedValueOnce([secondRun]);
    await mount();
    await fireEvent.change(screen.getByRole('combobox', { name: 'Project' }), { target: { value: '10' } });
    const retry = await screen.findByRole('button', { name: 'Retry' });
    expect(screen.queryByDisplayValue('#17 · partial')).not.toBeInTheDocument();
    expect(api.runs).toHaveBeenCalledTimes(2);
    await fireEvent.click(retry);
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#31 · failed'));
    expect(api.runs).toHaveBeenCalledTimes(3);
  });

  it('cancels a pending decision confirmation with Escape', async () => {
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'Mappings' }));
    await fireEvent.change(screen.getByRole('combobox', { name: 'Capability' }), { target: { value: 'EX-CALENDAR-VISIBILITY' } });
    await fireEvent.input(screen.getByRole('textbox', { name: 'Reason' }), { target: { value: 'Synthetic rationale' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Record decision' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('Project nine');
    expect(dialog).toHaveTextContent('#17');
    await fireEvent.keyDown(dialog, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.decision).not.toHaveBeenCalled();
  });

  it('does not read audit when the context expires between resolve and audit', async () => {
    const { promise, resolve } = Promise.withResolvers<typeof resolution>();
    api.resolve.mockReturnValueOnce(promise);
    api.audit.mockResolvedValue(auditFor(17));
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    await waitFor(() => expect(api.resolve).toHaveBeenCalledTimes(1));
    await fireEvent.change(screen.getByRole('combobox', { name: 'Run' }), { target: { value: '14' } });
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#14 · ready'));
    await fireEvent.change(screen.getByRole('combobox', { name: 'Project' }), { target: { value: '10' } });
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#31 · failed'));
    resolve(resolution);
    await promise;
    await tick();
    expect(api.audit).not.toHaveBeenCalled();
    expect(screen.queryByText('1 claim snapshot(s) · 2 evidence row(s)')).not.toBeInTheDocument();
  });
  async function mountWithDelete() {
    mounted = await renderAsUser(Page, {}, { isAdmin: true, userId: 71 });
    grant([...permissions, 'exchange.assessment.delete']);
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#17 · partial'));
    await fireEvent.click(screen.getByRole('button', { name: 'Documents' }));
  }

  async function prepareDecision(options: { decision?: 'accepted' | 'waived'; reason?: string; waiver?: string } = {}) {
    await fireEvent.click(screen.getByRole('button', { name: 'Mappings' }));
    await fireEvent.change(screen.getByRole('combobox', { name: 'Capability' }), { target: { value: 'EX-CALENDAR-VISIBILITY' } });
    if (options.decision) await fireEvent.change(screen.getByRole('combobox', { name: 'Decision' }), { target: { value: options.decision } });
    if (options.waiver !== undefined) await fireEvent.input(screen.getByLabelText('Waiver expiry (UTC)'), { target: { value: options.waiver } });
    await fireEvent.input(screen.getByRole('textbox', { name: 'Reason' }), { target: { value: options.reason ?? 'Synthetic rationale' } });
  }

  it('fails closed when a run read belongs to another project', async () => {
    await mount();
    api.runs.mockResolvedValueOnce([run]);
    await fireEvent.change(screen.getByRole('combobox', { name: 'Project' }), { target: { value: '10' } });
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
    expect(api.runs).toHaveBeenLastCalledWith(10, expect.anything());
    expect(screen.queryByDisplayValue('#17 · partial')).not.toBeInTheDocument();
  });

  it('cancels a reviewed decision after same-turn grant loss and restore', async () => {
    await mount();
    await prepareDecision();
    await fireEvent.click(screen.getByRole('button', { name: 'Record decision' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    grant([]); grant(permissions);
    await tick();
    expect(screen.queryByRole('button', { name: 'Confirm decision' })).toBeNull();
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.decision).not.toHaveBeenCalled();
  });

  it('skips the post-ack reload when the source changes during a decision', async () => {
    const { promise, resolve } = Promise.withResolvers<Record<string, unknown>>();
    api.decision.mockReturnValueOnce(promise);
    await mount();
    await prepareDecision();
    await fireEvent.click(screen.getByRole('button', { name: 'Record decision' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Confirm decision' }));
    await waitFor(() => expect(api.decision).toHaveBeenCalledTimes(1));
    const loads = api.runs.mock.calls.length;
    await fireEvent.change(screen.getByRole('combobox', { name: 'Run' }), { target: { value: '14' } });
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#14 · ready'));
    resolve({ run_id: 17, capability_id: 'EX-CALENDAR-VISIBILITY', outcome_mapping: 'native', decision: 'accepted' });
    await promise; await tick();
    expect(api.runs).toHaveBeenCalledTimes(loads);
    expect(screen.queryByText(/decision (recorded|saved|submitted|accepted|committed)/i)).not.toBeInTheDocument();
  });

  it('submits exact artifact, run and project deletion scopes', async () => {
    api.delete.mockImplementation(async (project_id, payload) => ({ project_id, scope: payload.scope, run_id: payload.runId ?? null, artifact_id: payload.artifactId ?? null }));
    await mountWithDelete();
    await fireEvent.click(await screen.findByRole('button', { name: 'Settings' }));
    const cases = [
      { scope: 'artifact', artifact: '42', reason: 'Synthetic artifact removal', expected: { scope: 'artifact', runId: 17, artifactId: 42, reason: 'Synthetic artifact removal' } },
      { scope: 'run', reason: 'Synthetic run removal', expected: { scope: 'run', runId: 17, reason: 'Synthetic run removal' } },
      { scope: 'project', reason: 'Synthetic project removal', expected: { scope: 'project', reason: 'Synthetic project removal' } },
    ] as const;
    for (const [index, item] of cases.entries()) {
      await fireEvent.change(await screen.findByRole('combobox', { name: 'Scope' }), { target: { value: item.scope } });
      if ('artifact' in item) await fireEvent.input(screen.getByRole('textbox', { name: /artifact/i }), { target: { value: item.artifact } });
      await fireEvent.input(screen.getByRole('textbox', { name: /reason/i }), { target: { value: item.reason } });
      await fireEvent.click(screen.getByRole('button', { name: /request/i }));
      const review = await screen.findByRole('dialog');
      expect(review).toHaveTextContent('Project nine');
      expect(review).toHaveTextContent('#17');
      if (item.scope === 'project') {
        expect(review).toHaveTextContent(/entire project/i);
        expect(review).toHaveTextContent(/all runs are affected/i);
      }
      await fireEvent.click(await screen.findByRole('button', { name: /confirm/i }));
      await waitFor(() => expect(api.delete).toHaveBeenCalledTimes(index + 1));
      expect(api.delete.mock.calls[index]?.[0]).toBe(9);
      expect(api.delete.mock.calls[index]?.[1]).toEqual(item.expected);
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
      expect(await screen.findByText('Deletion requested')).toBeInTheDocument();
    }
  });

  it('discards an artifact deletion review after its run context changes', async () => {
    await mountWithDelete();
    await fireEvent.click(await screen.findByRole('button', { name: 'Settings' }));
    await fireEvent.change(await screen.findByRole('combobox', { name: 'Scope' }), { target: { value: 'artifact' } });
    await fireEvent.input(screen.getByRole('textbox', { name: /artifact/i }), { target: { value: '42' } });
    await fireEvent.input(screen.getByRole('textbox', { name: /reason/i }), { target: { value: 'Synthetic stale removal' } });
    await fireEvent.click(screen.getByRole('button', { name: /request/i }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    await fireEvent.change(screen.getByRole('combobox', { name: 'Project' }), { target: { value: '10' } });
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#31 · failed'));
    expect(screen.queryByRole('button', { name: 'Confirm deletion request' })).toBeNull();
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(api.delete).not.toHaveBeenCalled();
  });

  it('rejects a malformed projection digest and recovers through explicit retry', async () => {
    api.resolve.mockResolvedValueOnce({ ...resolution, projection_digest: 'malformed' }).mockResolvedValueOnce(resolution);
    api.audit.mockResolvedValue(auditFor(17));
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
    expect(api.audit).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#17 · partial'));
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    await waitFor(() => expect(api.audit).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('Claim snapshot resolved')).toBeInTheDocument();
  });

  it('blocks an uncertain resolution read until an explicit retry', async () => {
    api.resolve.mockRejectedValueOnce(new Error('Synthetic outage')).mockResolvedValueOnce(resolution);
    api.audit.mockResolvedValue(auditFor(17));
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
    expect(api.audit).not.toHaveBeenCalled();
    expect(screen.queryByText('Claim snapshot resolved')).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#17 · partial'));
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    await waitFor(() => expect(api.audit).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('Claim snapshot resolved')).toBeInTheDocument();
  });

  it('keeps the historical run through an uncertain resolution and a failed retry read', async () => {
    await mount();
    await fireEvent.change(screen.getByRole('combobox', { name: 'Run' }), { target: { value: '14' } });
    api.resolve.mockRejectedValueOnce(new Error('Synthetic outage'));
    api.runs.mockRejectedValueOnce(new Error('Run lookup failed'));
    api.audit.mockResolvedValueOnce(auditFor(14));
    await fireEvent.click(screen.getByRole('button', { name: 'Resolve claim snapshot' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(api.runs).toHaveBeenCalledTimes(2));
    await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#14 · ready'));
    await fireEvent.click(screen.getByRole('button', { name: 'View audit' }));
    expect(api.audit.mock.calls[0]?.[0]).toBe(14);
    expect(api.resolve).toHaveBeenCalledTimes(1);
  });

  it('allows a retry after a rejected decision', async () => {
    api.decision.mockRejectedValueOnce(Object.assign(new Error('Synthetic rejection'), { status: 400 })).mockResolvedValueOnce({ run_id: 17, capability_id: 'EX-CALENDAR-VISIBILITY', outcome_mapping: 'native', decision: 'accepted' });
    await mount();
    await prepareDecision();
    await fireEvent.click(screen.getByRole('button', { name: 'Record decision' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Confirm decision' }));
    await waitFor(() => expect(api.decision).toHaveBeenCalledTimes(1));
    const retry = screen.getByRole('button', { name: 'Confirm decision' });
    await waitFor(() => expect(retry).toBeEnabled());
    await fireEvent.click(retry);
    await waitFor(() => expect(api.decision).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(await screen.findByText(/decision (recorded|saved|submitted|accepted|committed)/i)).toBeInTheDocument();
  });

  it('rejects an expired waiver and submits the corrected UTC ISO instant', async () => {
    api.decision.mockResolvedValue({ run_id: 17, outcome_mapping: 'native', capability_id: 'EX-CALENDAR-VISIBILITY', decision: 'waived' });
    await mount();
    await prepareDecision({ decision: 'waived', reason: 'Synthetic waiver', waiver: '2000-01-01T00:00' });
    const record = screen.getByRole('button', { name: 'Record decision' });
    expect(record).toBeDisabled();
    expect(screen.getByRole('alert')).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Waiver expiry (UTC)'), { target: { value: '2099-01-02T03:04' } });
    await waitFor(() => expect(record).toBeEnabled());
    await fireEvent.click(record);
    await fireEvent.click(await screen.findByRole('button', { name: 'Confirm decision' }));
    await waitFor(() => expect(api.decision).toHaveBeenCalledTimes(1));
    expect(api.decision.mock.calls[0]?.[0]).toBe(17);
    expect(api.decision.mock.calls[0]?.[1]).toEqual({ expectedGeneration: 2, capabilityId: 'EX-CALENDAR-VISIBILITY', outcomeMapping: 'native', decision: 'waived', reason: 'Synthetic waiver', waiverExpiresAt: '2099-01-02T03:04:00.000Z' });
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(await screen.findByText(/decision (recorded|saved|submitted|accepted|committed)/i)).toBeInTheDocument();
  });

  it('enforces the non-whitespace UTF-8 byte maximum on the decision reason', async () => {
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'Mappings' }));
    await fireEvent.change(screen.getByRole('combobox', { name: 'Capability' }), { target: { value: 'EX-CALENDAR-VISIBILITY' } });
    const reason = screen.getByRole('textbox', { name: 'Reason' });
    await fireEvent.input(reason, { target: { value: 'é'.repeat(1025) } });
    expect(screen.getByRole('button', { name: 'Record decision' })).toBeDisabled();
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    await fireEvent.input(reason, { target: { value: 'é'.repeat(1024) } });
    await waitFor(() => expect(screen.getByRole('button', { name: 'Record decision' })).toBeEnabled());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('does not admit a decision for an unsupported run state', async () => {
    api.runs.mockResolvedValue([{ ...run, state: 'failed' }]);
    mounted = await renderAsUser(Page, {}, { isAdmin: true, userId: 71 });
    grant();
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#17 · failed'));
    await fireEvent.click(screen.getByRole('button', { name: 'Documents' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Mappings' }));
    expect(screen.queryByRole('combobox', { name: 'Capability' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Record decision' })).not.toBeInTheDocument();
  });

  it('clears an assessment detail and ignores its stale audit after an equal-grant JMAP actor replacement', async () => {
    const { promise, resolve } = Promise.withResolvers<ReturnType<typeof auditFor>>();
    api.audit.mockResolvedValueOnce(auditFor(17)).mockReturnValueOnce(promise);
    await mount();
    await fireEvent.click(screen.getByRole('button', { name: 'View audit' }));
    expect(await screen.findByText('1 claim snapshot(s) · 2 evidence row(s)')).toBeVisible();
    await fireEvent.click(screen.getByRole('button', { name: 'View audit' }));
    await waitFor(() => expect(api.audit).toHaveBeenCalledTimes(2));
    replaceJmapSession();
    await waitFor(() => expect(screen.queryByText('1 claim snapshot(s) · 2 evidence row(s)')).not.toBeInTheDocument());
    resolve(auditFor(17));
    await promise;
    await tick();
    expect(api.audit).toHaveBeenCalledTimes(2);
    expect(screen.queryByText('1 claim snapshot(s) · 2 evidence row(s)')).not.toBeInTheDocument();
  });
});

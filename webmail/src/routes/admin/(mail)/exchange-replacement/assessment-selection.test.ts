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
let mounted: { unmount: () => void } | null = null;
async function mount() {
  mounted = await renderAsUser(Page, {}, { isAdmin: true, userId: 71 });
  grant();
  await fireEvent.click(await screen.findByRole('button', { name: 'Documents' }));
  await waitFor(() => expect(screen.getByRole('combobox', { name: 'Run' })).toHaveDisplayValue('#17 · partial'));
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
});

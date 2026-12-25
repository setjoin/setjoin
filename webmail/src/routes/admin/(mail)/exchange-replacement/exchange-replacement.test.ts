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
  adminCreateExchangeRun: api.createRun, adminExchangeDecision: api.decision,
  adminExchangeTransitionRun: api.transitionRun,
  adminExchangeAttest: api.attest, adminExchangeResolveClaims: api.resolve,
  adminExchangeAudit: api.audit, adminExchangePublish: api.publish, adminExchangeDelete: api.delete,
}));
import Page from './+page.svelte';

const guarded = expect.objectContaining({ signal: expect.any(AbortSignal), stillCurrent: expect.any(Function) });
const registry = {
  schemaVersion: 'setjoin.exchange.projection/v1', registryVersion: 1, catalogVersion: 1, sourceDigest: 'b'.repeat(64),
  capabilities: [{ id: 'EX-CALENDAR-VISIBILITY', category: 'calendar', outcome: { zh: '日历忙闲可见性', en: 'Calendar visibility' }, mappingMaximum: 'native', claimMaximum: 'experimental', phaseImpacts: [] }],
  supportCells: [{ id: 'EX2019-ONPREM-INITIAL', productFamily: 'Exchange 2019', topology: 'on_premises', admission: 'unassessed', digest: 'a'.repeat(64), collectorVersion: '1' }],
};
const project = { id: 9, domainId: 1, name: '华东 Exchange', state: 'active', retentionUntil: null, createdAt: '2026-08-23T00:00:00Z', updatedAt: '2026-08-23T00:00:00Z' };
const run = { id: 17, projectId: 9, generation: 2, state: 'partial', supportCellId: 'EX2019-ONPREM-INITIAL', supportCellDigest: 'a'.repeat(64), registryVersion: 1, registryDigest: 'b'.repeat(64), catalogVersion: 1, collectorVersion: '1', errorCode: null, createdAt: '2026-08-23T00:00:00Z', updatedAt: '2026-08-23T00:00:00Z', completedAt: null };

function grant(perms = ['exchange.assessment.read','exchange.assessment.audit']) {
  jmapSession.update((current) => {
    if (!current) throw new Error('Expected a mounted member session');
    return { ...current, capabilities: { ...current.capabilities,
      'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: perms } }
    } };
  });
}

describe('Exchange replacement unified admin page', () => {
  beforeEach(() => {
    resetStores();
    sessionResolved.set(true);
    setLocale('zh');
    vi.clearAllMocks();
    api.registry.mockResolvedValue(registry);
    api.projects.mockResolvedValue([project]);
    api.runs.mockResolvedValue([run]);
    api.createProject.mockResolvedValue({ id: 10, domain_id: 7 });
    api.createRun.mockResolvedValue({ id: 17, project_id: 9, generation: 2 });
    api.transitionRun.mockResolvedValue({ id: 17, project_id: 9, generation: 3 });
    api.decision.mockResolvedValue({ run_id: 17, capability_id: 'EX-CALENDAR-VISIBILITY', decision: 'waived', outcome_mapping: 'alternative' });
    api.attest.mockResolvedValue({ run_id: 17, kind: 'completeness', subject_digest: 'c'.repeat(64) });
    api.resolve.mockResolvedValue({ run_id: 17, run_generation: 2, projection_digest: 'd'.repeat(64) });
    api.publish.mockResolvedValue({ run_id: 17, projection_digest: 'd'.repeat(64) });
    api.delete.mockImplementation(async (project_id, input) => ({ project_id, scope: input.scope, run_id: input.runId ?? null, artifact_id: input.artifactId ?? null }));
  });

  afterEach(() => { resetStores(); sessionResolved.set(false); setLocale('en'); });

  it('bounds the project name by UTF-8 bytes, including the valid 128-byte limit', async () => {
    const rendered = await renderAsUser(Page, {}, { isAdmin: true });
    grant(['exchange.assessment.read', 'exchange.assessment.run']);
    await screen.findByText('#17 · partial');
    await fireEvent.click(screen.getByRole('button', { name: '评估运行' }));
    await fireEvent.input(await screen.findByLabelText('域 ID'), { target: { value: '7' } });
    const name = screen.getByLabelText('新项目名称');
    const save = screen.getByRole('button', { name: '创建项目' });
    await fireEvent.input(name, { target: { value: '界'.repeat(43) } });
    expect(save).toBeDisabled();
    expect(name).toHaveAttribute('aria-invalid', 'true');
    await fireEvent.input(name, { target: { value: '界'.repeat(42) + 'ab' } });
    expect(save).toBeEnabled();
    expect(api.createProject).not.toHaveBeenCalled();
    rendered.unmount();
  });

  it('makes no assessment reads without the exact read grant', async () => {
    const rendered = await renderAsUser(Page, {}, { isAdmin: true });
    grant(['exchange.assessment.decide']);
    await tick();
    expect(api.registry).not.toHaveBeenCalled();
    expect(api.projects).not.toHaveBeenCalled();
    expect(api.runs).not.toHaveBeenCalled();
    rendered.unmount();
  });

  it('keeps the V1A warning, three axes, six views and registry-driven outcomes visible', async () => {
    const rendered = await renderAsUser(Page, {}, { isAdmin: true }); grant();
    await waitFor(() => expect(screen.getByText('评估状态')).toBeInTheDocument());
    expect(screen.getByText(/仅用于评估/)).toBeInTheDocument();
    expect(screen.getByText('映射覆盖')).toBeInTheDocument();
    expect(screen.getByText('声明状态')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: /概览|评估运行|功能结果|映射|文档|设置/ })).toHaveLength(6);
    await fireEvent.click(screen.getByRole('button', { name: '功能结果' }));
    expect(screen.getByText('日历忙闲可见性')).toBeInTheDocument();
    expect(screen.getByText('EX-CALENDAR-VISIBILITY')).toBeInTheDocument();
    await fireEvent.change(screen.getByLabelText('文档语言'), { target: { value: 'en' } });
    expect(screen.getByText('Calendar visibility')).toBeInTheDocument();
    rendered.unmount(); resetStores();
  });

  it('shows every permission independently without turning navigation into authorization', async () => {
    const rendered = await renderAsUser(Page, {}, { isAdmin: true }); grant(['exchange.assessment.read']);
    await waitFor(() => expect(screen.getByRole('button', { name: '设置' })).toBeInTheDocument());
    await fireEvent.click(screen.getByRole('button', { name: '设置' }));
    expect(screen.getByText('exchange.assessment.read')).toBeInTheDocument();
    expect(screen.getAllByText('已授予')).toHaveLength(1);
    expect(screen.getAllByText('未授予')).toHaveLength(6);
    rendered.unmount(); resetStores();
  });

  it('renders all 128 independent permission combinations exactly', async () => {
    const keys = ['read','run','decide','attest','audit','publish','delete'].map((name) => `exchange.assessment.${name}`);
    for (let mask = 0; mask < 1 << keys.length; mask += 1) {
      resetStores();
      const granted = keys.filter((_, index) => (mask & (1 << index)) !== 0);
      const rendered = await renderAsUser(Page, {}, { isAdmin: true });
      grant(granted);
      await waitFor(() => expect(screen.getByRole('button', { name: '设置' })).toBeInTheDocument());
      await fireEvent.click(screen.getByRole('button', { name: '设置' }));
      expect(screen.queryAllByText('已授予')).toHaveLength(granted.length);
      expect(screen.queryAllByText('未授予')).toHaveLength(keys.length - granted.length);
      rendered.unmount();
    }
    resetStores();
  }, 60_000);

  it('renders bounded error recovery', async () => {
    api.registry.mockRejectedValueOnce(new Error('registry unavailable'));
    const rendered = await renderAsUser(Page, {}, { isAdmin: true }); grant();
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('无法加载'));
    expect(screen.queryByText(/registry unavailable/)).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: '重试' }));
    await waitFor(() => expect(screen.getByText('评估状态')).toBeInTheDocument());
    rendered.unmount(); resetStores();
  });

  it('executes every permitted assessment mutation with explicit inputs', async () => {
    const permissions = ['read','run','decide','attest','audit','publish','delete'].map((name) => `exchange.assessment.${name}`);
    const audit = { claims: [{ run_id: 17 }], attestations: [{ run_id: 17 }], evidence: [{ run_id: 17 }, { run_id: 17 }], publications: [] };
    api.audit.mockResolvedValue(audit);
    const rendered = await renderAsUser(Page, {}, { isAdmin: true }); grant(permissions);
    await waitFor(() => expect(screen.getByRole('button', { name: '评估运行' })).toBeInTheDocument());

    await fireEvent.click(screen.getByRole('button', { name: '评估运行' }));
    await fireEvent.input(screen.getByLabelText('域 ID'), { target: { value: '7' } });
    await fireEvent.input(screen.getByLabelText('新项目名称'), { target: { value: '华南迁移' } });
    await fireEvent.click(screen.getByRole('button', { name: '创建项目' }));
    await waitFor(() => expect(api.createProject).toHaveBeenCalledWith({ domainId: 7, name: '华南迁移' }, guarded));

    await fireEvent.click(screen.getByRole('button', { name: '新建运行' }));
    await waitFor(() => expect(api.createRun).toHaveBeenCalledWith(9, expect.objectContaining({ supportCellId: 'EX2019-ONPREM-INITIAL' }), guarded));
    await fireEvent.change(await screen.findByLabelText('下一状态'), { target: { value: 'ready' } });
    await fireEvent.click(screen.getByRole('button', { name: '更新运行状态' }));
    await waitFor(() => expect(api.transitionRun).toHaveBeenCalledWith(17, 2, 'ready', undefined, guarded));

    const digestField = await screen.findByLabelText('SHA-256');
    await fireEvent.input(digestField, { target: { value: 'C'.repeat(64) } });
    expect(digestField).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByRole('button', { name: '记录证明' })).toBeDisabled();
    await fireEvent.input(digestField, { target: { value: 'c'.repeat(64) } });
    await fireEvent.click(screen.getByRole('button', { name: '记录证明' }));
    await waitFor(() => expect(api.attest).toHaveBeenCalledWith(17, expect.objectContaining({ kind: 'completeness', subjectDigest: 'c'.repeat(64) }), guarded));

    await fireEvent.click(screen.getByRole('button', { name: '映射' }));
    await fireEvent.change(screen.getByLabelText('功能'), { target: { value: 'EX-CALENDAR-VISIBILITY' } });
    await fireEvent.change(screen.getByLabelText('映射'), { target: { value: 'alternative' } });
    await fireEvent.change(screen.getByLabelText('决定'), { target: { value: 'waived' } });
    await fireEvent.input(screen.getByLabelText('原因'), { target: { value: '客户确认替代流程' } });
    expect(screen.getByRole('button', { name: '记录决定' })).toBeDisabled();
    await fireEvent.input(screen.getByLabelText(/豁免.*UTC/), { target: { value: '2099-02-21T13:46' } });
    await fireEvent.click(screen.getByRole('button', { name: '记录决定' }));
    expect(screen.getByRole('dialog')).toHaveTextContent('华东 Exchange');
    expect(screen.getByRole('dialog')).toHaveTextContent('#17');
    expect(api.decision).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: '确认决定' }));
    await waitFor(() => expect(api.decision).toHaveBeenCalledWith(17, expect.objectContaining({ capabilityId: 'EX-CALENDAR-VISIBILITY', outcomeMapping: 'alternative', decision: 'waived', reason: '客户确认替代流程', waiverExpiresAt: '2099-02-21T13:46:00.000Z' }), guarded));

    await fireEvent.click(screen.getByRole('button', { name: '文档' }));
    await fireEvent.click(screen.getByRole('button', { name: '解析声明快照' }));
    await waitFor(() => expect(api.resolve).toHaveBeenCalledWith(17, 2, guarded));
    expect(await screen.findByText('1 个声明快照 · 2 条证据')).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('投影摘要'), { target: { value: 'd'.repeat(64) } });
    await fireEvent.click(screen.getByRole('button', { name: '发布' }));
    await waitFor(() => expect(api.publish).toHaveBeenCalledWith(17, 'd'.repeat(64), guarded));

    await fireEvent.click(screen.getByRole('button', { name: '设置' }));
    await fireEvent.change(screen.getByLabelText('范围'), { target: { value: 'artifact' } });
    await fireEvent.input(screen.getByLabelText('制品 ID'), { target: { value: '23' } });
    await fireEvent.input(screen.getByLabelText('原因'), { target: { value: '数据主体删除请求' } });
    await fireEvent.click(screen.getByRole('button', { name: '提交删除请求' }));
    expect(screen.getByRole('dialog')).toHaveTextContent('华东 Exchange');
    await fireEvent.click(screen.getByRole('button', { name: '确认删除请求' }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith(9, { scope: 'artifact', runId: 17, artifactId: 23, reason: '数据主体删除请求' }, guarded));

    await fireEvent.change(screen.getByLabelText('范围'), { target: { value: 'project' } });
    await fireEvent.input(screen.getByLabelText('原因'), { target: { value: '项目保留期结束' } });
    await fireEvent.click(screen.getByRole('button', { name: '提交删除请求' }));
    expect(screen.getByRole('dialog')).toHaveTextContent('华东 Exchange');
    await fireEvent.click(screen.getByRole('button', { name: '确认删除请求' }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith(9, { scope: 'project', runId: undefined, artifactId: undefined, reason: '项目保留期结束' }, guarded));
    rendered.unmount(); resetStores();
  });

  it('keeps empty projects and unavailable decisions explicit', async () => {
    api.projects.mockResolvedValue([]);
    api.runs.mockResolvedValue([]);
    const rendered = await renderAsUser(Page, {}, { isAdmin: true }); grant(['exchange.assessment.read']);
    await waitFor(() => expect(screen.getByRole('option', { name: '尚无项目' })).toBeInTheDocument());
    expect(screen.getByRole('combobox', { name: '项目' })).toBeDisabled();
    await fireEvent.click(screen.getByRole('button', { name: '评估运行' }));
    expect(screen.getByText(/尚无运行/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: '映射' }));
    expect(screen.getByText('没有决定权限或可用运行。')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: '设置' }));
    expect(screen.getByText('未选择项目')).toBeInTheDocument();
    rendered.unmount(); resetStores();
  });

  it('keeps the current project runs when an earlier lookup resolves last', async () => {
    const secondProject = { ...project, id: project.id + 1, name: '华南迁移' };
    api.projects.mockResolvedValue([project, secondProject]);
    const currentRun = { ...run, id: 18, state: 'ready' };
    const staleRun = { ...run, id: 31, projectId: secondProject.id, state: 'failed' };
    const { promise: pendingRuns, resolve } = Promise.withResolvers<Array<typeof run>>();
    api.runs.mockResolvedValueOnce([run]).mockReturnValueOnce(pendingRuns).mockResolvedValueOnce([currentRun]);

    const rendered = await renderAsUser(Page, {}, { isAdmin: true }); grant();
    await waitFor(() => expect(screen.getByText('#17 · partial')).toBeInTheDocument());

    const projectSelect = screen.getByRole('combobox', { name: '项目' });
    await fireEvent.change(projectSelect, { target: { value: String(secondProject.id) } });
    await fireEvent.change(projectSelect, { target: { value: String(project.id) } });
    await waitFor(() => expect(screen.getByText('#18 · ready')).toBeInTheDocument());

    try {
      resolve([staleRun]);
      await pendingRuns;
      await tick();
      expect(screen.getByText('#18 · ready')).toBeInTheDocument();
      expect(screen.queryByText('#31 · failed')).not.toBeInTheDocument();
    } finally {
      rendered.unmount();
      resetStores();
    }
  });

  it('clears the old current run immediately while the next project runs are loading', async () => {
    const secondProject = { ...project, id: project.id + 1, name: '华南迁移' };
    api.projects.mockResolvedValue([project, secondProject]);
    const { promise: pendingRuns, resolve } = Promise.withResolvers<Array<typeof run>>();
    api.runs.mockResolvedValueOnce([run]).mockReturnValueOnce(pendingRuns);

    const rendered = await renderAsUser(Page, {}, { isAdmin: true }); grant();
    await waitFor(() => expect(screen.getByText('#17 · partial')).toBeInTheDocument());

    await fireEvent.change(screen.getByRole('combobox', { name: '项目' }), { target: { value: String(secondProject.id) } });

    try {
      expect(screen.queryByText('#17 · partial')).not.toBeInTheDocument();
    } finally {
      resolve([]);
      await pendingRuns;
      rendered.unmount();
      resetStores();
    }
  });
});

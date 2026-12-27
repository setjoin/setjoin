import { tick } from 'svelte';
import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { adminFetch } from '$lib/admin/transport';
import { setLocale, t } from '$lib/i18n';
import { impersonating } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';

vi.mock('$lib/admin/transport', () => ({ adminFetch: vi.fn() }));
const request = vi.mocked(adminFetch);
const feature = {
	key: 'feature.exchange_replacement_assessment', classification: 'known', enabled: true, gatewayEffective: true
};
const registry = {
	schemaVersion: 'setjoin.exchange.projection/v1', registryVersion: 1, sourceDigest: 'a'.repeat(64),
	capabilities: [{
		id: 'calendar', outcome: { en: 'Calendar visibility', zh: '日历可见性' }, mappingMaximum: 'native'
	}],
	supportCells: [{ id: 'EX2019-ONPREM-INITIAL', admission: 'unassessed' }]
};
const grants = ['exchange.assessment.read', 'mail.pipeline', 'system.config'];

function session(permissions = grants, consoles = ['mail', 'system']) {
	return { capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } } };
}

function openPage(overrides: Record<string, unknown> = session()) {
	return renderAsUser(Page, {}, { isAdmin: true }, overrides);
}

const tab = (name: string) => screen.getByRole('tab', { name });

describe('Exchange migration admin page', () => {
	beforeEach(() => {
		resetStores();
		sessionResolved.set(true);
		request.mockReset().mockImplementation(async path => {
			if (path === '/admin/features') return Response.json([feature]);
			if (path === '/admin/exchange-replacement/registry') return Response.json(registry);
			throw new Error('Unexpected admin request');
		});
	});

	afterEach(() => {
		cleanup();
		resetStores();
		impersonating.set(false);
		sessionResolved.set(false);
		setLocale('en');
	});

	it.each([
		['missing read grant', session(['mail.pipeline', 'exchange.assessment.run'])],
		['missing mail console', session(grants, ['system'])],
		['missing feature access', session(grants, ['mail'])],
		['guest', { ...session(), isGuest: true }]
	] as const)('denies %s before reading anything', async (_, overrides) => {
		await openPage(overrides);
		expect(screen.getByRole('alert')).toHaveTextContent(t('admin.transfer.unavailable'));
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(request).not.toHaveBeenCalled();
	});

	it('waits for resolved access and retires the view on impersonation', async () => {
		sessionResolved.set(false);
		await openPage();
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(request).not.toHaveBeenCalled();
		sessionResolved.set(true);
		await screen.findByRole('tablist');
		impersonating.set(true);
		await tick();
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(request).toHaveBeenCalledTimes(2);
	});

	it.each(['enabled', 'gatewayEffective'])('requires the %s switch before reading the registry', async field => {
		request.mockResolvedValueOnce(Response.json([{ ...feature, [field]: false }]));
		await openPage();
		await screen.findByRole('heading', { name: t('admin.unavailable.feature_off.title') });
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(request).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ rows: [] }, { rows: [feature, feature] }, { rows: [{ ...feature, enabled: 'true' }] },
		{ rows: [{ ...feature, classification: 'unknown' }] }
	])('rejects ambiguous or malformed switches %#', async ({ rows }) => {
		request.mockResolvedValueOnce(Response.json(rows));
		await openPage();
		await screen.findByRole('button', { name: t('common.retry') });
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(request).toHaveBeenCalledTimes(1);
	});

	it('limits assessment readers to readiness and keeps registry ceilings out of the assessment', async () => {
		await openPage(session(['exchange.assessment.read', 'backup.read']));
		await screen.findByRole('tablist');
		expect(screen.getAllByRole('tab')).toHaveLength(1);
		expect(screen.getByRole('link', { name: t('admin.assessment.title') })).toHaveAttribute('href', '/admin/exchange-replacement');
		await fireEvent.change(screen.getByLabelText('Support cell'), { target: { value: 'EX2019-ONPREM-INITIAL' } });
		expect(screen.getByText('Unassessed')).toBeVisible();
		expect(screen.queryByText('native')).toBeNull();
		expect(screen.queryByLabelText('Connector name')).toBeNull();
		expect(screen.queryByText('Write fences')).toBeNull();
		expect(screen.queryByText('Exchange mail policies')).toBeNull();
	});

	it('connects the tabs and panels, supports wrapping navigation and exposes no write actions', async () => {
		await openPage();
		const list = await screen.findByRole('tablist', { name: 'Exchange migration' });
		const tabs = within(list).getAllByRole('tab');
		expect(tabs).toHaveLength(5);
		function expectActive(name: string) {
			const selected = tab(name);
			expect(selected).toHaveFocus();
			expect(selected).toHaveAttribute('aria-controls', screen.getByRole('tabpanel', { name }).id);
			for (const item of tabs) {
				expect(item).toHaveAttribute('aria-selected', String(item === selected));
				expect(item.tabIndex).toBe(item === selected ? 0 : -1);
			}
		}
		expect(tab('Readiness')).toHaveAttribute('aria-selected', 'true');
		expect(screen.getByRole('heading', { name: 'Exchange readiness' })).toBeVisible();
		await fireEvent.keyDown(tab('Readiness'), { key: 'ArrowRight' });
		expectActive('Send connector');
		expect(screen.getByLabelText('Connector name')).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull();
		await fireEvent.keyDown(tab('Send connector'), { key: 'ArrowRight' });
		expectActive('Migration batches');
		expect(screen.getByRole('alert')).toHaveTextContent('Batch status and actions are unavailable here.');
		expect(screen.getByRole('link')).toHaveAttribute('href', '/admin/migration');
		expect(screen.queryByText('No migration batches yet.')).toBeNull();
		await fireEvent.keyDown(tab('Migration batches'), { key: 'ArrowRight' });
		expectActive('Cutover & Shadow');
		await fireEvent.keyDown(tab('Cutover & Shadow'), { key: 'ArrowRight' });
		expectActive('ABP & Connectors');
		await fireEvent.keyDown(tab('ABP & Connectors'), { key: 'ArrowRight' });
		expectActive('Readiness');
		await fireEvent.keyDown(tab('Readiness'), { key: 'ArrowLeft' });
		expectActive('ABP & Connectors');
		await fireEvent.keyDown(tab('ABP & Connectors'), { key: 'Home' });
		expectActive('Readiness');
		await fireEvent.keyDown(tab('Readiness'), { key: 'End' });
		expectActive('ABP & Connectors');
		await fireEvent.click(tab('Send connector'));
		expect(screen.getByRole('tabpanel', { name: 'Send connector' })).toBeVisible();
		expect(request.mock.calls.map(([path, options]) => [path, options?.method ?? 'GET'])).toEqual([
			['/admin/features', 'GET'], ['/admin/exchange-replacement/registry', 'GET']
		]);
	});

	it('keeps cutover blocked and mailbox details hidden without live evidence', async () => {
		await openPage();
		await fireEvent.click(await screen.findByRole('tab', { name: 'Cutover & Shadow' }));
		expect(screen.getByRole('tabpanel')).toHaveTextContent('Live migration data is unavailable.');
		for (const label of ['Run', 'Authority epoch', 'Unexplained loss']) {
			expect(screen.getByText(label).nextElementSibling).toHaveTextContent('Unknown');
		}
		expect(screen.getByRole('table', { name: 'Three-way reconciliation' }))
			.toHaveTextContent('A complete reconciliation report is required.');
		const fences = screen.getAllByRole('switch');
		expect(fences).toHaveLength(5);
		for (const fence of fences) {
			expect(fence).toBeDisabled();
			expect(fence).toHaveAccessibleDescription('Unknown');
		}
		expect(screen.getByRole('button', { name: 'Review cutover' })).toBeDisabled();
		await fireEvent.click(tab('ABP & Connectors'));
		const policies = within(screen.getByRole('tabpanel'));
		expect(policies.getByText(/No ABP assigned/)).toBeVisible();
		expect(policies.getByRole('status')).toHaveTextContent('No receive connector data available.');
		expect(policies.getByText('Mailbox quota unavailable.')).toBeVisible();
		expect(policies.queryByRole('button')).toBeNull();
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('switches languages in place without reloading or changing the selected section', async () => {
		await openPage();
		await fireEvent.click(await screen.findByRole('tab', { name: 'Migration batches' }));
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Exchange 迁移');
		expect(tab('迁移批次')).toHaveAttribute('aria-selected', 'true');
		expect(screen.getByRole('heading', { name: 'Migration batches' }).closest('[lang]')).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('alert')).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('alert')).toHaveTextContent('此处无法查看批次状态或执行批次操作。');
		expect(screen.getByText('日历可见性')).toBeInTheDocument();
		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Exchange-Migration');
		expect(tab('Migrationsbatches')).toHaveAttribute('aria-selected', 'true');
		expect(screen.getByRole('alert')).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('alert')).toHaveTextContent('Batchstatus und Aktionen sind hier nicht verfügbar.');
		expect(request).toHaveBeenCalledTimes(2);
	});

	it.each([
		['zh', '切换与影子同步', '写入隔离', 'ABP 与连接器', '接收连接器', '只读预览'],
		['de', 'Umschaltung und Schattenbetrieb', 'Schreibsperren', 'ABP und Connectors', 'Empfangsconnectors', 'Schreibgeschützte Vorschau']
	] as const)('localizes both read-only panels in %s', async (language, cutover, fences, abp, connectors, preview) => {
		await openPage();
		await fireEvent.click(await screen.findByRole('tab', { name: 'Cutover & Shadow' }));
		setLocale(language);
		await tick();
		expect(screen.getByRole('tabpanel', { name: cutover })).toHaveTextContent(preview);
		expect(screen.getByRole('heading', { name: fences }).closest('[lang]')).toHaveAttribute('lang', language);
		await fireEvent.click(tab(abp));
		expect(screen.getByRole('tabpanel', { name: abp })).toHaveTextContent(preview);
		expect(screen.getByRole('heading', { name: connectors }).closest('[lang]')).toHaveAttribute('lang', language);
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('keeps drafts between tabs but discards them when discovery replaces the session with identical grants', async () => {
		await openPage();
		await fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }));
		await fireEvent.input(screen.getByLabelText('Client'), { target: { value: 'Draft client' } });
		await fireEvent.click(tab('Send connector'));
		await fireEvent.click(tab('Readiness'));
		expect(screen.getByLabelText('Client')).toHaveValue('Draft client');
		expect(request).toHaveBeenCalledTimes(2);
		jmapSession.update(current => current && { ...current });
		await screen.findByRole('button', { name: 'Add rule', expanded: false });
		expect(screen.queryByDisplayValue('Draft client')).toBeNull();
		expect(request).toHaveBeenCalledTimes(4);
	});

	it.each([401, 403, 404, 503])('handles HTTP %i without displaying server text', async status => {
		request.mockRejectedValueOnce(Object.assign(new Error('private diagnostic'), { status }));
		await openPage();
		const key = status === 404 ? 'admin.unavailable.feature_off.title'
			: status === 503 ? 'admin.unavailable.service_unavailable.title' : 'admin.transfer.unavailable';
		await screen.findByText(t(key));
		expect(document.body).not.toHaveTextContent('private diagnostic');
		expect(screen.queryByRole('tablist')).toBeNull();
		if (status === 503) {
			await fireEvent.click(screen.getByRole('button', { name: t('common.retry') }));
			await screen.findByRole('tablist');
			expect(request).toHaveBeenCalledTimes(3);
		}
	});

	it('rejects a malformed assessment response without exposing partial data', async () => {
		request.mockResolvedValueOnce(Response.json([feature]))
			.mockResolvedValueOnce(Response.json({ ...registry, schemaVersion: 'unknown' }));
		await openPage();
		await screen.findByRole('button', { name: t('common.retry') });
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(screen.queryByText('Calendar visibility')).toBeNull();
	});

	it('aborts a pending check on revocation and ignores its late success', async () => {
		const pending = Promise.withResolvers<Response>();
		request.mockReturnValueOnce(pending.promise);
		await openPage();
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		const options = request.mock.calls[0][1];
		jmapSession.set(null);
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		pending.resolve(Response.json([feature]));
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(t('admin.transfer.unavailable'));
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(request).toHaveBeenCalledTimes(1);
	});
});

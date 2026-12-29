import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { V030RequestError, v030CompanyTx } from '$lib/api/erp/v030CompanyTx';
import type { ErpShellSnapshot } from '$lib/components/erp/shell-gate/shellGate';
import * as http from '$lib/http';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

type Client = ReturnType<typeof v030CompanyTx>;

function client() {
	return {
		signal: new AbortController().signal,
		companyTxEnter: vi.fn<Client['companyTxEnter']>(),
		currentCompanyRoles: vi.fn<Client['currentCompanyRoles']>()
	};
}

function inheritGetter(target: object, key: string, get: () => unknown) {
	Reflect.deleteProperty(target, key);
	Object.setPrototypeOf(target, Object.defineProperty({}, key, { get }));
}

const tenantId = '9007199254740993';
function company(companyId: string, companyName: string): ErpShellSnapshot {
	const scope = { tenantId, companyId, subjectId: 'member' };
	return {
		enabled: true,
		asOf: '2026-04-01T00:05:00Z',
		session: { ...scope, companyName, guest: false },
		bindings: ['sales', 'accountant'].map(role => ({ ...scope, role, active: true }))
	};
}
const north = company('9223372036854775807', 'North');
const south = company('9223372036854775806', 'South');
const network = vi.fn<typeof fetch>();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
	vi.restoreAllMocks();
});

describe('/erp/shell live access', () => {
	it('requires literal true even with a bound client and a valid preview', async () => {
		const liveClient = client();
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		for (const enabled of [undefined, null, false, 1, 'true']) {
			await rerender({ data: { enabled, liveClient, snapshot: north } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(liveClient.companyTxEnter).not.toHaveBeenCalled();
		expect(liveClient.currentCompanyRoles).not.toHaveBeenCalled();
	});

	it('ignores an inherited true flag with an otherwise valid live preview', async () => {
		const liveClient = client();
		const enabled = vi.fn(() => true);
		const data = { liveClient, snapshot: north };
		inheritGetter(data, 'enabled', enabled);
		const { container } = render(Page, { props: { data } });
		await tick();
		expect(enabled).not.toHaveBeenCalled();
		expect(liveClient.companyTxEnter).not.toHaveBeenCalled();
		expect(liveClient.currentCompanyRoles).not.toHaveBeenCalled();
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it.each(['enabled', 'liveClient', 'snapshot'])('never evaluates a throwing %s getter', async key => {
		const liveClient = client();
		const get = vi.fn(() => { throw new Error('Unexpected getter'); });
		const data = { enabled: true, liveClient, snapshot: north };
		inheritGetter(data, key, get);
		const { container, rerender } = render(Page, { props: { data } });
		await tick();
		expect(get).not.toHaveBeenCalled();
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		const accessor = Object.defineProperty({ enabled: true, liveClient, snapshot: north }, key, { get });
		await rerender({ data: accessor });
		expect(get).not.toHaveBeenCalled();
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		expect(liveClient.companyTxEnter).not.toHaveBeenCalled();
		expect(liveClient.currentCompanyRoles).not.toHaveBeenCalled();
	});

	it('ignores inherited company IDs and roles on discarded bindings', async () => {
		const liveClient = client();
		liveClient.companyTxEnter.mockResolvedValue(['sales']);
		const get = vi.fn(() => { throw new Error('Unexpected scope getter'); });
		const session = { ...north.session };
		inheritGetter(session, 'companyId', get);
		const data = { enabled: true, liveClient, snapshot: { ...north, session } };
		const { container, rerender } = render(Page, { props: { data } });
		await tick();
		expect(get).not.toHaveBeenCalled();
		expect(liveClient.companyTxEnter).not.toHaveBeenCalled();
		expect(liveClient.currentCompanyRoles).not.toHaveBeenCalled();
		expect(container).not.toHaveTextContent(/North|Sales/);

		const discarded = { ...north.bindings[0] };
		inheritGetter(discarded, 'role', get);
		const snapshot = { ...north, bindings: [discarded, ...north.bindings] };
		await rerender({ data: { ...data, snapshot } });
		expect(await screen.findByRole('button', { name: 'Sales' })).toBeVisible();
		expect(liveClient.companyTxEnter).toHaveBeenCalledOnce();
		expect(get).not.toHaveBeenCalled();
	});

	it.each(['signal', 'stillCurrent', 'companyTxEnter'])('rejects inherited client field %s', async key => {
		const methods = client();
		const liveClient = { ...methods };
		const get = vi.fn(() => { throw new Error('Unexpected client getter'); });
		inheritGetter(liveClient, key, get);
		const data = { enabled: true, liveClient, snapshot: north };
		render(Page, { props: { data } });
		expect(await screen.findByText(/Please check your session/)).toBeVisible();
		expect(get).not.toHaveBeenCalled();
		expect(methods.companyTxEnter).not.toHaveBeenCalled();
		expect(methods.currentCompanyRoles).not.toHaveBeenCalled();
	});

	it('rejects clients without a usable session signal, even with a current grant', async () => {
		const liveClient = client();
		Reflect.deleteProperty(liveClient, 'signal');
		liveClient.companyTxEnter.mockResolvedValue(['sales']);
		const data = { enabled: true, liveClient, snapshot: north };
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('status')).toHaveAttribute('data-state', 'stale');
		await rerender({ data: { ...data, liveClient: { ...liveClient, stillCurrent: () => true } } });
		expect(screen.getByRole('status')).toHaveAttribute('data-state', 'stale');
		const controller = new AbortController();
		controller.abort();
		await rerender({ data: { ...data, liveClient: { ...liveClient, signal: controller.signal } } });
		expect(screen.getByRole('status')).toHaveAttribute('data-state', 'stale');
		expect(container).not.toHaveTextContent(/North|Sales/);
		expect(liveClient.companyTxEnter).not.toHaveBeenCalled();
		expect(liveClient.currentCompanyRoles).not.toHaveBeenCalled();
	});

	it('reads roles with an empty request and never invents company details', async () => {
		const liveClient = client();
		liveClient.currentCompanyRoles.mockResolvedValueOnce(['sales']).mockResolvedValueOnce(null);
		const { rerender } = render(Page, { props: { data: { enabled: true, liveClient } } });
		expect(await screen.findByText(/Company roles loaded/)).toBeVisible();
		expect(liveClient.currentCompanyRoles.mock.calls).toEqual([[{}]]);
		expect(liveClient.companyTxEnter).not.toHaveBeenCalled();
		expect(screen.queryByRole('navigation')).toBeNull();

		await rerender({ data: { enabled: true, liveClient: { ...liveClient } } });
		expect(await screen.findByText(/No ERP modules/)).toBeVisible();
		expect(screen.queryByRole('navigation')).toBeNull();
	});

	it('keeps one role check and the open module across unrelated host refreshes', async () => {
		const { proxy } = await vi.importActual<{ proxy<T extends object>(value: T): T }>('svelte/internal/client');
		let granted = true;
		const liveClient = proxy({ ...client(), stillCurrent: () => granted });
		const pending = Promise.withResolvers<string[]>();
		liveClient.companyTxEnter.mockReturnValueOnce(pending.promise);
		const data = { enabled: true, liveClient, snapshot: proxy(company('21', 'North')) };
		const { container, rerender } = render(Page, { props: { data } });
		await rerender({ data: { ...data } });
		expect(liveClient.companyTxEnter).toHaveBeenCalledOnce();
		pending.resolve(['sales']);
		await fireEvent.click(await screen.findByRole('button', { name: 'Sales' }));
		await rerender({ data: { ...data } });
		expect(container).toHaveTextContent('Quotations');
		expect(liveClient.companyTxEnter).toHaveBeenCalledOnce();
		granted = false;
		await rerender({ data: { ...data } });
		expect(screen.getByRole('status')).toHaveAttribute('data-state', 'stale');
		expect(container).not.toHaveTextContent(/North|Quotations/);
		expect(liveClient.companyTxEnter).toHaveBeenCalledOnce();
	});

	it('withholds live entry for a company ID outside signed i64', async () => {
		const liveClient = client();
		const snapshot = company('9223372036854775808', 'North');
		render(Page, { props: { data: { enabled: true, liveClient, snapshot } } });
		expect(await screen.findByText(/Please check your session/)).toBeVisible();
		expect(liveClient.companyTxEnter).not.toHaveBeenCalled();
	});

	it.each([
		{ key: 'accountant', label: 'accountant', buttons: ['Accounting', 'Financial reports'] },
		{ key: 'sales', label: 'sales', buttons: ['CRM', 'Sales'] },
		{ key: 'purchasing', label: 'buyer', buttons: ['Purchasing'] },
		{ key: 'inventory', label: 'warehouse', buttons: ['Inventory'] },
		{ key: 'hr', label: 'hr', buttons: ['Human resources', 'Expenses'] },
		{ key: 'group_consolidation_readonly', label: 'group-consolidation', buttons: ['Consolidation'] }
	])('matches V030 $key only to the current company preview', async ({ key, label, buttons }) => {
		const liveClient = client();
		liveClient.companyTxEnter.mockResolvedValue([key]);
		const bindings = [
			{ ...north.bindings[0], role: label },
			// Keep the second snapshot valid so it also goes through CompanyTx.
			{ ...south.bindings[0], role: 'employee' }
		];
		const data = { enabled: true, liveClient, snapshot: { ...north, bindings } };
		const { container, rerender } = render(Page, { props: { data } });
		expect(await screen.findByText('North')).toBeVisible();
		expect(screen.getAllByRole('button').map(button => button.textContent?.trim())).toEqual(buttons);
		if (key === 'group_consolidation_readonly') {
			await fireEvent.click(screen.getByRole('button', { name: 'Consolidation' }));
			expect(screen.getByRole('status')).toHaveTextContent('Read-only group financial statements.');
			expect(container.querySelector('form, input, select, textarea, [contenteditable]')).toBeNull();
		}

		await rerender({ data: { ...data, snapshot: { ...south, bindings } } });
		expect(await screen.findByText(/No ERP modules/)).toBeVisible();
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(container).not.toHaveTextContent(/North|South|group financial statements/);
		expect(liveClient.companyTxEnter.mock.calls).toEqual([
			[{ tenantId, companyId: north.session.companyId }],
			[{ tenantId, companyId: south.session.companyId }]
		]);
	});

	it.each([
		{ kind: 'unmapped keys', roles: ['viewer', 'approver', 'company_admin'] },
		{ kind: 'preview labels', roles: ['buyer', 'warehouse', 'group-consolidation', 'cfo', 'production', 'employee'] },
		{ kind: 'inexact keys', roles: ['Sales', 'inventory ', 'group_consolidation'] }
	])('grants no live previews for $kind', async ({ roles }) => {
		const liveClient = client();
		liveClient.companyTxEnter.mockResolvedValue(roles);
		const labels = ['buyer', 'warehouse', 'group-consolidation', 'cfo', 'production', 'employee', 'hr'];
		const bindings = labels.map(role => ({ ...north.bindings[0], role }));
		const snapshot = { ...north, bindings: [...north.bindings, ...bindings] };
		const data = { enabled: true, liveClient, snapshot };
		render(Page, { props: { data } });
		expect(await screen.findByText(/No ERP modules/)).toBeVisible();
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(screen.queryByText('North')).toBeNull();
	});

	it('requires own role keys even when the response supplies a membership check', async () => {
		const liveClient = client();
		const includes = vi.fn(() => true);
		const read = vi.fn(() => 'sales');
		const roles = Object.assign(['viewer'], { includes });
		const accessor = Object.defineProperty(['viewer'], '0', { get: read });
		liveClient.companyTxEnter.mockResolvedValueOnce(roles).mockResolvedValueOnce(accessor);
		liveClient.currentCompanyRoles.mockResolvedValueOnce(accessor);
		const { container, rerender } = render(Page, { props: { data: { enabled: true, liveClient, snapshot: north } } });
		expect(await screen.findByText(/No ERP modules/)).toBeVisible();
		expect(screen.queryByRole('navigation')).toBeNull();
		await rerender({ data: { enabled: true, liveClient, snapshot: south } });
		expect(await screen.findByText(/No ERP modules/)).toBeVisible();
		expect(container).not.toHaveTextContent(/North|South/);
		await rerender({ data: { enabled: true, liveClient } });
		expect(await screen.findByText(/No ERP modules/)).toBeVisible();
		expect(includes).not.toHaveBeenCalled();
		expect(read).not.toHaveBeenCalled();
	});

	it('hides the snapshot on failure, redacts details and retries with exact company IDs', async () => {
		const liveClient = client();
		liveClient.companyTxEnter.mockRejectedValueOnce(new Error('private detail'))
			.mockResolvedValueOnce(['sales', 'purchasing']);
		const data = { enabled: true, liveClient, snapshot: north };
		const { container } = render(Page, { props: { data } });
		expect(await screen.findByRole('alert')).toHaveTextContent('Request failed');
		expect(container).not.toHaveTextContent(/private detail|North|Sales/);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('button', { name: 'Sales' })).toBeVisible();
		const request = { tenantId, companyId: north.session.companyId };
		expect(liveClient.companyTxEnter.mock.calls).toEqual([[request], [request]]);
		expect(liveClient.currentCompanyRoles).not.toHaveBeenCalled();
		expect(container).not.toHaveTextContent(/Accounting|Purchasing|Request failed/);
	});

	it.each(['success', 'failure'])('ignores late %s after switching companies', async (outcome) => {
		const liveClient = client();
		const pending = Promise.withResolvers<string[]>();
		liveClient.companyTxEnter.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(['accountant']);
		const data = { enabled: true, liveClient, snapshot: north };
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('status')).toHaveTextContent('Checking access');
		expect(container).not.toHaveTextContent(/North|Sales/);
		await rerender({ data: { ...data, snapshot: south } });
		expect(await screen.findByText('South')).toBeVisible();
		expect(liveClient.companyTxEnter).toHaveBeenLastCalledWith({ tenantId, companyId: south.session.companyId });
		if (outcome === 'success') pending.resolve(['sales']);
		else pending.reject(new Error('late failure'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expect(screen.getByRole('button', { name: 'Accounting' })).toBeVisible();
		expect(container).not.toHaveTextContent(/North|Sales/);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('clears the selected preview on switch and discards a response after grant revocation', async () => {
		const liveClient = client();
		const pending = Promise.withResolvers<string[]>();
		liveClient.companyTxEnter.mockResolvedValueOnce(['sales']).mockReturnValueOnce(pending.promise);
		const data = { enabled: true, liveClient, snapshot: north };
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(await screen.findByRole('button', { name: 'Sales' }));
		expect(container).toHaveTextContent('Quotations');
		await rerender({ data: { ...data, snapshot: south } });
		expect(container).not.toHaveTextContent(/North|Quotations|Sales/);
		expect(screen.getByRole('status')).toHaveTextContent('Checking access');

		await rerender({ data: { ...data, snapshot: { ...south, bindings: [] } } });
		pending.resolve(['accountant']);
		await pending.promise;
		await tick();
		expect(liveClient.companyTxEnter).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('status')).toHaveAttribute('data-state', 'stale');
		expect(container).not.toHaveTextContent(/South|Accounting/);
	});

	it('rechecks the originating grant even if the client resolves after revocation', async () => {
		let granted = true;
		const liveClient = { ...client(), stillCurrent: () => granted };
		const pending = Promise.withResolvers<string[]>();
		liveClient.companyTxEnter.mockReturnValueOnce(pending.promise);
		const data = { enabled: true, liveClient, snapshot: north };
		const { container } = render(Page, { props: { data } });
		expect(liveClient.companyTxEnter).toHaveBeenCalledOnce();
		granted = false;
		pending.resolve(['sales']);
		expect(await screen.findByText(/Please check your session/)).toBeVisible();
		expect(container).not.toHaveTextContent(/North|Sales/);
	});

	it('drops pending work across disable and re-enable of the same company', async () => {
		const liveClient = client();
		const pending = Promise.withResolvers<string[]>();
		liveClient.companyTxEnter.mockReturnValueOnce(pending.promise).mockResolvedValueOnce([]);
		const data = { enabled: true, liveClient, snapshot: north };
		const { container, rerender } = render(Page, { props: { data } });
		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		expect(liveClient.companyTxEnter).toHaveBeenCalledOnce();
		await rerender({ data });
		expect(await screen.findByText(/No ERP modules/)).toBeVisible();
		pending.resolve(['sales']);
		await pending.promise;
		await tick();
		expect(container).not.toHaveTextContent(/North|Sales/);
		expect(screen.queryByRole('navigation')).toBeNull();
	});

	it('withdraws an open module on V030 session abort without new props', async () => {
		const controller = new AbortController();
		const session = {
			enabled: true, tenantId, companyId: north.session.companyId,
			signal: controller.signal, stillCurrent: () => !controller.signal.aborted
		};
		const api = v030CompanyTx({
			erp_current_company_roles: '/api/fixtures/roles',
			erp_company_tx_enter: '/api/fixtures/enter',
			erp_company_create: '/api/fixtures/create',
			erp_company_grant_membership: '/api/fixtures/grant',
			erp_company_revoke_membership: '/api/fixtures/revoke',
			erp_group_consolidation_assert_readonly: '/api/fixtures/consolidation'
		}, session);
		const request = vi.spyOn(http, 'httpRequest').mockResolvedValueOnce(Response.json(['sales']));
		const liveClient = { ...api, signal: session.signal };
		const data = { enabled: true, liveClient, snapshot: north };
		const { container } = render(Page, { props: { data } });
		expect(await screen.findByText('North')).toBeVisible();
		expect(request).toHaveBeenCalledOnce();
		expect(request.mock.calls[0][1]?.signal).toBe(session.signal);
		await fireEvent.click(screen.getByRole('button', { name: 'Sales' }));
		expect(container).toHaveTextContent('Quotations');
		controller.abort();
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Please check your session');
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(container).not.toHaveTextContent(/North|Sales|Quotations/);
		expect(request).toHaveBeenCalledOnce();
	});

	it.each([
		new DOMException('Expired', 'AbortError'), new V030RequestError({ status: 403 }), { status: 401 }, { status: 403 }
	])(
		'treats %s as stale without offering a retry', async error => {
			const liveClient = client();
			liveClient.companyTxEnter.mockRejectedValueOnce(error);
			const data = { enabled: true, liveClient, snapshot: north };
			render(Page, { props: { data } });
			expect(await screen.findByText(/Please check your session/)).toBeVisible();
			expect(screen.queryByRole('button')).toBeNull();
		}
	);

	it('preserves snapshot-only previews and closes completely on disable', async () => {
		const { container, rerender } = render(Page, { props: { data: { enabled: true, snapshot: north } } });
		await fireEvent.click(screen.getByRole('button', { name: 'Accounting' }));
		expect(screen.getByRole('status')).toHaveTextContent('Journal entries');
		await rerender({ data: { enabled: false, snapshot: north } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});
});

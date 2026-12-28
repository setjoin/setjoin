import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { V030RequestError, type v030CompanyTx } from '$lib/api/erp/v030CompanyTx';
import type { ErpShellSnapshot } from '$lib/components/erp/shell-gate/shellGate';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

type Client = ReturnType<typeof v030CompanyTx>;

function client() {
	return {
		companyTxEnter: vi.fn<Client['companyTxEnter']>(),
		currentCompanyRoles: vi.fn<Client['currentCompanyRoles']>()
	};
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

	it('hides the snapshot on failure, redacts details and retries with exact company IDs', async () => {
		const liveClient = client();
		liveClient.companyTxEnter.mockRejectedValueOnce(new Error('private detail'))
			.mockResolvedValueOnce(['sales', 'buyer']);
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

	it('withdraws a loaded preview immediately when the session aborts', async () => {
		const controller = new AbortController();
		const liveClient = { ...client(), signal: controller.signal };
		liveClient.companyTxEnter.mockResolvedValueOnce(['sales']);
		const data = { enabled: true, liveClient, snapshot: north };
		const { container } = render(Page, { props: { data } });
		expect(await screen.findByText('North')).toBeVisible();
		controller.abort();
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Please check your session');
		expect(container).not.toHaveTextContent(/North|Sales/);
	});

	it.each([new DOMException('Expired', 'AbortError'), new V030RequestError({ status: 403 })])(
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

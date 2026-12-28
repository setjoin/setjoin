import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { V034RequestError, type createV034Phase2Client, type V034Request } from '$lib/api/erp/v034Phase2';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

type Prepare = ReturnType<typeof createV034Phase2Client>['payrollRunPrepare'];
const network = vi.fn<typeof fetch>();
const prepare = vi.fn<Prepare>();
const session = { identityId: 'member', scopeKey: 'session', capabilityKey: 'grant' };
const request: V034Request<'erp_payroll_run_prepare'> = {
	tenantId: '12', companyId: '9007199254740993', periodStart: '2026-01-01', periodEnd: '2026-01-31',
	grossMinor: 10000n, socialMinor: 1000, taxMinor: 500, netMinor: 8500n
};
const data = {
	enabled: true,
	liveClient: { payrollRunPrepare: prepare },
	payroll: { ...session, request, idempotencyKey: 'run-jan' },
	context: {
		tenantId: request.tenantId, companyId: request.companyId, requesterId: session.identityId,
		canSubmit: true, receipts: [], approvers: []
	},
	scope: { ...session, companyId: request.companyId },
	snapshot: { scopeKey: session.scopeKey, employees: [] }
};
const panel = () => within(screen.getByRole('region', { name: 'Payroll' }));
const button = () => panel().getByRole('button', { name: 'Prepare payroll run' });

beforeEach(() => {
	setLocale('en');
	prepare.mockReset();
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('HR expenses live client', () => {
	it('stays empty and makes no calls without literal opt-in, even with a complete action', async () => {
		const { container, rerender } = render(Page, { props: {} });
		for (const enabled of [undefined, false, 1, 'true']) {
			await rerender({ data: { ...data, enabled } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(prepare).not.toHaveBeenCalled();
	});

	it('sends only the scoped request on click, prevents duplicates and clears the receipt on revocation', async () => {
		const response = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(response.promise);
		const { rerender } = render(Page, { props: { data } });
		expect(prepare).not.toHaveBeenCalled();
		await fireEvent.click(button());
		expect(panel().getByRole('status')).toHaveTextContent('Preparing payroll');
		expect(button()).toBeDisabled();
		await fireEvent.click(button());
		expect(prepare).toHaveBeenCalledExactlyOnceWith(request, {
			enabled: true, idempotencyKey: 'run-jan', signal: expect.any(AbortSignal), stillCurrent: expect.any(Function)
		});
		const options = prepare.mock.calls[0][1];
		expect(options?.stillCurrent?.()).toBe(true);
		response.resolve('709');
		await response.promise;
		await tick();
		expect(panel().getByRole('status')).toHaveTextContent('Payroll run prepared · 709');
		expect(button()).toBeDisabled();

		await rerender({ data: { ...data, context: { ...data.context, canSubmit: false } } });
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		expect(panel().queryByRole('button')).toBeNull();
		expect(panel().queryByText(/709|2026-01/)).toBeNull();
	});

	it('redacts errors, reuses the request key on retry and withdraws the action on denial', async () => {
		prepare.mockRejectedValueOnce(new Error('internal detail'))
			.mockRejectedValueOnce(new V034RequestError({ cause: { status: 403 } }));
		render(Page, { props: { data } });
		await fireEvent.click(button());
		expect(panel().getByRole('alert')).toHaveTextContent('Payroll preparation could not be confirmed');
		expect(screen.queryByText(/internal detail/)).toBeNull();
		await fireEvent.click(button());
		expect(prepare).toHaveBeenLastCalledWith(request, expect.objectContaining({ idempotencyKey: 'run-jan' }));
		expect(prepare.mock.calls[1][1]?.stillCurrent?.()).toBe(false);
		expect(panel().queryByRole('alert')).toBeNull();
		expect(panel().queryByRole('button')).toBeNull();
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
	});

	it('rejects a retained action on company switch and ignores a late success after returning', async () => {
		const old = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(old.promise).mockResolvedValueOnce('812');
		const { rerender } = render(Page, { props: { data } });
		await fireEvent.click(button());
		const options = prepare.mock.calls[0][1];
		await rerender({ data: {
			...data, context: { ...data.context, companyId: '23' }, scope: { ...data.scope, companyId: '23' }
		} });
		expect(options?.signal?.aborted).toBe(true);
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		expect(panel().queryByRole('button')).toBeNull();
		await rerender({ data });
		await fireEvent.click(button());
		old.resolve('711');
		await old.promise;
		await tick();
		expect(options?.stillCurrent?.()).toBe(false);
		expect(panel().getByRole('status')).toHaveTextContent('Payroll run prepared · 812');
	});

	it('drops late failures after a grant change and aborts pending work on disable', async () => {
		const first = Promise.withResolvers<string>();
		const second = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(button());
		await rerender({ data: { ...data, scope: { ...data.scope, capabilityKey: 'changed' } } });
		expect(prepare.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
		expect(panel().queryByRole('button')).toBeNull();
		await rerender({ data });
		await fireEvent.click(button());
		first.reject(new Error('late failure'));
		await tick();
		expect(panel().queryByRole('alert')).toBeNull();
		expect(panel().getByRole('status')).toHaveTextContent('Preparing payroll');
		await rerender({ data: { ...data, enabled: false } });
		expect(prepare.mock.calls[1][1]?.signal?.aborted).toBe(true);
		expect(container.childElementCount).toBe(0);
		second.resolve('713');
		await second.promise;
		await rerender({ data });
		expect(panel().queryByText(/713/)).toBeNull();
		expect(button()).toBeEnabled();
	});

	it('keeps the snapshot local and ignores pending work when the client is withdrawn', async () => {
		const local = { ...data, liveClient: null };
		const { rerender } = render(Page, { props: { data: local } });
		expect(screen.getByText('There are no employees to display.')).toBeVisible();
		expect(screen.getByLabelText('Business purpose')).toBeVisible();
		expect(screen.getByRole('region', { name: 'Project timesheet' })).toBeVisible();
		expect(screen.queryByRole('region', { name: 'Payroll' })).toBeNull();
		expect(prepare).not.toHaveBeenCalled();

		const response = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(response.promise);
		await rerender({ data });
		await fireEvent.click(button());
		await rerender({ data: local });
		expect(prepare.mock.calls[0][1]?.signal?.aborted).toBe(true);
		response.resolve('714');
		await response.promise;
		await tick();
		expect(screen.queryByRole('region', { name: 'Payroll' })).toBeNull();
		expect(screen.getByText('There are no employees to display.')).toBeVisible();
	});
});

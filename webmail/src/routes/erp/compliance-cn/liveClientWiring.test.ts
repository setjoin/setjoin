import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { createV033OpsCnClient, JurisdictionPackActivateRequest } from '$lib/api/erp/v033OpsCn';
import { fixture } from '$lib/components/erp/cn-seal-contracts/sealLedger.fixtures';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

type Activate = ReturnType<typeof createV033OpsCnClient>['jurisdictionPackActivate'];
const companyContext = {
	tenantId: '11', companyId: '9007199254740993', identityId: '31', capability: 'preview'
} as const;
const network = vi.fn();
const version = () => screen.getByRole('textbox', { name: 'Pack version' });
const activate = () => screen.getByRole('button', { name: /Activate pack/ });

function liveData() {
	return { enabled: true, companyContext, liveClient: { jurisdictionPackActivate: vi.fn<Activate>() } };
}

async function submit() {
	await fireEvent.input(version(), { target: { value: '1' } });
	await fireEvent.click(activate());
}

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('CN compliance live activation', () => {
	it('renders nothing and never dispatches without explicit opt-in', async () => {
		const { liveClient } = liveData();
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		for (const enabled of [undefined, false, 1, 'true']) {
			await rerender({ data: { enabled: enabled as boolean, companyContext, liveClient } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(liveClient.jurisdictionPackActivate).not.toHaveBeenCalled();
	});

	it('activates only on demand and reports an unconfirmed result without exposing the error', async () => {
		const data = liveData();
		const send = data.liveClient.jurisdictionPackActivate;
		send.mockRejectedValueOnce(new Error('internal detail')).mockResolvedValueOnce(null);
		const { rerender } = render(Page, { props: { data } });
		await fireEvent.click(screen.getByRole('radio', { name: 'European Union (EU)' }));
		expect(activate()).toBeDisabled();
		expect(send).not.toHaveBeenCalled();
		await submit();
		const request: JurisdictionPackActivateRequest = {
			tenantId: '11', companyId: '9007199254740993', packCode: 'EU', packVersion: '1'
		};
		expect(send).toHaveBeenCalledExactlyOnceWith(request, expect.objectContaining({
			enabled: true, signal: expect.any(AbortSignal), stillCurrent: expect.any(Function)
		}));
		expect(screen.getByRole('alert')).toHaveTextContent('Activation unconfirmed');
		expect(document.body).not.toHaveTextContent('internal detail');
		await fireEvent.click(activate());
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByText('Pack activated.')).toBeVisible();
		expect(activate()).toBeDisabled();
		await rerender({ data: { ...data, companyContext: { ...companyContext, identityId: '32' } } });
		expect(screen.queryByText('Pack activated.')).toBeNull();
		expect(version()).toHaveValue('');
		expect(activate()).toHaveAccessibleName('Activate pack (CN)');
	});

	it('clears the draft on a company switch and ignores late success even after switching back', async () => {
		const data = liveData();
		const previous = Promise.withResolvers<null>();
		const send = data.liveClient.jurisdictionPackActivate;
		send.mockReturnValueOnce(previous.promise);
		const { rerender } = render(Page, { props: { data } });
		await submit();
		const options = send.mock.calls[0][1];
		expect(options?.stillCurrent?.()).toBe(true);
		expect(screen.getByText('Activating pack…')).toBeVisible();
		expect(activate()).toBeDisabled();
		await fireEvent.click(activate());
		expect(send).toHaveBeenCalledTimes(1);

		await rerender({ data: { ...data, companyContext: { ...companyContext, companyId: '22' } } });
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		expect(version()).toHaveValue('');
		expect(screen.getByText(/Selection changed/)).toBeVisible();
		expect(screen.queryByText('Activating pack…')).toBeNull();
		await rerender({ data });
		const current = Promise.withResolvers<null>();
		send.mockReturnValueOnce(current.promise);
		await submit();
		previous.resolve(null);
		await tick();
		expect(options?.stillCurrent?.()).toBe(false);
		expect(screen.getByText('Activating pack…')).toBeVisible();
		expect(screen.queryByText('Pack activated.')).toBeNull();
		current.resolve(null);
		await tick();
		expect(screen.getByText('Pack activated.')).toBeVisible();
	});

	it('withdraws the action on revocation and discards a late rejection', async () => {
		const data = liveData();
		const previous = Promise.withResolvers<null>();
		const send = data.liveClient.jurisdictionPackActivate.mockReturnValueOnce(previous.promise);
		const { rerender } = render(Page, { props: { data } });
		await submit();
		await rerender({ data: { ...data, companyContext: { ...companyContext, capability: 'revoked' } } });
		expect(send.mock.calls[0][1]?.signal?.aborted).toBe(true);
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.getByText(/Pack activation unavailable/)).toBeVisible();
		await rerender({ data });
		previous.reject(new Error('late failure'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(version()).toHaveValue('');
	});

	it('aborts on disable and stays empty after the command settles', async () => {
		const data = liveData();
		const previous = Promise.withResolvers<null>();
		const send = data.liveClient.jurisdictionPackActivate.mockReturnValueOnce(previous.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await submit();
		await rerender({ data: { ...data, enabled: false } });
		expect(send.mock.calls[0][1]?.signal?.aborted).toBe(true);
		expect(container.childElementCount).toBe(0);
		previous.resolve(null);
		await tick();
		expect(container.textContent).toBe('');
		expect(send).toHaveBeenCalledTimes(1);
	});

	it('keeps both snapshot previews local without a live client', () => {
		const { context, snapshot } = fixture();
		render(Page, { props: { data: {
			enabled: true, companyContext: context, canPreviewInvoice: true, sealSnapshot: snapshot,
			invoiceSnapshot: {
				kind: 'available', scope: context, originals: [],
				bank: { status: 'disconnected', checkedAtMs: null }
			}
		} } });
		expect(screen.getByRole('region', { name: 'Digital e-invoice preview' })).toBeVisible();
		expect(screen.getByRole('button', { name: 'Preview entry' })).toBeVisible();
		expect(screen.queryByRole('button', { name: /Activate pack/ })).toBeNull();
	});
});

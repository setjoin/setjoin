import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { V033ProblemError, type createV033OpsCnClient, type JurisdictionPackActivateRequest } from '$lib/api/erp/v033OpsCn';
import { fixture } from '$lib/components/erp/cn-seal-contracts/sealLedger.fixtures';
import { ProblemError } from '$lib/http';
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

function inheritGetter<T extends object>(target: T, key: keyof T, get: () => unknown) {
	Reflect.deleteProperty(target, key);
	Object.setPrototypeOf(target, Object.defineProperty({}, key, { get }));
	return target;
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

	it('ignores inherited opt-in and client values even with a valid company', () => {
		const { liveClient } = liveData();
		const data = { companyContext };
		Object.setPrototypeOf(data, { enabled: true, liveClient });
		const { container } = render(Page, { props: { data } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		expect(liveClient.jurisdictionPackActivate).not.toHaveBeenCalled();
	});

	it.each(['inherited', 'own'])('never evaluates an %s opt-in getter', (location) => {
		const data = liveData();
		const read = vi.fn(() => { throw new Error('Unexpected opt-in read'); });
		if (location === 'inherited') inheritGetter(data, 'enabled', read);
		else Object.defineProperty(data, 'enabled', { get: read });
		const { container } = render(Page, { props: { data } });
		expect(read).not.toHaveBeenCalled();
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		expect(data.liveClient.jurisdictionPackActivate).not.toHaveBeenCalled();
	});

	it('never reads inherited company context, identity, or activation methods', async () => {
		const data = liveData();
		const send = data.liveClient.jurisdictionPackActivate;
		const read = vi.fn(() => { throw new Error('Unexpected inherited read'); });
		const { rerender } = render(Page, { props: { data: inheritGetter({ ...data }, 'companyContext', read) } });
		expect(screen.queryByRole('button', { name: /Activate pack/ })).toBeNull();
		await rerender({ data: { ...data, companyContext: inheritGetter({ ...companyContext }, 'identityId', read) } });
		expect(screen.queryByRole('button', { name: /Activate pack/ })).toBeNull();
		await rerender({ data: {
			...data, liveClient: inheritGetter({ ...data.liveClient }, 'jurisdictionPackActivate', read)
		} });
		expect(screen.queryByRole('button', { name: /Activate pack/ })).toBeNull();
		expect(read).not.toHaveBeenCalled();
		expect(send).not.toHaveBeenCalled();
	});

	it('keeps inherited snapshot scope and record getters out of both previews', () => {
		const { context, snapshot } = fixture();
		const read = vi.fn(() => { throw new Error('Unexpected snapshot read'); });
		const invoice = {
			kind: 'available', scope: context, originals: [],
			bank: { status: 'disconnected', checkedAtMs: null }
		} as const;
		render(Page, { props: { data: {
			enabled: true, companyContext: context, canPreviewInvoice: true,
			invoiceSnapshot: inheritGetter(invoice, 'scope', read),
			sealSnapshot: inheritGetter(snapshot, 'entries', read)
		} } });
		expect(read).not.toHaveBeenCalled();
		expect(screen.getByText('This preview is unavailable.')).toBeVisible();
		expect(screen.getByText('Record unavailable')).toBeVisible();
	});

	it('ignores inherited client and preview getters after explicit opt-in', async () => {
		const { liveClient } = liveData();
		const data = { enabled: true, companyContext };
		const read = vi.fn(() => { throw new Error('Unexpected inherited read'); });
		const prototype = {};
		for (const key of ['liveClient', 'canPreviewInvoice', 'invoiceSnapshot', 'sealSnapshot']) {
			Object.defineProperty(prototype, key, { get: read });
		}
		Object.setPrototypeOf(data, prototype);
		const { rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('radio', { name: 'China (CN)' })).toBeChecked();
		expect(screen.queryByRole('button', { name: /Activate pack/ })).toBeNull();
		expect(screen.getByText('This preview is unavailable.')).toBeVisible();
		expect(screen.getByText('Record unavailable')).toBeVisible();
		const inherited = { enabled: true, companyContext };
		Object.setPrototypeOf(inherited, { liveClient });
		await rerender({ data: inherited });
		expect(screen.queryByRole('button', { name: /Activate pack/ })).toBeNull();
		expect(read).not.toHaveBeenCalled();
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

	it('requires a null acknowledgment before reporting activation', async () => {
		const data = liveData();
		data.liveClient.jurisdictionPackActivate.mockResolvedValueOnce(undefined as unknown as null);
		render(Page, { props: { data } });
		await submit();
		expect(screen.getByRole('alert')).toHaveTextContent('Activation unconfirmed');
		expect(screen.queryByText('Pack activated.')).toBeNull();
	});

	it.each([new V033ProblemError(new ProblemError({ status: 401, code: 'denied', detail: 'denied' })), { status: 403 }])(
		'keeps activation unavailable in the denied company across pack changes (%s)', async error => {
			const data = liveData();
			const send = data.liveClient.jurisdictionPackActivate.mockRejectedValueOnce(error);
			const { rerender } = render(Page, { props: { data } });
			await submit();
			expect(await screen.findByText(/Pack activation unavailable/)).toBeVisible();
			expect(send.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
			await fireEvent.click(screen.getByRole('radio', { name: 'European Union (EU)' }));
			await rerender({ data: { ...data, companyContext: { ...companyContext }, liveClient: { ...data.liveClient } } });
			expect(screen.queryByRole('button', { name: /Activate pack/ })).toBeNull();
			expect(send).toHaveBeenCalledOnce();
			await rerender({ data: { ...data, companyContext: { ...companyContext, companyId: '22' } } });
			expect(version()).toHaveValue('');
			expect(activate()).toBeDisabled();
		}
	);

	it.each(['companyId', 'identityId', 'tenantId'])('clears state and ignores late success on %s change', async (field) => {
		const data = liveData();
		const previous = Promise.withResolvers<null>();
		const send = data.liveClient.jurisdictionPackActivate;
		send.mockReturnValueOnce(previous.promise);
		const { rerender } = render(Page, { props: { data } });
		await submit();
		const options = send.mock.calls[0][1];
		await rerender({ data: { ...data, liveClient: { ...data.liveClient } } });
		expect(version()).toHaveValue('1');
		expect(options?.stillCurrent?.()).toBe(true);
		expect(screen.getByText('Activating pack…')).toBeVisible();
		expect(activate()).toBeDisabled();
		await fireEvent.click(activate());
		expect(send).toHaveBeenCalledTimes(1);

		await rerender({ data: { ...data, companyContext: { ...companyContext, [field]: '22' } } });
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		expect(version()).toHaveValue('');
		expect(screen.queryByText(/Selection changed/)).toBeNull();
		expect(screen.queryByText('Activating pack…')).toBeNull();
		expect(screen.queryByText('Pack activated.')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(activate()).toBeDisabled();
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
		await waitFor(() => {
			expect(screen.getByText('Pack activated.')).toBeVisible();
		});
	});

	it('warns only when switching packs during activation in the same scope', async () => {
		const data = liveData();
		const previous = Promise.withResolvers<null>();
		const send = data.liveClient.jurisdictionPackActivate.mockReturnValueOnce(previous.promise);
		const { rerender } = render(Page, { props: { data } });
		await submit();
		expect(screen.getByText('Activating pack…')).toBeVisible();
		await fireEvent.click(screen.getByRole('radio', { name: 'European Union (EU)' }));
		expect(send.mock.calls[0][1]?.signal?.aborted).toBe(true);
		expect(activate()).toHaveAccessibleName('Activate pack (EU)');
		expect(version()).toHaveValue('');
		expect(screen.getByText(/Selection changed/)).toBeVisible();
		previous.reject(new Error('late failure'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByText(/Selection changed/)).toBeVisible();
		await rerender({ data: { ...data, companyContext: { ...companyContext, identityId: '32' } } });
		expect(screen.queryByText(/Selection changed/)).toBeNull();
		expect(activate()).toHaveAccessibleName('Activate pack (CN)');
		expect(send).toHaveBeenCalledTimes(1);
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

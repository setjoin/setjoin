import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { page } from '$app/state';
import { blockedCopy } from '$lib/blocked';
import { jmapSession } from '$lib/stores/session';

const nav = vi.hoisted(() => ({ goto: vi.fn() }));
vi.mock('$app/navigation', () => ({ goto: nav.goto }));
vi.mock('$app/state', () => ({ page: { url: new URL('https://setjoin.test/blocked?ref=ref-123') } }));

import Page from './+page.svelte';

vi.mock('$lib/blocked', async (original) => {
	const module = await original<typeof import('$lib/blocked')>();
	return { ...module, blockedCopy: vi.fn(module.blockedCopy) };
});

// This repository has no approval-enabled host. Exercise its pre-existing
// conditional action separately from the currently supported native route.
function approvalFixture() {
	(window as unknown as { setjoinNative: unknown }).setjoinNative = { capabilities: [] };
	vi.mocked(blockedCopy).mockImplementationOnce(() => ({
		titleKey: 'device_lockdown.blocked.title',
		bodyKey: 'device_lockdown.blocked.body',
		actions: [
			{ id: 'request_approval', primary: true, labelKey: 'device_lockdown.blocked.request' },
			{ id: 'contact_admin', primary: false, labelKey: 'device_lockdown.blocked.contact' }
		]
	}));
}

describe('device-lockdown recovery workflows', () => {
	beforeEach(() => {
		nav.goto.mockReset();
		page.url.searchParams.set('ref', 'ref-123');
		jmapSession.set(null);
	});

	afterEach(() => {
		delete (window as unknown as { setjoinNative?: unknown }).setjoinNative;
		vi.unstubAllGlobals();
	});

	const manifest = {
		platforms: [
			{ name: 'Windows (x64)', slug: 'windows-x86_64', ext: 'msi', store_url: '' },
			{ name: 'Linux (deb)', slug: 'linux-x86_64-deb', ext: 'deb', store_url: '' }
		],
		versions: {}
	};

	it('offers supported platform links in the page and announces a successful copy', async () => {
		const open = vi.fn();
		const writeText = vi.fn().mockResolvedValue(undefined);
		const read = vi.fn().mockResolvedValueOnce(Response.json(manifest));
		vi.stubGlobal('fetch', read);
		vi.stubGlobal('open', open);
		vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
		render(Page);
		expect(read).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByTestId('blocked-install-btn'));
		expect(open).not.toHaveBeenCalled();
		expect(await screen.findByRole('link', { name: /Windows.*x64/ })).toHaveAttribute('href', '/downloads/windows-x86_64');
		expect(screen.getByRole('link', { name: /Linux.*deb/ })).toHaveAttribute('href', '/downloads/linux-x86_64-deb');
		expect(read).toHaveBeenCalledTimes(1);
		expect(read.mock.calls[0][0]).toBe('/downloads');
		await fireEvent.click(screen.getByTestId('blocked-copy-ref'));
		expect(writeText).toHaveBeenCalledWith('ref-123');
		expect(await screen.findByText(/copied/i)).toBeVisible();
		expect(screen.queryByTestId('blocked-contact-link')).toBeNull();
		expect(screen.getByText(/contact.*administrator/i)).toBeVisible();
	});

	it.each(['   ', 'first\r\nsecond', 'first\u200bsecond'])('omits an unusable device reference %j', (ref) => {
		page.url.searchParams.set('ref', ref);
		render(Page);
		expect(screen.getByTestId('blocked-title')).toBeVisible();
		expect(screen.queryByTestId('blocked-ref-row')).toBeNull();
		expect(screen.queryByTestId('blocked-copy-ref')).toBeNull();
	});

	it('recovers from a manifest read failure and explains an empty platform list', async () => {
		const read = vi.fn().mockResolvedValueOnce(Response.json({}, { status: 503 }))
			.mockResolvedValueOnce(Response.json({ platforms: [], versions: {} }));
		vi.stubGlobal('fetch', read);
		vi.stubGlobal('open', vi.fn());
		render(Page);
		await fireEvent.click(screen.getByTestId('blocked-install-btn'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(/no .*packages|no .*installer/i)).toBeVisible();
		expect(screen.queryByRole('link')).toBeNull();
		expect(read).toHaveBeenCalledTimes(2);
	});

	it('does not offer a request or a browser download to an unsupported native host', () => {
		(window as unknown as { setjoinNative: unknown }).setjoinNative = { capabilities: [] };
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		expect(screen.queryByTestId('blocked-request-btn')).toBeNull();
		expect(screen.queryByTestId('blocked-install-btn')).toBeNull();
		expect(screen.getByText(/contact.*administrator/i)).toBeVisible();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('cancels a pending platform choice, restores focus and ignores its delayed response', async () => {
		const pending = Promise.withResolvers<Response>();
		const read = vi.fn().mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(Response.json({ platforms: [], versions: {} }));
		vi.stubGlobal('fetch', read);
		render(Page);
		const install = screen.getByTestId('blocked-install-btn');
		install.click();
		install.click();
		await waitFor(() => expect(read).toHaveBeenCalledTimes(1));
		expect(install).toBeDisabled();
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent(/loading/i);
		await fireEvent.click(screen.getByRole('button', { name: 'Back' }));
		expect(read.mock.calls[0][1].signal.aborted).toBe(true);
		expect(install).toHaveFocus();
		await fireEvent.click(install);
		expect(await screen.findByText(/no .*packages/i)).toBeVisible();
		pending.resolve(Response.json(manifest));
		await pending.promise;
		await tick();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.getByText(/no .*packages/i)).toBeVisible();
		expect(read).toHaveBeenCalledTimes(2);
	});

	it('rejects a malformed manifest and limits retry results to recognized slugs and formats', async () => {
		const windows = manifest.platforms[0];
		const read = vi.fn()
			.mockResolvedValueOnce(Response.json({ platforms: [{}], versions: {} }))
			.mockResolvedValueOnce(Response.json({ versions: {}, platforms: [
				{ ...windows, store_url: 'https://mirror.invalid/download', name: 'Not a platform' },
				windows,
				{ ...windows, slug: 'other-platform' },
				{ ...windows, slug: 'macos-arm64' }
			] }));
		vi.stubGlobal('fetch', read);
		render(Page);
		await fireEvent.click(screen.getByTestId('blocked-install-btn'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/packages/i);
		expect(screen.queryByRole('link')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		const link = await screen.findByRole('link', { name: /Windows.*x64.*msi/ });
		expect(link).toHaveAttribute('href', '/downloads/windows-x86_64');
		expect(screen.getAllByRole('link')).toHaveLength(1);
		expect(read).toHaveBeenCalledTimes(2);
	});

	it('does not turn an invalid support value into an anchor', () => {
		jmapSession.set({ helpEmail: 'not an address', username: '' } as never);
		render(Page);
		expect(screen.queryByTestId('blocked-contact-link')).toBeNull();
		expect(screen.getByText(/contact.*administrator/i)).toBeVisible();
	});

	it('uses the configured help address, then the organization-domain fallback', () => {
		jmapSession.set({ helpEmail: 'help@corp.test', username: 'user@corp.test' } as never);
		const first = render(Page);
		expect(screen.getByTestId('blocked-contact-link')).toHaveAttribute('href', 'mailto:help@corp.test');
		first.unmount();
		jmapSession.set({ username: 'user@corp.test' } as never);
		render(Page);
		expect(screen.getByTestId('blocked-contact-link')).toHaveAttribute('href', 'mailto:admin@corp.test');
	});

	it('requests native approval, retains the waiting state when still blocked, and enters inbox when approved', async () => {
		approvalFixture();
		const fetchMock = vi.fn()
			.mockResolvedValueOnce({ ok: true })
			.mockResolvedValueOnce({ ok: false, status: 403 })
			.mockResolvedValueOnce({ ok: true });
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await fireEvent.click(screen.getByTestId('blocked-request-btn'));
		await waitFor(() => expect(screen.getByTestId('blocked-requested-badge')).toBeInTheDocument());
		expect(screen.getByTestId('blocked-ack')).toBeInTheDocument();
		expect(fetchMock.mock.calls[0][1]).toEqual(expect.objectContaining({ method: 'POST', credentials: 'include' }));
		await fireEvent.click(screen.getByTestId('blocked-check-again'));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		expect(nav.goto).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByTestId('blocked-check-again'));
		await waitFor(() => expect(nav.goto).toHaveBeenCalledWith('/inbox', { replaceState: true }));
	});

	it('keeps Check again pending through navigation and allows retry after navigation fails', async () => {
		approvalFixture();
		const navigation = Promise.withResolvers<void>();
		nav.goto.mockReturnValueOnce(navigation.promise).mockResolvedValueOnce(undefined);
		const read = vi.fn()
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(Response.json({}))
			.mockResolvedValueOnce(Response.json({}));
		vi.stubGlobal('fetch', read);
		render(Page);
		await fireEvent.click(screen.getByTestId('blocked-request-btn'));
		const check = await screen.findByTestId('blocked-check-again');
		await fireEvent.click(check);
		await waitFor(() => expect(nav.goto).toHaveBeenCalledExactlyOnceWith('/inbox', { replaceState: true }));
		expect(check).toBeDisabled();
		check.click();
		expect(read).toHaveBeenCalledTimes(2);

		navigation.reject(new Error('offline'));
		expect(await screen.findByText(/could not check/i)).toBeVisible();
		expect(screen.getByTestId('blocked-requested-badge')).toBeVisible();
		expect(check).toBeEnabled();
		await fireEvent.click(check);
		await waitFor(() => expect(nav.goto).toHaveBeenCalledTimes(2));
		expect(screen.queryByText(/could not check/i)).toBeNull();
		expect(read).toHaveBeenCalledTimes(3);
	});

	it('surfaces both HTTP and network enrollment failures and permits retry', async () => {
		approvalFixture();
		const fetchMock = vi.fn()
			.mockResolvedValueOnce({ ok: false })
			.mockRejectedValueOnce(new Error('offline'))
			.mockResolvedValueOnce({ ok: true });
		vi.stubGlobal('fetch', fetchMock);
		render(Page);
		await fireEvent.click(screen.getByTestId('blocked-request-btn'));
		await waitFor(() => expect(screen.getByTestId('blocked-error')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('blocked-request-btn'));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		expect(screen.getByTestId('blocked-error')).toBeInTheDocument();
		await fireEvent.click(screen.getByTestId('blocked-request-btn'));
		await waitFor(() => expect(screen.getByTestId('blocked-requested-badge')).toBeInTheDocument());
	});

	it('keeps the requested state stable across a check-again network error', async () => {
		approvalFixture();
		vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce({ ok: true }).mockRejectedValueOnce(new Error('offline')));
		render(Page);
		await fireEvent.click(screen.getByTestId('blocked-request-btn'));
		await waitFor(() => expect(screen.getByTestId('blocked-check-again')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('blocked-check-again'));
		await waitFor(() => expect(screen.getByTestId('blocked-requested-badge')).toBeInTheDocument());
		expect(nav.goto).not.toHaveBeenCalled();
	});

	it('submits a single supported request and keeps expired, restricted and failed checks distinct', async () => {
		approvalFixture();
		const pending = Promise.withResolvers<Response>();
		const read = vi.fn().mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(new Response(null, { status: 401 }))
			.mockResolvedValueOnce(new Response(null, { status: 403 }))
			.mockRejectedValueOnce(new Error('offline'));
		vi.stubGlobal('fetch', read);
		render(Page);
		const request = screen.getByTestId('blocked-request-btn');
		request.click();
		request.click();
		await waitFor(() => expect(read).toHaveBeenCalledTimes(1));
		expect(request).toBeDisabled();
		pending.resolve(new Response(null, { status: 204 }));
		const check = await screen.findByTestId('blocked-check-again');
		for (const expected of [/session has expired/i, /still restricted/i, /could not check/i]) {
			await fireEvent.click(check);
			expect(await screen.findByText(expected)).toBeVisible();
			expect(screen.getByTestId('blocked-requested-badge')).toBeVisible();
			expect(screen.queryByTestId('blocked-request-btn')).toBeNull();
			expect(nav.goto).not.toHaveBeenCalled();
		}
		expect(read.mock.calls.filter(([, init]) => init.method === 'POST')).toHaveLength(1);
		expect(read).toHaveBeenCalledTimes(4);
	});

	it('prevents duplicate verification and offers help and retry if navigation fails', async () => {
		const navigation = Promise.withResolvers<void>();
		nav.goto.mockReturnValueOnce(navigation.promise).mockResolvedValueOnce(undefined);
		const block = { decision: 'block', mode: 'step_up', reason: 'Policy', correlation_id: 'first', remediation: '' };
		render(Page, { props: { block } });
		const verify = screen.getByRole('button', { name: /verify/i });
		verify.click();
		verify.click();
		await tick();
		expect(nav.goto).toHaveBeenCalledExactlyOnceWith('/inbox');
		expect(verify).toBeDisabled();

		navigation.reject(new Error('offline'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/contact.*administrator/i);
		expect(verify).toBeEnabled();
		await fireEvent.click(verify);
		expect(nav.goto).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('discards a late clipboard acknowledgement when the policy reference changes', async () => {
		const pending = Promise.withResolvers<void>();
		const writeText = vi.fn().mockReturnValueOnce(pending.promise);
		vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
		const block = { decision: 'block', mode: 'hard', reason: 'Policy', correlation_id: 'first', remediation: '' };
		const { rerender } = render(Page, { props: { block } });
		const copy = screen.getByLabelText(/copy/i);
		copy.click();
		copy.click();
		await tick();
		expect(writeText).toHaveBeenCalledExactlyOnceWith('first');
		await rerender({ block: { ...block, correlation_id: 'second' } });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByText('second')).toBeVisible();
		expect(screen.queryByText(/copied/i)).toBeNull();
		expect(screen.getByLabelText(/copy/i)).toBeEnabled();
	});

	it('keeps manual copying available if the clipboard rejects a policy or device reference', async () => {
		vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText: vi.fn().mockRejectedValue(new Error('denied')) } });
		const device = render(Page);
		await expect(fireEvent.click(screen.getByTestId('blocked-copy-ref'))).resolves.toBe(true);
		expect(await screen.findByText(/manually|select the reference/i)).toBeVisible();
		expect(screen.getByTestId('blocked-ref-row')).toHaveTextContent('ref-123');
		device.unmount();
		render(Page, { props: { block: {
			decision: 'block', mode: 'hard', reason: 'Policy', correlation_id: 'corr', remediation: '',
		} } as never });
		await expect(fireEvent.click(screen.getByLabelText(/copy/i))).resolves.toBe(true);
		expect(await screen.findByText(/manually|select the reference/i)).toBeVisible();
	});
	it('shows a local check-again failure for server errors and keeps waiting on 403 and expiry on 401 distinct', async () => {
		approvalFixture();
		const read = vi.fn()
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(new Response(null, { status: 503 }))
			.mockResolvedValueOnce(new Response(null, { status: 403 }))
			.mockResolvedValueOnce(new Response(null, { status: 500 }))
			.mockResolvedValueOnce(new Response(null, { status: 401 }));
		vi.stubGlobal('fetch', read);
		render(Page);
		await fireEvent.click(screen.getByTestId('blocked-request-btn'));
		const check = await screen.findByTestId('blocked-check-again');

		await fireEvent.click(check);
		expect(await screen.findByText(/could not check/i)).toBeVisible();
		expect(screen.queryByText(/still restricted/i)).toBeNull();
		expect(screen.getByTestId('blocked-requested-badge')).toBeVisible();
		expect(nav.goto).not.toHaveBeenCalled();
		expect(check).toBeEnabled();

		await fireEvent.click(check);
		expect(await screen.findByText(/still restricted/i)).toBeVisible();
		expect(screen.queryByText(/could not check/i)).toBeNull();
		expect(nav.goto).not.toHaveBeenCalled();

		await fireEvent.click(check);
		expect(await screen.findByText(/could not check/i)).toBeVisible();
		expect(screen.queryByText(/still restricted/i)).toBeNull();
		expect(nav.goto).not.toHaveBeenCalled();

		await fireEvent.click(check);
		expect(await screen.findByText(/session has expired/i)).toBeVisible();
		expect(screen.queryByText(/could not check/i)).toBeNull();
		expect(nav.goto).not.toHaveBeenCalled();
		expect(read).toHaveBeenCalledTimes(5);
	});
});

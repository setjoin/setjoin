import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { SvelteDate } from 'svelte/reactivity';
import { formatDate, setLocale } from '$lib/i18n';
import type { MyRole } from '$lib/admin/client';

function role(policy: Partial<MyRole['policy']> = {}, over: Partial<MyRole> = {}): MyRole {
	return {
		roleGroupId: 7,
		name: 'Super Admin',
		eligible: true,
		activatedUntil: null,
		expiresAt: null,
		policy: { maxDurationMinutes: 60, requireJustification: false, ...policy },
		...over,
	};
}

function okJson(body: unknown) {
	return Promise.resolve({
		ok: true,
		status: 200,
		json: async () => body,
		text: async () => JSON.stringify(body),
	});
}

function activateButton(container: HTMLElement): HTMLButtonElement {
	return [...container.querySelectorAll('button')].find(
		(b) => b.textContent?.trim() === 'Activate'
	) as HTMLButtonElement;
}

describe('ActivateRoleDialog', () => {
	let Dlg: any;
	beforeAll(async () => {
		Dlg = (await import('./ActivateRoleDialog.svelte')).default;
	}, 30_000);
	beforeEach(() => vi.restoreAllMocks());
	afterEach(() => {
		cleanup();
		setLocale('en');
		vi.unstubAllGlobals();
	});

	it('disables over-max durations with a reason tooltip', async () => {
		vi.stubGlobal('fetch', vi.fn(() => okJson({})));
		const { container } = render(Dlg, {
			props: { role: role({ maxDurationMinutes: 60 }), onClose: () => {}, onActivated: () => {} },
		});
		// Presets 120 / 240 / 480 exceed the 60-min cap → structurally non-selectable.
		const disabled = [...container.querySelectorAll('button[aria-disabled="true"]')];
		expect(disabled.length).toBe(3);

		// Focusing an over-max button reveals the keyboard-reachable reason tooltip.
		await fireEvent.focusIn(disabled[0]);
		const tip = await screen.findByRole('tooltip');
		expect(tip?.textContent ?? '').toMatch(/exceeds/i);
	});

	it('submitting without a required justification shows the inline error and does NOT call activate', async () => {
		const fetchMock = vi.fn((_url: string) => okJson({}));
		vi.stubGlobal('fetch', fetchMock);
		const onActivated = vi.fn();
		const { container } = render(Dlg, {
			props: {
				role: role({ maxDurationMinutes: 60, requireJustification: true }),
				onClose: () => {},
				onActivated,
			},
		});
		await fireEvent.click(activateButton(container));
		expect(container.textContent ?? '').toMatch(/reason is required/i);
		const hitActivate = fetchMock.mock.calls.some((c) => String(c[0]).includes('/activate'));
		expect(hitActivate).toBe(false);
		expect(onActivated).not.toHaveBeenCalled();
	});

	it('a tokenRefreshRequired response triggers the refresh path', async () => {
		const fetchMock = vi.fn((url: string) =>
			String(url).includes('/activate')
				? okJson({ activatedUntil: new SvelteDate(Date.now() + 3_600_000).toISOString(), tokenRefreshRequired: true })
				: okJson({})
		);
		vi.stubGlobal('fetch', fetchMock);
		const refreshSession = vi.fn(async () => {});
		const onActivated = vi.fn();
		const { container } = render(Dlg, {
			props: {
				role: role({ maxDurationMinutes: 60, requireJustification: false }),
				onClose: () => {},
				onActivated,
				refreshSession,
			},
		});
		await fireEvent.click(activateButton(container));
		await waitFor(() => expect(onActivated).toHaveBeenCalledOnce());
		expect(refreshSession).toHaveBeenCalledOnce();
	});

	it('requires a recheck when activation expires during session refresh', async () => {
		const expires = Date.now() + 60_000;
		const request = vi.fn().mockResolvedValue(Response.json({
			activatedUntil: new SvelteDate(expires).toISOString(), tokenRefreshRequired: true
		}));
		vi.stubGlobal('fetch', request);
		const clock = vi.spyOn(Date, 'now');
		const refreshSession = vi.fn(async () => { clock.mockReturnValue(expires); });
		const onActivated = vi.fn();
		const onRecheck = vi.fn();
		try {
			render(Dlg, { props: { role: role(), onClose: vi.fn(), onActivated, onRecheck, refreshSession } });
			await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
			await fireEvent.click(await screen.findByRole('button', { name: 'Refresh' }));
			expect(refreshSession).toHaveBeenCalledOnce();
			expect(onActivated).not.toHaveBeenCalled();
			expect(onRecheck).toHaveBeenCalledOnce();
			expect(request).toHaveBeenCalledOnce();
		} finally {
			clock.mockRestore();
		}
	});

	it('passes a pending decision to its consumer without refreshing capabilities', async () => {
		const result = { status: 'pending_approval', pendingApproval: true };
		const request = vi.fn().mockResolvedValue(new Response(JSON.stringify(result), { status: 202 }));
		vi.stubGlobal('fetch', request);
		const refreshSession = vi.fn(async () => {});
		const onActivated = vi.fn();
		render(Dlg, { props: { role: role(), onClose: vi.fn(), onActivated, refreshSession } });
		await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
		await waitFor(() => expect(onActivated).toHaveBeenCalledWith(result));
		expect(refreshSession).not.toHaveBeenCalled();
		expect(request).toHaveBeenCalledOnce();
	});

	it.each(['invalid receipt', 'refresh failed'] as const)(
		'keeps an unresolved activation out of the success path when %s', async (mode) => {
			const body = mode === 'refresh failed'
				? { activatedUntil: new SvelteDate(Date.now() + 3_600_000).toISOString(), tokenRefreshRequired: true }
				: { pendingApproval: true, tokenRefreshRequired: true };
			const request = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status: 200 }));
			vi.stubGlobal('fetch', request);
			const refreshSession = vi.fn().mockRejectedValue(new Error('Session unavailable'));
			const onActivated = vi.fn();
			render(Dlg, { props: { role: role(), onClose: vi.fn(), onActivated, refreshSession } });
			await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
			await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/\S/));
			expect(onActivated).not.toHaveBeenCalled();
			expect(refreshSession).toHaveBeenCalledTimes(mode === 'refresh failed' ? 1 : 0);
			expect(request).toHaveBeenCalledOnce();
			expect(screen.queryByRole('button', { name: 'Activate' })).not.toBeInTheDocument();
		}
	);

	it.each([403, 503])('distinguishes refusal from an unknown activation result (HTTP %i)', async (status) => {
		const request = vi.fn().mockResolvedValue(Response.json({ title: 'Request failed' }, { status }));
		vi.stubGlobal('fetch', request);
		const refreshSession = vi.fn();
		const onActivated = vi.fn();
		const onRecheck = vi.fn();
		render(Dlg, { props: { role: role(), onClose: vi.fn(), onActivated, onRecheck, refreshSession } });
		await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/\S/));
		if (status === 403) {
			expect(screen.getByRole('button', { name: 'Activate' })).toBeEnabled();
			expect(screen.getByRole('alert')).not.toHaveTextContent(/could not be confirmed/i);
			expect(onRecheck).not.toHaveBeenCalled();
		} else {
			expect(screen.queryByRole('button', { name: 'Activate' })).not.toBeInTheDocument();
			expect(screen.getByRole('alert')).toHaveTextContent(/could not be confirmed/i);
			await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
			expect(onRecheck).toHaveBeenCalledOnce();
		}
		expect(request).toHaveBeenCalledOnce();
		expect(onActivated).not.toHaveBeenCalled();
		expect(refreshSession).not.toHaveBeenCalled();
	});

	it('keeps the reason and unresolved activation locked across same-role refreshes', async () => {
		const request = vi.fn().mockResolvedValue(Response.json({}, { status: 503 }));
		vi.stubGlobal('fetch', request);
		const props = { role: role(), onClose: vi.fn(), onActivated: vi.fn() };
		const view = render(Dlg, { props });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Monthly review' } });
		await view.rerender({ ...props, role: role() });
		expect(screen.getByRole('textbox')).toHaveValue('Monthly review');
		await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
		await screen.findByRole('button', { name: 'Refresh' });
		await view.rerender({ ...props, role: role({ maxDurationMinutes: 120 }) });
		expect(screen.getByRole('textbox')).toHaveValue('Monthly review');
		expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Activate' })).toBeNull();
		expect(request).toHaveBeenCalledOnce();
	});

	it('ignores a late approval response after switching roles', async () => {
		const pending = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(Response.json({}, { status: 503 })));
		const props = { role: role(), onClose: vi.fn(), onActivated: vi.fn() };
		const view = render(Dlg, { props });
		await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
		await view.rerender({ ...props, role: role({}, { roleGroupId: 8 }) });
		await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
		pending.resolve(Response.json({ status: 'pending_approval', pendingApproval: true }, { status: 202 }));
		await screen.findByRole('button', { name: 'Refresh' });
		expect(props.onActivated).not.toHaveBeenCalled();
	});

	it('only sends one request when activation is pressed twice before a response', async () => {
		let finish!: (response: Response) => void;
		const inFlight = new Promise<Response>((resolve) => { finish = resolve; });
		const request = vi.fn().mockReturnValue(inFlight);
		vi.stubGlobal('fetch', request);
		const onActivated = vi.fn();
		render(Dlg, { props: { role: role(), onClose: vi.fn(), onActivated } });
		const activate = screen.getByRole('button', { name: 'Activate' });
		activate.click();
		activate.click();
		await waitFor(() => expect(activate).toBeDisabled());
		finish(new Response(JSON.stringify({ activatedUntil: new SvelteDate(Date.now() + 3_600_000).toISOString() })));
		await waitFor(() => expect(onActivated).toHaveBeenCalledOnce());
		expect(request).toHaveBeenCalledOnce();
	});

	it('formats the grant expiry in the active language', () => {
		setLocale('de');
		const expiresAt = '2035-05-25T11:00:00Z';
		const { container } = render(Dlg, {
			props: { role: role({}, { expiresAt }), onClose: vi.fn(), onActivated: vi.fn() },
		});
		expect(container.textContent).toContain(formatDate(expiresAt));
	});
});

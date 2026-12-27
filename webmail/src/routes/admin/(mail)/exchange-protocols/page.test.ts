import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession, sessionResolved } from '$lib/stores/session';

const request = vi.hoisted(() => vi.fn<(path: string, options?: RequestInit) => Promise<Response>>());
vi.mock('$lib/admin/client', () => ({ adminFetch: request }));
vi.mock('$lib/edge/client', async importOriginal => ({
	...await importOriginal<typeof import('$lib/edge/client')>(),
	adminEdgeClient: {
		async GET(url: string, options: RequestInit) {
			const response = await request(url, options);
			return { response, data: response.ok ? await response.json() : undefined };
		}
	}
}));
import Page from './+page.svelte';

const path = '/admin/exchange-protocols';
const names = ['Autodiscover', 'EWS', 'ActiveSync', 'MAPI/HTTP', 'OAB v4', 'Drive-Git'];
const ids = ['autodiscover', 'ews', 'activesync', 'mapi-http', 'oab-v4', 'drive-git'];
const enabled = { id: 'ews', enabled: true, health: 'healthy' };
const report = (...surfaces: unknown[]) => Response.json({ surfaces });
const button = (name: string) => screen.getByRole('button', { name });
const surface = (name: string) => within(screen.getByRole('article', { name }));

async function mount(write = true) {
	await renderAsUser(Page, {}, { isAdmin: true });
	jmapSession.set({
		accounts: {}, primaryAccounts: {},
		capabilities: {
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['mail'], permissions: write ? ['mail.security'] : ['reports.read'] }
			}
		}
	} as never);
	sessionResolved.set(true);
	await tick();
}

async function review() {
	const trigger = await screen.findByRole('button', { name: 'Revoke EWS' });
	trigger.focus();
	await fireEvent.click(trigger);
	return screen.getByRole('dialog', { name: 'Revoke EWS?' });
}

afterEach(() => {
	sessionResolved.set(false);
	resetStores();
	request.mockReset();
});

describe('Exchange protocols', () => {
	it('marks the region busy without inventing readings while loading', async () => {
		request.mockReturnValueOnce(new Promise(() => {}));
		await mount();
		expect(request).toHaveBeenCalledWith('/api' + path, expect.objectContaining({ signal: expect.anything() }));
		expect(screen.getByRole('region', { name: 'Protocol surfaces' }).getAttribute('aria-busy')).toBe('true');
		expect(screen.getByText('Loading protocol status…')).toBeTruthy();
		expect(screen.queryByText('Healthy')).toBeNull();
		expect((button('Refresh') as HTMLButtonElement).disabled).toBe(true);
	});

	it('shows all six disabled surfaces and suppresses contradictory green health', async () => {
		request.mockResolvedValueOnce(report(...ids.map(id => ({ id, enabled: false, health: 'healthy' }))));
		await mount();
		await screen.findByText(/latest server report/);
		for (const name of names) {
			expect(surface(name).getByText('Disabled · HTTP 404')).toBeTruthy();
			expect(surface(name).getByText('Not running')).toBeTruthy();
		}
		expect(screen.getByText(/disabled by default/)).toBeTruthy();
		expect(screen.getByText(/Basic, NTLM, Negotiate or Bearer.*Cookies are strictly rejected/)).toBeTruthy();
		expect(screen.queryByText('Healthy')).toBeNull();
		expect(screen.queryByRole('button', { name: /Revoke/ })).toBeNull();
	});

	it.each([
		['empty', report(), /No protocol readings/],
		['missing backend', new Response(null, { status: 404 }), /Live status unavailable/],
		['invalid payload', Response.json({ surfaces: [{ ...enabled, enabled: 'false' }] }), /Live status unavailable/]
	] as const)('keeps defaults separate from current state for %s', async (_, response, message) => {
		request.mockResolvedValueOnce(response).mockResolvedValueOnce(report(enabled));
		await mount();
		await screen.findByText(message);
		expect(screen.getAllByRole('article')).toHaveLength(6);
		expect(screen.queryByText('Healthy')).toBeNull();
		expect(screen.queryByText('Disabled · HTTP 404')).toBeNull();
		expect(screen.queryByRole('button', { name: /Revoke/ })).toBeNull();
		await fireEvent.click(button('Refresh'));
		await screen.findByText('Healthy');
	});

	it('limits health to valid readings and hides controls without write access', async () => {
		request.mockResolvedValueOnce(report(enabled, enabled,
			{ id: 'activesync', enabled: true, health: 'degraded' },
			{ id: 'drive-git', enabled: true, health: 'unhealthy' },
			{ id: 'oab-v4', enabled: true }));
		await mount(false);
		await screen.findByText(/missing or invalid/);
		expect(surface('ActiveSync').getByText('Degraded')).toBeTruthy();
		expect(surface('Drive-Git').getByText('Unhealthy')).toBeTruthy();
		expect(surface('OAB v4').getByText('Unknown')).toBeTruthy();
		expect(screen.queryByText('Healthy')).toBeNull();
		expect(screen.queryByRole('button', { name: /Revoke/ })).toBeNull();
	});

	it('names the modal, traps Tab and restores focus on Escape without writing', async () => {
		request.mockResolvedValueOnce(report(enabled));
		await mount();
		const dialog = await review();
		expect(dialog.getAttribute('aria-modal')).toBe('true');
		expect(document.activeElement).toBe(dialog);
		const confirm = button('Disable EWS');
		confirm.focus();
		await fireEvent.keyDown(confirm, { key: 'Tab' });
		expect(document.activeElement).toBe(within(dialog).getAllByRole('button')[0]);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(document.activeElement).toBe(button('Revoke EWS'));
		await review();
		await fireEvent.click(button('Cancel'));
		expect(request).toHaveBeenCalledTimes(1);
	});

	it('posts once for the reviewed surface and verifies the updated report', async () => {
		request.mockResolvedValueOnce(report(enabled))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(report({ id: 'ews', enabled: false }));
		await mount();
		const dialog = await review();
		expect(dialog.textContent).toContain('all clients');
		expect(request).toHaveBeenCalledTimes(1);
		await fireEvent.click(button('Disable EWS'));
		await screen.findByText('EWS is now disabled.');
		expect(request).toHaveBeenNthCalledWith(2, path + '/ews/revoke', expect.objectContaining({ method: 'POST' }));
		expect(request.mock.calls.map(([url]) => url)).toEqual(['/api' + path, path + '/ews/revoke', '/api' + path]);
		expect(surface('EWS').getByText('Disabled · HTTP 404')).toBeTruthy();
	});

	it.each([false, true])('never claims success without a disabled reading (accepted=%s)', async accepted => {
		request.mockResolvedValueOnce(report(enabled));
		if (accepted) request.mockResolvedValueOnce(new Response(null, { status: 204 })).mockResolvedValueOnce(report(enabled));
		else request.mockRejectedValueOnce(new Error('offline'));
		await mount();
		await review();
		await fireEvent.click(button('Disable EWS'));
		await screen.findByText(/could not be confirmed/);
		expect(screen.queryByText(/now disabled/)).toBeNull();
	});

	it('retires a pending confirmation on session loss', async () => {
		request.mockResolvedValueOnce(report(enabled));
		await mount();
		await review();
		sessionResolved.set(false);
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Healthy')).toBeNull();
		expect(request).toHaveBeenCalledTimes(1);
	});
});

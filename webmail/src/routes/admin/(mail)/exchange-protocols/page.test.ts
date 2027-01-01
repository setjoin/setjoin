import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import { user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';

const request = vi.hoisted(() => vi.fn<(path: string, options: RequestInit) => Promise<Response>>());
vi.mock('$lib/http', async importOriginal => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: request
}));

const path = '/api/admin/exchange-protocols';
const names = ['Autodiscover', 'EWS', 'ActiveSync', 'MAPI/HTTP', 'OAB v4', 'Drive-Git'];
const ids = ['autodiscover', 'ews', 'activesync', 'mapi-http', 'oab-v4', 'drive-git'];
const ews = { id: 'ews', enabled: true, health: 'healthy', implementation: 'ews-subset' };
const discovery = { id: 'autodiscover', enabled: true, health: 'unknown', implementation: 'discovery-with-ews' };
const report = (...surfaces: unknown[]) => Response.json({ surfaces });
const refresh = () => screen.getByRole('button', { name: 'Refresh' });
const surface = (name: string) => within(screen.getByRole('article', { name }));

async function mount(permission = 'reports.read') {
	await renderAsUser(Page, {}, { isAdmin: true }, {
		capabilities: {
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['mail'], permissions: [permission] }
			}
		}
	});
	sessionResolved.set(true);
	await tick();
}

afterEach(() => {
	sessionResolved.set(false);
	resetStores();
	setLocale('en');
	request.mockReset();
});

describe('Exchange protocols', () => {
	it('marks the region busy without inventing readings while loading', async () => {
		request.mockReturnValueOnce(new Promise(() => {}));
		await mount();
		expect(request).toHaveBeenCalledWith(path, expect.objectContaining({ signal: expect.anything() }));
		expect(screen.getByRole('region', { name: 'Protocol surfaces' })).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByText('Loading protocol status…')).toBeVisible();
		expect(screen.queryByText('Healthy')).toBeNull();
		expect(refresh()).toBeDisabled();
	});

	it.each(['reports.read', 'mail.security'])('only reads the report for %s, including refresh', async permission => {
		request.mockResolvedValueOnce(report(
			discovery, ews,
			{ id: 'activesync', enabled: true, health: 'unknown', implementation: 'qualification-only' },
			{ id: 'mapi-http', enabled: true, health: 'healthy', implementation: 'mapi-no-support' },
			{ id: 'oab-v4', enabled: true, health: 'unhealthy', implementation: 'qualification-only' },
			{ id: 'drive-git', enabled: false, health: 'disabled' }
		)).mockResolvedValueOnce(report({ ...discovery, implementation: 'discovery-only' },
			{ id: 'ews', enabled: false, health: 'disabled' }));
		await mount(permission);
		await screen.findByText(/latest server report/);
		expect(screen.getAllByRole('article')).toHaveLength(6);
		expect(surface('Autodiscover').getByText(/advertises the EWS URL/)).toBeVisible();
		expect(surface('EWS').getByText('Enabled')).toBeVisible();
		expect(surface('EWS').getByText(/SendItem is unavailable/)).toBeVisible();
		expect(surface('EWS').getByText('Healthy')).toBeVisible();
		expect(surface('ActiveSync').getByText(/HTTP 501/)).toBeVisible();
		expect(surface('ActiveSync').getByText('Unknown')).toBeVisible();
		expect(surface('OAB v4').getByText(/HTTP 501/)).toBeVisible();
		expect(surface('OAB v4').getByText('Unhealthy')).toBeVisible();
		expect(surface('MAPI/HTTP').getByText('Connect and NSPI return MAPI_E_NO_SUPPORT.')).toBeVisible();
		expect(surface('MAPI/HTTP').getByText('Healthy')).toBeVisible();
		expect(surface('Drive-Git').getByText('Not running')).toBeVisible();
		expect(screen.getAllByRole('button')).toEqual([refresh()]);
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(refresh());
		await screen.findByText(/No EWS URL advertised/);
		expect(screen.queryByText(/SendItem/)).toBeNull();
		expect(request.mock.calls.map(([url, init]) => [url, init.method])).toEqual([[path, 'GET'], [path, 'GET']]);
	});

	it('shows all six disabled routes and suppresses contradictory implementation and health', async () => {
		request.mockResolvedValueOnce(report(...ids.map(id => ({ ...ews, id, enabled: false }))));
		await mount();
		await screen.findByText(/latest server report/);
		for (const name of names) {
			expect(surface(name).getByText('Disabled · HTTP 404')).toBeVisible();
			expect(surface(name).getByText('Unknown')).toBeVisible();
			expect(surface(name).getByText('Not running')).toBeVisible();
		}
		expect(screen.getByText(/disabled by default/)).toBeVisible();
		expect(screen.queryByText(/Healthy|SendItem|NTLM|Bearer/)).toBeNull();
	});

	it.each([
		['empty', report(), /No protocol readings/],
		['missing backend', new Response(null, { status: 404 }), /Live status unavailable/],
		['bad shape', Response.json({ surfaces: {} }), /Live status unavailable/],
		['invalid flag', report({ ...ews, enabled: 'false' }), /Live status unavailable/]
	] as const)('keeps defaults separate from current state for %s', async (_, response, message) => {
		request.mockResolvedValueOnce(response).mockResolvedValueOnce(report(ews));
		await mount();
		await screen.findByText(message);
		expect(screen.getAllByRole('article')).toHaveLength(6);
		expect(screen.queryByText(/Healthy|Disabled · HTTP 404|SendItem/)).toBeNull();
		await fireEvent.click(refresh());
		await screen.findByText('Healthy');
	});

	it('keeps legacy settings and health without inferring implementation', async () => {
		request.mockResolvedValueOnce(report(
			{ id: 'ews', enabled: true, health: 'healthy' },
			{ id: 'activesync', enabled: true, health: 'degraded' },
			{ id: 'drive-git', enabled: true, health: 'unhealthy' },
			{ id: 'oab-v4', enabled: true }
		));
		await mount();
		await screen.findByText(/missing or invalid/);
		expect(surface('EWS').getByText('Enabled')).toBeVisible();
		expect(surface('EWS').getByText('Healthy')).toBeVisible();
		expect(surface('EWS').getByText('Unknown')).toBeVisible();
		expect(surface('ActiveSync').getByText('Degraded')).toBeVisible();
		expect(surface('Drive-Git').getByText('Unhealthy')).toBeVisible();
		expect(surface('OAB v4').getAllByText('Unknown')).toHaveLength(2);
		expect(screen.queryByText(/SendItem|HTTP 501|MAPI_E_NO_SUPPORT/)).toBeNull();
	});

	it('rejects duplicate IDs, unknown values and details for the wrong protocol', async () => {
		request.mockResolvedValueOnce(report(
			ews, { ...ews, enabled: false }, discovery,
			{ ...ews, id: 'activesync' },
			{ ...ews, id: 'drive-git', implementation: 'qualification-only' },
			{ ...ews, id: 'oab-v4', implementation: 'future-mode', health: 'unexpected' },
			{ ...ews, id: 'mapi-http', implementation: ['mapi-no-support'] },
			{ ...ews, id: 'unexpected' }
		));
		await mount();
		await screen.findByText(/missing or invalid/);
		expect(screen.getAllByRole('article')).toHaveLength(6);
		expect(surface('EWS').getAllByText('Unknown')).toHaveLength(3);
		expect(surface('Autodiscover').getAllByText('Unknown')).toHaveLength(2);
		expect(surface('OAB v4').getAllByText('Unknown')).toHaveLength(2);
		expect(surface('ActiveSync').getByText('Healthy')).toBeVisible();
		expect(screen.queryByText(/SendItem|HTTP 501|MAPI_E_NO_SUPPORT|future-mode|unexpected|EWS URL/)).toBeNull();
	});

	it('suppresses conflicting route and health details', async () => {
		request.mockResolvedValueOnce(report(discovery,
			{ ...ews, enabled: false, health: 'disabled' },
			{ ...ews, id: 'mapi-http', implementation: 'mapi-no-support', health: 'disabled' }));
		await mount();
		await screen.findByText(/missing or invalid/);
		expect(surface('MAPI/HTTP').getAllByText('Unknown')).toHaveLength(2);
		expect(screen.queryByText(/SendItem|MAPI_E_NO_SUPPORT|EWS URL/)).toBeNull();
	});

	it.each([403, 503])('clears previous readings on a %s refresh', async status => {
		request.mockResolvedValueOnce(report(ews)).mockResolvedValueOnce(new Response(null, { status }));
		await mount();
		await screen.findByText('Healthy');
		await fireEvent.click(refresh());
		await screen.findByText(/Live status unavailable/);
		expect(screen.queryByText(/Healthy|SendItem/)).toBeNull();
		expect(surface('EWS').getAllByText('Unknown')).toHaveLength(3);
	});

	it('retires an in-flight request even when the next session has identical permissions', async () => {
		const late = Promise.withResolvers<Response>();
		request.mockReturnValueOnce(late.promise).mockResolvedValueOnce(report({ id: 'ews', enabled: false }));
		await mount();
		const signal = request.mock.calls[0][1].signal;
		jmapSession.update(session => session);
		expect(signal?.aborted).toBe(true);
		await screen.findByText('Disabled · HTTP 404');
		late.resolve(report(ews));
		await new Promise<void>(resolve => setTimeout(resolve, 0));
		expect(surface('EWS').getByText('Disabled · HTTP 404')).toBeVisible();
		expect(screen.queryByText(/Healthy|SendItem/)).toBeNull();
	});

	it('removes readings on actor change and stops reading after session loss', async () => {
		request.mockResolvedValueOnce(report(ews)).mockReturnValueOnce(new Promise(() => {}));
		await mount();
		await screen.findByText('Healthy');
		user.set({ email: 'next@example.test', isAdmin: true, hasMailbox: true });
		await tick();
		expect(screen.queryByText(/Healthy|SendItem/)).toBeNull();
		expect(request).toHaveBeenCalledTimes(2);
		sessionResolved.set(false);
		await tick();
		expect(request.mock.calls[1][1].signal?.aborted).toBe(true);
		expect(refresh()).toBeDisabled();
	});

	it('does not request the report with an unrelated mail grant', async () => {
		await mount('queue.read');
		expect(refresh()).toBeDisabled();
		expect(request).not.toHaveBeenCalled();
	});

	it('updates implementation text on a live locale switch without another request', async () => {
		request.mockResolvedValueOnce(report(ews));
		await mount();
		await screen.findByText('Healthy');
		setLocale('zh');
		await tick();
		expect(surface('EWS').getByText(/不支持 SendItem/)).toBeVisible();
		setLocale('de');
		await tick();
		expect(surface('EWS').getByText(/SendItem wird nicht unterstützt/)).toBeVisible();
		expect(request).toHaveBeenCalledTimes(1);
	});
});

import { afterEach, describe, expect, it, vi } from 'vitest';
import { createRawSnippet, mount, unmount } from 'svelte';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { goto } from '$app/navigation';
import { page } from '$app/state';
import { adminNavigation, consoleForPath } from '$lib/admin/guard';
import { authenticated, authInitializing, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { resetStores } from '$lib/test-utils';
import AdminLayout from './+layout.svelte';
import Protocols from './(mail)/exchange-protocols/+page.svelte';

const readReport = vi.hoisted(() => vi.fn(async () => ({ response: new Response(null, { status: 404 }) })));
vi.mock('$lib/edge/client', async importOriginal => ({
	...await importOriginal<typeof import('$lib/edge/client')>(),
	adminEdgeClient: { GET: readReport }
}));

const path = '/admin/exchange-protocols';
const originalPath = page.url.pathname;
const children = createRawSnippet(() => ({
	render: () => '<div></div>',
	setup(target) {
		const instance = mount(Protocols, { target });
		return () => { void unmount(instance); };
	}
}));

function open(permission: string) {
	page.url.pathname = path;
	authenticated.set(true);
	authInitializing.set(false);
	user.set({ email: 'admin@example.test', userId: 17, isAdmin: true, hasMailbox: true });
	jmapSession.set({
		apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '',
		state: '1', username: 'admin@example.test', accounts: {}, primaryAccounts: {},
		capabilities: { 'urn:setjoin:params:jmap:mail': {
			admin: { consoles: ['mail'], permissions: [permission] }
		} }
	});
	sessionResolved.set(true);
	render(AdminLayout, { props: { children } });
}

afterEach(() => {
	cleanup();
	page.url.pathname = originalPath;
	sessionResolved.set(false);
	resetStores();
	vi.mocked(goto).mockClear();
	readReport.mockClear();
});

describe('Exchange protocols navigation', () => {
	it('requires the Mail console for direct entry', () => {
		expect(consoleForPath(path)).toBe('mail');
		expect(adminNavigation(['system'], ['reports.read']).allowedPath(path)).toBe(false);
	});

	it.each(['reports.read', 'mail.security'])('shows the current Mail item for %s', async permission => {
		open(permission);
		const item = await screen.findByRole('button', { name: 'Exchange Protocols' });
		expect(item).toHaveAttribute('aria-current', 'true');
		expect(await screen.findByRole('heading', { level: 1, name: 'Exchange protocols' })).toBeVisible();
		expect(readReport).toHaveBeenCalledWith('/api' + path, expect.objectContaining({ signal: expect.anything() }));
		expect(screen.queryByRole('button', { name: /Revoke/ })).toBeNull();
		await fireEvent.click(item);
		expect(goto).toHaveBeenCalledWith(path);
	});

	it('hides the item for an unrelated Mail permission', async () => {
		open('queue.read');
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/admin'));
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(readReport).not.toHaveBeenCalled();
		expect(screen.queryByRole('button', { name: 'Exchange Protocols' })).toBeNull();
	});

	it('distinguishes default-off behavior from unavailable live status', async () => {
		open('reports.read');
		await screen.findByText(/Live status unavailable/);
		expect(screen.getByText(/disabled by default and return HTTP 404 until explicitly enabled/)).toBeVisible();
	});
});

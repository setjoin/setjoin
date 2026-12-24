import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';

vi.mock('$app/state', async () => ({
	page: (await import('./layout-title-navigation.svelte')).navigationPage,
}));

import { authenticated, user, authInitializing, authResolution } from '$lib/stores/auth';
import { setLocale } from '$lib/i18n';
import { navigationPage } from './layout-title-navigation.svelte';
import Layout from './+layout.svelte';

function setPath(pathname: string) {
	navigationPage.url.pathname = pathname;
	navigationPage.error = null;
	navigationPage.status = 200;
}

describe('Layout document title across same-mount navigation', () => {
	beforeEach(() => {
		setLocale('en');
		document.title = '';
		navigationPage.url.pathname = '/inbox';
		navigationPage.url.hash = '';
		navigationPage.error = null;
		navigationPage.status = 200;
		const nextUser = { email: 'alice@test.local', isAdmin: true, hasMailbox: true };
		authenticated.set(true);
		user.set(nextUser);
		authInitializing.set(false);
		authResolution.set({ state: 'authenticated', attempt: 1, user: nextUser });
	});

	afterEach(() => {
		authenticated.set(false);
		user.set(null);
		authInitializing.set(true);
		authResolution.set({ state: 'probing', attempt: 0 });
		setLocale('en');
		document.title = '';
	});

	it('updates the same mounted title on task changes, back/forward, and the neutral unknown route', async () => {
		render(Layout);
		await waitFor(() => expect(document.title).toBe('Mail · Setjoin'));

		// In-app navigation keeps the mounted layout; only the reactive page moves.
		setPath('/calendar');
		await tick();
		await waitFor(() => expect(document.title).toBe('Calendar · Setjoin'));

		setPath('/admin/users');
		await tick();
		await waitFor(() => expect(document.title).toBe('Users · Admin · Setjoin'));

		setPath('/not-a-real-page');
		await tick();
		await waitFor(() => {
			expect(document.title).not.toContain('Users');
			expect(document.title).not.toContain('Admin');
		});
		expect(document.title).not.toContain('Mail');
		expect(document.title).toBe('Setjoin');

		// Browser back/forward is the same pathname change in reverse.
		setPath('/calendar');
		await tick();
		await waitFor(() => expect(document.title).toBe('Calendar · Setjoin'));
	});

	it('restores the layout title when leaving a receipt that owns its own title', async () => {
		document.title = 'Confirming booking · setjoin';
		setPath('/book/confirm');
		render(Layout);
		expect(document.title).toBe('Confirming booking · setjoin');

		setPath('/inbox');
		await tick();
		await waitFor(() => expect(document.title).toBe('Mail · Setjoin'));
	});
});

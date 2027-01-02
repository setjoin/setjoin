import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createRawSnippet, mount, tick, unmount } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { goto } from '$app/navigation';
import { page } from '$app/state';
import { authGeneration, authInitializing, authenticated, user, type AuthUser } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { resetStores, stubFetchRoutes } from '$lib/test-utils';
import type { ConsoleId } from '$lib/admin/consoles';
import type { JmapSession } from '$lib/types/jmap';
import AdminLayout from './+layout.svelte';
import MyRolesPage from './(access)/my-roles/+page.svelte';
const initialPath = Object.getOwnPropertyDescriptor(page.url, 'pathname');
afterAll(() => {
	if (initialPath) Object.defineProperty(page.url, 'pathname', initialPath);
	else Reflect.deleteProperty(page.url, 'pathname');
});

const routePath = new SvelteMap<string, string>();
// Make the mocked page URL reactive so route changes in tests drive layout effects.
Object.defineProperty(page.url, 'pathname', {
	configurable: true,
	get: () => routePath.get('pathname') ?? '/inbox',
	set: (value: string) => {
		routePath.set('pathname', value);
	},
});

const selfService = '/admin/my-roles';
const member: AuthUser = { email: 'member@example.test', userId: 17, isAdmin: false, hasMailbox: true };
const admin = { ...member, isAdmin: true };
const eligible = {
	roleGroupId: 5, name: 'Audit operator', eligible: true,
	policy: { maxDurationMinutes: 30, requireJustification: false }
};

function session(consoles: ConsoleId[] = [], isGuest = false, permissions: string[] = []): JmapSession {
	return {
		apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '',
		state: '1', username: member.email, accounts: {}, primaryAccounts: {}, isGuest,
		effectiveCapabilities: {
			apps: {},
			features: { device_lockdown: false, external_labels: true, guest_accounts: false, guest_invite: false }
		},
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } }
	};
}

// Supply the actual route as SvelteKit's children snippet; navigation and HTTP are the boundaries.
const roles = createRawSnippet(() => ({
	render: () => '<div></div>',
	setup(target) {
		const instance = mount(MyRolesPage, { target });
		return () => { void unmount(instance); };
	}
}));
const other = createRawSnippet(() => ({ render: () => '<h1>Other admin page</h1>' }));

function open(path = selfService) {
	page.url.pathname = path;
	return render(AdminLayout, { props: { children: path === selfService ? roles : other } });
}

function expectNoConsole() {
	expect(screen.queryByRole('navigation')).not.toBeInTheDocument();
	expect(screen.queryByRole('button', { name: /Open admin menu|Assist|Access/ })).not.toBeInTheDocument();
	expect(screen.queryByText('Roles & Permissions')).not.toBeInTheDocument();
}

describe('authenticated my-roles entry', () => {
	beforeEach(() => {
		resetStores();
		vi.mocked(goto).mockClear();
		authenticated.set(true);
		user.set(member);
		authInitializing.set(false);
		jmapSession.set(session());
		sessionResolved.set(true);
	});

	afterEach(() => {
		cleanup();
		page.url.pathname = '/inbox';
		authGeneration.set(0);
		sessionResolved.set(false);
		resetStores();
		vi.unstubAllGlobals();
	});

	it.each([true, false])('loads only personal roles on direct entry and remount without live consoles (isAdmin=%s)', async (isAdmin) => {
		user.set({ ...member, isAdmin });
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, [eligible]]]);
		const first = open();
		expect(await screen.findByText('Audit operator')).toBeVisible();
		expect(screen.getByRole('link', { name: 'Back to apps' })).toHaveAttribute('href', '/apps');
		expect(screen.getByRole('listitem')).toHaveTextContent('Activate');
		expectNoConsole();
		first.unmount();
		open();
		expect(await screen.findByText('Audit operator')).toBeVisible();
		expect(goto).not.toHaveBeenCalled();
	});

	it('does not mount Access controls for a mail-only member with no personal assignments', async () => {
		user.set(admin);
		jmapSession.set(session(['mail']));
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, []]]);
		open();
		expect(await screen.findByText('You have no admin role assignments yet.')).toBeVisible();
		expect(screen.queryByRole('button', { name: /Activate/ })).not.toBeInTheDocument();
		expectNoConsole();
		expect(goto).not.toHaveBeenCalled();
	});

	it('keeps normal Access navigation when the live session grants that console', async () => {
		user.set(admin);
		jmapSession.set(session(['access'], false, ['roles.manage']));
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, [eligible]]]);
		open();
		expect(await screen.findByText('Audit operator')).toBeVisible();
		expect(screen.getByRole('navigation')).toHaveTextContent('Roles & Permissions');
	});

	it.each(['probing', 'anonymous', 'missing user', 'guest account', 'guest session', 'unresolved'] as const)(
		'does not read personal roles or display admin controls while %s', async (state) => {
			jmapSession.set(session(['access'], state === 'guest session'));
			if (state === 'probing') authInitializing.set(true);
			if (state === 'anonymous') authenticated.set(false);
			if (state === 'missing user') user.set(null);
			if (state === 'guest account') user.set({ ...member, accountType: 'guest' });
			if (state === 'unresolved') sessionResolved.set(false);
			const wire = stubFetchRoutes([[/\/api\/admin\/me\/roles$/, [eligible]]]);
			open();
			await tick();
			expect(screen.queryByRole('heading', { name: 'My roles' })).not.toBeInTheDocument();
			expectNoConsole();
			expect(wire).not.toHaveBeenCalled();
			if (state === 'anonymous') expect(goto).toHaveBeenCalledWith('/');
			else expect(goto).not.toHaveBeenCalled();
		}
	);

	it('waits for discovery and offers a retry after it settles without a session', async () => {
		jmapSession.set(null);
		sessionResolved.set(false);
		const wire = stubFetchRoutes([
			[/\/\.well-known\/jmap$/, session()],
			[/\/api\/admin\/me\/roles$/, [eligible]]
		]);
		open();
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/loading/i);
		expect(goto).not.toHaveBeenCalled();
		sessionResolved.set(true);
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Could not check your access');
		expect(wire).not.toHaveBeenCalled();
		expectNoConsole();
		expect(goto).not.toHaveBeenCalled();
		await fireEvent.click(retry);
		expect(await screen.findByText('Audit operator')).toBeVisible();
		expectNoConsole();
		expect(goto).not.toHaveBeenCalled();
	});

	it.each([[true, '/admin/my-roles'], [false, '/apps']] as const)(
		'preserves the existing zero-console admin entry redirect (isAdmin=%s)', async (isAdmin, destination) => {
			user.set({ ...member, isAdmin });
			sessionResolved.set(false);
			open('/admin');
			await tick();
			expect(goto).not.toHaveBeenCalled();
			sessionResolved.set(true);
			await waitFor(() => expect(goto).toHaveBeenCalledWith(destination));
			expect(screen.queryByText('Other admin page')).not.toBeInTheDocument();
			expectNoConsole();
		}
	);

	it('does not grant a neighboring Access route to an unrelated console', async () => {
		user.set(admin);
		jmapSession.set(session(['mail'], false, ['queue.read']));
		open('/admin/roles');
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/admin'));
		expect(screen.queryByText('Other admin page')).not.toBeInTheDocument();
		expectNoConsole();
	});

	it('never carries a pending activation receipt to another member', async () => {
		stubFetchRoutes([
			[/\/api\/admin\/me\/roles$/, [eligible]],
			[/\/api\/admin\/me\/roles\/5\/activate$/, new Response(
				JSON.stringify({ status: 'pending_approval', pendingApproval: true }), { status: 202 }
			)]
		]);
		open();
		const row = await screen.findByRole('listitem');
		await fireEvent.click(within(row).getByRole('button', { name: 'Activate' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Activate' }));
		expect(await screen.findByText(/Audit operator.*pending approval/i)).toBeVisible();
		user.set({ ...member, userId: 23, email: 'another@example.test' });
		jmapSession.set({ ...session(), username: 'another@example.test' });
		await tick();
		const nextRow = await screen.findByRole('listitem');
		expect(within(nextRow).getByRole('button', { name: 'Activate' })).toBeEnabled();
		expect(screen.queryByText(/pending approval/i)).not.toBeInTheDocument();
	});

	it('discards an outstanding personal lookup when the signed-in member changes', async () => {
		let finish!: (roles: typeof eligible[]) => void;
		const slow = new Promise<typeof eligible[]>((resolve) => { finish = resolve; });
		const reads = vi.fn().mockReturnValueOnce(slow).mockResolvedValue([]);
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, reads]]);
		open();
		await waitFor(() => expect(reads).toHaveBeenCalledOnce());
		user.set({ ...member, userId: 23, email: 'another@example.test' });
		jmapSession.set({ ...session(), username: 'another@example.test' });
		expect(await screen.findByText('You have no admin role assignments yet.')).toBeVisible();
		finish([eligible]);
		await tick();
		expect(screen.queryByText('Audit operator')).not.toBeInTheDocument();
		expectNoConsole();
	});

	it('denies a non-admin member even with stale console and page grants', async () => {
		jmapSession.set(session(['auth'], false, ['users.read']));
		open('/admin/users');
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/apps'));
		expectNoConsole();
		expect(screen.queryByText('Other admin page')).toBeNull();
	});

	it('withholds the auth page during discovery and after a guest session replaces the member', async () => {
		user.set(admin);
		jmapSession.set(session(['auth'], false, ['users.read']));
		sessionResolved.set(false);
		open('/admin/users');
		expectNoConsole();
		expect(screen.queryByText('Other admin page')).toBeNull();
		sessionResolved.set(true);
		expect(await screen.findByText('Other admin page')).toBeVisible();
		jmapSession.set(session(['auth'], true));
		await tick();
		expectNoConsole();
		expect(screen.queryByText('Other admin page')).toBeNull();
	});

	it.each(['/admin', '/admin/users', '/admin/users/42', '/admin/unknown', '/admin/mdm-compliance'])('redirects %s without mounting the page or Assist', async path => {
		user.set(admin);
		jmapSession.set(session(['auth'], false, ['identity.write']));
		open(path);
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/admin/identity'));
		expectNoConsole();
		expect(screen.queryByText('Other admin page')).toBeNull();
	});

	it('keeps a denied Users deep link in Auth when Mail is also granted', async () => {
		user.set(admin);
		jmapSession.set(session(['mail', 'auth'], false, ['queue.read', 'identity.write']));
		open('/admin/users');
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/admin/identity'));
		expect(screen.queryByText('Other admin page')).toBeNull();
	});

	it('switches to the permitted Auth page and skips consoles without a landing page', async () => {
		user.set(admin);
		jmapSession.set(session(['mail', 'auth', 'access'], false, ['queue.read', 'identity.write']));
		open('/admin');
		expect(screen.queryByRole('button', { name: 'Access' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Auth admin' }));
		expect(goto).toHaveBeenCalledWith('/admin/identity');
	});

	it.each(['another admin', 'a new login'])('retires the page draft and Assist for %s with identical grants', async change => {
		user.set(admin);
		const doc = session(['auth'], false, ['users.read']);
		jmapSession.set(doc);
		page.url.pathname = '/admin/users';
		const children = createRawSnippet(() => ({ render: () => '<input aria-label="Admin draft">' }));
		render(AdminLayout, { props: { children } });
		await fireEvent.input(screen.getByLabelText('Admin draft'), { target: { value: 'pending edit' } });
		jmapSession.set({ ...doc });
		await tick();
		expect(screen.getByLabelText('Admin draft')).toHaveValue('pending edit');
		await fireEvent.click(screen.getByRole('button', { name: 'Assist' }));
		expect(await screen.findByRole('dialog', { name: 'Assist' })).toBeVisible();

		if (change === 'another admin') {
			user.set({ ...admin, userId: 23, email: 'another@example.test' });
			jmapSession.set({ ...doc, username: 'another@example.test' });
		} else {
			authGeneration.update(n => n + 1);
		}
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByLabelText('Admin draft')).toHaveValue('');
		expect(screen.getByRole('button', { name: 'Assist' })).toHaveAttribute('aria-expanded', 'false');
	});

	it('shows Assist on an authorized page and closes it when the page grant is revoked', async () => {
		user.set(admin);
		const doc = session(['auth'], false, ['users.read']);
		jmapSession.set(doc);
		open('/admin/users');
		expect(screen.getByText('Other admin page')).toBeVisible();
		await fireEvent.click(await screen.findByRole('button', { name: 'Assist' }));
		expect(screen.getByRole('dialog', { name: 'Assist' })).toBeVisible();
		jmapSession.set(session(['auth'], false, ['identity.write']));
		await tick();
		expect(screen.queryByRole('button', { name: 'Assist' })).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('restores the Assist trigger after an unfocused tap and Escape', async () => {
		user.set(admin);
		jmapSession.set(session(['auth'], false, ['users.read']));
		open('/admin/users');
		const trigger = screen.getByRole('button', { name: 'Assist' });
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: 'Assist' });
		expect(dialog).toHaveFocus();
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(trigger).toHaveFocus();
	});

	it('returns focus to the menu trigger after an unfocused touch-style open and Escape', async () => {
		user.set(admin);
		jmapSession.set(session(['access'], false, ['roles.manage']));
		stubFetchRoutes([[/\/api\/admin\/me\/roles$/, []]]);
		open();
		const trigger = await screen.findByRole('button', { name: /open admin menu/i });
		await fireEvent.click(trigger);
		const drawer = await screen.findByRole('dialog');
		expect(drawer).toHaveFocus();
		const signOut = within(drawer).getByRole('button', { name: 'Sign out' });
		expect(signOut).toHaveTextContent('Sign out');
		await fireEvent.keyDown(drawer, { key: 'Escape' });
		await tick();
		expect(trigger).toHaveFocus();
	});

	it('closes the mobile admin drawer and returns focus to its trigger after switching console', async () => {
		user.set(admin);
		jmapSession.set(session(['access', 'mail'], false, ['roles.manage', 'queue.read']));
		open('/admin/roles');
		const trigger = await screen.findByRole('button', { name: /open admin menu/i });
		trigger.focus();
		await fireEvent.click(trigger);
		const drawer = await screen.findByRole('dialog');
		expect(drawer).toHaveFocus();
		const mailTab = within(drawer).getByRole('button', { name: /^mail/i });
		await fireEvent.click(mailTab);
		expect(goto).toHaveBeenCalledWith('/admin');
		await tick();
		// A navigation guard can cancel the switch. The URL still owns the selection.
		expect(screen.getByRole('navigation')).toHaveTextContent('Roles & Permissions');
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(trigger).toHaveFocus();
	});
	it('marks only the most specific sidebar item current for system paths and follows a path change into the mail console', async () => {
		user.set(admin);
		jmapSession.set(session(['system', 'mail'], false, ['system.config', 'queue.read']));
		open('/admin/system');

		let nav = await screen.findByRole('navigation');
		let systemLink = await within(nav).findByRole('button', { name: /^system$/i });
		const welcomeLink = await within(nav).findByRole('button', { name: /welcome email/i });
		expect(systemLink).toHaveAttribute('aria-current', 'true');
		expect(welcomeLink).not.toHaveAttribute('aria-current');
		expect(
			within(nav).getAllByRole('button').filter((link) => link.getAttribute('aria-current') === 'true')
		).toHaveLength(1);

		page.url.pathname = '/admin/system/welcome-email';
		await waitFor(() => {
			nav = screen.getByRole('navigation');
			expect(within(nav).getByRole('button', { name: /welcome email/i })).toHaveAttribute('aria-current', 'true');
		});

		nav = screen.getByRole('navigation');
		systemLink = within(nav).getByRole('button', { name: /^system$/i });
		expect(systemLink).not.toHaveAttribute('aria-current');
		expect(
			within(nav).getAllByRole('button').filter((link) => link.getAttribute('aria-current') === 'true')
		).toHaveLength(1);

		page.url.pathname = '/admin/queue';
		await waitFor(() => {
			expect(screen.getByRole('navigation')).toHaveTextContent(/queue/i);
		});

		nav = screen.getByRole('navigation');
		const queueLink = within(nav).getByRole('button', { name: /^queue$/i });
		expect(queueLink).toHaveAttribute('aria-current', 'true');
		expect(
			within(nav).getAllByRole('button').filter((link) => link.getAttribute('aria-current') === 'true')
		).toHaveLength(1);
	});
});

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { goto } from '$app/navigation';
import { page } from '$app/state';
import { setLocale } from '$lib/i18n';
import { registerShortcut } from '$lib/hooks/useKeyboard.svelte';
import { authenticated, authResolution, impersonating, user, type AuthUser } from '$lib/stores/auth';
import { composeStore } from '$lib/stores/compose';
import { jmapSession } from '$lib/stores/session';
import type { JmapSession } from '$lib/types/jmap';
import AppTopbar from './AppTopbar.svelte';
import * as deferredViews from './deferredViews';

const mail = 'urn:ietf:params:jmap:mail';
const member: AuthUser = { email: 'alice@example.test', userId: 7, isAdmin: false, hasMailbox: true };
const apps = { mail: true, calendar: true, contacts: true };
const key = 'sj-quick-commands:v1:7:42';

function session(primary = '42', username = member.email): JmapSession {
	return {
		username, apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: 's1',
		accounts: { [primary]: { name: username, isPersonal: true, accountCapabilities: {} } },
		primaryAccounts: { [mail]: primary }, capabilities: {}, effectiveCapabilities: { apps, features: {} }
	};
}

function signIn(actor = member, primary = '42') {
	authResolution.set({ state: 'authenticated', attempt: 1, user: actor });
	user.set(actor);
	authenticated.set(true);
	jmapSession.set(session(primary, actor.email));
}

const mount = () => render(AppTopbar, { title: 'Mail', onCommandPalette: vi.fn() });
const button = (name: string) => screen.getByRole('button', { name });
const toolbar = () => screen.getByRole('toolbar', { name: 'Quick commands' });
const edit = 'Customize quick commands';
const order = () => within(toolbar()).getAllByRole('button').map(b => b.getAttribute('aria-label'));

async function openEditor(trigger = button(edit)) {
	await fireEvent.click(trigger);
	expect(screen.getByRole('dialog', { name: edit })).toHaveFocus();
	await screen.findByRole('button', { name: 'Restore default commands' });
}

beforeEach(() => {
	signIn();
	vi.mocked(goto).mockClear();
});

afterEach(() => {
	vi.restoreAllMocks();
	page.url.searchParams.delete('mbx');
	authenticated.set(false);
	authResolution.set({ state: 'anonymous', status: 401, attempt: 2 });
	user.set(null);
	impersonating.set(false);
	jmapSession.set(null);
	composeStore.reset();
	setLocale('en');
	localStorage.clear();
});

describe('personal quick commands in AppTopbar', () => {
	it('has one roving tab stop and runs only the selected command', async () => {
		mount();
		expect(order()).toEqual(['New message', 'Calendar', edit]);
		const first = button('New message');
		first.focus();
		await fireEvent.keyDown(first, { key: 'ArrowRight' });
		expect(button('Calendar')).toHaveFocus();
		expect(toolbar().querySelectorAll('[tabindex="0"]')).toHaveLength(1);
		await fireEvent.click(button('Calendar'));
		expect(goto).toHaveBeenCalledWith('/calendar');
		await fireEvent.keyDown(button('Calendar'), { key: 'End' });
		expect(button(edit)).toHaveFocus();
		await fireEvent.keyDown(button(edit), { key: 'Home' });
		expect(first).toHaveFocus();
		const open = vi.spyOn(composeStore, 'open');
		await fireEvent.click(first);
		expect(open).toHaveBeenCalledOnce();
	});

	it('loads the editor only on demand and drops a pending editor when the owner changes', async () => {
		const waiting = Promise.withResolvers<void>();
		const loadActual = deferredViews.loadQuickCommandEditor;
		const load = vi.spyOn(deferredViews, 'loadQuickCommandEditor').mockImplementationOnce(async () => {
			await waiting.promise;
			return loadActual();
		});
		mount();
		expect(order()).toEqual(['New message', 'Calendar', edit]);
		expect(load).not.toHaveBeenCalled();
		const action = vi.fn();
		const releaseShortcut = registerShortcut('e', action);
		try {
			await fireEvent.click(button(edit));
			const dialog = screen.getByRole('dialog', { name: edit });
			expect(dialog).toHaveFocus();
			expect(within(dialog).getByRole('status')).toBeInTheDocument();
			await fireEvent.keyDown(dialog, { key: 'e' });
			expect(action).not.toHaveBeenCalled();
			signIn(member, '43');
			await tick();
			expect(screen.queryByRole('dialog')).toBeNull();
		} finally {
			waiting.resolve();
			releaseShortcut();
		}
		await vi.dynamicImportSettled();
		expect(load).toHaveBeenCalledOnce();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(order()).toEqual(['New message', 'Calendar', edit]);
	});

	it('recovers a failed editor import inside the original focus trap', async () => {
		const load = vi.spyOn(deferredViews, 'loadQuickCommandEditor')
			.mockRejectedValueOnce(new Error('private URL'));
		mount();
		const trigger = button(edit);
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: edit });
		const retry = await within(dialog).findByRole('button', { name: 'Retry' });
		expect(within(dialog).getByRole('alert')).not.toHaveTextContent('private URL');
		expect(load).toHaveBeenCalledOnce();
		await fireEvent.click(retry);
		await within(dialog).findByRole('button', { name: 'Pin Contacts' });
		expect(load).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('dialog', { name: edit })).toBe(dialog);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(trigger).toHaveFocus();
	});

	it('keeps focus on the edited command or its neighbor, including boundaries and empty lists', async () => {
		mount();
		const trigger = button(edit);
		trigger.focus();
		await openEditor(trigger);
		await fireEvent.click(button('Pin Contacts'));
		expect(button('Unpin Contacts')).toHaveFocus();
		await fireEvent.click(button('Move Contacts up'));
		expect(button('Move Contacts up')).toHaveFocus();
		await fireEvent.click(button('Move Contacts up'));
		expect(button('Move Contacts up')).toBeDisabled();
		expect(button('Move Contacts down')).toHaveFocus();
		expect(order()).toEqual(['Contacts', 'New message', 'Calendar', edit]);
		await fireEvent.click(button('Move Contacts down'));
		expect(button('Move Contacts down')).toHaveFocus();
		await fireEvent.click(button('Unpin Contacts'));
		expect(button('Unpin Calendar')).toHaveFocus();
		await fireEvent.click(button('Unpin Calendar'));
		expect(button('Unpin New message')).toHaveFocus();
		await fireEvent.click(button('Unpin New message'));
		expect(button('Pin New message')).toHaveFocus();
		expect(order()).toEqual([edit]);
		await fireEvent.click(button('Restore default commands'));
		expect(order()).toEqual(['New message', 'Calendar', edit]);
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(trigger).toHaveFocus();
	});

	it('blocks inbox shortcuts throughout the drawer and releases them on Escape', async () => {
		const action = vi.fn();
		const cleanups = ['e', '#'].map(key => registerShortcut(key, action));
		try {
			mount();
			await openEditor();
			for (const target of [screen.getByRole('dialog'), button('Close'), button('Pin Contacts')]) {
				target.focus();
				await fireEvent.keyDown(target, { key: 'e' });
				await fireEvent.keyDown(target, { key: '#', shiftKey: true });
			}
			jmapSession.set({ ...session(), effectiveCapabilities: { apps: { mail: true }, features: {} } });
			await tick();
			expect(screen.getByRole('dialog')).toHaveFocus();
			await fireEvent.keyDown(document.activeElement!, { key: '#' });
			expect(action).not.toHaveBeenCalled();
			await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
			expect(screen.queryByRole('dialog')).toBeNull();
			await fireEvent.keyDown(document, { key: 'e' });
			expect(action).toHaveBeenCalledOnce();
		} finally {
			cleanups.forEach(cleanup => cleanup());
		}
	});

	it('isolates both users and primary accounts and reloads only the active order', async () => {
		const view = mount();
		await openEditor();
		await fireEvent.click(button('Move Calendar up'));
		const read = vi.spyOn(localStorage, 'getItem');
		signIn({ ...member, userId: 8, email: 'bob@example.test' });
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(read).toHaveBeenCalledWith('sj-quick-commands:v1:8:42');
		expect(read).not.toHaveBeenCalledWith(key);
		expect(order()).toEqual(['New message', 'Calendar', edit]);
		await openEditor();
		await fireEvent.click(button('Unpin New message'));
		signIn(member, '43');
		await tick();
		expect(read).toHaveBeenCalledWith('sj-quick-commands:v1:7:43');
		expect(read).not.toHaveBeenCalledWith(key);
		expect(order()).toEqual(['New message', 'Calendar', edit]);
		await openEditor();
		await fireEvent.click(button('Pin Contacts'));
		view.unmount();
		signIn();
		mount();
		expect(order()).toEqual(['Calendar', 'New message', edit]);
		expect(localStorage.getItem('sj-quick-commands:v1:8:42')).toBe('["calendar"]');
		expect(localStorage.getItem('sj-quick-commands:v1:7:43')).toBe('["compose","calendar","contacts"]');
	});

	it.each([
		['guest profile', () => signIn({ ...member, accountType: 'guest' })],
		['guest discovery', () => jmapSession.set({ ...session(), isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['unresolved identity', () => signIn({ ...member, userId: undefined })],
		['unsafe ID', () => signIn({ ...member, userId: Number.MAX_SAFE_INTEGER + 1 })],
		['offline session', () => authResolution.set({ state: 'offline-authorized-native', attempt: 1, user: member })],
		['stale discovery', () => jmapSession.set(session('42', 'other@example.test'))],
		['nonpersonal account', () => {
			const other = session();
			other.accounts['42'].isPersonal = false;
			jmapSession.set(other);
		}],
		['invalid primary', () => jmapSession.set(session('042'))],
		['delegation', () => page.url.searchParams.set('mbx', '43')]
	] as const)('does not read personal preferences during %s', (_, setup) => {
		setup();
		const read = vi.spyOn(localStorage, 'getItem');
		mount();
		expect(screen.queryByRole('toolbar')).toBeNull();
		expect(read).not.toHaveBeenCalledWith(expect.stringContaining('sj-quick-commands:'));
	});

	it.each([
		['logout', () => authenticated.set(false)],
		['user switch', () => signIn({ ...member, userId: 8 })],
		['primary switch', () => signIn(member, '43')],
		['delegated navigation', () => page.url.searchParams.set('mbx', '43')],
		['revocation', () => jmapSession.set({ ...session(), effectiveCapabilities: { apps: {}, features: {} } })]
	] as const)('rejects clicks before DOM refresh on %s', async (_, revoke) => {
		mount();
		const compose = button('New message');
		const calendar = button('Calendar');
		await openEditor();
		const remove = button('Unpin Calendar');
		const reset = button('Restore default commands');
		const open = vi.spyOn(composeStore, 'open');
		const write = vi.spyOn(localStorage, 'setItem');
		revoke();
		compose.click();
		calendar.click();
		remove.click();
		reset.click();
		await tick();
		expect(open).not.toHaveBeenCalled();
		expect(goto).not.toHaveBeenCalled();
		expect(write).not.toHaveBeenCalled();
	});

	it('does not run a previous account’s overflow command after a switch', async () => {
		vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(96);
		mount();
		await fireEvent.click(button('More actions'));
		const calendar = screen.getByRole('menuitem', { name: 'Calendar' });
		signIn(member, '43');
		calendar.click();
		await tick();
		expect(goto).not.toHaveBeenCalled();
	});

	it('removes revoked entries in both the toolbar and the open editor', async () => {
		mount();
		await openEditor();
		const limited = session();
		limited.accounts['42'].isReadOnly = true;
		limited.effectiveCapabilities = { apps: { mail: true }, features: {} };
		jmapSession.set(limited);
		await tick();
		expect(order()).toEqual([edit]);
		expect(screen.queryByRole('button', { name: /Calendar|New message/ })).toBeNull();
		expect(button('Pin Mail')).toBeEnabled();
		jmapSession.set(null);
		await tick();
		expect(screen.queryByRole('toolbar')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('keeps customization and keyboard overflow usable as zoom reduces available CSS width', async () => {
		let width = 480;
		vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockImplementation(() => width);
		mount();
		expect(order()).toEqual(['New message', 'Calendar', edit]);
		button('Calendar').focus();
		width = 96;
		await fireEvent.resize(window);
		expect(order()).toEqual([edit, 'More actions']);
		expect(button('More actions')).toHaveFocus();
		await fireEvent.keyDown(button('More actions'), { key: 'ArrowDown' });
		const first = screen.getByRole('menuitem', { name: 'New message' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		const calendar = screen.getByRole('menuitem', { name: 'Calendar' });
		expect(calendar).toHaveFocus();
		jmapSession.set({ ...session(), effectiveCapabilities: { apps: { mail: true }, features: {} } });
		calendar.click();
		await tick();
		expect(goto).not.toHaveBeenCalled();
		expect(order()).toEqual(['New message', edit]);
		await openEditor();
		await fireEvent.click(button('Pin Mail'));
		await fireEvent.click(button('Move Mail up'));
		expect(button('Move Mail down')).toHaveFocus();
		await fireEvent.click(button('Unpin Mail'));
		expect(button('Unpin New message')).toHaveFocus();
	});

	it('restores a toolbar tab stop when zooming out, without stealing focus from another control', async () => {
		let width = 96;
		vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockImplementation(() => width);
		mount();
		await fireEvent.keyDown(button('More actions'), { key: 'ArrowDown' });
		expect(screen.getByRole('menuitem', { name: 'New message' })).toHaveFocus();
		width = 480;
		await fireEvent.resize(window);
		expect(button('New message')).toHaveFocus();
		const palette = screen.getByRole('button', { name: /Open command palette/ });
		palette.focus();
		width = 96;
		await fireEvent.resize(window);
		expect(palette).toHaveFocus();
	});

	it('reports failed persistence and keeps the changed order usable', async () => {
		mount();
		await openEditor();
		vi.spyOn(localStorage, 'setItem').mockImplementationOnce(() => { throw new Error('quota'); });
		await fireEvent.click(button('Pin Contacts'));
		expect(screen.getByRole('status')).toHaveTextContent('could not be saved');
		expect(order()).toEqual(['New message', 'Calendar', 'Contacts', edit]);
		await fireEvent.click(button('Restore default commands'));
		expect(screen.queryByRole('status')).toBeNull();
	});

	it('updates command and editor labels in place across languages', async () => {
		mount();
		await openEditor();
		const up = button('Move Calendar up');
		up.focus();
		setLocale('zh');
		await tick();
		expect(button('上移“日历”')).toHaveFocus();
		expect(screen.getByRole('toolbar', { name: '常用命令' })).toBeVisible();
		setLocale('de');
		await tick();
		expect(button('„Kalender“ nach oben verschieben')).toHaveFocus();
		expect(screen.getByRole('dialog', { name: 'Schnellzugriff anpassen' })).toBeVisible();
	});
});

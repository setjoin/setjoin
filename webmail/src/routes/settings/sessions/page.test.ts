import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authGeneration, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';

function openPage() {
	const email = 'member@example.org';
	return renderAsUser(Page, {}, { userId: 1, accountType: 'member', email }, { username: email });
}

const button = (name: string) => screen.getByRole('button', { name });
const dialog = () => within(screen.getByRole('dialog'));
const everywhere = 'Sign out everywhere';
const enter = (value: string) => fireEvent.input(dialog().getByRole('textbox'), { target: { value } });

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	cleanup();
	const calls = vi.mocked(globalThis.fetch).mock.calls.length;
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	resetStores();
	authGeneration.set(0);
	impersonating.set(false);
	sessionResolved.set(false);
	setLocale('en');
	expect(calls).toBe(0);
});

describe('/settings/sessions', () => {
	it('shows sample data, protects this session and updates the selected generation only', async () => {
		await openPage();
		expect(screen.getByText(/Your devices and account stay connected/)).toBeVisible();
		const current = screen.getByText('Current session').closest('li');
		expect(current).toHaveTextContent('Firefox');
		expect(current?.querySelector('button')).toBeNull();
		const action = button('Sign out of Safari on iPhone');
		action.focus();
		await fireEvent.click(action);
		expect(screen.getByRole('dialog')).toHaveTextContent('Only the sample Safari session on iPhone');
		await fireEvent.click(dialog().getByRole('button', { name: 'Cancel' }));
		expect(action).toHaveFocus();
		expect(screen.queryByText('Evicted')).toBeNull();
		await fireEvent.click(action);
		await fireEvent.click(dialog().getByRole('button', { name: 'Sign out' }));
		expect(screen.getByText('Evicted').closest('li')).toHaveTextContent(/Safari.*Generation 2/);
		expect(screen.getByText('1 session generation evicted. Its sample connection closed.')).toBeVisible();
		await waitFor(() => expect(screen.getByRole('heading', { name: '3 active sessions' })).toHaveFocus());
		expect(button('Sign out of Setjoin on iPhone')).toBeEnabled();
		expect(screen.queryByRole('button', { name: /Sign out device/ })).toBeNull();
	});

	it('requires exact typed confirmation, clears it on Escape and includes the current session', async () => {
		await openPage();
		await fireEvent.click(button('Sign out device · iPhone'));
		expect(screen.getByRole('dialog')).toHaveTextContent('all 2 sample sessions on iPhone');
		await fireEvent.click(dialog().getByRole('button', { name: 'Sign out device' }));
		expect(screen.getAllByText('Evicted')).toHaveLength(2);
		await fireEvent.click(button(everywhere));
		expect(screen.getByRole('dialog')).toHaveTextContent('all 2 sample sessions, including your current session');
		const submit = () => dialog().getByRole('button', { name: everywhere });
		expect(submit()).toBeDisabled();
		for (const invalid of ['all', ' ALL', 'ALL ']) {
			await enter(invalid);
			expect(submit()).toBeDisabled();
		}
		await enter('ALL');
		expect(submit()).toBeEnabled();
		await fireEvent.keyDown(dialog().getByRole('textbox'), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getAllByText('Evicted')).toHaveLength(2);
		await fireEvent.click(button(everywhere));
		expect(dialog().getByRole('textbox')).toHaveValue('');
		expect(submit()).toBeDisabled();
		await enter('ALL');
		await fireEvent.click(submit());
		expect(screen.getAllByText('Evicted')).toHaveLength(4);
		expect(screen.queryByText('Current session')).toBeNull();
		expect(screen.queryByRole('button', { name: everywhere })).toBeNull();
		expect(screen.getByText(/No active sessions/)).toBeVisible();
		await fireEvent.click(button('Reset preview'));
		expect(screen.getByText('4 active sessions')).toHaveFocus();
		expect(screen.queryByText('Evicted')).toBeNull();
	});

	it('drops results, confirmation text and the open dialog on same-user rotation or discovery replacement', async () => {
		await openPage();
		for (const rotate of [
			() => authGeneration.update(n => n + 1),
			() => jmapSession.update(session => session && { ...session }),
			() => user.update(member => member && { ...member, userId: 2 })
		]) {
			await fireEvent.click(button('Sign out of Chrome on Linux desktop'));
			await fireEvent.click(dialog().getByRole('button', { name: 'Sign out' }));
			await fireEvent.click(button(everywhere));
			await enter('ALL');
			dialog().getByRole('textbox').focus();
			rotate();
			await waitFor(() => expect(screen.getByRole('heading', { level: 1 })).toHaveFocus());
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(screen.getByText('No session generations evicted.')).toBeVisible();
			expect(screen.getByText('4 active sessions')).toBeVisible();
			await fireEvent.click(button(everywhere));
			expect(dialog().getByRole('textbox')).toHaveValue('');
			expect(dialog().getByRole('button', { name: everywhere })).toBeDisabled();
			await fireEvent.click(dialog().getByRole('button', { name: 'Cancel' }));
		}
	});

	it('withholds controls during discovery and after access loss or login teardown', async () => {
		const controller = new AbortController();
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(controller.signal);
		sessionResolved.set(false);
		await openPage();
		expect(screen.getByText('Checking access…', { selector: 'p' })).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		sessionResolved.set(true);
		await tick();
		await fireEvent.click(button(everywhere));
		impersonating.set(true);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('dialog')).toBeNull();
		impersonating.set(false);
		await tick();
		expect(button(everywhere)).toBeEnabled();
		controller.abort();
		await tick();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText('Current session')).toBeNull();
	});

	it('rejects guest discovery, another account and missing Mail access', async () => {
		await openPage();
		for (const change of [
			{ isGuest: true },
			{ isGuest: false, username: 'other@example.org' },
			{ username: 'member@example.org', effectiveCapabilities: { apps: { mail: false }, features: {} } }
		]) {
			jmapSession.update(session => session && { ...session, ...change });
			await tick();
			expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByText('Current session')).toBeNull();
		}
	});

	it.each([
		['zh', '会话与设备', '您', '退出所有会话', '全部'],
		['de', 'Sitzungen und Geräte', 'Sie', 'Überall abmelden', 'ALLE']
	] as const)('uses formal %s copy and a localized confirmation word', async (language, title, formal, action, word) => {
		await openPage();
		setLocale(language);
		await tick();
		const heading = screen.getByRole('heading', { level: 1, name: title });
		expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
		await fireEvent.click(button(action));
		expect(screen.getByRole('dialog')).toHaveTextContent(formal);
		await enter('ALL');
		expect(dialog().getByRole('button', { name: action })).toBeDisabled();
		await enter(word);
		expect(dialog().getByRole('button', { name: action })).toBeEnabled();
	});
});

import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

function openPage() {
	return renderAsUser(Page, {}, { userId: 1, accountType: 'member' }, {
		effectiveCapabilities: { apps: { calendar: true }, features: {} }
	});
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('combobox')).toBeNull();
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent(i18n.t('shell.page_access_denied'));
	expect(screen.queryByRole('link')).toBeNull();
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	cleanup();
	const requests = vi.mocked(globalThis.fetch).mock.calls.length;
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	resetStores();
	authGeneration.set(0);
	sessionResolved.set(false);
	impersonating.set(false);
	i18n.setLocale('en');
	expect(requests).toBe(0);
});

describe('/settings/calendar-freebusy', () => {
	it('requires a warning and confirmation for each increase, and narrows immediately', async () => {
		await openPage();
		const level = screen.getByRole('combobox', { name: 'Preview visibility' });
		const choose = (value: string) => fireEvent.change(level, { target: { value } });
		const results = () => screen.getAllByRole('definition').map(row => row.textContent?.trim());
		const confirmButton = () => screen.getByRole('button', { name: 'Show sample details' });
		expect(screen.getByText(/Free, Busy, Tentative or Out of office \(OOF\)/)).toBeVisible();
		expect(screen.getByText(/sharing settings stay unchanged/)).toBeVisible();
		expect(level).toHaveValue('BusyOnly');
		expect(results()).toEqual(['Busy', 'Busy']);
		expect(screen.queryByRole('button')).toBeNull();

		await choose('Full');
		expect(confirmButton()).toHaveAccessibleDescription(/subject, location and attendee list/);
		expect(results()).toEqual(['Busy', 'Busy']);
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(level).toHaveFocus();
		expect(level).toHaveValue('BusyOnly');
		expect(screen.queryByRole('button')).toBeNull();
		expect(results()).toEqual(['Busy', 'Busy']);

		await choose('Full');
		await choose('Limited');
		expect(confirmButton()).toHaveAccessibleDescription(/subject and location/);
		expect(screen.queryByText(/attendee list/)).toBeNull();
		expect(results()).toEqual(['Busy', 'Busy']);
		await fireEvent.click(confirmButton());
		expect(level).toHaveFocus();
		const limited = ['Busy · Project review · Room A', 'Busy'];
		expect(results()).toEqual(limited);
		await choose('Full');
		expect(results()).toEqual(limited);
		expect(confirmButton()).toHaveAccessibleDescription(/attendee list/);
		await fireEvent.click(confirmButton());
		expect(results()).toEqual(['Busy · Project review · Room A · Alex, Sam', 'Busy']);
		await choose('Limited');
		expect(results()).toEqual(limited);
		await choose('BusyOnly');
		expect(results()).toEqual(['Busy', 'Busy']);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('discards both confirmed and pending visibility when the session changes', async () => {
		await openPage();
		for (const confirmed of [false, true]) {
			const level = screen.getByRole('combobox');
			await fireEvent.change(level, { target: { value: 'Full' } });
			const button = screen.getByRole('button', { name: 'Show sample details' });
			button.focus();
			if (confirmed) await fireEvent.click(button);
			authGeneration.update(n => n + 1);
			await tick();
			expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
			expect(screen.getByRole('combobox')).toHaveValue('BusyOnly');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByText('Project review')).toBeNull();
		}
	});

	it('keeps the heading and live regions through discovery, reauthentication and denial', async () => {
		sessionResolved.set(false);
		const { container } = await openPage();
		const heading = screen.getByRole('heading', { level: 1, name: 'Calendar availability sharing' });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveTextContent('Checking access…');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		expect(status).toBeEmptyDOMElement();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		const panel = screen.getByRole('region', { name: 'Free/busy sharing' });
		expect(within(panel).getByRole('status')).toHaveTextContent('Your calendar sharing policy is unavailable.');
		expect(panel.querySelector('button, form, dl, ul')).toBeNull();
		expect(source).toContain('<CalendarFreeBusyPolicyPanel policy={null} />');
		const back = screen.getByRole('link');
		expect(back).toHaveAttribute('href', '/settings');
		back.focus();
		authInitializing.set(true);
		await tick();
		expect(heading).toHaveFocus();
		expect(panel).not.toBeInTheDocument();
		expect(status).toHaveTextContent('Checking access…');

		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['missing account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest session', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['missing discovery', () => jmapSession.set(null)],
		['missing capabilities', () => jmapSession.update(s => s && { ...s, effectiveCapabilities: undefined })],
		['unrelated grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { mail: true }, features: {} }
		})],
		['revoked calendar grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { calendar: false }, features: {} }
		})]
	] as const)('withdraws the panel on %s', async (_, revoke) => {
		await openPage();
		expect(screen.getByRole('region')).toBeVisible();
		screen.getByRole('link').focus();
		revoke();
		await tick();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
	});

	it('remounts for each new owner without stealing focus outside the page', async () => {
		const { authUser } = await openPage();
		const outside = document.body.appendChild(document.createElement('button'));
		try {
			outside.focus();
			for (const change of [
				() => user.set({ ...authUser, userId: 2 }),
				() => authGeneration.update(n => n + 1),
				() => jmapSession.update(s => s && { ...s })
			]) {
				const original = screen.getByRole('region');
				change();
				await tick();
				expect(original).not.toBeInTheDocument();
				expect(screen.getByRole('region')).toBeVisible();
				expect(outside).toHaveFocus();
			}
		} finally {
			outside.remove();
		}
	});

	it('rejects an already ended login', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts and closes immediately on the current abort until a fresh login', async () => {
		const old = new AbortController();
		const active = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(old.signal);
		await openPage();
		const heading = screen.getByRole('heading', { level: 1 });
		screen.getByRole('link').focus();
		signal.mockReturnValue(active.signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(heading).toHaveFocus();
		const replacement = screen.getByRole('region');
		const back = screen.getByRole('link');
		back.focus();
		old.abort();
		await tick();
		expect(screen.getByRole('region')).toBe(replacement);
		expect(back).toHaveFocus();
		active.abort();
		await tick();
		expectDenied();
		expect(heading).toHaveFocus();
		jmapSession.update(s => s && { ...s });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(screen.getByRole('region')).toBeVisible();
	});

	it.each([
		['zh', '日历忙闲信息共享', '您', /参与者名单/, '忙碌'],
		['de', 'Kalenderfreigabe für Frei/Gebucht-Zeiten', 'Sie', /Teilnehmerliste/, 'Gebucht']
	] as const)('switches to %s in place and retains focus', async (language, title, formal, warning, busy) => {
		await openPage();
		const panel = screen.getByRole('region');
		const level = screen.getByRole('combobox');
		await fireEvent.change(level, { target: { value: 'Full' } });
		const back = screen.getByRole('link');
		back.focus();
		i18n.setLocale(language);
		await tick();
		const heading = screen.getByRole('heading', { level: 1, name: title });
		expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
		expect(pageTitle('/settings/calendar-freebusy')).toContain(title);
		expect(screen.getByRole('region')).toBe(panel);
		expect(panel).toHaveAttribute('lang', language);
		expect(level).toHaveValue('Full');
		expect(screen.getByText(warning)).toHaveAttribute('role', 'alert');
		expect(screen.getAllByRole('definition').map(row => row.textContent)).toEqual([busy, busy]);
		expect(back).toHaveAccessibleName(i18n.t('settings.title'));
		expect(back).toHaveFocus();
		user.set(null);
		await tick();
		expectDenied();
		expect(screen.getByRole('alert')).toHaveTextContent(formal);
		expect(heading).toHaveFocus();
	});

	it('isolates the title and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) =>
			key === 'shell.page.settings_calendar_freebusy' ? 'A\u0000\u0085\u202e\u2066\u2028\u2029B' : translate(key, params));
		await openPage();
		const title = screen.getByRole('heading', { level: 1 }).querySelector('bdi');
		expect(title).toHaveAttribute('dir', 'auto');
		expect(title?.textContent).toBe('AB');
	});

	it('keeps touch targets and focus indicators visible in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const styles = rules.filter(rule => rule instanceof CSSStyleRule);
		expect(styles.find(rule => rule.selectorText === 'h1:focus')?.style.overflow).toBe('visible');
		expect(styles.find(rule => rule.selectorText === 'a')?.style).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingInline: 'var(--space-2)'
		});
		const media = rules.filter(rule => rule instanceof CSSMediaRule);
		const normal = media.find(rule => rule.conditionText === '(forced-colors: none)');
		const forced = media.find(rule => rule.conditionText === '(forced-colors: active)');
		expect(normal?.cssText).toMatch(/h1:focus-visible,\s*a:focus-visible\s*\{[^}]*var\(--focus-ring\)/);
		expect(forced?.cssText).toMatch(/h1:focus-visible,\s*a:focus-visible\s*\{[^}]*solid Highlight[^}]*box-shadow: none/i);
		expect(forced?.cssText).toMatch(/border-color: ButtonBorder/i);
	});
});

import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authGeneration, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const member = { userId: 1, accountType: 'member' } as const;
const panel = () => screen.getByRole('region', { name: 'ActiveSync devices' });

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent('You can’t view mobile devices with this account.');
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.spyOn(globalThis, 'fetch');
});

afterEach(() => {
	cleanup();
	const requests = vi.mocked(globalThis.fetch).mock.calls.length;
	vi.restoreAllMocks();
	resetStores();
	sessionResolved.set(false);
	authGeneration.set(0);
	setLocale('en');
	expect(requests).toBe(0);
});

describe('/settings/mobile-devices', () => {
	it('keeps the heading and both live regions through discovery, display and Mail revocation', async () => {
		sessionResolved.set(false);
		const { container } = await renderAsUser(Page, {}, member);
		const heading = screen.getByRole('heading', { level: 1, name: 'Mobile devices' });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toHaveTextContent('Loading...');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		const original = panel();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toBeEmptyDOMElement();
		expect(screen.getAllByRole('alert')).toContain(alert);
		expect(alert).toBeEmptyDOMElement();

		jmapSession.update(session => session && {
			...session, effectiveCapabilities: { apps: { mail: false }, features: {} }
		});
		await tick();
		expect(original).not.toBeInTheDocument();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it.each([
		['missing account type', {}, {}],
		['guest account', { accountType: 'guest' }, {}],
		['guest session', member, { isGuest: true }],
		['missing capabilities', member, { effectiveCapabilities: undefined }],
		['missing Mail grant', member, { effectiveCapabilities: { apps: { drive: true }, features: {} } }]
	] as const)('withholds devices and navigation for %s', async (_, account, session) => {
		await renderAsUser(Page, {}, account, session);
		expectDenied();
	});

	it('shows an unavailable inventory without claiming zero devices or offering commands', async () => {
		const { container } = await renderAsUser(Page, {}, member);
		expect(within(panel()).getByRole('alert')).toHaveTextContent('ActiveSync devices are unavailable.');
		expect(container).not.toHaveTextContent('No ActiveSync devices.');
		expect(container.querySelector('ul, button, form, dialog')).toBeNull();
		const back = screen.getByRole('link', { name: 'Settings' });
		expect(back).toHaveAttribute('href', '/settings');
		back.focus();
		expect(back).toHaveFocus();
		user.set(null);
		await tick();
		expectDenied();
	});

	it('remounts for each owner and retires the abort listener on replacement and unmount', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await renderAsUser(Page, {}, member);
		function listenerLifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(value => value + 1),
			() => jmapSession.update(session => session && { ...session })
		]) {
			const original = panel();
			const lifetime = listenerLifetime();
			expect(lifetime?.aborted).toBe(false);
			change();
			await tick();
			expect(lifetime?.aborted).toBe(true);
			expect(original).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
		}
		const lifetime = listenerLifetime();
		expect(lifetime?.aborted).toBe(false);
		unmount();
		expect(lifetime?.aborted).toBe(true);
	});

	it('rejects a login that ended before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await renderAsUser(Page, {}, member);
		expectDenied();
	});

	it('ignores an old logout and withdraws the panel when the current login ends', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		await renderAsUser(Page, {}, member);
		signal.mockReturnValue(current.signal);
		authGeneration.update(value => value + 1);
		await tick();
		const replacement = panel();
		previous.abort();
		await tick();
		expect(panel()).toBe(replacement);
		current.abort();
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(value => value + 1);
		await tick();
		expect(panel()).toBeVisible();
	});

	it.each([
		['zh', '移动设备', 'ActiveSync 设备', '无法获取 ActiveSync 设备列表。', '设置', '您无法使用此账户查看移动设备。'],
		['de', 'Mobilgeräte', 'ActiveSync-Geräte', 'ActiveSync-Geräte sind nicht verfügbar.', 'Einstellungen',
			'Sie können mit diesem Konto keine Mobilgeräte anzeigen.']
	] as const)('switches to %s in place and localizes denial', async (language, title, name, message, link, denied) => {
		await renderAsUser(Page, {}, member);
		const original = panel();
		setLocale(language);
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
		expect(screen.getByRole('region', { name })).toBe(original);
		expect(within(original).getByRole('alert')).toHaveTextContent(message);
		expect(screen.getByRole('link')).toHaveAccessibleName(link);
		user.set(null);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
	});

	it('uses the danger token, a full touch target and visible focus in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const styles = rules.filter(rule => rule instanceof CSSStyleRule);
		const style = (selector: string) => styles.find(rule => rule.selectorText === selector)?.style;
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('a')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('a:focus-visible')?.boxShadow).toBe('var(--focus-ring)');
		const forced = rules.find(rule => rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		expect(forced?.cssText).toMatch(/a:focus-visible\s*\{[^}]*solid Highlight/i);
	});
});

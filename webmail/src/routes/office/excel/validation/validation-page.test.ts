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
const panel = () => screen.getByRole('region', { name: 'Data validation' });

function expectDenied() {
	expect(screen.getByRole('alert')).toHaveTextContent('Data validation is unavailable for this account.');
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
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

describe('/office/excel/validation', () => {
	it('keeps the heading and live regions mounted through discovery, access and revocation', async () => {
		sessionResolved.set(false);
		await renderAsUser(Page, {}, member);
		const heading = screen.getByRole('heading', { level: 1, name: 'Excel data validation' });
		const status = screen.getByRole('status', { name: '' });
		const alert = screen.getByRole('alert');
		const skeleton = screen.getByRole('status', { name: 'Checking access…' });
		expect(skeleton).toHaveAttribute('aria-busy', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		expect(skeleton).not.toBeInTheDocument();
		expect(status).toHaveAttribute('aria-busy', 'false');
		expect(status).toHaveTextContent('No workbook is connected to this page.');
		expect(alert).toBeEmptyDOMElement();
		const previous = panel();

		jmapSession.update(session => session && {
			...session, effectiveCapabilities: { apps: { drive: false }, features: {} }
		});
		await tick();
		expect(previous).not.toBeInTheDocument();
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
		['missing Drive grant', member, { effectiveCapabilities: { apps: { mail: true }, features: {} } }]
	] as const)('withholds the panel and navigation for %s', async (_, account, session) => {
		await renderAsUser(Page, {}, account, session);
		expectDenied();
	});

	it('withdraws the panel when the user disappears even with a resolved Drive session', async () => {
		await renderAsUser(Page, {}, member);
		expect(panel()).toBeVisible();
		user.set(null);
		await tick();
		expectDenied();
	});

	it('reports unavailable rules without inventing an empty worksheet or offering edits', async () => {
		const title = document.title;
		const { container } = await renderAsUser(Page, {}, member);
		expect(within(panel()).getByRole('alert')).toHaveTextContent('Validation rules are unavailable.');
		expect(container).not.toHaveTextContent(/No validation rules yet|No violations reported|Cell diagnostics/);
		expect(container.querySelector('button, input, select, form, dialog, ul')).toBeNull();
		expect(document.title).toBe(title);
		const back = screen.getByRole('link', { name: 'Back to Drive' });
		expect(back).toHaveAttribute('href', '/drive');
		back.focus();
		expect(back).toHaveFocus();
	});

	it('remounts the panel and retires the login listener on account, auth and discovery changes', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await renderAsUser(Page, {}, member);
		function listenerSignal() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(value => value + 1),
			() => jmapSession.update(session => session && { ...session })
		]) {
			const previous = panel();
			const signal = listenerSignal();
			expect(signal?.aborted).toBe(false);
			change();
			await tick();
			expect(signal?.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
		}
		const signal = listenerSignal();
		unmount();
		expect(signal?.aborted).toBe(true);
	});

	it('rejects an already aborted login and recovers only with a fresh owner', async () => {
		const expired = new AbortController();
		expired.abort();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(expired.signal);
		await renderAsUser(Page, {}, member);
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(value => value + 1);
		await tick();
		expect(panel()).toBeVisible();
	});

	it('ignores an old login ending but closes immediately on the current abort', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		const { authUser } = await renderAsUser(Page, {}, member);
		signal.mockReturnValue(current.signal);
		user.set({ ...authUser, userId: 2 });
		await tick();
		const replacement = panel();
		previous.abort();
		await tick();
		expect(panel()).toBe(replacement);
		current.abort();
		await tick();
		expectDenied();
	});

	it('switches the page, panel and recovery link in place and localizes denial', async () => {
		await renderAsUser(Page, {}, member);
		const original = panel();
		const back = screen.getByRole('link');
		for (const [language, heading, title, message, link] of [
			['zh', 'Excel 数据验证', '数据验证', '验证规则不可用。', '返回云盘'],
			['de', 'Datenüberprüfung in Excel', 'Datenüberprüfung', 'Prüfregeln sind nicht verfügbar.', 'Zurück zu Drive'],
			['en', 'Excel data validation', 'Data validation', 'Validation rules are unavailable.', 'Back to Drive']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(heading);
			expect(screen.getByRole('region', { name: title })).toBe(original);
			expect(original).toHaveAttribute('lang', language);
			expect(within(original).getByRole('alert')).toHaveTextContent(message);
			expect(back).toHaveAccessibleName(link);
		}
		user.set(null);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('此账户无法使用数据验证。');
		setLocale('de');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Die Datenüberprüfung ist für dieses Konto nicht verfügbar.');
	});

	it('keeps a full touch target and visible keyboard focus in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const link = rules.find((rule): rule is CSSStyleRule => rule instanceof CSSStyleRule && rule.selectorText === 'a');
		expect(link?.style.minWidth).toBe('var(--touch-target-min)');
		expect(link?.style.minHeight).toBe('var(--touch-target-min)');
		const focus = rules.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === 'a:focus-visible');
		expect(focus?.style.outline).toContain('var(--accent)');
		const forced = rules.find(rule => rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		expect(forced?.cssText).toMatch(/a:focus-visible\s*\{[^}]*Highlight/i);
	});
});

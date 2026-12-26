import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/meet/RecordingWatermarkPolicyPanel.svelte';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const member = { userId: 1, accountType: 'member' } as const;
const panel = () => screen.getByRole('region', { name: 'Recording watermark' });

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent('You can’t view the recording watermark policy with this account.');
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

describe('/meet/recording-watermark', () => {
	it('keeps the heading and live regions through discovery and grant revocation', async () => {
		sessionResolved.set(false);
		const { container } = await renderAsUser(Page, {}, member);
		const heading = screen.getByRole('heading', { level: 1, name: 'Recording watermark policy' });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(heading.querySelector('bdi')).toHaveAttribute('dir', 'auto');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toHaveTextContent('Checking access…');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		const original = panel();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(screen.getAllByRole('status')).toContain(status);
		expect(status).toBeEmptyDOMElement();
		expect(screen.getAllByRole('alert')).toContain(alert);
		expect(alert).toBeEmptyDOMElement();
		const control = screen.getByRole('link');
		control.focus();
		expect(control).toHaveFocus();

		jmapSession.update(session => session && {
			...session, effectiveCapabilities: { apps: { meet: false }, features: {} }
		});
		await tick();
		expect(original).not.toBeInTheDocument();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(heading).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it.each([
		['missing account type', {}, {}],
		['guest account', { accountType: 'guest' }, {}],
		['guest session', member, { isGuest: true }],
		['missing capabilities', member, { effectiveCapabilities: undefined }],
		['missing meet grant', member, { effectiveCapabilities: { apps: { mail: true }, features: {} } }]
	] as const)('denies a direct visit for %s', async (_, account, session) => {
		await renderAsUser(Page, {}, account, session);
		expectDenied();
	});

	it('withholds content during authentication and denies sign-out without taking outside focus', async () => {
		const { container } = await renderAsUser(Page, {}, member);
		const outside = document.createElement('button');
		container.append(outside);
		outside.focus();
		authInitializing.set(true);
		await tick();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Checking access…');
		expect(outside).toHaveFocus();

		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(outside).toHaveFocus();
	});

	it('passes null policy and keeps the preview unavailable', async () => {
		const renderPanel = vi.spyOn(panelModule, 'default');
		const { container } = await renderAsUser(Page, {}, member);
		expect(renderPanel).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ policy: null }));
		const status = within(panel()).getByRole('status');
		expect(status).toHaveTextContent('Watermark policy unavailable');
		expect(status).toHaveTextContent('Download locked');
		expect(status).not.toHaveTextContent('No watermark template');
		expect(container.querySelector('figure, dl, button, a[download]')).toBeNull();
		expect(screen.getByRole('link', { name: 'Back to Meet' })).toHaveAttribute('href', '/meet');
	});

	it('returns focus to the heading and retires the listener on owner changes', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await renderAsUser(Page, {}, member);
		const heading = screen.getByRole('heading', { level: 1 });
		function listenerLifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(value => value + 1),
			() => jmapSession.update(session => session && { ...session })
		]) {
			const previous = panel();
			const control = screen.getByRole('link');
			control.focus();
			expect(control).toHaveFocus();
			const lifetime = listenerLifetime();
			expect(lifetime?.aborted).toBe(false);
			change();
			await tick();
			expect(lifetime?.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(heading).toHaveFocus();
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

	it('ignores stale aborts and closes on current logout until a fresh login', async () => {
		const previous = new AbortController();
		const current = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(previous.signal);
		await renderAsUser(Page, {}, member);
		signal.mockReturnValue(current.signal);
		authGeneration.update(value => value + 1);
		await tick();
		const replacement = panel();
		const control = screen.getByRole('link');
		control.focus();
		previous.abort();
		await tick();
		expect(panel()).toBe(replacement);
		expect(control).toHaveFocus();
		current.abort();
		await tick();
		expectDenied();
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
		jmapSession.update(session => session && { ...session });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(value => value + 1);
		await tick();
		expect(panel()).toBeVisible();
	});

	it.each([
		['zh', '录制水印策略', '录制水印', '水印策略暂不可用', '返回会议',
			'您无法使用此账户查看录制水印策略。'],
		['de', 'Wasserzeichenrichtlinie für Aufnahmen', 'Wasserzeichen der Aufnahme', 'Wasserzeichenrichtlinie nicht verfügbar',
			'Zurück zu Meet', 'Sie können mit diesem Konto die Wasserzeichenrichtlinie für Aufnahmen nicht anzeigen.']
	] as const)('keeps link focus through %s and localizes denial', async (language, title, name, message, link, denied) => {
		await renderAsUser(Page, {}, member);
		const original = panel();
		const back = screen.getByRole('link');
		back.focus();
		expect(back).toHaveFocus();
		setLocale(language);
		await tick();
		const heading = screen.getByRole('heading', { level: 1, name: title });
		expect(heading.closest('[lang]')).toHaveAttribute('lang', language);
		expect(screen.getByRole('region', { name })).toBe(original);
		expect(within(original).getByRole('status')).toHaveTextContent(message);
		expect(back).toHaveAccessibleName(link);
		expect(back).toHaveFocus();

		user.set(null);
		await tick();
		expect(heading).toHaveFocus();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
	});

	it('keeps a wrapping touch target and visible focus in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('a')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal'
		});
		const forced = '(forced-colors: active)';
		expect(style('a', forced)).toMatchObject({
			paddingInline: 'var(--space-1)', borderColor: 'buttonborder', boxShadow: 'none'
		});
		for (const focus of ['h1:focus-visible', 'a:focus-visible']) {
			expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});

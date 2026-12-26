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
const panel = () => screen.getByRole('complementary', { name: 'Comments' });

function expectClosed() {
	expect(screen.queryByRole('complementary')).toBeNull();
	expect(screen.queryByRole('link')).toBeNull();
}

function expectDenied() {
	expectClosed();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent('Word comments are unavailable for your account.');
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

describe('/office/word/comments', () => {
	it('keeps one heading and both live regions through discovery and Drive revocation', async () => {
		sessionResolved.set(false);
		const { container } = await renderAsUser(Page, {}, member);
		const heading = screen.getByRole('heading', { level: 1, name: 'Word comments' });
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveTextContent('Checking access…');
		expect(status).toHaveAttribute('aria-busy', 'true');
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(alert).toBeEmptyDOMElement();
		expectClosed();

		sessionResolved.set(true);
		await tick();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(status).toHaveAttribute('aria-busy', 'false');
		expect(status).toHaveTextContent('Open a Word document in Drive');
		expect(alert).toBeEmptyDOMElement();
		const original = panel();

		jmapSession.update(session => session && {
			...session, effectiveCapabilities: { apps: { drive: false }, features: {} }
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
		['missing Drive grant', member, { effectiveCapabilities: { apps: { mail: true }, features: {} } }]
	] as const)('denies access for %s', async (_, account, session) => {
		await renderAsUser(Page, {}, account, session);
		expectDenied();
	});

	it('shows unavailable comments without claiming an empty document or offering edits', async () => {
		const { container } = await renderAsUser(Page, {}, member);
		expect(within(panel()).getByRole('status')).toHaveTextContent('Comments unavailable.');
		expect(container).not.toHaveTextContent('No comments.');
		expect(container.querySelector('article, ol, button, form, textarea')).toBeNull();
		const back = screen.getByRole('link', { name: 'Back to Drive' });
		expect(back).toHaveAttribute('href', '/drive');
		back.focus();
		expect(back).toHaveFocus();

		user.set(null);
		await tick();
		expectDenied();
	});

	it('remounts for a new user, authentication generation or discovery snapshot', async () => {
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
			const previous = panel();
			const lifetime = listenerLifetime();
			expect(lifetime?.aborted).toBe(false);
			change();
			await tick();
			expect(lifetime?.aborted).toBe(true);
			expect(previous).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
		}
		const lifetime = listenerLifetime();
		unmount();
		expect(lifetime?.aborted).toBe(true);
	});

	it('rejects a login that ended before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await renderAsUser(Page, {}, member);
		expectDenied();
	});

	it('ignores a stale abort and closes on current logout until a fresh login', async () => {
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
		jmapSession.update(session => session && { ...session });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(value => value + 1);
		await tick();
		expect(panel()).toBeVisible();
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
	});

	it.each([
		['zh', 'Word 批注', '批注', '批注暂不可用。', '返回云盘', '您的账户无法查看 Word 批注。'],
		['de', 'Kommentare in Word', 'Kommentare', 'Kommentare nicht verfügbar.', 'Zurück zu Drive',
			'Kommentare in Word sind für Ihr Konto nicht verfügbar.']
	] as const)('switches to %s in place and localizes access denial', async (language, title, name, message, link, denied) => {
		await renderAsUser(Page, {}, member);
		const original = panel();
		const back = screen.getByRole('link');
		setLocale(language);
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(title);
		expect(screen.getByRole('complementary', { name })).toBe(original);
		expect(within(original).getByRole('status')).toHaveTextContent(message);
		expect(back).toHaveAccessibleName(link);
		user.set(null);
		await tick();
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent(denied);
	});

	it('preserves the touch target, keyboard focus and forced-color outline', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const styles = rules.filter(rule => rule instanceof CSSStyleRule);
		expect(styles.find(rule => rule.selectorText === 'a')?.style).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(styles.find(rule => rule.selectorText === 'a:focus-visible')?.style.boxShadow).toBe('var(--focus-ring)');
		const forced = rules.find(rule => rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		expect(forced?.cssText).toMatch(/a:focus-visible\s*\{[^}]*solid Highlight/i);
	});
});

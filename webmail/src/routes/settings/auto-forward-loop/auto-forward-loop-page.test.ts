import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/mail/AutoForwardLoopPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { discoveryRevision, jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/settings/auto-forward-loop';
const member = { userId: 1, accountType: 'member' } as const;
const session = {
	effectiveCapabilities: { apps: { mail: true }, features: {} }
};
const openPage = () => renderAsUser(Page, { forwarding: undefined }, member, session);
const panel = () => screen.getByRole('region', { name: 'Automatic forwarding' });
const heading = () => screen.getByRole('heading', { level: 1 });
const control = () => screen.getByRole('link');

function checkedChange() {
	return {
		userId: member.userId,
		authGeneration: get(authGeneration),
		discoveryRevision: get(discoveryRevision),
		login: login.mailLoginSignal(),
		report: {
			tier: 'allowlist' as const, maxHops: 3, externalRefusals: 0,
			hopLimitRefusals: 1, cycleRefusals: 2, adminOverrides: 0
		},
		check: { hops: 3, external: true, tenantApproved: true, loopDetected: false },
		onSave: vi.fn<() => Promise<boolean>>()
	};
}

function focusAndTrackBlur(element: HTMLElement) {
	const connected: boolean[] = [];
	element.addEventListener('blur', () => connected.push(element.isConnected));
	element.focus();
	expect(element).toHaveFocus();
	return connected;
}

function expectDenied() {
	expect(heading()).toHaveAccessibleDescription(i18n.t('shell.page_access_denied'));
	expect(screen.queryByRole('region')).toBeNull();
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
	sessionResolved.set(false);
	authGeneration.set(0);
	impersonating.set(false);
	i18n.setLocale('en');
	expect(requests).toBe(0);
});

describe(path, () => {
	it('keeps one heading and persistent live regions through discovery and revocation', async () => {
		const renderPanel = vi.spyOn(panelModule, 'default');
		sessionResolved.set(false);
		const { container } = await openPage();
		const title = heading();
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(title).toHaveAccessibleName('Automatic forwarding loop prevention');
		expect(title).toHaveAttribute('tabindex', '-1');
		expect(title).not.toHaveClass('sr-only');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).not.toHaveAttribute('aria-busy');
		expect(status).toHaveTextContent('Checking access…');
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		const busy = container.querySelector('[aria-busy="true"]');
		expect(busy?.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(renderPanel).not.toHaveBeenCalled();
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();

		sessionResolved.set(true);
		await tick();
		const original = panel();
		expect(busy).toHaveAttribute('aria-busy', 'false');
		expect(busy).toContainElement(original);
		expect(heading()).toBe(title);
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(screen.getAllByRole('status')).toContain(status);
		expect(status).toBeEmptyDOMElement();
		expect(alert).toBeEmptyDOMElement();
		const connected = focusAndTrackBlur(control());
		jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { mail: false }, features: {} }
		});
		await tick();
		expect(connected).toEqual([true]);
		expect(original).not.toBeInTheDocument();
		expectDenied();
		expect(heading()).toBe(title);
		expect(title).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
		expect(renderPanel).toHaveBeenCalledTimes(1);
	});

	it('mounts only an unavailable snapshot, with no actions or fabricated results', async () => {
		const renderPanel = vi.spyOn(panelModule, 'default');
		await openPage();
		expect(renderPanel).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ report: null }));
		expect(within(panel()).getByRole('status')).toHaveTextContent('Forwarding status is unavailable. Please try again later.');
		expect(panel()).toHaveTextContent('External forwarding is blocked by default');
		expect(panel()).toHaveTextContent('at most 10 hops');
		expect(within(panel()).getByText('Loop check unavailable')).toHaveClass('badge');
		expect(panel().querySelector('button, form, dl, ol, ul, meter, table, a')).toBeNull();
		expect(screen.getByRole('link', { name: 'Settings' })).toHaveAttribute('href', '/settings');
	});

	it('withholds confirmation for loops, over-limit hops and unapproved external destinations', async () => {
		const { rerender } = await openPage();
		const forwarding = checkedChange();
		for (const [change, reason] of [
			[{ loopDetected: true }, 'Loop detected'],
			[{ hops: 4 }, 'This change exceeds the hop limit.'],
			[{ tenantApproved: false }, 'External forwarding is blocked for this destination.']
		] as const) {
			await rerender({ forwarding: { ...forwarding, check: { ...forwarding.check, ...change } } });
			expect(screen.getByText(reason)).toBeVisible();
			expect(screen.queryByRole('checkbox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}
		expect(forwarding.onSave).not.toHaveBeenCalled();
	});

	it('requires explicit confirmation for each change and submits only once', async () => {
		const { rerender } = await openPage();
		const forwarding = checkedChange();
		const receipt = Promise.withResolvers<boolean>();
		forwarding.onSave.mockReturnValue(receipt.promise);
		await rerender({ forwarding });
		expect(screen.getByText('No loop detected')).toHaveClass('badge');
		expect(panel()).toHaveTextContent('Proposed hops 3 / 3');
		expect(panel()).toHaveTextContent('Your organization approved this external destination.');
		const consent = screen.getByRole('checkbox', { name: /outside my organization/ });
		const save = screen.getByRole('button', { name: 'Save' });
		expect(save).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(save);
		await fireEvent.click(consent);
		expect(save).toHaveAttribute('aria-disabled', 'false');
		await rerender({ forwarding: { ...forwarding, check: { ...forwarding.check } } });
		expect(consent).not.toBeChecked();
		await fireEvent.click(save);
		expect(forwarding.onSave).not.toHaveBeenCalled();
		await fireEvent.click(consent);
		save.click();
		save.click();
		await tick();
		expect(forwarding.onSave).toHaveBeenCalledExactlyOnceWith();
		expect(save).toHaveAttribute('aria-busy', 'true');
		receipt.resolve(true);
		await receipt.promise;
		await Promise.resolve();
		await tick();
		expect(panel()).toHaveTextContent('Forwarding changes saved.');
		expect(save).toHaveAttribute('aria-disabled', 'true');
		expect(consent).toBeDisabled();
	});

	it('rejects stale scopes and drops a pending receipt when discovery changes', async () => {
		const { rerender } = await openPage();
		const forwarding = checkedChange();
		for (const stale of [
			{ userId: 2 }, { authGeneration: forwarding.authGeneration + 1 },
			{ discoveryRevision: forwarding.discoveryRevision + 1 }, { login: new AbortController().signal }
		]) {
			await rerender({ forwarding: { ...forwarding, ...stale } });
			expect(screen.queryByRole('checkbox')).toBeNull();
			expect(panel()).toHaveTextContent('Loop check unavailable');
		}
		const receipt = Promise.withResolvers<boolean>();
		forwarding.onSave.mockReturnValue(receipt.promise);
		await rerender({ forwarding });
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(screen.getByRole('button'));
		expect(forwarding.onSave).toHaveBeenCalledOnce();
		jmapSession.update(value => value && { ...value });
		await tick();
		receipt.resolve(true);
		await receipt.promise;
		await Promise.resolve();
		await tick();
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(panel()).toHaveTextContent('Loop check unavailable');
		expect(panel()).not.toHaveTextContent('Forwarding changes saved.');
	});

	it('blocks the save immediately on logout, even before the controls unmount', async () => {
		const active = new AbortController();
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(active.signal);
		const { rerender } = await openPage();
		const forwarding = checkedChange();
		await rerender({ forwarding });
		await fireEvent.click(screen.getByRole('checkbox'));
		const save = screen.getByRole('button');
		expect(save).toHaveAttribute('aria-disabled', 'false');
		active.abort();
		save.click();
		await tick();
		expect(forwarding.onSave).not.toHaveBeenCalled();
		expectDenied();
	});

	it.each([
		['missing capabilities', undefined],
		['missing apps', { features: {} }],
		['inherited apps', Object.create(session.effectiveCapabilities)],
		['unrelated grant', { apps: { tasks: true }, features: {} }],
		['non-boolean grant', { apps: { mail: 'true' }, features: {} }],
		['inherited grant', { apps: Object.create({ mail: true }), features: {} }],
		['array grant', { apps: Object.assign([], { mail: true }), features: {} }]
	] as const)('denies a direct visit with %s', async (_, effectiveCapabilities) => {
		await renderAsUser(Page, {}, member, { ...session, effectiveCapabilities });
		expectDenied();
	});

	it('rejects a malformed guest flag', async () => {
		await renderAsUser(Page, {}, member, { ...session, isGuest: 'false' });
		expectDenied();
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['unknown account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest discovery', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['missing discovery', () => jmapSession.set(null)],
		['impersonation', () => impersonating.set(true)]
	] as const)('withdraws the panel on %s', async (_, revoke) => {
		await openPage();
		control().focus();
		revoke();
		await tick();
		expectDenied();
		expect(heading()).toHaveFocus();
	});

	it('withholds content during authentication without taking outside focus', async () => {
		const { container } = await openPage();
		const connected = focusAndTrackBlur(control());
		sessionResolved.set(false);
		await tick();
		expect(connected).toEqual([true]);
		expect(heading()).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Checking access…');
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		sessionResolved.set(true);
		await tick();
		expect(panel()).toBeVisible();
		expect(heading()).toHaveFocus();

		const outside = document.createElement('button');
		container.append(outside);
		outside.focus();
		authInitializing.set(true);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Checking access…');
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(outside).toHaveFocus();
		authInitializing.set(false);
		await tick();
		expect(panel()).toBeVisible();
		expect(outside).toHaveFocus();
	});

	it('retires the panel and abort listener on each owner change and unmount', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount } = await openPage();
		function lifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(n => n + 1),
			() => jmapSession.update(s => s && { ...s })
		]) {
			const original = panel();
			const listener = lifetime();
			expect(listener?.aborted).toBe(false);
			const connected = focusAndTrackBlur(control());
			change();
			await tick();
			expect(connected).toEqual([true]);
			expect(listener?.aborted).toBe(true);
			expect(original).not.toBeInTheDocument();
			expect(panel()).toBeVisible();
			expect(heading()).toHaveFocus();
		}
		const listener = lifetime();
		expect(listener?.aborted).toBe(false);
		unmount();
		expect(listener?.aborted).toBe(true);
	});

	it('rejects a login that ended before mount', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts and closes on current logout until a fresh login', async () => {
		const old = new AbortController();
		const active = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(old.signal);
		await openPage();
		signal.mockReturnValue(active.signal);
		authGeneration.update(n => n + 1);
		await tick();
		const replacement = panel();
		const focused = control();
		const connected = focusAndTrackBlur(focused);
		old.abort();
		await tick();
		expect(panel()).toBe(replacement);
		expect(focused).toHaveFocus();
		expect(connected).toEqual([]);
		active.abort();
		await tick();
		expect(connected).toEqual([true]);
		expectDenied();
		expect(heading()).toHaveFocus();
		jmapSession.update(s => s && { ...s });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(panel()).toBeVisible();
		expect(heading()).toHaveFocus();
	});

	it.each([
		['en', 'Automatic forwarding loop prevention', 'Automatic forwarding',
			'Forwarding status is unavailable. Please try again later.', 'You'],
		['zh', '自动转发循环防护', '自动转发',
			'暂时无法获取转发状态。请您稍后再试。', '您'],
		['de', 'Schutz vor automatischen Weiterleitungsschleifen', 'Automatische Weiterleitung',
			'Der Weiterleitungsstatus ist nicht verfügbar. Versuchen Sie es später erneut.', 'Sie']
	] as const)('localizes the page in %s without remounting or moving focus', async (language, title, name, unavailable, formal) => {
		await openPage();
		const original = panel();
		const focused = control();
		const connected = focusAndTrackBlur(focused);
		i18n.setLocale(language);
		await tick();
		expect(heading()).toHaveAccessibleName(title);
		expect(heading().closest('[lang]')).toHaveAttribute('lang', language);
		expect(i18n.t('shell.page.settings_auto_forward_loop')).toBe(title);
		expect(pageTitle(path)).toBe(title + ' · Setjoin');
		expect(screen.getByRole('region', { name })).toBe(original);
		expect(original).toHaveAttribute('lang', language);
		expect(within(original).getByRole('status')).toHaveTextContent(unavailable);
		expect(focused).toHaveAccessibleName(i18n.t('settings.title'));
		expect(focused).toHaveFocus();
		expect(connected).toEqual([]);

		impersonating.set(true);
		await tick();
		expect(connected).toEqual([true]);
		expectDenied();
		expect(screen.getByRole('alert')).toHaveTextContent(formal);
		expect(heading()).toHaveFocus();
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(i18n.t('shell.checking_access'));
		expect(screen.queryByRole('link')).toBeNull();
	});

	it('isolates the heading and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) => key === 'shell.page.settings_auto_forward_loop'
			? 'A\u0000\u0085\u200b\u202e\u2067\u2028\u2029\ufeffB' : translate(key, params));
		await openPage();
		expect(heading().querySelector('bdi[dir="auto"]')?.textContent).toBe('AB');
	});

	it('keeps the heading visible on focus and the return link usable in both color modes', () => {
		expect(source).not.toContain('h1:focus-visible');
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		expect(style('.auto-forward-loop-page')).toMatchObject({ minWidth: '0px', gridTemplateColumns: 'minmax(0, 1fr)' });
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible'
		});
		expect(style('a')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', paddingInline: 'var(--space-1)'
		});
		expect(style('a')?.border).toContain('var(--text-caption)');
		expect(style('a:hover')?.borderColor).toBe('var(--text-primary)');
		const forced = '(forced-colors: active)';
		expect(style('a', forced)?.borderColor).toMatch(/^ButtonBorder$/i);
		expect(style('a:hover', forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('p[role="alert"]', forced)?.color).toMatch(/^CanvasText$/i);
		for (const focus of ['h1:focus', 'a:focus-visible']) {
			expect(style(focus, '(forced-colors: none)')?.outline).toBe('none');
			expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});

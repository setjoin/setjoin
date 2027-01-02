import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/mail/SharedSendAsPolicyPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import * as sync from '$lib/sync/webmail/runtime.svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/settings/shared-sendas';
const titleKey = 'shell.page.settings_shared_sendas';
const heading = () => screen.getByRole('heading', { level: 1 });
const mail = 'urn:ietf:params:jmap:mail';
const vendor = 'urn:setjoin:params:jmap:mail';
const submission = 'urn:ietf:params:jmap:submission';
const address = 'team@example.test';

function discovery(grants: string[], policy: Record<string, unknown> = {}) {
	const sends = grants.includes('send_as') || grants.includes('send_on_behalf');
	return {
		primaryAccounts: { [mail]: '1' },
		accounts: {
			'1': { name: 'member@example.test', isPersonal: true, accountCapabilities: { [mail]: {} } },
			'2': {
				name: address, isPersonal: false, isReadOnly: !grants.includes('full_access'),
				accountCapabilities: {
					[mail]: {}, [vendor]: { delegateGrants: grants, ...policy },
					...(sends ? { [submission]: {} } : {})
				}
			}
		}
	};
}

async function publish(grants: string[], policy: Record<string, unknown> = {}) {
	jmapSession.update(session => session && { ...session, ...discovery(grants, policy) });
	await tick();
}

function badges(name = address) {
	const panel = within(screen.getByRole('region', { name }));
	return Object.fromEntries(panel.getAllByRole('term').map(term => [
		term.textContent, term.nextElementSibling?.textContent?.trim()
	]));
}

function openPage(overrides: Record<string, unknown> = {}) {
	return renderAsUser(Page, {}, { userId: 1, accountType: 'member', email: 'member@example.test' }, {
		username: 'member@example.test',
		effectiveCapabilities: { apps: { mail: true }, features: {} },
		...overrides
	});
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(screen.getByRole('alert')).toHaveTextContent(i18n.t('shell.page_access_denied'));
	expect(screen.queryByRole('link')).toBeNull();
}

async function replaceFocusedView(change: () => void) {
	const focused = screen.getByRole('link');
	const target = heading();
	focused.focus();
	expect(focused).toHaveFocus();
	const blur = vi.fn(() => focused.isConnected);
	focused.addEventListener('blur', blur, { once: true });
	change();
	await tick();
	expect(blur).toHaveReturnedWith(true);
	expect(focused).not.toBeInTheDocument();
	expect(heading()).toBe(target);
	expect(target).toHaveFocus();
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.stubGlobal('fetch', vi.fn());
	vi.spyOn(sync, 'subscribeMailboxInvalidated').mockReturnValue(vi.fn());
});

afterEach(() => {
	cleanup();
	const requests = vi.mocked(globalThis.fetch).mock.calls.length;
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	resetStores();
	sessionResolved.set(false);
	impersonating.set(false);
	authGeneration.set(0);
	i18n.setLocale('en');
	expect(requests).toBe(0);
});

describe(path, () => {
	it('shows FullAccess alone without sending permissions or default Sent copy settings', async () => {
		await openPage(discovery(['full_access']));
		expect(screen.getByRole('heading', { name: 'Sent copies in the shared mailbox' })).toBeVisible();
		expect(badges()).toEqual({
			'Full access': 'Granted', 'Send as': 'Not granted', 'Send on behalf': 'Not granted',
			'Copy for Send As': 'Unknown', 'Copy for Send on Behalf': 'Unknown'
		});
		expect(screen.queryByRole('note')).toBeNull();
		expect(screen.getByText(/Each sending permission must be granted separately/)).toBeVisible();
	});

	it('toggles only the permission changed by discovery, including send-only access', async () => {
		await openPage(discovery(['read']));
		for (const [grants, full, sendAs, behalf] of [
			[['read'], false, false, false],
			[['full_access'], true, false, false],
			[['full_access', 'send_as'], true, true, false],
			[['full_access'], true, false, false],
			[['full_access', 'send_on_behalf'], true, false, true],
			[['full_access', 'send_on_behalf', 'send_as'], true, true, true],
			[['send_on_behalf', 'send_as'], false, true, true],
			[['send_as'], false, true, false],
			[['read'], false, false, false],
			[['send_on_behalf'], false, false, true]
		] as const) {
			await publish([...grants]);
			expect(badges()).toMatchObject({
				'Full access': full ? 'Granted' : 'Not granted',
				'Send as': sendAs ? 'Granted' : 'Not granted',
				'Send on behalf': behalf ? 'Granted' : 'Not granted'
			});
			expect(screen.queryByRole('note')).toBeNull();
		}
	});

	it.each([
		[{ messageCopyForSentAsEnabled: true, messageCopyForSendOnBehalfEnabled: false }, 'On', 'Off'],
		[{ messageCopyForSentAsEnabled: false, messageCopyForSendOnBehalfEnabled: true }, 'Off', 'On'],
		[{ messageCopyForSentAsEnabled: true, messageCopyForSendOnBehalfEnabled: true }, 'On', 'On'],
		[{ messageCopyForSentAsEnabled: false, messageCopyForSendOnBehalfEnabled: false }, 'Off', 'Off'],
		[{ messageCopyForSentAsEnabled: null, messageCopyForSendOnBehalfEnabled: false }, 'Unknown', 'Off'],
		[{ messageCopyForSentAsEnabled: true, messageCopyForSendOnBehalfEnabled: null }, 'On', 'Unknown'],
		[{ messageCopyForSentAsEnabled: null, messageCopyForSendOnBehalfEnabled: null }, 'Unknown', 'Unknown'],
		[{ messageCopyForSentAsEnabled: 'true', messageCopyForSendOnBehalfEnabled: 1 }, 'Unknown', 'Unknown'],
		[{ messageCopyForSentAsEnabled: false }, 'Off', 'Unknown'],
		[{ messageCopyForSendOnBehalfEnabled: true }, 'Unknown', 'On'],
		[{}, 'Unknown', 'Unknown']
	] as const)('shows each Sent copy flag independently of grants and delegatedSentPolicy for %o', async (flags, sentAs, onBehalf) => {
		await openPage(discovery(['send_as'], {
			messageCopyForSentAsEnabled: true, messageCopyForSendOnBehalfEnabled: true
		}));
		await publish(['send_as'], { ...flags, delegatedSentPolicy: 'both' });
		expect(badges()).toMatchObject({
			'Copy for Send As': sentAs, 'Copy for Send on Behalf': onBehalf,
			'Full access': 'Not granted', 'Send as': 'Granted', 'Send on behalf': 'Not granted'
		});
		const warning = screen.queryByText(/whether the shared mailbox saves a copy/);
		if (sentAs === 'Unknown' || onBehalf === 'Unknown') expect(warning).toBeVisible();
		else expect(warning).toBeNull();
	});

	it.each([
		{ legacyBundledGrants: true },
		{ inlineDelegatedSubmission: true },
		{ sendAsAliases: ['alias@example.test'] }
	])('warns about legacy signals without enabling sending for %o', async policy => {
		await openPage(discovery(['full_access'], policy));
		expect(screen.getByRole('note')).toHaveTextContent(/legacy bundled permissions.*No sending permission is added automatically/);
		expect(badges()).toMatchObject({ 'Full access': 'Granted', 'Send as': 'Not granted', 'Send on behalf': 'Not granted' });
	});

	it('treats an old submission capability as a warning and keeps the same badges across languages', async () => {
		const snapshot = discovery(['full_access'], { messageCopyForSentAsEnabled: false });
		Object.assign(snapshot.accounts['2'].accountCapabilities, { [submission]: {} });
		await openPage(snapshot);
		expect(screen.getByRole('note')).toBeVisible();
		expect(badges()['Send as']).toBe('Not granted');
		const region = screen.getByRole('region', { name: address });
		i18n.setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: address })).toBe(region);
		expect(screen.getByRole('heading', { name: '共享邮箱中的已发送邮件副本' })).toBeVisible();
		expect(badges()).toMatchObject({
			'完全访问': '已授予', '以共享邮箱身份发送': '未授予',
			'以共享邮箱身份发送时保存副本': '关闭', '代表共享邮箱发送时保存副本': '未知'
		});
		i18n.setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { name: 'Kopien gesendeter Nachrichten im freigegebenen Postfach' })).toBeVisible();
		expect(badges()).toMatchObject({
			Vollzugriff: 'Erteilt', 'Senden als': 'Nicht erteilt',
			'Kopie bei „Senden als“': 'Aus', 'Kopie bei „Senden im Auftrag von“': 'Unbekannt'
		});
	});

	it('keeps permissions and policy scoped to each mailbox', async () => {
		const first = discovery(['full_access'], {
			messageCopyForSentAsEnabled: true, messageCopyForSendOnBehalfEnabled: false
		});
		const second = discovery(['send_on_behalf'], {
			messageCopyForSentAsEnabled: false, messageCopyForSendOnBehalfEnabled: true
		});
		const other = 'other@example.test';
		await openPage({
			...first, accounts: { ...first.accounts, '3': { ...second.accounts['2'], name: other } }
		});
		expect(badges()).toMatchObject({
			'Full access': 'Granted', 'Send on behalf': 'Not granted',
			'Copy for Send As': 'On', 'Copy for Send on Behalf': 'Off'
		});
		expect(badges(other)).toMatchObject({
			'Full access': 'Not granted', 'Send on behalf': 'Granted',
			'Copy for Send As': 'Off', 'Copy for Send on Behalf': 'On'
		});
	});

	it.each([
		{ delegateGrants: [] }, { delegateGrants: null }, { delegateGrants: 'send_as' },
		{ delegateGrants: ['read', 1] }, { delegateGrants: ['send_as', null] },
		{ delegateGrants: ['full_access', 'unknown'] }, { delegateGrants: ['send_as', 'send_as'] },
		{ revoked: true }
	])('withdraws the mailbox on missing, malformed or revoked delegation %o', async policy => {
		await openPage(discovery(['send_as']));
		expect(screen.getByText(address)).toBeVisible();
		await publish(['send_as'], policy);
		expect(screen.queryByText(address)).toBeNull();
		expect(screen.queryByRole('term')).toBeNull();
	});

	it('uses only own tenant IDs on the session and primary account', async () => {
		const snapshot = discovery(['send_as']);
		Object.setPrototypeOf(snapshot.accounts['1'], { tenantId: 'inherited' });
		await openPage(snapshot);
		expect(screen.getByText(address)).toBeVisible();

		jmapSession.update(session => {
			if (!session) return null;
			const next = { ...session, ...discovery(['send_as']) };
			Object.assign(next.accounts['2'], { tenantId: 'foreign' });
			Object.setPrototypeOf(next, { tenantId: 'foreign' });
			return next;
		});
		await tick();
		expect(screen.queryByText(address)).toBeNull();
	});

	it('withholds a foreign mailbox and a discovery with a mismatched primary owner', async () => {
		const snapshot = discovery(['send_as']);
		await openPage({
			...snapshot, tenantId: 'current',
			accounts: { ...snapshot.accounts, '2': { ...snapshot.accounts['2'], tenantId: 'foreign' } }
		});
		expect(screen.queryByText(address)).toBeNull();
		jmapSession.update(session => session && {
			...session, tenantId: undefined, ...snapshot,
			accounts: { ...snapshot.accounts, '1': { ...snapshot.accounts['1'], name: 'foreign@example.test' } }
		});
		await tick();
		expect(screen.queryByText(address)).toBeNull();
	});

	it('withdraws revoked discovery until a replacement supplies fresh grants', async () => {
		const unsubscribe = vi.fn();
		vi.mocked(sync.subscribeMailboxInvalidated).mockReturnValue(unsubscribe);
		const { unmount } = await openPage(discovery(['send_as']));
		expect(badges()['Send as']).toBe('Granted');
		const [invalidate] = vi.mocked(sync.subscribeMailboxInvalidated).mock.calls[0];
		invalidate();
		await tick();
		expect(unsubscribe).toHaveBeenCalledOnce();
		expect(screen.queryByText(address)).toBeNull();
		unmount();
		render(Page);
		expect(screen.queryByText(address)).toBeNull();
		authGeneration.update(n => n + 1);
		await tick();
		expect(screen.queryByText(address)).toBeNull();
		await publish(['full_access']);
		expect(badges()['Send as']).toBe('Not granted');
		await replaceFocusedView(() => impersonating.set(true));
		expectDenied();
		expect(screen.queryByText(address)).toBeNull();
	});

	it('withdraws grants on reauthentication until fresh discovery arrives for the same member', async () => {
		await openPage(discovery(['send_as']));
		expect(badges()['Send as']).toBe('Granted');
		authGeneration.update(n => n + 1);
		await tick();
		expect(screen.queryByText(address)).toBeNull();
		await publish(['full_access']);
		expect(badges()).toMatchObject({ 'Full access': 'Granted', 'Send as': 'Not granted' });
	});

	it('requires fresh discovery when the member changes under the same email', async () => {
		await openPage(discovery(['send_as']));
		expect(badges()['Send as']).toBe('Granted');
		user.update(member => member && { ...member, userId: 2 });
		await tick();
		expect(screen.queryByText(address)).toBeNull();
		await publish(['send_on_behalf']);
		expect(badges()).toMatchObject({ 'Send as': 'Not granted', 'Send on behalf': 'Granted' });
	});

	it('keeps one heading and stable announcements through discovery, reauthentication and logout', async () => {
		sessionResolved.set(false);
		const mount = vi.spyOn(panelModule, 'default');
		const { container } = await openPage();
		const title = heading();
		expect(title).toHaveAccessibleName('Shared mailbox delegation');
		expect(title).toHaveClass('sr-only');
		expect(title).toHaveAttribute('tabindex', '-1');
		expect(title.parentElement).toHaveAttribute('lang', 'en');
		expect(pageTitle(path)).toBe('Shared mailbox delegation · Setjoin');
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Checking access…');
		expect(status.closest('[aria-busy="true"]')).toBeNull();
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-busy="true"] [aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('region')).toBeNull();
		expect(mount).not.toHaveBeenCalled();

		sessionResolved.set(true);
		await tick();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(container.querySelector('[aria-busy="false"]')).toContainElement(screen.getByRole('region'));
		expect(status).toBeEmptyDOMElement();
		expect(alert).toBeEmptyDOMElement();
		expect(mount).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ report: null }));
		const panel = screen.getByRole('region', { name: 'Shared mailbox delegation' });
		expect(within(panel).getByRole('status')).toHaveTextContent('Delegation settings are unavailable. Please try again later.');
		expect(panel.querySelector('button, form, dl, ul, table, time, h3, [role="timer"]')).toBeNull();
		expect(screen.getByRole('link', { name: i18n.t('settings.title') })).toHaveAttribute('href', '/settings');

		await replaceFocusedView(() => authInitializing.set(true));
		expect(panel).not.toBeInTheDocument();
		expect(status).toHaveTextContent('Checking access…');
		authenticated.set(false);
		authInitializing.set(false);
		await tick();
		expectDenied();
		expect(heading()).toBe(title);
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('alert')).toBe(alert);
	});

	it.each([
		['missing capabilities', undefined],
		['disabled mail', { mail: false }],
		['missing app', { tasks: true }],
		['non-boolean grant', { mail: 'true' }],
		['inherited grant', Object.create({ mail: true })],
		['array grant', Object.assign([], { mail: true })]
	] as const)('rejects a direct visit with %s', async (_, apps) => {
		const mount = vi.spyOn(panelModule, 'default');
		await openPage({ effectiveCapabilities: apps && { apps, features: {} } });
		expectDenied();
		expect(mount).not.toHaveBeenCalled();
	});

	it.each([
		['missing username', { username: undefined }],
		['malformed guest flag', { isGuest: 'false' }]
	] as const)('never mounts for %s', async (_, overrides) => {
		const mount = vi.spyOn(panelModule, 'default');
		await openPage(overrides);
		expectDenied();
		expect(mount).not.toHaveBeenCalled();
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['missing account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['mailbox removed', () => user.update(u => u && { ...u, hasMailbox: false })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest discovery', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['missing discovery', () => jmapSession.set(null)],
		['blank username', () => jmapSession.update(s => s && { ...s, username: '' })],
		['different actor', () => jmapSession.update(s => s && { ...s, username: 'other@example.test' })],
		['revoked mail grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { mail: false }, features: {} }
		})]
	] as const)('withdraws the panel and moves focus before disconnection on %s', async (_, revoke) => {
		await openPage();
		expect(screen.getByRole('region')).toBeVisible();
		await replaceFocusedView(revoke);
		expectDenied();
	});

	it('remounts on actor, auth and session replacement and disposes each abort listener', async () => {
		const listen = vi.spyOn(login.mailLoginSignal(), 'addEventListener');
		const { authUser, unmount, container } = await openPage();
		function lifetime() {
			const options = listen.mock.calls.at(-1)?.[2];
			return typeof options === 'object' ? options.signal : undefined;
		}
		for (const change of [
			() => user.set({ ...authUser, userId: 2 }),
			() => authGeneration.update(n => n + 1),
			() => jmapSession.update(s => s && { ...s })
		]) {
			const old = screen.getByRole('region');
			const signal = lifetime();
			expect(signal?.aborted).toBe(false);
			await replaceFocusedView(change);
			expect(signal?.aborted).toBe(true);
			expect(old).not.toBeInTheDocument();
			expect(screen.getByRole('region')).toBeVisible();
		}
		const outside = container.appendChild(document.createElement('button'));
		outside.focus();
		authGeneration.update(n => n + 1);
		await tick();
		expect(outside).toHaveFocus();
		const signal = lifetime();
		expect(signal?.aborted).toBe(false);
		unmount();
		expect(signal?.aborted).toBe(true);
	});

	it('rejects an already ended login', async () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		await openPage();
		expectDenied();
	});

	it('ignores stale aborts and requires a new login after the active one ends', async () => {
		const old = new AbortController();
		const active = new AbortController();
		const signal = vi.spyOn(login, 'mailLoginSignal').mockReturnValue(old.signal);
		await openPage();
		signal.mockReturnValue(active.signal);
		authGeneration.update(n => n + 1);
		await tick();
		const replacement = screen.getByRole('region');
		const link = screen.getByRole('link');
		link.focus();
		old.abort();
		await tick();
		expect(screen.getByRole('region')).toBe(replacement);
		expect(link).toHaveFocus();
		await replaceFocusedView(() => active.abort());
		expectDenied();
		jmapSession.update(s => s && { ...s });
		await tick();
		expectDenied();
		signal.mockReturnValue(new AbortController().signal);
		authGeneration.update(n => n + 1);
		await tick();
		expect(screen.getByRole('region')).toBeVisible();
	});

	it.each([
		['en', 'Shared mailbox delegation', 'Delegation settings are unavailable. Please try again later.', 'You'],
		['zh', '共享邮箱委托', '无法获取委托设置。请您稍后再试。', '您'],
		['de', 'Stellvertretung für das freigegebene Postfach', 'Die Einstellungen sind nicht verfügbar. Versuchen Sie es später erneut.', 'Sie']
	] as const)('localizes the view in %s without replacing focused content', async (language, title, message, formal) => {
		await openPage();
		const panel = screen.getByRole('region');
		const focused = screen.getByRole('link');
		focused.focus();
		i18n.setLocale(language);
		await tick();
		expect(heading().parentElement).toHaveAttribute('lang', language);
		expect(heading()).toHaveAccessibleName(title);
		expect(i18n.t(titleKey)).toBe(title);
		expect(pageTitle(path)).toBe(title + ' · Setjoin');
		expect(screen.getByRole('region', { name: title })).toBe(panel);
		expect(panel).toHaveAttribute('lang', language);
		expect(within(panel).getByRole('status')).toHaveTextContent(message);
		expect(focused).toHaveAccessibleName(i18n.t('settings.title'));
		expect(focused).toHaveFocus();
		await replaceFocusedView(() => impersonating.set(true));
		expectDenied();
		expect(screen.getByRole('alert')).toHaveTextContent(formal);
		sessionResolved.set(false);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(i18n.t('shell.checking_access'));
	});

	it('isolates the title and strips controls, bidi marks and line separators', async () => {
		const translate = i18n.t;
		vi.spyOn(i18n, 't').mockImplementation((key, params) => key === titleKey
			? 'A\u0000\u0085\u034f\u200b\u202e\u2066\u2028\u2029\ufeffB' : translate(key, params));
		await openPage();
		expect(heading().querySelector('bdi[dir="auto"]')?.textContent).toBe('AB');
	});

	it('reveals programmatic focus, preserves contrast and keeps a wrapping touch target', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		const layout = style('.shared-sendas-page');
		expect(layout?.minWidth).toMatch(/^0(?:px)?$/);
		expect(layout?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible',
			margin: '0 0 var(--space-3)', fontSize: 'var(--text-xl)'
		});
		expect(style('p[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style('a')).toMatchObject({
			display: 'inline-flex', minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			height: 'auto', whiteSpace: 'normal', paddingInline: 'var(--space-1)', paddingBlock: 'var(--space-1)'
		});
		expect(style('a')?.border).toContain('var(--text-caption)');
		expect(style('a:hover')?.borderColor).toBe('var(--text-primary)');
		const normal = '(forced-colors: none)';
		const forced = '(forced-colors: active)';
		expect(style('p[role="alert"]', forced)?.color.toLowerCase()).toBe('canvastext');
		expect(style('a', forced)?.borderColor.toLowerCase()).toBe('buttonborder');
		expect(style('a:hover', forced)?.borderColor.toLowerCase()).toBe('highlight');
		for (const focus of ['h1:focus', 'a:focus-visible']) {
			expect(style(focus, normal)?.outline).toBe('none');
			expect(style(focus, normal)?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});

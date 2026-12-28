import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/mail/OnlineArchiveSearchPanel.svelte';
import * as i18n from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { discoveryRevision, jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import source from './+page.svelte?raw';
import { archiveQuery, resolveArchive, type ArchiveSnapshot } from './archiveSearch';

const path = '/settings/online-archive-search';
const titleKey = 'shell.page.settings_online_archive_search';
const heading = () => screen.getByRole('heading', { level: 1 });
const member = { userId: 1, accountType: 'member', email: 'member@example.test' } as const;

function openPage(overrides: Record<string, unknown> = {}) {
	return renderAsUser(Page, { archive: null }, member, {
		effectiveCapabilities: { apps: { mail: true }, features: {} },
		...overrides
	});
}

const personal = {
	username: member.email,
	primaryAccounts: { 'urn:ietf:params:jmap:mail': '41' },
	accounts: { '41': { name: 'Personal', isPersonal: true, accountCapabilities: {} } }
};

function snapshot(generation: number) {
	const owner = { userId: '1', accountId: '41', primaryMailboxId: '41', scope: 'online-archive' } as const;
	const vault = {
		...owner, mailboxId: 'vault', revision: 'r1', retentionId: 'long', canRead: true, canRestore: false
	};
	const row = {
		...vault, id: '1', receivedOn: '2024-02-29', held: false, redacted: false,
		subject: 'Archive invoice', text: 'Receipt'
	};
	return {
		authGeneration: 0,
		session: { ...owner, generation, source: vault },
		batch: { ...vault, generation, rows: [
			row,
			{ ...row, scope: 'primary', mailboxId: '41', subject: 'Primary invoice' },
			{ ...row, accountId: 'other', subject: 'Foreign invoice' },
			{ ...row, id: '2', receivedOn: '2024-03-01', subject: 'March invoice' }
		] }
	} satisfies ArchiveSnapshot;
}

function expectDenied() {
	expect(screen.queryByRole('region')).toBeNull();
	expect(screen.getByRole('status')).toBeEmptyDOMElement();
	expect(heading()).toHaveAccessibleDescription(i18n.t('shell.page_access_denied'));
	expect(screen.getByRole('alert')).toHaveTextContent(i18n.t('shell.page_access_denied'));
	expect(screen.queryByRole('link')).toBeNull();
}

async function replaceFocusedView(change: () => void) {
	const link = screen.getByRole('link');
	const target = heading();
	link.focus();
	expect(link).toHaveFocus();
	const blur = vi.fn(() => link.isConnected);
	link.addEventListener('blur', blur, { once: true });
	change();
	await tick();
	expect(blur).toHaveReturnedWith(true);
	expect(link).not.toBeInTheDocument();
	expect(heading()).toBe(target);
	expect(target).toHaveFocus();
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
	impersonating.set(false);
	authGeneration.set(0);
	i18n.setLocale('en');
	expect(requests).toBe(0);
});

describe('archive query boundaries', () => {
	it('uses inclusive and exclusive UTC midnights across leap day and a full leap year', () => {
		expect(archiveQuery(' invoice ', '2024-02-29', '2024-03-01')).toEqual({
			ok: true, text: 'invoice', fromUtc: '2024-02-29T00:00:00.000Z', beforeUtc: '2024-03-01T00:00:00.000Z'
		});
		expect(archiveQuery('x', '2024-01-01', '2025-01-01').ok).toBe(true);
		expect(archiveQuery('x'.repeat(256), '', '')).toEqual({
			ok: true, text: 'x'.repeat(256), fromUtc: null, beforeUtc: null
		});
	});

	it.each(['', '   ', 'x'.repeat(257), 'a\u0000b'])('rejects invalid search text %j', term => {
		expect(archiveQuery(term, '', '')).toEqual({ ok: false, reason: 'term' });
	});

	it.each([
		['', '2024-01-01'], ['2024-01-01', ''], ['2024-02-29', '2024-02-29'],
		['2024-03-01', '2024-02-29'], ['2024-01-01', '2025-01-02'],
		['2023-02-29', '2023-03-02'], ['2024-04-01', '2024-04-31'],
		['2024-1-01', '2024-01-02'], ['2024-01-01T00:00:00Z', '2024-01-02']
	])('rejects invalid range [%s, %s)', (from, before) => {
		expect(archiveQuery('invoice', from, before)).toEqual({ ok: false, reason: 'range' });
	});
});

describe('archive access', () => {
	const owner = { userId: 1, primary: '41', auth: 0, discovery: 7 };
	const archive = snapshot(owner.discovery);
	const { session, batch } = archive;

	it('binds both the grant and batch to the current personal mailbox', () => {
		expect(resolveArchive(owner, archive)).toEqual({ session, batch });
		for (const invalid of [
			null, { ...archive, authGeneration: 1 },
			{ ...archive, session: { ...session, source: null } },
			{ ...archive, session: { ...session, source: { ...session.source, mailboxId: '41' } } },
			{ ...archive, session: { ...session, source: { ...session.source, canRead: false } } },
			{ ...archive, session: { ...session, source: { ...session.source, accountId: 'other' } } },
			{ ...archive, batch: { ...batch, userId: '2' } },
			{ ...archive, batch: { ...batch, accountId: 'other' } },
			{ ...archive, batch: { ...batch, scope: 'primary' } },
			{ ...archive, batch: { ...batch, revision: 'old' } },
			{ ...archive, batch: { ...batch, generation: 6 } }
		] as const) {
			expect(resolveArchive(owner, invalid)).toBeNull();
		}
		expect(resolveArchive({ ...owner, primary: null }, archive)).toBeNull();
		expect(resolveArchive({ ...owner, userId: undefined }, archive)).toBeNull();
		expect(resolveArchive({ ...owner, primary: '42' }, archive)).toBeNull();
	});
});

describe(path, () => {
	it.each([
		['another user', { username: 'other@example.test' }],
		['missing primary', { primaryAccounts: {} }],
		['delegated mailbox', { accounts: { '41': { ...personal.accounts['41'], isPersonal: false } } }]
	] as const)('keeps search unavailable for discovery with %s', async (_, change) => {
		const { rerender } = await openPage({ ...personal, ...change });
		await rerender({ archive: snapshot(get(discoveryRevision)) });
		expect(screen.getByRole('searchbox')).toBeDisabled();
		expect(screen.getByText(/Online archive unavailable/)).toBeVisible();
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('searches the online archive alone and enforces UTC day boundaries before displaying results', async () => {
		const { rerender } = await openPage(personal);
		await rerender({ archive: snapshot(get(discoveryRevision)) });
		expect(screen.getByText('Online archive')).toBeVisible();
		expect(screen.getByText(/primary mailbox is excluded/)).toBeVisible();
		expect(screen.getByText(/midnight UTC/)).toBeVisible();
		expect(screen.queryByText(i18n.t('shell.settings_online_archive_search_hint'))).toBeNull();
		const form = screen.getByRole('search');
		const from = screen.getByLabelText('Received from');
		const before = screen.getByLabelText('Before');
		await fireEvent.submit(form);
		expect(screen.getByText(/Enter a search term/)).toBeVisible();
		await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'invoice' } });
		await fireEvent.input(from, { target: { value: '2024-02-29' } });
		for (const value of ['', '2024-02-28', '2025-03-02']) {
			await fireEvent.input(before, { target: { value } });
			await fireEvent.submit(form);
			expect(screen.getByText(/up to 366 days/)).toBeVisible();
			expect(screen.queryByRole('list')).toBeNull();
		}
		await fireEvent.input(before, { target: { value: '2024-03-01' } });
		await fireEvent.submit(form);
		expect(screen.queryByText(/up to 366 days/)).toBeNull();
		const range = screen.getByText(/up to but excluding/);
		expect(within(range).getByText('2024-02-29')).toHaveAttribute('datetime', '2024-02-29T00:00:00.000Z');
		expect(within(range).getByText('2024-03-01')).toHaveAttribute('datetime', '2024-03-01T00:00:00.000Z');
		expect(screen.getByText('1–1 of 1 message')).toBeVisible();
		expect(screen.getByText('Archive invoice')).toBeVisible();
		expect(screen.queryByText(/(Primary|Foreign|March) invoice/)).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
		expect(screen.queryByText(/up to but excluding/)).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
	});

	it.each(['revoked', 'unavailable', 'rediscovery', 'reauthentication'])(
		'discards the entire result page and search draft on %s', async reason => {
			const { rerender } = await openPage(personal);
			const data = snapshot(get(discoveryRevision));
			const rows = Array.from({ length: 21 }, (_, index) => ({ ...data.batch.rows[0], id: String(index) }));
			const archive = { ...data, batch: { ...data.batch, rows } };
			await rerender({ archive });
			const query = screen.getByRole('searchbox');
			await fireEvent.input(query, { target: { value: 'invoice' } });
			await fireEvent.submit(screen.getByRole('search'));
			await fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
			expect(screen.getByText('21–21 of 21 messages')).toBeVisible();
			expect(screen.getByText('Archive invoice')).toBeVisible();
			query.focus();
			if (reason === 'rediscovery') jmapSession.update(s => s && { ...s });
			else if (reason === 'reauthentication') authGeneration.update(n => n + 1);
			else if (reason === 'unavailable') await rerender({ archive: null });
			else await rerender({ archive: { ...archive, session: {
				...archive.session, source: { ...archive.session.source, canRead: false }
			} } });
			await tick();
			expect(heading()).toHaveFocus();
			expect(screen.getByText(/Online archive unavailable/)).toBeVisible();
			expect(screen.getByRole('searchbox')).toBeDisabled();
			expect(screen.getByRole('searchbox')).toHaveValue('');
			expect(screen.queryByText('Archive invoice')).toBeNull();
			expect(screen.queryByText(/of 21 messages/)).toBeNull();
			expect(screen.queryByRole('navigation')).toBeNull();
			await rerender({ archive });
			expect(screen.queryByRole('list')).toBeNull();
			expect(screen.getByRole('searchbox')).toHaveValue('');
			expect(screen.getByRole('searchbox')).toHaveProperty('disabled',
				reason === 'rediscovery' || reason === 'reauthentication');
		}
	);

	it('keeps one heading and stable announcements through discovery, reauthentication and logout', async () => {
		sessionResolved.set(false);
		const mount = vi.spyOn(panelModule, 'default');
		const { container } = await openPage();
		const title = heading();
		expect(title).toHaveAccessibleName('Online archive search');
		expect(title).toHaveAccessibleDescription('Checking access…');
		expect(title).toHaveAttribute('tabindex', '-1');
		expect(title.parentElement).toHaveAttribute('lang', 'en');
		expect(pageTitle(path)).toBe('Online archive search · Setjoin');
		const status = screen.getByRole('status');
		const alert = screen.getByRole('alert');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Checking access…');
		expect(status.closest('[aria-busy="true"]')).toBeNull();
		expect(alert).toHaveAttribute('aria-atomic', 'true');
		expect(alert).toBeEmptyDOMElement();
		expect(container.querySelector('[aria-hidden="true"] > .sj-skeleton')).toBeVisible();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('region')).toBeNull();
		expect(mount).not.toHaveBeenCalled();

		sessionResolved.set(true);
		await tick();
		expect(container.querySelector('.sj-skeleton')).toBeNull();
		expect(status).toHaveTextContent('You can’t search the online archive right now.');
		expect(container.querySelector('[aria-busy="false"]')).toContainElement(screen.getByRole('link'));
		expect(alert).toBeEmptyDOMElement();
		expect(mount).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ session: null, batch: null }));
		const panel = screen.getByRole('region', { name: 'Search archived mail' });
		const form = within(panel).getByRole('search', { name: 'Online archive' });
		const message = within(panel).getByRole('status');
		expect(message).toHaveTextContent('Online archive unavailable.');
		expect(form.querySelectorAll('input')).toHaveLength(3);
		for (const input of form.querySelectorAll('input')) {
			expect(input).toBeDisabled();
			expect(input).toHaveAttribute('aria-describedby', message.id);
			expect(input).toHaveValue('');
		}
		expect(within(form).getByRole('button', { name: 'Search' })).toBeDisabled();
		expect(within(form).getByRole('button', { name: 'Clear' })).toBeDisabled();
		expect(panel.querySelector('ol, nav, [role="tablist"]')).toBeNull();
		expect(screen.getByRole('link', { name: i18n.t('shell.back_to_settings') })).toHaveAttribute('href', '/settings');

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
		['missing app', { calendar: true }],
		['disabled app', { mail: false }],
		['non-boolean grant', { mail: 'true' }],
		['inherited grant', Object.create({ mail: true })],
		['array grant', Object.assign([], { mail: true })]
	] as const)('rejects a direct visit with %s', async (_, apps) => {
		const mount = vi.spyOn(panelModule, 'default');
		await openPage({ effectiveCapabilities: apps && { apps, features: {} } });
		expectDenied();
		expect(mount).not.toHaveBeenCalled();
	});

	it('rejects a malformed guest flag', async () => {
		await openPage({ isGuest: 'false' });
		expectDenied();
	});

	it.each([
		['sign-out', () => authenticated.set(false)],
		['missing user', () => user.set(null)],
		['missing account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest discovery', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['missing mailbox', () => user.update(u => u && { ...u, hasMailbox: false })],
		['missing discovery', () => jmapSession.set(null)],
		['inherited capabilities', () => jmapSession.update(s => s && Object.create(s))],
		['inherited apps', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: Object.create({ apps: s.effectiveCapabilities?.apps })
		})],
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
		['en', 'Online archive search', 'You can’t search the online archive right now.', 'You'],
		['zh', '联机存档搜索', '您暂时无法搜索联机存档。', '您'],
		['de', 'Suche im Onlinearchiv', 'Sie können das Onlinearchiv derzeit nicht durchsuchen.', 'Sie']
	] as const)('switches to %s without replacing focused content', async (language, title, message, formal) => {
		await openPage();
		const panel = screen.getByRole('region');
		const link = screen.getByRole('link');
		link.focus();
		i18n.setLocale(language);
		await tick();
		expect(heading().parentElement).toHaveAttribute('lang', language);
		expect(heading()).toHaveAccessibleName(title);
		expect(i18n.t(titleKey)).toBe(title);
		expect(pageTitle(path)).toBe(title + ' · Setjoin');
		expect(screen.getByRole('region')).toBe(panel);
		expect(panel.closest('[lang]')).toHaveAttribute('lang', 'en');
		expect(heading()).toHaveAccessibleDescription(message);
		expect(link).toHaveAccessibleName(i18n.t('shell.back_to_settings'));
		expect(link).toHaveFocus();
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
		const layout = style('.online-archive-search-page');
		expect(layout?.minWidth).toMatch(/^0(?:px)?$/);
		expect(layout?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('h1:focus')).toMatchObject({
			position: 'static', width: 'auto', height: 'auto', clipPath: 'none', overflow: 'visible'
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
		const button = '.online-archive-search-page :global(button.sj-btn)';
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)' });
		const disabled = '.online-archive-search-page :global(button.sj-btn[aria-disabled="true"]';
		expect(style(disabled + ')')?.cursor).toBe('wait');
		for (const suffix of [')', ':hover)', ':active)']) {
			expect(style(disabled + suffix, normal)).toMatchObject({
				opacity: '', background: 'var(--surface-disabled)',
				borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled + suffix, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled + suffix, forced)?.opacity).toBe('1');
		}
		for (const focus of ['h1:focus', 'a:focus-visible']) {
			expect(style(focus, normal)?.outline).toBe('none');
			expect(style(focus, normal)?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});

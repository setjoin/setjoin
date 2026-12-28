import { cleanup, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as panelModule from '$lib/components/tasks/MyDayPlannerPanel.svelte';
import * as i18n from '$lib/i18n';
import * as jmap from '$lib/jmap/client';
import { pageTitle } from '$lib/nav/pageTitle';
import * as login from '$lib/offline/mailLogin';
import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { loadTasks, reset as resetTasks, tasks } from '$lib/stores/tasks';
import { renderAsUser, resetStores } from '$lib/test-utils';
import type { JmapSession, Task } from '$lib/types/jmap';
import Page from './+page.svelte';
import source from './+page.svelte?raw';

const path = '/tasks/my-day-planner';
const titleKey = 'shell.page.tasks_my_day_planner';
const heading = () => screen.getByRole('heading', { level: 1 });

function openPage(overrides: Record<string, unknown> = {}) {
	return renderAsUser(Page, {}, { userId: 1, accountType: 'member' }, {
		effectiveCapabilities: { apps: { tasks: true }, features: {} },
		...overrides
	});
}

const personal = {
	apiUrl: '/jmap', uploadUrl: '', downloadUrl: '', eventSourceUrl: '', state: '1',
	username: 'alice@test.local', capabilities: {},
	accounts: { '71': { name: 'Personal', isPersonal: true, accountCapabilities: {} } },
	primaryAccounts: { 'urn:ietf:params:jmap:mail': '71', 'urn:ietf:params:jmap:tasks': '71' },
	effectiveCapabilities: { apps: { tasks: true }, features: {} }
} satisfies JmapSession;
const task: Task = {
	id: '11', title: 'Review <draft>', status: 'needs-action', priority: 5,
	dueAt: '2024-02-29T20:30:00-05:00', linkedMessageId: 'private-message',
	linkedMessageReceivedAt: '2023-01-01T01:00:00Z', description: 'Mail content'
};

function mockBoardRead() {
	vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
	vi.setSystemTime(new Date('2024-03-01T00:00:00Z'));
	const session = vi.spyOn(jmap, 'loadSession').mockResolvedValue(personal);
	const query = vi.spyOn(jmap, 'taskQuery').mockResolvedValue([task.id]);
	const rows = vi.spyOn(jmap, 'taskGet').mockResolvedValue([task]);
	return { session, query, rows };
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
	resetTasks();
	vi.useRealTimers();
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
	it('shows only verified personal suggestions, then removes all task data on revocation', async () => {
		const { query } = mockBoardRead();
		const { container } = await openPage(personal);
		tasks.set([task]);
		await tick();
		expect(container).not.toHaveTextContent(task.title);
		expect(query).not.toHaveBeenCalled();
		await loadTasks({});
		await tick();
		const panel = screen.getByRole('region');
		expect(panel).toHaveTextContent('2024-03-01');
		expect(panel).toHaveTextContent('Due today');
		expect(screen.getByRole('button', { name: 'Add to My Day — Review <draft>' })).toBeDisabled();
		expect(container.querySelector('draft')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private-message|2023-01-01|Mail content/);
		await replaceFocusedView(() => jmapSession.set({
			...personal, effectiveCapabilities: { apps: { tasks: false }, features: {} }
		}));
		expectDenied();
		expect(container).not.toHaveTextContent(task.title);
		jmapSession.set(personal);
		await tick();
		expect(screen.getByRole('region')).toHaveTextContent('My Day is unavailable');
		expect(query).toHaveBeenCalledOnce();
	});

	it('expires the displayed read at UTC midnight and never revives it on remount', async () => {
		mockBoardRead();
		vi.setSystemTime(new Date('2024-03-01T23:59:59.999Z'));
		const { container, unmount } = await openPage(personal);
		await loadTasks();
		await tick();
		expect(container).toHaveTextContent(task.title);
		vi.advanceTimersByTime(1);
		await tick();
		expect(container).not.toHaveTextContent(task.title);
		expect(screen.getByRole('region')).toHaveTextContent('My Day is unavailable');
		unmount();
		await openPage(personal);
		expect(screen.getByRole('region')).toHaveTextContent('My Day is unavailable');
	});

	it('distinguishes verified empty results from filtered, mismatched and failed reads', async () => {
		const { query, session } = mockBoardRead();
		const { container } = await openPage(personal);
		query.mockResolvedValueOnce([]);
		await loadTasks();
		await tick();
		expect(heading()).toHaveAccessibleDescription('No tasks · UTC');
		expect(screen.getByRole('region')).toHaveTextContent('No more open tasks.');
		expect(screen.queryByRole('tablist')).toBeNull();
		await loadTasks({ text: 'draft' });
		await tick();
		expect(screen.getByRole('region')).toHaveTextContent('My Day is unavailable');
		session.mockResolvedValueOnce({ ...personal, username: 'other@example.test' });
		await loadTasks();
		await tick();
		expect(container).not.toHaveTextContent(task.title);
		await loadTasks();
		await tick();
		expect(container).toHaveTextContent(task.title);
		query.mockRejectedValueOnce({ jmapType: 'accountNotFound', message: 'Private error' });
		await expect(loadTasks()).rejects.toMatchObject({ jmapType: 'accountNotFound' });
		await tick();
		expect(screen.getByRole('region')).toHaveTextContent('My Day is unavailable');
		expect(container.innerHTML).not.toMatch(/Review|Private error/);
	});

	it('requires current personal Tasks discovery on the read that produced the rows', async () => {
		const { session } = mockBoardRead();
		const { container } = await openPage(personal);
		for (const source of [
			{ ...personal, isGuest: true },
			{ ...personal, effectiveCapabilities: { apps: { tasks: false }, features: {} } },
			{ ...personal, primaryAccounts: { ...personal.primaryAccounts, 'urn:ietf:params:jmap:tasks': '72' } },
			{ ...personal, accounts: { '71': { ...personal.accounts['71'], isPersonal: false } } }
		]) {
			session.mockResolvedValueOnce(source);
			await loadTasks();
			await tick();
			expect(screen.getByRole('region')).toHaveTextContent('My Day is unavailable');
			expect(container).not.toHaveTextContent(task.title);
		}
	});

	it.each([
		['user', () => user.update(actor => actor && { ...actor, userId: 2 })],
		['deployment', () => jmapSession.set({ ...personal, apiUrl: '/other/jmap' })],
		['login generation', () => authGeneration.update(n => n + 1)]
	] as const)('drops a late board read after a change of %s with reused IDs', async (_, change) => {
		const { rows } = mockBoardRead();
		const { container } = await openPage(personal);
		const started = Promise.withResolvers<void>();
		const pending = Promise.withResolvers<Task[]>();
		rows.mockImplementationOnce(() => {
			started.resolve();
			return pending.promise;
		});
		const read = loadTasks();
		await started.promise;
		change();
		pending.resolve([task]);
		await read;
		await tick();
		expect(screen.getByRole('region')).toHaveTextContent('My Day is unavailable');
		expect(container).not.toHaveTextContent(task.title);
	});

	it('keeps one heading and stable announcements through discovery, reauthentication and logout', async () => {
		sessionResolved.set(false);
		const mount = vi.spyOn(panelModule, 'default');
		const { container } = await openPage();
		const title = heading();
		expect(title).toHaveAccessibleName('My Day planner');
		expect(title).toHaveAccessibleDescription('Checking access…');
		expect(title).toHaveAttribute('tabindex', '-1');
		expect(title.parentElement).toHaveAttribute('lang', 'en');
		expect(pageTitle(path)).toBe('My Day planner · Setjoin');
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
		expect(status).toHaveTextContent('Your daily plan is unavailable. You can still view your tasks in Tasks.');
		expect(container.querySelector('[aria-busy="false"]')).toContainElement(screen.getByRole('link'));
		expect(alert).toBeEmptyDOMElement();
		expect(mount).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
			planner: { accountId: '', timeZone: '', day: '', sourceTasks: [], taskIds: [] },
			tasks: [], atMs: 0, readOnly: true
		}));
		expect(mount.mock.calls[0][1].onChange).toBeUndefined();
		const panel = screen.getByRole('region', { name: 'My Day' });
		expect(within(panel).getByRole('alert')).toHaveTextContent('My Day is unavailable.');
		expect(within(panel).getByRole('status').textContent).toBe('');
		expect(panel.querySelector('button, input, ol, ul, time, [role="tablist"]')).toBeNull();
		expect(screen.getByRole('link', { name: i18n.t('shell.back_to_tasks') })).toHaveAttribute('href', '/tasks');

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
		['disabled app', { tasks: false }],
		['non-boolean grant', { tasks: 'true' }],
		['inherited grant', Object.create({ tasks: true })],
		['array grant', Object.assign([], { tasks: true })]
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
		['missing user ID', () => user.update(u => u && { ...u, userId: undefined })],
		['invalid user ID', () => user.update(u => u && { ...u, userId: 0 })],
		['missing account type', () => user.update(u => u && { ...u, accountType: undefined })],
		['guest account', () => user.update(u => u && { ...u, accountType: 'guest' })],
		['guest discovery', () => jmapSession.update(s => s && { ...s, isGuest: true })],
		['impersonation', () => impersonating.set(true)],
		['missing discovery', () => jmapSession.set(null)],
		['inherited capabilities', () => jmapSession.update(s => s && Object.create(s))],
		['inherited apps', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: Object.create({ apps: s.effectiveCapabilities?.apps })
		})],
		['revoked tasks grant', () => jmapSession.update(s => s && {
			...s, effectiveCapabilities: { apps: { tasks: false }, features: {} }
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
		['en', 'My Day planner', 'Your daily plan is unavailable. You can still view your tasks in Tasks.', 'You'],
		['zh', '我的一天计划', '您的当日计划暂不可用。您仍可在“任务”中查看任务。', '您'],
		['de', 'Tagesplaner für „Mein Tag“', 'Ihr Tagesplan ist nicht verfügbar. Sie können Ihre Aufgaben weiterhin unter „Aufgaben“ einsehen.', 'Sie']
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
		expect(link).toHaveAccessibleName(i18n.t('shell.back_to_tasks'));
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
		const layout = style('.my-day-planner-page');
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
		for (const focus of ['h1:focus', 'a:focus-visible']) {
			expect(style(focus, normal)?.outline).toBe('none');
			expect(style(focus, normal)?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});
});

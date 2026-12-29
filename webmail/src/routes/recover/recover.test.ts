import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { SvelteDate } from 'svelte/reactivity';
import { goto } from '$app/navigation';
import { resetStores } from '$lib/test-utils';
import { authenticated, authInitializing, authResolution, user, type AuthUser } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';
import { setLocale, switchLocale } from '$lib/i18n';
import { resetJmapAuthContext } from '$lib/jmap/client';
import type { JmapSession } from '$lib/types/jmap';
import RecoverPage from './+page.svelte';

const MEMBER: AuthUser = {
	email: 'alice@test.local', isAdmin: false, hasMailbox: true, userId: 4, accountType: 'member'
};
const MAIL = 'urn:ietf:params:jmap:mail';
const EMAIL = {
	id: '501', subject: 'Old report', from: [{ email: 'boss@test.local', name: 'Boss' }],
	deletedAt: '2026-06-01T09:00:00Z', held: false
};
const OTHER = { ...EMAIL, id: '502', subject: 'Annual plan' };

function discovery(primary = '41', username = MEMBER.email): JmapSession {
	return {
		username, apiUrl: '/jmap', downloadUrl: '/download', uploadUrl: '/upload', eventSourceUrl: '/events',
		accounts: {
			'2': { name: 'shared@test.local', isPersonal: false, accountCapabilities: {} },
			[primary]: { name: username, isPersonal: true, isReadOnly: false, accountCapabilities: {} }
		},
		primaryAccounts: { [MAIL]: primary }, capabilities: {}, state: '4',
		effectiveCapabilities: { apps: { mail: true }, features: {} },
		purgeConfig: { deletedPurgeDays: 17, spamPurgeDays: 60 }
	};
}

function signIn(member = MEMBER, session = discovery()) {
	authenticated.set(true);
	user.set(member);
	authInitializing.set(false);
	authResolution.set({ state: 'authenticated', attempt: 1, user: member });
	jmapSession.set(session);
}

function reply(method: string, result: unknown, callId = '0') {
	return Response.json({ methodResponses: [[method, result, callId]] });
}

function page(rows: typeof EMAIL[], position = 0, accountId = '41') {
	const list = rows.slice(position, position + 100);
	return reply('Email/deletedQuery', {
		accountId, list, ids: list.length ? list.map((row) => row.id) : null, total: rows.length, position
	});
}

type Call = { method: string; accountId: string; ids?: string[]; position?: number; limit?: number };
function mailbox(rows = [EMAIL]) {
	const calls: Call[] = [];
	const api = {
		discover: vi.fn<() => Promise<Response>>().mockImplementation(async () => Response.json(discovery())),
		read: vi.fn<(position: number) => Promise<Response>>().mockImplementation(async (position) => page(rows, position)),
		write: vi.fn<(call: Call) => Promise<Response>>().mockImplementation(async ({ method, accountId, ids }) => {
			const result = method === 'Email/recover'
				? { recovered: ids, notRecovered: {} } : { purged: ids, notPurged: {} };
			rows = rows.filter((row) => !ids?.includes(row.id));
			return reply(method, { accountId, newState: '5', ...result });
		})
	};
	const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = String(input);
		if (url === '/.well-known/jmap') return api.discover();
		if (url !== '/jmap' || init?.method !== 'POST') return new Response(null, { status: 404 });
		const [[method, args]] = JSON.parse(String(init.body)).methodCalls;
		const call: Call = { method, ...args };
		calls.push(call);
		if (method === 'Email/deletedQuery') return api.read(call.position ?? 0);
		if (method === 'Email/recover' || method === 'Email/purge') return api.write(call);
		throw new Error('Unexpected JMAP method');
	});
	vi.stubGlobal('fetch', fetchSpy);
	return { ...api, calls, fetchSpy };
}

function deferred() {
	let resolve!: (response: Response) => void;
	const response = new Promise<Response>((done) => { resolve = done; });
	return { response, resolve };
}

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const check = (subject: RegExp) => screen.getByRole('checkbox', { name: subject });
const result = () => screen.getByRole('status', { name: 'Mail action result' });

describe('Recover deleted items page', () => {
	beforeEach(() => {
		resetStores();
		resetJmapAuthContext();
		vi.mocked(goto).mockClear();
		signIn();
	});

	afterEach(() => {
		cleanup();
		vi.useRealTimers();
		vi.unstubAllGlobals();
		setLocale('en');
	});

	it('renders deleted rows with accessible per-row select checkboxes and the reported remaining time', async () => {
		vi.useFakeTimers({ toFake: ['Date'] });
		vi.setSystemTime(Date.parse('2026-06-05T09:00:00Z'));
		const api = mailbox();
		render(RecoverPage);
		expect(await screen.findByText('Old report')).toBeVisible();
		expect(check(/Old report/)).toBeEnabled();
		expect(screen.getByRole('heading', { name: 'Recover deleted mail' })).toBeVisible();
		expect(screen.getByText(/17 days/)).toBeVisible();
		expect(screen.getByText(/13 days/)).toBeVisible();
		expect(api.calls).toEqual([{ method: 'Email/deletedQuery', accountId: '41', limit: 100, position: 0 }]);
		expect(api.fetchSpy.mock.calls.some(([url]) => String(url) === '/jmap/session')).toBe(false);
	});

	it('loads the JMAP session once on mount, not on every action', async () => {
		const api = mailbox();
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(button('Recover'));
		await waitFor(() => expect(api.write).toHaveBeenCalledWith({
			method: 'Email/recover', accountId: '41', ids: ['501']
		}));
		await waitFor(() => expect(result()).toHaveTextContent(/Recovered.*Old report/));
		expect(api.discover).toHaveBeenCalledTimes(1);
	});

	it('uses fresh personal discovery while the shell session is pending', async () => {
		jmapSession.set(null);
		const api = mailbox();
		render(RecoverPage);
		expect(await screen.findByText('Old report')).toBeVisible();
		expect(api.calls).toEqual([{ method: 'Email/deletedQuery', accountId: '41', limit: 100, position: 0 }]);
	});

	it('waits for a confirmed mailbox before redirecting or reading', async () => {
		resetStores();
		authResolution.set({ state: 'probing', attempt: 2 });
		const api = mailbox();
		render(RecoverPage);
		await tick();
		expect(goto).not.toHaveBeenCalled();
		expect(api.fetchSpy).not.toHaveBeenCalled();
		signIn({ ...MEMBER, hasMailbox: false });
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/apps'));
		expect(api.fetchSpy).not.toHaveBeenCalled();
	});

	it.each([
		{ reason: 'foreign identity', session: discovery('41', 'other@test.local') },
		{ reason: 'delegated account', session: { ...discovery(), primaryAccounts: { [MAIL]: '2' } } },
		{ reason: 'guest session', session: { ...discovery(), isGuest: true } },
		{ reason: 'disabled mail', session: { ...discovery(), effectiveCapabilities: { apps: { mail: false } } } }
	])('never reads deleted mail for a $reason', async ({ session }) => {
		const api = mailbox();
		api.discover.mockResolvedValueOnce(Response.json(session));
		render(RecoverPage);
		await screen.findByRole('alert');
		expect(api.calls).toEqual([]);
		expect(screen.queryByText('Old report')).toBeNull();
	});

	it('does not treat failed discovery as cached policy and retries discovery before listing', async () => {
		const api = mailbox();
		api.discover.mockResolvedValueOnce(new Response(null, { status: 503 }))
			.mockResolvedValueOnce(Response.json(discovery()));
		render(RecoverPage);
		expect(await screen.findByRole('alert')).toHaveTextContent(/retention period.*unknown/i);
		expect(screen.queryByText(/30 days/)).toBeNull();
		expect(api.calls).toEqual([]);
		await fireEvent.click(button(/retry/i));
		expect(await screen.findByText('Old report')).toBeVisible();
		expect(screen.getByText(/17 days/)).toBeVisible();
	});

	it('distinguishes unknown policy, a missing deletion time and configured off', async () => {
		const api = mailbox([{ ...EMAIL, deletedAt: '' }]);
		api.discover.mockResolvedValueOnce(Response.json({ ...discovery(), purgeConfig: {} }))
			.mockResolvedValueOnce(Response.json({ ...discovery(), purgeConfig: { deletedPurgeDays: 0 } }));
		render(RecoverPage);
		await screen.findByText('Old report');
		expect(screen.getByRole('alert')).toHaveTextContent(/retention period.*unknown/i);
		expect(document.body.textContent).not.toMatch(/Invalid Date|NaN|30 days/);
		await fireEvent.click(button(/retry/i));
		expect(await screen.findByText(/auto-purge is off/i)).toBeVisible();
		expect(screen.queryByText(/0 days/)).toBeNull();
	});

	it.each([
		{ kind: 'method error', response: () => reply('error', { type: 'forbidden' }) },
		{ kind: 'missing list', response: () => reply('Email/deletedQuery', { total: 0, position: 0, accountId: '41' }) },
		{ kind: 'wrong owner', response: () => page([EMAIL], 0, '2') },
		{ kind: 'duplicated id', response: () => page([EMAIL, EMAIL]) },
		{ kind: 'wrong position', response: () => page([], 100) }
	])('shows retry instead of empty on $kind and accepts a verified empty result', async ({ response }) => {
		const api = mailbox([]);
		api.read.mockResolvedValueOnce(response());
		render(RecoverPage);
		await screen.findByRole('alert');
		expect(screen.queryByText(/No deleted mail/i)).toBeNull();
		expect(screen.queryByText('Old report')).toBeNull();
		await fireEvent.click(button(/retry/i));
		expect(await screen.findByText(/No deleted mail/i)).toBeVisible();
		expect(api.write).not.toHaveBeenCalled();
	});

	it('pages past 100 with page-only selection, stable range and no carryover after refresh', async () => {
		const rows = Array.from({ length: 101 }, (_, i) => ({
			...EMAIL, id: String(900 - i), subject: 'Report ' + (i + 1)
		}));
		const api = mailbox(rows);
		render(RecoverPage);
		await screen.findByText('Report 1');
		const navigation = () => within(screen.getByRole('navigation', { name: 'Deleted mail pages' }));
		expect(screen.getByText('1–100 of 101')).toBeVisible();
		const table = screen.getByRole('table') as HTMLTableElement;
		expect(table.tBodies[0].rows).toHaveLength(100);
		const header = within(table.tHead!);
		await fireEvent.click(header.getByRole('checkbox', { name: /Select all.*page/i }));
		const hundredth = within(table.tBodies[0].rows[99]);
		expect(hundredth.getByRole('checkbox', { name: /Report 100$/ })).toBeChecked();
		expect(screen.queryByText('Report 101')).toBeNull();
		await fireEvent.click(navigation().getByRole('button', { name: 'Next page' }));
		await screen.findByText('Report 101');
		expect(screen.queryByText('Report 1')).toBeNull();
		expect(screen.getByText('101–101 of 101')).toBeVisible();
		expect(navigation().getByRole('button', { name: 'Next page' })).toBeDisabled();
		expect(navigation().getByRole('button', { name: 'Previous page' })).toBeEnabled();
		expect(api.calls[1]).toEqual({ method: 'Email/deletedQuery', accountId: '41', limit: 100, position: 100 });
		expect(check(/Report 101/)).not.toBeChecked();
		await fireEvent.click(check(/Report 101/));
		await fireEvent.click(button('Refresh'));
		await waitFor(() => expect(check(/Report 101/)).not.toBeChecked());
		expect(screen.queryByRole('button', { name: /Purge selected/ })).toBeNull();
		await fireEvent.click(button('Recover'));
		await waitFor(() => expect(api.write).toHaveBeenCalledWith({
			method: 'Email/recover', accountId: '41', ids: ['800']
		}));
		await screen.findByText('1–100 of 100');
	});

	it('freezes the submitted rows while restoring and keeps rejected items reviewable', async () => {
		const waiting = deferred();
		const untouched = { ...EMAIL, id: '503', subject: 'Unrelated memo' };
		const api = mailbox([EMAIL, OTHER, untouched]);
		api.write.mockReturnValueOnce(waiting.response);
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(check(/Old report/));
		await fireEvent.click(check(/Annual plan/));
		const submit = button(/Recover selected/);
		await fireEvent.click(submit);
		await waitFor(() => expect(api.write).toHaveBeenCalledTimes(1));
		await fireEvent.click(submit);
		await fireEvent.click(check(/Unrelated memo/));
		expect(button('Refresh')).toBeDisabled();
		expect(api.calls.at(-1)).toEqual({ method: 'Email/recover', accountId: '41', ids: ['501', '502'] });
		expect(api.write).toHaveBeenCalledTimes(1);
		api.read.mockResolvedValueOnce(page([OTHER, untouched]));
		waiting.resolve(reply('Email/recover', {
			accountId: '41', newState: '5', recovered: ['501'], notRecovered: { '502': { type: 'notFound' } }
		}));
		await waitFor(() => expect(result()).toHaveTextContent(/Recovered.*Old report/));
		expect(result()).toHaveTextContent(/Not recovered.*Annual plan/);
		// The confirmed receipt precedes the independent page reconciliation.
		await screen.findByRole('checkbox', { name: /Annual plan/ });
		await waitFor(() => expect(screen.queryByRole('checkbox', { name: /Old report/ })).toBeNull());
		expect(check(/Annual plan/)).not.toBeChecked();
		expect(check(/Unrelated memo/)).not.toBeChecked();
	});

	it('purge is an irreversible, itemized Dialog and cancel never submits or uses native confirm', async () => {
		const confirmSpy = vi.fn(() => true);
		vi.stubGlobal('confirm', confirmSpy);
		const api = mailbox([EMAIL, OTHER]);
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(check(/Select all.*page/i));
		const opener = button(/Purge selected/);
		await fireEvent.click(opener);
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent('Old report');
		expect(dialog).toHaveTextContent('Annual plan');
		expect(dialog).toHaveTextContent(/2 emails.*cannot be undone/i);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(opener).toHaveFocus());
		await fireEvent.click(opener);
		await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
		await waitFor(() => expect(opener).toHaveFocus());
		expect(api.write).not.toHaveBeenCalled();
		expect(confirmSpy).not.toHaveBeenCalled();
	});

	it('keeps a known hold out of both single and bulk purge', async () => {
		const api = mailbox([EMAIL, { ...OTHER, held: true }]);
		render(RecoverPage);
		const held = await screen.findByRole('row', { name: /Annual plan/ });
		expect(within(held).getByRole('button', { name: 'Purge' })).toBeDisabled();
		expect(within(held).getByRole('button', { name: 'Recover' })).toBeEnabled();
		await fireEvent.click(check(/Select all.*page/i));
		expect(button(/Purge selected/)).toBeDisabled();
		expect(screen.getByText(/held mail cannot be purged/i)).toBeVisible();
		expect(api.write).not.toHaveBeenCalled();
	});

	it('uses the purge result for each reviewed item and keeps that result across a failed reread', async () => {
		const api = mailbox([EMAIL, OTHER]);
		const waiting = deferred();
		api.write.mockReturnValueOnce(waiting.response);
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(check(/Select all.*page/i));
		await fireEvent.click(button(/Purge selected/));
		const dialog = screen.getByRole('dialog');
		const submit = within(dialog).getByRole('button', { name: 'Purge' });
		await fireEvent.click(submit);
		await fireEvent.click(submit);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(screen.getByRole('dialog')).toBeVisible();
		expect(submit).toBeDisabled();
		await waitFor(() => expect(api.write).toHaveBeenCalledTimes(1));
		expect(api.calls.at(-1)).toEqual({ method: 'Email/purge', accountId: '41', ids: ['501', '502'] });
		api.read.mockResolvedValueOnce(new Response(null, { status: 503 })).mockResolvedValueOnce(page([OTHER]));
		waiting.resolve(reply('Email/purge', {
			accountId: '41', newState: '6', purged: ['501'], notPurged: { '502': { type: 'invalidArguments' } }
		}));
		await screen.findByRole('alert');
		expect(result()).toHaveTextContent(/Purged.*Old report/);
		expect(result()).toHaveTextContent(/Not purged.*Annual plan/);
		await fireEvent.click(button(/retry/i));
		await waitFor(() => expect(check(/Annual plan/)).toBeEnabled());
		expect(api.write).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ kind: 'missing proof', response: () => reply('Email/purge', { accountId: '41', updated: { '501': null } }) },
		{ kind: 'wrong item', response: () => reply('Email/purge', { accountId: '41', purged: ['999'], notPurged: {} }) },
		{ kind: 'wrong account', response: () => reply('Email/purge', { accountId: '88', purged: ['501'], notPurged: {} }) },
		{ kind: 'wrong method', response: () => reply('Email/recover', { accountId: '41', purged: ['501'], notPurged: {} }) },
		{ kind: 'wrong call', response: () => reply('Email/purge', { accountId: '41', purged: ['501'], notPurged: {} }, '7') },
		{ kind: 'contradiction', response: () => reply('Email/purge', {
			accountId: '41', purged: ['501'], notPurged: { '501': { type: 'notFound' } }
		}) },
		{ kind: 'non-string rejection', response: () => reply('Email/purge', {
			accountId: '41', purged: [], notPurged: { '501': { type: true } }
		}) },
		{ kind: 'blank rejection', response: () => reply('Email/purge', {
			accountId: '41', purged: [], notPurged: { '501': { type: ' ' } }
		}) },
		{ kind: 'unknown commit', response: () => new Response(null, { status: 503 }) }
	])('never reports purge success or retries the command on $kind', async ({ response }) => {
		const api = mailbox();
		api.write.mockResolvedValueOnce(response());
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(button('Purge'));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Purge' }));
		await waitFor(() => expect(result()).toHaveTextContent(/Unconfirmed.*Old report/));
		expect(result()).not.toHaveTextContent(/Purged.*Old report/);
		expect(api.write).toHaveBeenCalledTimes(1);
	});

	it('withdraws an open purge review when the same primary becomes read-only', async () => {
		const api = mailbox();
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(check(/Old report/));
		await fireEvent.click(button(/Purge selected/));
		const oldConfirm = within(screen.getByRole('dialog')).getByRole('button', { name: 'Purge' });
		const restricted = discovery();
		restricted.accounts['41'].isReadOnly = true;
		jmapSession.set(restricted);
		await fireEvent.click(oldConfirm);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(api.write).not.toHaveBeenCalled();
		expect(button('Recover')).toBeDisabled();
		expect(button('Purge')).toBeDisabled();
		jmapSession.set(discovery());
		await waitFor(() => expect(check(/Old report/)).not.toBeChecked());
		expect(api.read).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ reason: 'a different username on the same account', session: discovery('41', 'other@test.local') },
		{ reason: 'no personal primary', session: { ...discovery(), primaryAccounts: {} } }
	])('retires the reviewed rows when the shell reports $reason', async ({ session }) => {
		const api = mailbox();
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(button('Purge'));
		expect(screen.getByRole('dialog')).toBeVisible();
		jmapSession.set(session);
		await screen.findByRole('alert');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Old report')).toBeNull();
		expect(api.read).toHaveBeenCalledTimes(1);
		expect(api.write).not.toHaveBeenCalled();
	});

	it('invalidates the open purge review and selection on a primary mailbox change', async () => {
		const api = mailbox();
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(check(/Old report/));
		await fireEvent.click(button(/Purge selected/));
		const oldConfirm = within(screen.getByRole('dialog')).getByRole('button', { name: 'Purge' });
		api.discover.mockResolvedValueOnce(Response.json(discovery('82')));
		api.read.mockResolvedValueOnce(page([OTHER], 0, '82'));
		jmapSession.set(discovery('82'));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await fireEvent.click(oldConfirm);
		await screen.findByText('Annual plan');
		expect(screen.queryByText('Old report')).toBeNull();
		expect(check(/Annual plan/)).not.toBeChecked();
		expect(api.write).not.toHaveBeenCalled();
	});

	it('does not deliver late recovery feedback or a follow-up read to the next login', async () => {
		const api = mailbox();
		const waiting = deferred();
		api.write.mockReturnValueOnce(waiting.response);
		render(RecoverPage);
		await screen.findByText('Old report');
		await fireEvent.click(button('Recover'));
		await waitFor(() => expect(api.write).toHaveBeenCalledTimes(1));
		const next = { ...MEMBER, userId: 5, email: 'next@test.local' };
		api.discover.mockResolvedValueOnce(Response.json(discovery('82', next.email)));
		api.read.mockResolvedValueOnce(page([OTHER], 0, '82'));
		signIn(next, discovery('82', next.email));
		await screen.findByText('Annual plan');
		waiting.resolve(reply('Email/recover', { accountId: '41', recovered: ['501'], notRecovered: {} }));
		await tick();
		await tick();
		expect(document.body.textContent).not.toContain('Old report');
		expect(api.read).toHaveBeenCalledTimes(2);
		expect(api.write).toHaveBeenCalledTimes(1);
	});

	it('translates an open purge review, dates and totals without losing the reviewed message', async () => {
		const deletedAt = EMAIL.deletedAt;
		const api = mailbox();
		// Compare the same instant in the test host's zone across live locale switches.
		const displayTime = (tag: string) => new SvelteDate(deletedAt).toLocaleString(tag, {
			dateStyle: 'medium', timeStyle: 'short', hour12: false
		}).replace(/\s+/g, ' ');
		render(RecoverPage);
		await screen.findByText('Old report');
		const row = screen.getByRole('row', { name: /Old report/ });
		await fireEvent.click(button('Purge'));
		const dialog = screen.getByRole('dialog');
		const english = dialog.textContent;
		expect(row).toHaveTextContent(displayTime('en-US'));
		expect(dialog).toHaveTextContent(displayTime('en-US'));
		await switchLocale('zh');
		await tick();
		expect(row).toHaveTextContent(displayTime('zh-CN'));
		expect(dialog).toHaveTextContent(displayTime('zh-CN'));
		expect(dialog).not.toHaveTextContent(displayTime('en-US'));
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/恢复.*邮件/);
		expect(screen.getByRole('dialog')).toHaveTextContent(/永久.*删除/);
		expect(screen.getByRole('dialog')).toHaveTextContent('Old report');
		expect(screen.getByRole('dialog').textContent).not.toBe(english);
		expect(document.body.textContent).toMatch(/17\s*天/);
		await switchLocale('de');
		await tick();
		expect(row).toHaveTextContent(displayTime('de-DE'));
		expect(dialog).toHaveTextContent(displayTime('de-DE'));
		expect(dialog).not.toHaveTextContent(displayTime('zh-CN'));
		expect(api.read).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/wiederherstellen/i);
		expect(screen.getByRole('dialog')).toHaveTextContent('Old report');
		expect(document.body.textContent).toMatch(/17 Tagen?/);
		expect(api.write).not.toHaveBeenCalled();
	});
});

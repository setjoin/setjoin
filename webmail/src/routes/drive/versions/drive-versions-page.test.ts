import { setImmediate } from 'node:timers/promises';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { page } from '$app/state';
import { setLocale, t } from '$lib/i18n';
import { rotateLoginActivity } from '$lib/offline/mailLogin';
import VersionsPage from './+page.svelte';

const mocks = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	type Account = { userId: number; accountType?: 'guest' | 'member' };
	return {
		user: writable<Account | null>(null),
		authenticated: writable(true),
		authInitializing: writable(false),
		authIdentity: (account: Account) => String(account.userId),
		authGeneration: writable(0),
		discoveryRevision: writable(0),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['drive'] }),
		httpRequest: vi.fn<typeof import('$lib/http').httpRequest>()
	};
});

vi.mock('$app/state', async () => {
	const { SvelteURL } = await import('svelte/reactivity');
	return { page: { url: new SvelteURL('https://setjoin.test/drive/versions') } };
});
vi.mock('$lib/stores/auth', () => mocks);
vi.mock('$lib/stores/session', () => mocks);
vi.mock('$lib/http', () => ({ httpRequest: mocks.httpRequest }));

const file = {
	nodeId: 42, kind: 'file', name: 'Minutes', deletedAt: null, traverseOnly: false,
	capabilities: ['read_metadata'], headVersionId: 3
};
const versions = [
	{ id: 9, parentVersionId: 1, branchId: 7, note: 'Proposal' },
	{
		id: 3, parentVersionId: 1, branchId: null, note: 'Approved', authorName: 'Ada',
		deleteProtected: true, legalHoldActive: true, wormActive: true,
		effectiveDeleteProtected: true, canSetDeleteProtection: true,
	},
	{ id: 1, parentVersionId: null, branchId: null, note: null }
];
const branches = [
	{ id: 7, name: 'Review', status: 'review', headVersionId: 9, forkedFromVersionId: 1 }
];
const request = mocks.httpRequest;

beforeEach(() => {
	page.url.search = '?fileId=42';
	mocks.user.set({ userId: 1, accountType: 'member' });
	mocks.authenticated.set(true);
	mocks.authInitializing.set(false);
	mocks.sessionResolved.set(true);
	mocks.isGuestSession.set(false);
	mocks.effectiveCaps.set({ enabledApps: ['drive'] });
	request.mockReset().mockImplementation(async path => {
		// Match the synchronous locale read in httpRequest's default options.
		t('errors.session_expired');
		switch (path) {
			case '/api/drive/nodes?ids=42': return Response.json([file]);
			case '/api/drive/files/42/versions': return Response.json(versions);
			case '/api/drive/files/42/branches?all=1': return Response.json(branches);
			default: throw new Error(`Unexpected request ${path}`);
		}
	});
});

afterEach(() => setLocale('en'));

describe('/drive/versions', () => {
	it('waits for a resolved member session and hides the graph when Drive is revoked', async () => {
		mocks.sessionResolved.set(false);
		render(VersionsPage);
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('heading', { level: 1 })).toHaveClass('sr-only');
		expect(request).not.toHaveBeenCalled();
		mocks.sessionResolved.set(true);
		expect(await screen.findByText('Minutes')).toBeVisible();
		mocks.effectiveCaps.set({ enabledApps: [] });
		await tick();
		expect(screen.queryByText('Minutes')).toBeNull();
		expect(screen.queryByText('Approved')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(request).toHaveBeenCalledTimes(3);
	});

	it.each(['signed out', 'unknown account type', 'guest account', 'guest session', 'Drive disabled'])('blocks reads for %s', mode => {
		if (mode === 'signed out') mocks.user.set(null);
		if (mode === 'unknown account type') mocks.user.set({ userId: 1 });
		if (mode === 'guest account') mocks.user.set({ userId: 2, accountType: 'guest' });
		if (mode === 'guest session') mocks.isGuestSession.set(true);
		if (mode === 'Drive disabled') mocks.effectiveCaps.set({ enabledApps: [] });
		render(VersionsPage);
		expect(screen.getByRole('alert')).toBeVisible();
		expect(request).not.toHaveBeenCalled();
	});

	it.each(['', '0', '-1', '01', '1.5', '1e2', '42%20', '9007199254740992', '42&fileId=42'])(
		'rejects missing, ambiguous or invalid file IDs (%s)', value => {
			page.url.search = value ? `?fileId=${value}` : '';
			render(VersionsPage);
			expect(screen.getByRole('alert')).toBeVisible();
			expect(screen.getByRole('link')).toHaveAttribute('href', '/drive');
			expect(request).not.toHaveBeenCalled();
		}
	);

	it('renders the real read-only graph with the server head and switches language without reloading', async () => {
		render(VersionsPage);
		expect(await screen.findByRole('heading', { level: 2 })).toHaveTextContent('Version graph');
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Version history');
		const head = screen.getByText('Approved').closest('li');
		expect(head).toHaveAttribute('aria-current', 'true');
		expect(head).toHaveTextContent('Delete-Protected Version');
		expect(head).toHaveTextContent('Legal Hold');
		expect(head).toHaveTextContent('WORM');
		expect(head).toHaveTextContent('cannot be deleted or overwritten');
		expect(screen.getByText('Proposal').closest('li')).toHaveTextContent('Protection unconfirmed');
		expect(screen.getByText('Forked from #1 · New base Main #3')).toBeVisible();
		expect(screen.getByRole('list', { name: 'Replay in this order' })).toHaveTextContent('#9 Proposal');
		expect(screen.queryByRole('button')).toBeNull();
		expect(request.mock.calls.every(([, options]) => options?.method === 'GET')).toBe(true);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('版本历史');
		expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent('版本图');
		expect(head).toHaveTextContent('受删除保护的版本');
		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Versionsverlauf');
		expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent('Versionsgraph');
		expect(head).toHaveTextContent('Löschgeschützte Version');
		expect(request).toHaveBeenCalledTimes(3);
	});

	it('shows a trimmed name or a localized fallback on every version row', async () => {
		const history = [
			{ ...versions[0], authorName: null },
			{ ...versions[1], authorName: '  周文  ' },
			{ ...versions[2], authorName: '   ' }
		];
		request.mockResolvedValueOnce(Response.json([file])).mockResolvedValueOnce(Response.json(history));
		render(VersionsPage);
		const proposal = (await screen.findByText('Proposal')).closest('li');
		expect(proposal).toHaveTextContent('Unknown author');
		expect(screen.getByText('周文').textContent).toBe('周文');
		expect(screen.getByText('#1').closest('li')).toHaveTextContent('Unknown author');
		setLocale('zh');
		await tick();
		expect(proposal).toHaveTextContent('作者未知');
		expect(request).toHaveBeenCalledTimes(3);
	});

	it('shows both heads after a fast-forward and moves only Main on a later restore', async () => {
		const merged = [{ ...branches[0], status: 'merged', forkedFromVersionId: 3 }];
		const history = [{ ...versions[0], parentVersionId: 3 }, ...versions.slice(1)];
		request.mockResolvedValueOnce(Response.json([{ ...file, headVersionId: 9, branchCount: 0 }]))
			.mockResolvedValueOnce(Response.json(history)).mockResolvedValueOnce(Response.json(merged));
		const { unmount } = render(VersionsPage);
		const tip = (await screen.findByText('Proposal')).closest('li');
		expect(tip).toHaveAttribute('aria-current', 'true');
		expect(tip).toHaveTextContent('Review');
		expect(tip).toHaveTextContent('Main · Head');
		expect(tip).toHaveTextContent('Forked from #3');
		expect(screen.queryByRole('combobox')).toBeNull();
		setLocale('de');
		await tick();
		expect(tip).toHaveTextContent('Hauptzweig · Spitze');
		expect(request).toHaveBeenCalledTimes(3);
		unmount();

		setLocale('en');
		const restore = { id: 10, parentVersionId: 9, branchId: null, note: 'Restore as new version' };
		request.mockResolvedValueOnce(Response.json([{ ...file, headVersionId: 10, branchCount: 0 }]))
			.mockResolvedValueOnce(Response.json([restore, ...history])).mockResolvedValueOnce(Response.json(merged));
		render(VersionsPage);
		const current = (await screen.findByText(restore.note)).closest('li');
		expect(current).toHaveAttribute('aria-current', 'true');
		expect(current).toHaveTextContent('Main');
		expect(current).toHaveTextContent('Parent #9');
		expect(current).toHaveTextContent('Unknown author');
		const prior = screen.getByText('Proposal').closest('li');
		expect(prior).not.toHaveAttribute('aria-current');
		expect(prior).toHaveTextContent('Head');
		expect(prior).not.toHaveTextContent('Main');
		expect(request).toHaveBeenCalledTimes(6);
	});

	it.each([{ nodeId: 7 }, { kind: 'folder' }, { deletedAt: '2026-01-01' }, { traverseOnly: true }, { capabilities: [] }])(
		'stops at inaccessible or mismatched metadata %j', async override => {
			request.mockResolvedValueOnce(Response.json([{ ...file, ...override }]));
			render(VersionsPage);
			expect(await screen.findByRole('alert')).toBeVisible();
			expect(screen.queryByText('Minutes')).toBeNull();
			expect(request).toHaveBeenCalledTimes(1);
		}
	);

	it('shows an empty graph only for a file with no head and no versions', async () => {
		request.mockResolvedValueOnce(Response.json([{ ...file, headVersionId: null }]))
			.mockResolvedValueOnce(Response.json([])).mockResolvedValueOnce(Response.json([]));
		render(VersionsPage);
		expect(await screen.findByText('No versions yet.')).toBeVisible();
	});

	it.each([
		{ field: 'file name', fileName: ['Minutes'], version: {}, branchName: 'Review' },
		{ field: 'author name', fileName: 'Minutes', version: { authorName: 42 }, branchName: 'Review' },
		{ field: 'note', fileName: 'Minutes', version: { note: ['Approved'] }, branchName: 'Review' },
		{ field: 'branch name', fileName: 'Minutes', version: {}, branchName: ['Review'] }
	])('withholds the graph and protection for a non-string $field', async ({ fileName, version, branchName }) => {
		request.mockResolvedValueOnce(Response.json([{ ...file, name: fileName }]))
			.mockResolvedValueOnce(Response.json([versions[0], { ...versions[1], ...version }, versions[2]]))
			.mockResolvedValueOnce(Response.json([{ ...branches[0], name: branchName }]));
		render(VersionsPage, { props: { data: { dpvEnabled: true } } });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load file history.');
		expect(screen.queryByRole('heading', { level: 2 })).toBeNull();
		expect(screen.queryByRole('group', { name: 'Version protection' })).toBeNull();
		expect(screen.queryByText('Minutes')).toBeNull();
		expect(request).toHaveBeenCalledTimes(typeof fileName === 'string' ? 3 : 1);
	});

	it('rejects conflicting snapshots of the same main head before showing protection', async () => {
		const duplicate = { ...versions[1], deleteProtected: false };
		request.mockResolvedValueOnce(Response.json([file]))
			.mockResolvedValueOnce(Response.json([...versions, duplicate]));
		render(VersionsPage, { props: { data: { dpvEnabled: true } } });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load file history.');
		expect(screen.queryByRole('group', { name: 'Version protection' })).toBeNull();
		expect(screen.queryByText('Minutes')).toBeNull();
	});

	it.each([
		{ history: versions.slice(0, 1), refs: branches },
		{ history: versions, refs: [...branches, ...branches] },
		{ history: versions, refs: [{ ...branches[0], headVersionId: 10 }] },
		{ history: versions, refs: [{ ...branches[0], headVersionId: 0 }] }
	])('rejects an absent main head or invalid branch references ($#)', async ({ history, refs }) => {
		request.mockResolvedValueOnce(Response.json([file]))
			.mockResolvedValueOnce(Response.json(history)).mockResolvedValueOnce(Response.json(refs));
		render(VersionsPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load file history.');
		expect(screen.queryByText('Minutes')).toBeNull();
	});

	it.each([
		{ id: 9, parentVersionId: 9 },
		{ id: 1, parentVersionId: 3 }
	])('withholds the graph and protection for a parent cycle through version $id', async change => {
		const history = versions.map(v => v.id === change.id ? { ...v, ...change } : v);
		request.mockResolvedValueOnce(Response.json([file])).mockResolvedValueOnce(Response.json(history));
		render(VersionsPage, { props: { data: { dpvEnabled: true } } });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load file history.');
		expect(screen.queryByRole('group', { name: 'Version protection' })).toBeNull();
		expect(screen.queryByText('Minutes')).toBeNull();
	});

	it.each(['metadata', 'versions', 'branches'])('withholds the graph and protection for partial %s', async partial => {
		request.mockResolvedValueOnce(Response.json([file], { status: partial === 'metadata' ? 206 : 200 }))
			.mockResolvedValueOnce(Response.json(versions, { status: partial === 'versions' ? 206 : 200 }))
			.mockResolvedValueOnce(Response.json(branches, { status: partial === 'branches' ? 206 : 200 }));
		render(VersionsPage, { props: { data: { dpvEnabled: true } } });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load file history.');
		expect(screen.queryByRole('group', { name: 'Version protection' })).toBeNull();
		expect(screen.queryByText('Minutes')).toBeNull();
		expect(request).toHaveBeenCalledTimes(partial === 'metadata' ? 1 : 3);
	});

	it('shows no partial data or raw errors and retries all reads', async () => {
		request.mockResolvedValueOnce(Response.json([file]))
			.mockResolvedValueOnce(Response.json(versions))
			.mockResolvedValueOnce(Response.json({ detail: 'private diagnostic' }, { status: 503 }));
		render(VersionsPage);
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load file history.');
		expect(screen.queryByText('private diagnostic')).toBeNull();
		expect(screen.queryByText('Approved')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
		expect(await screen.findByText('Approved')).toBeVisible();
		expect(request).toHaveBeenCalledTimes(6);
	});

	it('aborts stale reads on same-route navigation and ignores a late metadata response', async () => {
		const first = Promise.withResolvers<Response>();
		request.mockReturnValueOnce(first.promise);
		page.url.search = '?fileId=8';
		render(VersionsPage);
		const signal = request.mock.calls[0][1]?.signal;
		page.url.search = '?fileId=42';
		expect(await screen.findByText('Approved')).toBeVisible();
		expect(signal?.aborted).toBe(true);
		first.resolve(Response.json([{ ...file, nodeId: 8, name: 'Old file' }]));
		await setImmediate();
		expect(screen.getByText('Minutes')).toBeVisible();
		expect(request).toHaveBeenCalledTimes(4);
	});

	it.each(['logout', 'unmount', 'account change', 'sign-out with cached member', 'reauthentication'])('aborts both history reads on %s', async event => {
		const pending = Promise.withResolvers<Response>();
		request.mockResolvedValueOnce(Response.json([file])).mockReturnValueOnce(pending.promise);
		const { unmount } = render(VersionsPage);
		await waitFor(() => expect(request).toHaveBeenCalledTimes(3));
		const signals = request.mock.calls.slice(1).map(([, options]) => options?.signal);
		expect(signals.map(signal => signal?.aborted)).toEqual([false, false]);
		if (event === 'logout') rotateLoginActivity()(1);
		if (event === 'sign-out with cached member') mocks.authenticated.set(false);
		if (event === 'reauthentication') mocks.authInitializing.set(true);
		if (event === 'unmount') unmount();
		if (event === 'account change') {
			request.mockResolvedValueOnce(Response.json([]));
			mocks.user.set({ userId: 2, accountType: 'member' });
			await screen.findByRole('alert');
		}
		if (event === 'sign-out with cached member' || event === 'reauthentication') await tick();
		expect(signals.map(signal => signal?.aborted)).toEqual([true, true]);
		pending.resolve(Response.json(versions));
		await setImmediate();
		expect(screen.queryByText('Approved')).toBeNull();
	});

	it('clears a completed graph and keeps file navigation blocked until the session changes', async () => {
		render(VersionsPage);
		expect(await screen.findByText('Approved')).toBeVisible();
		rotateLoginActivity()(2);
		await tick();
		expect(screen.queryByText('Minutes')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		page.url.search = '?fileId=8';
		await tick();
		expect(screen.getByRole('alert')).toBeVisible();
		expect(request).toHaveBeenCalledTimes(3);
		page.url.search = '?fileId=42';
		mocks.authGeneration.update(value => value + 1);
		expect(await screen.findByText('Approved')).toBeVisible();
		expect(request).toHaveBeenCalledTimes(6);
	});
});

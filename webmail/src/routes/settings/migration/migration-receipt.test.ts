import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import Page from './+page.svelte';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { authGeneration, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';

const none = { projection: 'latest', status: 'none' } as const;

const completedIcs = {
	projection: 'latest',
	status: 'completed',
	id: '42',
	sources: ['ics'],
	progress: { ics: { imported: 8, skipped: 2 } },
} as const;

const calendarImported = /imported\s+8\b/i;
const reviewScope = { owner_id: 71, mailbox_id: 'a1', job_id: '42', authorized: true, same_tenant: true };
const checkpoint = { watermark: 27, resumable: true, finished: false, errors: 0, skipped: 0 };
const manifest = 'a3'.repeat(32);
function pausedPst(fields: Record<string, unknown>) {
	return {
		projection: 'latest', id: '42', status: 'paused', sources: ['pst'],
		progress: {
			review: {
				...reviewScope, checkpoint,
				pst: { source_manifest_sha256: manifest, total: 12, imported: 7, corrupt: 1, skipped: 2, ...fields }
			}
		}
	};
}

function httpJson(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' },
	});
}

const fetchMock = vi.fn(
	async (_input: RequestInfo | URL, _init?: RequestInit): Promise<Response> => httpJson(none),
);

async function mountPage() {
	sessionResolved.set(true);
	return renderAsUser(Page, {}, { isAdmin: false, userId: 71, accountType: 'member' });
}

describe('migration latest receipt', () => {
	beforeEach(() => {
		resetStores();
		fetchMock.mockReset();
		fetchMock.mockImplementation(async () => httpJson(none));
		vi.stubGlobal('fetch', fetchMock);
	});

	afterEach(() => {
		resetStores();
		sessionResolved.set(false);
		vi.unstubAllGlobals();
	});

	it('requests the exact projection and shows creation only for exact none', async () => {
		await mountPage();
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		expect(String(fetchMock.mock.calls[0][0])).toBe('/auth/me/migration?projection=latest');
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
	});

	it('restores an ICS-only completed receipt without claiming mail counts', async () => {
		fetchMock.mockImplementation(async () => httpJson(completedIcs));
		await mountPage();
		const heading = await screen.findByRole('heading', { name: 'Calendar' });
		const category = heading.closest('li');
		expect(category).toBeVisible();
		expect(category).toHaveTextContent(calendarImported);
		expect(category).toHaveTextContent(/skipped\s+2\b/i);
		expect(screen.getByRole('heading', { name: /review required/i })).toBeVisible();
		expect(screen.queryByText('Migration completed')).toBeNull();
		expect(screen.queryByRole('heading', { name: 'Mail' })).toBeNull();
		expect(screen.queryByText(/mail imported/i)).toBeNull();
		expect(screen.queryByText(/ics\.imported/i)).toBeNull();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
	});

	it('shows independent source and target grants and keeps unresolved checkpoints under review', async () => {
		const grants = { full_access: true, send_as: false, send_on_behalf: true };
		fetchMock.mockResolvedValueOnce(httpJson({
			...completedIcs, sources: ['ews'],
			progress: { review: {
				...reviewScope,
				delegates: [{ mailbox_id: '24', delegate_id: '9', source: grants, target: grants }],
				recurring: { total: 5, preserved: 4 },
				checkpoint: { ...checkpoint, finished: true, resumable: false, errors: 1 }
			} }
		}));
		await mountPage();
		expect(await screen.findByText(/preserved without escalation/i)).toBeVisible();
		expect(screen.getByRole('row', { name: 'FullAccess Granted Granted' })).toBeVisible();
		expect(screen.getByRole('row', { name: 'Send As None None' })).toBeVisible();
		expect(screen.getByRole('row', { name: 'Send on Behalf Granted Granted' })).toBeVisible();
		expect(screen.getByText(/some series UIDs.*4 \/ 5/i)).toBeVisible();
		expect(screen.getByText('Saved watermark').nextElementSibling).toHaveTextContent('27');
		expect(screen.getByText('Errors').nextElementSibling).toHaveTextContent('1');
		expect(screen.queryByText('Migration completed')).toBeNull();
	});

	it('disables PST resume until corrupt items are acknowledged and hides details on revoked access', async () => {
		fetchMock.mockResolvedValueOnce(httpJson(pausedPst({})));
		fetchMock.mockResolvedValueOnce(httpJson({ error: 'denied' }, 403));
		await mountPage();
		expect(await screen.findByText(manifest)).toBeVisible();
		expect(screen.getByText(/corrupt items need acknowledgment/i)).toBeVisible();
		expect(screen.getByText('Pending').nextElementSibling).toHaveTextContent('2');
		expect(screen.getByRole('button', { name: 'Resume migration' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(screen.queryByText(manifest)).toBeNull());
		expect(screen.queryByRole('button', { name: 'Resume migration' })).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('withholds resume when the fresh read reports a different manifest', async () => {
		fetchMock.mockResolvedValueOnce(httpJson(pausedPst({ corrupt_acknowledged: true })));
		fetchMock.mockResolvedValueOnce(httpJson(pausedPst({
			corrupt_acknowledged: true, source_manifest_sha256: 'b4'.repeat(32)
		})));
		await mountPage();
		expect(await screen.findByText(/ready to resume from this watermark/i)).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Resume migration' }));
		expect(await screen.findByRole('button', { name: 'Retry' })).toBeVisible();
		expect(fetchMock.mock.calls.map(([, init]) => init?.method)).toEqual(['GET', 'GET']);
		expect(screen.queryByText(manifest)).toBeNull();
	});

	it('waits for a fresh, reconciled receipt before showing completion', async () => {
		const receipt = pausedPst({ imported: 12, corrupt: 0, skipped: 0 });
		const review = { ...receipt.progress.review, checkpoint: { ...checkpoint, finished: true, resumable: false } };
		const finished = { ...receipt, status: 'completed', progress: { review } };
		fetchMock.mockResolvedValueOnce(httpJson({
			...finished, progress: { review: { ...review, checkpoint: { ...review.checkpoint, skipped: 1 } } }
		}));
		fetchMock.mockResolvedValueOnce(httpJson(finished));
		await mountPage();
		expect(await screen.findByRole('heading', { name: /review required/i })).toBeVisible();
		expect(screen.queryByText('Checkpoint verified.')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		expect(await screen.findByRole('heading', { name: 'Migration completed' })).toBeVisible();
		expect(screen.getByText('Checkpoint verified.')).toBeVisible();
	});

	it.each([
		['flat progress keys', { ...completedIcs, progress: { 'ics.imported': 8 } }],
		['hidden legacy completion', { status: 'none' }],
		['legacy completion shape', { status: 'completed', progress: { ics: { imported: 8, skipped: 2 } } }],
	])('treats a %s without projection as unavailable', async (_label: string, body: unknown) => {
		fetchMock.mockImplementation(async () => httpJson(body));
		await mountPage();
		expect(await screen.findByRole('button', { name: /retry/i })).toBeVisible();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(screen.queryByText(calendarImported)).toBeNull();
	});

	it('clears a stale receipt after the current user changes', async () => {
		let releaseFirst: (value: Response) => void = () => {};
		let firstSignal: AbortSignal | undefined;
		fetchMock.mockImplementationOnce((_input, init) => {
			firstSignal = init?.signal ?? undefined;
			return new Promise<Response>((resolve) => { releaseFirst = resolve; });
		});
		fetchMock.mockImplementation(async () => httpJson(none));
		await mountPage();
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
		expect(firstSignal?.aborted).toBe(false);
		user.set({ email: 'other@example.test', userId: 72, accountType: 'member', isAdmin: false, hasMailbox: true });
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		await waitFor(() => expect(firstSignal?.aborted).toBe(true));
		releaseFirst(httpJson(completedIcs));
		await waitFor(() => expect(screen.queryByText(calendarImported)).toBeNull());
		expect(screen.getByLabelText('IMAP server')).toBeVisible();
	});

	it('recovers from an interrupted read only through explicit retry', async () => {
		fetchMock.mockImplementationOnce(async () => {
			throw new TypeError('network down');
		});
		fetchMock.mockImplementationOnce(async () => httpJson(none));
		await mountPage();
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByText(/network down/i)).toBeNull();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(String(fetchMock.mock.calls[1][0])).toBe('/auth/me/migration?projection=latest');
	});
	it('aborts overlapping delayed reads and ignores the late response', async () => {
		let releaseFirst: (value: Response) => void = () => {};
		let firstSignal: AbortSignal | undefined;
		fetchMock.mockImplementationOnce((_input, init) => {
			firstSignal = init?.signal ?? undefined;
			return new Promise<Response>((resolve) => { releaseFirst = resolve; });
		});
		fetchMock.mockImplementation(async () => httpJson(none));
		await mountPage();
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
		expect(firstSignal?.aborted).toBe(false);
		authGeneration.update((n) => n + 1);
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		expect(firstSignal?.aborted).toBe(true);
		releaseFirst(httpJson(completedIcs));
		await waitFor(() => expect(screen.queryByRole('heading', { name: 'Calendar' })).toBeNull());
		expect(screen.getByLabelText('IMAP server')).toBeVisible();
	});

	it('clears and re-reads when auth generation advances for the same user id', async () => {
		fetchMock.mockImplementation(async () => httpJson(completedIcs));
		await mountPage();
		expect(await screen.findByRole('heading', { name: 'Calendar' })).toBeVisible();
		let releaseSecond: (value: Response) => void = () => {};
		fetchMock.mockImplementationOnce(() => new Promise<Response>((resolve) => { releaseSecond = resolve; }));
		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		expect(screen.queryByRole('heading', { name: 'Calendar' })).toBeNull();
		releaseSecond(httpJson(none));
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
	});

	it.each(['mail app', 'mailbox'])('closes setup without another read on loss of the %s', async loss => {
		await mountPage();
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		if (loss === 'mail app') {
			jmapSession.update(session => session && {
				...session, effectiveCapabilities: { apps: { mail: false }, features: {} }
			});
		} else {
			user.update(member => member && { ...member, hasMailbox: false });
		}
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('closes a member view when the JMAP session reports a guest', async () => {
		sessionResolved.set(false);
		await renderAsUser(Page, {}, { isAdmin: false, userId: 71, accountType: 'member' });
		const old = get(jmapSession);
		if (!old) throw new Error('missing synthetic member');
		jmapSession.set({ ...old, isGuest: true });
		sessionResolved.set(true);
		await screen.findByRole('alert');
		expect(fetchMock).not.toHaveBeenCalled();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
	});

	it('aborts and restarts when the current session is replaced A-B-A in one turn', async () => {
		let releaseFirst: (value: Response) => void = () => {};
		let firstSignal: AbortSignal | undefined;
		fetchMock.mockImplementationOnce((_input, init) => {
			firstSignal = init?.signal ?? undefined;
			return new Promise<Response>((resolve) => { releaseFirst = resolve; });
		});
		fetchMock.mockImplementation(async () => httpJson(none));
		await mountPage();
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
		const original = get(user);
		if (original === null) throw new Error('expected a signed-in user');
		user.set({ ...original, email: 'sample-b@example.test', userId: 72 });
		user.set(original);
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
		expect(firstSignal?.aborted).toBe(true);
		releaseFirst(httpJson(completedIcs));
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		await waitFor(() => expect(screen.queryByRole('heading', { name: 'Calendar' })).toBeNull());
	});

	it('does not fetch until a signed-in member session is resolved', async () => {
		sessionResolved.set(false);
		await renderAsUser(Page, {}, { isAdmin: false, userId: 71, accountType: 'member' });
		await Promise.resolve();
		await Promise.resolve();
		expect(fetchMock).not.toHaveBeenCalled();
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
		sessionResolved.set(true);
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('clears the prior receipt and denies when the latest read is forbidden', async () => {
		fetchMock.mockImplementationOnce(async () => httpJson(completedIcs));
		fetchMock.mockImplementationOnce(async () => httpJson({ error: 'raw denied' }, 403));
		await mountPage();
		expect(await screen.findByRole('heading', { name: 'Calendar' })).toBeVisible();
		authGeneration.update((n) => n + 1);
		await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('heading', { name: 'Calendar' })).toBeNull());
		expect(screen.queryByLabelText('IMAP server')).toBeNull();
		expect(screen.queryByText(/raw denied/i)).toBeNull();
	});
});

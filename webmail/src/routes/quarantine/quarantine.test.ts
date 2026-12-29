import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { waitFor, fireEvent, cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { Toast, toasts, clearToasts } from '$lib/components/ui';
import { goto } from '$app/navigation';
import { tick } from 'svelte';
import { SvelteDate } from 'svelte/reactivity';
import { authenticated, user } from '$lib/stores/auth';
import { setLocale, switchLocale } from '$lib/i18n';

import QuarantinePage from './+page.svelte';

const ITEM = {
	id: 7, messageId: 1007,
	quarantinedAt: '2026-06-10T10:00:00Z',
	fromAddr: 'spammer@evil.test',
	subject: 'You won',
	reason: 'spam',
	virusName: ''
};

const SESSION = {
	username: 'alice@test.local',
	accounts: { '41': { name: 'alice@test.local', isPersonal: true, accountCapabilities: {} } },
	primaryAccounts: { 'urn:ietf:params:jmap:mail': '41' },
	capabilities: {}, effectiveCapabilities: { apps: { mail: true }, features: {} }
};

function mockQuarantineFetch(previewHtml = '<p>hi</p><script>alert(1)</script>') {
	return vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input.toString();
		if (url === '/.well-known/jmap') return Response.json(SESSION);
		if (url.includes('/preview')) {
			return {
				ok: true,
				status: 200,
				json: async () => ({ ...ITEM, html: previewHtml }),
				text: async () => ''
			} as Response;
		}
		if (url.includes('/release') || url.includes('/reject')) {
			return Response.json({ status: url.endsWith('/release') ? 'released' : 'rejected' });
		}
		// list
		return {
			ok: true,
			status: 200,
			json: async () => ({ items: [ITEM] }),
			text: async () => ''
		} as Response;
	});
}

describe('Quarantine page', () => {
	beforeEach(() => {
		resetStores();
		clearToasts();
	});

	it('renders quarantined rows from the list endpoint', async () => {
		vi.stubGlobal('fetch', mockQuarantineFetch());
		const { findByText } = await renderAsUser(QuarantinePage);
		expect(await findByText('spammer@evil.test')).toBeTruthy();
		expect(await findByText('You won')).toBeTruthy();
	});

	it('sanitizes preview HTML before iframe injection (strips <script>)', async () => {
		vi.stubGlobal('fetch', mockQuarantineFetch('<p>safe</p><script>alert(1)</script>'));
		const { findByRole, findByTitle } = await renderAsUser(QuarantinePage);
		const previewBtn = await findByRole('button', { name: 'Preview' });
		await fireEvent.click(previewBtn);
		const frame = (await findByTitle('Message preview')) as HTMLIFrameElement;
		const srcdoc = frame.getAttribute('srcdoc') ?? '';
		expect(srcdoc).toContain('safe');
		expect(srcdoc).not.toContain('<script>');
		// sandbox must stay locked down
		expect(frame.getAttribute('sandbox')).toBe('');
	});

	it('release shows an Undo toast and does not use native confirm()', async () => {
		const confirmSpy = vi.fn(() => true);
		vi.stubGlobal('confirm', confirmSpy);
		const fetchSpy = mockQuarantineFetch();
		vi.stubGlobal('fetch', fetchSpy);

		const { findByRole } = await renderAsUser(QuarantinePage);
		const releaseBtn = await findByRole('button', { name: 'Release' });
		await fireEvent.click(releaseBtn);

		expect(confirmSpy).not.toHaveBeenCalled();
		await waitFor(() => {
			expect(toasts.some((t) => !!t.actionLabel)).toBe(true);
		});
	});

	it('Undo on release cancels the pending release POST (act-then-undo)', async () => {
		vi.useFakeTimers();
		try {
			const fetchSpy = mockQuarantineFetch();
			vi.stubGlobal('fetch', fetchSpy);

			const { findByRole } = await renderAsUser(QuarantinePage);
			const releaseBtn = await findByRole('button', { name: 'Release' });
			await fireEvent.click(releaseBtn);

			// Undo before the window elapses.
			const undo = toasts.find((t) => !!t.onAction);
			expect(undo).toBeTruthy();
			await undo?.onAction?.();

			await vi.advanceTimersByTimeAsync(7000);
			expect(fetchSpy.mock.calls.some((c) => String(c[0]).includes('/release'))).toBe(false);
		} finally {
			vi.useRealTimers();
		}
	});

	it('disables the Preview button while the preview fetch is in flight', async () => {
		let resolvePreview!: (v: Response) => void;
		const previewPromise = new Promise<Response>((r) => {
			resolvePreview = r;
		});
		const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
			const url = typeof input === 'string' ? input : input.toString();
			if (url === '/.well-known/jmap') return Response.json(SESSION);
			if (url.includes('/preview')) return previewPromise;
			return {
				ok: true,
				status: 200,
				json: async () => ({ items: [ITEM] }),
				text: async () => ''
			} as Response;
		});
		vi.stubGlobal('fetch', fetchSpy);

		const { findByRole } = await renderAsUser(QuarantinePage);
		const previewBtn = (await findByRole('button', { name: 'Preview' })) as HTMLButtonElement;
		await fireEvent.click(previewBtn);

		await waitFor(() => expect(previewBtn.disabled).toBe(true));

		resolvePreview({
			ok: true,
			status: 200,
			json: async () => ({ ...ITEM, html: '<p>x</p>' }),
			text: async () => ''
		} as Response);

		await waitFor(() => expect(previewBtn.disabled).toBe(false));
	});

	it('Reject opens an irreversible confirm Dialog; confirming posts the reject', async () => {
		const confirmSpy = vi.fn(() => true);
		vi.stubGlobal('confirm', confirmSpy);
		const fetchSpy = mockQuarantineFetch();
		vi.stubGlobal('fetch', fetchSpy);

		const { findByRole, getByRole } = await renderAsUser(QuarantinePage);
		const rejectBtn = await findByRole('button', { name: 'Reject' });
		await fireEvent.click(rejectBtn);

		// A Dialog appears; native confirm is not used and no reject is posted yet.
		const dialog = getByRole('dialog');
		expect(dialog).toBeTruthy();
		expect(confirmSpy).not.toHaveBeenCalled();
		expect(fetchSpy.mock.calls.some((c) => String(c[0]).includes('/reject'))).toBe(false);

		// Confirm inside the dialog.
		await fireEvent.click(getByRole('button', { name: 'Reject message' }));
		await waitFor(() => {
			expect(fetchSpy.mock.calls.some((c) => String(c[0]).includes('/reject'))).toBe(true);
		});
	});
});

// ── WP5 completion: the page bootstraps through authedBootstrap — the
// protected list load runs only after a PROVEN session probe. ──

describe('Quarantine page — authenticated bootstrap (WP5)', () => {
	beforeEach(() => {
		resetStores();
		clearToasts();
	});
	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
	});

	function trapLoginRedirect(): { redirects: string[]; restore: () => void } {
		const redirects: string[] = [];
		const original = window.location;
		Object.defineProperty(window, 'location', {
			value: {
				host: 'localhost:5173',
				get href() {
					return 'http://localhost:5173/';
				},
				set href(v: string) {
					redirects.push(v);
				},
			},
			configurable: true,
		});
		return {
			redirects,
			restore: () => Object.defineProperty(window, 'location', { value: original, configurable: true }),
		};
	}

	it('an UNPROVEN session (401 probe) never fires the protected list load — unknown state, no redirects', async () => {
		const trap = trapLoginRedirect();
		try {
			const fetchSpy = vi.fn(async (_input: RequestInfo | URL) => ({ ok: false, status: 401, json: async () => ({}), text: async () => '' }) as Response);
			vi.stubGlobal('fetch', fetchSpy);
			const { findByRole, queryByText } = await renderAsUser(QuarantinePage);
			// The bootstrap probe 401s (loginRedirect:null inside loadSessionStore,
			// so the probe itself never redirects); the stale session the harness
			// installed is NOT proof, so the list endpoint is never touched and the
			// page must not imply a verified empty quarantine.
			expect(await findByRole('alert')).toHaveTextContent(/verify/i);
			expect(queryByText(/quarantine is empty/i)).toBeNull();
			expect(fetchSpy).toHaveBeenCalledTimes(1);
			expect(String(fetchSpy.mock.calls[0][0])).toContain('/.well-known/jmap');
			// No seam redirect fired (no protected call was made) and the page
			// never hand-rolls a goto.
			expect(trap.redirects).toEqual([]);
			expect(vi.mocked(goto)).not.toHaveBeenCalled();
		} finally {
			trap.restore();
		}
	});

	it('a PROVEN probe runs the protected list load through the settings-resource seam', async () => {
		const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('/.well-known/jmap')) {
				return Response.json(SESSION);
			}
			return { ok: true, status: 200, json: async () => ({ items: [ITEM] }), text: async () => '' } as Response;
		});
		vi.stubGlobal('fetch', fetchSpy);
		const { findByText } = await renderAsUser(QuarantinePage);
		expect(await findByText('spammer@evil.test')).toBeTruthy();
		// The probe ran before the loader.
		expect(String(fetchSpy.mock.calls[0][0])).toContain('/.well-known/jmap');
		expect(fetchSpy.mock.calls.some(([u]) => String(u).includes('/api/quarantine?'))).toBe(true);
	});
});

const OTHER = { ...ITEM, id: 9, messageId: 1009, subject: 'Invoice notice' };
function paused() {
	let finish!: (value: Response) => void;
	const reply = new Promise<Response>((resolve) => { finish = resolve; });
	return { reply, finish };
}

function server(items = [ITEM]) {
	const api = {
		verify: vi.fn<() => Promise<Response>>().mockImplementation(async () => Response.json(SESSION)),
		list: vi.fn<(offset: number, limit: number) => Promise<Response>>().mockImplementation(async (offset, limit) =>
			Response.json({ items: items.slice(offset, offset + limit) })),
		preview: vi.fn<(path: string) => Promise<Response>>().mockImplementation(async () => new Response(null, { status: 404 })),
		write: vi.fn<(path: string) => Promise<Response>>().mockImplementation(async (path) =>
			Response.json({ status: path.endsWith('/release') ? 'released' : 'rejected' }))
	};
	const send = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = new URL(String(input), 'https://local.test');
		if (init?.method === 'POST') return api.write(url.pathname);
		if (url.pathname === '/.well-known/jmap') return api.verify();
		if (url.pathname.endsWith('/preview')) return api.preview(url.pathname);
		if (url.pathname === '/api/quarantine') {
			return api.list(Number(url.searchParams.get('offset')), Number(url.searchParams.get('limit')));
		}
		throw new Error('Unexpected request');
	});
	vi.stubGlobal('fetch', send);
	return api;
}

const row = (subject: RegExp) => screen.getByRole('row', { name: subject });
const action = (scope: HTMLElement, name: string | RegExp) => within(scope).getByRole('button', { name });
const receipt = () => screen.getByRole('status', { name: 'Quarantine actions' });

describe('Member quarantine decisions', () => {
	beforeEach(() => {
		resetStores();
		clearToasts();
	});

	afterEach(() => {
		cleanup();
		clearToasts();
		vi.useRealTimers();
		vi.unstubAllGlobals();
		setLocale('en');
	});

	it('reformats the same quarantine time in the member list and open details on a language change', async () => {
		const api = server([ITEM]);
		await renderAsUser(QuarantinePage);
		const item = await screen.findByRole('row', { name: /You won/ });
		await fireEvent.click(action(item, 'Preview'));
		// The member route still shows verified metadata when content is unavailable.
		await screen.findByText(/preview is unavailable/i);
		const details = screen.getByRole('dialog');
		let previous = '';
		for (const [language, tag] of [['en', 'en-US'], ['zh', 'zh-CN'], ['de', 'de-DE']] as const) {
			await switchLocale(language);
			await tick();
			const expected = new SvelteDate(ITEM.quarantinedAt).toLocaleString(tag, {
				dateStyle: 'medium', timeStyle: 'short', hour12: false
			}).replace(/\s+/g, ' ');
			for (const target of [item, details]) {
				expect(target).toBeInTheDocument();
				expect(target).toHaveTextContent(ITEM.subject);
				expect(target).toHaveTextContent(expected);
				if (previous) expect(target).not.toHaveTextContent(previous);
			}
			previous = expected;
		}
		expect(api.list).toHaveBeenCalledTimes(1);
		expect(api.preview).toHaveBeenCalledTimes(1);
		expect(api.write).not.toHaveBeenCalled();
	});

	it('retries a failed identity probe before any protected read', async () => {
		const api = server();
		api.verify.mockResolvedValueOnce(new Response(null, { status: 503 }));
		await renderAsUser(QuarantinePage);
		const error = await screen.findByRole('alert');
		expect(api.list).not.toHaveBeenCalled();
		await fireEvent.click(action(error, /retry/i));
		await screen.findByText('You won');
		expect(api.verify).toHaveBeenCalledTimes(2);
		expect(api.list).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ outcome: 'unavailable', failure: () => new Response(null, { status: 503 }) },
		{ outcome: 'missing data', failure: () => Response.json({}) },
		{ outcome: 'duplicate row', failure: () => Response.json({ items: [ITEM, ITEM] }) }
	])('only reports an empty list after a successful retry from $outcome', async ({ failure }) => {
		const api = server([]);
		const waiting = paused();
		api.list.mockReturnValueOnce(waiting.reply);
		await renderAsUser(QuarantinePage);
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(1));
		expect(screen.queryByText(/quarantine is empty/i)).toBeNull();
		waiting.finish(failure());
		const error = await screen.findByRole('alert');
		expect(screen.queryByText(/quarantine is empty/i)).toBeNull();
		await fireEvent.click(action(error, /retry/i));
		expect(await screen.findByText(/quarantine is empty/i)).toBeVisible();
	});

	it('shows the next 50-message window and returns without repeating the first batch', async () => {
		const api = server(Array.from({ length: 51 }, (_, i) => ({ ...ITEM, id: 102 - i, subject: 'Quarantined ' + (i + 1) })));
		await renderAsUser(QuarantinePage);
		await screen.findByText('Quarantined 1');
		expect(screen.getByText('1–50')).toBeVisible();
		await fireEvent.click(action(document.body, 'Next page'));
		await screen.findByText('Quarantined 51');
		expect(api.list).toHaveBeenLastCalledWith(50, 50);
		expect(screen.queryByText('Quarantined 1')).toBeNull();
		expect(screen.getByText('51–51')).toBeVisible();
		expect(action(document.body, 'Next page')).toBeDisabled();
		await fireEvent.click(action(document.body, 'Previous page'));
		await screen.findByText('Quarantined 1');
		expect(api.list).toHaveBeenLastCalledWith(0, 50);
	});

	it('does not turn the empty page after a full batch into a clean mailbox', async () => {
		server(Array.from({ length: 50 }, (_, i) => ({ ...ITEM, id: 100 - i, subject: 'Notice ' + (i + 1) })));
		await renderAsUser(QuarantinePage);
		await screen.findByText('Notice 1');
		await fireEvent.click(action(document.body, 'Next page'));
		await screen.findByText(/No more messages/i);
		expect(screen.queryByText(/quarantine is empty/i)).toBeNull();
		await fireEvent.click(action(document.body, 'Previous page'));
		expect(await screen.findByText('Notice 1')).toBeVisible();
	});

	it('keeps message context on an unsupported preview and never borrows an administrator route', async () => {
		const api = server();
		await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		await fireEvent.click(action(row(/You won/), 'Preview'));
		expect(await screen.findByText(/preview is unavailable/i)).toBeVisible();
		expect(document.body.textContent).toContain(ITEM.subject);
		expect(document.body.textContent).toContain(ITEM.fromAddr);
		expect(api.preview.mock.calls).toEqual([['/api/quarantine/7/preview']]);
		expect(api.write).not.toHaveBeenCalled();
	});

	it('retries only the same member preview after a temporary error and keeps the sandbox locked', async () => {
		const api = server([ITEM, OTHER]);
		api.preview.mockResolvedValueOnce(new Response(null, { status: 503 }))
			.mockResolvedValueOnce(Response.json({ ...OTHER, html: '<p>original</p>' }));
		await renderAsUser(QuarantinePage);
		await screen.findByText('Invoice notice');
		await fireEvent.click(action(row(/Invoice notice/), 'Preview'));
		const error = await screen.findByRole('alert');
		await fireEvent.click(action(error, /retry/i));
		const frame = await screen.findByTitle('Message preview');
		expect(frame).toHaveAttribute('sandbox', '');
		expect(frame.getAttribute('srcdoc')).toContain("default-src 'none'");
		expect(frame.getAttribute('srcdoc')).toContain('original');
		expect(api.preview.mock.calls).toEqual([['/api/quarantine/9/preview'], ['/api/quarantine/9/preview']]);
	});

	it('keeps every pending release reversible and drops stale Undo at actual dispatch even on hover and focus', async () => {
		const api = server([ITEM, OTHER]);
		const waiting = paused();
		api.write.mockReturnValueOnce(waiting.reply);
		render(Toast);
		await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		vi.useFakeTimers();
		const first = action(row(/You won/), 'Release');
		await fireEvent.click(first);
		await fireEvent.click(first);
		await vi.advanceTimersByTimeAsync(1000);
		await fireEvent.click(action(row(/Invoice notice/), 'Release'));
		expect(document.body.textContent).not.toMatch(/Message released|released to your inbox/i);
		await fireEvent.click(action(row(/You won/), /undo/i));
		expect(action(row(/You won/), 'Release')).toBeEnabled();
		const undo = screen.getByRole('button', { name: 'Undo' });
		const stale = toasts.find((toast) => toast.onAction)?.onAction;
		expect(stale).toBeTypeOf('function');
		await fireEvent.mouseEnter(undo.closest('[role="status"]')!);
		undo.focus();
		await vi.advanceTimersByTimeAsync(5999);
		expect(api.write).not.toHaveBeenCalled();
		expect(action(row(/Invoice notice/), /undo/i)).toBeEnabled();
		await vi.advanceTimersByTimeAsync(1);
		expect(api.write.mock.calls).toEqual([['/api/quarantine/9/release']]);
		expect(screen.queryAllByRole('button', { name: /undo/i })).toHaveLength(0);
		expect(receipt()).toHaveTextContent(/Submitting.*Invoice notice/);
		await stale?.();
		expect(action(row(/Invoice notice/), 'Reject')).toBeDisabled();
		api.list.mockResolvedValueOnce(new Response(null, { status: 500 }));
		waiting.finish(Response.json({ status: 'released' }));
		await vi.advanceTimersByTimeAsync(0);
		expect(receipt()).toHaveTextContent(/Released.*Invoice notice/);
		expect(screen.getByRole('alert')).toBeVisible();
		expect(api.write).toHaveBeenCalledTimes(1);
	});

	it('does not supersede an earlier POST when another row reaches its own deadline', async () => {
		const api = server([ITEM, OTHER]);
		const first = paused();
		const second = paused();
		api.write.mockReturnValueOnce(first.reply).mockReturnValueOnce(second.reply);
		await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		vi.useFakeTimers();
		await fireEvent.click(action(row(/You won/), 'Release'));
		await vi.advanceTimersByTimeAsync(200);
		await fireEvent.click(action(row(/Invoice notice/), 'Release'));
		await vi.advanceTimersByTimeAsync(6000);
		expect(api.write.mock.calls).toEqual([['/api/quarantine/7/release'], ['/api/quarantine/9/release']]);
		second.finish(Response.json({ status: 'released' }));
		await vi.advanceTimersByTimeAsync(0);
		first.finish(new Response(null, { status: 403 }));
		await vi.advanceTimersByTimeAsync(0);
		expect(receipt()).toHaveTextContent(/Released.*Invoice notice/);
		expect(receipt()).toHaveTextContent(/Release refused.*You won/);
		expect(action(row(/You won/), 'Release')).toBeEnabled();
	});

	it('keeps pending releases blocked while retrying a failed list refresh', async () => {
		const api = server([ITEM, OTHER]);
		await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		const retry = paused();
		api.list.mockResolvedValueOnce(new Response(null, { status: 503 })).mockReturnValueOnce(retry.reply);
		vi.useFakeTimers();
		await fireEvent.click(action(row(/You won/), 'Release'));
		await vi.advanceTimersByTimeAsync(1000);
		await fireEvent.click(action(row(/Invoice notice/), 'Release'));
		await vi.advanceTimersByTimeAsync(5000);
		await fireEvent.click(action(screen.getByRole('alert'), /retry/i));
		await vi.advanceTimersByTimeAsync(0);
		expect(api.list).toHaveBeenCalledTimes(3);
		await vi.advanceTimersByTimeAsync(1000);
		expect(api.write.mock.calls).toEqual([['/api/quarantine/7/release']]);
		retry.finish(Response.json({ items: [OTHER] }));
		await vi.advanceTimersByTimeAsync(0);
		expect(action(row(/Invoice notice/), 'Release')).toBeEnabled();
		expect(api.write).toHaveBeenCalledTimes(1);
	});

	it('blocks an open rejection while a release refresh removes its target', async () => {
		const api = server([ITEM, OTHER]);
		await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		const refresh = paused();
		api.list.mockReturnValueOnce(refresh.reply);
		vi.useFakeTimers();
		await fireEvent.click(action(row(/You won/), 'Release'));
		await fireEvent.click(action(row(/Invoice notice/), 'Reject'));
		const confirm = action(screen.getByRole('dialog'), 'Reject message');
		expect(confirm).toBeEnabled();
		await vi.advanceTimersByTimeAsync(6000);
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		refresh.finish(Response.json({ items: [] }));
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(api.write.mock.calls).toEqual([['/api/quarantine/7/release']]);
	});

	it.each([
		{ kind: 'opposite status', response: () => Response.json({ status: 'rejected' }) },
		{ kind: 'empty 204', response: () => new Response(null, { status: 204 }) },
		{ kind: 'unknown commit', response: () => new Response(null, { status: 503 }) },
		{ kind: 'timeout', response: () => { throw new DOMException('Timeout', 'AbortError'); } }
	])('offers a read-only recheck instead of claiming delivery for $kind', async ({ response }) => {
		const api = server();
		api.write.mockImplementationOnce(async () => response());
		await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		vi.useFakeTimers();
		await fireEvent.click(action(row(/You won/), 'Release'));
		await vi.advanceTimersByTimeAsync(6000);
		expect(receipt()).toHaveTextContent(/Unconfirmed.*You won/);
		expect(document.body.textContent).not.toMatch(/released to your inbox/i);
		expect(action(row(/You won/), 'Release')).toBeDisabled();
		await fireEvent.click(action(receipt(), /check again/i));
		await vi.advanceTimersByTimeAsync(0);
		expect(api.list).toHaveBeenCalledTimes(2);
		expect(api.write).toHaveBeenCalledTimes(1);
	});

	it('rechecks the original window and keeps an uncertain decision until the message is found', async () => {
		const firstPage = Array.from({ length: 50 }, (_, i) => ({ ...ITEM, id: 100 - i, subject: 'Notice ' + (i + 1) }));
		const api = server([...firstPage, OTHER]);
		api.write.mockResolvedValueOnce(new Response(null, { status: 503 }));
		await renderAsUser(QuarantinePage);
		await screen.findByText('Notice 1');
		await fireEvent.click(action(document.body, 'Next page'));
		await screen.findByText('Invoice notice');
		await fireEvent.click(action(row(/Invoice notice/), 'Reject'));
		const dialog = screen.getByRole('dialog');
		await fireEvent.click(action(dialog, 'Reject message'));
		await within(dialog).findByRole('alert');
		await fireEvent.click(action(dialog, 'Cancel'));
		await fireEvent.click(action(document.body, 'Previous page'));
		await screen.findByText('Notice 1');

		api.list.mockResolvedValueOnce(Response.json({ items: [] }));
		await fireEvent.click(action(receipt(), /check again/i));
		await screen.findByText(/No more messages/i);
		expect(api.list).toHaveBeenLastCalledWith(50, 50);
		expect(receipt()).toHaveTextContent(/Unconfirmed.*Invoice notice/);
		await fireEvent.click(action(receipt(), /check again/i));
		const target = await screen.findByRole('row', { name: /Invoice notice/ });
		expect(action(target, 'Reject')).toBeEnabled();
		expect(screen.queryByRole('status', { name: 'Quarantine actions' })).toBeNull();
		expect(api.write.mock.calls).toEqual([['/api/quarantine/9/reject']]);
	});

	it('does not clear an uncertain rejection for a different message under the same quarantine ID', async () => {
		const api = server();
		api.write.mockResolvedValueOnce(new Response(null, { status: 503 }));
		await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		await fireEvent.click(action(row(/You won/), 'Reject'));
		const dialog = screen.getByRole('dialog');
		await fireEvent.click(action(dialog, 'Reject message'));
		await within(dialog).findByRole('alert');
		api.list.mockResolvedValueOnce(Response.json({ items: [{ ...ITEM, messageId: OTHER.messageId, subject: OTHER.subject }] }));
		await fireEvent.click(action(dialog, /check again/i));
		const replacement = await screen.findByRole('row', { name: /Invoice notice/ });
		expect(receipt()).toHaveTextContent(/Unconfirmed.*You won/);
		expect(action(replacement, 'Release')).toBeDisabled();
		expect(action(replacement, 'Reject')).toBeDisabled();
		expect(api.write.mock.calls).toEqual([['/api/quarantine/7/reject']]);
	});

	it.each(['logout', 'unmount'])('retires timers and action handles on %s', async (exit) => {
		const api = server();
		const view = await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		vi.useFakeTimers();
		await fireEvent.click(action(row(/You won/), 'Release'));
		if (exit === 'unmount') view.unmount();
		else {
			authenticated.set(false);
			user.set(null);
		}
		await vi.advanceTimersByTimeAsync(7000);
		expect(api.write).not.toHaveBeenCalled();
		expect(toasts.some((item) => item.onAction)).toBe(false);
	});

	it('cancels reject and keeps a refused decision in the open dialog for the same row', async () => {
		const api = server([ITEM, OTHER]);
		const waiting = paused();
		api.write.mockReturnValueOnce(waiting.reply);
		await renderAsUser(QuarantinePage);
		await screen.findByText('Invoice notice');
		await fireEvent.click(action(row(/Invoice notice/), 'Reject'));
		let dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent('Invoice notice');
		await fireEvent.click(action(dialog, 'Cancel'));
		expect(api.write).not.toHaveBeenCalled();
		await fireEvent.click(action(row(/Invoice notice/), 'Reject'));
		dialog = screen.getByRole('dialog');
		const confirm = action(dialog, 'Reject message');
		await fireEvent.click(confirm);
		await fireEvent.click(confirm);
		expect(confirm).toBeDisabled();
		waiting.finish(new Response(null, { status: 403 }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/refused/i);
		expect(dialog).toHaveTextContent('Invoice notice');
		expect(api.write).toHaveBeenCalledTimes(1);
		await fireEvent.click(action(dialog, 'Reject message'));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(receipt()).toHaveTextContent(/Rejected.*Invoice notice/);
		expect(api.write.mock.calls).toEqual([['/api/quarantine/9/reject'], ['/api/quarantine/9/reject']]);
	});

	it('localizes reversible intent without modifying the subject or restarting its deadline', async () => {
		const api = server();
		await renderAsUser(QuarantinePage);
		await screen.findByText('You won');
		vi.useFakeTimers();
		await fireEvent.click(action(row(/You won/), 'Release'));
		await vi.advanceTimersByTimeAsync(3500);
		await switchLocale('zh');
		await tick();
		expect(action(row(/You won/), /撤销/)).toBeEnabled();
		await vi.advanceTimersByTimeAsync(2500);
		expect(api.write.mock.calls).toEqual([['/api/quarantine/7/release']]);
		expect(document.body.textContent).toContain('You won');
		expect(document.body.textContent).toContain('已放行');
	});
});

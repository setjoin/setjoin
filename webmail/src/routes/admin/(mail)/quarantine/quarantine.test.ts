import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';

import { tick } from 'svelte';
import { setLocale, switchLocale } from '$lib/i18n';
import { jmapSession } from '$lib/stores/session';
import { user } from '$lib/stores/auth';
import QuarantinePage from './+page.svelte';

const ITEM = {
	id: 42, messageId: 888, mailboxId: 103,
	quarantinedAt: '2026-06-10T10:00:00Z',
	fromAddr: 'spammer@evil.test',
	subject: 'You won',
	recipient: 'victim@corp.test',
	reason: 'spam',
	virusName: ''
};

// Stub the global fetch that adminFetch wraps. The Go preview handler is
// deleted/never runs here — the page receives RAW bytes and must sanitize
// them client-side before injecting into the srcdoc.
function mockAdminFetch(previewHtml = '<p>safe</p><script>alert(1)</script>') {
	return vi.fn(async (input: RequestInfo | URL) => {
		const url = typeof input === 'string' ? input : input.toString();
		if (url.includes('/quarantine/') && url.includes('/preview')) {
			return {
				ok: true,
				status: 200,
				json: async () => ({ subject: ITEM.subject, fromAddr: ITEM.fromAddr, quarantinedAt: ITEM.quarantinedAt, html: previewHtml }),
				text: async () => ''
			} as Response;
		}
		if (url.includes('/quarantine/stats')) {
			return {
				ok: true,
				status: 200,
				json: async () => ({ active: 1, released: 0, rejected: 0 }),
				text: async () => ''
			} as Response;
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

const FULL = ['mail.security', 'security.write', 'mail.export'];
function grant(permissions: string[]) {
	jmapSession.update((current) => current && ({
		...current,
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } } }
	}));
}

async function renderAdmin(permissions = FULL) {
	const view = await renderAsUser(QuarantinePage, {}, { isAdmin: true, userId: 77 });
	grant(permissions);
	await tick();
	return view;
}

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

describe('Admin quarantine page', () => {
	beforeEach(() => {
		resetStores();
	});

	it('renders quarantined rows from the list endpoint', async () => {
		vi.stubGlobal('fetch', mockAdminFetch());
		const { findByText } = await renderAdmin();
		expect(await findByText('spammer@evil.test')).toBeTruthy();
		expect(await findByText('You won')).toBeTruthy();
	});

	it('client-sanitizes preview HTML before iframe injection (strips <script>) and locks the sandbox + CSP', async () => {
		vi.stubGlobal('fetch', mockAdminFetch('<p>safe</p><script>alert(1)</script>'));
		const { findByRole, findByTitle } = await renderAdmin();

		const previewBtn = await findByRole('button', { name: 'Preview' });
		await fireEvent.click(previewBtn);

		const frame = (await findByTitle('Message preview')) as HTMLIFrameElement;
		const srcdoc = frame.getAttribute('srcdoc') ?? '';

		// Markup layer: the client sanitize ran (fetch stubbed, Go handler gone).
		expect(srcdoc).toContain('safe');
		expect(srcdoc).not.toContain('<script>');

		// Script layer: sandbox stays exactly empty, never gains allow-*.
		expect(frame.getAttribute('sandbox')).toBe('');
		expect(frame.getAttribute('sandbox')).not.toContain('allow-scripts');
		expect(frame.getAttribute('sandbox')).not.toContain('allow-same-origin');

		// Resource layer: the beacon-killing CSP meta is prepended.
		expect(srcdoc).toContain('http-equiv="Content-Security-Policy"');
		expect(srcdoc).toContain("default-src 'none'");
		expect(srcdoc).toContain("base-uri 'none'");
		expect(srcdoc).toContain("form-action 'none'");
	});

	it('view-source shows the RAW bytes as escaped text, never as live HTML', async () => {
		vi.stubGlobal('fetch', mockAdminFetch('<p>safe</p><script>alert(1)</script>'));
		const { findByRole, findByTitle, container } = await renderAdmin();

		const previewBtn = await findByRole('button', { name: 'Preview' });
		await fireEvent.click(previewBtn);
		// iframe is the default rendered view.
		await findByTitle('Message preview');

		// Toggle to source view.
		const sourceBtn = await findByRole('button', { name: 'View source' });
		await fireEvent.click(sourceBtn);

		const pre = container.querySelector('.sj-preview-source') as HTMLPreElement;
		expect(pre).not.toBeNull();
		// Raw bytes are present as TEXT (escaped) — textContent carries the raw
		// markup, but no live <script> element exists in the DOM.
		expect(pre.textContent).toContain('<script>alert(1)</script>');
		expect(pre.querySelector('script')).toBeNull();
		// The sanitized iframe is hidden while the source view is shown.
		expect(container.querySelector('iframe[title="Message preview"]')).toBeNull();
	});
});

const SECOND = { ...ITEM, id: 43, messageId: 889, subject: 'Travel claim', recipient: 'second@test.local' };
const stats = { active: 2, released: 3, rejected: 1 };
const preview = (item = ITEM) => Response.json({
	subject: item.subject, fromAddr: item.fromAddr, quarantinedAt: item.quarantinedAt, html: '<p>Original</p>'
});
const action = (scope: HTMLElement, name: string | RegExp) => within(scope).getByRole('button', { name });
const row = (name: RegExp) => screen.getByRole('row', { name });
const receipt = () => screen.getByRole('status', { name: 'Quarantine actions' });
function deferred() {
	let finish!: (value: Response) => void;
	const response = new Promise<Response>((resolve) => { finish = resolve; });
	return { response, finish };
}

function service(items = [ITEM, SECOND]) {
	const api = {
		rows: vi.fn<(term: string, status: string, offset: number, limit: number) => Promise<Response>>()
			.mockImplementation(async (_term, _status, offset, limit) => Response.json({ items: items.slice(offset, offset + limit) })),
		stats: vi.fn<() => Promise<Response>>().mockImplementation(async () => Response.json(stats)),
		preview: vi.fn<(path: string) => Promise<Response>>().mockImplementation(async (path) =>
			preview(path.endsWith('/43/preview') ? SECOND : ITEM)),
		write: vi.fn<(path: string) => Promise<Response>>().mockImplementation(async (path) =>
			Response.json({ status: path.endsWith('/release') ? 'released' : 'rejected' }))
	};
	vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = new URL(String(input), 'https://local.test');
		const query = url.searchParams;
		if (init?.method === 'POST') return api.write(url.pathname);
		if (url.pathname === '/api/admin/quarantine/stats') return api.stats();
		if (url.pathname.endsWith('/preview')) return api.preview(url.pathname);
		if (url.pathname === '/api/admin/quarantine') return api.rows(
			query.get('q') ?? '', query.get('status') ?? '', Number(query.get('offset')), Number(query.get('limit'))
		);
		throw new Error('Unexpected request');
	}));
	return api;
}

describe('Admin quarantine scope and receipts', () => {
	beforeEach(() => resetStores());

	afterEach(() => setLocale('en'));

	it('reformats the same time in the admin row and open preview without refetching the message', async () => {
		const api = service([ITEM]);
		await renderAdmin();
		const item = await screen.findByRole('row', { name: /You won/ });
		await fireEvent.click(action(item, 'Preview'));
		await screen.findByTitle('Message preview');
		const details = screen.getByRole('dialog');
		let previous = '';
		for (const [language, tag] of [['en', 'en-US'], ['de', 'de-DE'], ['zh', 'zh-CN']] as const) {
			await switchLocale(language);
			await tick();
			const expected = new Date(ITEM.quarantinedAt).toLocaleString(tag, {
				dateStyle: 'medium', timeStyle: 'short', hour12: false
			}).replace(/\s+/g, ' ');
			for (const target of [item, details]) {
				expect(target).toBeInTheDocument();
				expect(target).toHaveTextContent(ITEM.recipient);
				expect(target).toHaveTextContent(expected);
				if (previous) expect(target).not.toHaveTextContent(previous);
			}
			previous = expected;
		}
		expect(api.rows).toHaveBeenCalledTimes(1);
		expect(api.preview).toHaveBeenCalledTimes(1);
		expect(api.write).not.toHaveBeenCalled();
	});

	it('keeps only the latest term and status after an earlier response body finishes last', async () => {
		const api = service();
		await renderAdmin();
		await screen.findByText('You won');
		const search = screen.getByRole('searchbox', { name: /search/i });
		const status = screen.getByRole('combobox', { name: 'Quarantine status' });
		expect(status).toHaveValue('active');
		const old = deferred();
		const startBody = vi.fn(async () => (await old.response).json());
		api.rows.mockImplementation(async (term, state) => {
			if (term === 'first' && state === 'released') {
				return { ok: true, status: 200, json: startBody } as unknown as Response;
			}
			return Response.json({ items: term === 'last' && state === 'rejected'
				? [{ ...SECOND, rejectedAt: '2026-06-11T12:00:00Z' }] : [] });
		});
		await fireEvent.input(search, { target: { value: 'first' } });
		await fireEvent.change(status, { target: { value: 'released' } });
		expect(screen.getByRole('combobox', { name: 'Quarantine status' })).toHaveValue('released');
		await waitFor(() => expect(startBody).toHaveBeenCalledTimes(1));
		await fireEvent.input(search, { target: { value: 'last' } });
		await fireEvent.change(status, { target: { value: 'rejected' } });
		await screen.findByText('Travel claim');
		old.finish(Response.json({ items: [{ ...ITEM, releasedAt: '2026-06-11T12:00:00Z' }] }));
		await new Promise<void>((resolve) => setTimeout(resolve, 0));
		expect(screen.queryByText('You won')).toBeNull();
		expect(screen.getByText('Travel claim')).toBeVisible();
		const applied = screen.getByRole('group', { name: 'Applied filters' });
		expect(applied).toHaveTextContent('last');
		expect(applied).toHaveTextContent(/Rejected/);
		expect(action(row(/Travel claim/), 'Release')).toBeDisabled();
		expect(action(row(/Travel claim/), 'Reject')).toBeDisabled();
	});

	it('retries the failed query, keeps its filter on subsequent pages and never uses the stats as a filtered total', async () => {
		const api = service(Array.from({ length: 51 }, (_, i) => ({ ...ITEM, id: i + 1, subject: 'Travel ' + (i + 1) })));
		await renderAdmin();
		await screen.findByText('Travel 1');
		api.rows.mockResolvedValueOnce(new Response(null, { status: 500 }));
		await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'Travel' } });
		const alert = await screen.findByRole('alert');
		expect(screen.queryByText('No quarantined messages found.')).toBeNull();
		await fireEvent.click(action(alert, /retry/i));
		await screen.findByText('Travel 1');
		expect(screen.getByText('1–50')).toBeVisible();
		expect(api.rows).toHaveBeenLastCalledWith('Travel', 'active', 0, 50);
		await fireEvent.click(action(document.body, 'Next page'));
		expect(await screen.findByText('Travel 51')).toBeVisible();
		expect(screen.queryByText('Travel 1')).toBeNull();
		expect(screen.getByText('51–51')).toBeVisible();
		expect(api.rows).toHaveBeenLastCalledWith('Travel', 'active', 50, 50);
		expect(action(document.body, 'Next page')).toBeDisabled();
	});

	it('retries the original preview, ignoring a canceled preview that arrives after a later one', async () => {
		const api = service();
		const old = deferred();
		api.preview.mockReturnValueOnce(old.response).mockResolvedValueOnce(new Response(null, { status: 500 }));
		await renderAdmin();
		await screen.findByText('You won');
		await fireEvent.click(action(row(/You won/), 'Preview'));
		await waitFor(() => expect(api.preview).toHaveBeenCalledTimes(1));
		await fireEvent.click(action(document.body, 'Close'));
		await fireEvent.click(action(row(/Travel claim/), 'Preview'));
		const retry = action(await screen.findByRole('alert'), /retry/i);
		await fireEvent.click(retry);
		await screen.findByTitle('Message preview');
		old.finish(preview(ITEM));
		await new Promise<void>((resolve) => setTimeout(resolve, 0));
		expect(api.preview.mock.calls).toEqual([
			['/api/admin/quarantine/42/preview'], ['/api/admin/quarantine/43/preview'], ['/api/admin/quarantine/43/preview']
		]);
		const detail = screen.getByRole('dialog', { name: 'Message preview' });
		expect(detail).toHaveTextContent(SECOND.subject);
		expect(detail).toHaveTextContent(SECOND.recipient);
		expect(detail).not.toHaveTextContent(ITEM.recipient);
	});

	it('refuses to display or authorize actions from a mismatched preview', async () => {
		const api = service();
		api.preview.mockResolvedValueOnce(preview(ITEM));
		await renderAdmin();
		await screen.findByText('Travel claim');
		await fireEvent.click(action(row(/Travel claim/), 'Preview'));
		await screen.findByRole('alert');
		expect(screen.queryByTitle('Message preview')).toBeNull();
		expect(api.write).not.toHaveBeenCalled();
	});

	it.each([
		{ origin: 'row', command: 'Release', verb: 'release', expected: 'Released' },
		{ origin: 'row', command: 'Reject', verb: 'reject', expected: 'Rejected' },
		{ origin: 'preview', command: 'Release', verb: 'release', expected: 'Released' },
		{ origin: 'preview', command: 'Reject', verb: 'reject', expected: 'Rejected' }
	])('reviews and locks $command from the $origin, then refreshes both summary and active list', async ({ origin, command, verb, expected }) => {
		const api = service();
		const slow = deferred();
		api.write.mockReturnValueOnce(slow.response);
		await renderAdmin();
		await screen.findByText('Travel claim');
		await screen.findByText('Active: 2');
		const open = async () => {
			let scope = row(/Travel claim/);
			if (origin === 'preview') {
				await fireEvent.click(action(scope, 'Preview'));
				await screen.findByTitle('Message preview');
				scope = screen.getByRole('dialog', { name: 'Message preview' });
			}
			await fireEvent.click(action(scope, command));
			return screen.getByRole('dialog', { name: command + ' message' });
		};
		let dialog = await open();
		for (const value of [SECOND.subject, SECOND.recipient, SECOND.reason]) expect(dialog).toHaveTextContent(value);
		expect(dialog).toHaveTextContent(command === 'Reject' ? /permanently delete/i : /trust/i);
		await fireEvent.click(action(dialog, 'Cancel'));
		expect(api.write).not.toHaveBeenCalled();
		if (screen.queryByRole('dialog', { name: 'Message preview' })) await fireEvent.click(action(document.body, 'Close'));
		dialog = await open();
		const submit = action(dialog, command + ' message');
		await fireEvent.click(submit);
		await fireEvent.click(submit);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(submit).toBeDisabled();
		expect(action(row(/Travel claim/), command === 'Release' ? 'Reject' : 'Release')).toBeDisabled();
		expect(api.write.mock.calls).toEqual([['/api/admin/quarantine/43/' + verb]]);
		api.stats.mockResolvedValueOnce(Response.json({ active: 1, released: verb === 'release' ? 4 : 3, rejected: verb === 'reject' ? 2 : 1 }));
		api.rows.mockResolvedValueOnce(Response.json({ items: [ITEM] }));
		slow.finish(Response.json({ status: expected.toLowerCase() }));
		await screen.findByText('Active: 1');
		expect(receipt()).toHaveTextContent(expected);
		expect(receipt()).toHaveTextContent(SECOND.subject);
		expect(screen.queryByRole('row', { name: /Travel claim/ })).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(api.write).toHaveBeenCalledTimes(1);
	});

	it('retains the exact target across a rejected decision and retries only stale statistics after success', async () => {
		const api = service();
		api.write.mockResolvedValueOnce(new Response(null, { status: 400 }));
		await renderAdmin();
		await screen.findByText('Travel claim');
		await fireEvent.click(action(row(/Travel claim/), 'Reject'));
		const dialog = screen.getByRole('dialog', { name: 'Reject message' });
		await fireEvent.click(action(dialog, 'Reject message'));
		await within(dialog).findByRole('alert');
		expect(dialog).toHaveTextContent(SECOND.subject);
		api.stats.mockResolvedValueOnce(new Response(null, { status: 500 }));
		api.rows.mockResolvedValueOnce(Response.json({ items: [ITEM] }));
		await fireEvent.click(action(dialog, 'Reject message'));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(receipt()).toHaveTextContent(/Rejected.*Travel claim/);
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/statistics/i);
		await fireEvent.click(action(alert, /retry/i));
		await waitFor(() => expect(api.stats).toHaveBeenCalledTimes(3));
		expect(api.rows).toHaveBeenCalledTimes(2);
		expect(api.write.mock.calls).toEqual([['/api/admin/quarantine/43/reject'], ['/api/admin/quarantine/43/reject']]);
	});

	it.each([
		{ kind: 'already processed', response: () => new Response(null, { status: 404 }) },
		{ kind: 'denied', response: () => new Response(null, { status: 403 }) },
		{ kind: 'unknown commit', response: () => new Response(null, { status: 503 }) },
		{ kind: 'opposite status', response: () => Response.json({ status: 'rejected' }) }
	])('blocks blind release replay after $kind', async ({ response }) => {
		const api = service();
		api.write.mockResolvedValueOnce(response());
		await renderAdmin();
		await screen.findByText('You won');
		await fireEvent.click(action(row(/You won/), 'Release'));
		const dialog = screen.getByRole('dialog', { name: 'Release message' });
		await fireEvent.click(action(dialog, 'Release message'));
		const error = await within(dialog).findByRole('alert');
		expect(error).not.toHaveTextContent(/Released.*You won/);
		expect(action(dialog, 'Release message')).toBeDisabled();
		await fireEvent.click(action(dialog, /check again/i));
		await waitFor(() => expect(api.rows).toHaveBeenCalledTimes(2));
		expect(api.write).toHaveBeenCalledTimes(1);
	});

	it('separates preview from mutation permissions and invalidates review on revocation', async () => {
		const api = service();
		await renderAdmin(['mail.security']);
		await screen.findByText('You won');
		expect(action(row(/You won/), 'Preview')).toBeDisabled();
		expect(action(row(/You won/), 'Release')).toBeDisabled();
		expect(action(row(/You won/), 'Reject')).toBeDisabled();
		grant(['mail.security', 'security.write']);
		await tick();
		expect(action(row(/You won/), 'Preview')).toBeDisabled();
		await fireEvent.click(action(row(/You won/), 'Reject'));
		const stale = action(screen.getByRole('dialog'), 'Reject message');
		grant(['mail.security', 'mail.export']);
		await tick();
		await fireEvent.click(stale);
		expect(api.write).not.toHaveBeenCalled();
		expect(api.preview).not.toHaveBeenCalled();
		expect(action(row(/You won/), 'Preview')).toBeEnabled();
		await fireEvent.click(action(row(/You won/), 'Preview'));
		await screen.findByTitle('Message preview');
		expect(action(screen.getByRole('dialog'), 'Reject')).toBeDisabled();
	});

	it('does not publish a late decision or refresh under another administrator', async () => {
		const api = service();
		const slow = deferred();
		api.write.mockReturnValueOnce(slow.response);
		await renderAdmin();
		await screen.findByText('You won');
		await fireEvent.click(action(row(/You won/), 'Release'));
		await fireEvent.click(action(screen.getByRole('dialog'), 'Release message'));
		await waitFor(() => expect(api.write).toHaveBeenCalledTimes(1));
		user.set(null);
		jmapSession.set(null);
		slow.finish(Response.json({ status: 'released' }));
		await new Promise<void>((resolve) => setTimeout(resolve, 0));
		expect(document.body.textContent).not.toContain('You won');
		expect(api.rows).toHaveBeenCalledTimes(1);
		expect(api.stats).toHaveBeenCalledTimes(1);
	});
});

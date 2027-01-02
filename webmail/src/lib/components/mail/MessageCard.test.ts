import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import { render, fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { goto } from '$app/navigation';
import { toEdgeProblemError } from '$lib/edge/client';
import { user } from '$lib/stores/auth';
import MessageCard from './MessageCard.svelte';
import type { Email } from '$lib/types/jmap';
import { jmapSession } from '$lib/stores/session';
import { addressBooks } from '$lib/stores/contacts';
import { protectRead } from '$lib/mail/protectedMail';
import { imageTrust } from '$lib/stores/imageTrust.svelte';
import { endMailLogin } from '$lib/offline/personalSession';
import { showToast } from '$lib/components/ui';
import { t } from '$lib/i18n';

vi.mock('$lib/components/ui', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/components/ui')>(),
	showToast: vi.fn(),
}));

const { loadAddressBooksSpy } = vi.hoisted(() => ({
	loadAddressBooksSpy: vi.fn(),
}));

vi.mock('$lib/stores/contacts', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/stores/contacts')>();
	return {
		...actual,
		loadAddressBooks: (...args: Parameters<typeof actual.loadAddressBooks>) => {
			loadAddressBooksSpy(...args);
			return actual.loadAddressBooks(...args);
		},
	};
});

const { fromMail, page, notesApi } = vi.hoisted(() => ({
	fromMail: vi.fn(), page: vi.fn(), notesApi: vi.fn()
}));
vi.mock('$lib/notes/api', () => ({ notesApi }));
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

// U3 Item A: tracker-image detection + count + load-but-strip banner.

function makeEmail(bodyHTML: string): Email {
	return {
		id: 'e1',
		threadId: 't1',
		mailboxIds: { mb1: true },
		from: [{ name: 'Sender', email: 'sender@example.com' }],
		to: [{ name: 'Me', email: 'me@setjoin.local' }],
		subject: 'Newsletter',
		preview: 'Preview',
		bodyHTML,
		receivedAt: '2026-07-01T10:00:00Z',
		keywords: { $seen: true },
	};
}

function noop() {}

function setExternalLabels(enabled: boolean) {
	jmapSession.set({
		effectiveCapabilities: {
			apps: {},
			features: { assist: false, bundles: false, external_labels: enabled },
		},
	} as never);
}

beforeEach(() => {
	jmapSession.set(null);
	addressBooks.set([]);
	loadAddressBooksSpy.mockClear();
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('Mail to Notes', () => {
	const pageId = '11111111-1111-4111-8111-111111111111';
	const email = { ...makeEmail('<p>private mail</p>'), id: '998' };

	beforeEach(() => {
		const username = 'member@example.test';
		user.set({ email: username, accountType: 'member', isAdmin: false, hasMailbox: true });
		jmapSession.set({ username, effectiveCapabilities: { apps: { notes: true } } } as never);
		notesApi.mockReset().mockReturnValue({ fromMail, page });
		page.mockReset().mockResolvedValue({ id: pageId, isShared: false });
	});

	async function openNote() {
		render(MessageCard, { email, accountId: '42', expanded: true, onToggle: noop, onReply: noop, onForward: noop });
		await fireEvent.click(screen.getByRole('button', { name: 'More actions' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Open note' }));
	}

	it('warns before navigating to an existing shared page', async () => {
		fromMail.mockResolvedValue({ outcome: 'existing', pageId });
		page.mockResolvedValue({ id: pageId, isShared: true });
		await openNote();
		const open = await screen.findByRole('button', { name: 'Open shared note' });
		expect(screen.getByRole('alert')).toHaveTextContent('Other members can see your edits');
		expect(page).toHaveBeenCalledWith(pageId);
		expect(goto).not.toHaveBeenCalled();
		await fireEvent.click(open);
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/notes?page=' + pageId));
		expect(fromMail).toHaveBeenCalledTimes(1);
	});

	it.each([
		new TypeError('connection closed'),
		toEdgeProblemError(null, new Response(null, { status: 201 }))
	])('retries an unknown write with the original key and request only on demand after %s', async error => {
		fromMail.mockRejectedValueOnce(error).mockResolvedValue({ pageId });
		await openNote();
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(fromMail).toHaveBeenCalledTimes(1);
		expect(page).not.toHaveBeenCalled();
		const key = notesApi.mock.calls[0][1];
		expect(key).toBeTruthy();
		await fireEvent.click(retry);
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/notes?page=' + pageId));
		expect(notesApi.mock.calls[1][1]).toBe(key);
		expect(fromMail.mock.calls[1][0]).toBe(fromMail.mock.calls[0][0]);
	});

	it('retries an empty page ID with the original request and key', async () => {
		fromMail.mockResolvedValueOnce({ pageId: '' }).mockResolvedValue({ pageId });
		await openNote();
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(page).not.toHaveBeenCalled();
		await fireEvent.click(retry);
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/notes?page=' + pageId));
		expect(fromMail).toHaveBeenCalledTimes(2);
		expect(fromMail.mock.calls[1][0]).toBe(fromMail.mock.calls[0][0]);
		expect(notesApi.mock.calls[1][1]).toBe(notesApi.mock.calls[0][1]);
	});

	it.each([429, 408, 503])('retries only verification with the original key after HTTP %i', async status => {
		fromMail.mockResolvedValue({ pageId });
		page.mockRejectedValueOnce(toEdgeProblemError(null, new Response(null, { status })));
		await openNote();
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(goto).not.toHaveBeenCalled();
		await fireEvent.click(retry);
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/notes?page=' + pageId));
		expect(fromMail).toHaveBeenCalledTimes(1);
		expect(page.mock.calls).toEqual([[pageId], [pageId]]);
		expect(notesApi.mock.calls[1][1]).toBe(notesApi.mock.calls[0][1]);
	});

	it('blocks an unverified destination and retries only the read', async () => {
		fromMail.mockResolvedValue({ pageId });
		page.mockResolvedValueOnce({ id: pageId });
		await openNote();
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(goto).not.toHaveBeenCalled();
		await fireEvent.click(retry);
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/notes?page=' + pageId));
		expect(fromMail).toHaveBeenCalledTimes(1);
		expect(page).toHaveBeenCalledTimes(2);
	});

	afterEach(() => {
		user.set(null);
		jmapSession.set(null);
		vi.mocked(goto).mockClear();
		fromMail.mockReset();
	});

	it.each([false, true])('sends only the mail key and fences navigation on session change %s', async changed => {
		let resolve!: (value: { pageId: string }) => void;
		fromMail.mockReturnValue(new Promise(done => { resolve = done; }));
		await openNote();
		await waitFor(() => expect(fromMail).toHaveBeenCalledWith({
			mailboxId: 42, messageId: 998, receivedAt: email.receivedAt
		}));
		if (changed) jmapSession.set(null);
		resolve({ pageId });
		await tick();
		if (changed) expect(goto).not.toHaveBeenCalled();
		else await waitFor(() => expect(goto).toHaveBeenCalledWith('/notes?page=' + pageId));
	});
});

describe('MessageCard external identity label', () => {
	it.each([true, false])('shows the recipient both identities only for a distinct Sender (expanded %s)', async expanded => {
		const email = makeEmail('<p>hi</p>');
		const props = { email, expanded, onToggle: noop, onReply: noop, onForward: noop };
		const view = render(MessageCard, props);
		expect(view.getByText('Sender')).toBeVisible();
		expect(view.queryByText(/On behalf of/)).toBeNull();
		await view.rerender({ ...props, email: { ...email, sender: [{ email: 'agent@example.test' }] } });
		expect(view.getByText('agent@example.test · On behalf of Sender')).toBeVisible();
	});

	it('labels an external sender in the expanded identity block and keeps the warning banner', () => {
		setExternalLabels(true);
		const email = { ...makeEmail('<p>hi</p>'), isExternal: true };
		const { getByText } = render(MessageCard, {
			email,
			expanded: true,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});

		expect(getByText('External')).toBeTruthy();
		expect(getByText('This message is from an external sender.')).toBeTruthy();
	});

	it('labels an external sender in the collapsed thread summary', () => {
		setExternalLabels(true);
		const email = { ...makeEmail('<p>hi</p>'), isExternal: true };
		const { getByText } = render(MessageCard, {
			email,
			expanded: false,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});

		expect(getByText('External')).toBeTruthy();
	});

	it('hides both the identity label and external banner when the capability is off', () => {
		setExternalLabels(false);
		const email = { ...makeEmail('<p>hi</p>'), isExternal: true };
		const { queryByText } = render(MessageCard, {
			email,
			expanded: true,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});

		expect(queryByText('External')).toBeNull();
		expect(queryByText('This message is from an external sender.')).toBeNull();
	});

	it('structurally omits presence badge DOM on external email cards (both collapsed and expanded)', async () => {
		setExternalLabels(true);
		const email = { ...makeEmail('<p>hi</p>'), isExternal: true };
		const { container, rerender } = render(MessageCard, {
			email,
			expanded: false,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});
		expect(container.querySelector('[data-presence]')).toBeNull();
		expect(container.querySelector('.avatar__presence')).toBeNull();

		await rerender({
			email,
			expanded: true,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});
		expect(container.querySelector('[data-presence]')).toBeNull();
		expect(container.querySelector('.avatar__presence')).toBeNull();
	});
});

describe('MessageCard tracker banner (U3 Item A)', () => {
	it.each(['no logout', 'logout before receipt', 'logout before Undo'])('binds image approval and Undo to the original sender and login (%s)', async scenario => {
		vi.mocked(showToast).mockClear();
		const approval = Promise.withResolvers<void>();
		const add = vi.spyOn(imageTrust, 'add').mockReturnValue(approval.promise);
		const remove = vi.spyOn(imageTrust, 'remove').mockResolvedValue(undefined);
		try {
			const email = makeEmail('<p>Photo</p><img src="https://example.test/photo.jpg">');
			const view = render(MessageCard, {
				email, expanded: true, onToggle: noop, onReply: noop, onForward: noop,
			});
			await fireEvent.click(view.getByText('Show HTML'));
			await fireEvent.click(view.getByText(t('inbox.images_always')));
			expect(add).toHaveBeenCalledExactlyOnceWith('sender@example.com');
			await view.rerender({ email: { ...email, keywords: { $flagged: true } } });
			expect(view.queryByText('Load images')).toBeNull();
			await view.rerender({ email: { ...email, from: [{ email: 'other@example.test' }] } });
			expect(view.getByText('Load images')).toBeVisible();

			if (scenario === 'logout before receipt') endMailLogin();
			approval.resolve();
			await approval.promise;
			await Promise.resolve();
			await tick();
			if (scenario === 'logout before receipt') {
				expect(showToast).not.toHaveBeenCalled();
				return;
			}
			expect(showToast).toHaveBeenCalledExactlyOnceWith(
				t('inbox.images_always_toast', { sender: 'sender@example.com' }),
				expect.objectContaining({ onAction: expect.any(Function) }),
			);
			if (scenario === 'logout before Undo') endMailLogin();
			const options = vi.mocked(showToast).mock.calls[0][1];
			if (typeof options === 'object') await options?.onAction?.();
			if (scenario === 'logout before Undo') expect(remove).not.toHaveBeenCalled();
			else expect(remove).toHaveBeenCalledExactlyOnceWith('sender@example.com');
		} finally {
			add.mockRestore();
			remove.mockRestore();
		}
	});

	it('shows "N trackers blocked" plus an escape hatch when the body carries a tracker pixel', async () => {
		const email = makeEmail('<img src="https://sendgrid.net/open.gif" width="1" height="1"><p>hi</p>');
		const { getByText, findByText } = render(MessageCard, {
			email,
			expanded: true,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});

		await fireEvent.click(getByText('Show HTML'));

		expect(await findByText(/1 tracker blocked/)).toBeTruthy();
		expect(await findByText('Load all images anyway')).toBeTruthy();
	});

	it('the escape hatch removes itself once clicked (per-message opt-in, not global)', async () => {
		const email = makeEmail('<img src="https://sendgrid.net/open.gif" width="1" height="1">');
		const { getByText, findByText, queryByText } = render(MessageCard, {
			email,
			expanded: true,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});

		await fireEvent.click(getByText('Show HTML'));
		await findByText('Load all images anyway');
		await fireEvent.click(getByText('Load all images anyway'));

		expect(queryByText('Load all images anyway')).toBeNull();
	});

	it('shows no tracker banner for a body with only regular images', async () => {
		const email = makeEmail('<img src="https://example.com/photo.jpg"><p>hi</p>');
		const { getByText, queryByText } = render(MessageCard, {
			email,
			expanded: true,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});

		await fireEvent.click(getByText('Show HTML'));

		expect(queryByText(/tracker/i)).toBeNull();
	});
});

describe('MessageCard SplitButton Reply/Reply All (#739)', () => {
	it('renders Reply SplitButton with Reply all in attached dropdown when onReplyAll is provided', async () => {
		const onReply = vi.fn();
		const onReplyAll = vi.fn();
		render(MessageCard, {
			email: makeEmail('<p>hi</p>'),
			expanded: true,
			onToggle: noop,
			onReply,
			onReplyAll,
			onForward: noop,
		});

		const replyBtn = screen.getByRole('button', { name: 'Reply' });
		const moreBtn = screen.getByRole('button', { name: 'More options' });
		expect(moreBtn).toHaveAttribute('aria-haspopup', 'menu');
		expect(moreBtn).toHaveAttribute('aria-expanded', 'false');

		await fireEvent.click(replyBtn);
		expect(onReply).toHaveBeenCalledTimes(1);

		await fireEvent.click(moreBtn);
		await tick();
		expect(moreBtn).toHaveAttribute('aria-expanded', 'true');
		const replyAllItem = screen.getByRole('menuitem', { name: 'Reply all' });
		await fireEvent.click(replyAllItem);
		expect(onReplyAll).toHaveBeenCalledTimes(1);
	});

	it('disables both Reply SplitButton halves when composeDisabled is true', async () => {
		const onReply = vi.fn();
		const onReplyAll = vi.fn();
		render(MessageCard, {
			email: makeEmail('<p>hi</p>'),
			expanded: true,
			onToggle: noop,
			onReply,
			onReplyAll,
			onForward: noop,
			composeDisabled: true,
			composeDisabledReason: 'Read-only access',
		});

		const replyBtn = screen.getByRole('button', { name: 'Reply' });
		const moreBtn = screen.getByRole('button', { name: 'More options' });
		expect(replyBtn).toBeDisabled();
		expect(moreBtn).toBeDisabled();

		await fireEvent.click(replyBtn);
		await fireEvent.click(moreBtn);
		expect(onReply).not.toHaveBeenCalled();
		expect(onReplyAll).not.toHaveBeenCalled();
		expect(screen.queryByRole('menu')).toBeNull();
	});
});

describe('MessageCard vCard attachment import', () => {
	it('disables every vCard on the same message until the pending import settles', async () => {
		addressBooks.set([{ id: 'ab-1', name: 'Personal', isDefault: true } as never]);
		const receipt = Promise.withResolvers<Response>();
		const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
			if (String(input).startsWith('/jmap/download/')) return new Response('BEGIN:VCARD\nEND:VCARD');
			if (String(input) === '/api/contacts/import/vcf') return receipt.promise;
			return Response.json([]);
		});
		vi.stubGlobal('fetch', fetchMock);
		render(MessageCard, {
			email: {
				...makeEmail('<p>Contacts</p>'),
				attachments: ['alice', 'bob'].map(blobId => ({ blobId, name: blobId + '.vcf', type: 'text/vcard', size: 64 })),
			},
			accountId: 'acc-1', expanded: true, onToggle: noop, onReply: noop, onForward: noop,
		});
		const buttons = screen.getAllByRole('button', { name: /add to contacts/i });
		expect(buttons).toHaveLength(2);
		await fireEvent.click(buttons[0]);
		await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url) === '/api/contacts/import/vcf')).toBe(true));
		for (const button of buttons) expect(button).toBeDisabled();
		receipt.resolve(Response.json({ imported: 1 }));
		await waitFor(() => {
			for (const button of buttons) expect(button).toBeEnabled();
		});
	});

	it.each(['logout', 'unmount', 'download revocation and restoration', 'temporary encryption'] as const)('does not post a late vCard after %s', async (retire) => {
		addressBooks.set([{ id: 'ab-1', name: 'Personal', isDefault: true } as never]);
		const body = Promise.withResolvers<Blob>();
		const response = new Response();
		const read = vi.spyOn(response, 'blob').mockReturnValue(body.promise);
		const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) =>
			String(input).startsWith('/jmap/download/') ? response : Response.json([]));
		vi.stubGlobal('fetch', fetchMock);
		const email: Email = {
			...makeEmail('<p>Contact</p>'),
			attachments: [{ blobId: 'card', type: 'text/vcard', name: 'alice.vcf', size: 64 }],
		};
		const view = render(MessageCard, {
			email,
			accountId: 'acc-1', expanded: true, onToggle: noop, onReply: noop, onForward: noop,
		});
		await fireEvent.click(screen.getByRole('button', { name: /add to contacts/i }));
		await waitFor(() => expect(read).toHaveBeenCalledOnce());
		if (retire === 'logout') endMailLogin();
		else if (retire === 'unmount') view.unmount();
		else {
			if (retire === 'temporary encryption') {
				await view.rerender({ email: protectRead({
					...email, cryptoType: 'smime-encrypted', decryptState: 'decrypted', bodyText: 'Contact',
				}, 'acc-1', new AbortController().signal) });
				expect(screen.getByRole('link', { name: 'Download alice.vcf' })).toBeVisible();
			} else {
				await view.rerender({ email: { ...email, sensitivityPolicy: { kind: 'enforceable', blocked: ['download'] } } });
			}
			expect(screen.queryByRole('button', { name: /add to contacts/i })).toBeNull();
			await view.rerender({ email });
			expect(screen.getByRole('button', { name: /add to contacts/i })).toBeEnabled();
		}
		body.resolve(new Blob(['BEGIN:VCARD\nEND:VCARD']));
		await body.promise;
		await tick();
		const download = fetchMock.mock.calls.find(([url]) => String(url).startsWith('/jmap/download/'));
		expect(download?.[1]?.signal?.aborted).toBe(true);
		expect(fetchMock.mock.calls.some(([url]) => String(url) === '/api/contacts/import/vcf')).toBe(false);
	});

	it.each([
		{ receipt: { imported: 1 }, success: true },
		{ receipt: { imported: 2 }, success: true },
		{ receipt: {}, success: false },
		{ receipt: { imported: -1 }, success: false },
		{ receipt: { imported: '1' }, success: false },
	])('reports a vCard import only for a positive count in $receipt', async ({ receipt, success }) => {
		vi.mocked(showToast).mockClear();
		addressBooks.set([{ id: 'ab-1', name: 'Personal', isDefault: true } as never]);
		const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
			if (url.startsWith('/api/settings/trusted-senders')) {
				return new Response('[]', {
					status: 200,
					headers: { 'content-type': 'application/json' },
				});
			}
			if (url.startsWith('/jmap/download/')) {
				return new Response('BEGIN:VCARD\nVERSION:3.0\nFN:Alice\nEND:VCARD', {
					status: 200,
					headers: { 'content-type': 'text/vcard' },
				});
			}
			if (url === '/api/contacts/import/vcf') {
				return new Response(JSON.stringify(receipt), {
					status: 200,
					headers: { 'content-type': 'application/json' },
				});
			}
			throw new Error(`Unexpected fetch URL: ${url}`);
		});
		vi.stubGlobal('fetch', fetchMock);

		const email: Email = {
			...makeEmail('<p>See attached contact.</p>'),
			attachments: [{ blobId: 'blob-vcf-1', type: 'text/vcard', name: 'alice.vcf', size: 64 }],
		};

		render(MessageCard, {
			email,
			accountId: 'acc-1',
			expanded: true,
			onToggle: noop,
			onReply: noop,
			onForward: noop,
		});

		await fireEvent.click(screen.getByRole('button', { name: /add to contacts/i }));

		await waitFor(() => {
			expect(
				fetchMock.mock.calls.some(([u]) => String(u) === '/api/contacts/import/vcf')
			).toBe(true);
		});
		const downloadCall = fetchMock.mock.calls.find(([u]) =>
			String(u).startsWith('/jmap/download/')
		);
		expect(String(downloadCall?.[0])).toBe('/jmap/download/acc-1/blob-vcf-1/alice.vcf');
		const importCall = fetchMock.mock.calls.find(
			([u]) => String(u) === '/api/contacts/import/vcf'
		);
		expect(importCall?.[1]?.method).toBe('POST');
		expect(importCall?.[1]?.body).toBeInstanceOf(FormData);
		const form = importCall?.[1]?.body as FormData;
		expect(form.get('addressBookId')).toBe('ab-1');
		await waitFor(() => expect(showToast).toHaveBeenCalledExactlyOnceWith(
			t(success ? 'inbox.add_to_contacts_success' : 'inbox.add_to_contacts_failed'),
			{ variant: success ? 'success' : 'danger' },
		));
	});
});

describe('MessageCard concurrent vCard import with empty address-book cache', () => {
	for (const first of [0, 1]) {
		it(`imports both vCards when AddressBook/get returns ${first ? 'B then A' : 'A then B'}`, async () => {
			const resolvers: Array<() => void> = [];
			const imports: string[] = [];
			const json = (v: unknown) =>
				new Response(JSON.stringify(v), {
					status: 200,
					headers: { 'content-type': 'application/json' },
				});
			vi.stubGlobal(
				'fetch',
				vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const u =
						typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
					if (u.startsWith('/api/settings/trusted-senders')) return json([]);
					if (u === '/.well-known/jmap') return json({
						accounts: { '71': { isPersonal: true } },
						primaryAccounts: { 'urn:ietf:params:jmap:mail': '71' }
					});
					if (u.startsWith('/jmap/download/')) {
						return new Response('BEGIN:VCARD\nVERSION:3.0\nFN:Sample\nEND:VCARD', {
							status: 200,
							headers: { 'content-type': 'text/vcard' },
						});
					}
					if (u === '/api/contacts/import/vcf') {
						const form = init?.body as FormData;
						imports.push((form.get('file') as File).name + '@' + String(form.get('addressBookId')));
						return json({ imported: 1 });
					}
					if (init?.body && typeof init.body === 'string') {
						const c = JSON.parse(init.body).methodCalls?.[0];
						if (c?.[0] === 'AddressBook/get') {
							await new Promise<void>((res) => resolvers.push(res));
							return json({
								methodResponses: [
									[c[0], { accountId: '71', list: [{ id: 'ab-1', name: 'Personal', isDefault: true }] }, c[2]],
								],
							});
						}
					}
					throw new Error(`Unexpected request ${u}`);
				}),
			);

			for (const id of ['A', 'B']) {
				const email: Email = {
					...makeEmail('<p>Contact</p>'),
					id,
					attachments: [{ blobId: `blob-${id}`, type: 'text/vcard', name: `${id}.vcf`, size: 64 }],
				};
				render(MessageCard, {
					email,
					accountId: 'acc-1',
					expanded: true,
					onToggle: noop,
					onReply: noop,
					onForward: noop,
				});
			}

			const buttons = screen.getAllByRole('button', { name: /add to contacts/i });
			expect(buttons).toHaveLength(2);
			await fireEvent.click(buttons[0]);
			await waitFor(() => expect(resolvers.length).toBe(1));
			await fireEvent.click(buttons[1]);
			await waitFor(() => expect(loadAddressBooksSpy).toHaveBeenCalledTimes(2));
			expect(imports).toEqual([]);

			const resolverCount = resolvers.length;
			if (resolverCount === 1) {
				expect(buttons.every((b) => (b as HTMLButtonElement).disabled)).toBe(true);
				resolvers[0]();
			} else {
				expect(resolverCount).toBe(2);
				const expectedFirst = first === 0 ? 'A.vcf@ab-1' : 'B.vcf@ab-1';
				resolvers[first]();
				await waitFor(() => expect(imports).toEqual([expectedFirst]));
				resolvers[1 - first]();
			}

			await waitFor(() => expect(buttons.every((b) => !(b as HTMLButtonElement).disabled)).toBe(true));
			expect(imports.sort()).toEqual(['A.vcf@ab-1', 'B.vcf@ab-1']);
			expect(resolvers).toHaveLength(resolverCount);
		});
	}
});

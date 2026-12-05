import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import { render, fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import MessageCard from './MessageCard.svelte';
import type { Email } from '$lib/types/jmap';
import { jmapSession } from '$lib/stores/session';
import { addressBooks } from '$lib/stores/contacts';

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
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('MessageCard external identity label', () => {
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
	it('downloads the vCard attachment via httpRequest and posts it to contacts import', async () => {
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
				return new Response(JSON.stringify({ imported: 1 }), {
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
	});
});

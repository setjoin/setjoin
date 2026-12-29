import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, fireEvent, within } from '@testing-library/svelte/svelte5';
import ReadingPane, { type ReadingPaneActions } from './ReadingPane.svelte';
import { composeStore } from '$lib/stores/compose';
import type { Email, Mailbox } from '$lib/types/jmap';

// Control isNative() so watermark tests can enable the native path.
// Default false — existing tests see no overlay and are unaffected.
vi.mock('$lib/native', () => ({ isNative: vi.fn().mockReturnValue(false) }));

// ReadingPane's only $lib/jmap/client import is assistComplete (Copilot assist,
// WAVE-5 #7) — safe to fully replace rather than importOriginal.
vi.mock('$lib/jmap/client', () => ({ assistComplete: vi.fn(), resetJmapAuthContext: vi.fn() }));

import { isNative } from '$lib/native';
import { offline } from '$lib/offline/state.svelte';
import { e5ui } from '$lib/offline/e5ui.svelte';
import { tick } from 'svelte';
import { t } from '$lib/i18n';
import { protectRead } from '$lib/mail/protectedMail';
import { printMessage } from '$lib/mail/printMessage';
import { assistComplete } from '$lib/jmap/client';
import { jmapSession } from '$lib/stores/session';

// Build the action facade: the 12 required members default to fresh spies; pass
// overrides to supply an asserted spy or an optional member (which gates its
// button's rendering by presence).
function acts(o: Partial<ReadingPaneActions> = {}): ReadingPaneActions {
	return {
		onArchive: vi.fn(),
		onSnooze: vi.fn(),
		onTrash: vi.fn(),
		onMute: vi.fn(),
		onStar: vi.fn(),
		onReply: vi.fn(),
		onForward: vi.fn(),
		onRemoveTag: vi.fn(),
		onAddTag: vi.fn(),
		onCreateTag: vi.fn(),
		onSendReply: vi.fn(),
		onScheduleReply: vi.fn(),
		...o,
	};
}

function makeEmail(overrides: Partial<Email> = {}): Email {
	return {
		id: 'e1',
		threadId: 't1',
		mailboxIds: { mb1: true },
		from: [{ name: 'Alice Smith', email: 'alice@example.com' }],
		to: [{ name: 'Me', email: 'me@setjoin.local' }],
		subject: 'Quarterly report',
		preview: 'Preview text',
		bodyText: 'Hello, please review the report.',
		receivedAt: '2026-06-14T10:00:00Z',
		keywords: { $seen: true },
		...overrides,
	};
}

function makeTag(id: string, name: string, color = 'blue', parentId?: string): Mailbox {
	return { id, name, color, role: undefined, parentId };
}

describe('ReadingPane', () => {
	it('renders the subject in an <h1>', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});
		const h1 = container.querySelector('h1');
		expect(h1).not.toBeNull();
		expect(h1?.textContent?.trim()).toBe('Quarterly report');
	});

	it('renders sender name and email address', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});
		expect(container.textContent).toContain('Alice Smith');
		expect(container.textContent).toContain('alice@example.com');
	});

	it('renders an Avatar', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});
		expect(container.querySelector('.avatar')).not.toBeNull();
	});

	it('toolbar has Archive, Snooze, Trash, Mute and Star IconButtons', async () => {
		const onArchive = vi.fn();
		const onStar = vi.fn();
		const onMute = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: null,
			actions: acts({ onArchive, onStar, onMute }),
		});

		const archiveBtn = container.querySelector('[aria-label="Archive"]') as HTMLButtonElement;
		expect(archiveBtn).not.toBeNull();
		await fireEvent.click(archiveBtn);
		expect(onArchive).toHaveBeenCalledTimes(1);

		const starBtn = container.querySelector('[aria-label="Star"]') as HTMLButtonElement;
		expect(starBtn).not.toBeNull();
		await fireEvent.click(starBtn);
		expect(onStar).toHaveBeenCalledTimes(1);

		const muteBtn = container.querySelector('[aria-label="Mute"]') as HTMLButtonElement;
		expect(muteBtn).not.toBeNull();
		await fireEvent.click(muteBtn);
		expect(onMute).toHaveBeenCalledTimes(1);
	});

	it('renders removable Tag chips for each tag on the email', async () => {
		const onRemoveTag = vi.fn();
		const mb1 = makeTag('mb1', 'Finance', 'blue');
		const mb2 = makeTag('mb2', 'Work', 'teal');

		const { container } = render(ReadingPane, {
			email: makeEmail({ mailboxIds: { mb1: true, mb2: true } }),
			mailboxes: [mb1, mb2],
			currentRole: null,
			actions: acts({ onRemoveTag }),
		});

		const tags = container.querySelectorAll('.tag');
		expect(tags.length).toBeGreaterThanOrEqual(2);

		// Find a remove button and click it
		const removeBtn = container.querySelector('[aria-label="Remove tag"]') as HTMLButtonElement;
		if (removeBtn) {
			await fireEvent.click(removeBtn);
			expect(onRemoveTag).toHaveBeenCalled();
		}
	});

	it('does not render system location-role mailboxes as removable chips', () => {
		const inbox = makeTag('mb-inbox', 'Inbox', 'gray');
		inbox.role = 'inbox';
		const trash = makeTag('mb-trash', 'Trash', 'gray');
		trash.role = 'trash';
		const finance = makeTag('mb-finance', 'Finance', 'green');

		const { container } = render(ReadingPane, {
			email: makeEmail({ mailboxIds: { 'mb-inbox': true, 'mb-trash': true, 'mb-finance': true } }),
			mailboxes: [inbox, trash, finance],
			currentRole: 'inbox',
			actions: acts(),
		});

		const tagBlock = container.querySelector('.sj-reading-body__tags');
		expect(tagBlock).not.toBeNull();
		// The user tag renders; the system location mailboxes do NOT.
		expect(tagBlock!.textContent).toContain('Finance');
		expect(tagBlock!.textContent).not.toContain('Inbox');
		expect(tagBlock!.textContent).not.toContain('Trash');
	});

	it('shows a user Archive chip and picker entry while excluding the system folder', async () => {
		const onAddTag = vi.fn();
		const onRemoveTag = vi.fn();
		const label = { ...makeTag('label', 'Archive'), role: 'archive', myRights: { mayRename: true } };
		const folder = { ...makeTag('system', 'Archive'), role: 'archive', myRights: { mayRename: false } };
		const view = render(ReadingPane, {
			email: makeEmail({ mailboxIds: { label: true, system: true } }),
			mailboxes: [folder, label], currentRole: 'inbox', actions: acts({ onAddTag, onRemoveTag }),
		});
		await fireEvent.click(view.getByRole('button', { name: 'Remove tag Archive' }));
		expect(onRemoveTag).toHaveBeenCalledWith('label');
		await fireEvent.click(view.getByRole('button', { name: '+ tag' }));
		const picker = within(view.getByRole('region', { name: 'Tags' }));
		await fireEvent.click(picker.getByRole('button', { name: /Archive/ }));
		expect(onAddTag).toHaveBeenCalledWith('label');
	});

	it('keeps tag input local to its mailbox and ignores IME confirmation', async () => {
		const onCreateTag = vi.fn();
		const view = render(ReadingPane, {
			accountId: '42', email: makeEmail(), mailboxes: [], currentRole: null, actions: acts({ onCreateTag }),
		});
		const open = () => fireEvent.click(view.getByRole('button', { name: '+ tag' }));
		await open();
		const input = view.getByPlaceholderText('Create new tag...');
		await fireEvent.input(input, { target: { value: 'Pending' } });
		await fireEvent.keyDown(input, { key: 'Enter', isComposing: true });
		await fireEvent.keyDown(input, { key: 'Enter', keyCode: 229 });
		expect(onCreateTag).not.toHaveBeenCalled();
		expect(input).toHaveValue('Pending');
		await view.rerender({ accountId: '77' });
		expect(view.queryByRole('region', { name: 'Tags' })).toBeNull();
		await open();
		const next = view.getByPlaceholderText('Create new tag...');
		expect(next).toHaveValue('');
		await fireEvent.input(next, { target: { value: 'Current' } });
		await fireEvent.keyDown(next, { key: 'Enter' });
		expect(onCreateTag).toHaveBeenCalledExactlyOnceWith('Current');
	});

	it('renders breadcrumb label for nested tags', () => {
		const parent = makeTag('mb1', 'Finance', 'blue');
		const child = makeTag('mb2', 'Invoices', 'teal', 'mb1');

		const { container } = render(ReadingPane, {
			email: makeEmail({ mailboxIds: { mb2: true } }),
			mailboxes: [parent, child],
			currentRole: null,
			actions: acts(),
		});

		// Nested tag should show breadcrumb "Finance/Invoices"
		expect(container.textContent).toContain('Finance/Invoices');
	});

	it('renders body text when bodyText is set', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ bodyText: 'Hello world', bodyHTML: undefined }),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});

		expect(container.textContent).toContain('Hello world');
	});

	it('Send button in inline reply is disabled when textarea is empty', () => {
		const onSendReply = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: null,
			actions: acts({ onSendReply }),
		});

		const sendBtn = container.querySelector('[aria-label="Send"]') as HTMLButtonElement;
		expect(sendBtn).not.toBeNull();
		expect(sendBtn.disabled).toBe(true);

		const textarea = container.querySelector('textarea') as HTMLTextAreaElement;
		expect(textarea).not.toBeNull();
	});

	it('calls onSendReply when Send is clicked with text', async () => {
		const onSendReply = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: null,
			actions: acts({ onSendReply }),
		});

		// Type text into the native textarea
		const textarea = container.querySelector('textarea') as HTMLTextAreaElement;
		expect(textarea).not.toBeNull();
		await fireEvent.input(textarea, { target: { value: 'Got it, thanks!' } });

		// Click the Send button
		const sendBtn = container.querySelector('[aria-label="Send"]') as HTMLButtonElement;
		expect(sendBtn).not.toBeNull();
		expect(sendBtn.disabled).toBe(false);
		await fireEvent.click(sendBtn);

		expect(onSendReply).toHaveBeenCalledTimes(1);
		expect(onSendReply).toHaveBeenCalledWith('Got it, thanks!');
	});

	it('uses mono font for body for machine-generated (mono) mail', () => {
		// mono is now derived per-card from the message (isMonoBody), not a pane prop.
		const { container } = render(ReadingPane, {
			email: makeEmail({ mono: true, bodyText: 'System alert: disk 80%', bodyHTML: undefined }),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});

		const bodyEl = container.querySelector('.sj-reading-body__text');
		expect(bodyEl).not.toBeNull();
		expect(bodyEl?.classList.contains('sj-reading-body__text--mono')).toBe(true);
	});

	it('renders Reply and Forward buttons in sender block', () => {
		const onReply = vi.fn();
		const onForward = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: null,
			actions: acts({ onReply, onForward }),
		});

		expect(container.querySelector('[aria-label="Reply"]')).not.toBeNull();
		expect(container.querySelector('[aria-label="Forward"]')).not.toBeNull();
	});

	it('shows Not Spam button instead of Trash when currentRole is spam', () => {
		const onNotSpam = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: 'spam',
			actions: acts({ onNotSpam }),
		});

		expect(container.querySelector('[aria-label="Not Spam"]')).not.toBeNull();
		expect(container.querySelector('[aria-label="Trash"]')).toBeNull();
	});

	it('shows no move or permanent removal action when currentRole is trash', () => {
		const { queryByRole } = render(ReadingPane, {
			email: makeEmail({ id: 'e-trash-role-902' }),
			mailboxes: [],
			currentRole: 'trash',
			actions: acts(),
		});

		expect(queryByRole('button', { name: 'Move to Trash' })).toBeNull();
		expect(queryByRole('button', { name: 'Trash' })).toBeNull();
		expect(queryByRole('button', { name: 'Delete permanently' })).toBeNull();
	});

	it('calls onNotSpam when Not Spam button is clicked', async () => {
		const onNotSpam = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: 'spam',
			actions: acts({ onNotSpam }),
		});

		const notSpamBtn = container.querySelector('[aria-label="Not Spam"]') as HTMLButtonElement;
		expect(notSpamBtn).not.toBeNull();
		await fireEvent.click(notSpamBtn);
		expect(onNotSpam).toHaveBeenCalledTimes(1);
	});

	it('invokes onTrash exactly once from the Move to Trash action', async () => {
		const onTrash = vi.fn();
		const inbox = makeTag('mb-inbox-902', 'Inbox');
		const destination = makeTag('mb-bin-902', 'Trash');
		destination.role = 'trash';
		inbox.role = 'inbox';
		const { getByRole } = render(ReadingPane, {
			email: makeEmail({
				id: 'e-regular-902',
				mailboxIds: { 'mb-inbox-902': true },
			}),
			mailboxes: [inbox, destination],
			currentRole: 'inbox',
			actions: acts({ onTrash }),
		});

		const moveToTrash = getByRole('button', { name: 'Move to Trash' });
		await fireEvent.click(moveToTrash);
		expect(onTrash).toHaveBeenCalledTimes(1);
	});

	it('hides move and permanent removal actions when the message is in Trash outside the trash view', () => {
		const inbox = makeTag('mb-inbox-902', 'Inbox');
		inbox.role = 'inbox';
		const trash = makeTag('mb-trash-902', 'Trash');
		trash.role = 'trash';
		const { queryByRole } = render(ReadingPane, {
			email: makeEmail({
				id: 'e-search-902',
				mailboxIds: { 'mb-trash-902': true, 'mb-tag-902': true },
			}),
			mailboxes: [inbox, trash],
			currentRole: 'search',
			actions: acts(),
		});

		expect(queryByRole('button', { name: 'Move to Trash' })).toBeNull();
		expect(queryByRole('button', { name: 'Trash' })).toBeNull();
		expect(queryByRole('button', { name: 'Delete permanently' })).toBeNull();
	});

	it('keeps Not Spam available when a spam-context message is also in Trash', async () => {
		const onNotSpam = vi.fn();
		const trash = makeTag('mb-trash-spam-902', 'Trash');
		trash.role = 'trash';
		const { getByRole, queryByRole } = render(ReadingPane, {
			email: makeEmail({
				id: 'e-spam-trash-902',
				mailboxIds: { 'mb-trash-spam-902': true },
			}),
			mailboxes: [trash],
			currentRole: 'spam',
			actions: acts({ onNotSpam }),
		});

		expect(queryByRole('button', { name: 'Move to Trash' })).toBeNull();
		expect(queryByRole('button', { name: 'Trash' })).toBeNull();
		expect(queryByRole('button', { name: 'Delete permanently' })).toBeNull();
		const notSpam = getByRole('button', { name: 'Not Spam' });
		await fireEvent.click(notSpam);
		expect(onNotSpam).toHaveBeenCalledTimes(1);
	});

	it('vote buttons call onVoteResponse when clicked', async () => {
		const onVoteResponse = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail({ voteOptions: ['Approve', 'Reject', 'Abstain'] }),
			mailboxes: [],
			currentRole: null,
			actions: acts({ onVoteResponse }),
		});

		const buttons = container.querySelectorAll('.sj-reading-body__vote-btn');
		expect(buttons.length).toBe(3);
		await fireEvent.click(buttons[0] as HTMLButtonElement);
		expect(onVoteResponse).toHaveBeenCalledTimes(1);
		expect(onVoteResponse).toHaveBeenCalledWith('Approve');
	});

	it('withdraws vote replies and forwarding macros when compose access is revoked', async () => {
		const onVoteResponse = vi.fn();
		const view = render(ReadingPane, {
			email: makeEmail({ voteOptions: ['Approve'] }), mailboxes: [], currentRole: null,
			actions: acts({ onVoteResponse, onApplyQuickStep: vi.fn() }),
			quickSteps: [{ id: '1', name: 'Send copy', icon: 'Zap', position: 0, actions: [{ type: 'forward_to' }] }],
		});
		const vote = () => view.getByRole('button', { name: 'Approve' });
		expect(vote()).toBeEnabled();
		expect(view.getByText('Send copy')).toBeVisible();
		await view.rerender({ composeDisabled: true, composeDisabledReason: 'Read only' });
		expect(vote()).toBeDisabled();
		await fireEvent.click(vote());
		expect(onVoteResponse).not.toHaveBeenCalled();
		expect(view.queryByText('Send copy')).toBeNull();
		await view.rerender({ composeDisabled: false });
		await fireEvent.click(vote());
		expect(onVoteResponse).toHaveBeenCalledExactlyOnceWith('Approve');
		expect(view.getByText('Send copy')).toBeVisible();
	});

	it('only accepts a vote from the selected message in a thread', async () => {
		const onVoteResponse = vi.fn();
		const selected = makeEmail({ id: 'selected' });
		const poll = makeEmail({ id: 'poll', voteOptions: ['Approve'] });
		const view = render(ReadingPane, {
			email: selected, emails: [selected, poll], mailboxes: [], currentRole: null,
			actions: acts({ onVoteResponse }),
		});
		const vote = view.getByRole('button', { name: 'Approve' });
		expect(vote).toBeDisabled();
		await fireEvent.click(vote);
		expect(onVoteResponse).not.toHaveBeenCalled();
		await view.rerender({ email: poll });
		await fireEvent.click(view.getByRole('button', { name: 'Approve' }));
		expect(onVoteResponse).toHaveBeenCalledExactlyOnceWith('Approve');
	});

	it('renders a download anchor per non-previewable attachment (href + download + filename)', () => {
		// A non-previewable type (zip) stays a download <a>; image/PDF now open a preview
		// dialog (covered in the "attachment preview" describe below).
		const { container } = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: [{ blobId: 'sha1', name: 'archive.zip', type: 'application/zip', disposition: 'attachment', size: 2048 }],
			}),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
			accountId: 'acc1',
		});
		const chip = container.querySelector('a.sj-reading-body__attachment-chip');
		expect(chip).not.toBeNull();
		expect(chip?.getAttribute('href')).toContain('/jmap/download/acc1/sha1/');
		expect(chip?.hasAttribute('download')).toBe(true);
		expect(chip?.querySelector('.sj-reading-body__attachment-name')?.textContent).toBe('archive.zip');
	});

	it('renders one chip per attachment with its filename', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: [
					{ blobId: 's1', name: 'invoice-2384.pdf', disposition: 'attachment' },
					{ blobId: 's2', name: 'notes.txt', disposition: 'attachment' },
				],
			}),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
			accountId: 'acc1',
		});
		const names = container.querySelectorAll('.sj-reading-body__attachment-name');
		expect(names.length).toBe(2);
		expect(names[0].textContent).toBe('invoice-2384.pdf');
		expect(names[1].textContent).toBe('notes.txt');
	});

	it('keeps separate downloads for attachment parts sharing a blob', () => {
		const names = ['first.txt', 'second.txt'];
		const view = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: names.map(name => ({ blobId: 'shared', name, type: 'text/plain' })),
			}),
			mailboxes: [], currentRole: null, actions: acts(), accountId: 'acc1',
		});
		for (const name of names) {
			const link = view.getByRole('link', { name: `Download ${name}` });
			expect(link).toHaveAttribute('download', name);
			expect(link).toHaveAttribute('href', `/jmap/download/acc1/shared/${name}?type=application/octet-stream`);
		}
	});

	it('renders the "Save all" zip anchor only when there is more than one attachment', () => {
		const two = render(ReadingPane, {
			email: makeEmail({
				id: 'm42',
				hasAttachment: true,
				attachments: [
					{ blobId: 's1', name: 'a.pdf', disposition: 'attachment' },
					{ blobId: 's2', name: 'b.pdf', disposition: 'attachment' },
				],
			}),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
			accountId: 'acc1',
		});
		const saveAll = two.container.querySelector('a.sj-reading-body__attachment-saveall');
		expect(saveAll).not.toBeNull();
		expect(saveAll?.getAttribute('href')).toBe('/api/messages/m42/attachments.zip');
		expect(saveAll?.hasAttribute('download')).toBe(true);

		// A single attachment gets no "Save all" affordance.
		const one = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: [{ blobId: 's1', name: 'only.pdf', disposition: 'attachment' }],
			}),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
			accountId: 'acc1',
		});
		expect(one.container.querySelector('a.sj-reading-body__attachment-saveall')).toBeNull();
	});

	it('filters out inline attachments — only real attachments get chips', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: [
					{ blobId: 's1', name: 'real.pdf', disposition: 'attachment' },
					{ blobId: 's2', name: 'logo.png', disposition: 'inline' },
				],
			}),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
			accountId: 'acc1',
		});
		const chips = container.querySelectorAll('.sj-reading-body__attachment-chip');
		expect(chips.length).toBe(1);
		expect(container.querySelector('.sj-reading-body__attachment-name')?.textContent).toBe('real.pdf');
	});

	it('renders the HTML body in a locked-down sandbox="" srcdoc iframe (never src, never allow-*)', async () => {
		// Sanitization is now per-card (MessageCard owns it), so no sanitizedHTML prop —
		// the card sanitizes email.bodyHTML itself before rendering the srcdoc iframe.
		const { container } = render(ReadingPane, {
			email: makeEmail({ bodyHTML: '<p>x</p>' }),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});

		// Flip the Show-HTML toggle so the iframe branch actually mounts.
		const toggle = container.querySelector('.sj-reading-body__html-toggle') as HTMLButtonElement;
		expect(toggle).not.toBeNull();
		await fireEvent.click(toggle);

		const frame = container.querySelector('iframe[title="Email HTML content"]') as HTMLIFrameElement;
		expect(frame).not.toBeNull();
		// Sandbox must be exactly empty — any token is a loosening.
		expect(frame.getAttribute('sandbox')).toBe('');
		expect(frame.getAttribute('sandbox')).not.toContain('allow-scripts');
		expect(frame.getAttribute('sandbox')).not.toContain('allow-same-origin');
		// srcdoc (inline) not src (same-origin navigation).
		expect(frame.getAttribute('srcdoc')).not.toBeNull();
		expect(frame.getAttribute('src')).toBeNull();
	});

	it('reply textarea placeholder includes sender name', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail(),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});

		const textarea = container.querySelector('textarea') as HTMLTextAreaElement;
		expect(textarea).not.toBeNull();
		expect(textarea.placeholder).toContain('Alice Smith');
		expect(textarea.placeholder).not.toContain('{senderName}');
	});
});

describe('ReadingPane — conversation view (thread cards)', () => {
	it('renders one MessageCard per thread message, newest expanded, older collapsed', () => {
		const m1 = makeEmail({ id: 'm1', bodyText: 'body one', preview: 'prev one', receivedAt: '2026-06-14T10:00:00Z' });
		const m2 = makeEmail({ id: 'm2', bodyText: 'body two', preview: 'prev two', receivedAt: '2026-06-14T11:00:00Z' });
		const m3 = makeEmail({ id: 'm3', bodyText: 'body three', preview: 'prev three', receivedAt: '2026-06-14T12:00:00Z' });
		const { container } = render(ReadingPane, {
			email: m3, // context = newest
			emails: [m1, m2, m3], // ascending receivedAt
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});

		// Three cards.
		expect(container.querySelectorAll('.sj-msg-card').length).toBe(3);

		// Newest (m3) is expanded → its body text is present.
		expect(container.textContent).toContain('body three');

		// m1/m2 are collapsed → their body text is absent (only their preview shows).
		expect(container.textContent).not.toContain('body one');
		expect(container.textContent).not.toContain('body two');
		expect(container.textContent).toContain('prev one');
	});

	it('clicking a collapsed card header expands it and reveals its body', async () => {
		const m1 = makeEmail({ id: 'm1', bodyText: 'body one', preview: 'prev one', receivedAt: '2026-06-14T10:00:00Z' });
		const m2 = makeEmail({ id: 'm2', bodyText: 'body two', preview: 'prev two', receivedAt: '2026-06-14T12:00:00Z' });
		const { container, getByText } = render(ReadingPane, {
			email: m2,
			emails: [m1, m2],
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});

		expect(container.textContent).not.toContain('body one');

		// The collapsed m1 summary shows its preview; click it to expand.
		await fireEvent.click(getByText('prev one'));
		expect(container.textContent).toContain('body one');
	});

	it('falls back to a single card from the email prop when no emails are given', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ bodyText: 'solo body' }),
			mailboxes: [],
			currentRole: null,
			actions: acts(),
		});
		expect(container.querySelectorAll('.sj-msg-card').length).toBe(1);
		expect(container.textContent).toContain('solo body');
	});
});

describe('ReadingPane — A2 triage actions', () => {
	it('renders Reply all only when onReplyAll is provided and fires it', async () => {
		const noBtn = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(noBtn.container.querySelector('[aria-label="Reply all"]')).toBeNull();
		expect(noBtn.queryByRole('button', { name: 'More options' })).toBeNull();

		const onReplyAll = vi.fn();
		const { getByRole, findByRole } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts({ onReplyAll }),
		});
		const trigger = getByRole('button', { name: 'More options' });
		await fireEvent.click(trigger);
		const replyAllItem = await findByRole('menuitem', { name: 'Reply all' });
		await fireEvent.click(replyAllItem);
		expect(onReplyAll).toHaveBeenCalledOnce();
	});

	it('shows Mark unread for a read email and toggles to unread', async () => {
		const onToggleRead = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail({ keywords: { $seen: true } }),
			mailboxes: [], currentRole: null, actions: acts({ onToggleRead }),
		});
		const btn = container.querySelector('[aria-label="Mark unread"]') as HTMLButtonElement;
		expect(btn).not.toBeNull();
		await fireEvent.click(btn);
		expect(onToggleRead).toHaveBeenCalledWith(false);
	});

	it('shows Mark read for an unread email and toggles to read', async () => {
		const onToggleRead = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail({ keywords: {} }),
			mailboxes: [], currentRole: null, actions: acts({ onToggleRead }),
		});
		const btn = container.querySelector('[aria-label="Mark read"]') as HTMLButtonElement;
		expect(btn).not.toBeNull();
		await fireEvent.click(btn);
		expect(onToggleRead).toHaveBeenCalledWith(true);
	});

	it('opens the follow-up picker and forwards a due date', async () => {
		const onFollowUp = vi.fn();
		const { container, getByText } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts({ onFollowUp }),
		});
		const flagBtn = container.querySelector('[aria-label="Flag for follow-up"]') as HTMLButtonElement;
		expect(flagBtn).not.toBeNull();
		await fireEvent.click(flagBtn);
		await fireEvent.click(getByText('Today'));
		expect(onFollowUp).toHaveBeenCalledOnce();
		const sel = onFollowUp.mock.calls[0][0];
		expect(sel.dueAt instanceof Date).toBe(true);
	});

	it.each(['reminders.snooze', 'triage.follow_up'] as const)('closes %s when the selected message changes', async label => {
		const view = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts({ onFollowUp: vi.fn() }),
		});
		await fireEvent.click(view.getByRole('button', { name: t(label) }));
		expect(view.container.querySelector('.sj-reading-pane__snooze-dropdown')).toBeInTheDocument();
		await view.rerender({ email: makeEmail({ id: 'e2' }) });
		expect(view.container.querySelector('.sj-reading-pane__snooze-dropdown')).toBeNull();
	});

	it('shows a due-date chip when flagDueAt is set', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ flagDueAt: '2026-06-20T17:00:00Z' }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.querySelector('.sj-reading-body__followup-chip')).not.toBeNull();
	});

	it('renders a Block sender action only when onBlockSender is provided and fires it', async () => {
		const noBtn = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(noBtn.container.querySelector('[aria-label="Block sender"]')).toBeNull();

		const onBlockSender = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts({ onBlockSender }),
		});
		const btn = container.querySelector('[aria-label="Block sender"]') as HTMLButtonElement;
		expect(btn).not.toBeNull();
		await fireEvent.click(btn);
		expect(onBlockSender).toHaveBeenCalledOnce();
	});

	it('renders quick steps and forwards apply', async () => {
		const onApplyQuickStep = vi.fn();
		const { getByText } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts({ onApplyQuickStep }),
			quickSteps: [{ id: '1', name: 'File it', icon: 'Zap', position: 0, actions: [{ type: 'mark_read' }] }],
		});
		await fireEvent.click(getByText('File it'));
		expect(onApplyQuickStep).toHaveBeenCalledWith('1');
	});
});

describe('ReadingPane — attachment preview (inline image/PDF)', () => {
	it('a previewable image renders a preview <button>, not a download anchor', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: [{ blobId: 'img1', name: 'photo.png', type: 'image/png', disposition: 'attachment', size: 1024 }],
			}),
			mailboxes: [], currentRole: null, actions: acts(), accountId: 'acc1',
		});
		expect(container.querySelector('button.sj-reading-body__attachment-chip')).not.toBeNull();
		expect(container.querySelector('a.sj-reading-body__attachment-chip')).toBeNull();
	});

	it('clicking an image chip opens a dialog with an <img> at the inline URL (no ?type); footer keeps the download', async () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: [{ blobId: 'img1', name: 'photo.png', type: 'image/png', disposition: 'attachment' }],
			}),
			mailboxes: [], currentRole: null, actions: acts(), accountId: 'acc1',
		});
		await fireEvent.click(container.querySelector('button.sj-reading-body__attachment-chip') as HTMLButtonElement);

		const img = container.querySelector('.sj-attachment-preview__img') as HTMLImageElement;
		expect(img).not.toBeNull();
		expect(img.getAttribute('src')).toBe('/jmap/download/acc1/img1/photo.png');
		expect(img.getAttribute('src')).not.toContain('?type');

		const dl = container.querySelector('.sj-attachment-preview__download') as HTMLAnchorElement;
		expect(dl).not.toBeNull();
		expect(dl.getAttribute('href')).toBe('/jmap/download/acc1/img1/photo.png?type=application/octet-stream');
		expect(dl.hasAttribute('download')).toBe(true);
	});

	it('a previewable PDF opens a same-origin iframe kept sandbox="" at the inline URL', async () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: [{ blobId: 'pdf1', name: 'doc.pdf', type: 'application/pdf', disposition: 'attachment' }],
			}),
			mailboxes: [], currentRole: null, actions: acts(), accountId: 'acc1',
		});
		await fireEvent.click(container.querySelector('button.sj-reading-body__attachment-chip') as HTMLButtonElement);

		const frame = container.querySelector('iframe.sj-attachment-preview__frame') as HTMLIFrameElement;
		expect(frame).not.toBeNull();
		expect(frame.getAttribute('sandbox')).toBe('');
		expect(frame.getAttribute('src')).toBe('/jmap/download/acc1/pdf1/doc.pdf');
		expect(frame.getAttribute('src')).not.toContain('?type');
	});

	it('a non-previewable attachment stays a download anchor with the ?type override', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({
				hasAttachment: true,
				attachments: [{ blobId: 'z1', name: 'archive.zip', type: 'application/zip', disposition: 'attachment' }],
			}),
			mailboxes: [], currentRole: null, actions: acts(), accountId: 'acc1',
		});
		const anchor = container.querySelector('a.sj-reading-body__attachment-chip') as HTMLAnchorElement;
		expect(anchor).not.toBeNull();
		expect(anchor.getAttribute('href')).toContain('?type=application/octet-stream');
		expect(container.querySelector('button.sj-reading-body__attachment-chip')).toBeNull();
	});
});

describe('ReadingPane — email → task (Feature 4)', () => {
	it('renders a Create task action only when onCreateTask is provided and fires it', async () => {
		const noBtn = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(noBtn.container.querySelector('[aria-label="Create task"]')).toBeNull();

		const onCreateTask = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts({ onCreateTask }),
		});
		const btn = container.querySelector('[aria-label="Create task"]') as HTMLButtonElement;
		expect(btn).not.toBeNull();
		await fireEvent.click(btn);
		expect(onCreateTask).toHaveBeenCalledOnce();
	});
});

describe('ReadingPane sensitivity', () => {
	const email = makeEmail({
		receivedAt: '2024-06-15',
		sensitivity: 'confidential',
		attachments: [
			{ blobId: 'zip', name: 'data.zip', type: 'application/zip', size: 123 },
			{ blobId: 'pdf', name: 'doc.pdf', type: 'application/pdf', size: 234 },
		],
	});
	const props = () => ({ email, accountId: 'acc', mailboxes: [], currentRole: null, actions: acts() });
	afterEach(() => {
		e5ui.__resetForTests();
		vi.restoreAllMocks();
	});

	it('labels advisory mail without disabling any action', async () => {
		const input = props();
		const view = render(ReadingPane, input);
		expect(view.getByText('Confidential')).toBeVisible();
		expect(view.getByText(/Label only/)).toHaveTextContent('does not restrict forwarding, downloading or printing');
		await fireEvent.click(view.getByRole('button', { name: 'Forward' }));
		expect(input.actions.onForward).toHaveBeenCalledOnce();
		expect(view.getByRole('button', { name: 'Print' })).toBeEnabled();
		expect(view.container.querySelectorAll('a[download]')).toHaveLength(2);
	});

	it('blocks forward across different card and context policies, and refuses print at dispatch', async () => {
		const open = vi.spyOn(window, 'open').mockReturnValue(null);
		const input = props();
		const restricted = makeEmail({ id: 'other', receivedAt: '2024-06-15',
			sensitivityPolicy: { kind: 'enforceable', blocked: ['forward', 'print'] } });
		const view = render(ReadingPane, { ...input, email: restricted, emails: [restricted, email] });
		expect(view.getByText('Blocked here: Forward and Print')).toBeVisible();
		expect(view.getByText(/Webmail controls/)).toHaveTextContent('cannot replace server enforcement');
		expect(view.getByText(/Webmail controls/)).toHaveTextContent('Purview and OME protection are unavailable');
		for (const name of ['Forward', 'Print']) {
			const button = view.getByRole('button', { name });
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		printMessage(restricted);
		expect(open).not.toHaveBeenCalled();
		expect(input.actions.onForward).not.toHaveBeenCalled();
		expect(view.container.querySelectorAll('a[download]')).toHaveLength(2);
		await view.rerender({ ...input, emails: [email, restricted] });
		expect(view.getByRole('button', { name: 'Forward' })).toBeDisabled();
		expect(view.getByRole('button', { name: 'Print' })).toBeEnabled();
	});

	it('uses thread restrictions for deep links and selected restrictions for a partial card', async () => {
		const input = {
			...props(), actions: acts({ onApplyQuickStep: vi.fn() }),
			quickSteps: [{ id: '1', name: 'Send copy', icon: 'Zap', position: 0,
				actions: [{ type: 'mark_read' as const }, { type: 'forward_to' as const }] }],
		};
		const view = render(ReadingPane, {
			...input, emails: [{ ...email, sensitivityPolicy: { kind: 'enforceable', blocked: ['forward', 'print'] } }],
		});
		expect(view.getByRole('button', { name: 'Forward' })).toBeDisabled();
		expect(view.getByRole('button', { name: 'Print' })).toBeDisabled();
		expect(view.queryByText('Send copy')).toBeNull();
		await view.rerender({
			...input, email: { ...email, sensitivityPolicy: { kind: 'enforceable', blocked: ['download'] } }, emails: [email],
		});
		expect(view.getByText('Blocked here: Download')).toBeVisible();
		expect(view.container.querySelector('a[download], .sj-reading-body__attachment-chip')).toBeNull();
		expect(view.queryByText('Send copy')).toBeNull();
		await view.rerender({ ...input, emails: [email] });
		expect(view.getByText('Send copy')).toBeVisible();
	});

	it('revokes an open preview, direct links, ZIP and offline transfer controls on download restriction', async () => {
		const input = props();
		const view = render(ReadingPane, input);
		await fireEvent.click(view.getByRole('button', { name: 'Preview doc.pdf' }));
		expect(view.getByRole('dialog')).toBeVisible();
		const restricted = { ...email, sensitivityPolicy: { kind: 'enforceable', blocked: ['download'] } } satisfies Email;
		await view.rerender({ ...input, email: restricted });
		expect(view.getByText('Blocked here: Download')).toBeVisible();
		expect(view.queryByRole('dialog')).toBeNull();
		expect(view.container.querySelector('a[download], .sj-reading-body__attachment-chip')).toBeNull();
		expect(view.getByRole('button', { name: 'Forward' })).toBeEnabled();
		expect(view.getByRole('button', { name: 'Print' })).toBeEnabled();
		e5ui.setCacheActive(true);
		e5ui.durableTransferAvailable = true;
		e5ui.setTransferRow('acc:zip', { state: 'transferring', committedBytes: 40, totalBytes: 123 });
		await view.rerender(input);
		expect(view.getByTestId('e5-transfer-row')).toBeVisible();
		expect(view.getByTestId('e5-saveall-start')).toBeVisible();
		await view.rerender({ ...input, email: restricted });
		expect(view.queryByTestId('e5-transfer-row')).toBeNull();
		expect(view.queryByTestId('e5-saveall-start')).toBeNull();
		expect(view.queryByTestId('e5-saveall-retry')).toBeNull();
	});
});

describe('ReadingPane — print (Feature 2)', () => {
	it('renders a Print action that calls window.open when clicked', async () => {
		const openSpy = vi.spyOn(window, 'open').mockReturnValue(null);
		const { container } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
		});
		const btn = container.querySelector('[aria-label="Print"]') as HTMLButtonElement;
		expect(btn).not.toBeNull();
		await fireEvent.click(btn);
		expect(openSpy).toHaveBeenCalledWith('', '_blank');
		openSpy.mockRestore();
	});
});

describe('ReadingPane — read-receipt $effect (Track A MDN privacy)', () => {
	it('scopes expansion, sender details and read receipts to the mailbox even when IDs repeat', async () => {
		const onReadReceipt = vi.fn();
		const onMarkSeen = vi.fn();
		const email = makeEmail({ keywords: {}, readReceiptRequested: true });
		const view = render(ReadingPane, {
			accountId: '42', email, mailboxes: [], currentRole: null,
			actions: acts({ onReadReceipt, onMarkSeen }), readReceiptPolicy: 'ask',
		});
		await fireEvent.click(bannerButton(view.container, 'Send'));
		const sender = view.getByRole('button', { name: 'Sender details' });
		await view.rerender({ accountId: '77', email: makeEmail({ keywords: {}, readReceiptRequested: false }) });
		expect(view.getByRole('button', { name: 'Sender details' })).not.toBe(sender);
		expect(view.container.querySelector(bannerSelector)).toBeNull();
		expect(onMarkSeen).toHaveBeenCalledTimes(2);
		await view.rerender({ accountId: '42', email });
		expect(view.container.querySelector(bannerSelector)).toBeInTheDocument();
		expect(onMarkSeen).toHaveBeenCalledTimes(3);
		expect(onReadReceipt).toHaveBeenCalledExactlyOnceWith(true);
	});

	// The consent banner is a role="region" labelled by the privacy prompt string.
	const bannerSelector = '[role="region"][aria-label="Send a read receipt?"]';

	it('withdraws a pending receipt prompt when policy or request changes on the same message', async () => {
		const onReadReceipt = vi.fn();
		const email = makeEmail({ readReceiptRequested: true });
		const view = render(ReadingPane, {
			email, mailboxes: [], currentRole: null, actions: acts({ onReadReceipt }), readReceiptPolicy: 'ask',
		});
		expect(view.container.querySelector(bannerSelector)).toBeInTheDocument();
		await view.rerender({ readReceiptPolicy: 'never' });
		expect(view.container.querySelector(bannerSelector)).toBeNull();
		await view.rerender({ readReceiptPolicy: 'ask' });
		expect(view.container.querySelector(bannerSelector)).toBeInTheDocument();
		await view.rerender({ email: { ...email, readReceiptRequested: false } });
		expect(view.container.querySelector(bannerSelector)).toBeNull();
		expect(onReadReceipt).not.toHaveBeenCalled();
		await view.rerender({ email });
		await fireEvent.click(bannerButton(view.container, "Don't send"));
		await view.rerender({ readReceiptPolicy: 'always' });
		expect(onReadReceipt).toHaveBeenCalledExactlyOnceWith(false);
	});

	it('sends once when a receipt request arrives after the message opens', async () => {
		const onReadReceipt = vi.fn();
		const view = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null,
			actions: acts({ onReadReceipt }), readReceiptPolicy: 'always',
		});
		expect(onReadReceipt).not.toHaveBeenCalled();
		await view.rerender({ email: makeEmail({ readReceiptRequested: true }) });
		expect(onReadReceipt).toHaveBeenCalledExactlyOnceWith(true);
		await view.rerender({ readReceiptPolicy: 'ask' });
		expect(view.container.querySelector(bannerSelector)).toBeNull();
		await view.rerender({ readReceiptPolicy: 'always' });
		expect(onReadReceipt).toHaveBeenCalledTimes(1);
	});

	it("policy 'always' + receipt requested → auto-fires onReadReceipt(true), no banner", () => {
		const onReadReceipt = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail({ readReceiptRequested: true }),
			mailboxes: [], currentRole: null, actions: acts({ onReadReceipt }),
			readReceiptPolicy: 'always',
		});
		expect(onReadReceipt).toHaveBeenCalledTimes(1);
		expect(onReadReceipt).toHaveBeenCalledWith(true);
		expect(container.querySelector(bannerSelector)).toBeNull();
	});

	// Resolve a button by its visible text WITHIN the consent banner (the inline
	// reply also has a "Send", so scope to the banner region to avoid ambiguity).
	function bannerButton(container: HTMLElement, text: string): HTMLButtonElement {
		const banner = container.querySelector(bannerSelector) as HTMLElement;
		expect(banner).not.toBeNull();
		const btn = Array.from(banner.querySelectorAll('button')).find(
			(b) => b.textContent?.trim() === text,
		) as HTMLButtonElement | undefined;
		expect(btn, `banner button "${text}"`).not.toBeUndefined();
		return btn!;
	}

	it("policy 'ask' + receipt requested → shows consent banner, does NOT auto-fire until the user acts", async () => {
		const onReadReceipt = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail({ readReceiptRequested: true }),
			mailboxes: [], currentRole: null, actions: acts({ onReadReceipt }),
			readReceiptPolicy: 'ask',
		});
		// Banner is visible; nothing sent yet.
		expect(container.querySelector(bannerSelector)).not.toBeNull();
		expect(onReadReceipt).not.toHaveBeenCalled();

		// User opts in → onReadReceipt(true) fires and the banner closes.
		await fireEvent.click(bannerButton(container, 'Send'));
		expect(onReadReceipt).toHaveBeenCalledTimes(1);
		expect(onReadReceipt).toHaveBeenCalledWith(true);
		expect(container.querySelector(bannerSelector)).toBeNull();
	});

	it("policy 'ask' + receipt requested → 'Don't send' relays consent=false (recipient declines)", async () => {
		const onReadReceipt = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail({ readReceiptRequested: true }),
			mailboxes: [], currentRole: null, actions: acts({ onReadReceipt }),
			readReceiptPolicy: 'ask',
		});
		expect(onReadReceipt).not.toHaveBeenCalled();
		await fireEvent.click(bannerButton(container, "Don't send"));
		expect(onReadReceipt).toHaveBeenCalledTimes(1);
		expect(onReadReceipt).toHaveBeenCalledWith(false);
		expect(container.querySelector(bannerSelector)).toBeNull();
	});

	it("policy 'never' + receipt requested → never fires onReadReceipt, no banner", () => {
		const onReadReceipt = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail({ readReceiptRequested: true }),
			mailboxes: [], currentRole: null, actions: acts({ onReadReceipt }),
			readReceiptPolicy: 'never',
		});
		expect(onReadReceipt).not.toHaveBeenCalled();
		expect(container.querySelector(bannerSelector)).toBeNull();
	});

	it('no receipt requested → never fires and shows no banner regardless of policy', () => {
		const onReadReceipt = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail({ readReceiptRequested: false }),
			mailboxes: [], currentRole: null, actions: acts({ onReadReceipt }),
			readReceiptPolicy: 'always',
		});
		expect(onReadReceipt).not.toHaveBeenCalled();
		expect(container.querySelector(bannerSelector)).toBeNull();
	});
});

describe('ReadingPane — S/MIME verdict badge (A10)', () => {
	it('renders "Verified sender" text for a valid-verdict email', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ smimeStatus: 'valid', smimeSignerCn: 'ACME Corp' }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).toContain('Verified sender');
	});

	it('renders the signer CN after the verified text', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ smimeStatus: 'valid', smimeSignerCn: 'ACME Corp' }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).toContain('ACME Corp');
	});

	it('renders signer email when CN is absent', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ smimeStatus: 'valid', smimeSignerEmail: 'certs@acme.com' }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).toContain('certs@acme.com');
	});

	it('renders "Signed — signature not verified" for an untrusted email', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ smimeStatus: 'untrusted' }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).toContain('Signed — signature not verified');
		expect(container.textContent).not.toContain('Verified sender');
	});

	it('renders "Signed — signature not verified" for an invalid email', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ smimeStatus: 'invalid' }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).toContain('Signed — signature not verified');
	});

	it('does NOT render a verified badge for an invalid-verdict email', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ smimeStatus: 'invalid' }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).not.toContain('Verified sender');
	});

	it('renders no S/MIME badge when smimeStatus is absent', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ smimeStatus: undefined }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.querySelector('.sj-reading-body__smime-badge')).toBeNull();
	});

	it('verified badge has the --verified modifier class', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ smimeStatus: 'valid' }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		const badge = container.querySelector('.sj-reading-body__smime-badge--verified');
		expect(badge).not.toBeNull();
	});
});

describe('ReadingPane — encrypted read states (D-F1 / D-F4 Lock idiom)', () => {
	const ciphertext = makeEmail({
		receivedAt: '2024-06-15', cryptoType: 'smime-encrypted', decryptState: 'decrypted',
		subject: 'secret subject', bodyText: 'secret body', preview: 'secret preview',
		smimeStatus: 'valid', smimeSignerCn: 'secret signer',
		bodyHTML: '<p>residual html</p>', attachments: [
			{ name: 'secret.pdf', type: 'application/pdf', blobId: 'private' },
			{ name: 'secret.zip', type: 'application/zip', blobId: 'archive' },
		],
	});

	it('revokes the open document, attachments and print on mailbox change', async () => {
		const open = vi.spyOn(window, 'open').mockReturnValue(null);
		const workspace = new AbortController();
		const email = protectRead(ciphertext, '42', workspace.signal);
		const input = { email, accountId: '42', mailboxes: [], currentRole: null, actions: acts() };
		const view = render(ReadingPane, input);
		expect(view.container).toHaveTextContent('secret body');
		expect(view.container).not.toHaveTextContent('residual html');
		expect(view.container.querySelector('a[download]')).toBeVisible();
		await fireEvent.click(view.getByRole('button', { name: 'Print' }));
		expect(open).toHaveBeenCalledTimes(1);
		await fireEvent.click(view.getByText('secret.pdf'));
		expect(view.getByRole('dialog')).toBeVisible();
		workspace.abort();
		await tick();
		expect(view.queryByRole('dialog')).toBeNull();
		expect(view.container).not.toHaveTextContent('secret');
		expect(view.container.querySelector('a[download],iframe')).toBeNull();
		expect(view.getByRole('button', { name: 'Print' })).toBeDisabled();
		expect(printMessage(email, '42')).toMatchObject({ operation: 'export', code: 'unauthorized' });
		expect(open).toHaveBeenCalledTimes(1);
		open.mockRestore();
	});

	it.each(['no_key', 'wrong_key', 'error', 'decrypted'] as const)('blocks unbound %s even when content is present', async decryptState => {
		const email = { ...ciphertext, decryptState };
		const input = { email, accountId: '43', mailboxes: [], currentRole: null, actions: acts() };
		const view = render(ReadingPane, input);
		expect(view.getByText(/attachment downloads and export/).closest('[role="status"]')).toBeVisible();
		expect(view.container).not.toHaveTextContent('secret');
		expect(view.container.querySelector('a[download],iframe,.sj-reading-body__attachment-chip')).toBeNull();
		expect(view.getByRole('button', { name: 'Print' })).toBeDisabled();
		expect(view.queryByText('Inspect delivery')).toBeNull();
		await view.rerender({ ...input, emails: [email, makeEmail({ id: '2' })] });
		expect(view.container).not.toHaveTextContent('secret');
	});

	it('decrypted: renders a Lock "Encrypted" chip AND the decrypted body', () => {
		const { container } = render(ReadingPane, {
			accountId: '42', email: protectRead(makeEmail({
				cryptoType: 'smime-encrypted', decryptState: 'decrypted',
				bodyText: 'the decrypted body',
			}), '42', new AbortController().signal),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		const chip = container.querySelector('.sj-reading-body__smime-badge--encrypted');
		expect(chip).not.toBeNull();
		expect(chip?.textContent).toContain('Encrypted');
		expect(container.textContent).toContain('the decrypted body');
	});

	it('signed + encrypted: shows BOTH the verified ShieldCheck badge and the Lock chip', () => {
		const { container } = render(ReadingPane, {
			accountId: '42', email: protectRead(makeEmail({
				smimeStatus: 'valid', cryptoType: 'smime-encrypted', decryptState: 'decrypted',
				bodyText: 'signed and encrypted body',
			}), '42', new AbortController().signal),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.querySelector('.sj-reading-body__smime-badge--verified')).not.toBeNull();
		expect(container.querySelector('.sj-reading-body__smime-badge--encrypted')).not.toBeNull();
	});

	it('no_key: renders the calm copy + the Settings link, NO body, NO error styling', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({
				cryptoType: 'smime-encrypted', decryptState: 'no_key',
				bodyText: undefined, preview: 'leaked?',
			}),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).toContain("Your private key isn't on the server");
		expect(container.textContent).toContain('Go to Settings → Security');
		// Calm, never red/error styling.
		expect(container.querySelector('.sj-reading-body__decrypt-state--error')).toBeNull();
		// The plaintext preview must NOT be rendered as the body.
		expect(container.textContent).not.toContain('leaked?');
	});

	it('wrong_key: renders the "certificate you no longer have" copy', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ cryptoType: 'smime-encrypted', decryptState: 'wrong_key', bodyText: undefined }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).toContain('certificate you no longer have');
	});

	it('error: renders the calm try-again copy', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail({ cryptoType: 'smime-encrypted', decryptState: 'error', bodyText: undefined }),
			mailboxes: [], currentRole: null, actions: acts(),
		});
		expect(container.textContent).toContain('could not be opened right now');
	});
});

describe('ReadingPane — Recall (Task 1)', () => {
	it('shows a Recall button when currentRole is sent and onRecall is given', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [],
			currentRole: 'sent', actions: acts({ onRecall: vi.fn() }),
		});
		expect(container.querySelector('[aria-label="Recall"]')).not.toBeNull();
	});

	it('does NOT show Recall in the inbox', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [],
			currentRole: 'inbox', actions: acts({ onRecall: vi.fn() }),
		});
		expect(container.querySelector('[aria-label="Recall"]')).toBeNull();
	});

	it('does NOT show Recall when onRecall is absent (even in Sent)', () => {
		const { container } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [],
			currentRole: 'sent', actions: acts(),
		});
		expect(container.querySelector('[aria-label="Recall"]')).toBeNull();
	});

	it('fires onRecall when clicked', async () => {
		const onRecall = vi.fn();
		const { container } = render(ReadingPane, {
			email: makeEmail(), mailboxes: [],
			currentRole: 'sent', actions: acts({ onRecall }),
		});
		const btn = container.querySelector('[aria-label="Recall"]') as HTMLButtonElement;
		expect(btn).not.toBeNull();
		await fireEvent.click(btn);
		expect(onRecall).toHaveBeenCalledOnce();
	});

	// --- MAM watermark overlay integration ---
	describe('WatermarkOverlay mount', () => {
		beforeEach(() => {
			vi.mocked(isNative).mockReturnValue(false);
			offline.watermarkEnabled = false;
		});

		it('renders the tiled identity stamp when native + watermarkEnabled', () => {
			vi.mocked(isNative).mockReturnValue(true);
			offline.watermarkEnabled = true;
			const { getAllByText } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null,
				userEmail: 'user@test.example',
				actions: acts(),
			});
			// Tiled overlay: more than one stamp span with the user email.
			expect(getAllByText(/user@test\.example/).length).toBeGreaterThan(1);
		});

		it('renders nothing when watermarkEnabled is false (even in native)', () => {
			vi.mocked(isNative).mockReturnValue(true);
			offline.watermarkEnabled = false;
			const { queryByText } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null,
				userEmail: 'user@test.example',
				actions: acts(),
			});
			expect(queryByText(/user@test\.example/)).toBeNull();
		});

		it('renders nothing when not native (plain browser)', () => {
			vi.mocked(isNative).mockReturnValue(false);
			offline.watermarkEnabled = true;
			const { queryByText } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null,
				userEmail: 'user@test.example',
				actions: acts(),
			});
			expect(queryByText(/user@test\.example/)).toBeNull();
		});
	});

	// --- Copilot assist menu (WAVE-5 #7): Summarize + Translate merged into ONE
	// Sparkles menu, plain-text result, "Show original" for translation, error
	// copy mirrored per mode. ---
	describe('Copilot assist menu (WAVE-5 #7)', () => {
		afterEach(() => {
			jmapSession.set(null);
			vi.mocked(assistComplete).mockReset();
		});

		it('offers Summarize and Translate as items of ONE menu (not sibling icons)', async () => {
			const { getByRole, findByRole } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			await fireEvent.click(getByRole('button', { name: 'Assist' }));
			expect(await findByRole('menuitem', { name: 'Summarize' })).toBeTruthy();
			expect(await findByRole('menuitem', { name: 'Translate' })).toBeTruthy();
		});

		it('Translate renders a plain-text result with a "Show original" affordance', async () => {
			vi.mocked(assistComplete).mockResolvedValue('Bonjour');
			const { getByRole, findByRole, findByText } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			await fireEvent.click(getByRole('button', { name: 'Assist' }));
			await fireEvent.click(await findByRole('menuitem', { name: 'Translate' }));

			expect(await findByText('Bonjour')).toBeTruthy();
			// Prompt targets the UI locale (no picker) — plain text only, never HTML.
			expect(assistComplete).toHaveBeenCalledWith(
				[{ role: 'user', content: expect.stringContaining('Translate this email') }],
				expect.anything(),
			);
			expect(await findByRole('button', { name: 'Show original' })).toBeTruthy();
		});

		it('Summarize still works standalone through the same menu', async () => {
			vi.mocked(assistComplete).mockResolvedValue('Point one. Point two.');
			const { getByRole, findByRole, findByText, queryByRole } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			await fireEvent.click(getByRole('button', { name: 'Assist' }));
			await fireEvent.click(await findByRole('menuitem', { name: 'Summarize' }));

			expect(await findByText('Point one. Point two.')).toBeTruthy();
			// Summarize has no "Show original" toggle (only translation does).
			expect(queryByRole('button', { name: 'Show original' })).toBeNull();
		});

		it('keeps a dismissed completion from replacing a newer translation', async () => {
			const late = Promise.withResolvers<string>();
			vi.mocked(assistComplete).mockReturnValueOnce(late.promise).mockResolvedValueOnce('Current translation');
			const view = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			const run = async (name: string) => {
				await fireEvent.click(view.getByRole('button', { name: 'Assist' }));
				await fireEvent.click(await view.findByRole('menuitem', { name }));
			};
			await run('Summarize');
			const dismiss = t('mail.summarize_dismiss');
			await fireEvent.click(view.getByRole('button', { name: dismiss }));
			expect(view.queryByRole('button', { name: dismiss })).toBeNull();
			await run('Translate');
			expect(await view.findByText('Current translation')).toBeInTheDocument();
			late.resolve('Old summary');
			await late.promise;
			await tick();
			expect(view.queryByText('Old summary')).toBeNull();
			expect(view.getByText('Current translation')).toBeInTheDocument();
		});

		it('rejects oversized UTF-8 prompts for both summary and smart replies before dispatch', async () => {
			const view = render(ReadingPane, {
				email: makeEmail({ bodyText: '界'.repeat(180_000) }), mailboxes: [], currentRole: null, actions: acts(),
			});
			await fireEvent.focus(view.container.querySelector('textarea')!);
			await fireEvent.click(view.getByRole('button', { name: 'Assist' }));
			await fireEvent.click(await view.findByRole('menuitem', { name: 'Summarize' }));
			expect(view.getByText(t('mail.assist_too_long'))).toBeInTheDocument();
			expect(assistComplete).not.toHaveBeenCalled();
		});

		it('mirrors the failure copy per mode (translate vs summarize)', async () => {
			vi.mocked(assistComplete).mockRejectedValue(new Error('boom'));
			const { getByRole, findByRole, findByText } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			await fireEvent.click(getByRole('button', { name: 'Assist' }));
			await fireEvent.click(await findByRole('menuitem', { name: 'Translate' }));
			expect(await findByText('Could not translate this email. Try again.')).toBeTruthy();
		});
	});

	// --- Smart-reply quick-response chips (#14): 1-tap suggested replies under a
	// received message, generated via the existing assist provider. ---
	describe('smart-reply chips (#14)', () => {
		afterEach(() => {
			jmapSession.set(null);
			vi.mocked(assistComplete).mockReset();
		});

		it('renders 3 chips on reply focus and fills the textarea on click', async () => {
			vi.mocked(assistComplete).mockResolvedValue('Sounds good\n- Will do\n3. Thanks!');
			const { container, findAllByRole } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			const textarea = container.querySelector('textarea') as HTMLTextAreaElement;
			await fireEvent.focus(textarea);
			const chips = await findAllByRole('button', { name: /Use suggested reply/ });
			expect(chips).toHaveLength(3);
			await fireEvent.click(chips[0]);
			expect(textarea.value).toBe('Sounds good');
		});

		it('preserves times, percentages and signed amounts when removing list markers', async () => {
			vi.mocked(assistComplete).mockResolvedValue('10:30 works\n2) 100% agreed\n- "-5 is fine"');
			const view = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			const input = view.container.querySelector('textarea')!;
			await fireEvent.focus(input);
			const chips = await view.findAllByRole('button', { name: /Use suggested reply/ });
			expect(chips.map(chip => chip.textContent?.trim())).toEqual(['10:30 works', '100% agreed', '-5 is fine']);
			await fireEvent.click(chips[0]);
			expect(input).toHaveValue('10:30 works');
		});

		it('shares a pending suggestion lookup across refocus and ignores it after an edit', async () => {
			const late = Promise.withResolvers<string>();
			vi.mocked(assistComplete).mockReturnValueOnce(late.promise).mockResolvedValueOnce('Current');
			const view = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			const input = view.container.querySelector('textarea')!;
			await fireEvent.focus(input);
			await fireEvent.blur(input);
			await view.rerender({ email: makeEmail(), actions: acts() });
			await fireEvent.focus(input);
			expect(assistComplete).toHaveBeenCalledOnce();
			await fireEvent.input(input, { target: { value: 'Draft' } });
			await fireEvent.input(input, { target: { value: '' } });
			await fireEvent.blur(input);
			await fireEvent.focus(input);
			const chip = await view.findByRole('button', { name: /Use suggested reply/ });
			late.resolve('Stale');
			await late.promise;
			await tick();
			expect(chip).toBeInTheDocument();
			expect(chip).toHaveTextContent('Current');
			await fireEvent.input(input, { target: { value: 'My reply' } });
			await view.rerender({ email: makeEmail(), actions: acts() });
			expect(view.queryByRole('button', { name: /Use suggested reply/ })).toBeNull();
			expect(input).toHaveValue('My reply');
		});

		it.each([true, false])('protects the draft on access revocation (suggestions pending %s)', async pending => {
			const result = Promise.withResolvers<string>();
			vi.mocked(assistComplete).mockReturnValueOnce(result.promise);
			const view = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			const input = view.container.querySelector('textarea')!;
			await fireEvent.focus(input);
			expect(assistComplete).toHaveBeenCalledOnce();
			if (!pending) {
				result.resolve('Suggested');
				await view.findByRole('button', { name: /Use suggested reply/ });
			}
			await fireEvent.input(input, { target: { value: 'My reply' } });
			await view.rerender({ composeDisabled: true, composeDisabledReason: 'Read only' });
			if (pending) result.resolve('Suggested');
			await result.promise;
			await tick();
			expect(input).toBeDisabled();
			expect(view.queryByRole('button', { name: /Use suggested reply/ })).toBeNull();
			expect(input).toHaveValue('My reply');
			if (pending) {
				await view.rerender({ composeDisabled: false });
				expect(view.queryByRole('button', { name: /Use suggested reply/ })).toBeNull();
			}
		});

		it('deduplicates normalized suggestions before rendering the three keyed chips', async () => {
			vi.mocked(assistComplete).mockResolvedValue('Yes\n- Yes\n2. Later\nNo');
			const view = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			await fireEvent.focus(view.container.querySelector('textarea')!);
			const chips = await view.findAllByRole('button', { name: /Use suggested reply/ });
			expect(chips.map(chip => chip.textContent?.trim())).toEqual(['Yes', 'Later', 'No']);
		});

		it('renders no chips and does not throw when assist rejects', async () => {
			vi.mocked(assistComplete).mockRejectedValue(new Error('boom'));
			const { container, queryAllByRole } = render(ReadingPane, {
				email: makeEmail(), mailboxes: [], currentRole: null, actions: acts(),
			});
			const textarea = container.querySelector('textarea') as HTMLTextAreaElement;
			await fireEvent.focus(textarea);
			await Promise.resolve();
			await Promise.resolve();
			expect(queryAllByRole('button', { name: /Use suggested reply/ })).toHaveLength(0);
		});
	});

	describe('CommandBar roving toolbar & overflow (#739)', () => {
		it('renders toolbar with role="toolbar", single Tab stop, and roving ArrowRight/ArrowLeft/Home/End navigation', async () => {
			const { getByRole } = render(ReadingPane, {
				email: makeEmail(),
				mailboxes: [],
				currentRole: null,
				actions: acts({ onToggleRead: vi.fn(), onCreateTask: vi.fn(), onCreateRule: vi.fn() }),
			});

			const toolbar = getByRole('toolbar', { name: 'Message actions' });
			expect(toolbar).toBeInTheDocument();

			const buttons = Array.from(toolbar.querySelectorAll('button'));
			const tabStops = buttons.filter((b) => b.getAttribute('tabindex') === '0');
			expect(tabStops).toHaveLength(1);
			expect(tabStops[0]).toHaveAccessibleName('Archive');

			tabStops[0].focus();
			await fireEvent.keyDown(tabStops[0], { key: 'ArrowRight' });
			const snoozeBtn = getByRole('button', { name: 'Snooze' });
			expect(snoozeBtn).toHaveFocus();
			expect(snoozeBtn).toHaveAttribute('tabindex', '0');

			await fireEvent.keyDown(snoozeBtn, { key: 'End' });
			const starBtn = getByRole('button', { name: 'Star' });
			expect(starBtn).toHaveFocus();

			await fireEvent.keyDown(starBtn, { key: 'Home' });
			expect(getByRole('button', { name: 'Archive' })).toHaveFocus();
		});

		it('collapses lower-priority actions into overflow Menu when toolbarMaxWidth is narrow', async () => {
			const onCreateRule = vi.fn();
			const { getByRole, findByRole } = render(ReadingPane, {
				email: makeEmail(),
				mailboxes: [],
				currentRole: null,
				toolbarMaxWidth: 160,
				actions: acts({ onCreateRule, onMute: vi.fn(), onCreateTask: vi.fn() }),
			});

			const toolbar = getByRole('toolbar', { name: 'Message actions' });
			expect(within(toolbar).getByRole('button', { name: 'Archive' })).toBeInTheDocument();
			expect(within(toolbar).queryByRole('button', { name: 'Create rule' })).toBeNull();

			const overflowTrigger = within(toolbar).getByRole('button', { name: 'More actions' });
			await fireEvent.click(overflowTrigger);
			const ruleItem = await findByRole('menuitem', { name: 'Create rule' });
			await fireEvent.click(ruleItem);
			expect(onCreateRule).toHaveBeenCalledTimes(1);
		});
	});
});

describe('#756 inline reply outcomes', () => {
	it.each([true, false])('offers only the wired Send and Schedule actions (read-only %s)', async composeDisabled => {
		const onSendReply = vi.fn();
		const onScheduleReply = vi.fn();
		const view = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, composeDisabled, composeDisabledReason: 'Read only',
			actions: acts({ onSendReply, onScheduleReply }),
		});
		const reply = within(view.container.querySelector<HTMLElement>('.sj-reading-body__reply')!);
		expect(reply.queryByRole('button', { name: 'Attach' })).toBeNull();
		expect(reply.getAllByRole('button')).toHaveLength(2);
		expect(reply.getByRole('button', { name: 'Send' })).toBeDisabled();
		const input = reply.getByRole('textbox');
		if (composeDisabled) {
			expect(input).toBeDisabled();
			expect(reply.getByRole('button', { name: 'Read only' })).toBeDisabled();
			await fireEvent.keyDown(input, { key: 'Enter', ctrlKey: true });
		} else {
			await fireEvent.input(input, { target: { value: 'Unsent reply' } });
			expect(reply.getByRole('button', { name: 'Schedule send' })).toBeEnabled();
			expect(reply.getByRole('button', { name: 'Send' })).toBeEnabled();
			expect(input).toHaveValue('Unsent reply');
		}
		expect(onSendReply).not.toHaveBeenCalled();
		expect(onScheduleReply).not.toHaveBeenCalled();
	});

	function open(id: string, onSendReply: ReadingPaneActions['onSendReply']) {
		const view = render(ReadingPane, {
			email: makeEmail({ id }), mailboxes: [], currentRole: null, actions: acts({ onSendReply }),
		});
		const input = view.container.querySelector('textarea')!;
		const send = within(view.container).getByRole('button', { name: /^Send$/ });
		return { input, send, unmount: view.unmount };
	}

	it.each(['accepted', 'held', 'queued', 'unknown', 'draft', 'failed'] as const)(
		'clears only accepted or committed text after %s',
		async (outcome) => {
			const { input, send } = open('reply-' + outcome, async () => outcome);
			await fireEvent.input(input, { target: { value: 'keep until accepted' } });
			await fireEvent.click(send);
			expect(input.value).toBe(['accepted', 'held', 'queued'].includes(outcome) ? '' : 'keep until accepted');
			if (outcome === 'unknown' || outcome === 'queued') {
				await fireEvent.input(input, { target: { value: 'another edit' } });
				expect(send).toBeDisabled();
			}
		},
	);

	it('hands off verbatim plain text only when an expanded reply session opens', async () => {
		const text = '  <b>literal</b>\nsecond line  ';
		const schedule = vi.fn<(body: string) => number | null>().mockReturnValue(null);
		const view = render(ReadingPane, {
			email: makeEmail(), mailboxes: [], currentRole: null, actions: acts({ onScheduleReply: schedule }),
		});
		const input = view.container.querySelector('textarea')!;
		const button = view.getByRole('button', { name: 'Schedule send' });
		try {
			await fireEvent.input(input, { target: { value: text } });
			await fireEvent.click(button);
			expect(input.value).toBe(text);
			schedule.mockImplementation(body => composeStore.open({ replyTo: 'e1', expanded: true, body }));
			await fireEvent.click(button);
			expect(schedule).toHaveBeenLastCalledWith(text);
			expect(input.value).toBe('');
		} finally {
			composeStore.reset();
		}
	});

	it.each(['rejected', 'old editor', 'wrong id', 'wrong message', 'wrong mailbox', 'edited back', 'protected'])(
		'keeps the draft when the Schedule transfer is %s', async state => {
			const text = 'Keep this';
			const pending = Promise.withResolvers<number | null>();
			const schedule = vi.fn(() => pending.promise);
			const send = vi.fn();
			const props = {
				email: makeEmail(), accountId: '1', mailboxes: [], currentRole: null,
				actions: acts({ onScheduleReply: schedule, onSendReply: send }),
			};
			const view = render(ReadingPane, props);
			const input = view.container.querySelector('textarea')!;
			const button = view.getByRole('button', { name: 'Schedule send' });
			const opts = { replyTo: 'e1', expanded: true, body: text };
			try {
				const old = composeStore.open(opts);
				await fireEvent.input(input, { target: { value: text } });
				await fireEvent.click(button);
				await fireEvent.click(button);
				await fireEvent.keyDown(input, { key: 'Enter', metaKey: true });
				expect(schedule).toHaveBeenCalledOnce();
				expect(send).not.toHaveBeenCalled();
				if (state === 'edited back') {
					await fireEvent.input(input, { target: { value: 'changed' } });
					await fireEvent.input(input, { target: { value: text } });
				}
				if (state === 'protected') await view.rerender({ ...props, email: makeEmail({ cryptoType: 'smime-encrypted' }) });
				if (state === 'rejected') pending.reject(new Error('no editor'));
				else if (state === 'old editor') pending.resolve(old);
				else {
					const id = composeStore.open({
						...opts, ...(state === 'wrong message' && { replyTo: 'other' }),
						...(state === 'wrong mailbox' && { accountId: '2' }),
					});
					pending.resolve(state === 'wrong id' ? -1 : id);
				}
				await pending.promise.catch(() => null);
				await tick();
				expect(input).toHaveValue(text);
				if (state !== 'protected') expect(button).toBeEnabled();
			} finally {
				composeStore.reset();
			}
		},
	);

	it('ignores IME fallback and consumed inline send shortcuts', async () => {
		const reply = vi.fn(async () => 'accepted' as const);
		const { input } = open('ime', reply);
		await fireEvent.input(input, { target: { value: 'draft' } });
		await fireEvent.keyDown(input, { key: 'Enter', keyCode: 229, metaKey: true });
		await fireEvent.keyDown(input, { key: 'Enter', isComposing: true, ctrlKey: true });
		const consumed = new KeyboardEvent('keydown', { key: 'Enter', ctrlKey: true, bubbles: true, cancelable: true });
		consumed.preventDefault();
		input.dispatchEvent(consumed);
		expect(reply).not.toHaveBeenCalled();
		expect(input.value).toBe('draft');
	});

	it('shares one synchronous guard between Ctrl+Enter and click and preserves newer edits', async () => {
		let finish!: (v: 'accepted') => void;
		const sendReply = vi.fn(() => new Promise<'accepted'>((resolve) => { finish = resolve; }));
		const { input, send } = open('busy', sendReply);
		await fireEvent.input(input, { target: { value: 'first' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(sendReply).not.toHaveBeenCalled();
		const key = fireEvent.keyDown(input, { key: 'Enter', ctrlKey: true });
		const click = fireEvent.click(send);
		await Promise.all([key, click]);
		expect(sendReply).toHaveBeenCalledTimes(1);
		await fireEvent.input(input, { target: { value: 'edited while sending' } });
		finish('accepted');
		await vi.waitFor(() => expect(send).toBeEnabled());
		expect(input.value).toBe('edited while sending');
	});

	it('holds the initiating gesture across close and reopen until the first callback settles', async () => {
		let finish!: (v: 'failed') => void;
		const first = open('reopen', () => new Promise<'failed'>((resolve) => { finish = resolve; }));
		await fireEvent.input(first.input, { target: { value: 'old' } });
		await fireEvent.click(first.send);
		first.unmount();
		const retry = vi.fn(async () => 'accepted' as const);
		const second = open('reopen', retry);
		expect(second.input.value).toBe('');
		await fireEvent.input(second.input, { target: { value: 'new' } });
		await fireEvent.click(second.send);
		expect(retry).not.toHaveBeenCalled();
		finish('failed');
		await vi.waitFor(() => expect(second.send).toBeEnabled());
		expect(second.input.value).toBe('new');
	});
});

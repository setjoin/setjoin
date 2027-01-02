import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import type { OnlineArchiveMessage, OnlineArchiveSession } from '$lib/mail/onlineArchiveSearch';
import type { DlpOverrideInput, DlpOverrideReview } from '$lib/mail/dlpOverridePolicy';
import OnlineArchiveSearchPanel from './OnlineArchiveSearchPanel.svelte';
import DlpOverrideDialog from './DlpOverrideDialog.svelte';

const owner = { userId: 'member', accountId: 'work', primaryMailboxId: 'main' };
const source = {
	...owner, scope: 'online-archive', mailboxId: 'vault', retentionId: 'long-term',
	revision: 'r1', canRead: true, canRestore: false
} as const;
const session = { ...owner, scope: source.scope, generation: 3, source } satisfies OnlineArchiveSession;

function message(id: string, receivedOn: string, folderId: string, change: Partial<OnlineArchiveMessage> = {}) {
	return {
		...source, id, receivedOn, folderId, held: false, redacted: false,
		subject: 'Invoice ' + id, text: 'Receipt for ' + id, ...change
	};
}

const batch = {
	...source, generation: session.generation,
	folders: [{ id: 'tax', name: 'Tax' }, { id: 'travel', name: 'Travel' }],
	rows: [
		message('train', '2024-05-01', 'travel'),
		message('filing', '2024-06-02', 'tax', { text: '<b>Private filing</b>' }),
		message('hotel', '2024-06-01', 'travel'),
		message('held', '2024-06-03', 'tax', { held: true }),
		message('redacted', '2024-06-03', 'tax', { redacted: true }),
		message('hidden', '2024-06-03', 'tax', { canRead: false }),
		message('inbox', '2024-06-03', 'tax', { scope: 'primary', mailboxId: 'main' })
	]
};

const button = (name: string) => screen.getByRole('button', { name });
const query = () => screen.getByRole('searchbox', { name: 'Search subject or message' });
const status = () => screen.getByRole('status');
const type = (element: HTMLElement, value: string) => fireEvent.input(element, { target: { value } });

// jsdom dispatches the keys but omits native button activation.
async function activate(element: HTMLElement, key: 'Enter' | ' ') {
	expect(element).toBeInstanceOf(HTMLButtonElement);
	element.focus();
	expect(element).toHaveFocus();
	if (!await fireEvent.keyDown(element, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(element, { key })) return;
	await fireEvent.click(element);
}

async function search(text = 'invoice') {
	await type(query(), text);
	await activate(button('Search'), 'Enter');
}

describe('Online archive search', () => {
	it('labels the read-only scope and pages only through visible archive messages', async () => {
		render(OnlineArchiveSearchPanel, { session, batch, pageSize: 2 });
		expect(screen.getByRole('search', { name: 'Online archive' })).toBeInTheDocument();
		expect(screen.getByText('Online archive')).toBeVisible();
		expect(screen.getByText(/Retention lock · Read-only/)).toBeVisible();
		expect(status()).toHaveAttribute('aria-live', 'polite');
		await search(' INVOICE ');
		const results = screen.getByRole('list', { name: 'Archive results' });
		expect(within(results).getAllByRole('listitem')).toHaveLength(2);
		expect(within(results).getByText('<b>Private filing</b>')).toBeVisible();
		expect(status()).toHaveTextContent('1–2 of 3 messages');
		expect(button('Previous page')).toBeDisabled();
		await activate(button('Next page'), ' ');
		expect(status()).toHaveTextContent('3–3 of 3 messages');
		expect(screen.getByText('Invoice train')).toBeVisible();
		expect(screen.queryByText('Invoice filing')).toBeNull();
		expect(button('Next page')).toBeDisabled();
		await fireEvent.click(button('Previous page'));
		expect(screen.getByText('Invoice filing')).toBeVisible();
		expect(screen.queryByRole('button', { name: /restore/i })).toBeNull();
	});

	it('resets continuations across folders with roving keyboard focus and linked panels', async () => {
		render(OnlineArchiveSearchPanel, { session, batch, pageSize: 1 });
		await search();
		await fireEvent.click(button('Next page'));
		const folders = within(screen.getByRole('tablist', { name: 'Archive folders' }));
		const all = folders.getByRole('tab', { name: 'All folders', selected: true });
		await fireEvent.keyDown(all, { key: 'ArrowRight' });
		const tax = folders.getByRole('tab', { name: 'Tax', selected: true });
		expect(tax).toHaveFocus();
		expect(all).toHaveAttribute('tabindex', '-1');
		expect(tax).toHaveAttribute('aria-controls', screen.getByRole('tabpanel', { name: 'Tax' }).id);
		expect(status()).toHaveTextContent('1–1 of 1 message');
		expect(screen.getByText('Invoice filing')).toBeVisible();
		expect(screen.queryByRole('navigation')).toBeNull();
		await fireEvent.keyDown(tax, { key: 'End' });
		expect(folders.getByRole('tab', { name: 'Travel', selected: true })).toHaveFocus();
		expect(status()).toHaveTextContent('1–1 of 2 messages');
		expect(screen.getByText('Invoice hotel')).toBeVisible();
		await activate(all, ' ');
		await fireEvent.keyDown(all, { key: 'ArrowLeft' });
		expect(folders.getByRole('tab', { name: 'Travel', selected: true })).toHaveFocus();
	});

	it('keeps the archive query and folder on consumed or composing keys', async () => {
		render(OnlineArchiveSearchPanel, { session, batch });
		await search();
		const all = screen.getByRole('tab', { name: 'All folders', selected: true });
		for (const [target, key] of [[all, 'ArrowRight'], [query(), 'Escape']] as const) {
			await fireEvent.keyDown(target, { key, isComposing: true });
			await fireEvent.keyDown(target, { key, keyCode: 229 });
			const consumed = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
			consumed.preventDefault();
			target.dispatchEvent(consumed);
		}
		expect(query()).toHaveValue('invoice');
		expect(screen.getByRole('tab', { name: 'All folders', selected: true })).toBe(all);
	});

	it('validates filters, applies inclusive and exclusive dates, and clears on Escape', async () => {
		render(OnlineArchiveSearchPanel, { session, batch });
		await search('   ');
		expect(query()).toHaveAttribute('aria-invalid', 'true');
		expect(query()).toHaveAccessibleDescription(/Enter a search term/);
		const from = screen.getByLabelText('Received from');
		const before = screen.getByLabelText('Before');
		await type(from, '2024-06-01');
		await type(before, '2024-06-01');
		await search();
		expect(before).toHaveAccessibleDescription(/start date earlier/);
		await type(before, '2024-06-02');
		await fireEvent.click(button('Search'));
		expect(status()).toHaveTextContent('1–1 of 1 message');
		expect(screen.getByText('Invoice hotel')).toBeVisible();
		await search('missing');
		expect(status()).toHaveTextContent('No matching messages');
		await fireEvent.keyDown(query(), { key: 'Escape' });
		expect(query()).toHaveValue('');
		expect(from).toHaveValue('');
		expect(before).toHaveValue('');
		expect(screen.queryByRole('tablist')).toBeNull();
	});

	it('drops results, folders, counts and draft filters on revocation or a changed snapshot', async () => {
		const view = render(OnlineArchiveSearchPanel, { session, batch, pageSize: 1 });
		await search();
		await view.rerender({ session: { ...session, source: { ...source, canRead: false } } });
		expect(query()).toBeDisabled();
		expect(query()).toHaveValue('');
		expect(button('Search')).toBeDisabled();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(status()).not.toHaveTextContent('of 3');
		await view.rerender({ session });
		expect(screen.queryByText('Invoice filing')).toBeNull();
		await search();
		await view.rerender({ session: { ...session, generation: 4 } });
		expect(screen.queryByRole('list')).toBeNull();
		await search();
		expect(status()).toHaveTextContent('Archive data changed');
	});

	it.each(['', 'tax'])('rejects an archive folder ID colliding with an existing tab %j', async id => {
		const folders = [...batch.folders, { id, name: 'Other' }];
		render(OnlineArchiveSearchPanel, { session, batch: { ...batch, folders } });
		expect(query()).toBeDisabled();
		await fireEvent.submit(screen.getByRole('search'));
		expect(status()).toHaveTextContent('Online archive unavailable');
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('declines a valid primary mailbox even when its rows would match', async () => {
		const primary = { ...source, scope: 'primary', mailboxId: 'main' } as const;
		render(OnlineArchiveSearchPanel, {
			session: { ...session, scope: primary.scope, source: primary },
			batch: { ...batch, ...primary }
		});
		expect(query()).toBeDisabled();
		await fireEvent.submit(screen.getByRole('search'));
		expect(status()).toHaveTextContent('Online archive unavailable');
		expect(screen.queryByRole('list')).toBeNull();
	});
});

const request = { requestId: 12, requesterId: 8, submissionFingerprint: 'draft-a', justification: '' };
const policy = { permitsException: true, authorizedReviewerId: 9, revision: 2 };
const input: DlpOverrideInput = { request, policy, nowMs: 200, review: null };
const findings = [
	{ id: 'id', policy: 'Personal data', severity: 'high', description: 'Identity numbers in an attachment' },
	{ id: 'ext', policy: 'External sharing', severity: 'medium', description: 'Recipient outside the organization' }
] as const;
const reason = 'Required quarterly filing for the regulator.';
const justification = () => screen.getByRole('textbox', { name: 'Business justification' });
const confirm = () => button('Request override');
const dialogProps = () => ({ open: true, input, findings, onCancel: vi.fn(), onConfirm: vi.fn() });

describe('DLP override review', () => {
	it('shows named findings, validates trimmed length and submits one review request', async () => {
		const props = dialogProps();
		render(DlpOverrideDialog, props);
		const dialog = screen.getByRole('dialog', { name: 'Data loss prevention' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		const list = within(screen.getByRole('list', { name: 'Policy findings' }));
		expect(list.getByText('Personal data')).toBeVisible();
		expect(list.getByText('High')).toBeVisible();
		expect(list.getByText('Medium')).toBeVisible();
		expect(justification()).toBeRequired();
		expect(confirm()).toBeDisabled();
		await type(justification(), '    ');
		expect(justification()).toHaveAccessibleDescription('Enter a justification.');
		await type(justification(), ' 123456789 ');
		expect(justification()).toHaveAttribute('aria-invalid', 'true');
		expect(justification()).toHaveAccessibleDescription(/at least 10/);
		await type(justification(), 'x'.repeat(501));
		expect(justification()).toHaveAccessibleDescription(/at most 500/);
		await fireEvent.click(confirm());
		expect(props.onConfirm).not.toHaveBeenCalled();
		await type(justification(), '  ' + reason + '  ');
		await activate(confirm(), 'Enter');
		expect(props.onConfirm).toHaveBeenCalledExactlyOnceWith({ ...request, justification: reason }, policy.revision);
		expect(status()).toHaveTextContent('The message has not been sent');
		expect(confirm()).toBeDisabled();
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('traps focus, cancels with Escape or the button and clears drafts on reopening', async () => {
		const props = dialogProps();
		const view = render(DlpOverrideDialog, props);
		const dialog = screen.getByRole('dialog');
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(button('Cancel')).toHaveFocus();
		await type(justification(), reason);
		await fireEvent.keyDown(justification(), { key: 'Escape' });
		expect(props.onCancel).toHaveBeenCalledOnce();
		await view.rerender({ open: false });
		expect(screen.queryByRole('dialog')).toBeNull();
		await view.rerender({ open: true });
		expect(justification()).toHaveValue('');
		await activate(button('Cancel'), ' ');
		expect(props.onCancel).toHaveBeenCalledTimes(2);
		expect(props.onConfirm).not.toHaveBeenCalled();
	});

	it('enforces fail-closed policy, hard-block findings, read-only and revoked review states', async () => {
		const props = dialogProps();
		const view = render(DlpOverrideDialog, { ...props, input: { ...input, policy: null } });
		expect(status()).toHaveTextContent('Hard block');
		expect(confirm()).toBeDisabled();
		await view.rerender({ input, findings: [{ ...findings[0], hardBlock: true }] });
		expect(status()).toHaveTextContent('Hard block');
		expect(screen.queryByRole('textbox')).toBeNull();
		await view.rerender({ findings, readOnly: true });
		expect(status()).toHaveTextContent('Read-only');
		await view.rerender({ readOnly: false });
		await type(justification(), reason);
		const review: DlpOverrideReview = {
			request: { ...request, justification: reason }, reviewerId: 9, authority: 'dlp-override',
			decisionId: 3, status: 'revoked', policyRevision: 2, decidedAtMs: 100, expiresAtMs: 300
		};
		await view.rerender({ input: { ...input, review } });
		expect(status()).toHaveTextContent('revoked');
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(confirm());
		await view.rerender({ input: { ...input, request: review.request, review: { ...review, status: 'approved' } } });
		expect(status()).toHaveTextContent('Sending remains blocked');
		expect(confirm()).toBeDisabled();
		expect(props.onConfirm).not.toHaveBeenCalled();
	});

	it.each([
		{ id: findings[0].id },
		{ severity: 'unknown' },
		{ hardBlock: 0 },
	])('withdraws the review draft for invalid findings %o', async invalid => {
		const props = dialogProps();
		const view = render(DlpOverrideDialog, props);
		await type(justification(), reason);
		expect(confirm()).toBeEnabled();
		const malformed = [findings[0], { ...findings[1], ...invalid }] as unknown as typeof findings;
		await view.rerender({ findings: malformed });
		expect(status()).toHaveTextContent('findings or submission are unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(confirm()).toBeDisabled();
		await fireEvent.click(confirm());
		expect(props.onConfirm).not.toHaveBeenCalled();
		await view.rerender({ findings });
		expect(justification()).toHaveValue('');
	});

	it('discards justification on policy revision and prevents self-review', async () => {
		const props = dialogProps();
		const view = render(DlpOverrideDialog, props);
		await type(justification(), '0123456789');
		expect(confirm()).toBeEnabled();
		await view.rerender({ input: { ...input, policy: { ...policy, revision: 3 } } });
		expect(justification()).toHaveValue('');
		expect(confirm()).toBeDisabled();
		await type(justification(), reason);
		await view.rerender({
			input: { ...input, policy: { ...policy, authorizedReviewerId: request.requesterId } }
		});
		expect(status()).toHaveTextContent('A separate authorized DLP reviewer is required');
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(confirm());
		expect(props.onConfirm).not.toHaveBeenCalled();
	});

	it('rechecks the submission and hard blocks changed in place before requesting review', async () => {
		const props = dialogProps();
		const submission = { ...request };
		const finding = { ...findings[0], hardBlock: false };
		render(DlpOverrideDialog, { ...props, input: { ...input, request: submission }, findings: [finding] });
		await type(justification(), reason);
		submission.submissionFingerprint = 'draft-b';
		await fireEvent.click(confirm());
		expect(props.onConfirm).not.toHaveBeenCalled();
		expect(justification()).toHaveValue('');
		expect(confirm()).toBeDisabled();

		await type(justification(), reason);
		finding.hardBlock = true;
		await fireEvent.click(confirm());
		expect(props.onConfirm).not.toHaveBeenCalled();
		expect(status()).toHaveTextContent('Hard block');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(confirm()).toBeDisabled();
	});

	it('prevents duplicate requests and ignores late failure after a submission changes', async () => {
		const props = dialogProps();
		const pending = Promise.withResolvers<void>();
		props.onConfirm.mockReturnValueOnce(pending.promise);
		const view = render(DlpOverrideDialog, props);
		await type(justification(), reason);
		await fireEvent.click(confirm());
		expect(confirm()).toBeDisabled();
		expect(button('Cancel')).toBeDisabled();
		await fireEvent.click(confirm());
		expect(props.onConfirm).toHaveBeenCalledOnce();
		await view.rerender({ input: { ...input, request: { ...request, submissionFingerprint: 'draft-b' } } });
		expect(justification()).toHaveValue('');
		pending.reject(new Error('Late failure'));
		await type(justification(), reason);
		expect(screen.queryByRole('alert')).toBeNull();
		props.onConfirm.mockRejectedValueOnce(new Error('Submission failed'));
		await fireEvent.click(confirm());
		expect(screen.getByRole('alert')).toHaveTextContent('Could not request review');
		expect(justification()).toHaveValue(reason);
		expect(confirm()).toBeEnabled();
	});
});

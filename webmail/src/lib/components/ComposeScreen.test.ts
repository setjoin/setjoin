import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { stubFetchRoutes } from '$lib/test-utils';
import { tick } from 'svelte';
import { SvelteDate } from 'svelte/reactivity';
import { setLocale, t } from '$lib/i18n';
import type { emailSubmissionSet, MailWriteResult } from '$lib/jmap/offline-client';
import { endMailLogin, updateMailIdentity } from '$lib/offline/personalSession';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Email, JmapMethodResponse, JmapResponse, JmapSession } from '$lib/types/jmap';
import { composeStore } from '$lib/stores/compose';
import { jmapSession } from '$lib/stores/session';
import { authenticated, user } from '$lib/stores/auth';
import { captureDraftSnapshotBeforeRedirect, purgeDraftSnapshot, readValidDraftSnapshotForOwner } from '$lib/stores/draftRecovery';
import { getSendCount, recordSend, suggestRecipients } from '$lib/utils/contactRanking';
import { assistComplete, emailGet, emailSubmissionCancel, jmapCall, loadSession, mailboxGet, putBlob, sha256Hex } from '$lib/jmap/client';
import type { DelegatedAccount } from '$lib/jmap/client';
import { ComposeStore } from '$lib/stores/composeStore.svelte';
import { beginSend, MailWriteIssue } from '$lib/stores/mailWrite';
import { get } from 'svelte/store';
import { clearToasts, toasts } from '$lib/components/ui';
import ComposeScreen from './ComposeScreen.svelte';
import ComposeDock from './ComposeDock.svelte';
import SignaturesPage from '../../routes/settings/signatures/+page.svelte';

const usableCert = { isDefault: false, issuedAt: '2024-06-14', expiresAt: '2024-06-16' };

// Capture the email create payload so the plain-text-only HTML-drop is asserted at
// the JMAP boundary (the load-bearing behavior). Mocks are file-wide but inert for
// the render-only tests (they never reach handleSend).
const emailSetMock = vi.fn(async (
	create: Record<string, unknown> | null,
	_update?: Record<string, unknown> | null,
	_destroy?: string[] | null,
	_accountId?: string | null,
): Promise<JmapMethodResponse | MailWriteResult> => {
	void create;
	return { created: { 'email-1': { id: 'eid-1' } }, notCreated: {} };
});
function pendingReceipt(emailId: string, sendAt = new Date(Date.now() + 30_000).toISOString()) {
	return { id: emailId, emailId, undoStatus: 'pending', sendAt };
}

function sharedLease(messageId: string, finalSenderAddress: string, receivedAt = '2024-06-15T00:00:00Z') {
	return {
		accountId: '9200', id: 'shared-session', messageId, receivedAt, finalSenderAddress,
		contentRevision: '1', leaseEpoch: '1', leaseHolderUserId: '19',
		leaseExpiresAt: new Date(Date.now() + 120_000).toISOString(),
	};
}

const emailSubmissionSetMock = vi.fn(
	async (..._args: Parameters<typeof emailSubmissionSet>): Promise<JmapMethodResponse | MailWriteResult> => {
		return { created: { 'sub-1': { id: 'sid-1' } } };
	}
);
const getDelegatedAccountsMock = vi.hoisted(
	() => vi.fn<() => Promise<DelegatedAccount[]>>(async () => []),
);

function writeResult(response: object) {
	return 'kind' in response || 'offline' in response ? response : { kind: 'online', response };
}
vi.mock('$lib/jmap/offline-client', () => ({
	mailWriteOnline: () => true,
	emailSet: (...args: unknown[]) => emailSetMock(...(args as Parameters<typeof emailSetMock>)).then(writeResult),
	emailSubmissionSet: (...args: Parameters<typeof emailSubmissionSet>) => emailSubmissionSetMock(...args).then(writeResult),
}));

vi.mock('$lib/jmap/client', async (orig) => {
	const actual = (await orig()) as Record<string, unknown>;
	return {
		...actual,
		loadSession: vi.fn(async () => ({})),
		mailboxGet: vi.fn(async () => [{ id: 'drafts-mb', role: 'drafts', name: 'Drafts' }]),
		jmapCall: vi.fn<typeof jmapCall>(async ([[method, , id]]): Promise<JmapResponse> => {
			if (method !== 'EmailTemplate/list') throw new Error('Unexpected compose method: ' + method);
			return { methodResponses: [[method, { list: [] }, id]] };
		}),
		emailGet: vi.fn(async () => []),
		galSearch: vi.fn(async () => []),
		contactQuery: vi.fn(async () => ({ ids: [] })),
		contactGet: vi.fn(async () => []),
		uploadBlob: vi.fn(async () => ({ blobId: 'b1', size: 1 })),
		sha256Hex: vi.fn(),
		putBlob: vi.fn(),
		emailSubmissionCancel: vi.fn(async () => ({ cancelled: true })),
		assistComplete: vi.fn(async () => ''),
		getDelegatedAccounts: getDelegatedAccountsMock,
	};
});

function lastEmailCreatePayload(): {
	bodyValues?: Record<string, unknown>;
	from?: Array<{ email: string }>;
} | undefined {
	const calls = emailSetMock.mock.calls;
	for (let i = calls.length - 1; i >= 0; i--) {
		const create = calls[i][0] as Record<string, { bodyValues?: Record<string, unknown> }> | null;
		if (create && create['email-1']) return create['email-1'];
	}
	return undefined;
}

function openCompose(opts = {}) {
	composeStore.open(opts);
}

function closeCompose() {
	// Multi-compose: reset ALL sessions so none leak across tests.
	composeStore.reset();
}

function setExternalLabels(enabled: boolean) {
	jmapSession.set({
		effectiveCapabilities: {
			apps: {},
			features: { external_labels: enabled },
		},
	} as never);
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((done, fail) => { resolve = done; reject = fail; });
	return { promise, resolve, reject };
}

function replyDiscovery(primary = '71'): JmapSession {
	const name = 'alice@test.local';
	return {
		apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: 'fixture', username: name,
		capabilities: {}, primaryAccounts: { 'urn:ietf:params:jmap:mail': primary },
		accounts: { [primary]: { name, isPersonal: true, accountCapabilities: {} } },
	};
}

function draftEmail(id: string, subject: string, bodyText: string, to = 'loaded@example.test') {
	return {
		id,
		from: [{ email: 'draft-sender@example.test' }],
		to: [{ email: to }],
		cc: [], bcc: [], replyTo: [], subject, bodyText,
		priority: 0, sensitivity: 'normal', readReceiptRequested: false,
		scheduledAt: null, voteOptions: [],
	} as never;
}

describe('ComposeScreen', () => {
	beforeEach(() => {
		closeCompose();
		jmapSession.set(null);
		user.set({ email: 'alice@test.local', isAdmin: false, hasMailbox: true });
		getDelegatedAccountsMock.mockReset();
		getDelegatedAccountsMock.mockResolvedValue([]);
		// Compose-open side-effect fetches; more-specific /auth/me/* before /auth/me.
		stubFetchRoutes([
			['/auth/me/smime/certs', { certs: [] }],
			['/auth/me/mailtips', { warnings: [] }],
			['/auth/me/dlp-check', { violated: false }],
			['/auth/me', { email: 'alice@test.local', delegates: [], aliases: [] }],
			['/api/settings/signatures-list', []],
			['/api/calendar/rooms', { rooms: [] }],
			['/jmap', { methodResponses: [] }],
		]);
	});

	afterEach(() => {
		// Different tests use the same synthetic server IDs in separate logins.
		endMailLogin();
		user.set(null);
	});
	describe('sensitivity', () => {
		beforeEach(() => {
			emailSetMock.mockClear();
			emailSubmissionSetMock.mockClear();
		});

		it('refuses protection, including keyboard send, until explicit reselection', async () => {
			openCompose({ to: 'a@example.test', cc: 'b@example.test', bcc: 'c@example.test', subject: 'Plan' });
			render(ComposeScreen);
			const picker = screen.getByRole('combobox', { name: 'Sensitivity' });
			const send = screen.getByRole('button', { name: 'Send' });
			await fireEvent.change(picker, { target: { value: 'restricted' } });
			expect(picker).toHaveValue('restricted');
			expect(picker).toHaveAccessibleDescription(/Restrictions not applied/);
			expect(screen.getByRole('alert')).toHaveTextContent('Server enforcement is unavailable');
			expect(screen.getByRole('alert')).toHaveTextContent('Recipient authorization could not be verified');
			expect(screen.getByRole('alert')).toHaveTextContent('Purview and OME');
			expect(send).toBeDisabled();
			await fireEvent.click(send);
			await fireEvent.keyDown(picker, { key: 'Enter', ctrlKey: true });
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.change(picker, { target: { value: 'confidential' } });
			expect(picker).toHaveAccessibleDescription(/Label only/);
			expect(send).toBeEnabled();
			await fireEvent.click(send);
			await waitFor(() => expect(emailSubmissionSetMock).toHaveBeenCalledOnce());
			expect(lastEmailCreatePayload()).toMatchObject({ sensitivity: 'confidential' });
		});

		it.each([
			{ blocked: ['forward'] }, { blocked: ['download'] }, { blocked: ['print'] },
			{ blocked: ['download', 'print'] },
		] as const)('omits original HTML, text and preview from editable replies for $blocked', async ({ blocked }) => {
			vi.mocked(emailGet).mockResolvedValueOnce([{
				id: 'original', mailboxIds: {}, from: [{ email: 'author@example.test' }],
				bodyText: 'Restricted text', bodyHTML: '<p>Restricted markup</p>', preview: 'Restricted preview',
				sensitivityPolicy: { kind: 'enforceable', blocked },
			}]);
			openCompose({ replyTo: 'original' });
			const view = render(ComposeScreen);
			await waitFor(() => expect(composeStore.collectLiveSnapshots()[0].to).toBe('author@example.test'));
			expect(view.container.querySelector('.tiptap-editor')).not.toHaveTextContent('Restricted');
			expect(composeStore.collectLiveSnapshots()[0].body).not.toContain('Restricted');
		});

		it('fills an unaddressed reply from every distinct Reply-To address in the full source', async () => {
			vi.mocked(emailGet).mockResolvedValueOnce([{
				id: 'original', mailboxIds: {}, from: [{ email: 'author@example.test' }],
				replyTo: [{ email: 'a@example.test' }, { email: 'b@example.test' }, { email: 'A@example.test' }],
			}]);
			openCompose({ replyTo: 'original' });
			render(ComposeScreen);
			await waitFor(() => expect(composeStore.collectLiveSnapshots()[0].to).toBe('a@example.test, b@example.test'));
		});

		it('keeps the advisory label on a newly fetched reply quote', async () => {
			vi.mocked(emailGet).mockResolvedValueOnce([{
				id: 'original', mailboxIds: {}, bodyText: 'Advisory text', sensitivity: 'private',
			}]);
			openCompose({ replyTo: 'original', to: 'author@example.test' });
			render(ComposeScreen);
			await waitFor(() => expect(composeStore.collectLiveSnapshots()[0].body).toContain('Advisory text'));
			expect(screen.getByRole('combobox', { name: 'Sensitivity' })).toHaveValue('private');
			expect(screen.getByRole('button', { name: 'Send' })).toBeEnabled();
		});

		it.each(['different message', 'edited selection'])('discards a stale reply source for a %s', async (reason) => {
			const pending = deferred<Awaited<ReturnType<typeof emailGet>>>();
			vi.mocked(emailGet).mockClear().mockReturnValueOnce(pending.promise);
			openCompose({ replyTo: 'original' });
			render(ComposeScreen);
			await waitFor(() => expect(emailGet).toHaveBeenCalledOnce());
			const changed = reason === 'edited selection';
			const picker = screen.getByRole('combobox', { name: 'Sensitivity' });
			if (changed) await fireEvent.change(picker, { target: { value: 'restricted' } });
			pending.resolve([{ id: changed ? 'original' : 'other', mailboxIds: {}, sensitivity: 'private', preview: 'Stale quote' }]);
			await pending.promise;
			await tick();
			expect(picker).toHaveValue(changed ? 'restricted' : 'normal');
			expect(composeStore.collectLiveSnapshots()[0].body).not.toContain('Stale quote');
		});

		it('records a change-only selection as a dirty edit and a refused recovery snapshot', async () => {
			openCompose({ subject: 'Plan' });
			render(ComposeScreen);
			const picker = screen.getByRole('combobox', { name: 'Sensitivity' });
			await fireEvent.change(picker, { target: { value: 'restricted' } });
			expect(composeStore.collectLiveSnapshots()[0].sensitivity).toBe('restricted');
			await fireEvent.keyDown(screen.getByTestId('compose-screen'), { key: 'Escape' });
			const dialog = screen.getByRole('dialog', { name: 'Unsaved draft' });
			expect(within(dialog).getByRole('button', { name: 'Save and close' })).toBeDisabled();
		});

		it('reports a late sensitivity refusal without suggesting an offline retry', async () => {
			const submit = vi.spyOn(ComposeStore.prototype, 'createAndSubmit')
				.mockRejectedValueOnce(new MailWriteIssue('unavailable', undefined, 'sensitivity'));
			try {
				openCompose({ subject: 'Plan', to: 'a@example.test' });
				render(ComposeScreen);
				await fireEvent.click(screen.getByRole('button', { name: 'Send' }));
				expect(await screen.findByText(t('sensitivity.unavailable'))).toBeVisible();
				expect(screen.queryByText(t('mail.write_offline'))).toBeNull();
				expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			} finally {
				submit.mockRestore();
			}
		});

		it('prevents a late draft load and scheduled submission from clearing the refusal', async () => {
			const editor = new ComposeStore();
			editor.to = 'a@example.test';
			editor.scheduledAt = '2024-06-15T10:00';
			const ticket = editor.beginHydration();
			editor.sensitivity = 'restricted';
			expect(editor.applyHydration(ticket, () => { editor.sensitivity = 'normal'; })).toBeNull();
			expect(editor.sensitivity).toBe('restricted');
			expect(() => editor.buildMsg(null)).toThrow();
			expect(() => editor.buildSubmission('id', '', 'custom', 30)).toThrow();
			expect(await editor.saveDraft(null)).toBe('skipped');
			await expect(editor.createAndSubmit(null, '', 'custom', 30)).rejects.toMatchObject({ reason: 'unavailable', code: 'sensitivity' });
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			expect(new ComposeStore().sensitivityRefusal).toBeNull();
		});
	});

	describe('dirty draft exit', () => {
		const originalSet = emailSetMock.getMockImplementation()!;
		const originalSubmit = emailSubmissionSetMock.getMockImplementation()!;
		let unmount: (() => void) | undefined;
		beforeEach(() => {
			vi.mocked(emailGet).mockReset();
			vi.mocked(emailGet).mockResolvedValue([]);
			emailSetMock.mockReset().mockImplementation(async (create, _update, destroy): Promise<JmapMethodResponse> => {
				if (destroy) return { destroyed: destroy };
				if (create?.['draft-1']) return { created: { 'draft-1': { id: 'saved-exit-draft' } } };
				return { created: { 'email-1': { id: 'staged-exit' } } };
			});
			emailSubmissionSetMock.mockClear();
		});
		afterEach(() => {
			unmount?.();
			unmount = undefined;
			closeCompose();
			vi.useRealTimers();
			emailSetMock.mockReset().mockImplementation(originalSet);
			emailSubmissionSetMock.mockReset().mockImplementation(originalSubmit);
		});
		async function mountDraft(draftId?: string) {
			if (draftId) {
				vi.mocked(emailGet).mockResolvedValueOnce([draftEmail(draftId, 'Server subject', 'Server body')]);
				openCompose({ draftId });
			} else {
				openCompose({ to: 'draft-recipient@example.test' });
			}
			unmount = render(ComposeScreen).unmount;
			await screen.findByLabelText('Subject');
			if (draftId) await waitFor(() => expect(screen.getByLabelText('Subject')).toHaveValue('Server subject'));
			await tick();
		}
		async function editDraft(subject: string, bodyText: string) {
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: subject } });
			const body = document.querySelector<HTMLElement>('.tiptap-editor');
			if (!body) throw new Error('Synthetic editor did not mount');
			const paragraph = document.createElement('p');
			paragraph.textContent = bodyText;
			body.replaceChildren(paragraph);
			await fireEvent.input(body, { inputType: 'insertText', data: bodyText });
			await tick();
			expect(body).toHaveTextContent(bodyText);
			expect(composeStore.collectLiveSnapshots()[0].body).toContain(bodyText);
		}
		it('guards an expanded reply as authored text before the first keystroke', async () => {
			openCompose({ replyTo: 'parent', expanded: true, to: 'sender@example.test',
				subject: 'Re: Plan', body: '<b>literal</b>\nsecond & third', omitReplyQuote: true });
			unmount = render(ComposeScreen).unmount;
			const body = document.querySelector('.tiptap-editor')!;
			await waitFor(() => expect(body.textContent).toContain('<b>literal</b>'));
			expect(body.querySelector('b,strong')).toBeNull();
			expect(body.innerHTML).toContain('<br>');
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await waitFor(() => expect(get(composeStore).sessions).toHaveLength(0));
			expect(emailSetMock.mock.calls[0][0]?.['draft-1']).toMatchObject({
				inReplyTo: 'parent', bodyValues: { html: { value: expect.stringContaining('&lt;b&gt;literal&lt;/b&gt;<br>second &amp; third') } }
			});
		});

		it('ignores composition fallback Enter and editor Escape without sending or closing', async () => {
			await mountDraft();
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Still composing' } });
			const editor = document.querySelector('.tiptap-editor')!;
			await fireEvent.keyDown(editor, { key: 'Escape', keyCode: 229 });
			await fireEvent.keyDown(screen.getByLabelText('Subject'), { key: 'Enter', ctrlKey: true, keyCode: 229 });
			expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull();
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it.each([
			{ kind: 'new', action: 'Escape', draftId: undefined },
			{ kind: 'existing', action: 'close', draftId: 'draft-exit-existing' },
		] as const)('prompts on immediate $action for a $kind draft and Keep editing preserves subject and body', async ({ draftId, action }) => {
			await mountDraft(draftId);
			await editDraft('Unsent subject', 'Unsent body');
			const compose = screen.getByTestId('compose-screen');
			if (action === 'Escape') await fireEvent.keyDown(compose, { key: 'Escape' });
			else await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			for (const name of ['Save and close', 'Keep editing', 'Minimize', 'Discard changes'])
				expect(within(prompt).getByRole('button', { name })).toBeInTheDocument();
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(screen.getByLabelText('Subject')).toHaveValue('Unsent subject');
			expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Unsent body');
			await waitFor(() => expect(compose.contains(document.activeElement)).toBe(true));
			expect(emailSetMock).not.toHaveBeenCalled();
		});
		it('minimizes and restores a dirty existing draft, then discards it without writing or deleting', async () => {
			await mountDraft('draft-exit-discard');
			await editDraft('Keep on minimize', 'Minimized body');
			await fireEvent.click(screen.getByLabelText('Close'));
			let prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Minimize' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(screen.getByTestId('compose-screen').style.display).toBe('none');
			composeStore.restore(get(composeStore).sessions[0].id);
			await tick();
			expect(screen.getByTestId('compose-screen').style.display).not.toBe('none');
			expect(screen.getByLabelText('Subject')).toHaveValue('Keep on minimize');
			expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Minimized body');
			await fireEvent.click(screen.getByLabelText('Close'));
			prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Discard changes' }));
			await waitFor(() => expect(screen.queryByTestId('compose-screen')).toBeNull());
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
		it('Save and close saves the captured draft once and closes without sending', async () => {
			await mountDraft();
			await editDraft('Save subject', 'Save body');
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await waitFor(() => expect(screen.queryByTestId('compose-screen')).toBeNull());
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			const [create, , destroy] = emailSetMock.mock.calls[0];
			expect(destroy).toBeNull();
			expect(JSON.stringify(create)).toContain('Save body');
			expect((create as Record<string, { subject: string }> | null)?.['draft-1']?.subject).toBe('Save subject');
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
		it('keeps a rejected Save and close actionable past 3s and retries to one close', async () => {
			await mountDraft();
			vi.useFakeTimers();
			await editDraft('Retry subject', 'Retry body');
			let attempts = 0;
			emailSetMock.mockImplementation(async () => {
				if (++attempts === 1) throw new Error('save unavailable');
				return { created: { 'draft-1': { id: 'saved-on-retry' } } };
			});
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = screen.getByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await vi.advanceTimersByTimeAsync(0);
			await tick();
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(prompt).toHaveTextContent(/could not be saved/i);
			expect(prompt).toHaveTextContent(/kept open/i);
			await vi.advanceTimersByTimeAsync(3000);
			const retry = within(prompt).getByRole('button', { name: 'Retry save' });
			expect(screen.getByLabelText('Subject')).toHaveValue('Retry subject');
			await fireEvent.click(retry);
			await vi.advanceTimersByTimeAsync(0);
			expect(emailSetMock).toHaveBeenCalledTimes(2);
			expect(screen.queryByTestId('compose-screen')).toBeNull();
			await vi.advanceTimersByTimeAsync(5000);
			expect(emailSetMock).toHaveBeenCalledTimes(2);
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
		it('focuses a safe prompt control, refuses an unknown write without repeating, and Escape closes only the prompt', async () => {
			await mountDraft();
			await editDraft('Unknown subject', 'Unknown body');
			emailSetMock.mockResolvedValueOnce({ kind: 'unknown' } as MailWriteResult);
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await waitFor(() => expect(prompt.contains(document.activeElement)).toBe(true));
			expect(document.activeElement).not.toBe(within(prompt).getByRole('button', { name: 'Discard changes' }));
			expect(document.activeElement).not.toBe(within(prompt).getByRole('button', { name: 'Save and close' }));
			await tick();
			expect(prompt.contains(document.activeElement)).toBe(true);
			const compose = screen.getByTestId('compose-screen');
			for (const repeat of [false, true]) await fireEvent.keyDown(compose, { key: 'Enter', ctrlKey: true, repeat });
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await waitFor(() => expect(prompt).toHaveTextContent(/could not be saved/i));
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(compose).toBeInTheDocument();
			expect(prompt).toHaveTextContent(/kept open/i);
			expect(within(prompt).queryByRole('button', { name: 'Retry save' })).toBeNull();
			expect(within(prompt).getByRole('button', { name: 'Save and close' })).toBeDisabled();
			await fireEvent.keyDown(prompt, { key: 'Escape' });
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(compose).toBeInTheDocument();
			expect(screen.getByLabelText('Subject')).toHaveValue('Unknown subject');
			expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Unknown body');
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
		it('keeps a changed editor open when an older Save and close acknowledgement arrives', async () => {
			await mountDraft();
			vi.useFakeTimers();
			await editDraft('Early leaving subject', 'Early leaving body');
			const acknowledged = deferred<JmapMethodResponse>();
			emailSetMock.mockClear().mockReturnValueOnce(acknowledged.promise);
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = screen.getByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await vi.advanceTimersByTimeAsync(0);
			await tick();
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Later subject' } });
			acknowledged.resolve({ created: { 'draft-1': { id: 'saved-late-exit' } } });
			await vi.advanceTimersByTimeAsync(0);
			await tick();
			expect(screen.getByTestId('compose-screen')).toBeInTheDocument();
			expect(screen.getByLabelText('Subject')).toHaveValue('Later subject');
			expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Early leaving body');
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
		it.each(['Keep editing', 'Minimize'] as const)('allows %s to withdraw a pending close without losing the draft', async (control) => {
			await mountDraft();
			vi.useFakeTimers();
			await editDraft('Pending exit subject', 'Pending exit body');
			const sessionRoot = screen.getByTestId('compose-screen');
			const sessionId = get(composeStore).sessions[0].id;
			const acknowledged = deferred<JmapMethodResponse>();
			emailSetMock.mockClear().mockReturnValueOnce(acknowledged.promise);
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = screen.getByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await vi.advanceTimersByTimeAsync(0);
			await tick();
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			const action = within(prompt).getByRole('button', { name: control });
			expect(within(prompt).getByRole('button', { name: 'Discard changes' })).toBeDisabled();
			expect(within(prompt).getByRole('button', { name: 'Save and close' })).toBeDisabled();
			expect(action).toBeEnabled();
			await fireEvent.click(action);
			await tick();
			expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull();
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			if (control === 'Minimize') {
				expect(sessionRoot.style.display).toBe('none');
				const docked = get(composeStore).sessions.find((item) => item.id === sessionId);
				expect(docked?.minimized).toBe(true);
			} else {
				expect(sessionRoot.style.display).not.toBe('none');
				await fireEvent.input(within(sessionRoot).getByLabelText('Subject'), { target: { value: 'Newer pending subject' } });
				await tick();
				expect(within(sessionRoot).getByLabelText('Subject')).toHaveValue('Newer pending subject');
			}
			acknowledged.resolve({ created: { 'draft-1': { id: 'saved-pending-exit' } } });
			await vi.advanceTimersByTimeAsync(0);
			await tick();
			expect(get(composeStore).sessions.some((item) => item.id === sessionId)).toBe(true);
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			if (control === 'Minimize') {
				composeStore.restore(sessionId);
				await tick();
				expect(sessionRoot.style.display).not.toBe('none');
			}
			expect(screen.getByLabelText('Subject')).toHaveValue(control === 'Minimize' ? 'Pending exit subject' : 'Newer pending subject');
			expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Pending exit body');
			expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull();
		});
		it('requires a fresh choice when the user reopens the prompt before a save settles', async () => {
			await mountDraft();
			vi.useFakeTimers();
			await editDraft('Same subject', 'Same body');
			const acknowledged = deferred<JmapMethodResponse>();
			emailSetMock.mockReturnValueOnce(acknowledged.promise);
			const close = () => fireEvent.click(screen.getByLabelText('Close'));
			await close();
			const prompt = () => within(screen.getByRole('dialog', { name: 'Unsaved draft' }));
			await fireEvent.click(prompt().getByRole('button', { name: 'Save and close' }));
			await vi.advanceTimersByTimeAsync(0);
			await fireEvent.click(prompt().getByRole('button', { name: 'Keep editing' }));
			await tick();
			expect(screen.getByRole('button', { name: 'Discard' })).toBeDisabled();
			await close();
			expect(prompt().getByRole('status')).toHaveTextContent('Saving draft');
			acknowledged.resolve({ created: { 'draft-1': { id: 'saved-while-reconsidering' } } });
			await vi.advanceTimersByTimeAsync(0);
			await tick();
			const save = prompt().getByRole('button', { name: 'Save and close' });
			expect(save).toBeEnabled();
			await fireEvent.click(save);
			expect(get(composeStore).sessions).toHaveLength(0);
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('restores and focuses a dirty minimized draft through tick while another compose stays mounted', async () => {
			await mountDraft('draft-exit-minimized-focus');
			await editDraft('Minimized dirty subject', 'Minimized dirty body');
			const dirtyScreen = screen.getByTestId('compose-screen');
			const dirtyId = get(composeStore).sessions[0].id;
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Minimize' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(dirtyScreen.style.display).toBe('none');
			openCompose({ to: 'other@example.test' });
			const firstUnmount = unmount;
			const next = get(composeStore).sessions.find((item) => item.id !== dirtyId);
			if (!next) throw new Error('Expected another open draft');
			const second = render(ComposeScreen, { props: { session: next } });
			unmount = () => {
				second.unmount();
				firstUnmount?.();
			};
			const secondScreen = await within(second.container).findByTestId('compose-screen');
			expect(secondScreen.style.display).not.toBe('none');
			composeStore.requestClose(dirtyId);
			const other = get(composeStore).sessions.find((item) => item.id === next.id);
			if (!other) throw new Error('The other draft was closed');
			await second.rerender({ session: other });
			await waitFor(() => {
				expect(dirtyScreen.style.display).not.toBe('none');
				expect(secondScreen.style.display).toBe('none');
				expect(screen.getByRole('dialog', { name: 'Unsaved draft' })).toBeInTheDocument();
			});
			const restoredPrompt = screen.getByRole('dialog', { name: 'Unsaved draft' });
			await waitFor(() => expect(restoredPrompt.contains(document.activeElement)).toBe(true));
			expect(document.activeElement).not.toBe(within(restoredPrompt).getByRole('button', { name: 'Discard changes' }));
			expect(document.activeElement).not.toBe(within(restoredPrompt).getByRole('button', { name: 'Save and close' }));
			await tick();
			expect(restoredPrompt.contains(document.activeElement)).toBe(true);
			expect(document.activeElement).not.toBe(within(restoredPrompt).getByRole('button', { name: 'Discard changes' }));
			expect(document.activeElement).not.toBe(within(restoredPrompt).getByRole('button', { name: 'Save and close' }));
			expect(within(dirtyScreen).getByLabelText('Subject')).toHaveValue('Minimized dirty subject');
			expect(dirtyScreen.querySelector('.tiptap-editor')).toHaveTextContent('Minimized dirty body');
			expect(secondScreen).toBeInTheDocument();
		});

		it('keeps an edited-to-empty draft open if there is nothing the saver can persist', async () => {
			openCompose();
			unmount = render(ComposeScreen).unmount;
			const subject = await screen.findByLabelText('Subject');
			await fireEvent.input(subject, { target: { value: 'Reconsidered' } });
			await fireEvent.input(subject, { target: { value: '' } });
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			expect(await within(prompt).findByRole('alert')).toHaveTextContent(/could not be saved/i);
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(screen.getByLabelText('Subject')).toHaveValue('');
		});

		it.each([
			{ field: 'Cc', value: 'cc-only@example.test' },
			{ field: 'Bcc', value: 'bcc-only@example.test' },
		])('keeps a $field-only draft editable after discovery fails and saves it on retry', async ({ field, value }) => {
			openCompose();
			unmount = render(ComposeScreen).unmount;
			await fireEvent.click(await screen.findByRole('button', { name: field }));
			const input = await screen.findByLabelText(field);
			await fireEvent.input(input, { target: { value } });
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			vi.mocked(loadSession).mockRejectedValueOnce(new Error('Draft discovery unavailable'));
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			expect(await within(prompt).findByRole('alert')).toHaveTextContent(/could not be saved/i);
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(screen.getByLabelText(field)).toHaveValue(value);

			await fireEvent.click(screen.getByLabelText('Close'));
			const retry = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(retry).getByRole('button', { name: 'Retry save' }));
			await waitFor(() => expect(screen.queryByTestId('compose-screen')).toBeNull());
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			const draft = emailSetMock.mock.calls[0][0]?.['draft-1'];
			expect(draft).toMatchObject({ to: [], [field.toLowerCase()]: [{ email: value }] });
			expect(draft).not.toHaveProperty(field === 'Cc' ? 'bcc' : 'cc');
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it.each([
			{ label: 'markup-only table', tool: 'Insert table', options: {} },
			{ label: 'single inline image', tool: 'Insert image', options: {} },
			{ label: 'inline image with a subject', tool: 'Insert image', options: { subject: 'Project chart' } },
			{ label: 'inline image with a recipient', tool: 'Insert image', options: { to: 'recipient@example.test' } },
		])('keeps $label recoverable when reopen cannot reconstruct the body', async ({ options, tool }) => {
			openCompose(options);
			unmount = render(ComposeScreen).unmount;
			const trigger = await screen.findByRole('button', { name: tool });
			await waitFor(() => expect(trigger).toBeEnabled());
			await fireEvent.click(trigger);
			const picker = within(await screen.findByRole('dialog', { name: tool }));
			if (tool === 'Insert image') {
				await fireEvent.input(picker.getByLabelText('Image URL'), { target: { value: 'https://images.example.test/chart.png' } });
				await fireEvent.input(picker.getByLabelText('Alt text'), { target: { value: 'Inline image' } });
			}
			await fireEvent.click(picker.getByRole('button', { name: 'Insert' }));
			const content = () => {
				if (tool === 'Insert image') expect(document.querySelector('.tiptap-editor img')).toHaveAttribute('alt', 'Inline image');
				else expect(document.querySelector('.tiptap-editor table')).toBeInTheDocument();
			};
			await waitFor(content);
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			expect(await within(prompt).findByRole('alert')).toHaveTextContent(/could not be saved/i);
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			if ('subject' in options) expect(screen.getByLabelText('Subject')).toHaveValue(options.subject);
			if ('to' in options) expect(screen.getByLabelText('To')).toHaveValue(options.to);
			content();
		});

		it('lets plain Escape close from the live body before autosave', async () => {
			await mountDraft();
			await editDraft('Short-lived edit', 'Type and leave from the editor');
			const body = document.querySelector<HTMLElement>('.tiptap-editor')!;
			body.focus();
			await fireEvent.keyDown(body, { key: 'Escape', code: 'Escape', keyCode: 27 });
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			expect(body).toHaveTextContent('Type and leave from the editor');
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('retains an attachment-only draft after an unsupported save', async () => {
			openCompose({ subject: 'Delete this', attachments: [
				{ name: 'synthetic.txt', blobId: 'b1', size: 3, type: 'text/plain' },
			] });
			unmount = render(ComposeScreen).unmount;
			await fireEvent.input(await screen.findByLabelText('Subject'), { target: { value: '' } });
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			expect(await within(prompt).findByRole('alert')).toHaveTextContent(/could not be saved/i);
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			expect(screen.getByText('synthetic.txt')).toBeVisible();
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('allows the innermost Escape owner and input composition to finish first', async () => {
			await mountDraft();
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Pending' } });
			const compose = screen.getByTestId('compose-screen');
			const { registerEscapeLayer } = await import('$lib/actions/focusTrap');
			const dismiss = vi.fn();
			const release = registerEscapeLayer(dismiss);
			try {
				await fireEvent.keyDown(compose, { key: 'Escape' });
				expect(dismiss).toHaveBeenCalledOnce();
				expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull();
			} finally { release(); }
			await fireEvent.keyDown(compose, { key: 'Escape', isComposing: true });
			expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull();
			await fireEvent.keyDown(compose, { key: 'Escape' });
			expect(await screen.findByRole('dialog', { name: 'Unsaved draft' })).toBeVisible();
			expect(emailSetMock).not.toHaveBeenCalled();
		});

		it('does not autosave an incomplete draft or silently close a failed attachment', async () => {
			openCompose({
				to: 'recipient@example.test',
				attachments: [{ name: 'failed.pdf', size: 4, type: 'application/pdf', blobId: '', uploadId: 'failed-1', status: 'failed', progress: 0 }],
			});
			unmount = render(ComposeScreen).unmount;
			await screen.findByLabelText('Subject');
			vi.useFakeTimers();
			await editDraft('Keep the attachment', 'Body with a failed attachment');
			await vi.advanceTimersByTimeAsync(5000);
			await tick();
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(screen.queryByText('Draft saved')).toBeNull();
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = screen.getByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			expect(within(prompt).getByRole('alert')).toHaveTextContent(/could not be saved/i);
			expect(emailSetMock).not.toHaveBeenCalled();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			expect(screen.getByText('failed.pdf', { exact: true })).toBeInTheDocument();
			expect(screen.getByLabelText('Subject')).toHaveValue('Keep the attachment');
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();

			await fireEvent.click(screen.getByRole('button', { name: 'Remove attachment failed.pdf' }));
			await fireEvent.click(screen.getByLabelText('Close'));
			const retry = screen.getByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(retry).getByRole('button', { name: 'Save and close' }));
			await vi.advanceTimersByTimeAsync(0);
			await tick();
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(emailSetMock.mock.calls[0][0]?.['draft-1']).toMatchObject({ subject: 'Keep the attachment' });
			expect(get(composeStore).sessions).toHaveLength(0);
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('keeps a large typed body after an overQuota draft rejection and retries manually', async () => {
			const bodyText = 'quota-safe/'.repeat(3200);
			await mountDraft();
			await editDraft('Quota subject', bodyText);
			emailSetMock.mockResolvedValueOnce({
				created: {},
				notCreated: { 'draft-1': { type: 'overQuota', description: 'private quota detail' } },
			});
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			expect(within(prompt).queryByRole('button', { name: 'Retry save' })).toBeNull();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			const alert = await within(prompt).findByRole('alert');
			expect(alert).toHaveTextContent(/could not be saved/i);
			expect(prompt).not.toHaveTextContent('private quota detail');
			expect(screen.getByTestId('compose-screen')).toBeInTheDocument();
			expect(screen.getByLabelText('Subject')).toHaveValue('Quota subject');
			expect(document.querySelector('.tiptap-editor')?.textContent).toBe(bodyText);
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(emailSetMock.mock.calls[0][2]).toBeNull();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			const retry = await within(prompt).findByRole('button', { name: 'Retry save' });
			await fireEvent.click(retry);
			await waitFor(() => expect(screen.queryByTestId('compose-screen')).toBeNull());
			expect(emailSetMock).toHaveBeenCalledTimes(2);
			expect(emailSetMock.mock.calls.map((call) => call[2])).toEqual([null, null]);
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
		it('blocks a denied shared exit without a retry or write and keeps the edit after Keep editing', async () => {
			getDelegatedAccountsMock.mockResolvedValue([]);
			openCompose({ accountId: '9200', to: 'sample@example.test' });
			unmount = render(ComposeScreen).unmount;
			await screen.findByLabelText('Subject');
			await editDraft('Denied shared subject', 'Denied shared body');
			await fireEvent.click(screen.getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await waitFor(() => expect(prompt).toHaveTextContent(/could not be saved/i));
			expect(within(prompt).queryByRole('button', { name: 'Retry save' })).toBeNull();
			expect(within(prompt).getByRole('button', { name: 'Save and close' })).toBeDisabled();
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(screen.getByLabelText('Subject')).toHaveValue('Denied shared subject');
			expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Denied shared body');
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
		it('opens the original shared draft before editing, renews it and recovers without losing local text', async ({ onTestFinished }) => {
			const team = 'team@example.test';
			const lease = sharedLease('original', team);
			const original = vi.mocked(jmapCall).getMockImplementation()!;
			onTestFinished(() => { vi.mocked(jmapCall).mockImplementation(original); });
			getDelegatedAccountsMock.mockResolvedValueOnce([{
				id: '9200', name: team, isReadOnly: false, grants: ['full_access', 'send_as'], sendAsAliases: [],
			}]);
			const pending = deferred<Awaited<ReturnType<typeof emailGet>>>();
			vi.mocked(emailGet).mockReturnValueOnce(pending.promise);
			let opens = 0;
			let renewals = 0;
			vi.mocked(jmapCall).mockClear().mockImplementation(async ([[method, , id]]): Promise<JmapResponse> => {
				if (method === 'EmailTemplate/list') return { methodResponses: [[method, { list: [] }, id]] };
				if (method === 'MailDraft/open') {
					opens++;
					if (opens === 1) throw new Error('Another editor holds the lease');
					const opened = { ...sharedLease('original', team), leaseEpoch: String(opens) };
					return { methodResponses: [[method, opened, id]] };
				}
				if (method === 'MailDraft/lease') {
					if (++renewals === 2) throw new Error('Lease expired');
					const renewed = { accountId: '9200', id: lease.id, leaseEpoch: '2', contentRevision: '1',
						leaseHolderUserId: '19', leaseExpiresAt: new SvelteDate(Date.now() + 120_000).toISOString() };
					return { methodResponses: [[method, renewed, id]] };
				}
				if (method === 'MailDraft/replace') {
					const next = { ...sharedLease('updated', team), leaseEpoch: '3', contentRevision: '2' };
					return { methodResponses: [[method, next, id]] };
				}
				throw new Error('Unexpected method');
			});
			openCompose({ accountId: '9200', draftId: 'original' });
			unmount = render(ComposeScreen).unmount;
			await waitFor(() => expect(screen.getByLabelText('From')).toHaveValue('s:9200:as'));
			vi.useFakeTimers();
			pending.resolve([{ id: lease.messageId, receivedAt: lease.receivedAt, mailboxIds: {},
				subject: 'Original', bodyText: 'Server text', from: [{ email: team }], to: [{ email: 'a@example.test' }] }]);
			await vi.advanceTimersByTimeAsync(0);
			expect(jmapCall).toHaveBeenCalledWith([['MailDraft/open', expect.objectContaining({
				accountId: '9200', messageId: 'original', receivedAt: lease.receivedAt, finalSenderAddress: team,
			}), expect.any(String)]]);
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
			expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBeNull();
			expect(emailSetMock).not.toHaveBeenCalled();
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			await vi.advanceTimersByTimeAsync(60_000);
			expect(jmapCall).toHaveBeenCalledWith([['MailDraft/lease', expect.objectContaining({
				accountId: '9200', action: 'renew', expectedEpoch: '2', id: lease.id,
			}), expect.any(String)]]);
			expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe('original');
			expect(screen.getByRole('button', { name: 'Send' })).toBeEnabled();
			await vi.advanceTimersByTimeAsync(59_000);
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Keep local edits' } });
			await vi.advanceTimersByTimeAsync(1000);
			expect(renewals).toBe(2);
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			await vi.advanceTimersByTimeAsync(5000);
			expect(jmapCall).toHaveBeenCalledWith([['MailDraft/replace', expect.objectContaining({
				id: lease.id, expectedEpoch: '3', baseRevision: '1', draft: expect.objectContaining({ subject: 'Keep local edits' }),
			}), expect.any(String)]]);
			expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe('updated');
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('keeps a shared draft without From in its draft-only mailbox after hydration', async () => {
			const team = 'team@example.test';
			getDelegatedAccountsMock.mockResolvedValueOnce([{
				id: '9200', name: team, isReadOnly: false, grants: ['full_access'], sendAsAliases: [],
			}]);
			const pending = Promise.withResolvers<Awaited<ReturnType<typeof emailGet>>>();
			vi.mocked(emailGet).mockReturnValueOnce(pending.promise);
			openCompose({ accountId: '9200', draftId: 'no-from' });
			unmount = render(ComposeScreen).unmount;
			await screen.findByText(t('compose.mailtip.no_send_as', { address: team }));
			const lease = sharedLease('no-from', team, '2030-01-01T00:00:00Z');
			vi.mocked(jmapCall).mockImplementationOnce(async ([[method, , id]]): Promise<JmapResponse> => ({ methodResponses: [[method, lease, id]] }));
			pending.resolve([{ id: 'no-from', subject: 'Shared subject', receivedAt: '2030-01-01T00:00:00Z', mailboxIds: {},
				keywords: { $draft: true }, replyParentId: '52' }]);
			await waitFor(() => expect(screen.getByLabelText('Subject')).toHaveValue('Shared subject'));
			await waitFor(() => expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({ accountId: '9200', from: team, editingDraftId: 'no-from' }));
			expect(composeStore.collectLiveSnapshots()[0]).not.toHaveProperty('replyTo');
			expect(vi.mocked(emailGet).mock.calls.at(-1)?.[1]).not.toContain('replyParentId');
			expect(screen.queryByRole('combobox', { name: t('compose.sentCopyFolder') })).toBeNull();
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
		});
		it.each([false, true])('saves a full_access draft and stops after a lease conflict (send_as = %s)', async (sendAs) => {
			const originalJmapCall = vi.mocked(jmapCall).getMockImplementation();
			const sharedAccount: DelegatedAccount = {
				id: '9200', name: 'team@example.test', isReadOnly: false,
				grants: sendAs ? ['full_access', 'send_as'] : ['full_access'], sendAsAliases: ['alias@example.test']
			};
			const session = sharedLease('saved-exit-draft', sharedAccount.name);
			try {
				getDelegatedAccountsMock.mockResolvedValueOnce([sharedAccount]);
				vi.mocked(mailboxGet).mockResolvedValueOnce([{
					id: 'drafts-mb', role: 'drafts', name: 'Drafts', myRights: { mayAddItems: true, maySubmit: sendAs }
				}]);
				vi.mocked(emailGet).mockResolvedValueOnce([{ id: session.messageId, receivedAt: session.receivedAt, mailboxIds: {} }]);
				vi.mocked(jmapCall).mockClear();
				vi.mocked(jmapCall).mockImplementation(async ([[method, , id]]): Promise<JmapResponse> => {
					if (method === 'EmailTemplate/list') return { methodResponses: [[method, { list: [] }, id]] };
					if (method === 'MailDraft/open') return { methodResponses: [[method, session, id]] };
					if (method === 'MailDraft/replace') {
						return { methodResponses: [[method, { type: 'conflict', description: 'Draft lease conflict' }, id]] };
					}
					throw new Error('Unexpected compose method: ' + method);
				});
				openCompose({ accountId: '9200', to: 'recipient@example.test' });
				unmount = render(ComposeScreen).unmount;
				const from = screen.getByLabelText('From') as HTMLSelectElement;
				if (sendAs) {
					await waitFor(() => expect(from).toHaveValue('s:9200:as'));
				} else {
					await screen.findByText(t('compose.mailtip.no_send_as', { address: sharedAccount.name }));
					expect(from).toHaveValue('');
					expect(Array.from(from.options).some(option => option.value.startsWith('s:'))).toBe(false);
					expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
				}
				// The lease starts only after a real acknowledged first save.
				vi.useFakeTimers();
				await editDraft('First subject', 'First body');
				if (!sendAs) {
					await fireEvent.keyDown(screen.getByTestId('compose-screen'), { key: 'Enter', ctrlKey: true });
					expect(emailSetMock).not.toHaveBeenCalled();
					expect(emailSubmissionSetMock).not.toHaveBeenCalled();
					expect(composeStore.collectLiveSnapshots()[0].delegateMode).toBeUndefined();
				}
				await vi.advanceTimersByTimeAsync(5000);
				vi.useRealTimers();
				expect(emailSetMock).toHaveBeenCalledTimes(1);
				expect(emailSetMock.mock.calls[0][0]?.['draft-1']).toMatchObject({ from: [{ email: sharedAccount.name }] });
				expect(emailSetMock.mock.calls[0][3]).toBe('9200');
				expect((screen.getByRole('button', { name: 'Send' }) as HTMLButtonElement).disabled).toBe(!sendAs);
				expect(vi.mocked(jmapCall).mock.calls.some(([calls]) => calls[0][0] === 'MailDraft/open')).toBe(true);
				await editDraft('Conflicted subject', 'Conflicted body');
				await fireEvent.click(screen.getByLabelText('Close'));
				const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
				await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
				await waitFor(() => expect(prompt).toHaveTextContent(/could not be saved/i));
				const replaceCalls = () => vi.mocked(jmapCall).mock.calls
					.filter(([calls]) => calls[0][0] === 'MailDraft/replace');
				expect(replaceCalls()).toHaveLength(1);
				expect(replaceCalls()[0][0][0][1]).toMatchObject({
					id: session.id, accountId: '9200', expectedEpoch: session.leaseEpoch, baseRevision: session.contentRevision,
				});
				expect(within(prompt).queryByRole('button', { name: 'Retry save' })).toBeNull();
				expect(within(prompt).getByRole('button', { name: 'Save and close' })).toBeDisabled();
				await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
				await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
				expect(screen.getByLabelText('Subject')).toHaveValue('Conflicted subject');
				expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Conflicted body');
				await fireEvent.keyDown(screen.getByTestId('compose-screen'), { key: 'Enter', ctrlKey: true });
				expect(replaceCalls()).toHaveLength(1);
				expect(emailSetMock).toHaveBeenCalledTimes(1);
				expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			} finally {
				if (originalJmapCall) vi.mocked(jmapCall).mockImplementation(originalJmapCall);
			}
		});
		it('restores the old prompt and safe focus when a matching dock close targets the prompted compose', async () => {
			await mountDraft();
			await editDraft('First prompt subject', 'First prompt body');
			const firstScreen = screen.getByTestId('compose-screen');
			const firstId = get(composeStore).sessions[0].id;
			await fireEvent.click(screen.getByLabelText('Close'));
			const firstPrompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await waitFor(() => expect(firstPrompt.contains(document.activeElement)).toBe(true));
			openCompose({ to: 'sample@example.test' });
			const firstUnmount = unmount;
			const next = get(composeStore).sessions.find((item) => item.id !== firstId);
			if (!next) throw new Error('Expected a second open draft');
			const second = render(ComposeScreen, { props: { session: next } });
			const dock = render(ComposeDock);
			unmount = () => {
				dock.unmount();
				second.unmount();
				firstUnmount?.();
			};
			const secondScreen = await within(second.container).findByTestId('compose-screen');
			expect(secondScreen.style.display).not.toBe('none');
			expect(firstScreen.style.display).toBe('none');
			expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull();
			const dockBar = screen.getByTestId('compose-dock');
			await fireEvent.click(within(dockBar).getByLabelText('Close'));
			const refreshedSecond = get(composeStore).sessions.find((item) => item.id === next.id);
			if (!refreshedSecond) throw new Error('The second draft was closed');
			await second.rerender({ session: refreshedSecond });
			await waitFor(() => {
				expect(firstScreen.style.display).not.toBe('none');
				expect(secondScreen.style.display).toBe('none');
				expect(screen.getByRole('dialog', { name: 'Unsaved draft' })).toBeInTheDocument();
			});
			const restoredPrompt = screen.getByRole('dialog', { name: 'Unsaved draft' });
			await waitFor(() => expect(restoredPrompt.contains(document.activeElement)).toBe(true));
			expect(document.activeElement).not.toBe(within(restoredPrompt).getByRole('button', { name: 'Discard changes' }));
			expect(document.activeElement).not.toBe(within(restoredPrompt).getByRole('button', { name: 'Save and close' }));
			await tick();
			expect(restoredPrompt.contains(document.activeElement)).toBe(true);
			expect(document.activeElement).not.toBe(within(restoredPrompt).getByRole('button', { name: 'Discard changes' }));
			expect(document.activeElement).not.toBe(within(restoredPrompt).getByRole('button', { name: 'Save and close' }));
			expect(within(firstScreen).getByLabelText('Subject')).toHaveValue('First prompt subject');
			expect(firstScreen.querySelector('.tiptap-editor')).toHaveTextContent('First prompt body');
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
		it('keeps a failed exit save on its minimized draft badge across restore and Keep editing, then retries without sending', async () => {
			await mountDraft();
			const screenUnmount = unmount;
			const dock = render(ComposeDock);
			unmount = () => {
				dock.unmount();
				screenUnmount?.();
			};
			await editDraft('Dock retry subject', 'Dock retry body');
			let attempts = 0;
			emailSetMock.mockImplementation(async () => {
				if (++attempts === 1) throw new Error('save unavailable');
				return { created: { 'draft-1': { id: 'saved-dock-retry' } } };
			});
			await fireEvent.click(screen.getByLabelText('Close'));
			let prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await waitFor(() => expect(prompt).toHaveTextContent(/could not be saved/i));
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Minimize' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(screen.getByTestId('compose-screen').style.display).toBe('none');
			const pill = within(screen.getByTestId('compose-dock')).getByTestId('compose-pill');
			expect(within(pill).getByLabelText(t('compose.draftSaveErrorBadge'))).toBeInTheDocument();
			await fireEvent.click(pill);
			await waitFor(() => expect(screen.getByTestId('compose-screen').style.display).not.toBe('none'));
			expect(screen.getByLabelText('Subject')).toHaveValue('Dock retry subject');
			expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Dock retry body');
			await fireEvent.click(screen.getByLabelText('Close'));
			prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(screen.getByLabelText('Subject')).toHaveValue('Dock retry subject');
			expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Dock retry body');
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.click(screen.getByLabelText('Close'));
			prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Minimize' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			const restoredPill = within(screen.getByTestId('compose-dock')).getByTestId('compose-pill');
			expect(within(restoredPill).getByLabelText(t('compose.draftSaveErrorBadge'))).toBeInTheDocument();
			await fireEvent.click(restoredPill);
			await waitFor(() => expect(screen.getByTestId('compose-screen').style.display).not.toBe('none'));
			await fireEvent.click(screen.getByLabelText('Close'));
			prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			const retry = within(prompt).getByRole('button', { name: 'Retry save' });
			expect(retry).toBeEnabled();
			await fireEvent.click(retry);
			await waitFor(() => expect(screen.queryByTestId('compose-screen')).toBeNull());
			expect(emailSetMock).toHaveBeenCalledTimes(2);
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
	});

	// #767 local reply identity, #989 mailbox isolation and #697 401 recovery.
	describe('reopened personal replies', () => {
		const originalLoad = vi.mocked(loadSession).getMockImplementation()!;
		const originalFolders = vi.mocked(mailboxGet).getMockImplementation()!;
		const originalCreate = emailSetMock.getMockImplementation()!;
		const originalSubmit = emailSubmissionSetMock.getMockImplementation()!;
		const saved: Email = {
			id: '81', threadId: '200', mailboxIds: { 'drafts-mb': true }, keywords: { $draft: true },
			replyParentId: '52', replyTo: [{ email: 'reply@example.test' }],
			to: [{ email: 'recipient@example.test' }], subject: 'Saved reply', bodyText: 'Only my edited text',
		};

		beforeEach(() => {
			clearToasts();
			vi.mocked(loadSession).mockResolvedValue(replyDiscovery());
			vi.mocked(mailboxGet).mockResolvedValue([{ id: 'drafts-mb', name: 'Drafts', accountId: '71', role: 'drafts' }]);
			vi.mocked(emailGet).mockReset().mockResolvedValue([]);
			vi.mocked(emailSubmissionCancel).mockClear();
			emailSetMock.mockReset().mockImplementation(async (create, _update, destroy) => {
				if (destroy) return { accountId: '71', destroyed: destroy };
				const key = create?.['draft-1'] ? 'draft-1' : 'email-1';
				return { accountId: '71', created: { [key]: { id: '83' } } };
			});
			emailSubmissionSetMock.mockReset().mockResolvedValue({
				accountId: '71', created: { 'sub-1': { id: '84' } },
			});
		});

		afterEach(() => {
			clearToasts();
			authenticated.set(false);
			purgeDraftSnapshot();
			vi.mocked(loadSession).mockReset().mockImplementation(originalLoad);
			vi.mocked(mailboxGet).mockReset().mockImplementation(originalFolders);
			emailSetMock.mockReset().mockImplementation(originalCreate);
			emailSubmissionSetMock.mockReset().mockImplementation(originalSubmit);
		});

		// The Sent copy picker independently refreshes discovery on mount.
		// Route its guarded read separately so render order cannot settle the editor.
		function editorDiscovery(read: () => Promise<JmapSession>) {
			vi.mocked(loadSession).mockImplementation(options =>
				options?.fresh && !options.stillCurrent ? read() : Promise.resolve(replyDiscovery()));
		}

		async function reopen(row = saved, opts = {}) {
			vi.mocked(emailGet).mockResolvedValueOnce([row]);
			openCompose({ draftId: row.id, ...opts });
			const view = render(ComposeScreen);
			await waitFor(() => expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe(row.id));
			expect(emailGet).toHaveBeenCalledTimes(1);
			expect(emailGet).toHaveBeenCalledWith([row.id], expect.arrayContaining(['replyParentId', 'replyTo', 'keywords', 'bodyText']),
				expect.any(AbortSignal), { accountId: '71', stillCurrent: expect.any(Function) });
			return view;
		}

		it.each(['Save', 'Send'])('preserves the verified parent and edited content on %s after a draftId-only open', async action => {
			await reopen();
			expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({
				replyTo: '52', replyAccountId: '71', replyToAddr: 'reply@example.test', accountId: null, editingDraftId: '81',
			});
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Edited subject' } });
			if (action === 'Save') {
				await fireEvent.click(screen.getByLabelText('Close'));
				await fireEvent.click(await screen.findByRole('button', { name: 'Save and close' }));
			} else {
				await fireEvent.click(screen.getByRole('button', { name: 'Send' }));
			}
			await waitFor(() => expect(get(composeStore).sessions).toHaveLength(0));
			expect(emailSetMock.mock.calls[0][0]?.[action === 'Save' ? 'draft-1' : 'email-1']).toMatchObject({
				inReplyTo: '52', replyTo: [{ email: 'reply@example.test' }], subject: 'Edited subject',
				to: [{ email: 'recipient@example.test' }], bodyValues: { text: { value: 'Only my edited text' } },
			});
			expect(emailSetMock.mock.calls[1].slice(0, 4)).toEqual([null, null, ['81'], '71']);
			expect(emailSubmissionSetMock).toHaveBeenCalledTimes(action === 'Save' ? 0 : 1);
			expect(emailGet).toHaveBeenCalledTimes(1);
		});

		it.each([
			{ replyParentId: undefined }, { replyParentId: '81' }, { replyParentId: '052' },
			{ replyParentId: '<52@sender.test>' }, { keywords: { $draft: false } },
		])('does not infer a parent from incomplete or malformed data, case %#', async extra => {
			await reopen({ ...saved, ...extra });
			expect(composeStore.collectLiveSnapshots()[0]).not.toHaveProperty('replyTo');
			expect(composeStore.collectLiveSnapshots()[0].replyToAddr).toBe('reply@example.test');
			expect(screen.getByLabelText('Subject')).toHaveValue('Saved reply');
		});

		it('keeps an existing Undo parent when the saved projection differs', async () => {
			await reopen(saved, { replyTo: '50', replyAccountId: '71', restored: true });
			expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({ replyTo: '50', replyAccountId: '71' });
		});

		it('ignores late parent metadata after a local edit', async () => {
			const pending = deferred<Email[]>();
			vi.mocked(emailGet).mockReturnValueOnce(pending.promise);
			openCompose({ draftId: '81' });
			render(ComposeScreen);
			await waitFor(() => expect(emailGet).toHaveBeenCalledOnce());
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Keep this edit' } });
			pending.resolve([saved]);
			await waitFor(() => expect(screen.getByText(t('compose.exit_blocked'))).toBeInTheDocument());
			expect(screen.getByLabelText('Subject')).toHaveValue('Keep this edit');
			expect(composeStore.collectLiveSnapshots()[0]).not.toHaveProperty('replyTo');
			expect(emailSetMock).not.toHaveBeenCalled();
		});

		it.each(['same', 'changed', 'missing'])('checks a %s primary for Undo of a reopened reply', async condition => {
			await reopen();
			emailSubmissionSetMock.mockImplementationOnce(async create => {
				const { sendAt } = create['sub-1'] as { sendAt: string };
				return { accountId: '71', created: { 'sub-1': pendingReceipt('83', sendAt) } };
			});
			await fireEvent.click(screen.getByRole('button', { name: 'Send' }));
			const cancel = await screen.findByRole('button', { name: 'Undo' });
			if (condition !== 'same') vi.mocked(loadSession).mockResolvedValueOnce(
				condition === 'changed' ? replyDiscovery('72') : { ...replyDiscovery(), primaryAccounts: {} },
			);
			await fireEvent.click(cancel);
			if (condition === 'same') {
				await waitFor(() => expect(get(composeStore).sessions).toHaveLength(2));
				expect(emailSubmissionCancel).toHaveBeenCalledWith('83', '71');
				expect(get(composeStore).sessions[1].opts).toEqual({
					draftId: '83', restored: true, replyTo: '52', replyAccountId: '71',
				});
			} else {
				await screen.findByText(t('mail.cancel_failed'));
				expect(emailSubmissionCancel).not.toHaveBeenCalled();
				expect(get(composeStore).sessions).toHaveLength(1);
			}
		});

		it('captures and restores the mounted reply through a second 401 without fetching or replacing the old draft', async () => {
			authenticated.set(true);
			jmapSession.set(replyDiscovery());
			const original = await reopen();
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Unsaved edits' } });
			expect(captureDraftSnapshotBeforeRedirect(1000)).toBe(true);
			original.unmount();
			closeCompose();
			const restored = readValidDraftSnapshotForOwner('email:alice@test.local', 1000)!.drafts[0];
			expect(restored).toMatchObject({ draftId: '81', replyAccountId: '71', replyTo: '52', replyToAddr: 'reply@example.test' });
			vi.mocked(emailGet).mockClear();
			const discovery = deferred<JmapSession>();
			const lookup = vi.fn(() => discovery.promise);
			editorDiscovery(lookup);
			openCompose({ ...restored, restored: true, isRecoveredSnapshot: true });
			render(ComposeScreen);
			await waitFor(() => expect(screen.getByLabelText('Subject')).toHaveValue('Unsaved edits'));
			expect(lookup).toHaveBeenCalledOnce();
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
			await fireEvent.keyDown(screen.getByLabelText('Subject'), { key: 'Enter', ctrlKey: true });
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			jmapSession.set(replyDiscovery('72'));
			expect(captureDraftSnapshotBeforeRedirect(1001)).toBe(true);
			expect(readValidDraftSnapshotForOwner('email:alice@test.local', 1001)!.drafts[0]).toMatchObject({
				draftId: '81', replyAccountId: '71', replyTo: '52', subject: 'Unsaved edits',
			});
			discovery.resolve(replyDiscovery());
			await waitFor(() => expect(screen.getByRole('button', { name: 'Send' })).toBeEnabled());
			expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBeNull();
			expect(emailSetMock).not.toHaveBeenCalled();
			await fireEvent.click(screen.getByRole('button', { name: 'Send' }));
			await waitFor(() => expect(emailSubmissionSetMock).toHaveBeenCalledOnce());
			expect(emailGet).not.toHaveBeenCalled();
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(emailSetMock.mock.calls[0].slice(1, 4)).toEqual([null, null, null]);
			expect(emailSubmissionSetMock).toHaveBeenCalledWith({
				'sub-1': expect.objectContaining({ emailId: '83' }),
			}, null, expect.objectContaining({ personalAccountId: '71' }));
			expect(lastEmailCreatePayload()).toMatchObject({
				inReplyTo: '52', replyTo: [{ email: 'reply@example.test' }], subject: 'Unsaved edits',
			});
		});

		it('pins an original 71 reply before mount even when the ambient primary is already 72', async () => {
			authenticated.set(true);
			jmapSession.set(replyDiscovery('72'));
			openCompose({ subject: 'From 71', to: 'recipient@example.test', replyTo: '52', replyAccountId: '71' });
			expect(captureDraftSnapshotBeforeRedirect(1000)).toBe(true);
			expect(readValidDraftSnapshotForOwner('email:alice@test.local', 1000)!.drafts[0]).toMatchObject({
				replyTo: '52', replyAccountId: '71',
			});
			const pending = deferred<JmapSession>();
			editorDiscovery(() => pending.promise);
			render(ComposeScreen);
			await screen.findByDisplayValue('From 71');
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
			expect(captureDraftSnapshotBeforeRedirect(1001)).toBe(true);
			expect(readValidDraftSnapshotForOwner('email:alice@test.local', 1001)!.drafts[0]).toMatchObject({
				replyTo: '52', replyAccountId: '71',
			});
			const log = vi.spyOn(console, 'error').mockImplementation(() => {});
			try {
				pending.resolve(replyDiscovery('72'));
				await screen.findByText(t('compose.mailboxLoadError'));
				expect(captureDraftSnapshotBeforeRedirect(1002)).toBe(true);
				expect(readValidDraftSnapshotForOwner('email:alice@test.local', 1002)!.drafts[0]).toMatchObject({
					replyTo: '52', replyAccountId: '71',
				});
				await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'My newer edit' } });
				editorDiscovery(async () => replyDiscovery());
				await fireEvent.click(screen.getByRole('button', { name: t('common.retry') }));
				await waitFor(() => expect(screen.getByRole('button', { name: 'Send' })).toBeEnabled());
				expect(screen.getByLabelText('Subject')).toHaveValue('My newer edit');
				expect(emailGet).not.toHaveBeenCalled();
				expect(emailSetMock).not.toHaveBeenCalled();
			} finally { log.mockRestore(); }
		});

		it('loads the quote from the verified personal source and never guesses an unbound parent on a 401', async () => {
			authenticated.set(true);
			jmapSession.set(replyDiscovery('72'));
			vi.mocked(emailGet).mockResolvedValueOnce([{ id: '52', mailboxIds: {}, bodyText: 'Source words' }]);
			openCompose({ subject: 'Reply', to: 'recipient@example.test', replyTo: '52', replyAccountId: '71' });
			render(ComposeScreen);
			await waitFor(() => expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Source words'));
			expect(emailGet).toHaveBeenCalledWith(['52'], expect.arrayContaining(['bodyText']), expect.any(AbortSignal),
				{ accountId: '71', errorPolicy: 'throw', stillCurrent: expect.any(Function) });
			openCompose({ subject: 'Unbound', replyTo: '61' });
			expect(captureDraftSnapshotBeforeRedirect(1000)).toBe(true);
			const drafts = readValidDraftSnapshotForOwner('email:alice@test.local', 1000)!.drafts;
			expect(drafts[0]).toMatchObject({ replyTo: '52', replyAccountId: '71' });
			expect(drafts[1]).toEqual({ subject: 'Unbound' });
		});

		it.each(['discovery', 'folders', 'no Drafts', 'wrong primary', 'nonpersonal', 'unconfirmed'] as const)(
			'retries a recovered reply after %s and releases writes only for a confirmed original mailbox', async reason => {
				const log = vi.spyOn(console, 'error').mockImplementation(() => {});
				try {
					const next = deferred<JmapSession>();
					const lookup = vi.fn(async () => replyDiscovery());
					if (reason === 'folders') vi.mocked(mailboxGet).mockRejectedValue(new Error('folders unavailable'));
					else if (reason === 'no Drafts') vi.mocked(mailboxGet).mockResolvedValue([]);
					else lookup.mockRejectedValueOnce(new Error('discovery unavailable'));
					editorDiscovery(lookup);
					openCompose({ subject: 'Keep this', body: '<p>My words</p>', to: 'recipient@example.test',
						draftId: '81', replyTo: '52', replyAccountId: '71', isRecoveredSnapshot: true });
					render(ComposeScreen);
					const retry = await screen.findByRole('button', { name: t('common.retry') });
					const send = screen.getByRole('button', { name: 'Send' });
					expect(send).toBeDisabled();
					await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Newer text' } });
					vi.mocked(mailboxGet).mockResolvedValue([{ id: 'drafts-mb', name: 'Drafts', accountId: '71', role: 'drafts' }]);
					lookup.mockReturnValueOnce(next.promise);
					await fireEvent.click(retry);
					expect(retry).toBeDisabled();
					await fireEvent.click(retry);
					expect(lookup).toHaveBeenCalledTimes(2);
					expect(send).toBeDisabled();
					await fireEvent.keyDown(screen.getByLabelText('Subject'), { key: 'Enter', ctrlKey: true });
					const answer = replyDiscovery(reason === 'wrong primary' ? '72' : '71');
					if (reason === 'nonpersonal') answer.accounts['71'].isPersonal = false;
					if (reason === 'unconfirmed') Reflect.deleteProperty(answer.accounts['71'], 'isPersonal');
					next.resolve(answer);
					if (reason === 'wrong primary' || reason === 'nonpersonal' || reason === 'unconfirmed') {
						await waitFor(() => expect(retry).toBeEnabled());
						expect(send).toBeDisabled();
						expect(composeStore.collectLiveSnapshots()[0].replyAccountId).toBe('71');
						await fireEvent.click(retry);
					}
					await waitFor(() => expect(send).toBeEnabled());
					expect(screen.queryByText(t('compose.mailboxLoadError'))).toBeNull();
					expect(screen.getByLabelText('Subject')).toHaveValue('Newer text');
					expect(document.querySelector('.tiptap-editor')).toHaveTextContent('My words');
					expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({
						editingDraftId: null, replyTo: '52', replyAccountId: '71', recoveryDraft: { id: '81', accountId: null },
					});
					expect(emailGet).not.toHaveBeenCalled();
					expect(emailSetMock).not.toHaveBeenCalled();
					expect(emailSubmissionSetMock).not.toHaveBeenCalled();
					await fireEvent.click(send);
					await waitFor(() => expect(emailSubmissionSetMock).toHaveBeenCalledOnce());
					expect(emailSetMock).toHaveBeenCalledTimes(1);
					expect(lastEmailCreatePayload()).toMatchObject({ inReplyTo: '52', subject: 'Newer text' });
				} finally { log.mockRestore(); }
			},
		);

		it('drops a late discovery retry after the editor closes', async () => {
			const log = vi.spyOn(console, 'error').mockImplementation(() => {});
			try {
				const pending = deferred<JmapSession>();
				const read = vi.fn(() => pending.promise).mockRejectedValueOnce(new Error('discovery unavailable'));
				editorDiscovery(read);
				openCompose({ subject: 'Recovered', to: 'recipient@example.test', isRecoveredSnapshot: true,
					draftId: '81', replyTo: '52', replyAccountId: '71' });
				const view = render(ComposeScreen);
				await fireEvent.click(await screen.findByRole('button', { name: t('common.retry') }));
				expect(read).toHaveBeenCalledTimes(2);
				view.unmount();
				closeCompose();
				vi.mocked(mailboxGet).mockClear();
				pending.resolve(replyDiscovery());
				await pending.promise;
				await tick();
				expect(mailboxGet).not.toHaveBeenCalled();
				expect(emailGet).not.toHaveBeenCalled();
				expect(emailSetMock).not.toHaveBeenCalled();
				expect(emailSubmissionSetMock).not.toHaveBeenCalled();
				expect(composeStore.collectLiveSnapshots()).toEqual([]);
			} finally { log.mockRestore(); }
		});

		it('does not apply a delayed protected draft after the subject changed during folder discovery', async () => {
			const folders = deferred<Awaited<ReturnType<typeof mailboxGet>>>();
			vi.mocked(mailboxGet).mockReturnValue(folders.promise);
			vi.mocked(emailGet).mockResolvedValueOnce([{ ...saved, cryptoType: 'smime-encrypted' }]);
			openCompose({ draftId: '81' });
			render(ComposeScreen);
			await waitFor(() => expect(emailGet).toHaveBeenCalledOnce());
			const subject = screen.getByLabelText('Subject');
			await fireEvent.input(subject, { target: { value: 'Current edit' } });
			folders.resolve([{ id: 'drafts-mb', name: 'Drafts', accountId: '71', role: 'drafts' }]);
			await screen.findByText(t('compose.exit_blocked'));
			expect(screen.queryByText(t('protection.blocked'))).toBeNull();
			expect(subject).toHaveValue('Current edit');
			expect(subject.closest('.sj-compose-body')).not.toHaveAttribute('inert');
			await fireEvent.input(subject, { target: { value: 'Still editable' } });
			expect(subject).toHaveValue('Still editable');
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
			expect(emailSetMock).not.toHaveBeenCalled();
		});

		it('checks the original operation across repeated recovery until the first independent save', async () => {
			authenticated.set(true);
			openCompose({ subject: 'First version', to: 'recipient@example.test', draftId: '81',
				replyTo: '52', replyAccountId: '71', isRecoveredSnapshot: true });
			render(ComposeScreen);
			const send = screen.getByRole('button', { name: 'Send' });
			await waitFor(() => expect(send).toBeEnabled());
			const originalKey = JSON.stringify(['compose-draft', null, '81']);
			const finish = beginSend('other-editor', [originalKey], 'saving')!;
			await tick();
			expect(send).toBeDisabled();
			finish('failed');
			await tick();
			expect(send).toBeEnabled();
			vi.useFakeTimers();
			try {
				emailSetMock.mockRejectedValueOnce(new Error('save unavailable'));
				await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'First edit' } });
				await vi.advanceTimersByTimeAsync(5000);
				expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBeNull();
				expect(captureDraftSnapshotBeforeRedirect(1000)).toBe(true);
				expect(readValidDraftSnapshotForOwner('email:alice@test.local', 1000)!.drafts[0].draftId).toBe('81');
				await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Second edit' } });
				await vi.advanceTimersByTimeAsync(5000);
				expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe('83');
				expect(captureDraftSnapshotBeforeRedirect(1001)).toBe(true);
				expect(readValidDraftSnapshotForOwner('email:alice@test.local', 1001)!.drafts[0].draftId).toBe('83');
				const late = beginSend('other-editor', [originalKey], 'saving')!;
				await tick();
				expect(send).toBeEnabled();
				late('failed');
				expect(emailSetMock.mock.calls.map(call => call[2])).toEqual([null, null]);
				expect(emailSubmissionSetMock).not.toHaveBeenCalled();
				expect(emailGet).not.toHaveBeenCalled();
			} finally { vi.useRealTimers(); }
		});

		it('keeps a recovered shared parent in its own mailbox and blocks submit-only delivery', async () => {
			const discovery = replyDiscovery();
			discovery.accounts['9200'] = { name: 'team@example.test', isPersonal: false, accountCapabilities: {} };
			vi.mocked(loadSession).mockResolvedValue(discovery);
			getDelegatedAccountsMock.mockResolvedValue([{
				id: '9200', name: 'team@example.test', grants: ['send_as'], isReadOnly: true, sendAsAliases: [],
			}]);
			openCompose({ subject: 'Team reply', to: 'recipient@example.test', from: 'team@example.test',
				delegateMode: 'send_as', accountId: '9200', replyTo: '52', replyAccountId: '9200', isRecoveredSnapshot: true });
			render(ComposeScreen);
			await screen.findByText(t('compose.replyContextUnavailable'));
			expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({
				accountId: '9200', replyTo: '52', replyAccountId: '9200', subject: 'Team reply',
			});
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
			await fireEvent.keyDown(screen.getByLabelText('Subject'), { key: 'Enter', ctrlKey: true });
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('blocks a restored reply in a different primary mailbox without losing the text', async () => {
			const log = vi.spyOn(console, 'error').mockImplementation(() => {});
			try {
				openCompose({ subject: 'Do not lose', body: '<p>My words</p>', to: 'recipient@example.test',
					replyTo: '52', replyAccountId: '72', isRecoveredSnapshot: true });
				render(ComposeScreen);
				await screen.findByText(t('compose.mailboxLoadError'));
				expect(screen.getByLabelText('Subject')).toHaveValue('Do not lose');
				expect(document.querySelector('.tiptap-editor')).toHaveTextContent('My words');
				expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
				await fireEvent.keyDown(screen.getByLabelText('Subject'), { key: 'Enter', ctrlKey: true });
				expect(emailSetMock).not.toHaveBeenCalled();
				expect(emailGet).not.toHaveBeenCalled();
			} finally { log.mockRestore(); }
		});
	});

	describe('recovered snapshot exit', () => {
		const originalSet = emailSetMock.getMockImplementation()!;
		const originalSubmit = emailSubmissionSetMock.getMockImplementation()!;
		let unmounts: Array<() => void> = [];

		beforeEach(() => {
			unmounts = [];
			vi.mocked(emailGet).mockReset();
			vi.mocked(emailGet).mockResolvedValue([]);
			emailSetMock.mockReset().mockImplementation(async (create, _update, destroy): Promise<JmapMethodResponse> => {
				if (destroy) return { destroyed: destroy };
				if (create?.['draft-1']) return { created: { 'draft-1': { id: 'saved-recovered' } } };
				return { created: { 'email-1': { id: 'staged-recovered' } } };
			});
			emailSubmissionSetMock.mockClear();
		});

		afterEach(() => {
			for (const cleanup of unmounts.splice(0)) cleanup();
			closeCompose();
			emailSetMock.mockReset().mockImplementation(originalSet);
			emailSubmissionSetMock.mockReset().mockImplementation(originalSubmit);
		});

		function mountRecovered() {
			openCompose({
				isRecoveredSnapshot: true,
				subject: 'Recovered subject',
				body: '<p>Recovered body</p>',
			});
			const view = render(ComposeScreen);
			unmounts.push(view.unmount);
		}

		async function expectRestoredContent(): Promise<HTMLElement> {
			await screen.findByLabelText('Subject');
			await waitFor(() => expect(screen.getByLabelText('Subject')).toHaveValue('Recovered subject'));
			const body = document.querySelector<HTMLElement>('.tiptap-editor');
			if (!body) throw new Error('Synthetic editor did not mount');
			await waitFor(() => expect(body).toHaveTextContent('Recovered body'));
			return body;
		}

		it.each(['Escape', 'header Close'] as const)('prompts on %s for an unedited recovered snapshot and Keep editing preserves restored content', async (action) => {
			mountRecovered();
			const body = await expectRestoredContent();
			const compose = screen.getByTestId('compose-screen');
			if (action === 'Escape') await fireEvent.keyDown(compose, { key: 'Escape' });
			else await fireEvent.click(within(compose).getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			for (const name of ['Keep editing', 'Minimize', 'Discard changes'])
				expect(within(prompt).getByRole('button', { name })).toBeInTheDocument();
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Keep editing' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(compose).toBeInTheDocument();
			expect(screen.getByLabelText('Subject')).toHaveValue('Recovered subject');
			expect(body).toHaveTextContent('Recovered body');
			expect(emailSetMock).not.toHaveBeenCalled();
		});

		it('discards an unedited recovered snapshot only after the explicit Discard changes choice', async () => {
			mountRecovered();
			await expectRestoredContent();
			const compose = screen.getByTestId('compose-screen');
			await fireEvent.click(within(compose).getByLabelText('Close'));
			const prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Discard changes' }));
			await waitFor(() => expect(screen.queryByTestId('compose-screen')).toBeNull());
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('closes an unedited existing saved draft without showing the unsaved prompt', async () => {
			vi.mocked(emailGet).mockResolvedValueOnce([
				draftEmail('draft-saved-close', 'Saved subject', 'Saved body'),
			]);
			openCompose({ draftId: 'draft-saved-close' });
			const view = render(ComposeScreen);
			unmounts.push(view.unmount);
			await screen.findByLabelText('Subject');
			await waitFor(() => expect(screen.getByLabelText('Subject')).toHaveValue('Saved subject'));
			await waitFor(() => expect(document.querySelector('.tiptap-editor')).toHaveTextContent('Saved body'));
			const compose = screen.getByTestId('compose-screen');
			await fireEvent.click(within(compose).getByLabelText('Close'));
			await waitFor(() => expect(screen.queryByTestId('compose-screen')).toBeNull());
			expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull();
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('minimizes a recovered snapshot, restores it from the live dock, and prompts again before discard', async () => {
			mountRecovered();
			const body = await expectRestoredContent();
			const compose = screen.getByTestId('compose-screen');
			await fireEvent.click(within(compose).getByLabelText('Close'));
			let prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Minimize' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			expect(compose.style.display).toBe('none');
			const dock = render(ComposeDock);
			unmounts.push(dock.unmount);
			await within(dock.container).findByTestId('compose-pill');
			await waitFor(() => expect(within(dock.container).getByTestId('compose-pill')).toHaveTextContent('Recovered subject'));
			await fireEvent.click(within(dock.container).getByTestId('compose-pill'));
			await waitFor(() => expect(compose.style.display).not.toBe('none'));
			expect(screen.getByLabelText('Subject')).toHaveValue('Recovered subject');
			expect(body).toHaveTextContent('Recovered body');
			await fireEvent.click(within(compose).getByLabelText('Close'));
			prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Discard changes' }));
			await waitFor(() => expect(screen.queryByTestId('compose-screen')).toBeNull());
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});
	});

	describe('concurrent personal and shared mounted drafts', () => {
		const originalSet = emailSetMock.getMockImplementation()!;
		const originalSubmit = emailSubmissionSetMock.getMockImplementation()!;
		const originalGet = vi.mocked(emailGet).getMockImplementation()!;
		const originalJmapCall = vi.mocked(jmapCall).getMockImplementation()!;
		const unmounts: Array<() => void> = [];

		beforeEach(() => {
			getDelegatedAccountsMock.mockReset().mockResolvedValue([{
				id: '9200', name: 'shared@example.test', isReadOnly: false,
				grants: ['full_access', 'send_as'], sendAsAliases: ['shared@example.test'],
			}]);
		});

		afterEach(() => {
			for (const unmount of unmounts.splice(0)) unmount();
			closeCompose();
			emailSetMock.mockReset().mockImplementation(originalSet);
			emailSubmissionSetMock.mockReset().mockImplementation(originalSubmit);
			vi.mocked(emailGet).mockReset().mockImplementation(originalGet);
			vi.mocked(jmapCall).mockReset().mockImplementation(originalJmapCall);
			getDelegatedAccountsMock.mockReset().mockResolvedValue([]);
		});

		it('keeps concurrently edited personal and shared drafts isolated through minimize, save, and reopen', async () => {
			let personalSavedId = '';
			let sharedSavedId = '';
			emailSubmissionSetMock.mockClear();
			emailSetMock.mockReset().mockImplementation(async (create, _update, destroy, account): Promise<JmapMethodResponse | MailWriteResult> => {
				if (destroy) return { destroyed: destroy };
				if (!create?.['draft-1']) throw new Error('Unexpected draft payload');
				if (account === null) {
					personalSavedId = 'saved-personal-draft';
					return { created: { 'draft-1': { id: personalSavedId } } };
				}
				if (account === '9200') {
					sharedSavedId = 'saved-shared-draft';
					return { created: { 'draft-1': { id: sharedSavedId } } };
				}
				throw new Error('Unexpected draft account');
			});
			vi.mocked(emailGet).mockReset().mockImplementation(async (ids, props, _bodyProps, account) => {
				const [id] = ids;
				if (id === sharedSavedId && account === '9200') {
					if (props?.length === 2 && props.includes('id') && props.includes('receivedAt')) {
						return [{ id, receivedAt: '2024-06-15T00:00:00Z', mailboxIds: {} }];
					}
					return [{ id, subject: 'Shared saved subject', bodyText: 'Shared saved body', mailboxIds: {},
						from: [{ email: 'shared@example.test' }], receivedAt: '2024-06-15T00:00:00Z' }];
				}
				if (id === personalSavedId && (account === null || account === undefined)) {
					return [draftEmail(id, 'Personal saved subject', 'Personal saved body')];
				}
				return [];
			});
			vi.mocked(jmapCall).mockReset().mockImplementation(async ([[method, , id]]): Promise<JmapResponse> => {
				if (method === 'EmailTemplate/list') return { methodResponses: [[method, { list: [] }, id]] };
				if (method === 'MailDraft/open') {
					const lease = sharedLease(sharedSavedId, 'shared@example.test');
					return { methodResponses: [[method, lease, id]] };
				}
				throw new Error('Unexpected compose method: ' + method);
			});
			const sessionById = (id: number) => {
				const session = get(composeStore).sessions.find((entry) => entry.id === id);
				if (!session) throw new Error('Expected an open compose session');
				return session;
			};
			const mountSession = (id: number) => render(ComposeScreen, { props: { session: sessionById(id) } });
			async function sync(view: ReturnType<typeof mountSession>, id: number) {
				await view.rerender({ session: sessionById(id) });
				await tick();
			}
			async function edit(view: ReturnType<typeof mountSession>, subject: string, bodyText: string) {
				const subjectInput = within(view.container).getByLabelText('Subject');
				await fireEvent.input(subjectInput, { target: { value: subject } });
				const body = view.container.querySelector<HTMLElement>('.tiptap-editor');
				if (!body) throw new Error('Synthetic editor did not mount');
				const paragraph = document.createElement('p');
				paragraph.textContent = bodyText;
				body.replaceChildren(paragraph);
				await fireEvent.input(body, { inputType: 'insertText', data: bodyText });
				await tick();
				expect(subjectInput).toHaveValue(subject);
				expect(body).toHaveTextContent(bodyText);
			}

			const personalId = composeStore.open({ to: 'recipient@example.test' });
			if (personalId === null) throw new Error('Expected a personal compose session');
			const personal = mountSession(personalId);
			unmounts.push(personal.unmount);
			await within(personal.container).findByLabelText('Subject');
			await tick();
			await edit(personal, 'Personal saved subject', 'Personal saved body');
			await fireEvent.click(within(personal.container).getByLabelText('Close'));
			let prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Minimize' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			await sync(personal, personalId);
			expect(within(personal.container).getByTestId('compose-screen').style.display).toBe('none');

			const sharedId = composeStore.open({ accountId: '9200', from: 'shared@example.test', to: 'recipient@example.test' });
			if (sharedId === null) throw new Error('Expected a shared compose session');
			const shared = mountSession(sharedId);
			unmounts.push(shared.unmount);
			await waitFor(() => {
				const from = within(shared.container).getByLabelText('From');
				expect(from).toHaveValue('s:9200:as');
				expect(within(from).getByRole('option', { name: 'shared@example.test', selected: true })).toBeVisible();
			});
			await waitFor(() => expect(within(shared.container).getByLabelText('From')).toHaveValue('s:9200:as'));
			await tick();
			await edit(shared, 'Shared saved subject', 'Shared saved body');
			await fireEvent.click(within(shared.container).getByLabelText('Close'));
			prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Minimize' }));
			await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull());
			await sync(shared, sharedId);
			expect(within(personal.container).getByTestId('compose-screen').style.display).toBe('none');
			expect(within(shared.container).getByTestId('compose-screen').style.display).toBe('none');
			const snapshots = composeStore.collectLiveSnapshots();
			expect(snapshots[0]).toMatchObject({ accountId: null, subject: 'Personal saved subject' });
			expect(snapshots[0].body).toContain('Personal saved body');
			expect(snapshots[0].body).not.toContain('Shared saved body');
			expect(snapshots[1]).toMatchObject({ accountId: '9200', subject: 'Shared saved subject' });
			expect(snapshots[1].body).toContain('Shared saved body');
			expect(snapshots[1].body).not.toContain('Personal saved body');

			composeStore.restore(personalId);
			await sync(personal, personalId);
			expect(within(personal.container).getByLabelText('Subject')).toHaveValue('Personal saved subject');
			expect(personal.container.querySelector('.tiptap-editor')).toHaveTextContent('Personal saved body');
			await fireEvent.click(within(personal.container).getByLabelText('Close'));
			prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await waitFor(() => expect(get(composeStore).sessions.some((entry) => entry.id === personalId)).toBe(false));
			expect(personalSavedId).toBe('saved-personal-draft');
			expect(get(composeStore).sessions.map((entry) => entry.id)).toEqual([sharedId]);
			const personalSave = emailSetMock.mock.calls.find((call) => call[3] === null);
			expect(personalSave?.[0]?.['draft-1']).toMatchObject({ subject: 'Personal saved subject' });
			expect(JSON.stringify(personalSave?.[0]?.['draft-1'])).toContain('Personal saved body');
			expect(JSON.stringify(personalSave?.[0]?.['draft-1'])).not.toContain('Shared saved');

			composeStore.restore(sharedId);
			await sync(shared, sharedId);
			expect(within(shared.container).getByLabelText('Subject')).toHaveValue('Shared saved subject');
			expect(shared.container.querySelector('.tiptap-editor')).toHaveTextContent('Shared saved body');
			await fireEvent.click(within(shared.container).getByLabelText('Close'));
			prompt = await screen.findByRole('dialog', { name: 'Unsaved draft' });
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Save and close' }));
			await waitFor(() => expect(get(composeStore).sessions).toHaveLength(0));
			expect(sharedSavedId).toBe('saved-shared-draft');
			expect(emailSetMock.mock.calls.map((call) => call[3])).toEqual([null, '9200']);
			const sharedSave = emailSetMock.mock.calls.find((call) => call[3] === '9200');
			expect(sharedSave?.[0]?.['draft-1']).toMatchObject({ subject: 'Shared saved subject' });
			expect(JSON.stringify(sharedSave?.[0]?.['draft-1'])).toContain('Shared saved body');
			expect(JSON.stringify(sharedSave?.[0]?.['draft-1'])).not.toContain('Personal saved');
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			for (const unmount of unmounts.splice(0)) unmount();

			const reopenedPersonalId = composeStore.open({ draftId: personalSavedId });
			if (reopenedPersonalId === null) throw new Error('Expected a reopened personal session');
			const reopenedPersonal = mountSession(reopenedPersonalId);
			unmounts.push(reopenedPersonal.unmount);
			await waitFor(() => {
				expect(within(reopenedPersonal.container).getByLabelText('Subject')).toHaveValue('Personal saved subject');
				expect(reopenedPersonal.container.querySelector('.tiptap-editor')).toHaveTextContent('Personal saved body');
			});
			expect(within(reopenedPersonal.container).getByLabelText('From')).toHaveValue('own');
			for (const unmount of unmounts.splice(0)) unmount();

			const reopenedSharedId = composeStore.open({ draftId: sharedSavedId, accountId: '9200', from: 'shared@example.test' });
			if (reopenedSharedId === null) throw new Error('Expected a reopened shared session');
			const reopenedShared = mountSession(reopenedSharedId);
			unmounts.push(reopenedShared.unmount);
			await waitFor(() => {
				const from = within(reopenedShared.container).getByLabelText('From');
				expect(from).toHaveValue('s:9200:as');
				expect(within(from).getByRole('option', { name: 'shared@example.test', selected: true })).toBeVisible();
			});
			await waitFor(() => {
				expect(within(reopenedShared.container).getByLabelText('From')).toHaveValue('s:9200:as');
				expect(within(reopenedShared.container).getByLabelText('Subject')).toHaveValue('Shared saved subject');
				expect(reopenedShared.container.querySelector('.tiptap-editor')).toHaveTextContent('Shared saved body');
			});
			expect(reopenedShared.container.querySelector('.tiptap-editor')).not.toHaveTextContent('Personal saved body');
		});
	});

	describe('Send and Undo retain the initiating mailbox', () => {
		const originalJmapCall = vi.mocked(jmapCall).getMockImplementation()!;
		const originalLoad = vi.mocked(loadSession).getMockImplementation()!;
		const originalFolders = vi.mocked(mailboxGet).getMockImplementation()!;
		beforeEach(() => {
			clearToasts();
			vi.mocked(emailSubmissionCancel).mockClear();
			emailSubmissionSetMock.mockClear();
			getDelegatedAccountsMock.mockResolvedValue([{
				id: '9200', name: 'team@example.test', isReadOnly: false,
				grants: ['full_access', 'send_as'], sendAsAliases: ['sales@example.test'],
			}]);
		});

		afterEach(() => {
			vi.mocked(jmapCall).mockImplementation(originalJmapCall);
			vi.mocked(loadSession).mockImplementation(originalLoad);
			vi.mocked(mailboxGet).mockImplementation(originalFolders);
			clearToasts();
		});

		async function sentMessage(mailbox: 'personal' | 'shared' | 'undiscovered' = 'personal', bodyText?: string) {
			if (mailbox === 'personal') {
				vi.mocked(loadSession).mockResolvedValue(replyDiscovery());
				vi.mocked(mailboxGet).mockResolvedValue([{ id: 'drafts-mb', name: 'Drafts', role: 'drafts', accountId: '71' }]);
				emailSetMock.mockResolvedValueOnce({ accountId: '71', created: { 'email-1': { id: 'eid-1' } } });
			}
			openCompose({ to: 'recipient@example.test', subject: 'For approval' });
			render(ComposeScreen);
			const alias = await screen.findByRole('option', { name: 'sales@example.test' });
			if (mailbox === 'shared') {
				await fireEvent.change(screen.getByLabelText('From'), { target: { value: (alias as HTMLOptionElement).value } });
			}
			if (bodyText) {
				const body = document.querySelector<HTMLElement>('.tiptap-editor');
				if (!body) throw new Error('Synthetic editor did not mount');
				const paragraph = document.createElement('p');
				paragraph.textContent = bodyText;
				body.replaceChildren(paragraph);
				await fireEvent.input(body, { inputType: 'insertText', data: bodyText });
				await tick();
				expect(body).toHaveTextContent(bodyText);
				expect(composeStore.collectLiveSnapshots()[0].body).toContain(bodyText);
			}
			emailSubmissionSetMock.mockImplementationOnce(async (create, account) => {
				const { emailId, sendAt } = create['sub-1'] as { emailId: string; sendAt?: string };
				return { accountId: account ?? '71', created: { 'sub-1': pendingReceipt(emailId, sendAt) } };
			});
			await fireEvent.click(screen.getByRole('button', { name: /^Send$/ }));
			const undo = await screen.findByRole('button', { name: /^Undo$/ });
			expect(emailSubmissionSetMock).toHaveBeenCalledTimes(1);
			const notification = toasts.find((toast) => toast.actionLabel === 'Cancel');
			expect(notification?.onAction).toBeTypeOf('function');
			return { undo, cancel: notification!.onAction! };
		}

		it.each([false, true])('restores the accepted draft exactly once (shared = %s)', async (shared) => {
			const stagedBody = 'For approval body';
			const { undo, cancel } = await sentMessage(shared ? 'shared' : 'personal', stagedBody);
			await fireEvent.click(undo);
			await cancel();
			await waitFor(() => expect(get(composeStore).sessions).toHaveLength(2));
			const restored = get(composeStore).sessions.find((item) => item.opts.restored);
			expect(restored?.opts).toEqual(shared
				? { draftId: 'eid-1', restored: true, accountId: '9200', from: 'sales@example.test', delegateMode: 'send_as' }
				: { draftId: 'eid-1', restored: true });
			expect(emailSubmissionCancel).toHaveBeenCalledTimes(1);
			expect(emailSubmissionCancel).toHaveBeenCalledWith('eid-1', shared ? '9200' : '71');
			if (!restored) throw new Error('Expected a restored draft');
			const sender = shared ? 'sales@example.test' : 'alice@test.local';
			const staged = lastEmailCreatePayload();
			expect(staged?.from).toEqual([{ email: sender }]);
			expect(staged?.bodyValues?.text).toMatchObject({ value: stagedBody });
			const writes = emailSetMock.mock.calls.length;
			vi.mocked(emailGet).mockResolvedValueOnce([{
				id: 'eid-1', subject: 'For approval', bodyText: stagedBody, from: [{ email: sender }],
				mailboxIds: { 'drafts-mb': true }, receivedAt: '2024-06-15T00:00:00Z',
			}]);
			if (shared) {
				vi.mocked(jmapCall).mockImplementation(async ([[method, , id]]): Promise<JmapResponse> => ({
					methodResponses: [[method, method === 'MailDraft/open' ? sharedLease('eid-1', sender) : { list: [] }, id]],
				}));
			}
			const view = render(ComposeScreen, { props: { session: restored } });
			const editor = within(view.container);
			const subject = editor.getByLabelText('Subject');
			await waitFor(() => expect(subject).toHaveValue('For approval'));
			await waitFor(() => expect(view.container.querySelector('.tiptap-editor')).toHaveTextContent(stagedBody));
			expect(emailGet).toHaveBeenCalledWith(['eid-1'], expect.anything(), expect.any(AbortSignal),
				shared ? '9200' : { accountId: '71', stillCurrent: expect.any(Function) });
			await waitFor(() => expect(composeStore.collectLiveSnapshots().some(d => d.editingDraftId === 'eid-1')).toBe(true));
			const from = editor.getByLabelText('From') as HTMLSelectElement;
			expect(from.selectedOptions[0]).toHaveTextContent(sender);

			await fireEvent.input(subject, { target: { value: 'Updated after Undo' } });
			if (shared) await fireEvent.click(editor.getByLabelText('Close'));
			else await fireEvent.keyDown(subject, { key: 'Escape' });
			const prompt = await editor.findByRole('dialog', { name: 'Unsaved draft' });
			expect(subject).toHaveValue('Updated after Undo');
			expect(view.container.querySelector('.tiptap-editor')).toHaveTextContent(stagedBody);
			await fireEvent.click(within(prompt).getByRole('button', { name: 'Discard changes' }));
			expect(get(composeStore).sessions.map((item) => item.id)).not.toContain(restored.id);
			expect(get(composeStore).sessions).toHaveLength(1);
			expect(emailSetMock).toHaveBeenCalledTimes(writes);
			expect(emailSubmissionSetMock).toHaveBeenCalledTimes(1);
			expect(emailSubmissionCancel).toHaveBeenCalledTimes(1);
		});

		it('never cancels against the current mailbox when the sending primary was missing', async () => {
			const { cancel } = await sentMessage('undiscovered');
			vi.mocked(loadSession).mockResolvedValue(replyDiscovery('72'));
			await cancel();
			expect(emailSubmissionCancel).not.toHaveBeenCalled();
			expect(await screen.findByText(t('mail.cancel_failed'))).toBeVisible();
			expect(get(composeStore).sessions).toHaveLength(1);
		});

		it.each(['subject', 'mailbox'])('does not reopen an old draft when the %s changes during Undo', async (field) => {
			const pending = deferred<JmapMethodResponse>();
			vi.mocked(emailSubmissionCancel).mockReturnValueOnce(pending.promise);
			const { cancel } = await sentMessage();
			vi.mocked(loadSession).mockResolvedValue(replyDiscovery('72'));
			const done = cancel();
			expect(emailSubmissionCancel).toHaveBeenCalledWith('eid-1', '71');
			if (field === 'subject') {
				await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'New message' } });
			} else {
				await fireEvent.change(screen.getByLabelText('From'), { target: { value: 's:9200:as' } });
				expect(screen.getByLabelText('From')).toHaveValue('s:9200:as');
			}
			pending.resolve({ cancelled: true });
			await done;
			await tick();
			expect(get(composeStore).sessions).toHaveLength(1);
			expect(get(composeStore).sessions[0].opts.restored).toBeUndefined();
			if (field === 'subject') expect(screen.getByLabelText('Subject')).toHaveValue('New message');
			else expect(screen.getByLabelText('From')).toHaveValue('s:9200:as');
		});

		it('does not offer Undo for a final receipt and preserves the parent without loading a quote', async () => {
			emailSetMock.mockClear();
			openCompose({ replyTo: 'source', replyToAddr: 'reply@example.test', omitReplyQuote: true,
				to: 'recipient@example.test', subject: 'Re: Plan' });
			render(ComposeScreen);
			await screen.findByRole('option', { name: 'sales@example.test' });
			await fireEvent.click(screen.getByRole('button', { name: 'Send' }));
			await waitFor(() => expect(get(composeStore).sessions).toHaveLength(0));
			expect(lastEmailCreatePayload()).toMatchObject({ inReplyTo: 'source', replyTo: [{ email: 'reply@example.test' }] });
			expect(toasts.some(toast => toast.actionLabel === 'Cancel')).toBe(false);
			expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull();
		});

		it('reports refusal without reopening a draft or exposing the transport error', async () => {
			vi.mocked(emailSubmissionCancel).mockRejectedValueOnce(new Error('internal failure detail'));
			const { cancel } = await sentMessage();
			await cancel();
			const alert = await screen.findByRole('alert');
			expect(alert).toHaveTextContent('Could not cancel the message. Check its status.');
			expect(alert).not.toHaveTextContent('internal failure detail');
			expect(get(composeStore).sessions).toHaveLength(1);
			expect(screen.queryByRole('button', { name: /^Undo$/ })).toBeNull();
		});
	});

	it.each(['click', 'Enter'])('autosaves a subject change and retries a failed save with %s', async (action) => {
		openCompose({ to: 'bob@test.local' });
		render(ComposeScreen);
		await waitFor(() => expect(screen.getByRole('option', { name: 'alice@test.local' })).toBeInTheDocument());
		await tick();
		const subject = screen.getByLabelText('Subject');
		const original = emailSetMock.getMockImplementation()!;
		const accepted = deferred<JmapMethodResponse>();
		let attempts = 0;
		emailSetMock.mockClear().mockImplementation(async () => {
			if (++attempts === 1) throw new Error('save unavailable');
			return accepted.promise;
		});
		vi.useFakeTimers();
		try {
			await fireEvent.input(subject, { target: { value: 'Keep this subject' } });
			await vi.advanceTimersByTimeAsync(5000);
			await tick();
			expect(emailSetMock).toHaveBeenCalledTimes(1);
			expect(subject).toHaveValue('Keep this subject');
			expect(screen.queryByText('Draft saved')).toBeNull();
			const retry = screen.getByRole('button', { name: /Draft not saved/ });
			if (action === 'Enter') await fireEvent.keyDown(retry, { key: 'Enter' });
			else await fireEvent.click(retry);
			await vi.advanceTimersByTimeAsync(0);
			expect(emailSetMock).toHaveBeenCalledTimes(2);
			for (const [create, , destroy] of emailSetMock.mock.calls) {
				expect(create?.['draft-1']).toMatchObject({ subject: 'Keep this subject' });
				expect(destroy).toBeNull();
			}
			expect(screen.queryByText('Draft saved')).toBeNull();
			accepted.resolve({ created: { 'draft-1': { id: 'saved-draft' } } });
			await vi.advanceTimersByTimeAsync(0);
			await tick();
			expect(screen.getByText('Draft saved')).toBeInTheDocument();
			expect(screen.queryByRole('button', { name: /Draft not saved/ })).toBeNull();
			expect(subject).toHaveValue('Keep this subject');
		} finally {
			vi.useRealTimers();
			emailSetMock.mockImplementation(original);
		}
	});

	describe('draft ownership across save and submission', () => {
		const member = { email: 'alice@test.local', userId: 19, accountType: 'member', hasMailbox: true } as const;
		const originalSet = emailSetMock.getMockImplementation()!;
		const originalSubmit = emailSubmissionSetMock.getMockImplementation()!;
		let receipt: ReturnType<typeof deferred<MailWriteResult>>;
		let unmount: (() => void) | undefined;

		beforeEach(() => {
			endMailLogin();
			updateMailIdentity(member, true, false);
			clearToasts();
			receipt = deferred<MailWriteResult>();
			emailSubmissionSetMock.mockClear().mockReturnValueOnce(receipt.promise);
			let saves = 0;
			let stages = 0;
			emailSetMock.mockClear().mockImplementation(async (create, _update, destroy): Promise<JmapMethodResponse> => {
				if (destroy) return { destroyed: destroy };
				if (create?.['draft-1']) return { created: { 'draft-1': { id: 'saved-' + ++saves } } };
				if (create?.['email-1']) return { created: { 'email-1': { id: 'stage-' + ++stages } } };
				throw new Error('Unexpected compose write');
			});
		});

		afterEach(() => {
			unmount?.();
			unmount = undefined;
			closeCompose();
			receipt.resolve({ kind: 'unknown' });
			vi.useRealTimers();
			emailSetMock.mockReset().mockImplementation(originalSet);
			emailSubmissionSetMock.mockReset().mockImplementation(originalSubmit);
			vi.mocked(jmapCall).mockReset();
			clearToasts();
		});

		const subject = () => screen.getByLabelText('Subject');
		const send = () => screen.getByRole('button', { name: /^Send(?:ing\.\.\.)?$/ });
		async function advance(ms = 0) {
			await vi.advanceTimersByTimeAsync(ms);
			await tick();
		}

		async function mount(draftId?: string) {
			if (draftId) {
				vi.mocked(emailGet).mockResolvedValueOnce([draftEmail(draftId, 'Reopened', '')]);
				openCompose({ draftId });
			} else {
				openCompose({ to: 'recipient@example.test' });
			}
			unmount = render(ComposeScreen).unmount;
			await screen.findByRole('option', { name: member.email });
			if (draftId) await waitFor(() => expect(subject()).toHaveValue('Reopened'));
			await tick();
			vi.useFakeTimers();
		}

		async function reopen(draftId: string, nextLogin = false, discardChanges = false) {
			await fireEvent.click(screen.getByLabelText('Close'));
			if (discardChanges) {
				const review = screen.getByRole('dialog', { name: 'Unsaved draft' });
				expect(within(review).getByRole('button', { name: 'Save and close' })).toBeDisabled();
				const writes = emailSetMock.mock.calls.length;
				await fireEvent.click(within(review).getByRole('button', { name: 'Discard changes' }));
				expect(emailSetMock).toHaveBeenCalledTimes(writes);
			}
			expect(screen.queryByTestId('compose-screen')).toBeNull();
			unmount?.();
			unmount = undefined;
			vi.useRealTimers();
			if (nextLogin) {
				endMailLogin();
				updateMailIdentity(member, true, false);
			}
			await mount(draftId);
			expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe(draftId);
		}

		it('keeps the queued personal sender and staged file visible after an editor change', async () => {
			openCompose({
				to: 'recipient@example.test', subject: 'A02',
				attachments: [{ name: 'sample.txt', blobId: 'b1', size: 3, type: 'text/plain' }],
			});
			unmount = render(ComposeScreen).unmount;
			await screen.findByRole('option', { name: member.email });
			await fireEvent.click(send());
			await waitFor(() => expect(emailSubmissionSetMock).toHaveBeenCalledOnce());
			receipt.resolve({ kind: 'queued', operation: 'submission', offline: true });
			const status = (await screen.findByText(t('mail.submission_queued'))).closest('[role="status"]');
			await fireEvent.click(screen.getByRole('button', { name: 'Remove attachment sample.txt' }));
			expect(screen.queryByRole('button', { name: 'Remove attachment sample.txt' })).toBeNull();
			expect(status).toBeVisible();
			expect(status).toHaveTextContent(member.email);
			expect(status).toHaveTextContent('sample.txt');
			expect(screen.getByRole('button', { name: t('compose.discard') })).toBeDisabled();
			expect(send()).toBeDisabled();
			expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
		});

		it('keeps a failed inline upload on a saved draft and queues the retried file once', async () => {
			const image = new File(['chart'], 'chart.png', { type: 'image/png' });
			const blobId = 'a'.repeat(64);
			const retry = deferred<void>();
			const revoke = vi.fn();
			vi.stubGlobal('URL', class extends URL {
				static createObjectURL = vi.fn(() => 'blob:chart');
				static revokeObjectURL = revoke;
			});
			vi.mocked(sha256Hex).mockResolvedValue(blobId);
			vi.mocked(putBlob).mockRejectedValueOnce(new Error('Upload interrupted')).mockReturnValueOnce(retry.promise);
			try {
				await mount();
				await fireEvent.input(subject(), { target: { value: 'Chart' } });
				await advance(5000);
				expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe('saved-1');

				await fireEvent.click(screen.getByRole('button', { name: 'Insert image' }));
				const picker = within(screen.getByRole('dialog', { name: 'Insert image' }));
				await fireEvent.change(picker.getByLabelText('Upload image from your computer'), { target: { files: [image] } });
				await advance(5000);
				expect(document.querySelector('.tiptap-editor img')).toBeNull();
				expect(revoke).toHaveBeenCalledWith('blob:chart');
				expect(emailSetMock).toHaveBeenCalledOnce();
				expect(screen.getByText('chart.png')).toBeVisible();

				await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
				await advance();
				expect(send()).toBeDisabled();
				expect(screen.getByRole('button', { name: 'Cancel upload of chart.png' })).toBeEnabled();
				expect(vi.mocked(putBlob).mock.calls[1][1]).toBe(image);
				retry.resolve();
				await advance();
				expect(screen.getByRole('button', { name: 'Remove attachment chart.png' })).toBeEnabled();
				await fireEvent.click(send());
				await advance();
				const staged = emailSetMock.mock.calls[1][0]?.['email-1'] as { attachments: unknown[] };
				expect(staged.attachments).toEqual([{ blobId, name: image.name, size: image.size, type: image.type }]);
				receipt.resolve({ kind: 'queued', operation: 'submission', offline: true });
				await advance();
				expect(screen.getByText(t('mail.submission_queued')).closest('[role="status"]')).toHaveTextContent(image.name);
				expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
				expect(putBlob).toHaveBeenCalledTimes(2);
				expect(revoke).toHaveBeenCalledOnce();
			} finally {
				retry.resolve();
				vi.mocked(putBlob).mockReset();
				vi.mocked(sha256Hex).mockReset();
				vi.unstubAllGlobals();
			}
		});

		async function pendingSend() {
			await mount();
			await fireEvent.input(subject(), { target: { value: 'Autosaved' } });
			await advance(5000);
			expect(screen.getByText('Draft saved')).toBeVisible();
			const saved = composeStore.collectLiveSnapshots()[0].editingDraftId;
			expect(saved).toBe('saved-1');
			await fireEvent.click(send());
			await advance();
			expect(emailSetMock).toHaveBeenCalledTimes(2);
			expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
			const { emailId: staged } = emailSubmissionSetMock.mock.calls[0][0]['sub-1'] as { emailId: string };
			expect(staged).toBe('stage-1');
			return { saved: saved!, staged };
		}

		describe('From selection', () => {
			const from = () => screen.getByLabelText('From') as HTMLSelectElement;
			const select = (value: string) => fireEvent.change(from(), { target: { value } });
			const edit = (value: string) => fireEvent.input(subject(), { target: { value } });
			const draftCalls = () => vi.mocked(jmapCall).mock.calls
				.flatMap(([calls]) => calls).filter(([method]) => method.startsWith('MailDraft/'));

			beforeEach(() => {
				getDelegatedAccountsMock.mockResolvedValue([{
					id: '9200', name: 'team@example.test', isReadOnly: false,
					grants: ['full_access', 'send_as'], sendAsAliases: ['sales@example.test'],
				}, {
					id: '9300', name: 'support@example.test', isReadOnly: true,
					grants: ['send_on_behalf'], sendAsAliases: [],
				}]);
			});

			async function submitAs(account: string, sender: string) {
				await edit('Confirm sender');
				await fireEvent.click(send());
				await advance();
				expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
				const [create, submittedAccount, options] = emailSubmissionSetMock.mock.calls[0];
				expect(submittedAccount).toBe(account);
				if (account === '9300') {
					expect(emailSetMock).not.toHaveBeenCalled();
					expect(options?.onlineOnly).toBe(true);
					expect(create['sub-1']).toMatchObject({
						delegateMode: 'send_on_behalf',
						inlineEmail: { from: [{ email: sender }], subject: 'Confirm sender' },
					});
					expect(create['sub-1']).not.toHaveProperty('emailId');
				} else {
					expect(emailSetMock).toHaveBeenCalledOnce();
					expect(emailSetMock.mock.calls[0][3]).toBe(account);
					expect(lastEmailCreatePayload()?.from).toEqual([{ email: sender }]);
					expect(create['sub-1']).toMatchObject({ emailId: 'stage-1', delegateMode: 'send_as' });
				}
				expect(create['sub-1']).not.toHaveProperty('envelope');
			}

			it.each([
				['removed@example.test', 'send_as'],
				[member.email, 'send_on_behalf'],
				['team@example.test', 'send_on_behalf'],
			])('requires explicit reselection for recovered %s (%s)', async (address, delegateMode) => {
				openCompose({ to: 'recipient@example.test', accountId: '9200', from: address,
					delegateMode, isRecoveredSnapshot: true, subject: 'Recovered' });
				unmount = render(ComposeScreen).unmount;
				await screen.findByRole('option', { name: 'team@example.test' });
				vi.useFakeTimers();
				expect(from()).toHaveValue('');
				expect(send()).toBeDisabled();
				await edit('Still here');
				await advance(5000);
				expect(emailSetMock).not.toHaveBeenCalled();
				expect(emailSubmissionSetMock).not.toHaveBeenCalled();
				expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({ from: address, delegateMode });
				await select('s:9200:as');
				await submitAs('9200', 'team@example.test');
			});

			it.each([
				['alias:sales%40example.test', 'sales@example.test', 'send_as'],
				['onbehalf', member.email, 'send_on_behalf'],
			])('requires reselection after Undo loses the %s grant', async (token, address, mode) => {
				getDelegatedAccountsMock.mockResolvedValueOnce([{
					id: '9200', name: 'team@example.test', isReadOnly: false,
					grants: ['full_access', 'send_as', 'send_on_behalf'], sendAsAliases: ['sales@example.test'],
				}]);
				await mount();
				await advance();
				await select('s:9200:' + token);
				await edit('Keep this draft');
				await fireEvent.click(send());
				await advance();
				expect(emailSubmissionSetMock.mock.calls[0][0]['sub-1']).toMatchObject({ delegateMode: mode });
				receipt.resolve({ kind: 'online', response: {
					accountId: '9200', created: { 'sub-1': pendingReceipt('stage-1') },
				} });
				await advance();
				await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
				await advance();
				const restored = get(composeStore).sessions.find(item => item.opts.restored)!;
				expect(restored.opts).toMatchObject({ accountId: '9200', from: address, delegateMode: mode });
				unmount?.();
				getDelegatedAccountsMock.mockResolvedValueOnce([{
					id: '9200', name: 'team@example.test', isReadOnly: false,
					grants: ['full_access', 'send_as'], sendAsAliases: [],
				}]);
				vi.mocked(emailGet).mockResolvedValueOnce([{
					id: 'stage-1', subject: 'Keep this draft', from: [{ email: 'team@example.test' }],
					to: [{ email: 'recipient@example.test' }], mailboxIds: { 'drafts-mb': true }, receivedAt: '2024-06-15T00:00:00Z',
				}]);
				unmount = render(ComposeScreen, { props: { session: restored } }).unmount;
				await advance();
				expect(subject()).toHaveValue('Keep this draft');
				expect(from()).toHaveValue('');
				expect(from()).toBeEnabled();
				expect(send()).toBeDisabled();
				await edit('Still here');
				await advance(5000);
				expect(emailSetMock).toHaveBeenCalledOnce();
				vi.mocked(jmapCall).mockImplementationOnce(async ([[method, , id]]): Promise<JmapResponse> => ({
					methodResponses: [[method, sharedLease('stage-1', 'team@example.test'), id]],
				}));
				await select('s:9200:as');
				await advance();
				expect(from()).toHaveValue('s:9200:as');
				expect(send()).toBeEnabled();
			});

			it('offers only on-behalf sending when full access accompanies that grant', async () => {
				getDelegatedAccountsMock.mockResolvedValueOnce([{
					id: '9200', name: 'team@example.test', isReadOnly: false,
					grants: ['full_access', 'send_on_behalf'], sendAsAliases: ['stale@example.test'],
				}]);
				openCompose({ accountId: '9200', from: 'team@example.test', to: 'recipient@example.test', subject: 'Update' });
				unmount = render(ComposeScreen).unmount;
				await waitFor(() => expect(from()).toHaveValue('s:9200:onbehalf'));
				expect(Array.from(from().options, option => option.value).filter(value => value.startsWith('s:')))
					.toEqual(['s:9200:onbehalf']);
				await fireEvent.click(send());
				await waitFor(() => expect(emailSubmissionSetMock).toHaveBeenCalledOnce());
				expect(lastEmailCreatePayload()?.from).toEqual([{ email: member.email }]);
				expect(emailSubmissionSetMock.mock.calls[0][0]['sub-1']).toMatchObject({ delegateMode: 'send_on_behalf' });
			});

			it('keeps both granted modes and restores the transient editor on Undo', async () => {
				getDelegatedAccountsMock.mockResolvedValueOnce([{
					id: '9300', name: 'support@example.test', isReadOnly: true,
					grants: ['send_as', 'send_on_behalf'], sendAsAliases: [],
				}]);
				await mount();
				await advance();
				await select('s:9300:as');
				expect(from()).toHaveValue('s:9300:as');
				await select('s:9300:onbehalf');
				await edit('Still composing');
				await advance(5100);
				await submitAs('9300', member.email);
				const accepted = pendingReceipt('713');
				receipt.resolve({ kind: 'online', response: {
					accountId: '9300', created: { 'sub-1': accepted },
				} });
				await advance();
				expect(composeStore.collectLiveSnapshots()).toHaveLength(0);
				const pending = deferred<JmapMethodResponse>();
				vi.mocked(emailSubmissionCancel).mockReturnValueOnce(pending.promise);
				await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
				expect(screen.getByLabelText('Close')).toBeDisabled();
				const id = get(composeStore).sessions[0].id;
				composeStore.requestClose(id);
				expect(await fireEvent.keyDown(screen.getByTestId('compose-screen'), { key: 'Escape' })).toBe(false);
				await advance(15000);
				expect(get(composeStore).sessions[0]?.id).toBe(id);
				pending.resolve({ cancelled: true });
				await advance();
				expect(emailSubmissionCancel).toHaveBeenCalledWith('713', '9300');
				expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull();
				expect(subject()).toHaveValue('Confirm sender');
				expect(from()).toHaveValue('s:9300:onbehalf');
				expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({ accountId: '9300', subject: 'Confirm sender' });
				expect(send()).toBeEnabled();
				expect(emailSetMock).not.toHaveBeenCalled();
			});

			it('reports an unconfirmed inline cancellation without offering another send', async () => {
				await mount();
				await advance();
				await select('s:9300:onbehalf');
				await submitAs('9300', member.email);
				receipt.resolve({ kind: 'online', response: {
					accountId: '9300', created: { 'sub-1': pendingReceipt('713') },
				} });
				await advance();
				vi.mocked(emailSubmissionCancel).mockResolvedValueOnce({ cancelled: false });
				await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
				await advance();
				expect(screen.getByRole('alert')).toHaveTextContent(t('mail.cancel_failed'));
				expect(subject()).toHaveValue('Confirm sender');
				expect(send()).toBeDisabled();
				expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
			});

			it('blocks discard through inline acceptance and toast cancellation', async () => {
				await mount();
				await advance();
				await select('s:9300:onbehalf');
				await submitAs('9300', member.email);
				const id = get(composeStore).sessions[0].id;
				composeStore.requestClose(id);
				await advance();
				expect(screen.queryByRole('dialog', { name: 'Unsaved draft' })).toBeNull();
				const accepted = pendingReceipt('713');
				receipt.resolve({ kind: 'online', response: {
					accountId: '9300', created: { 'sub-1': accepted },
				} });
				await advance();
				const pending = deferred<JmapMethodResponse>();
				vi.mocked(emailSubmissionCancel).mockReturnValueOnce(pending.promise);
				const cancel = toasts.find(toast => toast.actionLabel === 'Cancel')!.onAction!;
				void cancel();
				await advance();
				expect(emailSubmissionCancel).toHaveBeenCalledWith('713', '9300');
				expect(screen.queryByRole('button', { name: 'Discard changes' })).toBeNull();
				expect(screen.getByLabelText('Discard')).toBeDisabled();
				composeStore.requestClose(id);
				await advance();
				expect(get(composeStore).sessions[0]?.id).toBe(id);
				pending.resolve({ cancelled: true });
				await advance();
				expect(subject()).toHaveValue('Confirm sender');
				expect(screen.getByLabelText('Close')).toBeEnabled();
			});

			it('keeps the text after revocation without retrying through a personal mailbox', async () => {
				await mount();
				await advance();
				await select('s:9300:onbehalf');
				await submitAs('9300', member.email);
				getDelegatedAccountsMock.mockClear();
				receipt.resolve({ kind: 'online', response: {
					accountId: '9300', notCreated: { 'sub-1': { type: 'forbidden', description: 'Grant revoked' } },
				} });
				await advance();
				expect(screen.getByText(t('compose.send_failed'))).toBeVisible();
				expect(subject()).toHaveValue('Confirm sender');
				expect(getDelegatedAccountsMock).toHaveBeenCalledOnce();
				expect(from()).toHaveValue('');
				expect(send()).toBeDisabled();
				await select('s:9200:as');
				expect(from()).toHaveValue('s:9200:as');
				expect(send()).toBeEnabled();
				expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
				expect(emailSetMock).not.toHaveBeenCalled();
			});

			it.each(['alias', 'on behalf'])('describes the actual %s sender before sending', async (mode) => {
				await mount();
				await advance();
				const alias = mode === 'alias';
				const name = alias ? 'sales@example.test' : 'support@example.test';
				const label = alias ? name : t('compose.on_behalf_of', { name });
				const option = screen.getByRole('option', { name: label }) as HTMLOptionElement;
				await select(option.value);
				const expected = alias ? t('compose.sendingAsShared', { name }) : t('compose.sendingOnBehalf', { name });
				const incorrect = alias ? t('compose.sendingOnBehalf', { name: 'team@example.test' }) : t('compose.sendingAsShared', { name });
				expect(screen.getByText(expected)).toBeVisible();
				if (!alias) {
					const display = screen.getByText('On behalf of · ID 9300 · support@example.test');
					expect(display).toBeVisible();
					expect(display.dataset.identity).not.toContain(member.email);
					expect(composeStore.collectLiveSnapshots()[0].from).toBe(member.email);
				}
				expect(screen.queryByText(incorrect)).toBeNull();
				await submitAs(alias ? '9200' : '9300', alias ? name : member.email);
			});

			it.each([
				['empty mailbox', 's::as'],
				['unknown mailbox', 's:9999:as'],
				['ungranted send as', 's:9300:as'],
				['unavailable on behalf', 's:9200:onbehalf'],
				['unknown mode', 's:9200:other'],
				['removed shared alias', 's:9200:alias:' + encodeURIComponent('removed@example.test')],
				['removed personal alias', 'a:removed@example.test'],
				['removed delegate', 'd:removed@example.test'],
			])('ignores a stale From option (%s) without redirecting a new message', async (_, stale) => {
				await mount();
				await advance();
				const alias = screen.getByRole('option', { name: 'sales@example.test' }) as HTMLOptionElement;
				await select(alias.value);
				// A native select collapses absent values to ''. Preserve the obsolete
				// option to exercise a change event after the grant list has changed.
				from().add(new Option('Previous choice', stale));
				await select(stale);
				await advance(5000);
				expect(emailSetMock).not.toHaveBeenCalled();
				expect(emailSubmissionSetMock).not.toHaveBeenCalled();
				expect(draftCalls()).toHaveLength(0);
				expect(from()).toHaveValue(alias.value);
				expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({
					accountId: '9200', from: 'sales@example.test', editingDraftId: null,
				});
				await submitAs('9200', 'sales@example.test');
			});

			it('uses the personal sender and envelope for a new message after shared acceptance', async () => {
				const personal = { id: 'my-drafts', role: 'drafts', name: 'Drafts' };
				vi.mocked(mailboxGet).mockResolvedValueOnce([personal])
					.mockResolvedValueOnce([{ ...personal, id: 'team-drafts' }])
					.mockResolvedValueOnce([personal]);
				await mount();
				await advance();
				const alias = screen.getByRole('option', { name: 'sales@example.test' }) as HTMLOptionElement;
				await select(alias.value);
				await edit('Shared message');
				await fireEvent.click(send());
				await advance();
				expect(emailSetMock.mock.calls[0][3]).toBe('9200');
				expect(lastEmailCreatePayload()).toMatchObject({ mailboxIds: { 'team-drafts': true } });
				expect(lastEmailCreatePayload()?.from).toEqual([{ email: 'sales@example.test' }]);
				expect(emailSubmissionSetMock.mock.calls[0][0]['sub-1']).toMatchObject({
					emailId: 'stage-1',
				});
				expect(emailSubmissionSetMock.mock.calls[0][0]['sub-1']).not.toHaveProperty('envelope');
				receipt.resolve({ kind: 'online', response: { accountId: '9200', created: { 'sub-1': pendingReceipt('stage-1') } } });
				await advance();
				expect(screen.getByRole('button', { name: /^Undo$/ })).toBeVisible();
				expect(from()).toHaveValue('own');
				await fireEvent.input(screen.getByLabelText(t('compose.to')), { target: { value: 'new@example.test' } });
				await edit('Personal message');
				await fireEvent.click(send());
				await advance();
				expect(emailSetMock.mock.calls.map(call => call[3])).toEqual(['9200', null]);
				expect(emailSubmissionSetMock).toHaveBeenCalledTimes(2);
				expect(lastEmailCreatePayload()).toMatchObject({
					mailboxIds: { 'my-drafts': true },
					from: [{ email: member.email }], subject: 'Personal message', to: [{ email: 'new@example.test' }],
				});
				expect(emailSubmissionSetMock.mock.calls[1][0]['sub-1']).toMatchObject({
					emailId: 'stage-2',
				});
				expect(emailSubmissionSetMock.mock.calls[1][0]['sub-1']).not.toHaveProperty('envelope');
			});

			it('never saves or cleans an existing personal draft in the shared mailbox', async () => {
				await mount('personal-first');
				await advance();
				expect(screen.getByRole('option', { name: 'team@example.test' })).toBeInTheDocument();
				await select('s:9200:as');
				await edit('Keep this personal');
				await advance(5000);
				expect(emailSetMock.mock.calls.map(call => call[3])).toEqual([null, null]);
				expect(emailSetMock.mock.calls[0][0]?.['draft-1']).toMatchObject({ subject: 'Keep this personal' });
				expect(emailSetMock.mock.calls[1][2]).toEqual(['personal-first']);
				expect(from()).toHaveValue('own');
				expect(draftCalls()).toHaveLength(0);
			});

			it.each(['own', 'alias', 'behalf', 'after rejection'])('pins the shared sender after autosave (%s)', async (choice) => {
				getDelegatedAccountsMock.mockResolvedValueOnce([{
					id: '9200', name: 'team@example.test', isReadOnly: false,
					grants: ['full_access', 'send_as', 'send_on_behalf'], sendAsAliases: ['sales@example.test'],
				}]);
				await mount();
				await advance();
				const alias = screen.getByRole('option', { name: 'sales@example.test' }) as HTMLOptionElement;
				await select('s:9200:as');
				expect(from()).toHaveValue('s:9200:as');
				const session = sharedLease('saved-1', 'team@example.test');
				const next = { ...session, messageId: 'saved-2', contentRevision: '2' };
				vi.mocked(emailGet).mockResolvedValueOnce([{
					id: session.messageId, receivedAt: session.receivedAt, mailboxIds: {},
				}]);
				vi.mocked(jmapCall).mockImplementation(async ([[method, args, id]]): Promise<JmapResponse> => {
					if (method === 'EmailTemplate/list') return { methodResponses: [[method, { list: [] }, id]] };
					if (method === 'MailDraft/open') return { methodResponses: [[method, session, id]] };
					if (method === 'MailDraft/replace') {
						const { draft } = args as { draft: { from: { email: string }[] } };
						if (draft.from[0].email.toLowerCase() !== session.finalSenderAddress) {
							return { methodResponses: [[method, { type: 'forbidden' }, id]] };
						}
						return { methodResponses: [[method, next, id]] };
					}
					throw new Error('Unexpected compose method: ' + method);
				});
				await edit('New shared draft');
				await advance(5000);
				expect(draftCalls()).toHaveLength(1);
				expect(draftCalls()[0]).toMatchObject([
					'MailDraft/open', { accountId: '9200', messageId: session.messageId }, expect.any(String),
				]);
				expect(from()).toBeDisabled();
				expect(from().querySelector('option[value="s:9200:onbehalf"]')).toBeDisabled();
				if (choice === 'after rejection') {
					await fireEvent.click(send());
					await advance();
					expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
					receipt.resolve({ kind: 'online', response: {
						accountId: '9200', notCreated: { 'sub-1': { type: 'forbidden', description: 'Grant revoked' } },
					} });
					await advance();
					expect(from()).toHaveValue('');
					expect(send()).toBeDisabled();
					expect(from()).toBeEnabled();
					await select(alias.value);
					expect(from()).toHaveValue('');
					await select('s:9200:as');
					expect(from()).toBeDisabled();
					expect(send()).toBeEnabled();
					return;
				}
				await select(choice === 'own' ? 'own' : choice === 'alias' ? alias.value : 's:9200:onbehalf');
				await edit('Keep this shared');
				await advance(5000);
				expect(emailSetMock).toHaveBeenCalledOnce();
				expect(emailSetMock.mock.calls[0][3]).toBe('9200');
				expect(from()).toHaveValue('s:9200:as');
				expect(draftCalls()).toHaveLength(2);
				expect(draftCalls()[1]).toMatchObject([
					'MailDraft/replace', {
						accountId: '9200', id: session.id, expectedEpoch: '1', baseRevision: '1',
						draft: { subject: 'Keep this shared', from: [{ email: 'team@example.test' }] },
					}, expect.any(String),
				]);
				expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe(next.messageId);
			});

			it.each(['saving', 'sending'])('keeps a new personal message in one mailbox while %s', async (phase) => {
				await mount();
				await advance();
				const save = deferred<JmapMethodResponse>();
				await edit('Stay personal');
				if (phase === 'saving') {
					emailSetMock.mockReturnValueOnce(save.promise);
					await advance(5000);
				} else {
					await fireEvent.click(send());
					await advance();
					expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
				}
				expect(emailSetMock).toHaveBeenCalledOnce();
				expect(emailSetMock.mock.calls[0][3]).toBeNull();
				await select('s:9200:as');
				save.resolve({ created: { 'draft-1': { id: 'saved-1' } } });
				receipt.resolve({ kind: 'queued', operation: 'submission', offline: true });
				await advance();
				expect(from()).toHaveValue('own');
				if (phase === 'saving') expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe('saved-1');
				else expect(screen.getByText(t('mail.submission_queued'))).toBeVisible();
				await select('s:9200:as');
				expect(from()).toHaveValue('own');
				expect(emailSetMock).toHaveBeenCalledOnce();
			});
		});

		it.each([
			['saved', 'pending', 'compose.sending'],
			['staged', 'pending', 'compose.sending'],
			['saved', 'unknown', 'mail.write_unknown'],
			['staged', 'unknown', 'mail.write_unknown'],
			['saved', 'queued', 'mail.submission_queued'],
			['staged', 'queued', 'mail.submission_queued'],
		] as const)('blocks save and repeat send on the %s ID while %s', async (id, state, message) => {
			const ids = await pendingSend();
			if (state !== 'pending') {
				receipt.resolve(state === 'unknown'
					? { kind: 'unknown' } : { kind: 'queued', operation: 'submission', offline: true });
				await advance();
			}
			await reopen(ids[id]);
			await fireEvent.input(subject(), { target: { value: 'Preserve my edit' } });
			await advance(5000);
			await fireEvent.keyDown(subject(), { key: 'Enter', ctrlKey: true });
			send().click();
			await advance();
			expect(emailSetMock).toHaveBeenCalledTimes(2);
			expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
			expect(send()).toBeDisabled();
			expect(screen.getAllByText(t(message))[0]).toBeVisible();
			expect(subject()).toHaveValue('Preserve my edit');
			expect(document.querySelector('.undo-toast')).toBeNull();

			if (state === 'pending') {
				receipt.resolve({ kind: 'unknown' });
				await advance();
				expect(screen.getByText(t('mail.write_unknown'))).toBeVisible();
				expect(send()).toBeDisabled();
				expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
			}
		});

		it.each([
			{ kind: 'unknown' },
			{ kind: 'online', response: {
				created: { 'sub-1': { id: 'conflicting' } },
				notCreated: { 'sub-1': { type: 'overQuota', description: '' } },
			} },
		] as const)('keeps edits and explains an unconfirmed $kind submission after the revision changes', async (result) => {
			const { staged } = await pendingSend();
			const ranked = getSendCount('recipient@example.test');
			await fireEvent.input(subject(), { target: { value: 'Newer text' } });
			receipt.resolve(result);
			await advance(5000);
			expect(subject()).toHaveValue('Newer text');
			expect(screen.getByText(t('mail.write_unknown'))).toBeVisible();
			expect(screen.queryByText(t('mail.submission_queued'))).toBeNull();
			expect(send()).toBeDisabled();
			expect(emailSetMock).toHaveBeenCalledTimes(2);
			expect(emailSubmissionSetMock).toHaveBeenCalledOnce();
			expect(document.querySelector('.undo-toast')).toBeNull();
			expect(getSendCount('recipient@example.test')).toBe(ranked);
			await reopen(staged, false, true);
			expect(send()).toBeDisabled();
			expect(screen.getByText(t('mail.write_unknown'))).toBeVisible();
		});

		it.each([
			['draft-1', 'unknown'], ['draft-1', 'malformed'],
			['email-1', 'unknown'], ['email-1', 'malformed'],
		] as const)('preserves the prior draft after an edited %s receives a late %s result', async (key, result) => {
			await mount('prior');
			const create = deferred<MailWriteResult>();
			emailSetMock.mockReturnValueOnce(create.promise);
			await fireEvent.input(subject(), { target: { value: 'First version' } });
			if (key === 'email-1') await fireEvent.click(send());
			await advance(key === 'draft-1' ? 5000 : 0);
			expect(emailSetMock).toHaveBeenCalledOnce();
			expect(emailSetMock.mock.calls[0][0]?.[key]).toMatchObject({ subject: 'First version' });
			await fireEvent.input(subject(), { target: { value: 'Newer draft' } });
			create.resolve(result === 'unknown' ? { kind: 'unknown' } : {
				kind: 'online', response: { created: { unexpected: { id: 'unrelated' } } },
			});
			await advance(5000);
			expect(emailSetMock).toHaveBeenCalledOnce();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
			expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({ editingDraftId: 'prior', subject: 'Newer draft' });
			expect(send()).toBeDisabled();
			expect(screen.getByText(t('mail.write_unknown'))).toBeVisible();
			expect(screen.queryByText('Draft saved')).toBeNull();
			expect(document.querySelector('.undo-toast')).toBeNull();
			await reopen('prior', false, true);
			expect(send()).toBeDisabled();
			expect(screen.getByText(t('mail.write_unknown'))).toBeVisible();
		});

		it.each(['different draft', 'new login'])('allows a fresh save and send for a %s', async (mode) => {
			const ids = await pendingSend();
			receipt.resolve({ kind: 'queued', operation: 'submission', offline: true });
			await advance();
			await reopen(mode === 'new login' ? ids.saved : 'unrelated', mode === 'new login');
			expect(send()).toBeEnabled();
			await fireEvent.input(subject(), { target: { value: 'Fresh change' } });
			await advance(5000);
			expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe('saved-2');
			await fireEvent.click(send());
			await advance();
			expect(emailSubmissionSetMock).toHaveBeenCalledTimes(2);
			expect(emailSubmissionSetMock.mock.calls[1][0]['sub-1']).toMatchObject({ emailId: 'stage-2' });
		});
	});

	it('renders nothing when composeStore is closed', () => {
		render(ComposeScreen);
		expect(screen.queryByTestId('compose-screen')).toBeNull();
	});

	it('renders compose screen overlay when composeStore is open', () => {
		openCompose();
		render(ComposeScreen);
		expect(screen.getByTestId('compose-screen')).toBeInTheDocument();
	});

	it('has position: absolute; inset: 0 on the overlay', () => {
		openCompose();
		render(ComposeScreen);
		const el = screen.getByTestId('compose-screen');
		expect(el.style.position).toBe('absolute');
		expect(['0', '0px']).toContain(el.style.inset);
	});

	it('has role="dialog" and aria-modal="true"', () => {
		openCompose();
		render(ComposeScreen);
		const el = screen.getByTestId('compose-screen');
		expect(el).toHaveAttribute('role', 'dialog');
		expect(el).toHaveAttribute('aria-modal', 'true');
	});

	it('header contains close button that calls composeStore.close()', async () => {
		openCompose();
		render(ComposeScreen);
		const closeBtn = screen.getByLabelText('Close');
		expect(closeBtn).toBeInTheDocument();
		await fireEvent.click(closeBtn);
		expect(screen.queryByTestId('compose-screen')).toBeNull();
	});

	// Multi-compose (QoL #18): minimize keeps the window MOUNTED (CSS-hidden), never
	// unmounts it — so in-flight uploads + editor content survive. The dock bar itself
	// is rendered by ComposeDock (see ComposeDock.test.ts), not by ComposeScreen.
	it('minimize button hides the screen via CSS (stays mounted)', async () => {
		openCompose();
		render(ComposeScreen);
		const minimizeBtn = screen.getByLabelText('Minimize');
		expect(minimizeBtn).toBeInTheDocument();
		await fireEvent.click(minimizeBtn);
		await tick();
		const el = screen.getByTestId('compose-screen'); // still in the DOM
		expect(el.style.display).toBe('none');
	});

	it('CSS-hides the screen when the session is minimized', async () => {
		openCompose();
		render(ComposeScreen);
		composeStore.minimize();
		await tick();
		expect(screen.getByTestId('compose-screen').style.display).toBe('none');
	});

	it('restore re-shows the maximized screen', async () => {
		const id = composeStore.open()!;
		composeStore.minimize(id);
		render(ComposeScreen);
		expect(screen.getByTestId('compose-screen').style.display).toBe('none');
		composeStore.restore(id);
		await tick();
		expect(screen.getByTestId('compose-screen').style.display).toBe('flex');
	});

	it('renders header with compose title', () => {
		openCompose({ subject: 'Test' });
		render(ComposeScreen);
		expect(screen.getByText('New message')).toBeInTheDocument();
	});

	it('renders body area with sj-compose-body class', () => {
		openCompose();
		render(ComposeScreen);
		const body = document.querySelector('.sj-compose-body');
		expect(body).not.toBeNull();
	});

	describe('message column', () => {
		it('renders To input with value from composeStore opts', () => {
			openCompose({ to: 'a@b.com', subject: 'Hi' });
			render(ComposeScreen);
			const toInput = screen.getByPlaceholderText('alice@example.com, bob@example.com') as HTMLInputElement;
			expect(toInput.value).toBe('a@b.com');
		});

		it('renders Subject input with value from composeStore opts', () => {
			openCompose({ to: 'a@b.com', subject: 'Hi' });
			render(ComposeScreen);
			const subjectInput = screen.getByLabelText('Subject') as HTMLInputElement;
			expect(subjectInput.value).toBe('Hi');
		});

		it('shows Cc reveal button when Cc is hidden', () => {
			openCompose({ to: 'a@b.com' });
			render(ComposeScreen);
			expect(screen.getByText('Cc')).toBeInTheDocument();
		});

		it('does not show Cc input field when Cc is hidden', () => {
			openCompose({ to: 'a@b.com' });
			render(ComposeScreen);
			expect(screen.queryByLabelText('Cc')).toBeNull();
		});

		it('shows Cc input field after clicking Cc reveal button', async () => {
			openCompose({ to: 'a@b.com' });
			render(ComposeScreen);
			await fireEvent.click(screen.getByText('Cc'));
			expect(screen.getByLabelText('Cc')).toBeInTheDocument();
		});

		it('shows Bcc input field after clicking Bcc reveal button', async () => {
			openCompose({ to: 'a@b.com' });
			render(ComposeScreen);
			await fireEvent.click(screen.getByText('Bcc'));
			expect(screen.getByLabelText('Bcc')).toBeInTheDocument();
		});

		it('renders From select', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByLabelText('From')).toBeInTheDocument();
		});

		it('defaults the From selector and submitted message to the primary address', async () => {
			emailSetMock.mockClear();
			openCompose({ to: 'bob@test.local', subject: 'Primary sender' });
			render(ComposeScreen);

			const from = screen.getByLabelText('From') as HTMLSelectElement;
			expect(from.value).toBe('own');
			expect(from.selectedOptions[0]?.textContent).toBe('alice@test.local');
			await waitFor(() => {
				expect(fetch).toHaveBeenCalledWith(
					'/auth/me',
					expect.objectContaining({ method: 'GET', credentials: 'include' })
				);
			});

			await fireEvent.click(screen.getByText('Send'));
			await waitFor(() => {
				expect(lastEmailCreatePayload()?.from).toEqual([{ email: 'alice@test.local' }]);
			});
		});

		it('aborts the certificate read and ignores a late 403 on logout', async () => {
			const { riskRemediation } = await import('$lib/stores/riskRemediation');
			const certs = deferred<Response>();
			let signal: AbortSignal | null | undefined;
			stubFetchRoutes([
				['/auth/me/smime/certs', (_url: string, options: RequestInit) => { signal = options.signal; return certs.promise; }],
				['/auth/me', { email: 'alice@test.local' }],
				['/api/settings/signatures-list', []],
				['/jmap', { methodResponses: [] }]
			]);
			openCompose({});
			render(ComposeScreen);
			await waitFor(() => expect(signal?.aborted).toBe(false));
			endMailLogin();
			expect(signal?.aborted).toBe(true);
			certs.resolve(Response.json({ remediation: 'risk' }, { status: 403 }));
			await new Promise(resolve => setTimeout(resolve, 0));
			expect(get(riskRemediation).pending).toBe(false);
		});

		it('retains personal sender discovery when From switches before /auth/me completes', async () => {
			const me = deferred<Response>();
			let signal: AbortSignal | null | undefined;
			stubFetchRoutes([
				[/\/auth\/me$/, (_url: string, options: RequestInit) => { signal = options.signal; return me.promise; }],
				['/auth/me/', {}],
				['/api/settings/signatures-list', []],
				['/jmap', { methodResponses: [] }]
			]);
			getDelegatedAccountsMock.mockResolvedValue([{
				id: '42', name: 'team@example.test', isReadOnly: false, grants: ['send_as'], sendAsAliases: []
			}]);
			openCompose({});
			render(ComposeScreen);
			const from = screen.getByLabelText('From');
			await screen.findByRole('option', { name: 'team@example.test' });
			await fireEvent.change(from, { target: { value: 's:42:as' } });
			expect(signal?.aborted).toBe(false);
			me.resolve(Response.json({
				email: 'alice@test.local', aliases: [{ email: 'alias@example.test' }], delegates: [{ email: 'delegate@example.test' }]
			}));
			await screen.findByRole('option', { name: 'alias@example.test' });
			expect(screen.queryByRole('option', { name: 'delegate@example.test' })).toBeNull();
			expect(from).toHaveValue('s:42:as');
			expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({ from: 'team@example.test', accountId: '42' });
		});

		it('offers owned aliases and submits the selected alias as From', async () => {
			emailSetMock.mockClear();
			stubFetchRoutes([
				['/auth/me/smime/certs', { certs: [] }],
				['/auth/me/mailtips', { warnings: [] }],
				['/auth/me/dlp-check', { violated: false }],
				['/auth/me', {
					email: 'alice@test.local',
					delegates: [],
					aliases: [{ email: 'alice.sales@test.local' }],
				}],
				['/api/settings/signatures-list', []],
				['/api/calendar/rooms', { rooms: [] }],
				['/jmap', { methodResponses: [] }],
			]);
			openCompose({ to: 'bob@test.local', subject: 'Alias sender' });
			render(ComposeScreen);

			const from = screen.getByLabelText('From') as HTMLSelectElement;
			await waitFor(() => {
				expect(screen.getByRole('option', { name: 'alice.sales@test.local' })).toBeInTheDocument();
			});
			await fireEvent.change(from, { target: { value: 'a:alice.sales@test.local' } });
			expect(from.value).toBe('a:alice.sales@test.local');

			await fireEvent.click(screen.getByText('Send'));
			await waitFor(() => {
				expect(lastEmailCreatePayload()?.from).toEqual([{ email: 'alice.sales@test.local' }]);
			});
		});

		it('announces the mailbox of a shared alias even when the same address belongs to another mailbox', async () => {
			const email = 'sales@test.local';
			getDelegatedAccountsMock.mockResolvedValue(['41', '42'].map(id => ({
				id, name: 'team' + id + '@test.local', isReadOnly: true, grants: ['send_as'], sendAsAliases: [email]
			})));
			openCompose({});
			const view = render(ComposeScreen);
			const from = view.getByLabelText('From') as HTMLSelectElement;
			await waitFor(() => expect(within(from).getAllByRole('option', { name: email })).toHaveLength(2));
			const keys = new Set<string>();
			for (const id of ['41', '42']) {
				const token = 's:' + id + ':alias:' + encodeURIComponent(email);
				await fireEvent.change(from, { target: { value: token } });
				expect(from).toHaveValue(token);
				const live = document.getElementById(from.getAttribute('aria-describedby')!);
				expect(live).toHaveAttribute('aria-live', 'polite');
				expect(live).toHaveTextContent('Send as alias · ID ' + id + ' · ' + email);
				keys.add(live!.querySelector<HTMLElement>('[data-identity]')!.dataset.identity!);
				expect(composeStore.collectLiveSnapshots()[0]).toMatchObject({ accountId: id, from: email });
			}
			expect(keys.size).toBe(2);
		});

		it('offers a shared-mailbox alias to send-as delegates and pins submission to that account', async () => {
			emailSetMock.mockClear();
			emailSubmissionSetMock.mockClear();
			getDelegatedAccountsMock.mockResolvedValue([{
				id: '9200',
				name: 'shared@test.local',
				isReadOnly: true,
				grants: ['send_as'],
				sendAsAliases: ['sales@test.local'],
			}]);
			const attachment = { blobId: 'b'.repeat(64), name: 'sample.txt', size: 1, type: 'text/plain' };
			openCompose({ to: 'bob@test.local', subject: 'Shared alias sender', attachments: [attachment] });
			render(ComposeScreen);

			const from = screen.getByLabelText('From') as HTMLSelectElement;
			await waitFor(() => {
				expect(screen.getByRole('option', { name: 'sales@test.local' })).toBeInTheDocument();
			});
			await fireEvent.change(from, {
				target: { value: 's:9200:alias:' + encodeURIComponent('sales@test.local') },
			});

			await fireEvent.click(screen.getByText('Send'));
			await waitFor(() => {
				expect(emailSubmissionSetMock).toHaveBeenCalledWith({
					'sub-1': expect.objectContaining({
						delegateMode: 'send_as',
						inlineEmail: expect.objectContaining({
							from: [{ email: 'sales@test.local' }], attachments: [attachment],
						}),
					}),
				}, '9200', expect.objectContaining({ onlineOnly: true }));
			});
			expect(emailSetMock).not.toHaveBeenCalled();
		});

		it('restores a shared-alias preset with the matching visible From option', async () => {
			getDelegatedAccountsMock.mockResolvedValue([{
				id: '9200',
				name: 'shared@test.local',
				isReadOnly: true,
				grants: ['send_as'],
				sendAsAliases: ['sales@test.local'],
			}]);
			openCompose({
				accountId: '9200',
				from: 'sales@test.local',
				to: 'bob@test.local',
				subject: 'Reply from shared alias',
			});
			render(ComposeScreen);

			const from = screen.getByLabelText('From') as HTMLSelectElement;
			await waitFor(() => {
				expect(from.value).toBe('s:9200:alias:' + encodeURIComponent('sales@test.local'));
				expect(from.selectedOptions[0]?.textContent).toBe('sales@test.local');
			});
		});

		it('renders send button with Send label', () => {
			openCompose({ to: 'a@b.com', subject: 'Hi' });
			render(ComposeScreen);
			expect(screen.getByText('Send')).toBeInTheDocument();
		});

		it('disables send button when To is empty', () => {
			openCompose();
			render(ComposeScreen);
			const sendBtn = screen.getByText('Send').closest('button')!;
			expect(sendBtn.disabled).toBe(true);
		});

		it('shows a localized External label for an external recipient when enabled', async () => {
			setExternalLabels(true);
			stubFetchRoutes([
				['/auth/me/smime/certs', { certs: [] }],
				['/auth/me/mailtips', { warnings: [{ type: 'external_recipient', recipient: 'outside@example.net', domain: 'example.net' }] }],
				['/auth/me/dlp-check', { violated: false }],
				['/auth/me', { email: 'alice@test.local', delegates: [], aliases: [] }],
				['/api/settings/signatures-list', []],
				['/api/calendar/rooms', { rooms: [] }],
				['/jmap', { methodResponses: [] }],
			]);
			openCompose({ to: 'outside@example.net' });
			render(ComposeScreen);

			expect(await screen.findByText('[EXTERNAL] outside@example.net', {}, { timeout: 1500 })).toBeInTheDocument();
		});

		it('filters a stale external-recipient warning when the capability is off', async () => {
			setExternalLabels(false);
			stubFetchRoutes([
				['/auth/me/smime/certs', { certs: [] }],
				['/auth/me/mailtips', { warnings: [{ type: 'external_recipient', recipient: 'outside@example.net', domain: 'example.net' }] }],
				['/auth/me/dlp-check', { violated: false }],
				['/auth/me', { email: 'alice@test.local', delegates: [], aliases: [] }],
				['/api/settings/signatures-list', []],
				['/api/calendar/rooms', { rooms: [] }],
				['/jmap', { methodResponses: [] }],
			]);
			openCompose({ to: 'outside@example.net' });
			render(ComposeScreen);

			await new Promise((resolve) => setTimeout(resolve, 650));
			expect(screen.queryByText('[EXTERNAL] outside@example.net')).toBeNull();
		});
	});

	describe('options sidebar', () => {
		it('renders options sidebar with data-testid', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByTestId('compose-options')).toBeInTheDocument();
		});

		it('renders Delivery section head', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByText('Delivery')).toBeInTheDocument();
		});

		it('renders read receipt switch', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByText('Read receipt')).toBeInTheDocument();
		});

		it('renders When schedule select with Send now option', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByText('Send now')).toBeInTheDocument();
		});

		it('renders Meeting section head', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByText('Meeting')).toBeInTheDocument();
		});

		it('renders meeting invite switch unchecked by default', () => {
			openCompose();
			render(ComposeScreen);
			const meetingSwitch = screen.getByText('Include meeting invite').closest('label')?.querySelector('input');
			expect(meetingSwitch).not.toBeChecked();
		});

		it('renders Tag on send section head', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByText('Tag on send')).toBeInTheDocument();
		});

		it('renders More disclosure button', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByText('More')).toBeInTheDocument();
		});

		it('reveals priority/sensitivity/S-MIME controls after clicking More', async () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.queryByText('Priority')).toBeNull();
			await fireEvent.click(screen.getByText('More'));
			expect(screen.getByText('Priority')).toBeInTheDocument();
			expect(screen.getByText('Sensitivity')).toBeInTheDocument();
			expect(screen.getByText('Encrypt (S/MIME)')).toBeInTheDocument();
		});

		it('disables meeting and room selection until submission can book them', async () => {
			openCompose({ to: 'guest@example.com' });
			render(ComposeScreen);
			const meeting = screen.getByText('Include meeting invite').closest('label')!.querySelector('input')!;
			expect(meeting).toBeDisabled();
			await fireEvent.click(meeting);
			expect(screen.queryByLabelText('Meeting date')).toBeNull();
			expect(screen.queryByText('Rooms free at that time')).toBeNull();
		});

		it('adds, edits, and removes voting options', async () => {
			openCompose({ voteOptions: ['Approve'] });
			render(ComposeScreen);
			await fireEvent.click(screen.getByText('More'));
			const first = screen.getByLabelText('Voting option 1') as HTMLInputElement;
			expect(first.value).toBe('Approve');
			await fireEvent.click(screen.getByRole('button', { name: '+ Add option' }));
			const second = screen.getByLabelText('Voting option 2');
			await fireEvent.change(second, { target: { value: 'Reject' } });
			expect((second as HTMLInputElement).value).toBe('Reject');
			const removes = screen.getAllByRole('button', { name: 'Remove option' });
			await fireEvent.click(removes[0]);
			expect(screen.getByLabelText('Voting option 1')).toHaveValue('Reject');
		});
	});

	describe('Assist panel (always enabled)', () => {
		it('renders four Assist action buttons by default', async () => {
			openCompose();
			render(ComposeScreen);
			await tick();
			expect(screen.getByText('Assist')).toBeInTheDocument();
			expect(screen.getByText('Draft it')).toBeInTheDocument();
			expect(screen.getByText('Polish')).toBeInTheDocument();
			expect(screen.getByText('Translate to 中文')).toBeInTheDocument();
			expect(screen.getByText('Shorten')).toBeInTheDocument();
		});

		it('Assist action buttons are enabled when not busy', async () => {
			openCompose();
			render(ComposeScreen);
			await tick();
			for (const label of ['Draft it', 'Polish', 'Translate to 中文', 'Shorten']) {
				const btn = screen.getByText(label).closest('button')!;
				expect(btn.disabled).toBe(false);
			}
		});

		it('suppresses the global Assist failure toast after sign-out', async () => {
			const pending = deferred<string>();
			vi.mocked(assistComplete).mockClear().mockReturnValueOnce(pending.promise);
			clearToasts();
			openCompose({ subject: 'Private request' });
			render(ComposeScreen);
			await fireEvent.click(await screen.findByText('Draft it'));
			await waitFor(() => expect(assistComplete).toHaveBeenCalledOnce());
			endMailLogin();
			pending.reject(new Error('retired'));
			await tick();
			expect(toasts).toHaveLength(0);
		});

		it('runs Assist with the subject and restores controls after completion', async () => {
			vi.mocked(assistComplete).mockResolvedValueOnce('A concise draft');
			openCompose({ subject: 'Quarterly update' });
			render(ComposeScreen);
			await fireEvent.click(await screen.findByText('Draft it'));
			await waitFor(() => expect(assistComplete).toHaveBeenCalledWith(
				expect.arrayContaining([expect.objectContaining({ content: expect.stringContaining('Quarterly update') })]),
				expect.any(String),
			));
			await waitFor(() => expect(screen.getByText('Draft it').closest('button')).not.toBeDisabled());
		});
	});

	it('renders failed attachment state and blocks send until it is removed or retried', async () => {
		openCompose({
			to: 'a@b.com',
			subject: 'Report',
			attachments: [{ name: 'report.pdf', size: 42, type: 'application/pdf', blobId: '', uploadId: 'up-1', status: 'failed', progress: 0 }],
		});
		render(ComposeScreen);
		emailSetMock.mockClear();
		expect(screen.getByText('report.pdf')).toBeInTheDocument();
		expect(screen.getByText('Failed')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument();
		await fireEvent.click(screen.getByText('Send'));
		expect(await screen.findByText(/failed to upload/i)).toBeInTheDocument();
		expect(emailSetMock).not.toHaveBeenCalled();
	});

	it('requires a second confirmation when the subject promises an attachment', async () => {
		openCompose({ to: 'a@b.com', subject: 'Attached report' });
		render(ComposeScreen);
		await fireEvent.click(screen.getByText('Send'));
		expect(await screen.findByText(/attachment/i)).toBeInTheDocument();
		expect(emailSetMock).not.toHaveBeenCalled();
	});

	describe('Delivery — custom schedule', () => {
		it('does not render a DateTimePicker by default', () => {
			openCompose();
			render(ComposeScreen);
			// DateTimePicker uses a Date label inside its panel
			expect(screen.queryByLabelText('Date')).toBeNull();
		});

		it('renders DateTimePicker inline when schedule mode is Custom', async () => {
			openCompose();
			render(ComposeScreen);
			const select = screen.getByText('Send now').closest('select') as HTMLSelectElement;
			await fireEvent.change(select, { target: { value: 'custom' } });
			expect(screen.getByLabelText('Date')).toBeInTheDocument();
			expect(screen.getByLabelText('Time')).toBeInTheDocument();
		});
	});

	describe('header affordances', () => {
		it('minimize button uses an accessible label', () => {
			openCompose();
			render(ComposeScreen);
			expect(screen.getByLabelText('Minimize')).toBeInTheDocument();
		});
	});

	describe('accessibility — escape closes the dialog', () => {
		it('Escape on the overlay closes compose', async () => {
			openCompose();
			render(ComposeScreen);
			const dialog = screen.getByTestId('compose-screen');
			await fireEvent.keyDown(dialog, { key: 'Escape' });
			expect(screen.queryByTestId('compose-screen')).toBeNull();
		});
	});

	// ── A4: recipient auto-complete cache + per-entry remove ──
	describe('recipient auto-complete cache (A4)', () => {
		beforeEach(() => {
			localStorage.clear();
		});

		it('surfaces a cached past recipient in the To autocomplete', async () => {
			recordSend('alice@x.test', 'Alice Smith');
			openCompose();
			render(ComposeScreen);
			const toInput = screen.getByPlaceholderText(
				'alice@example.com, bob@example.com'
			) as HTMLInputElement;
			await fireEvent.input(toInput, { target: { value: 'ali' } });
			expect(await screen.findByText('Alice Smith')).toBeInTheDocument();
		});

		it('replaces the typed fragment with the chosen cached address in the bound To field', async () => {
			recordSend('alex@vendor.test', 'Alex Vendor', 'external');
			openCompose();
			render(ComposeScreen);
			const input = screen.getByPlaceholderText('alice@example.com, bob@example.com');
			await fireEvent.input(input, { target: { value: 'first@example.test, ale' } });
			await fireEvent.click(await screen.findByText('Alex Vendor'));
			expect(input).toHaveValue('first@example.test, Alex Vendor <alex@vendor.test>');
			const summary = screen.getByTestId('recipient-confirmation');
			expect(summary.querySelectorAll('[data-recipient-section="to"] [data-source]')).toHaveLength(2);
		});

		it('dismisses suggestions from a focused button and returns focus to To on Escape', async () => {
			recordSend('alice@x.test', 'Alice Smith');
			openCompose();
			render(ComposeScreen);
			const to = screen.getByPlaceholderText('alice@example.com, bob@example.com');
			await fireEvent.input(to, { target: { value: 'ali' } });
			const button = await screen.findByLabelText('Remove alice@x.test from suggestions');
			button.focus();
			expect(button).toHaveFocus();
			await fireEvent.keyDown(button, { key: 'Escape' });
			expect(to).toHaveFocus();
			expect(to).toHaveAttribute('aria-expanded', 'false');
			expect(to).toHaveValue('ali');
			expect(screen.queryByRole('listbox')).toBeNull();
		});

		it('removing a cached suggestion forgets it for next time', async () => {
			recordSend('dave@x.test', 'Dave');
			openCompose();
			render(ComposeScreen);
			const toInput = screen.getByPlaceholderText(
				'alice@example.com, bob@example.com'
			) as HTMLInputElement;
			await fireEvent.input(toInput, { target: { value: 'dave' } });
			const x = await screen.findByLabelText('Remove dave@x.test from suggestions');
			await fireEvent.click(x);
			expect(suggestRecipients('dave')).toHaveLength(0);
		});

		it('shows source/visibility badges in autocomplete and isolates Bcc in pre-send summary', async () => {
			recordSend('ext@vendor.test', 'External Alex', 'external');
			openCompose({ to: 'to@example.test', cc: 'cc@example.test', bcc: 'hidden@vendor.test' });
			render(ComposeScreen);
			const confirm = screen.getByTestId('recipient-confirmation');
			const toSection = confirm.querySelector('[data-recipient-section="to"]');
			const ccSection = confirm.querySelector('[data-recipient-section="cc"]');
			const bccSection = confirm.querySelector('[data-recipient-section="bcc"]');
			expect(toSection).not.toBeNull();
			expect(ccSection).not.toBeNull();
			expect(bccSection).not.toBeNull();
			expect(toSection?.textContent).toContain('to@example.test');
			expect(ccSection?.textContent).toContain('cc@example.test');
			expect(bccSection?.textContent).toContain('hidden@vendor.test');
			expect(toSection?.textContent).not.toContain('hidden@vendor.test');
			expect(ccSection?.textContent).not.toContain('hidden@vendor.test');

			const toInput = screen.getByPlaceholderText(
				'alice@example.com, bob@example.com'
			) as HTMLInputElement;
			await fireEvent.input(toInput, { target: { value: 'ext' } });
			const item = await screen.findByText('External Alex');
			const option = item.closest('[data-source]');
			expect(option?.getAttribute('data-source')).toBe('external');
			expect(option?.getAttribute('data-visibility')).toBe('local');
		});
	});

		describe('guarded draft hydration (R7)', () => {
		beforeEach(() => {
			vi.mocked(emailGet).mockReset();
			vi.mocked(emailGet).mockResolvedValue([]);
			vi.mocked(mailboxGet).mockReset();
			vi.mocked(mailboxGet).mockResolvedValue([
				{ id: 'drafts-mb', role: 'drafts', name: 'Drafts' },
				{ id: 'sent-mb', role: 'sent', name: 'Sent' },
			] as never);
		});

		it('restores comma-containing display names as one address in To, Cc and Bcc', async () => {
			const named = (email: string) => [{ name: 'Smith, Jane', email }];
			vi.mocked(emailGet).mockResolvedValueOnce([{
				id: 'names', mailboxIds: {}, subject: 'Names', bodyText: 'Body',
				to: named('to@example.test'), cc: named('cc@example.test'), bcc: named('bcc@example.test'),
			}]);
			emailSetMock.mockClear();
			openCompose({ draftId: 'names' });
			render(ComposeScreen);
			await waitFor(() => expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBe('names'));
			await fireEvent.click(screen.getByRole('button', { name: 'Send' }));
			await waitFor(() => expect(lastEmailCreatePayload()).toMatchObject({
				to: [{ email: 'to@example.test' }], cc: [{ email: 'cc@example.test' }], bcc: [{ email: 'bcc@example.test' }],
			}));
		});

		it('does not overwrite store fields or the real editor when the user edits before emailGet resolves', async () => {
			const response = deferred<never[]>();
			vi.mocked(emailGet).mockReturnValueOnce(response.promise);
			emailSetMock.mockClear();
			emailSubmissionSetMock.mockClear();
			openCompose({ draftId: 'draft-stale', to: 'recipient@example.test' });
			render(ComposeScreen);
			await waitFor(() => expect(emailGet).toHaveBeenCalledTimes(1));

			const subject = screen.getByLabelText('Subject') as HTMLInputElement;
			await fireEvent.input(subject, { target: { value: 'typed while loading' } });
			response.resolve([draftEmail('draft-stale', 'server subject', 'server body')] as never);
			await tick();
			await tick();

			expect(subject.value).toBe('typed while loading');
			expect(document.querySelector('.tiptap-editor')?.textContent).not.toContain('server body');
			expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBeNull();
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
			await fireEvent.keyDown(subject, { key: 'Enter', ctrlKey: true });
			await fireEvent.click(screen.getByLabelText('Close'));
			expect(await screen.findByRole('button', { name: 'Save and close' })).toBeDisabled();
			expect(emailSetMock).not.toHaveBeenCalled();
			expect(emailSubmissionSetMock).not.toHaveBeenCalled();
		});

		it('allows background mailbox/From initialization while delayed draft hydration remains current', async () => {
			const response = deferred<never[]>();
			vi.mocked(emailGet).mockReturnValueOnce(response.promise);
			openCompose({ draftId: 'draft-background-from' });
			render(ComposeScreen);
			await waitFor(() => expect(emailGet).toHaveBeenCalledTimes(1));
			await waitFor(() =>
				expect(fetch).toHaveBeenCalledWith(
					'/auth/me',
					expect.objectContaining({ method: 'GET', credentials: 'include' })
				)
			);

			response.resolve([draftEmail('draft-background-from', 'background-safe', 'background body')] as never);
			await waitFor(() => expect(screen.getByLabelText('Subject')).toHaveValue('background-safe'));
			await waitFor(() => expect(document.querySelector('.tiptap-editor')?.textContent).toContain('background body'));
		});

		it('treats a manual From selection as intent and drops the older delayed draft response', async () => {
			stubFetchRoutes([
				['/auth/me/smime/certs', { certs: [] }],
				['/auth/me/mailtips', { warnings: [] }],
				['/auth/me/dlp-check', { violated: false }],
				['/auth/me', { email: 'alice@test.local', delegates: [], aliases: [{ email: 'alias@test.local' }] }],
				['/api/settings/signatures-list', []],
				['/api/calendar/rooms', { rooms: [] }],
				['/jmap', { methodResponses: [] }],
			]);
			const response = deferred<never[]>();
			vi.mocked(emailGet).mockReturnValueOnce(response.promise);
			openCompose({ draftId: 'draft-manual-from', subject: 'keep local' });
			render(ComposeScreen);
			const from = screen.getByLabelText('From') as HTMLSelectElement;
			await waitFor(() => expect(screen.getByRole('option', { name: 'alias@test.local' })).toBeInTheDocument());
			await fireEvent.change(from, { target: { value: 'a:alias@test.local' } });

			response.resolve([draftEmail('draft-manual-from', 'stale server', 'stale body')] as never);
			await tick();
			await tick();
			expect(from.value).toBe('a:alias@test.local');
			expect(screen.getByLabelText('Subject')).toHaveValue('keep local');
			expect(document.querySelector('.tiptap-editor')?.textContent).not.toContain('stale body');
		});

		it.each(['reset', 'edit'] as const)(
			'does not write stale body into the editor when %s happens after store apply but before tick',
			async (action) => {
				const original = ComposeStore.prototype.applyHydration;
				const applySpy = vi.spyOn(ComposeStore.prototype, 'applyHydration').mockImplementation(function (this: ComposeStore, ticket, apply) {
					const editorTicket = original.call(this, ticket, apply);
					if (editorTicket) {
						if (action === 'reset') this.resetOwnedState();
						else this.subject = 'typed after store apply';
					}
					return editorTicket;
				});
				vi.mocked(emailGet).mockResolvedValueOnce([draftEmail('draft-current', 'server subject', 'server body')]);
				openCompose({ draftId: 'draft-current' });
				render(ComposeScreen);

				await waitFor(() => expect(applySpy).toHaveBeenCalledTimes(1));
				await tick();
				expect(document.querySelector('.tiptap-editor')?.textContent).not.toContain('server body');
				expect((screen.getByLabelText('Subject') as HTMLInputElement).value)
					.toBe(action === 'reset' ? '' : 'typed after store apply');
				applySpy.mockRestore();
			},
		);

		it('isolates two compose instances while their draft responses resolve independently', async () => {
			const firstResponse = deferred<never[]>();
			const secondResponse = deferred<never[]>();
			vi.mocked(emailGet).mockImplementation((ids) =>
				ids[0] === 'draft-one' ? firstResponse.promise : secondResponse.promise
			);
			const firstId = composeStore.open({ draftId: 'draft-one' })!;
			const secondId = composeStore.open({ draftId: 'draft-two' })!;
			const sessions = get(composeStore).sessions;
			render(ComposeScreen, { props: { session: sessions.find((item) => item.id === firstId)! } });
			render(ComposeScreen, { props: { session: sessions.find((item) => item.id === secondId)! } });
			await waitFor(() => expect(emailGet).toHaveBeenCalledTimes(2));

			secondResponse.resolve([draftEmail('draft-two', 'second subject', 'second body')] as never);
			await waitFor(() => expect(document.querySelector<HTMLInputElement>(`#cmp-${secondId}-subject`)?.value).toBe('second subject'));
			expect(document.querySelector<HTMLInputElement>(`#cmp-${firstId}-subject`)?.value).toBe('');

			firstResponse.resolve([draftEmail('draft-one', 'first subject', 'first body')] as never);
			await waitFor(() => expect(document.querySelector<HTMLInputElement>(`#cmp-${firstId}-subject`)?.value).toBe('first subject'));
			for (const [id, text] of [[firstId, 'first body'], [secondId, 'second body']] as const) {
				const input = document.querySelector<HTMLInputElement>(`#cmp-${id}-subject`)!;
				const dialog = input.closest('[data-testid="compose-screen"]') as HTMLElement;
				expect(within(dialog).getByText(text)).toBeInTheDocument();
			}
		});

		it('applies a current response to the store and real editor exactly once', async () => {
			const applySpy = vi.spyOn(ComposeStore.prototype, 'applyHydration');
			vi.mocked(emailGet).mockResolvedValueOnce([draftEmail('draft-current', 'loaded once', 'body once')]);
			openCompose({ draftId: 'draft-current' });
			render(ComposeScreen);

			await waitFor(() => expect((screen.getByLabelText('Subject') as HTMLInputElement).value).toBe('loaded once'));
			await waitFor(() => expect(document.querySelector('.tiptap-editor')?.textContent).toContain('body once'));
			expect(applySpy).toHaveBeenCalledTimes(1);
			expect(emailGet).toHaveBeenCalledTimes(1);
			expect(document.querySelectorAll('.tiptap-editor p')).toHaveLength(1);
			applySpy.mockRestore();
		});

		it('suppresses a stale hydration failure but reports a current failure without clearing the draft', async () => {
			const stale = deferred<never[]>();
			const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
			vi.mocked(emailGet).mockReturnValueOnce(stale.promise);
			openCompose({ draftId: 'draft-stale', to: 'keep@example.test', subject: 'keep subject' });
			const staleView = render(ComposeScreen);
			await waitFor(() => expect(emailGet).toHaveBeenCalledTimes(1));
			await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'newer edit' } });
			stale.reject(new Error('old failure'));
			await tick();
			expect(screen.queryByText('Could not load draft.')).toBeNull();
			expect(screen.getByLabelText('Subject')).toHaveValue('newer edit');

			staleView.unmount();
			closeCompose();
			vi.mocked(emailGet).mockRejectedValueOnce(new Error('current failure'));
			openCompose({ draftId: 'draft-current', to: 'keep@example.test', subject: 'keep current' });
			render(ComposeScreen);
			await waitFor(() => expect(screen.getByText('Could not load draft.')).toBeInTheDocument());
			expect(screen.getAllByLabelText('Subject').at(-1)).toHaveValue('keep current');
			expect(screen.getAllByPlaceholderText('alice@example.com, bob@example.com').at(-1)).toHaveValue('keep@example.test');
			expect(composeStore.collectLiveSnapshots()[0].editingDraftId).toBeNull();
			expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
			consoleSpy.mockRestore();
		});

		it('preserves draft, focus and announcement state on validation failure', async () => {
			const resetSpy = vi.spyOn(ComposeStore.prototype, 'resetOwnedState');
			openCompose({ to: 'keep@example.test', subject: '' });
			render(ComposeScreen);
			const subject = screen.getByLabelText('Subject') as HTMLInputElement;
			await tick();
			await tick();
			subject.focus();
			const liveBefore = document.querySelectorAll('[aria-live]').length;
			(screen.getByText('Send').closest('button') as HTMLButtonElement).click();
			await tick();

			expect(resetSpy).not.toHaveBeenCalled();
			expect(subject.value).toBe('');
			expect(document.activeElement).toBe(subject);
			expect(document.querySelectorAll('[aria-live]')).toHaveLength(liveBefore);
			resetSpy.mockRestore();
		});

		it('preserves draft and focus while using the existing announcement on upload failure', async () => {
			const resetSpy = vi.spyOn(ComposeStore.prototype, 'resetOwnedState');
			openCompose({
				to: 'keep@example.test', subject: 'keep upload',
				attachments: [{ name: 'failed.pdf', size: 4, type: 'application/pdf', blobId: '', uploadId: 'failed-1', status: 'failed', progress: 0 }],
			});
			render(ComposeScreen);
			const subject = screen.getByLabelText('Subject') as HTMLInputElement;
			await tick();
			await tick();
			subject.focus();
			(screen.getByText('Send').closest('button') as HTMLButtonElement).click();
			await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/failed to upload/i));

			expect(resetSpy).not.toHaveBeenCalled();
			expect(subject).toHaveValue('keep upload');
			expect(document.activeElement).toBe(subject);
			resetSpy.mockRestore();
		});

		it('preserves draft and focus while using the existing announcement on submission failure', async () => {
			const resetSpy = vi.spyOn(ComposeStore.prototype, 'resetOwnedState');
			emailSetMock.mockClear();
			emailSubmissionSetMock.mockRejectedValueOnce(new Error('private failure detail'));
			openCompose({ to: 'keep@example.test', subject: 'keep send' });
			render(ComposeScreen);
			await waitFor(() => expect(mailboxGet).toHaveBeenCalled());
			const subject = screen.getByLabelText('Subject') as HTMLInputElement;
			await tick();
			await tick();
			subject.focus();
			(screen.getByText('Send').closest('button') as HTMLButtonElement).click();
			await waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
			expect(screen.getByRole('alert')).not.toHaveTextContent('private failure detail');

			expect(resetSpy).not.toHaveBeenCalled();
			expect(subject).toHaveValue('keep send');
			expect(document.activeElement).toBe(subject);
			resetSpy.mockRestore();
		});

		it.each([
			['success', false],
			['held', true],
		] as const)('resets owned state exactly once after %s acceptance', async (_name, held) => {
			const resetSpy = vi.spyOn(ComposeStore.prototype, 'resetOwnedState');
			emailSetMock.mockClear();
			emailSubmissionSetMock.mockResolvedValueOnce({
				created: { 'sub-1': { id: 'sid-r7', heldForApproval: held } },
			} as never);
			openCompose({ to: 'send@example.test', subject: `accepted ${held}` });
			render(ComposeScreen);
			await waitFor(() => expect(mailboxGet).toHaveBeenCalled());
			(screen.getByText('Send').closest('button') as HTMLButtonElement).click();
			await waitFor(() => expect(resetSpy).toHaveBeenCalledTimes(1));
			expect(resetSpy).toHaveBeenCalledTimes(1);
			resetSpy.mockRestore();
		});

		it.each([
			{ kind: 'queued', offline: true, operation: 'submission' },
			{ kind: 'unknown' },
		] as const)('keeps the editor and disables repeat delivery on $kind', async (outcome) => {
			emailSubmissionSetMock.mockClear().mockResolvedValueOnce(outcome as never);
			openCompose({ to: 'recipient@example.test', subject: 'retain' });
			render(ComposeScreen);
			await waitFor(() => expect(mailboxGet).toHaveBeenCalled());
			const send = screen.getByText('Send').closest('button')!;
			await fireEvent.click(send);
			await waitFor(() => expect(emailSubmissionSetMock).toHaveBeenCalledTimes(1));
			await waitFor(() => expect(send).toBeDisabled());
			expect(screen.getByLabelText('Subject')).toHaveValue('retain');
			expect(document.querySelector('.undo-toast')).toBeNull();
			await fireEvent.click(send);
			expect(emailSubmissionSetMock).toHaveBeenCalledTimes(1);
		});

		it('resets owned state exactly once on explicit discard', async () => {
			const resetSpy = vi.spyOn(ComposeStore.prototype, 'resetOwnedState');
			openCompose({ to: 'discard@example.test', subject: 'discard me' });
			render(ComposeScreen);
			await fireEvent.click(screen.getByLabelText('Discard'));
			expect(resetSpy).toHaveBeenCalledTimes(1);
			resetSpy.mockRestore();
		});
	});
});

describe('ComposeScreen — inline compose-control a11y (H2 floor)', () => {
	// jsdom does not apply scoped <style>, so assert the a11y floor at the source level
	// (same approach as theme/tokens.test.ts). These are the minimum requirements the UI
	// review fixed on the kept borderless native From-select + To/Cc/Bcc/Subject inputs.
	const source = readFileSync(
		join(__dirname, 'ComposeScreen.svelte'),
		'utf-8'
	);

	it('From-select carries a custom caret (appearance:none must not hide the dropdown affordance)', () => {
		// appearance:none removes the native arrow; a custom caret must be rendered in its place.
		expect(source).toContain('cp-select-caret');
		expect(source).toContain('aria-hidden="true"');
	});

	it('the borderless text inputs get a visible :focus-visible ring', () => {
		// .cp-input suppresses the native outline; it must replace it with the standard focus ring.
		expect(source).toMatch(/\.cp-input:focus-visible\s*\{[^}]*box-shadow:\s*var\(--focus-ring\)/);
	});

	it('the From-select gets the same :focus-visible ring as the other controls', () => {
		expect(source).toMatch(
			/\.cp-input--select:focus-visible\s*\{[^}]*box-shadow:\s*var\(--focus-ring\)/
		);
	});
});

// ── A1 compose additions: Insert Signature + S/MIME Sign (Task 4) ──
describe('ComposeScreen — Insert Signature + S/MIME Sign (Task 4)', () => {
	beforeEach(() => {
		closeCompose();
		jmapSession.set(null);
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/api/settings/signatures-list')
				return Promise.resolve({ ok: true, status: 200, json: async () => ([
					{ id: 1, alias_email: 'me@corp.test', signature_html: '<p>Best, Me</p>',
					  signature_text: 'Best, Me', is_default: true, default_for: 'new' },
				]), text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({ delegates: [], email: 'me@corp.test' }), text: async () => '' });
		}));
	});
	afterEach(() => vi.unstubAllGlobals());

	it('renders an Insert Signature control', async () => {
		openCompose();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		expect(screen.getByTestId('insert-signature-btn')).toBeInTheDocument();
	});

	it('renders an S/MIME Sign toggle alongside Encrypt', async () => {
		openCompose();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		expect(screen.getByText('Sign (S/MIME)')).toBeInTheDocument();
	});

	it('renders a Plain text only toggle in the More panel', async () => {
		openCompose();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		expect(screen.getByText('Plain text only')).toBeInTheDocument();
	});

	it('opens the signature menu and lists signatures by alias', async () => {
		openCompose();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		// Allow loadSignatures() to resolve.
		await waitFor(() => expect((globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls
			.some(([u]) => u === '/api/settings/signatures-list')).toBe(true));
		await fireEvent.click(screen.getByTestId('insert-signature-btn'));
		await waitFor(() => expect(screen.getByText('me@corp.test')).toBeInTheDocument());
	});
});

// ── A1: new-vs-reply default signature auto-selection (default_for) ──
describe('ComposeScreen — default_for auto-selection', () => {
	// Signatures whose alias does NOT match the From address, forcing the
	// role-based fallback in pickSignatureForAlias. 'new' default vs 'reply'
	// default are distinct rows so the discriminator is actually exercised.
	function stubSignaturesFetch() {
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/api/settings/signatures-list')
				return Promise.resolve({ ok: true, status: 200, json: async () => ([
					{ id: 10, alias_email: 'newsig@other.test', signature_html: '<p>New default</p>',
					  signature_text: 'New default', is_default: false, default_for: 'new' },
					{ id: 20, alias_email: 'replysig@other.test', signature_html: '<p>Reply default</p>',
					  signature_text: 'Reply default', is_default: false, default_for: 'reply' },
				]), text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({ delegates: [], email: 'me@corp.test' }), text: async () => '' });
		}));
	}

	beforeEach(() => {
		closeCompose();
		jmapSession.set(null);
		stubSignaturesFetch();
	});
	afterEach(() => vi.unstubAllGlobals());

	it('inserts the reopened signature text in both new mail and replies after editing rich HTML', async () => {
		const row = {
			id: 7, alias_email: 'me@corp.test', default_for: 'both', is_default: true,
			signature_text: 'Old plain', signature_html: '<p><strong>Old rich</strong></p>',
		};
		const puts: unknown[] = [];
		vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
			if (url === '/api/settings/signatures-list') return Response.json([row]);
			if (url === '/api/settings/signatures' && init?.method === 'PUT') {
				const body = JSON.parse(String(init.body));
				puts.push(body);
				Object.assign(row, body, {
					is_default: body.is_default === 'true',
					default_for: body.default_for || 'none',
				});
				return new Response('{"status":"ok"}');
			}
			return Response.json({ delegates: [], email: row.alias_email });
		}));

		const settings = render(SignaturesPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
		const text = 'Research & Development\n<Support>';
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: text } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		expect(await screen.findByText('Research & Development <Support>')).toBeVisible();
		expect(puts).toStrictEqual([{
			alias_email: 'me@corp.test',
			signature_text: text,
			signature_html: '<p>Research &amp; Development<br>&lt;Support&gt;</p>',
			is_default: 'true',
			default_for: 'both',
		}]);
		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		expect(screen.getByLabelText('Signature')).toHaveValue(text);
		settings.unmount();

		for (const options of [{}, { replyTo: 'msg-1' }]) {
			openCompose(options);
			const compose = render(ComposeScreen);
			await waitFor(() => {
				const editor = compose.container.querySelector('.ProseMirror');
				expect(editor?.innerHTML).toContain('Research &amp; Development<br>&lt;Support&gt;');
				expect(editor?.textContent).not.toContain('Old rich');
			});
			compose.unmount();
			closeCompose();
		}
	});

	it('auto-selects the default_for==="new" signature on a fresh compose', async () => {
		openCompose();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		// Let loadSignatures() resolve + run pickSignatureForAlias.
		await waitFor(() => expect((globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls
			.some(([u]) => u === '/api/settings/signatures-list')).toBe(true));
		await fireEvent.click(screen.getByTestId('insert-signature-btn'));
		// The 'new' signature (id 10) is marked current; the 'reply' one (id 20) is not.
		await waitFor(() => expect(screen.getByTestId('sig-item-10')).toHaveAttribute('aria-current', 'true'));
		expect(screen.getByTestId('sig-item-20')).not.toHaveAttribute('aria-current');
	});

	it('auto-selects the default_for==="reply" signature on a reply compose', async () => {
		openCompose({ replyTo: 'msg-1' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await waitFor(() => expect((globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls
			.some(([u]) => u === '/api/settings/signatures-list')).toBe(true));
		await fireEvent.click(screen.getByTestId('insert-signature-btn'));
		// On a reply, the 'reply' signature (id 20) is marked current instead.
		await waitFor(() => expect(screen.getByTestId('sig-item-20')).toHaveAttribute('aria-current', 'true'));
		expect(screen.getByTestId('sig-item-10')).not.toHaveAttribute('aria-current');
	});
});

// ── C3: signSMIME on submission + no-cert error surfacing ──
describe('ComposeScreen — S/MIME sign submission (C3)', () => {
	function lastSubmissionCreatePayload(): Record<string, unknown> | undefined {
		const calls = emailSubmissionSetMock.mock.calls;
		for (let i = calls.length - 1; i >= 0; i--) {
			const create = calls[i][0] as Record<string, Record<string, unknown>> | undefined;
			if (create && create['sub-1']) return create['sub-1'];
		}
		return undefined;
	}

	beforeEach(() => {
		closeCompose();
		jmapSession.set(null);
		emailSetMock.mockClear();
		emailSubmissionSetMock.mockClear();
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/api/settings/signatures-list')
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			if (url === '/auth/me/smime/certs')
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ certs: [] }), text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({ delegates: [], email: 'me@corp.test' }), text: async () => '' });
		}));
	});
	afterEach(() => vi.unstubAllGlobals());

	it('does NOT include signSMIME when the Sign toggle is off', async () => {
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			const sub = lastSubmissionCreatePayload();
			expect(sub).toBeDefined();
			expect(sub!['signSMIME']).toBeUndefined();
		});
	});

	it('includes signSMIME: true on the submission create object when the Sign toggle is on', async () => {
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Sign (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			const sub = lastSubmissionCreatePayload();
			expect(sub).toBeDefined();
			expect(sub!['signSMIME']).toBe(true);
		});
	});

	// F1: marker-based error mapping (D5) — replaces brittle regex description-match

	it('shows smime_no_cert message when notCreated type is smime_no_cert', async () => {
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: {
				'sub-1': { type: 'smime_no_cert', description: 'S/MIME signing was requested but you have no usable signing certificate.' }
			}
		});
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Sign (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			expect(screen.getByText('Add an S/MIME certificate in Settings → Security to sign mail.')).toBeInTheDocument();
		});
	});

	it('shows smime_encrypt_no_cert message NAMING the recipients when encrypt is on (fail-closed)', async ({ onTestFinished }) => {
		vi.setSystemTime(new Date('2024-06-15'));
		onTestFinished(() => { vi.useRealTimers(); });
		stubFetchRoutes([
			['/auth/me/smime/certs', { certs: [usableCert] }],
			['/auth/me', { email: 'me@corp.test', delegates: [] }],
			['/api/settings/signatures-list', []],
		]);
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: {
				'sub-1': { type: 'smime_encrypt_no_cert', description: 'server prose ignored', addresses: ['nocert@ext.example', 'also@ext.example'] }
			}
		});
		openCompose({ to: 'nocert@ext.example', subject: 'Secret' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Encrypt (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			// The error names EVERY missing-cert recipient (D-F2) via the stable marker,
			// not the raw server description — proving fail-closed surfaces actionably.
			const el = screen.getByText((content) =>
				content.includes("Can't encrypt to") && content.includes('nocert@ext.example') && content.includes('also@ext.example')
			);
			expect(el).toBeInTheDocument();
			expect(screen.queryByText(/server prose ignored/)).toBeNull();
		});
	});

	it('shows smime_no_matching_cert message when notCreated type is smime_no_matching_cert', async () => {
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: {
				'sub-1': { type: 'smime_no_matching_cert', description: 'S/MIME signing was requested but none of your certificates matches the From address.' }
			}
		});
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Sign (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			// The message includes the from address or a generic no-matching-cert copy
			const el = screen.getByText((content) =>
				content.includes("can't sign") || content.includes("Can't sign") || content.includes('no certificate for that address')
			);
			expect(el).toBeInTheDocument();
		});
	});

	it('shows smime_sign_failed message when notCreated type is smime_sign_failed', async () => {
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: {
				'sub-1': { type: 'smime_sign_failed', description: 'S/MIME signing was requested but the message could not be signed.' }
			}
		});
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Sign (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			expect(screen.getByText("Couldn't sign this message. Try again.")).toBeInTheDocument();
		});
	});

	// F4: unknown/other notCreated → generic message, NEVER raw server description

	it('shows a generic send-failed message on unknown notCreated type (not raw description)', async () => {
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: {
				'sub-1': { type: 'serverFail', description: 'Quota exceeded' }
			}
		});
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			// Must NOT show the raw description
			expect(screen.queryByText('Quota exceeded')).not.toBeInTheDocument();
			// Must show a generic localized message
			expect(screen.getByText("Couldn't send this message. Please try again.")).toBeInTheDocument();
		});
	});

	// F2: toggle-time no-cert hint

	it('shows no-cert hint near Sign toggle when smimeSign is on but user has no default cert', async () => {
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/api/settings/signatures-list')
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			if (url === '/auth/me/smime/certs')
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ certs: [] }), text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({ delegates: [], email: 'me@corp.test' }), text: async () => '' });
		}));
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Sign (S/MIME)'));
		await waitFor(() => {
			expect(screen.getByText('No signing certificate yet — add one in Settings → Security.')).toBeInTheDocument();
		});
	});

	it('does not show no-cert hint when user has a default cert', async () => {
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/api/settings/signatures-list')
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			if (url === '/auth/me/smime/certs')
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ certs: [{ id: 'c1', label: 'My cert', isDefault: true, issuedAt: '', expiresAt: '' }] }), text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({ delegates: [], email: 'me@corp.test' }), text: async () => '' });
		}));
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Sign (S/MIME)'));
		await waitFor(() => screen.getByText('Sign (S/MIME)'));
		expect(screen.queryByText('No signing certificate yet — add one in Settings → Security.')).not.toBeInTheDocument();
	});
});

// ── P4-5: smimeEncrypt marker mapping (D-F2) ──
describe('ComposeScreen — S/MIME encrypt notCreated marker mapping (P4-5)', () => {
	let certs: typeof usableCert[];
	function lastSubmissionCreatePayload(): Record<string, unknown> | undefined {
		const calls = emailSubmissionSetMock.mock.calls;
		for (let i = calls.length - 1; i >= 0; i--) {
			const create = calls[i][0] as Record<string, Record<string, unknown>> | undefined;
			if (create && create['sub-1']) return create['sub-1'];
		}
		return undefined;
	}

	beforeEach(() => {
		closeCompose();
		vi.setSystemTime(new Date('2024-06-15'));
		certs = [usableCert];
		jmapSession.set(null);
		emailSetMock.mockClear();
		emailSubmissionSetMock.mockClear();
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/api/settings/signatures-list')
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			if (url === '/auth/me/smime/certs')
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ certs }), text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({ delegates: [], email: 'me@corp.test' }), text: async () => '' });
		}));
	});
	afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

	it.each(['ome', 'purview', 'pgp'] as const)('refuses a recovered %s request with a valid S/MIME certificate', async encryptionMode => {
		openCompose({ to: 'a@example.test', subject: 'Protected', encryptionMode, isRecoveredSnapshot: true });
		render(ComposeScreen);
		await screen.findByTestId('compose-screen');
		expect(screen.getByText(/does not support this encryption method/)).toBeVisible();
		expect(screen.getByText('Send').closest('button')).toBeDisabled();
		expect(emailSetMock).not.toHaveBeenCalled();
		expect(emailSubmissionSetMock).not.toHaveBeenCalled();
	});

	it.each([
		['missing', []],
		['expired', [{ ...usableCert, issuedAt: '2024-06-14', expiresAt: '2024-06-15' }]],
		['invalid', [{ ...usableCert, expiresAt: 'invalid' }]],
	] as const)('refuses a %s sender certificate before staging, including keyboard send', async (reason, fixtures) => {
		certs = [...fixtures];
		openCompose({ to: 'a@example.test', subject: 'Protected' });
		render(ComposeScreen);
		const dialog = await screen.findByTestId('compose-screen');
		await fireEvent.click(screen.getByText('More'));
		expect(screen.getByText(t('protection.modes'))).toBeVisible();
		await fireEvent.click(screen.getByText('Encrypt (S/MIME)'));
		expect(screen.getByText((_, node) => node?.getAttribute('role') === 'alert' &&
			node.textContent.includes(t('protection.' + reason)))).toBeVisible();
		expect(screen.getByText('Send').closest('button')).toBeDisabled();
		await fireEvent.keyDown(dialog, { key: 'Enter', ctrlKey: true });
		expect(composeStore.collectLiveSnapshots()[0].encryptionMode).toBe('smime');
		expect(emailSetMock).not.toHaveBeenCalled();
		expect(emailSubmissionSetMock).not.toHaveBeenCalled();
	});

	it('shows smime_encrypt_no_cert message naming the recipients when that marker is returned', async () => {
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: {
				'sub-1': {
					type: 'smime_encrypt_no_cert',
					description: 'no cert',
					addresses: ['alice@ext.test', 'bob@ext.test']
				}
			}
		});
		openCompose({ to: 'alice@ext.test,bob@ext.test', subject: 'Sec' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Encrypt (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			// Must name the addresses; must NOT show the raw server description.
			const errEl = screen.getByText(/Can't encrypt to alice@ext\.test, bob@ext\.test/);
			expect(errEl).toHaveAttribute('role', 'alert');
			expect(screen.getByText('Send').closest('button')).toBeEnabled();
			expect(screen.queryByText('no cert')).not.toBeInTheDocument();
		});
		expect(emailSubmissionSetMock).toHaveBeenCalledTimes(1);
		expect(lastSubmissionCreatePayload()).toMatchObject({ encryptSMIME: true });
		expect(composeStore.collectLiveSnapshots()[0].encryptionMode).toBe('smime');
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => expect(emailSubmissionSetMock).toHaveBeenCalledTimes(2));
		expect(lastSubmissionCreatePayload()).toMatchObject({ encryptSMIME: true });
	});

	it('shows smime_encrypt_no_sender_cert message directing user to Settings', async () => {
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: {
				'sub-1': { type: 'smime_encrypt_no_sender_cert', description: 'no sender cert' }
			}
		});
		openCompose({ to: 'x@corp.test', subject: 'Sec' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Encrypt (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			const msg = screen.getByText((c) =>
				c.includes('Settings') && c.includes('Security') && c.includes('Sent copy'));
			expect(msg).toBeInTheDocument();
			expect(screen.queryByText('no sender cert')).not.toBeInTheDocument();
		});
	});

	it('shows smime_encrypt_no_journal_cert message routing to admin (not blaming user)', async () => {
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: {
				'sub-1': { type: 'smime_encrypt_no_journal_cert', description: 'no journal cert' }
			}
		});
		openCompose({ to: 'x@corp.test', subject: 'Sec' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Encrypt (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			// Must mention admin, not blame the user.
			const msg = screen.getByText((c) =>
				c.toLowerCase().includes('admin') || c.toLowerCase().includes('administrator'));
			expect(msg).toBeInTheDocument();
			expect(screen.queryByText('no journal cert')).not.toBeInTheDocument();
		});
	});

	it('unknown encrypt notCreated type falls through to the generic send-failed message', async () => {
		emailSubmissionSetMock.mockResolvedValueOnce({
			notCreated: { 'sub-1': { type: 'smime_encrypt_unknown_future', description: 'raw text' } }
		});
		openCompose({ to: 'x@corp.test', subject: 'Sec' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Encrypt (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			expect(screen.queryByText('raw text')).not.toBeInTheDocument();
			expect(screen.getByText("Couldn't send this message. Please try again.")).toBeInTheDocument();
		});
	});

	it('does NOT include encryptSMIME when the Encrypt toggle is off', async () => {
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			const sub = lastSubmissionCreatePayload();
			expect(sub).toBeDefined();
			expect(sub!['encryptSMIME']).toBeUndefined();
		});
	});

	it('includes encryptSMIME: true on the submission create object when the Encrypt toggle is on', async () => {
		openCompose({ to: 'x@corp.test', subject: 'Hi' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Encrypt (S/MIME)'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			const sub = lastSubmissionCreatePayload();
			expect(sub!['encryptSMIME']).toBe(true);
			expect(emailSubmissionSetMock.mock.calls.at(-1)?.[2]).toMatchObject({ onlineOnly: true });
		});
	});
});

// ── A1: plain-text-only drops the HTML body part (Task 7) ──
describe('ComposeScreen — plain-text-only send (Task 7)', () => {
	beforeEach(() => {
		closeCompose();
		jmapSession.set(null);
		emailSetMock.mockClear();
		emailSubmissionSetMock.mockClear();
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/api/settings/signatures-list')
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({ delegates: [], email: 'me@corp.test' }), text: async () => '' });
		}));
	});
	afterEach(() => vi.unstubAllGlobals());

	it('keeps an HTML body part by default', async () => {
		openCompose({ to: 'x@corp.test', subject: 'Hi', body: '<p>rich</p>' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			const msg = lastEmailCreatePayload();
			expect(msg).toBeDefined();
			expect(msg!.bodyValues?.html).toBeDefined();
			expect(msg!.bodyValues?.text).toBeDefined();
		});
	});

	it('drops the HTML body part when plain-text-only is on', async () => {
		openCompose({ to: 'x@corp.test', subject: 'Hi', body: '<p>rich</p>' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Plain text only'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => {
			const msg = lastEmailCreatePayload();
			expect(msg).toBeDefined();
			expect(msg!.bodyValues?.html).toBeUndefined();
			expect(msg!.bodyValues?.text).toBeDefined();
		});
	});
});

describe('ComposeScreen — organization templates', () => {
	const title = 'Organization templates';
	const member = {
		branding: { name: 'Example & Co', logoUrl: 'https://remote.test/logo' },
		effectiveCapabilities: { apps: { mail: true }, features: {} },
	};
	const followUp = 'Next steps\nThank you for your time today.\n' +
		'Please send us any corrections to the meeting notes.\nBest regards,\nExample & Co';

	beforeEach(() => {
		closeCompose();
		vi.stubEnv('VITE_ORG_MAIL_TEMPLATES', 'true');
		jmapSession.set(member as never);
		emailSetMock.mockClear();
		emailSubmissionSetMock.mockClear();
		vi.stubGlobal('fetch', vi.fn(async (url: string) => ({
			ok: true, status: 200, text: async () => '',
			json: async () => url === '/api/settings/signatures-list' ? [] : { delegates: [], email: 'me@corp.test' },
		})));
	});
	afterEach(() => {
		vi.unstubAllEnvs();
		vi.unstubAllGlobals();
		jmapSession.set(null);
		setLocale('en');
	});

	async function openPicker() {
		const trigger = await screen.findByRole('button', { name: title });
		trigger.focus();
		await fireEvent.click(trigger);
		return screen.getByRole('dialog', { name: title });
	}

	it('hides the picker without rollout, member status or mail access', async () => {
		vi.stubEnv('VITE_ORG_MAIL_TEMPLATES', undefined);
		openCompose();
		render(ComposeScreen);
		await waitFor(() => expect(document.querySelector('.ProseMirror')).toBeTruthy());
		expect(screen.queryByRole('button', { name: title })).toBeNull();
		vi.stubEnv('VITE_ORG_MAIL_TEMPLATES', 'true');
		jmapSession.set({ ...member, isGuest: true } as never);
		await tick();
		expect(screen.queryByRole('button', { name: title })).toBeNull();
		jmapSession.set({ effectiveCapabilities: { apps: {}, features: {} } } as never);
		await tick();
		expect(screen.queryByRole('button', { name: title })).toBeNull();
	});

	it('traps keyboard focus, previews both formats and returns focus on Escape without editing', async () => {
		openCompose();
		render(ComposeScreen);
		const dialog = await openPicker();
		expect(dialog).toHaveFocus();
		const picker = within(dialog);
		const select = picker.getByRole('combobox', { name: 'Choose a template' });
		const preview = picker.getByRole('region', { name: 'Template preview' });
		expect(select).toHaveAttribute('aria-controls', preview.id);
		expect(preview).toHaveAttribute('aria-live', 'polite');
		expect(picker.getByRole('heading', { name: 'Next steps', level: 2 })).toBeTruthy();
		await fireEvent.change(select, { target: { value: 'confirmation' } });
		expect(preview).toHaveTextContent('Font family: Georgia, serif');
		expect(preview).toHaveTextContent('Signature: Best regards, Example & Co');
		expect(picker.getByRole('list', { name: 'Accessibility' }).children).toHaveLength(3);
		expect(preview.querySelector('img')).toBeNull();
		await fireEvent.click(picker.getByRole('switch', { name: 'Preview as plain text' }));
		expect(preview.textContent).toContain('We received your message\nThank you for contacting us.');
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		const insert = picker.getByRole('button', { name: 'Insert at start' });
		expect(insert).toHaveFocus();
		await fireEvent.keyDown(insert, { key: 'Tab' });
		expect(picker.getByRole('button', { name: 'Close' })).toHaveFocus();
		await fireEvent.keyDown(select, { key: 'Escape' });
		expect(screen.getByRole('button', { name: title })).toHaveFocus();
		expect(document.querySelector('.ProseMirror')?.textContent).toBe('');
		await fireEvent.keyDown(screen.getByTestId('compose-screen'), { key: 'Escape' });
		expect(screen.queryByTestId('compose-screen')).toBeNull();
	});

	it('inserts the previewed heading, font and signature ahead of existing text and keeps both mail parts', async () => {
		openCompose({ to: 'x@corp.test', subject: 'Existing', body: '<p>Keep me<br>Last line</p>' });
		render(ComposeScreen);
		const dialog = await openPicker();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Insert at start' }));
		expect(screen.getByLabelText('Subject')).toHaveValue('Existing');
		expect(document.querySelector('.ProseMirror h2')?.textContent).toBe('Next steps');
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => expect(lastEmailCreatePayload()).toBeDefined());
		const parts = lastEmailCreatePayload()?.bodyValues;
		expect(parts?.text).toMatchObject({ value: followUp + '\nKeep me\nLast line' });
		expect(parts?.html).toMatchObject({ value: expect.stringContaining('font-family: Arial, sans-serif') });
		expect(parts?.html).toMatchObject({ value: expect.stringContaining('Example &amp; Co') });
	});

	it('updates a selected preview on locale changes and inserts literal branding without loading resources', async () => {
		const name = '<img src="//remote.test/tracker" onerror="bad()">';
		jmapSession.set({ ...member, branding: { name, logoUrl: '' } } as never);
		openCompose();
		render(ComposeScreen);
		const dialog = await openPicker();
		const select = within(dialog).getByRole('combobox');
		await fireEvent.change(select, { target: { value: 'confirmation' } });
		select.focus();
		for (const lang of ['de', 'zh'] as const) {
			setLocale(lang);
			await tick();
			expect(select).toHaveFocus();
			expect(select).toHaveAccessibleName(t('orgTemplates.choose'));
			expect(within(dialog).getByRole('heading')).toHaveTextContent(t('orgTemplates.received'));
			expect(dialog.querySelector('img')).toBeNull();
		}
		await fireEvent.click(within(dialog).getByRole('button', { name: t('orgTemplates.insert') }));
		const editor = document.querySelector('.ProseMirror');
		expect(editor?.querySelector('img')).toBeNull();
		expect(editor?.textContent).toContain(name);
		expect(editor?.textContent).toContain('已收到您的邮件');
		expect(vi.mocked(fetch).mock.calls.some(([url]) => String(url).includes('remote.test'))).toBe(false);
	});

	it('keeps edits and a plain-text quote across insertion (literal markup and hard breaks), and drops late quotes after edits per U01', async () => {
		const quote = deferred<Awaited<ReturnType<typeof emailGet>>>();
		vi.mocked(emailGet).mockImplementationOnce(() => quote.promise);
		openCompose({ replyTo: 'original', to: 'x@corp.test', subject: 'Re: Update' });
		render(ComposeScreen);
		const editor = document.querySelector<HTMLElement>('.ProseMirror')!;
		quote.resolve([draftEmail('original', 'Update', 'One <two>\nThree')]);
		await waitFor(() => expect(editor).toHaveTextContent('One <two>'));
		await fireEvent.click(await screen.findByText('More'));
		await fireEvent.click(screen.getByText('Plain text only'));
		const dialog = await openPicker();
		expect(within(dialog).getByRole('switch')).toBeChecked();
		expect(dialog).toHaveTextContent('Example & Co');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Insert at start' }));
		const paragraph = document.createElement('p');
		paragraph.textContent = 'Additional notes';
		editor.append(paragraph);
		await fireEvent.input(editor);
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => expect(lastEmailCreatePayload()).toBeDefined());
		expect(lastEmailCreatePayload()?.bodyValues).toEqual({
			text: { partId: 'text', value: followUp + '\n\n--- Original message ---\nOne <two>\nThree\nAdditional notes' },
		});
	});

	it('drops a late plain-text quote arriving after an organization template edit (U01 isolation)', async () => {
		const quote = deferred<Awaited<ReturnType<typeof emailGet>>>();
		vi.mocked(emailGet).mockImplementationOnce(() => quote.promise);
		openCompose({ replyTo: 'original', to: 'x@corp.test', subject: 'Re: Update' });
		render(ComposeScreen);
		const dialog = await openPicker();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Insert at start' }));
		const editor = document.querySelector<HTMLElement>('.ProseMirror')!;
		quote.resolve([draftEmail('original', 'Update', 'Stale late quote')]);
		await quote.promise;
		await tick();
		expect(editor).not.toHaveTextContent('Stale late quote');
	});

	it('switches a templated reply to plain text with the complete signature and quote in reading order', async () => {
		vi.mocked(emailGet).mockResolvedValueOnce([{
			id: 'original', bodyHTML: '<p>Original &amp; complete<br>Line two</p><p>Last paragraph</p>',
		} as never]);
		openCompose({ replyTo: 'original', to: 'x@corp.test', subject: 'Re: Update' });
		render(ComposeScreen);
		await waitFor(() => expect(document.querySelector('.ProseMirror blockquote')).toHaveTextContent('Last paragraph'));
		const dialog = await openPicker();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Insert at start' }));
		expect(document.querySelector('blockquote h2')).toBeNull();
		await fireEvent.click(screen.getByText('More'));
		await fireEvent.click(screen.getByText('Plain text only'));
		await fireEvent.click(screen.getByText('Send'));
		await waitFor(() => expect(lastEmailCreatePayload()).toBeDefined());
		expect(lastEmailCreatePayload()?.bodyValues).toEqual({
			text: { partId: 'text', value: followUp + '\n\nOriginal & complete\nLine two\nLast paragraph' },
		});
	});
});

// ── DLP compose-time policy tip (dry-run of send-time DLP) ──
describe('ComposeScreen DLP compose tip', () => {
	afterEach(() => {
		vi.useRealTimers();
	});

	function stubWithDlp(dlpResponse: unknown) {
		stubFetchRoutes([
			['/auth/me/smime/certs', { certs: [] }],
			['/auth/me/mailtips', { warnings: [] }],
			['/auth/me/dlp-check', dlpResponse],
			['/auth/me', { email: 'alice@test.local', delegates: [], aliases: [] }],
			['/api/settings/signatures-list', []],
			['/api/calendar/rooms', { rooms: [] }],
			['/jmap', { methodResponses: [] }],
		]);
	}

	async function typeSubject(value: string) {
		await fireEvent.input(screen.getByLabelText('Subject'), { target: { value } });
		await vi.advanceTimersByTimeAsync(1000);
	}

	it('renders a warn tip (role=status) with the policy name; Send stays enabled', async () => {
		vi.useFakeTimers();
		stubWithDlp({ violated: true, policyId: 1, policyName: 'Card Numbers', action: 'warn', reasonKind: 'content' });
		openCompose({ to: 'a@b.com' });
		render(ComposeScreen);

		await typeSubject('card 4111111111111111');

		const tipText = await screen.findByText(/Card Numbers/);
		expect(tipText.closest('[role="status"]')).not.toBeNull();
		expect(screen.getByText('Send')).not.toBeDisabled();
	});

	it('renders a block tip (role=alert) and disables Send with a reason', async () => {
		vi.useFakeTimers();
		stubWithDlp({ violated: true, policyId: 2, policyName: 'SSN Policy', action: 'block', reasonKind: 'content' });
		openCompose({ to: 'a@b.com' });
		render(ComposeScreen);

		await typeSubject('ssn 123-45-6789');

		const tipText = await screen.findByText(/SSN Policy/);
		expect(tipText.closest('[role="alert"]')).not.toBeNull();
		expect(screen.getByText('Send')).toBeDisabled();
	});

	it('quarantine/notify_admin actions render as the warn tier (advisory, Send stays enabled)', async () => {
		vi.useFakeTimers();
		stubWithDlp({ violated: true, policyId: 6, policyName: 'Quarantine Policy', action: 'quarantine', reasonKind: 'content' });
		openCompose({ to: 'a@b.com' });
		render(ComposeScreen);

		await typeSubject('trigger quarantine');

		const tipText = await screen.findByText(/Quarantine Policy/);
		expect(tipText.closest('[role="alert"]')).toBeNull();
		expect(tipText.closest('[role="status"]')).not.toBeNull();
		expect(screen.getByText('Send')).not.toBeDisabled();
	});

	it('clears the tip when the store returns clean after a previous violation', async () => {
		vi.useFakeTimers();
		stubWithDlp({ violated: true, policyId: 3, policyName: 'Temp Policy', action: 'warn', reasonKind: 'content' });
		openCompose({ to: 'a@b.com' });
		render(ComposeScreen);

		await typeSubject('trigger');
		await screen.findByText(/Temp Policy/);

		stubWithDlp({ violated: false });
		await typeSubject('clean now');

		expect(screen.queryByText(/Temp Policy/)).toBeNull();
	});

	it('a dismissed warn tip does not resurface for the SAME policy but does for a NEW one', async () => {
		vi.useFakeTimers();
		stubWithDlp({ violated: true, policyId: 4, policyName: 'Alpha Policy', action: 'warn', reasonKind: 'content' });
		openCompose({ to: 'a@b.com' });
		render(ComposeScreen);

		await typeSubject('alpha trigger');
		await screen.findByText(/Alpha Policy/);

		await fireEvent.click(screen.getByLabelText('Dismiss data-protection notice'));
		expect(screen.queryByText(/Alpha Policy/)).toBeNull();

		// Same policy hit again (e.g. a mailtips refocus refetch) — stays dismissed.
		await typeSubject('alpha trigger again');
		expect(screen.queryByText(/Alpha Policy/)).toBeNull();

		// A NEW policy hit re-surfaces (not the same suppressed policyId).
		stubWithDlp({ violated: true, policyId: 5, policyName: 'Beta Policy', action: 'warn', reasonKind: 'content' });
		await typeSubject('beta trigger');
		expect(await screen.findByText(/Beta Policy/)).toBeInTheDocument();
	});
});

// ── occ_b60bbe1192d7e36f597f1d56: plain-text reply/draft content is TEXT,
// never markup — the editor boundary must entity-encode it (escapeHTML) so
// attacker text (`<img src="https://…">`) cannot become real HTML and bypass
// the remote-image gate sanitizeHTML enforces on the HTML branch. ──
describe('ComposeScreen — plain-text reply/draft boundary', () => {
	const attackText = 'see attachment\n<img src="https://attacker.example/px" onerror="bad()">';

	function plainTextEmail(id: string) {
		return {
			id,
			from: [{ email: 'sender@example.test' }],
			to: [{ email: 'alice@test.local' }],
			cc: [], bcc: [], replyTo: [], subject: 'plain only',
			bodyText: attackText,
			bodyHTML: '',
			priority: 0, sensitivity: 'normal', readReceiptRequested: false,
			scheduledAt: null, voteOptions: [],
		} as never;
	}

	beforeEach(() => {
		closeCompose();
		jmapSession.set(null);
		vi.mocked(emailGet).mockReset();
		vi.mocked(mailboxGet).mockReset();
		vi.mocked(mailboxGet).mockResolvedValue([
			{ id: 'drafts-mb', role: 'drafts', name: 'Drafts' },
		] as never);
	});

	it('a text-only reply quote lands as inert text, not markup', async () => {
		vi.mocked(emailGet).mockResolvedValueOnce([plainTextEmail('msg-plain')]);
		openCompose({ replyTo: 'msg-plain' });
		render(ComposeScreen);
		await waitFor(() => expect(emailGet).toHaveBeenCalledTimes(1));

		const editor = document.querySelector('.tiptap-editor')!;
		await waitFor(() => expect(editor.innerHTML).toContain('--- Original message ---'));
		// The pixel text survives AS TEXT (angle brackets entity-encoded;
		// quotes stay literal in element content), never as a live tag.
		expect(editor.innerHTML).toContain('&lt;img src="https://attacker.example/px"');
		expect(editor.innerHTML).not.toMatch(/<img\b/);
	});

	it('a draft whose text body carries markup lands as inert text too', async () => {
		vi.mocked(emailGet).mockResolvedValueOnce([plainTextEmail('draft-plain')]);
		openCompose({ draftId: 'draft-plain' });
		render(ComposeScreen);
		await waitFor(() => expect(emailGet).toHaveBeenCalledTimes(1));

		const editor = document.querySelector('.tiptap-editor')!;
		await waitFor(() => expect(editor.innerHTML).toContain('&lt;img src="https://attacker.example/px"'));
		expect(editor.innerHTML).not.toMatch(/<img\b/);
	});
});

describe('ComposeScreen — 401 draft recovery capture & restore fidelity (A5 #697)', () => {
	beforeEach(() => {
		closeCompose();
		clearToasts();
		jmapSession.set(null);
		user.set({ email: 'alice@test.local', isAdmin: false, hasMailbox: true });
		vi.mocked(emailGet).mockReset();
		vi.mocked(mailboxGet).mockReset();
		vi.mocked(mailboxGet).mockResolvedValue([
			{ id: 'drafts-mb', role: 'drafts', name: 'Drafts' },
		] as never);
	});

	afterEach(() => {
		clearToasts();
		closeCompose();
	});

	it('captures live edited state across up to 3 maximized and minimized mounted ComposeScreens without saveDraft', async () => {
		stubFetchRoutes([
			['/auth/me/smime/certs', { certs: [] }],
			['/auth/me/mailtips', { warnings: [] }],
			['/auth/me/dlp-check', { violated: false }],
			['/auth/me', { email: 'alice@test.local', delegates: [], aliases: [] }],
			['/api/settings/signatures-list', []],
			['/jmap', { methodResponses: [] }],
		]);

		const id1 = composeStore.open({ subject: 'Initial 1' })!;
		const id2 = composeStore.open({ subject: 'Initial 2' })!;
		const id3 = composeStore.open({ subject: 'Initial 3' })!; // id1, id2 minimized; id3 maximized
		const sessions = get(composeStore).sessions;

		const r1 = render(ComposeScreen, { props: { session: sessions[0] } });
		const r2 = render(ComposeScreen, { props: { session: sessions[1] } });
		const r3 = render(ComposeScreen, { props: { session: sessions[2] } });

		await tick();
		await fireEvent.input(r1.container.querySelector(`#cmp-${id1}-to`) as HTMLInputElement, { target: { value: 'min1@example.test' } });
		await fireEvent.input(r1.container.querySelector(`#cmp-${id1}-subject`) as HTMLInputElement, { target: { value: 'Minimized Live 1' } });

		await fireEvent.input(r2.container.querySelector(`#cmp-${id2}-to`) as HTMLInputElement, { target: { value: 'min2@example.test' } });
		await fireEvent.input(r2.container.querySelector(`#cmp-${id2}-subject`) as HTMLInputElement, { target: { value: 'Minimized Live 2' } });

		await fireEvent.input(r3.container.querySelector(`#cmp-${id3}-to`) as HTMLInputElement, { target: { value: 'max3@example.test' } });
		await fireEvent.input(r3.container.querySelector(`#cmp-${id3}-subject`) as HTMLInputElement, { target: { value: 'Maximized Live 3' } });

		const snaps = composeStore.collectLiveSnapshots();
		expect(snaps).toHaveLength(3);
		expect(snaps[0].to).toBe('min1@example.test');
		expect(snaps[0].subject).toBe('Minimized Live 1');
		expect(snaps[1].to).toBe('min2@example.test');
		expect(snaps[1].subject).toBe('Minimized Live 2');
		expect(snaps[2].to).toBe('max3@example.test');
		expect(snaps[2].subject).toBe('Maximized Live 3');

		r1.unmount();
		r2.unmount();
		r3.unmount();
	});

	it('restores recovered snapshot with sanitized HTML, blob stripping, cc/bcc reveal, replyToAddr, no duplicate signature, no loadDraft/loadReplyContext, and draftRestored toast without draftId', async ({ onTestFinished }) => {
		stubFetchRoutes([
			['/auth/me/smime/certs', { certs: [] }],
			['/auth/me/mailtips', { warnings: [] }],
			['/auth/me/dlp-check', { violated: false }],
			['/auth/me', { email: 'alice@test.local', delegates: [], aliases: [] }],
			[
				'/api/settings/signatures-list',
				[{ id: 1, alias_email: 'alice@test.local', signature_text: 'Best,\nAlice', signature_html: '<p>Best,<br>Alice</p>', is_default: true, default_for: 'both' }],
			],
			['/jmap', { methodResponses: [] }],
		]);

		const originalLoad = vi.mocked(loadSession).getMockImplementation()!;
		const originalFolders = vi.mocked(mailboxGet).getMockImplementation()!;
		onTestFinished(() => {
			vi.mocked(loadSession).mockImplementation(originalLoad);
			vi.mocked(mailboxGet).mockImplementation(originalFolders);
		});
		vi.mocked(loadSession).mockResolvedValue(replyDiscovery());
		vi.mocked(mailboxGet).mockResolvedValue([{ id: 'drafts-mb', name: 'Drafts', accountId: '71', role: 'drafts' }]);
		composeStore.open({
			to: 'to@example.test',
			cc: 'cc@example.test',
			bcc: 'bcc@example.test',
			replyToAddr: 'replyto@example.test',
			replyTo: '52',
			replyAccountId: '71',
			draftId: '81',
			subject: 'Recovered subject',
			body: '<p>Recovered body</p><p>Best,<br>Alice</p><img src="blob:https://mail.example/ephemeral" alt="tmp"><script>alert(1)</script>',
			restored: true,
			isRecoveredSnapshot: true,
		});

		render(ComposeScreen);
		await tick();

		// Cc and Bcc fields revealed
		expect(screen.getByLabelText('Cc')).toHaveValue('cc@example.test');
		expect(screen.getByLabelText('Bcc')).toHaveValue('bcc@example.test');
		expect(screen.getByLabelText('Subject')).toHaveValue('Recovered subject');

		// Sanitized HTML + blob stripped + no duplicate signature inserted
		const editor = document.querySelector('.tiptap-editor')!;
		await waitFor(() => expect(editor.innerHTML).toContain('Recovered body'));
		expect(editor.innerHTML).not.toContain('blob:');
		expect(editor.innerHTML).not.toContain('<script');
		const sigMatches = editor.innerHTML.match(/Best,/g) ?? [];
		expect(sigMatches).toHaveLength(1);

		// Does not call emailGet (loadDraft / loadReplyContext skipped)
		expect(emailGet).not.toHaveBeenCalled();

		// Shows draftRestored toast
		expect(toasts.some((item) => item.message === 'Your unsent message was restored')).toBe(true);

		// Preserve both reply fields. A snapshot has no authority to replace the original draft.
		await waitFor(() => expect(screen.getByRole('button', { name: 'Send' })).toBeEnabled());
		const live = composeStore.collectLiveSnapshots();
		expect(live[0]).toMatchObject({
			replyToAddr: 'replyto@example.test', replyTo: '52', replyAccountId: '71', editingDraftId: null
		});
	});

	it('shows draftRestored toast for recovered snapshot even when draftId is absent', async () => {
		stubFetchRoutes([
			['/auth/me/smime/certs', { certs: [] }],
			['/auth/me/mailtips', { warnings: [] }],
			['/auth/me/dlp-check', { violated: false }],
			['/auth/me', { email: 'alice@test.local', delegates: [], aliases: [] }],
			['/api/settings/signatures-list', []],
			['/jmap', { methodResponses: [] }],
		]);

		composeStore.open({
			to: 'to@example.test',
			subject: 'Unsaved draft without draftId',
			body: '<p>Draft text</p>',
			restored: true,
			isRecoveredSnapshot: true,
		});

		render(ComposeScreen);
		await tick();

		expect(toasts.some((item) => item.message === 'Your unsent message was restored')).toBe(true);
		expect(emailGet).not.toHaveBeenCalled();
	});
});

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { registerEscapeLayer } from '$lib/actions/focusTrap';
import { SentCopy } from '$lib/mail/sentCopy.svelte';
import { stubFetchRoutes } from '$lib/test-utils';
import { switchLocale, t } from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui';
import { emailSet, emailSubmissionSet } from '$lib/jmap/offline-client';
import { removeRecipient, suggestRecipients } from '$lib/utils/contactRanking';
import { emailSubmissionCancel, getDelegatedAccounts, jmapCall, loadSession, mailboxGet } from '$lib/jmap/client';
import { composeStore } from '$lib/stores/compose';
import { user } from '$lib/stores/auth';
import { endMailLogin } from '$lib/offline/personalSession';
import ComposeScreen from '../ComposeScreen.svelte';
import SentCopyPicker from './SentCopyPicker.svelte';

vi.mock('$lib/jmap/client', async original => ({
	...await original<typeof import('$lib/jmap/client')>(),
	loadSession: vi.fn(async () => ({
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'owner' }, accounts: { owner: { isPersonal: true } },
	})),
	mailboxGet: vi.fn(async () => [{ id: 'drafts', role: 'drafts', name: 'Drafts' }]),
	getDelegatedAccounts: vi.fn(async () => []),
	emailSubmissionCancel: vi.fn(async () => ({ cancelled: true })),
	jmapCall: vi.fn(),
}));
vi.mock('$lib/jmap/offline-client', () => ({ emailSet: vi.fn(), emailSubmissionSet: vi.fn() }));

const rights = { mayAddItems: true, mayCreateChild: true, mayRemoveItems: true };
const sent = { id: '1', name: 'Sent', role: 'sent', myRights: rights };
const target = { id: '2', name: 'Project', myRights: rights };
const replacement = { id: '3', name: 'Records', myRights: rights };
const picker = () => screen.getByRole('combobox', { name: t('compose.sentCopyFolder') });
const send = () => screen.getByRole('button', { name: t('compose.send') });
const retry = () => screen.getByRole('button', { name: t('compose.sentCopyRetry') });
let folders = [sent, target, replacement];

async function mount() {
	composeStore.open({ to: 'recipient@example.test', subject: 'Project update' });
	render(ComposeScreen);
	await screen.findByRole('option', { name: 'Project' });
	expect(picker()).toHaveValue(sent.id);
	await fireEvent.change(picker(), { target: { value: target.id } });
	expect(picker()).toHaveValue(target.id);
}

describe('Sent copy picker in Compose', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		user.set({ email: 'sender@example.test', isAdmin: false, hasMailbox: true });
		stubFetchRoutes([
			['/auth/me/smime/certs', { certs: [] }],
			['/auth/me/mailtips', { warnings: [] }],
			['/auth/me/dlp-check', { violated: false }],
			['/auth/me', { email: 'sender@example.test', delegates: [], aliases: [] }],
			['/api/settings/signatures-list', []],
			['/api/calendar/rooms', { rooms: [] }],
			['/jmap', { methodResponses: [] }],
		]);
		folders = [sent, target, replacement];
		vi.mocked(mailboxGet).mockImplementation(async (_ids, options) =>
			typeof options === 'object' && options?.stillCurrent
				? folders.map(folder => ({ ...folder, accountId: options.accountId ?? 'owner' }))
				: [{ id: 'drafts', role: 'drafts', name: 'Drafts', accountId: 'owner' }]);
		vi.mocked(jmapCall).mockImplementation(async ([[name, , tag]]) => ({
			methodResponses: [[name, { accountId: 'owner', list: [] }, tag]],
		}));
		vi.mocked(emailSet).mockImplementation(async (create, _update, destroy) => {
			if (create) return { kind: 'online', response: { accountId: 'owner', created: { 'email-1': { id: 'draft' } } } };
			if (destroy) return { kind: 'online', response: { accountId: 'owner', destroyed: destroy } };
			return { kind: 'online', response: { accountId: 'owner', notUpdated: { copy: { type: 'forbidden', description: '' } } } };
		});
		vi.mocked(emailSubmissionSet).mockResolvedValue({
			kind: 'online', response: { accountId: 'owner', created: { 'sub-1': { id: 'copy' } } },
		});
	});

	afterEach(() => {
		vi.restoreAllMocks();
		vi.useRealTimers();
		composeStore.reset();
		clearToasts();
		endMailLogin();
		user.set(null);
	});

	it('learns and forgets a personal recipient under the sender identity with custom filing', async () => {
		await mount();
		expect(composeStore.collectLiveSnapshots()[0].accountId).toBeNull();
		await fireEvent.click(send());
		await screen.findByText(t('compose.sentCopyFailed'));
		const email = 'recipient@example.test';
		const key = 'setjoin-contact-frequencies:email:sender@example.test';
		expect(localStorage.getItem(key)).toEqual(expect.stringContaining(email));
		expect(localStorage.getItem('setjoin-contact-frequencies:shared:["email:sender@example.test","owner"]')).toBeNull();
		expect(suggestRecipients('recipient', 5, null)).toEqual([expect.objectContaining({ email, count: 1 })]);
		removeRecipient(email, null);
		expect(suggestRecipients('recipient', 5, null)).toEqual([]);
		expect(localStorage.getItem(key)).not.toContain(email);
	});

	it('clears shared tags during personal reload and keeps shared filing recovery live', async () => {
		const team = { id: 'team', name: 'team@example.test', isReadOnly: false, grants: ['full_access', 'send_as'], sendAsAliases: [] };
		vi.mocked(getDelegatedAccounts).mockResolvedValueOnce([team]);
		const discovery = await loadSession();
		discovery.accounts.team = {
			name: team.name, isPersonal: false, isReadOnly: false,
			accountCapabilities: { 'urn:setjoin:params:jmap:mail': { delegateGrants: team.grants } },
		};
		const personal = Promise.withResolvers<Awaited<ReturnType<typeof mailboxGet>>>();
		vi.mocked(mailboxGet).mockImplementation(async (_ids, options) => {
			if (options === 'owner') return personal.promise;
			if (options === team.id) return [
				{ id: 'team-drafts', role: 'drafts', name: 'Drafts', accountId: team.id },
				{ id: 'team-tag', name: 'Team tag', accountId: team.id },
			];
			return folders.map(folder => ({ ...folder, accountId: team.id }));
		});
		vi.mocked(jmapCall).mockImplementation(async ([[name, , tag]]) => ({
			methodResponses: [[name, { accountId: team.id, list: [] }, tag]],
		}));
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online', response: { accountId: team.id, created: { 'email-1': { id: 'draft' } } },
		}).mockResolvedValueOnce({ kind: 'unknown' });
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { accountId: team.id, created: { 'sub-1': { id: 'team-copy' } } },
		});

		await vi.mocked(loadSession).withImplementation(async () => discovery, async () => {
			composeStore.open({ accountId: team.id, to: 'recipient@example.test', subject: 'Team update' });
			render(ComposeScreen);
			await screen.findByText('Team tag');
			await screen.findByRole('option', { name: 'Project' });
			const signal = vi.mocked(mailboxGet).mock.calls.find(([, options]) => options === team.id)?.[2];
			await fireEvent.change(picker(), { target: { value: target.id } });
			await fireEvent.click(send());
			await screen.findByText(t('compose.sentCopyFailed'));
			expect(screen.queryByText('Team tag')).toBeNull();
			expect(mailboxGet).toHaveBeenCalledWith(undefined, 'owner', signal);
			personal.resolve([
				{ id: 'mine', name: 'Personal tag', accountId: 'owner' },
				{ id: 'my-drafts', name: 'Drafts', role: 'drafts', accountId: 'owner' },
			]);
			await screen.findByText('Personal tag');
			expect(signal?.aborted).toBe(false);
			vi.mocked(emailSet).mockResolvedValueOnce({
				kind: 'online', response: { accountId: team.id, updated: { 'team-copy': null } },
			});
			await fireEvent.click(retry());
			await screen.findByText(t('compose.sentCopyFiled'));
			expect(emailSet).toHaveBeenCalledTimes(3);
			expect(emailSet).toHaveBeenLastCalledWith(null, { 'team-copy': { 'mailboxIds/1': null, 'mailboxIds/2': true } },
				null, team.id, { onlineOnly: true, current: expect.any(Function) });
			expect(emailSubmissionSet).toHaveBeenCalledOnce();
		});
	});

	it('blocks Send with a custom folder until the user explicitly reselects an advisory label', async () => {
		await mount();
		const label = screen.getByRole('combobox', { name: t('compose.sensitivity') });
		await fireEvent.change(label, { target: { value: 'restricted' } });
		await fireEvent.change(picker(), { target: { value: replacement.id } });
		expect(picker()).toHaveValue(replacement.id);
		expect(send()).toBeDisabled();
		await fireEvent.click(send());
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		await fireEvent.change(label, { target: { value: 'confidential' } });
		await fireEvent.click(send());
		await waitFor(() => expect(emailSet).toHaveBeenCalledTimes(2));
		expect(vi.mocked(emailSet).mock.calls[0][0]).toMatchObject({ 'email-1': { sensitivity: 'confidential' } });
		expect(vi.mocked(emailSet).mock.calls[1][1]).toEqual({ copy: { 'mailboxIds/1': null, 'mailboxIds/3': true } });
		expect(emailSubmissionSet).toHaveBeenCalledOnce();
	});

	it('keeps focus on When across a scheduling conflict and clears the time on Send now', async () => {
		await mount();
		const when = screen.getByText(t('compose.sendNow')).closest('select')!;
		when.focus();
		const focus = vi.spyOn(picker(), 'focus');
		await fireEvent.change(when, { target: { value: 'mon8' } });
		await tick();
		expect(screen.getByText(t('compose.sentCopySchedule'))).toHaveAttribute('role', 'alert');
		expect(when).toHaveFocus();
		expect(focus).not.toHaveBeenCalled();
		expect(picker()).toHaveValue(target.id);
		expect(screen.getByRole('button', { name: t('compose.scheduleSend') })).toBeEnabled();
		await fireEvent.change(when, { target: { value: 'now' } });
		expect(when).toHaveFocus();
		expect(send()).toBeEnabled();
		expect(composeStore.collectLiveSnapshots()[0].scheduledAt).toBe('');
		expect(screen.queryByText(t('compose.sentCopySchedule'))).toBeNull();
		expect(picker()).toHaveValue(target.id);
	});

	it.each(['invalid', 'blocked'])('ignores disabled transitions while %s', async state => {
		const copy = new SentCopy(null);
		const view = render(SentCopyPicker, { props: { copy, disabled: false } });
		await screen.findByRole('option', { name: target.name });
		copy.select(target.id);
		const focus = vi.spyOn(picker(), 'focus');
		if (state === 'invalid') copy.invalid = true;
		await view.rerender({ scheduled: state === 'blocked' });
		expect(picker()).toHaveAttribute('aria-invalid', 'true');
		await view.rerender({ disabled: true });
		expect(picker()).toBeDisabled();
		await view.rerender({ disabled: false });
		await tick();
		expect(picker()).toBeEnabled();
		expect(focus).not.toHaveBeenCalled();
	});

	it('leaves focus with an active overlay when filing fails and does not defer a focus grab', async () => {
		const copy = new SentCopy(null);
		const view = render(SentCopyPicker, { props: { copy } });
		await screen.findByRole('option', { name: target.name });
		const focus = vi.spyOn(picker(), 'focus');
		const release = registerEscapeLayer(() => {});
		try {
			copy.accept('copy');
			copy.failed = true;
			await tick();
			await tick();
			expect(focus).not.toHaveBeenCalled();
		} finally {
			release();
		}
		await view.rerender({ disabled: true });
		await view.rerender({ disabled: false });
		expect(focus).not.toHaveBeenCalled();
		expect(picker()).not.toHaveFocus();
	});

	it('localizes known roles while preserving user folder names', async () => {
		const label = { ...target, id: 'user-archive', name: 'Archive', role: 'archive', myRights: { ...rights, mayDelete: true } };
		folders = [
			{ ...sent, name: 'Server Sent' },
			{ ...sent, id: 'inbox', role: 'inbox', name: 'Server Inbox' },
			{ ...sent, id: 'archive', role: 'archive', name: 'Server Archive' },
			{ ...target, name: 'Inbox' },
			label,
		];
		render(SentCopyPicker, { props: { copy: new SentCopy(null) } });
		await screen.findByRole('option', { name: t('compose.sentCopyDefault', { name: t('tags.Sent') }) });
		try {
			for (const locale of ['zh', 'de'] as const) {
				await switchLocale(locale);
				await tick();
				expect(screen.getByRole('option', { name: t('compose.sentCopyDefault', { name: t('tags.Sent') }) })).toHaveValue(sent.id);
				expect(screen.getByRole('option', { name: t('tags.Inbox') })).toHaveValue('inbox');
				expect(screen.getByRole('option', { name: t('tags.Archive') })).toHaveValue('archive');
				expect(screen.getByRole('option', { name: 'Inbox' })).toHaveValue(target.id);
				expect(screen.getByRole('option', { name: 'Archive' })).toHaveValue(label.id);
			}
		} finally {
			await switchLocale('en');
		}
	});

	it('prompts for another writable folder before submission and keeps the message intact', async () => {
		await mount();
		folders = [sent, replacement];
		await fireEvent.click(send());
		expect(await screen.findByText(t('compose.sentCopyInvalid'))).toHaveAttribute('role', 'alert');
		await waitFor(() => expect(picker()).toHaveFocus());
		expect(picker()).toHaveAttribute('aria-invalid', 'true');
		expect(picker()).toHaveValue('');
		expect(screen.queryByRole('option', { name: 'Project' })).toBeNull();
		expect(screen.getByLabelText('Subject')).toHaveValue('Project update');
		await fireEvent.keyDown(picker(), { key: 'Enter', ctrlKey: true });
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		await fireEvent.change(picker(), { target: { value: replacement.id } });
		expect(picker()).toHaveAttribute('aria-invalid', 'false');
		await fireEvent.click(send());
		await waitFor(() => expect(emailSubmissionSet).toHaveBeenCalledOnce());
	});

	it('survives the undo timeout and retries only the copy, even after double-click and Ctrl+Enter', async () => {
		await mount();
		vi.useFakeTimers();
		await fireEvent.click(send());
		await vi.advanceTimersByTimeAsync(0);
		expect(screen.getByText(t('compose.sentCopyFailed'))).toHaveAttribute('role', 'alert');
		expect(picker()).toHaveFocus();
		expect(emailSubmissionSet).toHaveBeenCalledOnce();
		expect(emailSet).toHaveBeenLastCalledWith(null, { copy: { 'mailboxIds/1': null, 'mailboxIds/2': true } },
			null, 'owner', { onlineOnly: true, current: expect.any(Function) });
		await vi.advanceTimersByTimeAsync(35000);
		expect(screen.queryByRole('button', { name: t('compose.send') })).toBeNull();
		vi.mocked(emailSubmissionSet).mockClear();
		vi.mocked(emailSet).mockClear().mockResolvedValueOnce({
			kind: 'online', response: { accountId: 'owner', updated: { copy: null } },
		});
		await fireEvent.input(picker(), { target: { value: replacement.id } });
		await fireEvent.change(picker(), { target: { value: replacement.id } });
		await fireEvent.keyDown(picker(), { key: 'Enter', ctrlKey: true });
		const button = retry();
		button.click();
		button.click();
		await vi.advanceTimersByTimeAsync(0);
		await tick();
		expect(emailSet).toHaveBeenCalledOnce();
		expect(emailSet).toHaveBeenCalledWith(null, { copy: { 'mailboxIds/1': null, 'mailboxIds/3': true } },
			null, 'owner', { onlineOnly: true, current: expect.any(Function) });
		expect(emailSubmissionSet).toHaveBeenCalledTimes(0);
		expect(screen.queryByTestId('compose-screen')).toBeNull();
	});

	async function undoAfterReselectingSent() {
		await mount();
		await fireEvent.change(picker(), { target: { value: sent.id } });
		expect(picker()).toHaveValue(sent.id);
		vi.mocked(emailSubmissionSet).mockImplementationOnce(async create => {
			const { sendAt } = create['sub-1'] as { sendAt: string };
			const receipt = { id: 'draft', emailId: 'draft', undoStatus: 'pending', sendAt };
			return { kind: 'online', response: { accountId: 'owner', created: { 'sub-1': receipt } } };
		});
		await fireEvent.click(send());
		const undo = await screen.findByRole('button', { name: t('compose.undo') });
		const cancel = toasts.find(toast => toast.actionLabel === t('compose.cancel'))?.onAction;
		expect(cancel).toBeTypeOf('function');
		await fireEvent.click(undo);
		await cancel?.();
		expect(emailSubmissionCancel).toHaveBeenCalledOnce();
		expect(emailSubmissionCancel).toHaveBeenCalledWith('draft', 'owner');
		expect(emailSubmissionSet).toHaveBeenCalledOnce();
		expect(emailSet).toHaveBeenCalledOnce();
		expect(screen.queryByRole('button', { name: t('compose.sentCopyRetry') })).toBeNull();
	}

	it.each([{ cancelled: false }, {}])('does not restore a draft after unconfirmed Undo, case %#', async result => {
		vi.mocked(emailSubmissionCancel).mockResolvedValueOnce(result);
		await undoAfterReselectingSent();
		const failure = await screen.findByText(t('mail.cancel_failed'));
		expect(failure).toBeVisible();
		expect(failure).toHaveAttribute('role', 'alert');
		expect(get(composeStore).sessions).toHaveLength(1);
		expect(get(composeStore).sessions[0].opts.restored).toBeUndefined();
		expect(screen.queryByRole('button', { name: t('compose.undo') })).toBeNull();
	});

	it('restores only the staged draft after confirmed Undo with Sent reselected', async () => {
		await undoAfterReselectingSent();
		await waitFor(() => expect(get(composeStore).sessions).toHaveLength(2));
		expect(get(composeStore).sessions[1].opts).toEqual({ draftId: 'draft', restored: true });
	});

	it('sends immediately without Undo and retries only the failed filing', async () => {
		await mount();
		await fireEvent.click(send());
		await screen.findByText(t('compose.sentCopyFailed'));
		expect(emailSubmissionSet).toHaveBeenCalledWith({ 'sub-1': { emailId: 'draft', onSendUndoWindowSeconds: 0 } },
			'owner', { onlineOnly: true, current: expect.any(Function) });
		expect(vi.mocked(emailSubmissionSet).mock.calls[0][0]['sub-1']).not.toHaveProperty('sendAt');
		expect(screen.queryByRole('button', { name: t('compose.undo') })).toBeNull();
		expect(toasts.some(toast => toast.actionLabel === t('compose.cancel'))).toBe(false);
		expect(get(composeStore).sessions).toHaveLength(1);
		expect(retry()).toBeEnabled();
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { accountId: 'owner', updated: { copy: null } } });
		await fireEvent.click(retry());
		await waitFor(() => expect(get(composeStore).sessions).toHaveLength(0));
		expect(emailSet).toHaveBeenCalledTimes(3);
		expect(emailSet).toHaveBeenLastCalledWith(null, { copy: { 'mailboxIds/1': null, 'mailboxIds/2': true } },
			null, 'owner', { onlineOnly: true, current: expect.any(Function) });
		expect(emailSubmissionCancel).not.toHaveBeenCalled();
		expect(emailSubmissionSet).toHaveBeenCalledOnce();
	});

	it('detects a mid-flight deletion and invalidates a pending retry when the window closes', async () => {
		await mount();
		vi.mocked(emailSubmissionSet).mockImplementationOnce(async () => {
			folders = [sent, replacement];
			return { kind: 'online', response: { accountId: 'owner', created: { 'sub-1': { id: 'copy' } } } };
		});
		await fireEvent.click(send());
		await screen.findByText(t('compose.sentCopyFailed'));
		expect(picker()).toHaveValue('');
		expect(screen.queryByRole('option', { name: target.name })).toBeNull();
		expect(retry()).toBeDisabled();
		expect(emailSet).toHaveBeenCalledOnce();
		await fireEvent.change(picker(), { target: { value: replacement.id } });
		const staleRetry = retry();
		expect(staleRetry).toBeEnabled();
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof mailboxGet>>>();
		const recheck = vi.fn<typeof mailboxGet>(() => pending.promise);
		vi.mocked(mailboxGet).mockImplementationOnce(recheck);
		await fireEvent.click(staleRetry);
		await waitFor(() => expect(recheck).toHaveBeenCalledOnce());
		const options = recheck.mock.calls[0][1];
		const current = typeof options === 'object' ? options?.stillCurrent : undefined;
		expect(current?.()).toBe(true);
		await fireEvent.click(screen.getByRole('button', { name: t('compose.close') }));
		expect(get(composeStore).sessions).toHaveLength(0);
		expect(current?.()).toBe(false);
		pending.resolve(folders.map(folder => ({ ...folder, accountId: 'owner' })));
		await pending.promise;
		staleRetry.click();
		await tick();
		expect(screen.queryByText(t('compose.sentCopyFailed'))).toBeNull();
		expect(emailSubmissionCancel).not.toHaveBeenCalled();
		expect(emailSet).toHaveBeenCalledOnce();
		expect(emailSubmissionSet).toHaveBeenCalledOnce();
	});
});

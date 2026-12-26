import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { stubFetchRoutes } from '$lib/test-utils';
import { t } from '$lib/i18n';
import { clearToasts } from '$lib/components/ui';
import { emailSet, emailSubmissionSet } from '$lib/jmap/offline-client';
import { emailSubmissionCancel, jmapCall } from '$lib/jmap/client';
import { composeStore } from '$lib/stores/compose';
import { user } from '$lib/stores/auth';
import { endMailLogin } from '$lib/offline/personalSession';
import ComposeScreen from '../ComposeScreen.svelte';

vi.mock('$lib/jmap/client', async original => ({
	...await original<typeof import('$lib/jmap/client')>(),
	loadSession: vi.fn(async () => ({
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'owner' }, accounts: { owner: { isPersonal: true } },
	})),
	mailboxGet: vi.fn(async () => [{ id: 'drafts', role: 'drafts', name: 'Drafts' }]),
	getDelegatedAccounts: vi.fn(async () => []),
	emailSubmissionCancel: vi.fn(async () => ({})),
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
		vi.mocked(jmapCall).mockImplementation(async ([[name, , tag]]) => ({
			methodResponses: [[name, { accountId: 'owner', list: name === 'Mailbox/get' ? folders : [] }, tag]],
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
		vi.useRealTimers();
		composeStore.reset();
		clearToasts();
		endMailLogin();
		user.set(null);
	});

	it('prompts for another writable folder before submission and keeps the message intact', async () => {
		await mount();
		folders = [sent, replacement];
		await fireEvent.click(send());
		expect(await screen.findByText(t('compose.sentCopyInvalid'))).toHaveAttribute('role', 'alert');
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

	it('detects a mid-flight deletion and invalidates recovery on successful cancellation', async () => {
		await mount();
		vi.mocked(emailSubmissionSet).mockImplementationOnce(async () => {
			folders = [sent, replacement];
			return { kind: 'online', response: { accountId: 'owner', created: { 'sub-1': { id: 'copy' } } } };
		});
		await fireEvent.click(send());
		await screen.findByText(t('compose.sentCopyFailed'));
		expect(retry()).toBeDisabled();
		expect(emailSet).toHaveBeenCalledOnce();
		await fireEvent.change(picker(), { target: { value: replacement.id } });
		const staleRetry = retry();
		await fireEvent.click(screen.getByRole('button', { name: t('compose.undo') }));
		await waitFor(() => expect(emailSubmissionCancel).toHaveBeenCalledOnce());
		staleRetry.click();
		await tick();
		expect(screen.queryByText(t('compose.sentCopyFailed'))).toBeNull();
		expect(emailSet).toHaveBeenCalledOnce();
		expect(emailSubmissionSet).toHaveBeenCalledOnce();
	});
});

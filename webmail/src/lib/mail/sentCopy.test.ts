import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { emailSet, emailSubmissionSet } from '$lib/jmap/offline-client';
import { mailboxGet, loadSession } from '$lib/jmap/client';
import { endMailLogin } from '$lib/offline/personalSession';
import { ComposeStore } from '$lib/stores/composeStore.svelte';
import type { JmapSession, Mailbox } from '$lib/types/jmap';
import { SentCopy, SentCopyUnavailable, writableFolders } from './sentCopy.svelte';

vi.mock('$lib/jmap/client', async original => ({
	...await original<typeof import('$lib/jmap/client')>(),
	loadSession: vi.fn(), mailboxGet: vi.fn(),
}));
vi.mock('$lib/jmap/offline-client', () => ({ emailSet: vi.fn(), emailSubmissionSet: vi.fn() }));

const rights = {
	mayReadItems: true, mayAddItems: true, mayRemoveItems: true, maySetSeen: true, maySetKeywords: true,
	mayCreateChild: true, mayRename: false, mayDelete: false, maySubmit: true,
};
const sent = { accountId: 'owner', id: '1', name: 'Sent', role: 'sent', myRights: rights };
const project = { accountId: 'owner', id: '2', name: 'Project', myRights: { ...rights, mayRename: true, mayDelete: true } };
const drafts = { id: '3', name: 'Drafts', role: 'drafts', myRights: rights };
const current = () => true;
const options = { onlineOnly: true, current: expect.any(Function) };
const session = (grants = ['full_access']) => ({
	primaryAccounts: { 'urn:ietf:params:jmap:mail': 'owner' },
	accounts: {
		owner: { isPersonal: true },
		team: { isReadOnly: false, accountCapabilities: { 'urn:setjoin:params:jmap:mail': { delegateGrants: grants } } },
	},
} as unknown as JmapSession);

function directory(list: Mailbox[], accountId = 'owner') {
	vi.mocked(mailboxGet).mockResolvedValue(list.map(row => ({ ...row, accountId })));
}

async function message(account: string | null = null) {
	const store = new ComposeStore();
	store.primaryId = 'owner';
	store.sharedAccountId = account;
	store.mailboxes = [sent, drafts, project].map(row => ({ ...row, accountId: account ?? 'owner' }));
	store.to = 'recipient@example.test';
	expect(await store.sentCopy.refresh()).toBe(true);
	return store;
}

function submit(store: ComposeStore) {
	return store.createAndSubmit(null, 'sender@example.test', 'now', 30);
}

describe('per-message Sent copy', () => {
	beforeEach(() => {
		vi.resetAllMocks();
		vi.mocked(loadSession).mockResolvedValue(session());
		directory([sent, project]);
		vi.mocked(emailSet).mockResolvedValue({
			kind: 'online', response: { accountId: 'owner', created: { 'email-1': { id: 'draft' } } },
		});
		vi.mocked(emailSubmissionSet).mockResolvedValue({
			kind: 'online', response: { accountId: 'owner', created: { 'sub-1': { id: 'copy' } } },
		});
	});
	afterEach(() => endMailLogin());

	it('files one message in a different folder while the second keeps the global Sent default', async () => {
		const a = await message();
		const b = await message();
		a.sentCopy.select(project.id);
		expect(b.sentCopy.destination).toBe(sent.id);
		const result = await submit(a);
		if (!('copy' in result) || !result.copy) throw new Error('Missing Sent receipt');
		expect(result.copy.sent).toBe(true);
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'online', response: { accountId: 'owner', updated: { copy: null } } });
		await result.copy.file(current);
		expect(result.copy.filed).toBe(true);
		expect(emailSet).toHaveBeenLastCalledWith(null, { copy: { 'mailboxIds/1': null, 'mailboxIds/2': true } }, null, 'owner', options);
		await expect(submit(a)).rejects.toMatchObject({ reason: 'busy' });
		await expect(submit(b)).resolves.toEqual({ emailId: 'draft', held: false });
		expect(emailSubmissionSet).toHaveBeenCalledTimes(2);
		expect(emailSet).toHaveBeenCalledTimes(3);
		a.resetOwnedState();
		expect(a.sentCopy.choice).toBeNull();
		expect([a.getSentId(), b.getSentId()]).toEqual([sent.id, sent.id]);
	});

	it('retires the old folder read and advisory label even on a round trip to the same mailbox', async () => {
		const store = await message();
		const old = store.sentCopy;
		old.select(project.id);
		store.sensitivity = 'private';
		const signal = store.mailboxSignal;
		const pending = old.refresh();
		store.switchSenderMailbox('team');
		store.switchSenderMailbox(null);
		expect(signal.aborted).toBe(true);
		expect(await pending).toBe(false);
		expect(await old.refresh()).toBe(false);
		expect(store.sentCopy).not.toBe(old);
		expect(store.sentCopy.choice).toBeNull();
		expect(store.sentCopy.folders).toEqual([]);
		expect(store.sensitivity).toBe('normal');
		expect(mailboxGet).toHaveBeenCalledOnce();
	});

	it('keeps a restriction on retained text across From changes and clears both choices at logout', async () => {
		const store = await message();
		store.bodyText = 'Retained text';
		store.sensitivity = 'restricted';
		store.sentCopy.select(project.id);
		store.switchSenderMailbox('team');
		expect(store.sentCopy.choice).toBeNull();
		expect(store.bodyText).toBe('Retained text');
		expect(store.sensitivityRefusal).not.toBeNull();
		directory([sent, project], 'team');
		store.mailboxes = [drafts, sent, project].map(row => ({ ...row, accountId: 'team' }));
		expect(await store.sentCopy.refresh()).toBe(true);
		store.sentCopy.select(project.id);
		expect(store.sentCopy.custom).toBe(true);
		await expect(submit(store)).rejects.toMatchObject({ code: 'sensitivity' });
		await expect(store.createAndSubmit(null, '', 'custom', 30)).rejects.toMatchObject({ code: 'sensitivity' });
		expect(await store.saveDraft(null)).toBe('skipped');
		expect(emailSet).not.toHaveBeenCalled();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		const old = store.sentCopy;
		endMailLogin();
		expect(store.sensitivity).toBe('normal');
		expect(store.sentCopy.choice).toBeNull();
		expect(await old.refresh()).toBe(false);
		expect(await store.sentCopy.refresh()).toBe(false);
	});

	it('rechecks the editor after a restriction arrives during destination verification', async () => {
		const store = await message();
		store.sentCopy.select(project.id);
		vi.mocked(mailboxGet).mockImplementationOnce(async () => {
			store.sensitivity = 'restricted';
			return [sent, project];
		});
		await expect(submit(store)).rejects.toThrow();
		expect(store.sensitivityRefusal).not.toBeNull();
		expect(emailSet).toHaveBeenCalledOnce();
		expect(emailSubmissionSet).not.toHaveBeenCalled();
		expect(store.sentCopy.sent).toBe(false);
	});

	it('requires ownership and positive write rights even in a mixed personal response', () => {
		expect(writableFolders([
			project,
			{ ...project, id: 'foreign', accountId: 'other' },
			{ ...project, id: 'unconfirmed', accountId: undefined },
			{ ...project, id: 'unknown', myRights: undefined },
			{ ...project, id: 'readonly', myRights: { ...project.myRights, mayAddItems: false } },
			{ ...project, id: 'deleted', deletedAt: '2024-06-15' },
			{ ...project, id: 'revoked', revoked: true },
			{ ...project, id: 'trash', role: 'trash' },
		], 'owner')).toEqual([project]);
	});

	it('keeps full_access-only Sent out of personal filing even when it sorts first', async () => {
		const teamSent = { ...sent, id: 'team-sent', accountId: 'team', myRights: { ...rights, maySubmit: false } };
		vi.mocked(mailboxGet).mockResolvedValue([teamSent, sent, project]);
		const personal = new SentCopy(null);
		expect(await personal.refresh()).toBe(true);
		expect(personal.destination).toBe(sent.id);
		expect(personal.folders).toEqual([sent, project]);
		expect(writableFolders([sent, teamSent], 'team')).toEqual([teamSent]);
	});

	it.each(['send_as', 'send_on_behalf'])('rejects %s alone even with positive folder rights', async grant => {
		vi.mocked(loadSession).mockResolvedValue(session([grant]));
		const copy = new SentCopy('team');
		expect(await copy.refresh()).toBe(false);
		expect(copy.folders).toEqual([]);
		expect(mailboxGet).not.toHaveBeenCalled();
	});

	it('offers only filing roles and visible user tags, excluding unlabelled system tags', () => {
		const inbox = { ...project, id: 'inbox', role: 'inbox' };
		const archive = { ...project, id: 'archive', role: 'archive' };
		const workflow = ['drafts', 'trash', 'spam', 'junk', 'snoozed', 'scheduled', 'templates', 'unknown'];
		expect(writableFolders([
			sent, inbox, archive, project,
			...workflow.map(role => ({ ...project, id: role, role })),
			{ ...project, id: 'other', name: 'Other', myRights: { ...rights, mayRename: false } },
			{ ...project, id: 'quarantine', name: 'Quarantined', myRights: { ...rights, mayRename: false } },
			{ ...project, id: 'hidden', isSubscribed: false },
			{ ...archive, id: 'hidden-archive', isSubscribed: false },
			{ ...archive, id: 'read-only-archive', myRights: { ...archive.myRights, mayAddItems: false } },
		], 'owner')).toEqual([sent, inbox, archive, project]);
	});

	it('restores the chosen folder after a transient lookup failure only if it is writable again', async () => {
		const { sentCopy: copy } = await message();
		copy.select(project.id);
		vi.mocked(mailboxGet).mockRejectedValueOnce(new Error('Offline'));
		expect(await copy.refresh()).toBe(false);
		expect(copy.invalid).toBe(true);
		expect(copy.destination).toBe('');
		directory([sent]);
		expect(await copy.refresh()).toBe(false);
		expect(copy.invalid).toBe(true);
		directory([sent, project]);
		expect(await copy.refresh()).toBe(true);
		expect(copy.invalid).toBe(false);
		expect(copy.destination).toBe(project.id);
	});

	it('cancels folder discovery when the login ends', async () => {
		await message();
		const signal = vi.mocked(loadSession).mock.calls[0][0]?.signal;
		expect(signal?.aborted).toBe(false);
		expect(mailboxGet).toHaveBeenCalledWith(undefined, {
			accountId: 'owner', errorPolicy: 'throw', stillCurrent: expect.any(Function),
		}, signal);
		endMailLogin();
		expect(signal?.aborted).toBe(true);
	});

	it.each([
		[project],
		[sent, project, { ...sent, id: 'other' }],
		[sent],
		[sent, { ...project, myRights: { ...project.myRights, mayAddItems: false } }],
		[sent, { ...project, myRights: { ...project.myRights, mayReadItems: false } }],
	])('rejects missing or ambiguous source and lost target after staging, case %#', async (...rows) => {
		const store = await message();
		store.sentCopy.select(project.id);
		directory(rows);
		await expect(submit(store)).rejects.toBeInstanceOf(SentCopyUnavailable);
		expect(emailSet).toHaveBeenNthCalledWith(1, expect.anything(), null, null, 'owner', options);
		expect(store.sentCopy.invalid).toBe(true);
		expect(store.sentCopy.destination).toBe('');
		await expect(submit(store)).rejects.toBeInstanceOf(SentCopyUnavailable);
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});

	it('blocks an account mismatch and refuses to queue a custom scheduled destination', async () => {
		const store = await message();
		store.sentCopy.select(project.id);
		await expect(store.createAndSubmit(null, 'sender@example.test', 'custom', 30)).rejects.toBeInstanceOf(SentCopyUnavailable);
		store.scheduledAt = '2024-06-15T12:00';
		await expect(store.createAndSubmit(null, 'sender@example.test', 'custom', 30)).rejects.toBeInstanceOf(SentCopyUnavailable);
		expect(emailSet).not.toHaveBeenCalled();
		directory([sent, project], 'wrong');
		await expect(submit(store)).rejects.toBeInstanceOf(SentCopyUnavailable);
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});

	it.each([
		{ kind: 'queued', offline: true, operation: 'submission' },
		{ kind: 'unknown' },
		{ kind: 'online', response: { accountId: 'owner', created: { 'sub-1': { id: 'draft', heldForApproval: true } } } },
		{ kind: 'online', response: { accountId: 'owner', created: { 'sub-1': { id: 'draft' } } } },
		{ kind: 'online', response: { accountId: 'other', created: { 'sub-1': { id: 'copy' } } } },
	] as const)('never files a queued, uncertain, held or mismatched receipt, case %#', async receipt => {
		const store = await message();
		store.sentCopy.select(project.id);
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce(receipt);
		const result = await submit(store).catch((error: unknown) => error);
		if (receipt.kind === 'queued') expect(result).toMatchObject({ queued: true });
		else if (receipt.kind === 'online' && 'heldForApproval' in receipt.response.created['sub-1']) {
			expect(result).toMatchObject({ held: true });
		} else expect(result).toMatchObject({ reason: 'unknown' });
		await store.sentCopy.file(current);
		expect(store.sentCopy.sent).toBe(false);
		expect(emailSet).toHaveBeenCalledOnce();
	});

	it('keeps recovery scoped to the original shared account and login', async () => {
		directory([sent, project], 'team');
		const store = await message('team');
		const copy = store.sentCopy;
		copy.select(project.id);
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online', response: { accountId: 'team', created: { 'email-1': { id: 'draft' } } },
		});
		vi.mocked(emailSubmissionSet).mockResolvedValueOnce({
			kind: 'online', response: { accountId: 'team', created: { 'sub-1': { id: 'team-copy' } } },
		});
		await submit(store);
		store.resetOwnedState();
		vi.mocked(emailSet).mockResolvedValueOnce({ kind: 'unknown' });
		await copy.file(current);
		expect(copy.failed).toBe(true);
		expect(emailSet).toHaveBeenLastCalledWith(null, { 'team-copy': expect.anything() }, null, 'team', options);
		endMailLogin();
		await copy.file(current);
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(emailSubmissionSet).toHaveBeenCalledOnce();
	});

	it('drops the old choice on a mailbox change and rechecks full access before submission', async () => {
		const store = await message();
		store.sentCopy.select(project.id);
		store.sharedAccountId = 'team';
		expect(store.sentCopy.choice).toBeNull();
		directory([sent, project], 'team');
		store.mailboxes = [drafts, sent, project].map(row => ({ ...row, accountId: 'team' }));
		expect(await store.sentCopy.refresh()).toBe(true);
		store.sentCopy.select(project.id);
		vi.mocked(emailSet).mockResolvedValueOnce({
			kind: 'online', response: { accountId: 'team', created: { 'email-1': { id: 'shared-draft' } } },
		});
		vi.mocked(loadSession).mockResolvedValue(session(['send_as']));
		await expect(submit(store)).rejects.toBeInstanceOf(SentCopyUnavailable);
		expect(store.sentCopy.invalid).toBe(true);
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});

	it('repeats a lost patch receipt idempotently and ignores retries after confirmation', async () => {
		const store = await message();
		const copy = store.sentCopy;
		copy.select(project.id);
		await submit(store);
		vi.mocked(emailSubmissionSet).mockClear();
		vi.mocked(emailSet).mockClear()
			.mockResolvedValueOnce({ kind: 'unknown' })
			.mockResolvedValueOnce({ kind: 'online', response: { accountId: 'owner', updated: { copy: null } } });
		await copy.file(current);
		expect(copy.failed).toBe(true);
		await Promise.all([copy.file(current), copy.file(current)]);
		expect(copy.filed).toBe(true);
		await copy.file(current);
		expect(emailSet).toHaveBeenCalledTimes(2);
		expect(vi.mocked(emailSet).mock.calls[1][1]).toEqual(vi.mocked(emailSet).mock.calls[0][1]);
		expect(emailSubmissionSet).not.toHaveBeenCalled();
	});
});

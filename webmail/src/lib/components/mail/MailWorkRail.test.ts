import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, within } from '@testing-library/svelte/svelte5';
import { SvelteDate } from 'svelte/reactivity';
import MailWorkRail from './MailWorkRail.svelte';
import ReadingPane from './ReadingPane.svelte';
import { t } from '$lib/i18n';
import type { Email } from '$lib/types/jmap';
import { endMailLogin } from '$lib/offline/personalSession';
import { user } from '$lib/stores/auth';

const mocks = vi.hoisted(() => ({
	get: vi.fn(), set: vi.fn(), commentGet: vi.fn(), commentSet: vi.fn(),
	prefsGet: vi.fn(), prefSet: vi.fn(), metricsGet: vi.fn(), action: vi.fn(),
	conversations: vi.fn(), spaces: vi.fn(), tree: vi.fn(), collaborators: vi.fn(),
	policyGet: vi.fn(), policySet: vi.fn(),
}));

vi.mock('$lib/mail/mailWork', () => ({
	mailWorkGet: mocks.get,
	mailWorkSet: mocks.set,
	mailCommentGet: mocks.commentGet,
	mailCommentSet: mocks.commentSet,
	mailWorkNotificationPreferencesGet: mocks.prefsGet,
	mailWorkNotificationPreferenceSet: mocks.prefSet,
	mailWorkMetricsGet: mocks.metricsGet,
	mailWorkAction: mocks.action,
	mailWorkCollaboratorsGet: mocks.collaborators,
	mailWorkPolicyGet: mocks.policyGet,
	mailWorkPolicySet: mocks.policySet,
}));

vi.mock('$lib/chat/api', () => ({ listConversations: mocks.conversations }));
vi.mock('$lib/drive/api', () => ({ listSpaces: mocks.spaces, tree: mocks.tree }));
beforeEach(() => {
	vi.clearAllMocks();
	user.set({ email: 'agent@example.test', displayName: 'Agent', isAdmin: false, hasMailbox: true, userId: 7 });
	mocks.get.mockResolvedValue({ accountId: '99', state: '0', list: [] });
	mocks.set.mockResolvedValue({ id: 'thread-1', generation: '1', status: 'owned' });
	mocks.commentGet.mockResolvedValue([]);
	mocks.commentSet.mockResolvedValue(undefined);
	mocks.prefsGet.mockResolvedValue([{ category: 'due', delivery: 'digest', timezone: 'UTC', digestHour: 9, generation: '0' }]);
	mocks.prefSet.mockResolvedValue({ category: 'due', delivery: 'immediate', timezone: 'UTC', digestHour: 9, generation: '1' });
	mocks.metricsGet.mockResolvedValue({ accountId: '99', available: false, minimumActors: 5, minimumConversations: 20 });
	mocks.action.mockResolvedValue({ eventId: 'event-1', outboxId: '1', generation: '4', replayed: false });
	mocks.conversations.mockResolvedValue({ conversations: [{ channelId: 11, name: 'Escalations' }], attachmentsEnabled: true });
	mocks.spaces.mockResolvedValue([{ id: 12, name: 'Support' }]);
	mocks.tree.mockResolvedValue([{ id: 13, name: 'Runbook', capabilities: ['read_metadata'] }]);
	mocks.collaborators.mockResolvedValue([{ id: '8', displayName: 'Ada', email: 'ada@example.test', capability: 'comment' }]);
	mocks.policyGet.mockResolvedValue({ accountId: '99', canManage: false, policy: {
		version: 1, timezone: 'UTC', weekdayMask: 62, workdayStart: '09:00:00', workdayEnd: '17:00:00',
		holidays: [], slaMinutes: 480, source: 'organization_default',
	} });
	mocks.policySet.mockResolvedValue({ accountId: '99', canManage: true, policy: {
		version: 1, timezone: 'Asia/Shanghai', weekdayMask: 62, workdayStart: '09:00:00', workdayEnd: '18:00:00',
		holidays: ['2026-10-01'], slaMinutes: 240, generation: '2', source: 'mailbox',
	}, operationId: 'policy-op', replayed: false });
});

describe('MailWorkRail', () => {
	it('retires private comments and drafts when the same message changes threads', async () => {
		const email: Email = {
			id: 'message-1', threadId: 'thread-1', mailboxIds: { inbox: true }, keywords: { $seen: true },
			from: [{ name: 'Sender', email: 'sender@example.test' }], to: [], subject: 'Update',
			preview: 'Details', bodyText: 'Details', receivedAt: '2026-06-14T10:00:00Z',
		};
		mocks.commentGet.mockResolvedValueOnce([{
			kind: 'comment', id: 'c1', authorUserId: '7', authorDisplay: 'Agent', body: 'Original note', tombstoned: false,
		}]);
		const view = render(ReadingPane, {
			email, accountId: '99', mailboxes: [], currentRole: null, toolbarMaxWidth: 1200,
			mailWorkEnabled: true, mailWorkCanCollaborate: true,
			actions: {
				onArchive: vi.fn(), onSnooze: vi.fn(), onTrash: vi.fn(), onMute: vi.fn(), onStar: vi.fn(),
				onReply: vi.fn(), onForward: vi.fn(), onRemoveTag: vi.fn(), onAddTag: vi.fn(),
				onCreateTag: vi.fn(), onScheduleReply: vi.fn(),
			},
		});
		const openRail = () => fireEvent.click(view.getByRole('button', { name: t('inbox.work.title') }));
		await openRail();
		await fireEvent.input(await view.findByLabelText('Private comment'), { target: { value: 'Private draft' } });
		await view.rerender({ email: { ...email, subject: 'Updated subject' } });
		expect(view.getByLabelText('Private comment')).toHaveValue('Private draft');
		expect(view.getByText('Original note')).toBeVisible();

		await view.rerender({ email: { ...email, threadId: 'thread-2' } });
		expect(view.queryByLabelText('Private comment')).toBeNull();
		expect(view.queryByText('Original note')).toBeNull();
		await openRail();
		expect(await view.findByLabelText('Private comment')).toHaveValue('');
		expect(mocks.commentGet).toHaveBeenLastCalledWith('99', 'thread-2');
		expect(mocks.commentSet).not.toHaveBeenCalled();
	});

	it('stops the read chain before comments and policy after the login changes', async () => {
		const late = Promise.withResolvers<{ list: never[] }>();
		mocks.get.mockReturnValueOnce(late.promise);
		render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: true, analyticsEnabled: true, notificationsEnabled: true, onClose: vi.fn()
		});
		expect(mocks.get).toHaveBeenCalledOnce();
		endMailLogin();
		late.resolve({ list: [] });
		await late.promise;
		expect(mocks.commentGet).not.toHaveBeenCalled();
		expect(mocks.prefsGet).not.toHaveBeenCalled();
		expect(mocks.metricsGet).not.toHaveBeenCalled();
		expect(mocks.policyGet).not.toHaveBeenCalled();
	});

	it('claims an unassigned thread only after an explicit click', async () => {
		const { getByText } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, onClose: vi.fn(),
		});
		await vi.waitFor(() => expect(getByText('Claim conversation')).toBeTruthy());
		expect(mocks.set).not.toHaveBeenCalled();
		await fireEvent.click(getByText('Claim conversation'));
		expect(mocks.set).toHaveBeenCalledWith(expect.objectContaining({
			accountId: '99', threadId: 'thread-1', action: 'claim', expectedGeneration: '0',
		}));
	});

	it('does not treat a failed work read as a confirmed unassigned thread', async () => {
		mocks.get.mockRejectedValueOnce(new Error('Read failed'));
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: true, onClose: vi.fn(),
		});
		expect(await view.findByRole('alert')).toBeInTheDocument();
		expect(view.queryByText('Claim conversation')).toBeNull();
		expect(view.queryByLabelText('Private comment')).toBeNull();
		expect(mocks.commentGet).not.toHaveBeenCalled();
	});

	it.each([
		{ accountId: '98', list: [] },
		{ accountId: '99', list: [{ threadId: 'thread-2', status: 'owned', generation: '3' }] },
		{ accountId: '99', list: [{ threadId: 'thread-1', status: 'owned' }] },
		{ accountId: '99', list: [{ threadId: 'thread-1', status: 'owned', generation: ' ' }] },
		{ accountId: '99', list: [{ threadId: 'thread-1' }, { threadId: 'thread-1' }] },
		{ accountId: '99', list: [null] },
	])('rejects a mismatched or ambiguous work response %o before reading comments', async projection => {
		mocks.get.mockResolvedValueOnce(projection);
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: true, onClose: vi.fn(),
		});
		expect(await view.findByRole('alert')).toBeVisible();
		expect(view.queryByText('Claim conversation')).toBeNull();
		expect(view.queryByLabelText('Private comment')).toBeNull();
		expect(mocks.commentGet).not.toHaveBeenCalled();
		expect(mocks.policyGet).not.toHaveBeenCalled();
	});

	it('does not claim a loaded conversation after logout', async () => {
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, onClose: vi.fn(),
		});
		const claim = await view.findByText('Claim conversation');
		endMailLogin();
		await fireEvent.click(claim);
		expect(mocks.set).not.toHaveBeenCalled();
	});

	it('keeps read-only delegates on a non-mutating surface', async () => {
		mocks.commentGet.mockResolvedValue([{
			kind: 'comment', id: 'c1', authorUserId: '7', authorDisplay: 'Agent', body: 'My note', tombstoned: false,
		}]);
		const { container } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: false,
			commentsEnabled: true, onClose: vi.fn(),
		});
		await vi.waitFor(() => expect(container.textContent).toContain('View only'));
		expect(container.textContent).toContain('My note');
		expect(container.textContent).not.toContain('Edit comment');
		expect(container.textContent).not.toContain('Claim conversation');
		expect(mocks.set).not.toHaveBeenCalled();
	});

	it('submits private comments with the current work generation', async () => {
		mocks.get.mockResolvedValue({ accountId: '99', state: '4', list: [{
			id: 'thread-1', threadId: 'thread-1', status: 'owned', assigneeUserId: '7',
			dueAt: null, generation: '3',
		}] });
		const { getByLabelText, getByText } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: true, onClose: vi.fn(),
		});
		const input = await vi.waitFor(() => getByLabelText('Private comment'));
		await fireEvent.input(input, { target: { value: 'Only delegates see this' } });
		await fireEvent.click(getByText('Add comment'));
		expect(mocks.commentSet).toHaveBeenCalledWith({
			accountId: '99', threadId: 'thread-1', expectedGeneration: '3', body: 'Only delegates see this',
		});
	});

	it('displays an offset deadline locally and preserves an unsaved change through a poll', async () => {
		const dueAt = '2026-07-01T23:15:42-07:00';
		const instant = new SvelteDate(dueAt);
		const digits = (value: number) => String(value).padStart(2, '0');
		const local = `${instant.getFullYear()}-${digits(instant.getMonth() + 1)}-${digits(instant.getDate())}` +
			`T${digits(instant.getHours())}:${digits(instant.getMinutes())}`;
		mocks.get.mockResolvedValue({ accountId: '99', state: '4', list: [{
			id: 'thread-1', threadId: 'thread-1', status: 'owned', assigneeUserId: '7', dueAt, generation: '3',
		}] });
		vi.useFakeTimers();
		try {
			const view = render(MailWorkRail, {
				accountId: '99', threadId: 'thread-1', canCollaborate: true,
				commentsEnabled: false, onClose: vi.fn(),
			});
			await vi.advanceTimersByTimeAsync(0);
			const input = view.container.querySelector<HTMLInputElement>('input[type="datetime-local"]')!;
			expect(input.value).toBe(local);
			const save = view.getByRole('button', { name: 'Save' });
			expect(save).toBeDisabled();
			const edited = '2026-07-03T14:30';
			await fireEvent.input(input, { target: { value: edited } });
			await vi.advanceTimersByTimeAsync(10_000);
			expect(mocks.get).toHaveBeenCalledTimes(2);
			expect(input.value).toBe(edited);
			const poll = Promise.withResolvers<{ accountId: string; state: string; list: never[] }>();
			mocks.get.mockReturnValueOnce(poll.promise).mockResolvedValueOnce({
				accountId: '99', state: '5', list: [{
					id: 'thread-1', threadId: 'thread-1', status: 'owned', assigneeUserId: '7',
					dueAt: new SvelteDate(edited).toISOString(), generation: '4',
				}],
			});
			await vi.advanceTimersByTimeAsync(10_000);
			expect(mocks.get).toHaveBeenCalledTimes(3);
			await fireEvent.click(save);
			expect(mocks.set).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
				action: 'due', expectedGeneration: '3', dueAt: new SvelteDate(edited).toISOString(),
			}));
			await vi.advanceTimersByTimeAsync(0);
			expect(mocks.get).toHaveBeenCalledTimes(4);
			poll.resolve({ accountId: '99', state: '4', list: [] });
			await vi.advanceTimersByTimeAsync(0);
			expect(view.container.querySelector('input[type="datetime-local"]')).toHaveValue(edited);
			expect(view.getByRole('button', { name: 'Save' })).toBeDisabled();
			view.unmount();
		} finally {
			vi.useRealTimers();
		}
	});

	it('lets a slow poll publish before starting the next interval read', async () => {
		vi.useFakeTimers();
		try {
			const view = render(MailWorkRail, {
				accountId: '99', threadId: 'thread-1', canCollaborate: true,
				commentsEnabled: false, onClose: vi.fn(),
			});
			await vi.advanceTimersByTimeAsync(0);
			expect(view.getByText('Claim conversation')).toBeVisible();
			const poll = Promise.withResolvers<unknown>();
			mocks.get.mockReturnValueOnce(poll.promise);
			await vi.advanceTimersByTimeAsync(20_000);
			expect(mocks.get).toHaveBeenCalledTimes(2);
			poll.resolve({ accountId: '99', state: '4', list: [{
				id: 'thread-1', threadId: 'thread-1', status: 'owned', assigneeUserId: '7', dueAt: null, generation: '3',
			}] });
			await vi.advanceTimersByTimeAsync(0);
			expect(view.getByRole('button', { name: 'Save' })).toBeDisabled();
			await vi.advanceTimersByTimeAsync(10_000);
			expect(mocks.get).toHaveBeenCalledTimes(3);
			expect(view.getByText('Claim conversation')).toBeVisible();
			view.unmount();
		} finally {
			vi.useRealTimers();
		}
	});

	it('polls the delegated mailbox while visible and stops after unmount', async () => {
		vi.useFakeTimers();
		const { unmount } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, onClose: vi.fn(),
		});
		await vi.advanceTimersByTimeAsync(0);
		expect(mocks.get).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(10_000);
		expect(mocks.get).toHaveBeenCalledTimes(2);
		unmount();
		await vi.advanceTimersByTimeAsync(10_000);
		expect(mocks.get).toHaveBeenCalledTimes(2);
		vi.useRealTimers();
	});

	it('shows calm notification defaults and cohort-safe analytics without individual scores', async () => {
		const { getByLabelText, getByText, container } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, notificationsEnabled: true, analyticsEnabled: true, onClose: vi.fn(),
		});
		const due = await vi.waitFor(() => getByLabelText('Due soon'));
		expect((due as HTMLSelectElement).value).toBe('digest');
		expect(getByText(/at least 5 eligible people and 20 external conversations/)).toBeTruthy();
		expect(container.textContent).not.toContain('actorUserId');
		await fireEvent.change(due, { target: { value: 'immediate' } });
		expect(mocks.prefSet).toHaveBeenCalledWith(expect.objectContaining({
			accountId: '99', category: 'due', delivery: 'immediate', expectedGeneration: '0',
		}));
	});

	it('keeps the confirmed delivery option after rejection and allows retrying the same choice', async () => {
		mocks.prefSet.mockRejectedValueOnce(new Error('Conflict'));
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, notificationsEnabled: true, onClose: vi.fn(),
		});
		const due = await view.findByLabelText('Due soon');
		await fireEvent.change(due, { target: { value: 'immediate' } });
		expect(await view.findByRole('alert')).toBeInTheDocument();
		expect(due).toHaveValue('digest');
		expect(due).toBeEnabled();

		mocks.prefsGet.mockResolvedValueOnce([
			{ category: 'due', delivery: 'immediate', timezone: 'UTC', digestHour: 9, generation: '1' },
		]);
		await fireEvent.change(due, { target: { value: 'immediate' } });
		await vi.waitFor(() => expect(due).toHaveValue('immediate'));
		expect(mocks.prefSet).toHaveBeenCalledTimes(2);
		expect(view.queryByRole('alert')).toBeNull();
	});

	it('queues only a selected, authorized internal target and never accepts a raw typed id', async () => {
		mocks.get.mockResolvedValue({ accountId: '99', state: '4', list: [{
			id: 'thread-1', threadId: 'thread-1', status: 'owned', assigneeUserId: '7',
			dueAt: null, generation: '3',
		}] });
		const { getByLabelText, getByText } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, integrationsEnabled: true, onClose: vi.fn(),
		});
		const chat = await vi.waitFor(() => getByLabelText('Chat conversation'));
		expect(getByText('Post link to Chat').closest('button')?.hasAttribute('disabled')).toBe(true);
		await fireEvent.change(chat, { target: { value: '11' } });
		await fireEvent.click(getByText('Post link to Chat'));
		expect(mocks.action).toHaveBeenCalledWith({
			accountId: '99', threadId: 'thread-1', expectedGeneration: '3', actionKind: 'chat', targetId: '11',
		});
	});

	it('selects eligible mention recipients instead of accepting raw identity ids', async () => {
		mocks.get.mockResolvedValue({ accountId: '99', state: '4', list: [{
			id: 'thread-1', threadId: 'thread-1', status: 'owned', assigneeUserId: '7', dueAt: null, generation: '3',
		}] });
		const { getByLabelText, getByText } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: true, onClose: vi.fn(),
		});
		const search = await vi.waitFor(() => getByLabelText('Mention people'));
		await fireEvent.input(search, { target: { value: 'Ada' } });
		await fireEvent.click(await vi.waitFor(() => getByText('Ada')));
		expect(mocks.collaborators).toHaveBeenCalledWith('99', 'Ada', 8);
		await fireEvent.input(getByLabelText('Private comment'), { target: { value: 'Please review' } });
		await fireEvent.click(getByText('Add comment'));
		expect(mocks.commentSet).toHaveBeenCalledWith(expect.objectContaining({
			accountId: '99', threadId: 'thread-1', body: 'Please review', mentionUserIds: ['8'],
		}));
	});

	it('drops recipients selected in a cancelled edit before posting a new comment', async () => {
		mocks.commentGet.mockResolvedValue([{
			kind: 'comment', id: 'c1', authorUserId: '7', authorDisplay: 'Agent', body: 'Old note', tombstoned: false,
		}]);
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: true, onClose: vi.fn(),
		});
		await fireEvent.click(await view.findByText('Edit comment'));
		await fireEvent.input(view.getByLabelText('Mention people'), { target: { value: 'Ada' } });
		const member = await view.findByText('Ada');
		await fireEvent.click(member);
		expect(member.closest('button')).toHaveAttribute('aria-pressed', 'true');
		await fireEvent.click(view.getByText('Cancel'));
		expect(view.getByLabelText('Mention people')).toHaveValue('');
		await fireEvent.input(view.getByLabelText('Private comment'), { target: { value: 'Different note' } });
		await fireEvent.click(view.getByText('Add comment'));
		expect(mocks.commentSet).toHaveBeenCalledExactlyOnceWith({
			accountId: '99', threadId: 'thread-1', expectedGeneration: '0', body: 'Different note',
		});
	});

	it('blocks a replacement across a generation change until comments refresh successfully', async () => {
		const work = { id: 'thread-1', threadId: 'thread-1', status: 'owned', assigneeUserId: '7', dueAt: null };
		const comment = {
			kind: 'comment', id: 'c1', authorUserId: '7', authorDisplay: 'Agent', body: 'Old note', tombstoned: false,
		};
		const refresh = Promise.withResolvers<unknown>();
		mocks.get.mockResolvedValueOnce({ accountId: '99', state: '3', list: [{ ...work, generation: '2' }] })
			.mockResolvedValue({ accountId: '99', state: '4', list: [{ ...work, generation: '3' }] });
		mocks.commentGet.mockResolvedValue([comment]);
		vi.useFakeTimers();
		try {
			const view = render(MailWorkRail, {
				accountId: '99', threadId: 'thread-1', canCollaborate: true,
				commentsEnabled: true, onClose: vi.fn(),
			});
			await vi.advanceTimersByTimeAsync(0);
			await fireEvent.click(view.getByText('Edit comment'));
			const editor = view.getByLabelText('Edit comment');
			await fireEvent.input(editor, { target: { value: 'Pending correction' } });
			const save = within(editor.closest('section')!).getByRole('button', { name: 'Save' });
			expect(save).toBeEnabled();

			mocks.commentGet.mockReturnValueOnce(refresh.promise);
			await vi.advanceTimersByTimeAsync(10_000);
			expect(mocks.commentGet).toHaveBeenCalledTimes(2);
			expect(view.queryByText('Old note')).toBeNull();
			expect(save).toBeDisabled();
			refresh.reject(new Error('Read failed'));
			await vi.advanceTimersByTimeAsync(0);
			expect(view.getByRole('alert')).toBeVisible();
			expect(editor).toHaveValue('Pending correction');
			expect(save).toBeDisabled();
			await fireEvent.click(save);
			expect(mocks.commentSet).not.toHaveBeenCalled();

			await vi.advanceTimersByTimeAsync(10_000);
			expect(view.queryByRole('alert')).toBeNull();
			expect(save).toBeEnabled();
			await fireEvent.click(save);
			expect(mocks.commentSet).toHaveBeenCalledExactlyOnceWith({
				accountId: '99', threadId: 'thread-1', expectedGeneration: '3',
				replacesCommentId: 'c1', body: 'Pending correction',
			});
			view.unmount();
		} finally {
			vi.useRealTimers();
		}
	});

	it('keeps the draft but blocks replacement when a poll tombstones the edited comment', async () => {
		const comment = {
			kind: 'comment', id: 'c1', authorUserId: '7', authorDisplay: 'Agent', body: 'Old note', tombstoned: false,
		};
		mocks.commentGet.mockResolvedValueOnce([comment]).mockResolvedValueOnce([{ ...comment, tombstoned: true }]);
		vi.useFakeTimers();
		try {
			const view = render(MailWorkRail, {
				accountId: '99', threadId: 'thread-1', canCollaborate: true,
				commentsEnabled: true, onClose: vi.fn(),
			});
			await vi.advanceTimersByTimeAsync(0);
			await fireEvent.click(view.getByText('Edit comment'));
			const editor = view.getByLabelText('Edit comment');
			await fireEvent.input(editor, { target: { value: 'Pending correction' } });
			const save = view.getByRole('button', { name: 'Save' });
			expect(save).toBeEnabled();
			await vi.advanceTimersByTimeAsync(10_000);
			expect(view.queryByText('Old note')).toBeNull();
			expect(editor).toHaveValue('Pending correction');
			expect(view.getByRole('alert')).toBeVisible();
			expect(save).toBeDisabled();
			await fireEvent.click(save);
			expect(mocks.commentSet).not.toHaveBeenCalled();
			await fireEvent.click(view.getByText('Cancel'));
			expect(view.queryByRole('alert')).toBeNull();
			expect(view.getByLabelText('Private comment')).toHaveValue('');
			view.unmount();
		} finally {
			vi.useRealTimers();
		}
	});

	it('revises an own comment by appending a replacement and retaining mentions', async () => {
		mocks.get.mockResolvedValue({ accountId: '99', state: '4', list: [{
			id: 'thread-1', threadId: 'thread-1', status: 'owned', assigneeUserId: '7', dueAt: null, generation: '3',
		}] });
		mocks.commentGet.mockResolvedValue([{
			kind: 'comment', id: 'comment-1', authorUserId: '7', authorDisplay: 'Agent', body: 'Old note',
			mentions: [{ userId: '8', capability: 'comment' }], tombstoned: false,
		}]);
		const { container, getByLabelText, getByText } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: true, onClose: vi.fn(),
		});
		await fireEvent.click(await vi.waitFor(() => getByText('Edit comment')));
		const editor = getByLabelText('Edit comment');
		expect((editor as HTMLTextAreaElement).value).toBe('Old note');
		await fireEvent.input(editor, { target: { value: 'Corrected note' } });
		await fireEvent.click(container.querySelector('.comment-actions button') as HTMLButtonElement);
		expect(mocks.commentSet).toHaveBeenCalledWith(expect.objectContaining({
			body: 'Corrected note', replacesCommentId: 'comment-1', mentionUserIds: ['8'],
		}));
	});

	it('renders only bounded aggregate daily metrics, never actor identities', async () => {
		mocks.metricsGet.mockResolvedValue({ accountId: '99', available: true, list: [{
			metric_day: '2026-08-10', policy_version: 1, conversation_count: 12,
			first_response_count: 2, first_response_seconds: 600, completed_count: 4,
			breached_count: 1, actor_cohort_count: 5, rebuilt_at: '2026-08-10T00:00:00Z',
		}] });
		const { container } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, analyticsEnabled: true, onClose: vi.fn(),
		});
		await vi.waitFor(() => expect(container.textContent).toContain('2026-08-10'));
		expect(container.textContent).toContain('5m');
		expect(container.textContent).toContain('4 / 1');
		expect(container.textContent).not.toContain('actorUserId');
	});

	it.each(['metrics', 'policy'])('withholds %s returned for another mailbox', async mismatch => {
		if (mismatch === 'metrics') {
			mocks.metricsGet.mockResolvedValueOnce({
				accountId: '98', available: true, list: [{ metric_day: '2026-08-10' }],
			});
		} else {
			mocks.policyGet.mockResolvedValueOnce({ accountId: '98', canManage: true, policy: {
				version: 1, timezone: 'UTC', weekdayMask: 62, workdayStart: '09:00:00', workdayEnd: '17:00:00',
				holidays: [], slaMinutes: 480, generation: '1', source: 'mailbox',
			} });
		}
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, analyticsEnabled: true, onClose: vi.fn(),
		});
		expect(await view.findByRole('alert')).toBeVisible();
		expect(view.queryByLabelText('IANA time zone')).toBeNull();
		expect(mocks.policyGet).toHaveBeenCalledTimes(mismatch === 'metrics' ? 0 : 1);
		expect(view.queryByText('2026-08-10')).toBeNull();
	});

	it('requires explicit approval before showing metrics or policy management controls', async () => {
		mocks.metricsGet.mockResolvedValueOnce({
			accountId: '99', available: 'false', list: [{ metric_day: '2026-08-10' }],
		});
		mocks.policyGet.mockResolvedValueOnce({ accountId: '99', canManage: 'false', policy: {
			version: 1, timezone: 'UTC', weekdayMask: 62, workdayStart: '09:00:00', workdayEnd: '17:00:00',
			holidays: [], slaMinutes: 480, generation: '1', source: 'mailbox',
		} });
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, analyticsEnabled: true, onClose: vi.fn(),
		});
		expect(await view.findByText(/at least 5 eligible people and 20 external conversations/)).toBeVisible();
		expect(view.queryByText('2026-08-10')).toBeNull();
		expect(view.queryByLabelText('IANA time zone')).toBeNull();
		expect(view.queryByRole('button', { name: 'Save' })).toBeNull();
	});

	it.each([
		{ holidays: null }, { holidays: [null] }, { timezone: null }, { workdayEnd: null }, { weekdayMask: 128 },
	])('withholds the calendar editor for a malformed policy %o', async invalid => {
		mocks.policyGet.mockResolvedValueOnce({ accountId: '99', canManage: true, policy: {
			version: 1, timezone: 'UTC', weekdayMask: 62, workdayStart: '09:00:00', workdayEnd: '17:00:00',
			holidays: [], slaMinutes: 480, generation: '1', source: 'mailbox', ...invalid,
		} });
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, onClose: vi.fn(),
		});
		expect(await view.findByRole('alert')).toBeVisible();
		expect(view.queryByLabelText('IANA time zone')).toBeNull();
		expect(view.queryByRole('button', { name: 'Save' })).toBeNull();
		expect(mocks.policySet).not.toHaveBeenCalled();
	});

	it('withdraws the previous manager controls when the policy refresh fails after a claim', async () => {
		mocks.policyGet.mockResolvedValueOnce({ accountId: '99', canManage: true, policy: {
			version: 1, timezone: 'UTC', weekdayMask: 62, workdayStart: '09:00:00', workdayEnd: '17:00:00',
			holidays: [], slaMinutes: 480, generation: '1', source: 'mailbox',
		} }).mockRejectedValueOnce(new Error('Unavailable'));
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, onClose: vi.fn(),
		});
		expect(await view.findByLabelText('IANA time zone')).toBeVisible();
		await fireEvent.click(view.getByText('Claim conversation'));
		expect(await view.findByRole('alert')).toBeVisible();
		expect(mocks.policyGet).toHaveBeenCalledTimes(2);
		expect(view.queryByLabelText('IANA time zone')).toBeNull();
		expect(view.queryByRole('button', { name: 'Save' })).toBeNull();
	});

	it('blocks an empty workweek and saves only the newly selected workday', async () => {
		mocks.policyGet.mockResolvedValueOnce({ accountId: '99', canManage: true, policy: {
			version: 1, timezone: 'UTC', weekdayMask: 2, workdayStart: '09:00:00', workdayEnd: '17:00:00',
			holidays: [], slaMinutes: 480, generation: '1', source: 'mailbox',
		} });
		const view = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, onClose: vi.fn(),
		});
		const days = await view.findAllByRole('checkbox');
		const save = view.getByRole('button', { name: 'Save' });
		expect(days[1]).toBeChecked();
		await fireEvent.click(days[1]);
		expect(days[1]).not.toBeChecked();
		expect(save).toBeDisabled();
		await fireEvent.click(days[2]);
		expect(save).toBeEnabled();
		await fireEvent.click(save);
		expect(mocks.policySet).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ weekdayMask: 4 }));
	});

	it('lets only a policy manager save a generation-bound business calendar', async () => {
		mocks.policyGet.mockResolvedValue({ accountId: '99', canManage: true, policy: {
			version: 1, timezone: 'UTC', weekdayMask: 62, workdayStart: '09:00:00', workdayEnd: '17:00:00',
			holidays: [], slaMinutes: 480, generation: '1', source: 'mailbox',
		} });
		const { getByLabelText, getByText } = render(MailWorkRail, {
			accountId: '99', threadId: 'thread-1', canCollaborate: true,
			commentsEnabled: false, onClose: vi.fn(),
		});
		const timezone = await vi.waitFor(() => getByLabelText('IANA time zone'));
		const minutes = getByLabelText('First response target (business minutes)');
		for (const value of ['', '0', '1.5', '525601']) {
			await fireEvent.input(minutes, { target: { value } });
			expect(getByText('Save').closest('button')).toBeDisabled();
		}
		expect(mocks.policySet).not.toHaveBeenCalled();
		await fireEvent.input(timezone, { target: { value: 'Asia/Shanghai' } });
		await fireEvent.input(getByLabelText('Workday ends'), { target: { value: '18:00' } });
		await fireEvent.input(getByLabelText('First response target (business minutes)'), { target: { value: '240' } });
		await fireEvent.input(getByLabelText('Holidays (YYYY-MM-DD, comma separated)'), { target: { value: '2026-10-01' } });
		await fireEvent.click(getByText('Save'));
		expect(mocks.policySet).toHaveBeenCalledWith(expect.objectContaining({
			accountId: '99', expectedGeneration: '1', timezone: 'Asia/Shanghai',
			weekdayMask: 62, workdayEnd: '18:00', holidays: ['2026-10-01'], slaMinutes: 240,
		}));
	});
});

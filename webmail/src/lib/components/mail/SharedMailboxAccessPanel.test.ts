import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import SharedMailboxAccessPanel, {
	type MailboxAccessChange, type SharedMailboxAccess
} from './SharedMailboxAccessPanel.svelte';

const mailbox: SharedMailboxAccess = {
	id: 'team',
	address: 'team@example.test',
	shared: false,
	grants: [
		{ userId: 7, email: 'alex@example.test', permission: 'FullAccess' },
		{ userId: 7, email: 'alex@example.test', permission: 'SendAs' },
		{ userId: 8, email: 'sam@example.test', permission: 'SendOnBehalf' }
	]
};

function mountPanel(snapshot = mailbox) {
	const onChange = vi.fn<(change: MailboxAccessChange) => Promise<void>>().mockResolvedValue(undefined);
	const props = { mailbox: snapshot, readOnly: false, onChange };
	const view = render(SharedMailboxAccessPanel, props);
	return { ...view, props, onChange };
}

const removeSendAs = () => screen.getByRole('button', {
	name: 'Remove access — alex@example.test — Send as — mailbox team@example.test'
});
const save = () => screen.getByRole('button', { name: 'Save' });
const grant = () => screen.getByRole('button', { name: 'Grant access' });

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('SharedMailboxAccessPanel', () => {
	it('changes only the tag and continues to show independently granted permissions', async () => {
		const { props, onChange, rerender } = mountPanel();
		const toggle = screen.getByRole('switch', { name: 'Mark as shared' });
		expect(toggle).not.toBeChecked();
		expect(toggle).toHaveAccessibleDescription(/does not change who has access/);
		const table = screen.getByRole('table', { name: 'Delegate access' });
		expect(within(table).getAllByRole('columnheader')).toHaveLength(3);
		expect(within(table).getAllByRole('rowheader')).toHaveLength(3);
		for (const label of ['Full access', 'Send as', 'Send on behalf']) {
			expect(within(table).getByRole('cell', { name: label })).toBeVisible();
		}
		await fireEvent.click(toggle);
		expect(onChange).toHaveBeenCalledExactlyOnceWith({ mailboxId: 'team', type: 'shared', shared: true });
		await rerender({ ...props, mailbox: { ...mailbox, shared: true } });
		expect(toggle).toBeChecked();
		await fireEvent.click(toggle);
		expect(onChange).toHaveBeenLastCalledWith({ mailboxId: 'team', type: 'shared', shared: false });
		expect(removeSendAs()).toBeEnabled();
	});

	it.each(['FullAccess', 'SendAs', 'SendOnBehalf'] as const)('requires an explicit %s grant', async permission => {
		const { onChange } = mountPanel({ ...mailbox, grants: [] });
		expect(screen.getByText('No delegate permissions have been granted.')).toBeVisible();
		const input = screen.getByLabelText('Person (email)');
		await fireEvent.input(input, { target: { value: 'lee@example.test' } });
		expect(grant()).toBeDisabled();
		await fireEvent.change(screen.getByRole('combobox', { name: 'Access level' }), {
			target: { value: permission }
		});
		await fireEvent.click(grant());
		expect(onChange).toHaveBeenCalledExactlyOnceWith({
			type: 'grant', mailboxId: 'team', email: 'lee@example.test', permission
		});
		expect(input).toHaveValue('');
		expect(grant()).toBeDisabled();
	});

	it('blocks invalid emails and duplicate grants but allows another permission', async () => {
		const { onChange } = mountPanel();
		const input = screen.getByRole('textbox');
		const permission = screen.getByRole('combobox');
		const noticeId = input.getAttribute('aria-describedby');
		expect(noticeId).toBeTruthy();
		const notice = document.getElementById(noticeId ?? '');
		expect(notice).toHaveAttribute('role', 'status');
		expect(notice).toBeEmptyDOMElement();
		await fireEvent.change(permission, { target: { value: 'SendAs' } });
		await fireEvent.input(input, { target: { value: 'alex' } });
		await fireEvent.click(grant());
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.input(input, { target: { value: 'Alex@example.test' } });
		expect(grant()).toBeDisabled();
		const message = 'This person already has this permission.';
		expect(notice).toBeVisible();
		expect(notice).toHaveTextContent(message);
		for (const control of [input, permission, grant()]) {
			expect(control).toHaveAccessibleDescription(message);
		}
		await fireEvent.change(permission, { target: { value: 'SendOnBehalf' } });
		expect(notice).toBeInTheDocument();
		expect(notice).toBeEmptyDOMElement();
		expect(input).not.toHaveAccessibleDescription();
		expect(grant()).toBeEnabled();
	});

	it('refuses a grant when an existing address becomes invalid before permission selection', async () => {
		const grants = mailbox.grants.map(grant => ({ ...grant }));
		const { onChange } = mountPanel({ ...mailbox, grants });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'lee@example.test' } });
		Object.assign(grants[1], { email: null });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'SendAs' } });
		await fireEvent.click(grant());
		expect(onChange).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('Could not save');
	});

	it('refuses a duplicate permission added in place before submission', async () => {
		const grants = mailbox.grants.slice();
		const { onChange } = mountPanel({ ...mailbox, grants });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'lee@example.test' } });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'SendAs' } });
		expect(grant()).toBeEnabled();
		grants.push({ userId: 9, email: 'Lee@example.test', permission: 'SendAs' });
		await fireEvent.click(grant());
		expect(onChange).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('Could not save');
	});

	it('withholds ambiguous revoke targets for the same address and permission', () => {
		const grants = [...mailbox.grants, { ...mailbox.grants[1], userId: 9 }];
		mountPanel({ ...mailbox, grants });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('names the affected grant, restores focus on Escape and revokes only on confirmation', async () => {
		const { onChange } = mountPanel();
		const trigger = removeSendAs();
		expect(trigger).toHaveAttribute('aria-haspopup', 'dialog');
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: 'Remove this permission?' });
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveTextContent(/alex@example.test .* Send as .* team@example.test/);
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.click(trigger);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove access' }));
		expect(onChange).toHaveBeenCalledExactlyOnceWith({
			mailboxId: 'team', type: 'revoke', userId: 7, permission: 'SendAs'
		});
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('heading', { name: 'Delegate access' })).toHaveFocus();
	});

	it('refuses a revoke when the delegate changed in place after confirmation opened', async () => {
		const grants = mailbox.grants.map(grant => ({ ...grant }));
		const { onChange } = mountPanel({ ...mailbox, grants });
		await fireEvent.click(removeSendAs());
		const confirm = within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove access' });
		grants[1].userId = 9;
		await fireEvent.click(confirm);
		expect(onChange).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('Could not save');
	});

	it('drops confirmation when the grant disappears or editing rights change', async () => {
		const { props, rerender, onChange } = mountPanel();
		await fireEvent.click(removeSendAs());
		await rerender({ ...props, mailbox: { ...mailbox, grants: [] } });
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender(props);
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(removeSendAs());
		await rerender({ ...props, readOnly: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('defaults to one item per mailbox and saves only a changed destination', async () => {
		const { props, rerender, onChange } = mountPanel();
		const group = screen.getByRole('group', { name: 'Sent items for delegated mail' });
		expect(group).toHaveAccessibleDescription(/message and attachments are stored once/);
		expect(within(group).getByRole('radio', { name: 'Both mailboxes (default)' })).toBeChecked();
		expect(save()).toBeDisabled();
		for (const [mode, label] of [
			['shared_only', 'Shared mailbox only'],
			['sender_only', 'Sender’s mailbox only'],
			['both', 'Both mailboxes (default)']
		] as const) {
			const option = within(group).getByRole('radio', { name: label });
			await fireEvent.click(option);
			expect(onChange).not.toHaveBeenCalled();
			await fireEvent.click(save());
			expect(onChange).toHaveBeenCalledExactlyOnceWith({ type: 'sentCopy', mailboxId: 'team', mode });
			await rerender({ ...props, mailbox: { ...mailbox, sentCopyMode: mode } });
			expect(option).toBeChecked();
			expect(save()).toBeDisabled();
			onChange.mockClear();
		}
	});

	it('treats delegate_only and sender_only as one confirmed destination', async () => {
		const { props, rerender, onChange } = mountPanel({ ...mailbox, sentCopyMode: 'delegate_only' });
		expect(screen.getAllByRole('radio')).toHaveLength(3);
		const sender = screen.getByRole('radio', { name: 'Sender’s mailbox only' });
		expect(sender).toBeChecked();
		expect(save()).toBeDisabled();
		await fireEvent.click(screen.getByRole('radio', { name: 'Shared mailbox only' }));
		expect(save()).toBeEnabled();
		await fireEvent.click(sender);
		expect(save()).toBeDisabled();
		await rerender({ ...props, mailbox: { ...mailbox, sentCopyMode: 'sender_only' } });
		expect(sender).toBeChecked();
		expect(save()).toBeDisabled();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('hides stale data during loading and failures, and only offers a supplied retry', async () => {
		const onRetry = vi.fn();
		const { rerender, props, onChange } = mountPanel();
		await rerender({ ...props, loading: true, onRetry });
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		expect(screen.queryByText(/example.test/)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ ...props, error: true, loading: false, onRetry });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('switch')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(onRetry).toHaveBeenCalledOnce();
		await rerender({ ...props, mailbox: null, error: false, onRetry: undefined });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('radio')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('defaults to read-only and requires a change handler to enable edits', async () => {
		const { rerender } = render(SharedMailboxAccessPanel, { mailbox, onChange: vi.fn() });
		expect(screen.getByText(/cannot change them/)).toBeVisible();
		expect(screen.getByRole('switch')).toBeDisabled();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ mailbox, readOnly: false, onChange: undefined });
		expect(screen.getByRole('table')).toBeVisible();
		for (const radio of screen.getAllByRole('radio')) expect(radio).toBeDisabled();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('withholds all sharing controls when a grant row is missing', () => {
		const grants = mailbox.grants.slice();
		grants.length++;
		mountPanel({ ...mailbox, grants });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each(['tag', 'sent copy'])('withdraws the %s write when a grant becomes invalid in place', async action => {
		const grants = mailbox.grants.map(grant => ({ ...grant }));
		const { onChange } = mountPanel({ ...mailbox, grants });
		if (action === 'sent copy') {
			await fireEvent.click(screen.getByRole('radio', { name: 'Shared mailbox only' }));
		}
		grants[1].userId = 0;
		await fireEvent.click(action === 'tag' ? screen.getByRole('switch') : save());
		expect(onChange).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('rejects incomplete mailbox identities and ambiguous grant rows', async () => {
		const { rerender, props, onChange } = mountPanel({ ...mailbox, id: ' ' });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		await rerender({ ...props, mailbox: { ...mailbox, grants: [...mailbox.grants, ...mailbox.grants] } });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('keeps the radio groups and label targets separate for two panels', async () => {
		const first = mountPanel();
		const second = mountPanel({ ...mailbox, id: 'other', address: 'other@example.test' });
		const team = within(first.container);
		const other = within(second.container);
		await fireEvent.click(team.getByRole('radio', { name: 'Shared mailbox only' }));
		expect(other.getByRole('radio', { name: 'Both mailboxes (default)' })).toBeChecked();
		expect(other.getByRole('button', { name: 'Save' })).toBeDisabled();
		expect(team.getByRole('switch').id).not.toBe(other.getByRole('switch').id);
	});

	it('blocks overlapping writes and restores confirmed values on rejection without leaking error details', async () => {
		const { onChange } = mountPanel();
		const pending = Promise.withResolvers<void>();
		onChange.mockReturnValueOnce(pending.promise);
		const toggle = screen.getByRole('switch');
		await fireEvent.click(toggle);
		expect(toggle).toBeDisabled();
		expect(removeSendAs()).toBeDisabled();
		expect(screen.getByText(/Saving/)).toHaveAttribute('role', 'status');
		await fireEvent.click(toggle);
		expect(onChange).toHaveBeenCalledOnce();
		pending.reject(new Error('private detail'));
		await expect(pending.promise).rejects.toThrow('private detail');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Could not save');
		expect(screen.queryByText(/private detail/)).toBeNull();
		expect(toggle).not.toBeChecked();
		expect(toggle).toBeEnabled();
		onChange.mockRejectedValueOnce(new Error());
		await fireEvent.click(screen.getByRole('radio', { name: 'Shared mailbox only' }));
		await fireEvent.click(save());
		expect(screen.getByRole('radio', { name: 'Both mailboxes (default)' })).toBeChecked();
	});

	it('isolates drafts and late results across mailboxes', async () => {
		const { props, rerender, onChange } = mountPanel();
		const pending = Promise.withResolvers<void>();
		onChange.mockReturnValueOnce(pending.promise);
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'lee@example.test' } });
		await fireEvent.click(screen.getByRole('switch'));
		await rerender({ ...props, mailbox: { ...mailbox, id: 'other', address: 'other@example.test' } });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByRole('switch')).toBeEnabled();
		expect(screen.getByRole('switch')).not.toBeChecked();
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.queryByText('Sharing settings saved.')).toBeNull();
	});

	it('updates labels, permissions and confirmation in place for Chinese and German', async () => {
		mountPanel();
		await fireEvent.click(removeSendAs());
		for (const [language, title, tag, full, both, confirmation] of [
			['zh', '邮箱共享', '标记为共享邮箱', '完全访问', '两个邮箱（默认）', '移除此权限？'],
			['de', 'Postfachfreigabe', 'Als freigegeben markieren', 'Vollzugriff', 'Beide Postfächer (Standard)', 'Berechtigung entziehen?']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(title);
			expect(screen.getByRole('switch', { name: tag })).toBeVisible();
			expect(screen.getByRole('cell', { name: full })).toBeVisible();
			expect(screen.getByRole('radio', { name: both })).toBeChecked();
			expect(screen.getByRole('dialog', { name: confirmation })).toBeVisible();
		}
	});
});

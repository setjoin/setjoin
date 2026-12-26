import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { registerShortcut } from '$lib/hooks/useKeyboard.svelte';
import { QuickCommands, type QuickCommand } from '$lib/stores/quickCommands.svelte';
import AccountSwitchGuardBanner from './AccountSwitchGuardBanner.svelte';
import QuickCommandsBar from './QuickCommandsBar.svelte';

const personal = { id: '42', email: 'primary@example.test', scope: 'personal' } as const;
const shared = { id: '77', email: 'support@example.test', scope: 'shared' } as const;
const switchLabel = 'Switch mailbox';
const discardLabel = 'Discard and switch';
const editLabel = 'Customize quick commands';
const moreLabel = 'More actions';
const button = (name: string) => screen.getByRole('button', { name });
const menuItem = (name: string) => screen.getByRole('menuitem', { name });
const toolbar = () => screen.getByRole('toolbar', { name: 'Quick commands' });
const key = 'sj-quick-commands:v1:5:42';
const allowed: QuickCommand[] = ['compose', 'calendar', 'contacts', 'tasks'];
const load = () => new QuickCommands(key, () => allowed);

function guard(hasUnsavedDraft = true) {
	const onSwitch = vi.fn();
	const view = render(AccountSwitchGuardBanner, {
		activeAccount: personal, targetAccountId: shared.id, hasUnsavedDraft, isolation: null, onSwitch
	});
	return { ...view, onSwitch };
}

function commands(preferences = load()) {
	const onRun = vi.fn();
	const view = render(QuickCommandsBar, { preferences, readOnly: false, onRun });
	return { ...view, onRun };
}

afterEach(() => {
	vi.restoreAllMocks();
	localStorage.removeItem(key);
});

describe('mailbox switch guard', () => {
	it('identifies the current mailbox only and requests a clean switch without discard', async () => {
		const { container, onSwitch } = guard(false);
		expect(screen.getByText(personal.email)).toBeVisible();
		expect(screen.getByText('Personal')).toBeVisible();
		expect(container.innerHTML).not.toContain(shared.email);
		expect(screen.getByRole('group')).toHaveAccessibleName('Personal · ID 42 · primary@example.test');
		await fireEvent.click(button(switchLabel));
		expect(onSwitch).toHaveBeenCalledExactlyOnceWith({
			fromAccountId: personal.id, targetAccountId: shared.id, discard: false
		});
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
	});

	it('keeps the draft on Cancel or Escape and requires explicit discard to proceed', async () => {
		const { onSwitch } = guard();
		const trigger = button(switchLabel);
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: 'Unsaved changes' });
		expect(within(dialog).getByRole('alert')).toHaveTextContent(/discard.*drafts/i);
		await fireEvent.click(button('Cancel'));
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onSwitch).not.toHaveBeenCalled();
		await fireEvent.click(trigger);
		await fireEvent.click(button(discardLabel));
		expect(onSwitch).toHaveBeenCalledExactlyOnceWith({
			fromAccountId: personal.id, targetAccountId: shared.id, discard: true
		});
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('invalidates an open confirmation on retarget, disable and account change', async () => {
		const { rerender, onSwitch, container } = guard();
		await fireEvent.click(button(switchLabel));
		await rerender({ targetAccountId: 'other-mailbox' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(container.innerHTML).not.toContain('other-mailbox');
		await fireEvent.click(button(switchLabel));
		await rerender({ disabled: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ disabled: false });
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(button(switchLabel));
		await rerender({ activeAccount: shared });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(container.innerHTML).not.toContain(personal.email);
		expect(onSwitch).not.toHaveBeenCalled();
	});

	it('shows only verified cleanup totals and updates shared and delegated scope', async () => {
		const { rerender, container } = guard();
		const isolation = { accountId: shared.id, clearedCount: 12, abortedRequests: 0, detail: personal.email };
		await rerender({ activeAccount: shared, targetAccountId: personal.id, isolation });
		expect(screen.getByText(shared.email)).toBeVisible();
		expect(screen.getByText('Shared mailbox')).toBeVisible();
		expect(container.innerHTML).not.toContain(personal.email);
		expect(screen.getByRole('status')).toHaveTextContent('Items cleared 12');
		expect(screen.getByRole('status')).toHaveTextContent('Requests stopped 0');
		await rerender({ activeAccount: { ...shared, scope: 'delegated' } });
		expect(screen.getByText('Delegated access')).toBeVisible();
		expect(screen.queryByText('Shared mailbox')).toBeNull();
	});

	it('requires cleanup evidence after switching, including a return to the initial ID', async () => {
		const { rerender } = guard(false);
		await rerender({ activeAccount: shared, targetAccountId: personal.id });
		expect(screen.getByRole('alert')).toHaveTextContent(/could not be verified/);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ activeAccount: personal, targetAccountId: shared.id });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ isolation: { accountId: personal.id, clearedCount: 0, abortedRequests: 3 } });
		expect(screen.getByRole('status')).toHaveTextContent('Requests stopped 3');
		expect(button(switchLabel)).toBeEnabled();
	});

	it.each([
		{ accountId: shared.id, clearedCount: 987, abortedRequests: 1 },
		{ accountId: personal.id, clearedCount: -1, abortedRequests: 1 },
		{ accountId: personal.id, clearedCount: 1, abortedRequests: 1.5 },
		{ accountId: personal.id, clearedCount: Number.NaN, abortedRequests: 1 }
	])('blocks unverified isolation receipts %o', async isolation => {
		const { rerender } = guard();
		await rerender({ isolation });
		expect(screen.getByRole('alert')).toHaveTextContent(/could not be verified/);
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText(/987/)).toBeNull();
	});

	it('does not offer a self-switch, blank target or unresolved account', async () => {
		const { rerender, container } = guard();
		await rerender({ targetAccountId: personal.id });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ targetAccountId: ' ' });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ activeAccount: null, targetAccountId: shared.id });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('alert')).toBeVisible();
		expect(container.innerHTML).not.toContain(personal.email);
	});

	it('prevents duplicate submissions and never renders raw switch failures', async () => {
		const { onSwitch, container } = guard(false);
		let rejectSwitch!: (reason: Error) => void;
		const waiting = new Promise<void>((_, reject) => { rejectSwitch = reject; });
		onSwitch.mockReturnValueOnce(waiting);
		await fireEvent.click(button(switchLabel));
		const busy = button('Loading...');
		expect(busy).toBeDisabled();
		await fireEvent.click(busy);
		expect(onSwitch).toHaveBeenCalledTimes(1);
		rejectSwitch(new Error(shared.email));
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not switch/i);
		expect(container.innerHTML).not.toContain(shared.email);
		expect(button(switchLabel)).toBeEnabled();
	});

	it('drops a late failure after the active mailbox changes', async () => {
		const { onSwitch, rerender } = guard(false);
		let rejectSwitch!: (reason: Error) => void;
		onSwitch.mockReturnValueOnce(new Promise<void>((_, reject) => { rejectSwitch = reject; }));
		await fireEvent.click(button(switchLabel));
		await rerender({
			activeAccount: shared, targetAccountId: personal.id,
			isolation: { accountId: shared.id, clearedCount: 4, abortedRequests: 1 }
		});
		rejectSwitch(new Error(personal.email));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Items cleared 4');
	});
});

describe('mail quick commands', () => {
	it('has one tab stop, wraps in both directions and runs the selected pin', async () => {
		const { onRun } = commands();
		const first = button('New message');
		const more = button(moreLabel);
		expect(first).toHaveAttribute('tabindex', '0');
		first.focus();
		await fireEvent.keyDown(first, { key: 'ArrowLeft' });
		expect(more).toHaveFocus();
		await fireEvent.keyDown(more, { key: 'ArrowRight' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'ArrowRight' });
		expect(button('Calendar')).toHaveFocus();
		await fireEvent.click(button('Calendar'));
		expect(onRun).toHaveBeenCalledExactlyOnceWith('calendar');
		await fireEvent.keyDown(button('Calendar'), { key: 'End' });
		expect(more).toHaveFocus();
		await fireEvent.keyDown(more, { key: 'Home' });
		expect(first).toHaveFocus();
		expect(toolbar().querySelectorAll('[tabindex="0"]')).toHaveLength(1);
	});

	it('navigates unpinned commands, returns focus on Escape and runs without pinning', async () => {
		const { onRun } = commands();
		const more = button(moreLabel);
		await fireEvent.keyDown(more, { key: 'ArrowDown' });
		expect(screen.getByRole('menu', { name: moreLabel })).toBeVisible();
		expect(menuItem('Contacts')).toHaveFocus();
		expect(screen.queryByRole('menuitem', { name: 'Calendar' })).toBeNull();
		await fireEvent.keyDown(menuItem('Contacts'), { key: 'ArrowDown' });
		expect(menuItem('Tasks')).toHaveFocus();
		await fireEvent.keyDown(menuItem('Tasks'), { key: 'Escape' });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(more).toHaveFocus();
		expect(more).toHaveAttribute('aria-expanded', 'false');
		expect(onRun).not.toHaveBeenCalled();
		await fireEvent.click(more);
		await fireEvent.click(menuItem('Contacts'));
		expect(onRun).toHaveBeenCalledExactlyOnceWith('contacts');
		expect(screen.queryByRole('menu')).toBeNull();
		expect(localStorage.getItem(key)).toBeNull();
	});

	it('pins, reorders and unpins with named buttons, retaining focus at boundaries', async () => {
		commands();
		const edit = button(editLabel);
		edit.focus();
		await fireEvent.click(edit);
		expect(screen.getByRole('dialog', { name: editLabel })).toBeVisible();
		expect(button('Move New message left')).toBeDisabled();
		await fireEvent.click(button('Pin Contacts'));
		expect(button('Unpin Contacts')).toHaveFocus();
		expect(button('Move Contacts right')).toBeDisabled();
		await fireEvent.click(button('Move Contacts left'));
		expect(button('Move Contacts left')).toHaveFocus();
		await fireEvent.click(button('Move Contacts left'));
		expect(button('Move Contacts left')).toBeDisabled();
		expect(button('Move Contacts right')).toHaveFocus();
		expect(load().pinned).toEqual(['contacts', 'compose', 'calendar']);
		await fireEvent.click(button('Move Contacts right'));
		await fireEvent.click(button('Unpin New message'));
		expect(button('Pin New message')).toHaveFocus();
		await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
		expect(edit).toHaveFocus();
		expect(load().pinned).toEqual(['contacts', 'calendar']);
		expect(within(toolbar()).getAllByRole('button').slice(0, 2)).toEqual([button('Contacts'), button('Calendar')]);
		await fireEvent.click(button(moreLabel));
		expect(menuItem('New message')).toBeVisible();
		expect(screen.queryByRole('menuitem', { name: 'Contacts' })).toBeNull();
	});

	it('keeps an empty bar customizable and removes overflow when all commands are pinned', async () => {
		commands(new QuickCommands(key, () => ['compose']));
		expect(screen.queryByRole('button', { name: moreLabel })).toBeNull();
		await fireEvent.click(button(editLabel));
		await fireEvent.click(button('Unpin New message'));
		expect(screen.getByText('No commands pinned')).toBeVisible();
		expect(button('Pin New message')).toHaveFocus();
		await fireEvent.keyDown(document, { key: 'Escape' });
		await fireEvent.click(button(moreLabel));
		expect(menuItem('New message')).toBeVisible();
	});

	it('skips disabled buttons and menu items and refuses their synthetic clicks', async () => {
		const { rerender, onRun } = commands();
		await rerender({ disabledCommands: ['calendar', 'contacts'] });
		await fireEvent.click(button('Calendar'));
		await fireEvent.keyDown(button('New message'), { key: 'ArrowRight' });
		expect(button(editLabel)).toHaveFocus();
		await fireEvent.click(button(moreLabel));
		expect(menuItem('Tasks')).toHaveFocus();
		expect(menuItem('Contacts')).toBeDisabled();
		await fireEvent.click(menuItem('Contacts'));
		expect(onRun).not.toHaveBeenCalled();
		await fireEvent.keyDown(document, { key: 'Escape' });
		await fireEvent.click(button(editLabel));
		expect(button('Pin Contacts')).toBeDisabled();
		expect(button('Unpin Calendar')).toBeDisabled();
		await fireEvent.click(button('Pin Contacts'));
		expect(localStorage.getItem(key)).toBeNull();
	});

	it('allows navigation only in read-only mode and blocks all commands when disabled', async () => {
		const { rerender, onRun } = commands();
		await fireEvent.click(button(editLabel));
		await rerender({ readOnly: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button(editLabel)).toBeDisabled();
		expect(button('New message')).toBeDisabled();
		await fireEvent.click(button('New message'));
		await fireEvent.click(button('Calendar'));
		expect(onRun).toHaveBeenCalledExactlyOnceWith('calendar');
		await fireEvent.click(button(moreLabel));
		await rerender({ disabled: true });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(button('Calendar')).toBeDisabled();
		await fireEvent.click(button('Calendar'));
		expect(onRun).toHaveBeenCalledTimes(1);
		expect(localStorage.getItem(key)).toBeNull();
	});

	it('retires open surfaces on owner changes and renders nothing without verified access', async () => {
		const { rerender, onRun } = commands();
		await fireEvent.click(button(moreLabel));
		await rerender({ preferences: new QuickCommands('sj-quick-commands:v1:6:80', () => ['calendar']) });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(screen.queryByRole('button', { name: 'New message' })).toBeNull();
		await fireEvent.click(button(editLabel));
		await rerender({ preferences: null });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('toolbar')).toBeNull();
		expect(onRun).not.toHaveBeenCalled();
	});

	it('reports failed preference storage while retaining the in-memory order', async () => {
		commands();
		vi.spyOn(localStorage, 'setItem').mockImplementation(() => { throw new Error('Storage unavailable'); });
		await fireEvent.click(button(editLabel));
		await fireEvent.click(button('Pin Contacts'));
		expect(screen.getByRole('status')).toHaveTextContent(/could not be saved/i);
		expect(button('Unpin Contacts')).toBeEnabled();
		expect(localStorage.getItem(key)).toBeNull();
	});
});

it('keeps inbox shortcuts out of switch confirmation, customization and overflow', async () => {
	guard();
	commands();
	const archive = vi.fn();
	const unregister = registerShortcut('e', archive);
	try {
		for (const name of [switchLabel, editLabel, moreLabel]) {
			await fireEvent.click(button(name));
			const overlay = name === moreLabel ? menuItem('Contacts') : screen.getByRole('dialog');
			await fireEvent.keyDown(overlay, { key: 'e' });
			await fireEvent.keyDown(overlay, { key: 'Escape' });
		}
		expect(archive).not.toHaveBeenCalled();
		await fireEvent.keyDown(document, { key: 'e' });
		expect(archive).toHaveBeenCalledOnce();
	} finally {
		unregister();
	}
});

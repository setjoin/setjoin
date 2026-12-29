import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { describe, expect, it, vi } from 'vitest';
import SharedCalendarAclDialog, { type CalendarAclEntry } from './SharedCalendarAclDialog.svelte';

const alex = 'alex@example.test';
const sam = 'sam@example.test';

function setup(canManage = true, entries: CalendarAclEntry[] = [{ email: alex, role: 'read' }]) {
	const onSave = vi.fn<(next: CalendarAclEntry[]) => Promise<void>>().mockResolvedValue(undefined);
	const onClose = vi.fn();
	const view = render(SharedCalendarAclDialog, {
		open: true, calendarName: 'Work', entries, canManage, onSave, onClose
	});
	return { ...view, entries, onSave, onClose };
}

const button = (name: string) => screen.getByRole('button', { name });
const emailInput = () => screen.getByRole('textbox', { name: 'Add person (email)' });
const roleFor = (email: string) => screen.getByRole('combobox', { name: `Access level — ${email}` });
const escape = () => fireEvent.keyDown(document, { key: 'Escape' });

async function addPerson(email: string) {
	await fireEvent.input(emailInput(), { target: { value: email } });
	await fireEvent.click(button('Add'));
}

describe('SharedCalendarAclDialog', () => {
	it('names the modal, wraps keyboard focus, closes on Escape and returns focus to its trigger', async () => {
		const trigger = document.createElement('button');
		document.body.append(trigger);
		try {
			trigger.focus();
			const { onClose, rerender } = setup();
			const dialog = screen.getByRole('dialog', { name: 'Share calendar — Work' });
			expect(dialog).toHaveAttribute('aria-modal', 'true');
			expect(dialog).toHaveFocus();
			await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
			const closeButtons = within(dialog).getAllByRole('button', { name: 'Close' });
			expect(closeButtons.at(-1)).toHaveFocus();
			await fireEvent.keyDown(document, { key: 'Tab' });
			expect(closeButtons[0]).toHaveFocus();
			await escape();
			expect(onClose).toHaveBeenCalledOnce();
			await rerender({ open: false });
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(trigger).toHaveFocus();
		} finally {
			trigger.remove();
		}
	});

	it('rejects malformed and case-insensitive duplicate addresses with a linked input error', async () => {
		const { onSave } = setup();
		for (const address of ['', 'wrong', 'a..b@example.test', 'alex@example']) {
			await addPerson(address);
			expect(emailInput()).toHaveAttribute('aria-invalid', 'true');
			expect(emailInput()).toHaveAccessibleDescription('Enter a valid email address.');
			expect(emailInput()).toHaveFocus();
		}
		await addPerson('  ALEX@Example.Test  ');
		expect(emailInput()).toHaveAccessibleDescription('This email address already has access.');
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('withholds ambiguous grants and preserves a pending edit across an invalid refresh', async () => {
		const grant = { email: alex, role: 'read' } as const;
		const { rerender, onSave } = setup(true, [grant, { email: alex, role: 'write' }]);
		expect(screen.getByRole('alert')).toHaveTextContent('Calendar access changed');
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Add' })).toBeNull();

		await rerender({ entries: [grant] });
		await addPerson(sam);
		await rerender({ entries: [grant, { email: alex.toUpperCase(), role: 'delegate' }] });
		expect(screen.getByRole('status')).not.toHaveTextContent(sam);
		expect(button('Save changes')).toBeDisabled();
		await fireEvent.click(button('Save changes'));
		expect(onSave).not.toHaveBeenCalled();
		await rerender({ entries: [grant] });
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith([grant, { email: sam, role: 'free_busy' }]);
	});

	it('adds a person at the selected level, resets to free/busy and blocks draft duplicates', async () => {
		const { onSave } = setup(true, []);
		expect(screen.getByText('Not shared with anyone yet.')).toBeInTheDocument();
		const access = screen.getByRole('combobox', { name: 'Access level' });
		expect(access).toHaveValue('free_busy');
		expect(within(access).getAllByRole('option').map(option => option.getAttribute('value')))
			.toEqual(['free_busy', 'limited_details', 'read', 'write', 'delegate']);
		await fireEvent.change(access, { target: { value: 'limited_details' } });
		await addPerson('  Sam@Example.Test ');
		expect(roleFor(sam)).toHaveValue('limited_details');
		expect(emailInput()).toHaveValue('');
		expect(access).toHaveValue('free_busy');
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		expect(screen.getByRole('status')).toHaveTextContent('Added — sam@example.test — Limited details');
		await addPerson(sam);
		expect(emailInput()).toHaveAttribute('aria-invalid', 'true');
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledWith([{ email: sam, role: 'limited_details' }]);
		expect(screen.getByRole('status')).toHaveTextContent('Saved');
	});

	it('tracks net edits per person, saves a copy and establishes a new clean baseline', async () => {
		const { entries, onSave } = setup(true, [{ email: alex, role: 'read' }, { email: sam, role: 'write' }]);
		await fireEvent.change(roleFor(alex), { target: { value: 'delegate' } });
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
		expect(screen.getByRole('status')).toHaveTextContent('alex@example.test — Delegate');
		expect(roleFor(sam)).toHaveValue('write');
		await fireEvent.change(roleFor(alex), { target: { value: 'read' } });
		expect(screen.queryByText('Unsaved changes')).toBeNull();
		await fireEvent.change(roleFor(alex), { target: { value: 'delegate' } });
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith([
			{ email: alex, role: 'delegate' }, { email: sam, role: 'write' }
		]);
		expect(entries[0].role).toBe('read');
		expect(screen.getByRole('status')).toHaveTextContent('Saved');
		expect(screen.queryByText('Unsaved changes')).toBeNull();
		await fireEvent.change(roleFor(alex), { target: { value: 'read' } });
		expect(button('Save changes')).toBeEnabled();
	});

	it('cancels removal with Escape and removes only the confirmed person on save', async () => {
		const { onSave, onClose } = setup();
		const remove = button(`Remove — ${alex}`);
		remove.focus();
		await fireEvent.click(remove);
		const confirmation = screen.getByRole('dialog', { name: 'Remove access' });
		expect(confirmation).toHaveFocus();
		expect(confirmation).toHaveTextContent(alex);
		await escape();
		expect(onClose).not.toHaveBeenCalled();
		expect(remove).toHaveFocus();
		expect(screen.queryByText('Unsaved changes')).toBeNull();
		await fireEvent.click(remove);
		await fireEvent.click(button('Remove access'));
		expect(emailInput()).toHaveFocus();
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Marked for removal');
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith([]);
	});

	it('keeps refreshed grants when cancelling or confirming a pending removal', async () => {
		const { entries, onSave, rerender } = setup();
		await fireEvent.click(button(`Remove — ${alex}`));
		await rerender({ entries: [...entries, { email: sam, role: 'read' }] });
		await escape();
		expect(roleFor(sam)).toHaveValue('read');
		expect(screen.queryByText('Unsaved changes')).toBeNull();

		await fireEvent.click(button(`Remove — ${alex}`));
		await rerender({ entries: [...entries, { email: sam, role: 'write' }] });
		await fireEvent.click(button('Remove access'));
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith([{ email: sam, role: 'write' }]);
	});

	it('dismisses a removal when the grant disappears during confirmation', async () => {
		const { rerender, onSave } = setup();
		await fireEvent.click(button(`Remove — ${alex}`));
		await rerender({ entries: [] });
		expect(screen.queryByRole('dialog', { name: 'Remove access' })).toBeNull();
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('protects unsaved changes and resets the draft after closing', async () => {
		const { onClose, onSave, rerender } = setup();
		await addPerson(sam);
		await escape();
		expect(onClose).not.toHaveBeenCalled();
		await fireEvent.click(button('Keep editing'));
		expect(roleFor(sam)).toHaveValue('free_busy');
		await fireEvent.click(button('Cancel'));
		await fireEvent.click(button('Discard changes'));
		expect(onClose).toHaveBeenCalledOnce();
		expect(onSave).not.toHaveBeenCalled();
		await rerender({ open: false });
		await rerender({ open: true });
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.queryByText('Unsaved changes')).toBeNull();
	});

	it('returns focus to the original trigger after confirming discard', async () => {
		const trigger = document.createElement('button');
		document.body.append(trigger);
		try {
			trigger.focus();
			const { onClose, rerender } = setup();
			onClose.mockImplementationOnce(() => rerender({ open: false }));
			await addPerson(sam);
			const cancel = button('Cancel');
			cancel.focus();
			await fireEvent.click(cancel);
			expect(screen.getByRole('dialog', { name: 'Unsaved changes' })).toHaveFocus();
			await fireEvent.click(button('Discard changes'));
			expect(onClose).toHaveBeenCalledOnce();
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(trigger).toHaveFocus();
		} finally {
			trigger.remove();
		}
	});

	it('shows only persisted access and removes all edit controls when management is revoked', async () => {
		const { rerender, onSave, onClose } = setup();
		await addPerson(sam);
		await fireEvent.click(button(`Remove — ${alex}`));
		await rerender({ canManage: false });
		expect(screen.getByText('Read-only')).toBeInTheDocument();
		expect(screen.getByText('Can view details')).toBeInTheDocument();
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button', { name: /remove|save|add/i })).toBeNull();
		await escape();
		expect(onClose).toHaveBeenCalledOnce();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('requires an explicit management grant before exposing edit controls', async () => {
		const { rerender, onSave } = setup();
		await addPerson(sam);
		await rerender({ canManage: 'false' as unknown as boolean });
		expect(screen.getByText('Read-only')).toBeVisible();
		expect(screen.queryByText(sam)).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button', { name: /remove|save|add/i })).toBeNull();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('prevents duplicate saves, preserves a failed draft and allows retry', async () => {
		const { onSave } = setup();
		const pending = Promise.withResolvers<void>();
		onSave.mockReturnValueOnce(pending.promise);
		await fireEvent.change(roleFor(alex), { target: { value: 'write' } });
		const save = button('Save changes');
		await fireEvent.click(save);
		expect(save).toBeDisabled();
		expect(roleFor(alex)).toBeDisabled();
		expect(button('Add')).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Saving');
		await fireEvent.click(save);
		expect(onSave).toHaveBeenCalledOnce();
		pending.reject(new Error('rejected'));
		await screen.findByText('Could not save the change. Try again.');
		expect(roleFor(alex)).toHaveValue('write');
		await fireEvent.click(save);
		expect(onSave).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('status')).toHaveTextContent('Saved');
	});

	it('refreshes clean rows but preserves a draft across background updates', async () => {
		const { entries, onSave, rerender } = setup();
		await rerender({ entries: [{ email: alex, role: 'delegate' }] });
		expect(roleFor(alex)).toHaveValue('delegate');
		await fireEvent.change(roleFor(alex), { target: { value: 'write' } });
		await rerender({ entries: [...entries] });
		expect(roleFor(alex)).toHaveValue('write');
		expect(button('Save changes')).toBeEnabled();
		await fireEvent.click(button('Save changes'));
		expect(onSave).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('Calendar access changed');
		await rerender({ entries: [{ email: alex, role: 'delegate' }] });
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith([{ email: alex, role: 'write' }]);
	});

	it('applies a deferred revocation when the last edit is undone', async () => {
		const { onSave, rerender } = setup();
		await fireEvent.change(roleFor(alex), { target: { value: 'write' } });
		await rerender({ entries: [] });
		expect(roleFor(alex)).toHaveValue('write');
		await fireEvent.change(roleFor(alex), { target: { value: 'read' } });
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(screen.getByRole('status')).not.toHaveTextContent(alex);
		await addPerson(sam);
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith([{ email: sam, role: 'free_busy' }]);
	});

	it('keeps a saved removal through unrelated rerenders and the next full-list save', async () => {
		const { onSave, rerender } = setup();
		onSave.mockImplementationOnce(async () => { await rerender({ onClose: vi.fn() }); });
		await fireEvent.click(button(`Remove — ${alex}`));
		await fireEvent.click(button('Remove access'));
		await fireEvent.click(button('Save changes'));
		await screen.findByText('Saved');
		expect(onSave).toHaveBeenCalledExactlyOnceWith([]);
		await rerender({ onClose: vi.fn() });
		expect(screen.queryByRole('listitem')).toBeNull();
		await addPerson(sam);
		await rerender({ onClose: vi.fn() });
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenNthCalledWith(2, [{ email: sam, role: 'free_busy' }]);
	});

	it('does not replay a pre-save refresh when a later edit is undone', async () => {
		const { entries, onSave, rerender } = setup();
		onSave.mockImplementationOnce(async () => { await rerender({ entries: [...entries] }); });
		await fireEvent.change(roleFor(alex), { target: { value: 'write' } });
		await fireEvent.click(button('Save changes'));
		await screen.findByText('Saved');
		await fireEvent.change(roleFor(alex), { target: { value: 'delegate' } });
		await fireEvent.change(roleFor(alex), { target: { value: 'write' } });
		expect(roleFor(alex)).toHaveValue('write');
		expect(screen.queryByText('Unsaved changes')).toBeNull();
	});

	it('keeps a fresh revocation even when it restores the pre-save grant list', async () => {
		const { onSave, rerender } = setup(true, []);
		onSave.mockImplementationOnce(async next => {
			await rerender({ entries: next });
			await rerender({ entries: [] });
		});
		await addPerson(alex);
		await fireEvent.click(button('Save changes'));
		await screen.findByText('Saved');
		await rerender({ onClose: vi.fn() });
		await addPerson(sam);
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledOnce();
		expect(screen.getByRole('status')).toHaveTextContent('Calendar access changed');
	});

	it('does not replay a revoked grant when saving an unrelated draft addition', async () => {
		const { onSave, rerender } = setup();
		await addPerson(sam);
		await rerender({ entries: [] });
		await fireEvent.click(button('Save changes'));
		expect(onSave).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('Calendar access changed');
		expect(roleFor(sam)).toHaveValue('free_busy');

		await rerender({ open: false });
		await rerender({ open: true });
		await addPerson(sam);
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith([{ email: sam, role: 'free_busy' }]);
	});

	it('keeps the error and announces a successful retry when onSave replaces entries', async () => {
		const { entries, onSave, rerender } = setup();
		await fireEvent.change(roleFor(alex), { target: { value: 'write' } });
		onSave.mockImplementationOnce(async () => {
			await rerender({ entries: [...entries] });
			throw new Error('rejected');
		});
		await fireEvent.click(button('Save changes'));
		await screen.findByText('Could not save the change. Try again.');
		expect(roleFor(alex)).toHaveValue('write');

		onSave.mockImplementationOnce(async next => {
			await rerender({ entries: next });
		});
		await fireEvent.click(button('Save changes'));
		await screen.findByText('Saved');
		await rerender({ entries: [{ email: alex, role: 'write' }] });
		expect(screen.getByRole('status')).toHaveTextContent('Saved');
		expect(screen.queryByText('Unsaved changes')).toBeNull();
		expect(roleFor(alex)).toHaveValue('write');
	});

	it('ignores a late save after switching calendars', async () => {
		const { onSave, rerender } = setup();
		const pending = Promise.withResolvers<void>();
		onSave.mockReturnValueOnce(pending.promise);
		await addPerson(sam);
		await fireEvent.click(button('Save changes'));
		await rerender({ calendarName: 'Travel', entries: [] });
		await addPerson(alex);
		pending.resolve();
		await pending.promise;
		expect(screen.getByRole('status')).toHaveTextContent('Added');
		expect(button('Save changes')).toBeEnabled();
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
	});
});

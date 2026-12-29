import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { describe, expect, it, vi } from 'vitest';
import { tick, type ComponentProps } from 'svelte';
import type { PageScope } from '$lib/notes/offlineConflictRecovery';
import NoteCopyToSharedDialog from './NoteCopyToSharedDialog.svelte';
import NoteConflictResolverModal from './NoteConflictResolverModal.svelte';

const button = (name: string) => screen.getByRole('button', { name });
const lateSettlements = [
	{ change: 'revocation', outcome: 'resolve' },
	{ change: 'revocation', outcome: 'reject' },
	{ change: 'revision change', outcome: 'resolve' },
	{ change: 'revision change', outcome: 'reject' }
] as const;

// jsdom dispatches keyboard events without the browser's native activation click.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	control.focus();
	expect(control).toHaveFocus();
	if (!await fireEvent.keyDown(control, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(control, { key })) return;
	await fireEvent.click(control);
}

const source = {
	pageId: 'private', revision: 3, canRead: true,
	parts: [
		{ kind: 'text', id: 'first', text: 'Opening' },
		{ kind: 'text', id: 'hidden', text: 'Personal reminder' },
		{ kind: 'mail-ref', id: 'link', authorCanRead: true, authorizedReaderIds: ['lee'] },
		{ kind: 'mail-body', id: 'message', text: 'Private correspondence' },
		{ kind: 'attachment', id: 'file', filename: 'private.pdf' },
		{ kind: 'text', id: 'last', text: 'Closing' }
	]
} as const;
const book = {
	notebookId: 'team', title: 'Team', isShared: true, canEdit: true, aclVersion: '42',
	sections: [{ id: 'minutes', title: 'Minutes' }, { id: 'ideas', title: 'Ideas' }],
	members: [{ userId: 'lee', displayName: 'Lee', role: 'viewer' }]
} as const;

function copyProps() {
	return {
		syntheticPreview: true, newPageId: 'detached', source,
		selectedIds: ['last', 'link', 'file', 'message', 'first'],
		destinations: [book, { ...book, notebookId: 'archive', title: 'Archive', canEdit: false }],
		onCopy: vi.fn(), onCancel: vi.fn()
	} satisfies ComponentProps<typeof NoteCopyToSharedDialog>;
}

async function select(label: string, value: string) {
	await fireEvent.change(screen.getByRole('combobox', { name: label }), { target: { value } });
}

async function chooseSection() {
	await select('Shared notebook', 'team');
	await select('Section', 'minutes');
}

describe('Copy to shared notebook', () => {
	it('reviews the audience and copies only selected text, even for a readable mail link', async () => {
		const props = copyProps();
		render(NoteCopyToSharedDialog, props);
		const dialog = screen.getByRole('dialog', { name: 'Copy to shared notebook' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveTextContent('Linked mail references will be removed');
		expect(screen.getByRole('combobox', { name: 'Section' })).toBeDisabled();
		expect(button('Copy page')).toBeDisabled();
		await chooseSection();
		expect(dialog).toHaveTextContent('Lee · viewer');
		expect(dialog).toHaveTextContent('Opening Closing');
		expect(dialog).not.toHaveTextContent(/Personal reminder|Private correspondence|private.pdf/);
		await fireEvent.click(button('Copy page'));
		expect(props.onCopy).not.toHaveBeenCalled();
		await activate(screen.getByRole('checkbox', { name: /Team.*Minutes/ }), ' ');
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		await activate(button('Copy page'), 'Enter');
		expect(props.onCopy).toHaveBeenCalledWith({
			pageId: 'detached', notebookId: 'team', sectionId: 'minutes',
			body: 'Opening\nClosing', mailRefIds: []
		}, { sourcePageId: 'private', sourceRevision: 3, aclVersion: '42' });
		expect(button('Copy page')).toBeDisabled();
	});

	it('requires a new confirmation for section, ACL and source changes, then hides revoked content', async () => {
		const props = copyProps();
		const { rerender } = render(NoteCopyToSharedDialog, props);
		await chooseSection();
		await fireEvent.click(screen.getByRole('checkbox'));
		await select('Section', 'ideas');
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({ destinations: [{ ...book, aclVersion: '43' }] });
		expect(button('Copy page')).toBeDisabled();
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({ source: { ...source, revision: 4 } });
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({ source: { ...source, canRead: false } });
		expect(screen.getByRole('alert')).toHaveTextContent(/access/);
		expect(screen.getByRole('dialog')).not.toHaveTextContent(/Opening|Lee/);
		expect(button('Copy page')).toBeDisabled();
		expect(props.onCopy).not.toHaveBeenCalled();
	});

	it('keeps approval across equivalent reads but requires confirmation for a changed audience', async () => {
		const props = copyProps();
		const { rerender } = render(NoteCopyToSharedDialog, props);
		await chooseSection();
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({ source: structuredClone(source), destinations: structuredClone(props.destinations) });
		expect(screen.getByRole('checkbox')).toBeChecked();
		expect(button('Copy page')).toBeEnabled();

		await rerender({ destinations: [{ ...book, members: [{ ...book.members[0], displayName: 'Kim' }] }] });
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await rerender({ destinations: props.destinations });
		await fireEvent.click(button('Copy page'));
		expect(props.onCopy).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('checkbox'));
		await rerender({ destinations: [structuredClone(book)] });
		await fireEvent.click(button('Copy page'));
		expect(props.onCopy).toHaveBeenCalledOnce();
	});

	it.each(['notebook', 'section'])('revokes approval when a refresh duplicates the selected %s ID', async kind => {
		const props = copyProps();
		const { rerender } = render(NoteCopyToSharedDialog, props);
		await chooseSection();
		await fireEvent.click(screen.getByRole('checkbox'));
		expect(button('Copy page')).toBeEnabled();

		await rerender({ destinations: kind === 'notebook'
			? [book, { ...book, title: 'Other team', members: [{ ...book.members[0], userId: 'kim' }] }]
			: [{ ...book, sections: [...book.sections, { id: 'minutes', title: 'Other minutes' }] }] });
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(screen.getByRole('dialog')).not.toHaveTextContent(/Opening|Closing/);
		expect(button('Copy page')).toBeDisabled();
		await fireEvent.click(button('Copy page'));
		expect(props.onCopy).not.toHaveBeenCalled();

		await rerender({ destinations: props.destinations });
		expect(button('Copy page')).toBeDisabled();
	});

	it('distinguishes missing shared notebooks from duplicate IDs and recovers on refresh', async () => {
		const privateBook = { ...book, notebookId: 'private', isShared: false };
		const duplicates = [book, { ...book, title: 'Other team' }];
		const { rerender } = render(NoteCopyToSharedDialog, { ...copyProps(), destinations: [] });
		const picker = screen.getByRole('combobox', { name: 'Shared notebook' });
		const empty = 'No shared notebooks are available.';
		expect(screen.getByText(empty)).toBeVisible();
		await rerender({ destinations: [privateBook] });
		expect(screen.getByText(empty)).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();

		await rerender({ destinations: [privateBook, ...duplicates] });
		expect(screen.queryByText(empty)).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('All shared notebook IDs are duplicated');
		expect(picker).toBeDisabled();
		expect(button('Copy page')).toBeDisabled();

		await rerender({ destinations: [...duplicates, { ...book, notebookId: 'new', title: 'New' }] });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(picker).toBeEnabled();
		expect(within(picker).queryByRole('option', { name: /team/i })).toBeNull();
		await select('Shared notebook', 'new');
		await select('Section', 'minutes');
		expect(screen.getByRole('checkbox', { name: /New.*Minutes/ })).not.toBeChecked();
	});

	it('explains when duplicate IDs leave no selectable section and recovers on refresh', async () => {
		const duplicates = [book.sections[0], { id: 'minutes', title: 'Other minutes' }];
		const { rerender } = render(NoteCopyToSharedDialog, {
			...copyProps(), destinations: [{ ...book, sections: duplicates }]
		});
		await select('Shared notebook', 'team');
		expect(screen.getByRole('combobox', { name: 'Section' })).toBeDisabled();
		expect(screen.getByRole('alert')).toHaveTextContent('All section IDs are duplicated');
		expect(button('Copy page')).toBeDisabled();

		await rerender({ destinations: [{ ...book, sections: [...duplicates, book.sections[1]] }] });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('combobox', { name: 'Section' })).toBeEnabled();
		expect(screen.queryByRole('option', { name: /minutes/i })).toBeNull();
		await select('Section', 'ideas');
		expect(screen.getByRole('checkbox', { name: /Team.*Ideas/ })).not.toBeChecked();
	});

	it('keeps a pending and submitted copy locked across equivalent refreshes', async () => {
		const props = copyProps();
		const copy = Promise.withResolvers<void>();
		props.onCopy.mockReturnValueOnce(copy.promise);
		const { rerender } = render(NoteCopyToSharedDialog, props);
		await chooseSection();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button('Copy page'));
		await rerender({ destinations: structuredClone(props.destinations) });
		expect(button('Cancel')).toBeDisabled();
		expect(screen.getByRole('checkbox')).toBeDisabled();
		copy.resolve();
		await tick();
		await rerender({ source: structuredClone(source) });
		expect(screen.getByRole('status')).toHaveTextContent('Copy submitted.');
		expect(screen.getByRole('checkbox')).toBeDisabled();
		expect(props.onCopy).toHaveBeenCalledOnce();
	});

	it.each(lateSettlements)('ignores a late copy $outcome after $change', async ({ change, outcome }) => {
		const props = copyProps();
		const copy = Promise.withResolvers<void>();
		props.onCopy.mockReturnValueOnce(copy.promise);
		const { rerender } = render(NoteCopyToSharedDialog, props);
		await chooseSection();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button('Copy page'));
		expect(screen.getByRole('status')).toHaveTextContent('Copying');

		const updated = change === 'revocation' ? { ...source, canRead: false } : { ...source, revision: 4 };
		await rerender({ source: updated });
		expect(button('Cancel')).toBeEnabled();
		copy[outcome]();
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(/^$/);
		if (change === 'revocation') {
			expect(screen.getByRole('alert')).toHaveTextContent(/access/);
			await rerender({ source });
		}
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button('Copy page'));
		expect(props.onCopy).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('status')).toHaveTextContent('Copy submitted.');
		await rerender({ newPageId: 'another-copy' });
		expect(screen.getByRole('status')).toHaveTextContent(/^$/);
		expect(screen.getByRole('checkbox')).toBeEnabled();
	});

	it('blocks read-only destinations and selections without note text', async () => {
		const props = copyProps();
		render(NoteCopyToSharedDialog, { ...props, selectedIds: ['link', 'file'] });
		await select('Shared notebook', 'archive');
		expect(screen.getByRole('alert')).toHaveTextContent('read-only');
		expect(screen.getByLabelText('Section')).toBeDisabled();
		await chooseSection();
		expect(screen.getByRole('alert')).toHaveTextContent('Select note text');
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(button('Copy page')).toBeDisabled();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(props.onCancel).toHaveBeenCalledOnce();
		expect(props.onCopy).not.toHaveBeenCalled();
	});

	it('fails closed without preview access or a verified member list', async () => {
		const props = copyProps();
		const { rerender } = render(NoteCopyToSharedDialog, { ...props, syntheticPreview: false });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('combobox')).toBeNull();
		await rerender({ syntheticPreview: true, destinations: [{ ...book, members: [] }] });
		await chooseSection();
		expect(screen.getByRole('alert')).toHaveTextContent('member list');
		expect(button('Copy page')).toBeDisabled();
	});

	it('retries a failed copy with the same page identity without displaying private errors', async () => {
		const props = copyProps();
		props.onCopy.mockRejectedValueOnce(new Error('Internal details'));
		render(NoteCopyToSharedDialog, props);
		await chooseSection();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button('Copy page'));
		expect(screen.getByRole('alert')).toHaveTextContent('Try again');
		expect(screen.getByRole('dialog')).not.toHaveTextContent('Internal details');
		await fireEvent.click(button('Copy page'));
		expect(props.onCopy).toHaveBeenCalledTimes(2);
		expect(props.onCopy.mock.calls[1]).toEqual(props.onCopy.mock.calls[0]);
	});
});

const active: PageScope = {
	accountId: 'account', deviceId: 'desktop', mailboxId: 'box', itemId: 'note', surface: 'shared'
};
const page = {
	scope: active, base: { revision: 7, body: 'Original text' },
	local: { operationId: 'edit', body: 'Offline draft' }
};
const check = {
	scope: active, permission: 'edit', remote: { revision: 9, body: 'Server text' }, receipt: null
} as const;

function conflictProps() {
	return {
		active, page, check, onResolve: vi.fn(), onCancel: vi.fn()
	} satisfies ComponentProps<typeof NoteConflictResolverModal>;
}

describe('Offline note conflicts', () => {
	it.each([
		['Use local', 'keep-local'], ['Use server', 'keep-remote'], ['Keep both', 'keep-both']
	])('submits %s with the exact reviewed fork', async (label, kind) => {
		const props = conflictProps();
		render(NoteConflictResolverModal, props);
		const panel = screen.getByRole('tabpanel', { name: 'Compare versions' });
		expect(within(panel).getByRole('region', { name: 'Local draft' })).toHaveTextContent(/revision 7.*Offline draft/);
		expect(within(panel).getByRole('region', { name: 'Server version' })).toHaveTextContent(/Revision 9.*Server text/);
		await activate(button(label), 'Enter');
		expect(props.onResolve).toHaveBeenCalledWith({ kind, reviewed: { ...page, remote: check.remote } });
		expect(props.onCancel).not.toHaveBeenCalled();
		expect(button(label)).toBeDisabled();
	});

	it('cycles focus, navigates the original revision, and restores focus on Escape dismissal', async () => {
		const props = conflictProps();
		const trigger = document.createElement('button');
		document.body.append(trigger);
		trigger.focus();
		try {
			const { unmount } = render(NoteConflictResolverModal, props);
			const dialog = screen.getByRole('dialog', { name: 'Resolve note conflict' });
			expect(dialog).toHaveAttribute('aria-modal', 'true');
			expect(dialog).toHaveFocus();
			await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
			expect(button('Keep both')).toHaveFocus();
			await fireEvent.keyDown(button('Keep both'), { key: 'Tab' });
			expect(button('Close')).toHaveFocus();
			const list = screen.getByRole('tablist', { name: 'Note versions' });
			const compare = within(list).getByRole('tab', { selected: true });
			compare.focus();
			await fireEvent.keyDown(compare, { key: 'ArrowRight' });
			const original = screen.getByRole('tab', { name: 'Original version', selected: true });
			expect(original).toHaveFocus();
			const panel = screen.getByRole('tabpanel', { name: 'Original version' });
			expect(original).toHaveAttribute('aria-controls', panel.id);
			expect(panel).toHaveTextContent('Original text');
			await fireEvent.keyDown(original, { key: 'ArrowLeft' });
			expect(compare).toHaveFocus();
			await fireEvent.keyDown(compare, { key: 'Escape' });
			expect(props.onCancel).toHaveBeenCalledOnce();
			expect(props.onResolve).not.toHaveBeenCalled();
			unmount();
			expect(trigger).toHaveFocus();
		} finally {
			trigger.remove();
		}
	});

	it('permits read-only review and removes all versions immediately on revocation', async () => {
		const props = conflictProps();
		const { rerender } = render(NoteConflictResolverModal, props);
		await rerender({ check: { ...check, permission: 'read' } });
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent(/Offline draft.*Server text.*read-only/);
		for (const label of ['Use local', 'Use server', 'Keep both']) {
			expect(button(label)).toBeDisabled();
			await fireEvent.click(button(label));
		}
		await rerender({ check: 'revoked' });
		expect(dialog).not.toHaveTextContent(/Offline draft|Server text|Original text/);
		expect(screen.getByRole('alert')).toHaveTextContent(/access/);
		expect(screen.queryByRole('tablist')).toBeNull();
		expect(props.onResolve).not.toHaveBeenCalled();
	});

	it('keeps the reviewed conflict locked across equivalent reads before and after submission', async () => {
		const props = conflictProps();
		const choice = Promise.withResolvers<void>();
		props.onResolve.mockReturnValueOnce(choice.promise);
		const { rerender } = render(NoteConflictResolverModal, props);
		await fireEvent.click(button('Keep both'));
		await rerender({ check: structuredClone(check) });
		expect(button('Cancel')).toBeDisabled();
		expect(button('Use server')).toBeDisabled();
		await fireEvent.click(button('Use server'));
		choice.resolve();
		await tick();
		await rerender({ page: structuredClone(page) });
		expect(screen.getByRole('status')).toHaveTextContent('Choice submitted.');
		expect(button('Use local')).toBeDisabled();
		expect(props.onResolve).toHaveBeenCalledOnce();
	});

	it.each(lateSettlements)('ignores a late choice $outcome after $change', async ({ change, outcome }) => {
		const props = conflictProps();
		const choice = Promise.withResolvers<void>();
		props.onResolve.mockReturnValueOnce(choice.promise);
		const { rerender } = render(NoteConflictResolverModal, props);
		await fireEvent.click(button('Keep both'));
		expect(screen.getByRole('status')).toHaveTextContent('Applying');

		const updated = { ...check, remote: { revision: 10, body: 'Newer text' } };
		await rerender({ check: change === 'revocation' ? 'revoked' : updated });
		expect(button('Cancel')).toBeEnabled();
		choice[outcome]();
		await tick();
		expect(button('Cancel')).toBeEnabled();
		if (change === 'revocation') {
			expect(screen.getByRole('alert')).toHaveTextContent(/access/);
			await rerender({ check });
		}
		expect(screen.getByRole('status')).toHaveTextContent(/^$/);
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.click(button('Use server'));
		expect(props.onResolve).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('status')).toHaveTextContent('Choice submitted.');
		await rerender({ page: { ...page, local: { operationId: 'next', body: 'Next draft' } } });
		expect(screen.getByRole('status')).toHaveTextContent(/^$/);
		expect(button('Keep both')).toBeEnabled();
	});

	it('requires a return to the comparison before acting on an updated server revision', async () => {
		const props = conflictProps();
		const { rerender } = render(NoteConflictResolverModal, props);
		await activate(screen.getByRole('tab', { name: 'Original version' }), ' ');
		const remote = { revision: 10, body: '<strong>Latest edits</strong>' };
		await rerender({ check: { ...check, remote } });
		expect(button('Use local')).toBeDisabled();
		await fireEvent.click(button('Use local'));
		expect(props.onResolve).not.toHaveBeenCalled();
		await activate(screen.getByRole('tab', { name: 'Compare versions' }), 'Enter');
		const server = screen.getByRole('region', { name: 'Server version' });
		expect(server).toHaveTextContent('Revision 10');
		expect(server).toHaveTextContent(remote.body);
		await fireEvent.click(button('Use local'));
		expect(props.onResolve).toHaveBeenCalledWith({ kind: 'keep-local', reviewed: { ...page, remote } });
	});

	it('withholds choices for stale revisions, uncertain writes and mismatched scopes', async () => {
		const { rerender } = render(NoteConflictResolverModal, conflictProps());
		await rerender({ check: { ...check, remote: { revision: 6, body: 'Older' } } });
		expect(screen.getByRole('alert')).toHaveTextContent(/revisions/);
		await rerender({ check: { ...check, receipt: 'unknown' } });
		expect(screen.getByRole('status')).toHaveTextContent(/Waiting/);
		expect(screen.queryByRole('button', { name: 'Keep both' })).toBeNull();
		await rerender({ check, active: { ...active, accountId: 'other' } });
		expect(screen.getByRole('dialog')).not.toHaveTextContent(/Offline draft|Server text/);
	});

	it('guards pending choices and allows retry after rejection', async () => {
		const props = conflictProps();
		let rejectSave!: () => void;
		props.onResolve.mockReturnValueOnce(new Promise<void>((_, reject) => { rejectSave = reject; }));
		render(NoteConflictResolverModal, props);
		await fireEvent.click(button('Keep both'));
		expect(screen.getByRole('status')).toHaveTextContent(/Applying/);
		expect(button('Use server')).toBeDisabled();
		await fireEvent.click(button('Use server'));
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(props.onResolve).toHaveBeenCalledOnce();
		expect(props.onCancel).not.toHaveBeenCalled();
		rejectSave();
		expect(await screen.findByRole('alert')).toHaveTextContent(/try again/);
		await fireEvent.click(button('Keep both'));
		expect(props.onResolve).toHaveBeenCalledTimes(2);
	});
});

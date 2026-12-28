import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import type { ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import DocEditEntryA11y from './DocEditEntryA11y.svelte';
import type { DocEditEntry } from './docEditA11yModel';

type Props = ComponentProps<typeof DocEditEntryA11y>;

function setup(entry: DocEditEntry, locale: Props['locale'] = 'en') {
	const onAction = vi.fn<Props['onAction']>();
	const props: Props = { entry, featureEnabled: true, locale, onAction };
	const { rerender } = render(DocEditEntryA11y, { props });
	const status = screen.getByRole('status');
	expect(status).toHaveAttribute('aria-live', 'polite');
	expect(status).toHaveAttribute('aria-atomic', 'true');

	function button(label: string) {
		return screen.getByRole('button', { name: `${label} · ${entry.app} · ${entry.title}` });
	}

	return { button, status, onAction, rerender };
}

const tabStops = () => screen.getAllByRole('button').filter(button => button.tabIndex === 0);

afterEach(cleanup);

describe('Office version history keyboard and live announcements (#1061, #1064)', () => {
	it('keeps focus on Edit while a ReadOnly revision is selected and routes View to that revision', async () => {
		const current: DocEditEntry = {
			app: 'WordSet', title: 'Minutes.docx', baseVersionId: 42, admission: 'SafeEditable'
		};
		const { button, status, onAction, rerender } = setup(current);
		const view = button('View');
		const edit = button('Edit');
		const send = button('Send version to DriveSet');
		view.focus();
		await fireEvent.keyDown(view, { key: 'ArrowRight' });
		expect(edit).toHaveFocus();
		expect(edit).toHaveAccessibleDescription('Editable. DriveSet version 42.');

		await rerender({ entry: { ...current, baseVersionId: 9, admission: 'ReadOnly' } });
		const locked = 'Read-only. Editing is locked. DriveSet version 9.';
		expect(screen.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(locked);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(edit).toHaveFocus();
		expect(tabStops()).toEqual([view]);
		for (const control of [edit, send]) {
			expect(control).toHaveAttribute('aria-disabled', 'true');
			expect(control).toHaveAccessibleDescription(locked);
		}
		await fireEvent.keyDown(edit, { key: 'Enter' });
		await fireEvent.keyDown(edit, { key: 'End' });
		expect(view).toHaveFocus();
		expect(view).toHaveAccessibleDescription(locked);
		await fireEvent.keyDown(view, { key: ' ' });
		expect(onAction).toHaveBeenCalledExactlyOnceWith('view', 9);

		await rerender({ entry: current });
		expect(status.textContent).toBe('Editable. DriveSet version 42.');
		await fireEvent.keyDown(view, { key: 'ArrowDown' });
		expect(edit).toHaveFocus();
		expect(tabStops()).toEqual([edit]);
		await fireEvent.keyDown(edit, { key: 'Enter' });
		expect(onAction.mock.calls).toEqual([['view', 9], ['edit', 42]]);
	});

	it('replaces a previous version’s failure with the selected retry and clears it on progress', async () => {
		const entry: DocEditEntry = {
			app: 'SlideSet', title: 'Review.pptx', baseVersionId: 18, admission: 'SafeEditable'
		};
		const { button, status, onAction, rerender } = setup({ ...entry, handoff: 'failed' });
		const send = button('Send version to DriveSet');
		send.focus();
		expect(send).toHaveAccessibleDescription('Editable. Couldn’t send version 18 to DriveSet.');

		const selected = { ...entry, baseVersionId: 31 };
		await rerender({ entry: { ...selected, handoff: 'failed' } });
		const alert = screen.getByRole('alert');
		expect(alert).toHaveAttribute('aria-live', 'assertive');
		expect(alert.textContent).toBe('Couldn’t send version 31 to DriveSet.');
		expect(status.textContent).toBe('Editable.');
		expect(button('View')).toHaveAccessibleDescription('Editable.');
		expect(button('Edit')).toHaveAccessibleDescription('Editable.');
		expect(send).toHaveAccessibleDescription('Editable. Couldn’t send version 31 to DriveSet.');
		expect(send).toHaveFocus();
		await fireEvent.keyDown(send, { key: 'Enter' });
		expect(onAction).toHaveBeenCalledExactlyOnceWith('handoff', 31);
		expect(screen.getByRole('alert')).toBe(alert);
		expect(status.textContent).toBe('Editable.');

		await rerender({ entry: { ...selected, handoff: 'pending' } });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(send).toHaveAttribute('aria-describedby', status.id);
		expect(send).toHaveAccessibleDescription('Editable. Sending version 31 to DriveSet.');
		await fireEvent.keyDown(send, { key: ' ' });
		expect(onAction).toHaveBeenCalledExactlyOnceWith('handoff', 31);

		await rerender({ entry: { ...selected, handoff: 'complete' } });
		expect(status.textContent).toBe('Editable. Version 31 sent to DriveSet.');
		expect(send).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.keyDown(send, { key: 'Enter' });
		expect(onAction).toHaveBeenCalledExactlyOnceWith('handoff', 31);

		await rerender({ entry });
		expect(send).toHaveFocus();
		expect(send).toHaveAccessibleDescription('Editable. DriveSet version 18.');
		await fireEvent.keyDown(send, { key: ' ' });
		expect(onAction.mock.calls).toEqual([['handoff', 31], ['handoff', 18]]);
	});

	it('keeps the lock in force when an offline draft syncs to a new version before access returns', async () => {
		const draft: DocEditEntry = {
			app: 'GridSet', title: 'Plan.xlsx', baseVersionId: 6, admission: 'SafeEditable', offlineDraft: true
		};
		const { button, status, onAction, rerender } = setup(draft, 'de');
		const view = button('Ansehen');
		const edit = button('Bearbeiten');
		const send = button('Version an DriveSet senden');
		const offline = 'Offline-Entwurf. Änderungen wurden noch nicht mit DriveSet synchronisiert.';
		const lock = 'Schreibgeschützt. Die Bearbeitung ist gesperrt.';
		view.focus();
		await fireEvent.keyDown(view, { key: 'End' });
		expect(edit).toHaveFocus();
		expect(edit).toHaveAccessibleDescription(`Bearbeitbar. ${offline} DriveSet-Version 6.`);
		expect(send).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.keyDown(edit, { key: 'Enter' });

		await rerender({ entry: { ...draft, admission: 'ReadOnly' } });
		expect(status.textContent).toBe(`${lock} ${offline} DriveSet-Version 6.`);
		const synced: DocEditEntry = { ...draft, baseVersionId: 13, offlineDraft: false, admission: 'ReadOnly' };
		await rerender({ entry: synced });
		expect(status.textContent).toBe(`${lock} DriveSet-Version 13.`);
		expect(edit).toHaveFocus();
		expect(tabStops()).toEqual([view]);
		expect(send).toHaveAccessibleDescription(`${lock} DriveSet-Version 13.`);
		await fireEvent.keyDown(edit, { key: ' ' });
		await fireEvent.keyDown(edit, { key: 'End' });
		expect(view).toHaveFocus();
		expect(onAction).toHaveBeenCalledExactlyOnceWith('edit', 6);

		await rerender({ entry: { ...synced, admission: 'SafeEditable' } });
		await fireEvent.keyDown(view, { key: 'End' });
		expect(send).toHaveFocus();
		expect(send).toHaveAccessibleDescription('Bearbeitbar. DriveSet-Version 13.');
		await fireEvent.keyDown(send, { key: 'Enter' });
		expect(onAction.mock.calls).toEqual([['edit', 6], ['handoff', 13]]);
	});

	it.each(['草稿', 'げんこう', '초안'])('keeps IME candidates quiet across a version change while composing %s', async data => {
		const entry: DocEditEntry = {
			app: 'PdfSet', title: '批注.pdf', baseVersionId: 24, admission: 'SafeEditable'
		};
		const { button, status, onAction, rerender } = setup(entry, 'zh');
		const edit = button('编辑');
		edit.focus();
		await fireEvent.compositionStart(edit);
		await rerender({ entry: { ...entry, baseVersionId: 29, offlineDraft: true } });
		const message = '可编辑。 离线草稿。更改尚未同步到 DriveSet。 DriveSet 版本 29。';
		expect(status.textContent).toBe(message);
		expect(edit).toHaveAccessibleDescription(message);

		const changed = vi.fn();
		const observer = new MutationObserver(changed);
		observer.observe(status, { childList: true, characterData: true, subtree: true });
		try {
			await fireEvent.compositionUpdate(edit, { data });
			for (const key of ['ArrowUp', 'ArrowDown', 'Home', 'End', ' ', 'Enter']) {
				expect(await fireEvent.keyDown(edit, { key, isComposing: true })).toBe(true);
				expect(edit).toHaveFocus();
			}
			await fireEvent.compositionEnd(edit, { data });
			expect(changed).not.toHaveBeenCalled();
			expect(observer.takeRecords()).toHaveLength(0);
		} finally {
			observer.disconnect();
		}
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(tabStops()).toEqual([edit]);
		expect(onAction).not.toHaveBeenCalled();
		expect(await fireEvent.keyDown(edit, { key: 'Enter' })).toBe(false);
		expect(onAction).toHaveBeenCalledExactlyOnceWith('edit', 29);
	});
});

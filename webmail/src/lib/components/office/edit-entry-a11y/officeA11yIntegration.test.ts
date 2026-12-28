import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import type { ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import DocEditEntryA11y from './DocEditEntryA11y.svelte';
import type { DocEditEntry } from './docEditA11yModel';

type Props = ComponentProps<typeof DocEditEntryA11y>;

function setup(entry: DocEditEntry, locale: Props['locale'] = 'en') {
	const onAction = vi.fn<Props['onAction']>();
	const props: Props = { entry, featureEnabled: true, locale, onAction };
	return { ...render(DocEditEntryA11y, { props }), onAction };
}

const tabStops = () => screen.getAllByRole('button').filter(button => button.tabIndex === 0);

afterEach(cleanup);

describe.each([
	['WordSet', '提纲.docx', 12],
	['GridSet', '予算.xlsx', 23],
	['SlideSet', '발표.pptx', 34],
	['PdfSet', '报告.pdf', 45]
] as const)('%s edit entry', (app, title, baseVersionId) => {
	const entry: DocEditEntry = { app, title, baseVersionId, admission: 'SafeEditable' };
	const button = (label: string) => screen.getByRole('button', { name: `${label} · ${app} · ${title}` });

	it('moves one tab stop and skips a pending handoff until retry is available', async () => {
		const { onAction, rerender } = setup({ ...entry, handoff: 'pending' });
		const view = button('View');
		const edit = button('Edit');
		const send = button('Send version to DriveSet');
		view.focus();
		expect(tabStops()).toEqual([view]);
		await fireEvent.keyDown(view, { key: 'End' });
		expect(edit).toHaveFocus();
		await fireEvent.keyDown(edit, { key: 'ArrowRight' });
		expect(view).toHaveFocus();
		await rerender({ entry: { ...entry, handoff: 'failed' } });
		for (const [from, key, to] of [
			[view, 'ArrowLeft', send], [send, 'ArrowRight', view], [view, 'ArrowDown', edit],
			[edit, 'ArrowUp', view], [view, 'ArrowRight', edit], [edit, 'Home', view], [view, 'End', send]
		] as const) {
			expect(await fireEvent.keyDown(from, { key })).toBe(false);
			expect(to).toHaveFocus();
			expect(tabStops()).toEqual([to]);
		}
		expect(onAction).not.toHaveBeenCalled();
		await fireEvent.keyDown(send, { key: ' ' });
		await fireEvent.keyDown(send, { key: ' ', repeat: true });
		expect(onAction).toHaveBeenCalledExactlyOnceWith('handoff', baseVersionId);
	});

	it('leaves candidate navigation and confirmation to the CJK IME until composition ends', async () => {
		const { onAction } = setup(entry, 'zh');
		const edit = button('编辑');
		edit.focus();
		await fireEvent.compositionStart(edit);
		await fireEvent.compositionUpdate(edit, { data: '文档' });
		for (const key of ['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End', ' ', 'Enter']) {
			expect(await fireEvent.keyDown(edit, { key, isComposing: true })).toBe(true);
			expect(edit).toHaveFocus();
		}
		await fireEvent.compositionEnd(edit, { data: '文档' });
		expect(tabStops()).toEqual([edit]);
		expect(onAction).not.toHaveBeenCalled();
		expect(await fireEvent.keyDown(edit, { key: 'Enter' })).toBe(false);
		expect(onAction).toHaveBeenCalledExactlyOnceWith('edit', baseVersionId);
	});

	it.each([
		{ handoff: 'sent' }, { handoff: 'constructor' }, { handoff: ['idle'] }, { handoff: null }
	])('withdraws stale retry controls and announcements for malformed handoff $handoff', async ({ handoff }) => {
		const { onAction, rerender } = setup({ ...entry, handoff: 'failed' });
		button('Send version to DriveSet').focus();
		expect(screen.getByRole('alert')).toHaveTextContent(`Couldn’t send version ${baseVersionId} to DriveSet.`);

		// Host data can fall outside the declared union at runtime.
		const malformed: unknown = { ...entry, handoff };
		await rerender({ entry: malformed as DocEditEntry });
		expect(screen.queryByRole('toolbar')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();

		await rerender({ entry: { ...entry, baseVersionId: baseVersionId + 1 } });
		await fireEvent.click(button('Send version to DriveSet'));
		expect(onAction).toHaveBeenCalledExactlyOnceWith('handoff', baseVersionId + 1);
	});

	it('announces ReadOnly while a failed handoff has focus and leaves only View available', async () => {
		const failed = { ...entry, handoff: 'failed' } as const;
		const { onAction, rerender } = setup(failed);
		const status = screen.getByRole('status');
		const view = button('View');
		const edit = button('Edit');
		const send = button('Send version to DriveSet');
		send.focus();
		await rerender({ entry: { ...failed, admission: 'ReadOnly' } });
		const lock = 'Read-only. Editing is locked.';
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(lock);
		expect(edit).toHaveAccessibleDescription(lock);
		expect(send).toHaveAccessibleDescription(`${lock} Couldn’t send version ${baseVersionId} to DriveSet.`);
		expect(send).toHaveFocus();
		expect(tabStops()).toEqual([view]);
		for (const control of [send, edit]) {
			expect(control).toHaveAttribute('aria-disabled', 'true');
			await fireEvent.keyDown(control, { key: 'Enter' });
			await fireEvent.click(control);
		}
		expect(onAction).not.toHaveBeenCalled();
		await fireEvent.keyDown(send, { key: 'ArrowLeft' });
		expect(view).toHaveFocus();
		await fireEvent.keyDown(view, { key: ' ' });
		expect(onAction).toHaveBeenCalledExactlyOnceWith('view', baseVersionId);
	});

	it('keeps the offline draft warning through a lock change and restores sending only after sync', async () => {
		const draft = { ...entry, offlineDraft: true };
		const { onAction, rerender } = setup({ ...draft, admission: 'ReadOnly' }, 'zh');
		const status = screen.getByRole('status');
		const edit = button('编辑');
		const send = button('将版本发送到 DriveSet');
		const warning = '离线草稿。更改尚未同步到 DriveSet。';
		expect(status).toHaveTextContent(`只读。编辑已锁定。 ${warning}`);
		await rerender({ entry: draft });
		expect(status).toHaveTextContent(`可编辑。 ${warning}`);
		expect(send).toHaveAccessibleDescription(`可编辑。 ${warning} DriveSet 版本 ${baseVersionId}。`);
		expect(send).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(send);
		edit.focus();
		await fireEvent.keyDown(edit, { key: 'Enter' });
		await fireEvent.keyDown(edit, { key: 'ArrowDown' });
		expect(button('查看')).toHaveFocus();
		expect(onAction).toHaveBeenCalledExactlyOnceWith('edit', baseVersionId);

		await rerender({ entry: { ...entry, offlineDraft: false, baseVersionId: baseVersionId + 1 } });
		expect(status).not.toHaveTextContent(warning);
		expect(send).toHaveAccessibleDescription(`可编辑。 DriveSet 版本 ${baseVersionId + 1}。`);
		await fireEvent.click(send);
		expect(onAction.mock.calls).toEqual([['edit', baseVersionId], ['handoff', baseVersionId + 1]]);
	});
});

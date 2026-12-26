import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import DriveSyncConflictDialog from './DriveSyncConflictDialog.svelte';
import dialogSource from './DriveSyncConflictDialog.svelte?raw';

type Props = ComponentProps<typeof DriveSyncConflictDialog>;

function setup(overrides: Partial<Omit<Props, 'onResolve' | 'onClose'>> = {}) {
	const onResolve = vi.fn<Props['onResolve']>();
	const onClose = vi.fn();
	const view = render(DriveSyncConflictDialog, {
		open: true,
		kind: 'RenameConflictCopy',
		fileName: 'Budget.xlsx',
		onResolve,
		onClose,
		...overrides
	});
	return { ...view, onResolve, onClose };
}

const button = (name: string) => screen.getByRole('button', { name });

afterEach(() => setLocale('en'));

describe('DriveSyncConflictDialog', () => {
	it('keeps the pending primary background stable over shared hover and active styles', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(dialogSource.split('<style>')[1].split('</style>')[0]);
		const pending = Array.from(sheet.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === ".actions :global(button.sj-btn--primary[aria-disabled='true'])");
		expect(pending?.style.background).toBe('var(--accent)');
	});

	it.each([
		['RenameConflictCopy', 'Keep both versions?', 'Save a copy', /separate copy/],
		['ThreeWayMerge', 'Merge changes?', 'Merge changes', /last synced version/],
		['LockHeldDefer', 'File locked', 'Sync later', /lock is released/]
	] as const)('offers only the applicable resolution for %s', async (kind, title, action, detail) => {
		const { onResolve, onClose } = setup({ kind });
		expect(screen.getByRole('dialog', { name: title })).toHaveAttribute('aria-modal', 'true');
		expect(screen.getAllByRole('button')).toEqual([button('Close'), button('Cancel'), button(action)]);
		expect(button(action)).toHaveAccessibleDescription(detail);
		expect(onResolve).not.toHaveBeenCalled();
		await fireEvent.click(button(action));
		expect(onResolve).toHaveBeenCalledOnce();
		expect(onResolve.mock.calls[0][0]).toBe(kind);
		expect(onResolve.mock.calls[0][1]).toBeInstanceOf(AbortSignal);
		expect(onClose).toHaveBeenCalledOnce();
	});

	it('isolates each leaf name as text without parent paths or direction overrides', () => {
		const { container } = setup({
			fileName: 'private-folder\\\u202e  تقرير<img>.txt  ',
			copyName: 'hidden-folder/  报告 (2).txt  '
		});
		const names = container.querySelectorAll('bdi[dir="auto"]');
		expect(Array.from(names, node => node.textContent)).toEqual(['تقرير<img>.txt', '报告 (2).txt']);
		expect(container.querySelector('img')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private-folder|hidden-folder|\u202e/);
	});

	it('uses the fallback when only whitespace remains after cleaning a leaf name', () => {
		const { container } = setup({ fileName: 'folder/ \u202e \t ' });
		expect(container.querySelector('bdi')?.textContent).toBe('—');
	});

	it('traps Tab in both directions and restores the trigger after Escape', async () => {
		const trigger = document.createElement('button');
		document.body.append(trigger);
		try {
			trigger.focus();
			const { rerender, onClose, onResolve } = setup({ open: false });
			expect(screen.queryByRole('dialog')).toBeNull();
			await rerender({ open: true });
			const dialog = screen.getByRole('dialog');
			expect(dialog).toHaveFocus();
			await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
			expect(button('Save a copy')).toHaveFocus();
			await fireEvent.keyDown(button('Save a copy'), { key: 'Tab' });
			expect(button('Close')).toHaveFocus();
			await fireEvent.keyDown(button('Close'), { key: 'Tab', shiftKey: true });
			expect(button('Save a copy')).toHaveFocus();
			await fireEvent.keyDown(dialog, { key: 'Escape' });
			expect(onClose).toHaveBeenCalledOnce();
			expect(onResolve).not.toHaveBeenCalled();
			await rerender({ open: false });
			expect(trigger).toHaveFocus();
		} finally {
			trigger.remove();
		}
	});

	it('blocks repeat submissions, hides native error details and allows retry', async () => {
		const { onResolve, onClose, container } = setup();
		const request = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(request.promise);
		const save = button('Save a copy');
		save.focus();
		await fireEvent.click(save);
		expect(save).toHaveFocus();
		expect(save).toHaveClass('sj-btn--primary');
		expect(save).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Applying your choice');
		await fireEvent.click(save);
		expect(onResolve).toHaveBeenCalledOnce();
		request.reject(new Error('private diagnostic <img>'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Try again');
		expect(container.innerHTML).not.toContain('private diagnostic');
		expect(onClose).not.toHaveBeenCalled();
		await fireEvent.click(save);
		expect(onResolve).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(onClose).toHaveBeenCalledOnce();
	});

	it('switches languages without interrupting a pending resolution or losing focus', async () => {
		const { onResolve, onClose } = setup({ kind: 'LockHeldDefer' });
		const request = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(request.promise);
		button('Sync later').focus();
		await fireEvent.click(button('Sync later'));
		setLocale('de');
		await tick();
		expect(button('Später synchronisieren')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Auswahl wird angewendet');
		expect(onResolve.mock.calls[0][1].aborted).toBe(false);
		setLocale('zh');
		request.reject(new Error('private diagnostic'));
		expect(await screen.findByRole('alert')).toHaveTextContent('请重试');
		expect(button('稍后同步')).toHaveFocus();
		expect(onClose).not.toHaveBeenCalled();
	});

	it.each([
		['en', 'Access revoked', /local copy.*will be erased/, 'Got it'],
		['zh', '访问权限已撤销', /本地副本.*清除/, '知道了'],
		['de', 'Zugriff entzogen', /lokale Kopie.*gelöscht/, 'Verstanden']
	] as const)('warns about wiping in %s and permits dismissal only', async (language, title, warning, dismiss) => {
		setLocale(language);
		const { onResolve, onClose } = setup({ kind: 'RevokedWipe', copyName: 'unused.txt' });
		expect(screen.getByRole('dialog', { name: title })).not.toHaveTextContent('unused.txt');
		expect(screen.getByRole('alert')).toHaveTextContent(warning);
		expect(button(dismiss)).toHaveAccessibleDescription(warning);
		expect(screen.getAllByRole('button')).toHaveLength(2);
		await fireEvent.click(button(dismiss));
		expect(onClose).toHaveBeenCalledOnce();
		expect(onResolve).not.toHaveBeenCalled();
	});

	it.each(['success', 'failure'])('keeps the wipe warning after a late merge %s', async result => {
		const { rerender, onResolve, onClose } = setup({ kind: 'ThreeWayMerge' });
		const merge = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(merge.promise);
		const action = button('Merge changes');
		action.focus();
		await fireEvent.click(action);
		const signal = onResolve.mock.calls[0][1];
		expect(signal.aborted).toBe(false);
		await rerender({ kind: 'RevokedWipe' });
		expect(signal.aborted).toBe(true);
		expect(screen.getByRole('dialog', { name: 'Access revoked' })).toHaveFocus();
		expect(screen.getAllByRole('button')).toEqual([button('Close'), button('Got it')]);
		expect(screen.queryByRole('status')).toBeNull();
		if (result === 'success') merge.resolve();
		else merge.reject(new Error('private diagnostic'));
		await Promise.allSettled([merge.promise]);
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent(/will be erased/);
		expect(onClose).not.toHaveBeenCalled();
		expect(onResolve).toHaveBeenCalledOnce();
	});

	it('cancels pending work and ignores its result after reopening', async () => {
		const { rerender, onResolve, onClose } = setup();
		const request = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(request.promise);
		await fireEvent.click(button('Save a copy'));
		await fireEvent.click(button('Cancel'));
		expect(onResolve.mock.calls[0][1].aborted).toBe(true);
		await rerender({ open: false });
		await rerender({ open: true });
		request.resolve();
		await request.promise;
		await tick();
		expect(onClose).toHaveBeenCalledOnce();
		expect(screen.queryByRole('status')).toBeNull();
		expect(button('Save a copy')).toHaveAttribute('aria-disabled', 'false');
	});
});

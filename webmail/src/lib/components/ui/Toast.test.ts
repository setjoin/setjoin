import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { setLocale } from '$lib/i18n';
import Toast from './Toast.svelte';
import { showToast, clearToasts } from './toasts.svelte';

const uiDir = dirname(fileURLToPath(import.meta.url));

describe('Toast renderer', () => {
	beforeEach(() => {
		clearToasts();
	});
	afterEach(() => {
		vi.useRealTimers();
	});

	it('renders store toasts with status role', async () => {
		render(Toast);
		showToast('Saved');
		await tick();
		expect(screen.getByRole('status').textContent).toContain('Saved');
	});

	it('runs the action and dismisses the toast', async () => {
		const onAction = vi.fn();
		render(Toast);
		showToast('Message archived', { actionLabel: 'Undo', onAction });
		await tick();
		await fireEvent.click(screen.getByText('Undo'));
		expect(onAction).toHaveBeenCalledTimes(1);
		expect(screen.queryByText('Message archived')).toBeNull();
	});

	it('ignores a replaced action before its button leaves the DOM', async () => {
		const first = vi.fn();
		const second = vi.fn();
		render(Toast);
		showToast('Archived', { actionLabel: 'Undo', onAction: first });
		await tick();
		const stale = screen.getByRole('button', { name: 'Undo' });
		showToast('Moved', { actionLabel: 'Undo', onAction: second });
		stale.click();
		await tick();
		expect(first).not.toHaveBeenCalled();
		expect(second).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
		expect(second).toHaveBeenCalledTimes(1);
	});

	it('does not publish a late action failure after the toast store is cleared', async () => {
		let reject!: (reason: Error) => void;
		const onAction = vi.fn(() => new Promise<void>((_, fail) => { reject = fail; }));
		render(Toast);
		showToast('Archived', { actionLabel: 'Undo', onAction });
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
		expect(onAction).toHaveBeenCalledTimes(1);
		clearToasts();
		showToast('Saved');
		await tick();
		reject(new Error('Previous restore failed'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Saved');
	});

	it('dismisses from the X button', async () => {
		render(Toast);
		showToast('Saved');
		await tick();
		await fireEvent.click(screen.getByLabelText('Dismiss'));
		expect(screen.queryByText('Saved')).toBeNull();
	});

	it('pauses auto-dismiss while hovered and resumes on leave', async () => {
		vi.useFakeTimers();
		render(Toast);
		showToast('Saved', { durationMs: 6000 });
		await tick();
		const toast = screen.getByRole('status');
		await fireEvent.mouseEnter(toast);
		vi.advanceTimersByTime(60_000);
		await tick();
		expect(screen.queryByText('Saved')).toBeTruthy();
		await fireEvent.mouseLeave(toast);
		vi.advanceTimersByTime(5999);
		await tick();
		expect(screen.queryByText('Saved')).toBeTruthy();
		vi.advanceTimersByTime(1);
		await tick();
		expect(screen.queryByText('Saved')).toBeNull();
	});

	it('pauses auto-dismiss while focused', async () => {
		vi.useFakeTimers();
		render(Toast);
		showToast('Task deleted', { actionLabel: 'Restore copy', onAction: vi.fn(), durationMs: 6000 });
		await tick();
		const action = screen.getByRole('button', { name: 'Restore copy' });
		await fireEvent.focusIn(action);
		vi.advanceTimersByTime(60_000);
		await tick();
		expect(screen.queryByText('Task deleted')).toBeTruthy();
		await fireEvent.focusOut(action);
		vi.advanceTimersByTime(6000);
		await tick();
		expect(screen.queryByText('Task deleted')).toBeNull();
	});

	it.each(['hover', 'focus'])('keeps the remaining time while %s is still active', async (remaining) => {
		vi.useFakeTimers();
		render(Toast);
		showToast('Saved', { durationMs: 1000 });
		await tick();
		const toast = screen.getByRole('status');
		const dismiss = screen.getByRole('button', { name: 'Dismiss' });
		vi.advanceTimersByTime(400);
		await fireEvent.mouseEnter(toast);
		await fireEvent.focusIn(dismiss);
		if (remaining === 'focus') await fireEvent.mouseLeave(toast);
		else await fireEvent.focusOut(dismiss);
		vi.advanceTimersByTime(2000);
		await tick();
		expect(toast).toBeInTheDocument();
		if (remaining === 'focus') await fireEvent.focusOut(dismiss);
		else await fireEvent.mouseLeave(toast);
		vi.advanceTimersByTime(599);
		await tick();
		expect(toast).toBeInTheDocument();
		vi.advanceTimersByTime(1);
		await tick();
		expect(toast).not.toBeInTheDocument();
	});

	it('keeps a failed action paused until the pointer leaves', async () => {
		vi.useFakeTimers();
		render(Toast);
		const onAction = vi.fn().mockRejectedValue(new Error('restore failed'));
		showToast('Archived', { actionLabel: 'Undo', onAction, durationMs: 1000 });
		await tick();
		const toast = screen.getByRole('status');
		await fireEvent.mouseEnter(toast);
		await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('restore failed');
		vi.advanceTimersByTime(2000);
		await tick();
		expect(screen.getByRole('button', { name: 'Undo' })).toBeEnabled();
		await fireEvent.mouseLeave(toast);
		vi.advanceTimersByTime(1000);
		await tick();
		expect(toast).not.toBeInTheDocument();
	});

	it('keeps an async action visible and prevents duplicate activation until it settles', async () => {
		let resolve!: () => void;
		const onAction = vi.fn(() => new Promise<void>((done) => { resolve = done; }));
		render(Toast);
		showToast('Task deleted', { actionLabel: 'Restore copy', onAction });
		await tick();
		const action = screen.getByRole('button', { name: 'Restore copy' });
		await fireEvent.click(action);
		await fireEvent.click(action);
		expect(onAction).toHaveBeenCalledTimes(1);
		expect(action).toBeDisabled();
		expect(screen.queryByText('Task deleted')).toBeTruthy();
		resolve();
		await vi.waitFor(() => expect(screen.queryByText('Task deleted')).toBeNull());
	});

	it('keeps a pending action locked across a host remount', async () => {
		let resolve!: () => void;
		const onAction = vi.fn(() => new Promise<void>((done) => { resolve = done; }));
		const first = render(Toast);
		showToast('Archived', { actionLabel: 'Undo', onAction, durationMs: 0 });
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
		first.unmount();
		render(Toast);
		const action = screen.getByRole('button', { name: 'Undo' });
		expect(action).toBeDisabled();
		await fireEvent.click(action);
		expect(onAction).toHaveBeenCalledTimes(1);
		resolve();
		await vi.waitFor(() => expect(screen.queryByText('Archived')).toBeNull());
	});

	it('releases hover and focus pauses when the host unmounts', async () => {
		vi.useFakeTimers();
		const first = render(Toast);
		showToast('Saved', { durationMs: 1000 });
		await tick();
		vi.advanceTimersByTime(400);
		await fireEvent.mouseEnter(screen.getByRole('status'));
		await fireEvent.focusIn(screen.getByRole('button', { name: 'Dismiss' }));
		first.unmount();
		render(Toast);
		vi.advanceTimersByTime(599);
		await tick();
		expect(screen.getByText('Saved')).toBeInTheDocument();
		vi.advanceTimersByTime(1);
		await tick();
		expect(screen.queryByText('Saved')).toBeNull();
	});

	it('keeps the action available when its promise rejects and surfaces a fallback error toast', async () => {
		const onAction = vi.fn().mockRejectedValue(new Error('restore failed'));
		render(Toast);
		showToast('Task deleted', { actionLabel: 'Restore copy', onAction });
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Restore copy' }));
		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Restore copy' })).toBeEnabled());
		expect(screen.queryByText('Task deleted')).toBeTruthy();
		const alert = screen.getByRole('alert');
		expect(alert.textContent).toContain('restore failed');
	});

	it('falls back to a localized error message when onAction rejects without a message', async () => {
		const onAction = vi.fn().mockRejectedValue(new Error(''));
		render(Toast);
		showToast('Archived', { actionLabel: 'Undo', onAction });
		await tick();
		await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
		await vi.waitFor(() => expect(screen.getByRole('alert')).toBeInTheDocument());
		expect(screen.getByRole('alert').textContent).toContain('Action could not be completed');
	});

	it('renders persistent polite and assertive live regions before any toast is shown', async () => {
		const { container } = render(Toast);
		const polite = container.querySelector('[aria-live="polite"]');
		const assertive = container.querySelector('[aria-live="assertive"]');
		expect(polite).toBeTruthy();
		expect(assertive).toBeTruthy();
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();

		showToast('Saved', { variant: 'success' });
		showToast('Failed', { variant: 'danger' });
		await tick();
		expect(polite!.querySelector('[role="status"]')?.textContent).toContain('Saved');
		expect(assertive!.querySelector('[role="alert"]')?.textContent).toContain('Failed');
	});

	it('localizes the dismiss button aria-label for zh and de', async () => {
		try {
			await setLocale('zh');
			const first = render(Toast);
			showToast('已保存');
			await tick();
			expect(screen.getByLabelText('关闭')).toBeTruthy();
			first.unmount();
			clearToasts();

			await setLocale('de');
			render(Toast);
			showToast('Gespeichert');
			await tick();
			expect(screen.getByLabelText('Schließen')).toBeTruthy();
		} finally {
			await setLocale('en');
		}
	});

	it('uses layout-scoped --sj-toast-left-inset, 360px clamping, and AA variant colors', () => {
		const src = readFileSync(join(uiDir, 'Toast.svelte'), 'utf-8');
		expect(src).toContain('var(--sj-toast-left-inset, var(--space-4))');
		expect(src).toContain('max-width: calc(100vw - var(--sj-toast-left-inset, var(--space-4)) - var(--space-4))');
		// Default close button must not use --gray-400/--gray-200 which fail on dark --surface-inverse
		expect(src).not.toContain('var(--gray-400)');
		expect(src).not.toContain('var(--gray-200)');
		expect(src).toContain('.sj-toast--success .sj-toast__action');
		expect(src).toContain('.sj-toast--danger .sj-toast__action');
	});
});

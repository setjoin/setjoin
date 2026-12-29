import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import ConfirmDestructive from './ConfirmDestructive.svelte';

const uiDir = dirname(fileURLToPath(import.meta.url));

function props(overrides: Partial<Record<string, unknown>> = {}) {
	return {
		open: true,
		title: 'Destroy the thing',
		message: 'This destroys 5 things across 2 places.',
		confirmWord: 'DESTROY',
		confirmLabel: 'Destroy',
		onConfirm: vi.fn(),
		onCancel: vi.fn(),
		...overrides,
	};
}

describe('ConfirmDestructive', () => {
	it('renders nothing when open is false', () => {
		render(ConfirmDestructive, props({ open: false }));
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('shows the message and keeps the confirm button disabled until the exact word is typed', async () => {
		render(ConfirmDestructive, props());
		expect(screen.getByText('This destroys 5 things across 2 places.')).toBeTruthy();
		const confirmBtn = screen.getByText('Destroy', { selector: 'button' }) as HTMLButtonElement;
		expect(confirmBtn.disabled).toBe(true);

		const input = screen.getByLabelText(/type DESTROY to confirm/i);
		await fireEvent.input(input, { target: { value: 'DESTR' } });
		expect(confirmBtn.disabled).toBe(true);

		await fireEvent.input(input, { target: { value: 'DESTROY' } });
		expect(confirmBtn.disabled).toBe(false);
	});

	it('calls onConfirm only once the typed word matches, and onCancel from the Cancel button', async () => {
		const onConfirm = vi.fn();
		const onCancel = vi.fn();
		render(ConfirmDestructive, props({ onConfirm, onCancel }));

		const confirmBtn = screen.getByText('Destroy', { selector: 'button' });
		await fireEvent.click(confirmBtn); // disabled — no-op
		expect(onConfirm).not.toHaveBeenCalled();

		await fireEvent.input(screen.getByLabelText(/type DESTROY to confirm/i), { target: { value: 'DESTROY' } });
		await fireEvent.click(confirmBtn);
		expect(onConfirm).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByText('Cancel'));
		expect(onCancel).toHaveBeenCalledTimes(1);
	});

	it('supports a channel-name confirm word (not just the literal DESTROY)', async () => {
		render(ConfirmDestructive, props({ confirmWord: 'general', message: 'Upgrade #general to Records (WORM).' }));
		const confirmBtn = screen.getByText('Destroy', { selector: 'button' }) as HTMLButtonElement;
		await fireEvent.input(screen.getByLabelText(/type general to confirm/i), { target: { value: 'DESTROY' } });
		expect(confirmBtn.disabled).toBe(true); // wrong word for this instance
		await fireEvent.input(screen.getByLabelText(/type general to confirm/i), { target: { value: 'general' } });
		expect(confirmBtn.disabled).toBe(false);
	});

	it('resets the typed value on every re-open', async () => {
		const { rerender } = render(ConfirmDestructive, props());
		await fireEvent.input(screen.getByLabelText(/type DESTROY to confirm/i), { target: { value: 'DESTROY' } });
		expect((screen.getByText('Destroy', { selector: 'button' }) as HTMLButtonElement).disabled).toBe(false);

		await rerender(props({ open: false }));
		await rerender(props({ open: true }));
		expect((screen.getByText('Destroy', { selector: 'button' }) as HTMLButtonElement).disabled).toBe(true);
	});

	it('submits on Enter when typed matches confirmWord and not busy, and ignores Enter otherwise', async () => {
		const onConfirm = vi.fn();
		const { rerender } = render(ConfirmDestructive, props({ onConfirm }));
		const input = screen.getByLabelText(/type DESTROY to confirm/i);

		await fireEvent.input(input, { target: { value: 'DESTR' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(onConfirm).not.toHaveBeenCalled();

		await fireEvent.input(input, { target: { value: 'DESTROY' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(onConfirm).toHaveBeenCalledTimes(1);

		await rerender(props({ onConfirm, busy: true }));
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(onConfirm).toHaveBeenCalledTimes(1);
	});

	it('requires fresh input when the required word changes while open', async () => {
		const initial = props();
		const { rerender } = render(ConfirmDestructive, initial);
		const input = screen.getByRole('textbox');
		await fireEvent.input(input, { target: { value: 'general' } });
		await rerender({ ...initial, confirmWord: 'general' });
		expect(input).toHaveValue('');
		expect(screen.getByRole('button', { name: 'Destroy' })).toBeDisabled();
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(initial.onConfirm).not.toHaveBeenCalled();
	});

	it.each([
		{ title: 'Destroy a different resource' },
		{ message: 'This destroys 50 things across 8 places.' },
		{ confirmLabel: 'Destroy permanently' },
	])('requires fresh confirmation when the same word applies to changed details %j', async (change) => {
		const initial = props();
		const { rerender } = render(ConfirmDestructive, initial);
		const input = screen.getByRole('textbox');
		await fireEvent.input(input, { target: { value: initial.confirmWord } });
		const updated = { ...initial, ...change };
		await rerender(updated);
		expect(input).toHaveValue('');
		const confirm = screen.getByRole('button', { name: updated.confirmLabel });
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(initial.onConfirm).not.toHaveBeenCalled();
		await fireEvent.input(input, { target: { value: initial.confirmWord } });
		await fireEvent.click(confirm);
		expect(initial.onConfirm).toHaveBeenCalledTimes(1);
	});

	it('ignores composition, repeated and already handled Enter events', async () => {
		const initial = props();
		render(ConfirmDestructive, initial);
		const input = screen.getByRole('textbox');
		await fireEvent.input(input, { target: { value: 'DESTROY' } });
		await fireEvent.keyDown(input, { key: 'Enter', isComposing: true });
		await fireEvent.keyDown(input, { key: 'Enter', keyCode: 229 });
		await fireEvent.keyDown(input, { key: 'Enter', repeat: true });
		const handled = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
		handled.preventDefault();
		await fireEvent(input, handled);
		expect(initial.onConfirm).not.toHaveBeenCalled();
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(initial.onConfirm).toHaveBeenCalledTimes(1);
	});

	it('keeps the scroll body in the focus cycle while all controls are disabled', async () => {
		const initial = props();
		const { rerender } = render(ConfirmDestructive, initial);
		await rerender({ ...initial, busy: true });
		const body = screen.getByRole('region', { name: initial.title });
		expect(body).toHaveAttribute('tabindex', '0');
		expect(body).toContainElement(screen.getByText(initial.message));
		body.focus();
		expect(body).toHaveFocus();
		expect(await fireEvent.keyDown(body, { key: 'Tab' })).toBe(false);
		expect(body).toHaveFocus();
		await rerender({ ...initial, busy: false });
		expect(body).not.toHaveAttribute('tabindex');
		expect(screen.getByRole('textbox')).toBeEnabled();
	});

	it('blocks dialog dismissal and announces a disabled confirmation while busy', async () => {
		const initial = props();
		const { rerender } = render(ConfirmDestructive, initial);
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'DESTROY' } });
		await rerender({ ...initial, busy: true });
		const confirm = screen.getByRole('button', { name: /Destroy/ });
		expect(confirm).toBeDisabled();
		expect(confirm).toHaveAttribute('aria-disabled', 'true');
		expect(screen.queryByRole('button', { name: 'Close' })).toBeNull();
		const dialog = screen.getByRole('dialog');
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		await fireEvent.mouseDown(dialog.parentElement!);
		expect(initial.onCancel).not.toHaveBeenCalled();
		await rerender({ ...initial, busy: false });
		expect(confirm).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(initial.onCancel).toHaveBeenCalledTimes(1);
	});

	it('renders error text at --text-sm floor with --danger-fg', () => {
		render(ConfirmDestructive, props({ error: 'Confirmation failed' }));
		expect(screen.getByRole('alert')).toHaveTextContent('Confirmation failed');
		const src = readFileSync(join(uiDir, 'ConfirmDestructive.svelte'), 'utf-8');
		const errBlock = src.match(/\.cd-error\s*\{[^}]*\}/)?.[0] ?? '';
		expect(errBlock).toContain('--text-sm');
		expect(errBlock).toContain('--danger-fg');
		expect(errBlock).not.toContain('--text-danger');
	});
});

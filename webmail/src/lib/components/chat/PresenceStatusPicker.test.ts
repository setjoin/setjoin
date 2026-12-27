import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import PresenceStatusPicker, { type PresenceSettings } from './PresenceStatusPicker.svelte';

afterEach(() => {
	cleanup();
	setLocale('en');
});

const radio = (name: string) => screen.getByRole('radio', { name });
const message = () => screen.getByRole('textbox', { name: 'Status message' });
const save = () => screen.getByRole('button', { name: 'Save' });

async function openPicker() {
	const trigger = screen.getByRole('button', { name: /Set status/ });
	await fireEvent.click(trigger);
	expect(trigger).toHaveAttribute('aria-expanded', 'true');
	expect(screen.getByRole('form', { name: 'Set status' }).id).toBe(trigger.getAttribute('aria-controls'));
	return trigger;
}

describe('PresenceStatusPicker', () => {
	it('opens on the current status and moves focus and selection together across both ends', async () => {
		render(PresenceStatusPicker);
		await openPicker();
		const group = screen.getByRole('radiogroup', { name: 'Set status' });
		expect(within(group).getAllByRole('radio')).toHaveLength(5);
		expect(radio('Available')).toHaveFocus();
		for (const [key, name] of [
			['ArrowUp', 'Offline'], ['ArrowRight', 'Available'], ['ArrowDown', 'Busy'],
			['End', 'Offline'], ['ArrowLeft', 'Away'], ['Home', 'Available'],
		]) {
			await fireEvent.keyDown(within(group).getByRole('radio', { checked: true }), { key });
			expect(radio(name)).toHaveFocus();
			expect(radio(name)).toBeChecked();
		}
	});

	it('describes the urgent override only for DND and discards edits on Escape', async () => {
		const onSave = vi.fn();
		const value: PresenceSettings = {
			status: 'busy', message: 'Review', clearAfter: '30m', calendarSync: true,
		};
		render(PresenceStatusPicker, { value, onSave });
		const trigger = await openPicker();
		expect(radio('Busy')).toHaveFocus();
		expect(screen.queryByText(/Urgent messages/)).toBeNull();
		await fireEvent.keyDown(radio('Busy'), { key: 'ArrowDown' });
		expect(radio('Do not disturb')).toHaveAccessibleDescription(/Urgent messages/);
		expect(screen.getByRole('status')).toHaveTextContent(/Urgent messages/);
		await fireEvent.click(radio('Away'));
		expect(screen.queryByText(/Urgent messages/)).toBeNull();
		await fireEvent.input(message(), { target: { value: 'Draft' } });
		await fireEvent.click(screen.getByRole('checkbox'));
		message().focus();
		await fireEvent.keyDown(message(), { key: 'Escape' });
		expect(screen.queryByRole('form')).toBeNull();
		expect(trigger).toHaveFocus();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(onSave).not.toHaveBeenCalled();
		await openPicker();
		expect(radio('Busy')).toBeChecked();
		expect(message()).toHaveValue('Review');
		expect(screen.getByRole('checkbox')).toBeChecked();
	});

	it.each(['30m', '1h', 'today', 'never'] as const)('submits the %s preset and reopens on the saved values', async (preset) => {
		const onSave = vi.fn();
		render(PresenceStatusPicker, { onSave });
		const trigger = await openPicker();
		await fireEvent.click(radio('Do not disturb'));
		await fireEvent.input(message(), { target: { value: '  Writing  ' } });
		await fireEvent.change(screen.getByRole('combobox', { name: 'Clear after' }), { target: { value: preset } });
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Sync automatically with calendar' }));
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.click(save());
		expect(onSave).toHaveBeenCalledExactlyOnceWith({
			status: 'dnd', message: 'Writing', clearAfter: preset, calendarSync: true,
		});
		expect(trigger).toHaveFocus();
		expect(trigger).toHaveAccessibleName(/Do not disturb/);
		expect(screen.getByRole('status')).toHaveTextContent('Status saved. Do not disturb');
		await openPicker();
		expect(radio('Do not disturb')).toHaveFocus();
		expect(message()).toHaveValue('Writing');
		expect(screen.getByRole('combobox')).toHaveValue(preset);
		expect(screen.getByRole('checkbox')).toBeChecked();
	});

	it('rejects overlong input even on form submission and accepts 140 Unicode code points', async () => {
		const onSave = vi.fn();
		render(PresenceStatusPicker, { onSave });
		await openPicker();
		const boundary = '𠮷'.repeat(140);
		await fireEvent.input(message(), { target: { value: boundary + 'a' } });
		expect(message()).toHaveAttribute('aria-invalid', 'true');
		expect(message()).toHaveAccessibleDescription(/at most 140/);
		expect(screen.getByRole('status')).toHaveTextContent(/at most 140/);
		expect(save()).toBeDisabled();
		await fireEvent.submit(screen.getByRole('form'));
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.input(message(), { target: { value: boundary } });
		expect(message()).toHaveAccessibleDescription('140 / 140');
		await fireEvent.click(save());
		expect(onSave).toHaveBeenCalledWith(expect.objectContaining({ message: boundary }));
	});

	it('prevents duplicate saves and keeps the draft available after a failed save', async () => {
		let rejectSave!: () => void;
		const pending = new Promise<void>((_, reject) => { rejectSave = reject; });
		const onSave = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending).mockResolvedValue(undefined);
		render(PresenceStatusPicker, { onSave });
		await openPicker();
		await fireEvent.click(radio('Offline'));
		await fireEvent.click(save());
		expect(screen.getByRole('form')).toHaveAttribute('aria-busy', 'true');
		await fireEvent.submit(screen.getByRole('form'));
		expect(onSave).toHaveBeenCalledTimes(1);
		rejectSave();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/Could not save/));
		expect(radio('Offline')).toBeChecked();
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: '1h' } });
		expect(screen.getByRole('status')).not.toHaveTextContent(/Could not save/);
		await fireEvent.click(save());
		expect(onSave).toHaveBeenCalledTimes(2);
		expect(onSave).toHaveBeenLastCalledWith(expect.objectContaining({ status: 'offline', clearAfter: '1h' }));
		expect(screen.queryByRole('form')).toBeNull();
	});

	it('clears the save error when keyboard navigation changes the status', async () => {
		render(PresenceStatusPicker, { onSave: vi.fn().mockRejectedValue(new Error()) });
		await openPicker();
		await fireEvent.click(save());
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/Could not save/));
		await fireEvent.keyDown(radio('Available'), { key: 'ArrowDown' });
		expect(radio('Busy')).toBeChecked();
		expect(screen.getByRole('status')).not.toHaveTextContent(/Could not save/);
	});

	it.each(['unmount', 'detach'])('ignores a pending save after %s', async (action) => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const initial: PresenceSettings = {
			status: 'available', message: '', clearAfter: 'never', calendarSync: false,
		};
		const write = vi.fn();
		const view = render(PresenceStatusPicker, {
			get value() { return initial; },
			set value(settings: PresenceSettings) { write(settings); },
			onSave: () => pending,
		});
		const trigger = await openPicker();
		await fireEvent.click(radio('Away'));
		await fireEvent.click(save());
		expect(screen.getByRole('form')).toHaveAttribute('aria-busy', 'true');
		const focus = vi.spyOn(trigger, 'focus');
		if (action === 'unmount') view.unmount();
		else view.container.remove();
		finish();
		await tick();
		expect(write).not.toHaveBeenCalled();
		expect(focus).not.toHaveBeenCalled();
	});

	it('does not take focus back from another control when a pending save completes', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		render(PresenceStatusPicker, { onSave: () => pending });
		const trigger = await openPicker();
		await fireEvent.click(radio('Away'));
		await fireEvent.click(save());
		const other = render(PresenceStatusPicker);
		const nextControl = within(other.container).getByRole('button');
		nextControl.focus();
		finish();
		await waitFor(() => expect(trigger).toHaveAttribute('aria-expanded', 'false'));
		expect(trigger).toHaveAccessibleName(/Away/);
		expect(nextControl).toHaveFocus();
	});

	it('keeps edits during a language switch and restores the saved selection on cancel', async () => {
		render(PresenceStatusPicker);
		const trigger = await openPicker();
		await fireEvent.click(radio('Busy'));
		setLocale('zh');
		await tick();
		expect(radio('忙碌')).toBeChecked();
		expect(screen.getByRole('textbox', { name: '状态消息' })).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: '取消' }));
		expect(trigger).toHaveFocus();
		expect(trigger).toHaveAccessibleName(/可用/);
	});
});

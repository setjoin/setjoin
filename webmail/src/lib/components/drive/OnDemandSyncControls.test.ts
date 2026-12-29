import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import type { ComponentProps } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import OnDemandSyncControls from './OnDemandSyncControls.svelte';

type Controls = ComponentProps<typeof OnDemandSyncControls>;

function setup(overrides: Partial<Controls> = {}) {
	const options: Controls = {
		usedBytes: 256,
		quotaBytes: 1024,
		paused: false,
		offline: false,
		uploadKbps: 0,
		downloadKbps: 128,
		folders: [
			{ id: 8, name: 'Design', mode: 'on-demand' },
			{ id: 17, name: 'Reports', mode: 'always-keep' },
			{ id: 23, name: 'Archive', mode: 'excluded' }
		],
		onModeChange: vi.fn(),
		onPausedChange: vi.fn(),
		onFreeUpSpace: vi.fn(),
		onBandwidthChange: vi.fn(),
		...overrides
	};
	return { ...render(OnDemandSyncControls, options), options };
}

const modeFor = (name: string) => screen.getByRole('combobox', { name });
const freeDesign = () => screen.getByRole('button', { name: 'Free up space · Design' });
const save = () => screen.getByRole('button', { name: 'Save' });

describe('OnDemandSyncControls', () => {
	it('names the quota bar and bounds usage even when usage exceeds the quota', async () => {
		const { rerender } = setup();
		const bar = screen.getByRole('progressbar', { name: /Storage.*256 B of 1.0 KB used/ });
		expect(bar).toHaveAttribute('aria-valuemin', '0');
		expect(bar).toHaveAttribute('aria-valuemax', '100');
		expect(bar).toHaveAttribute('aria-valuenow', '25');
		await rerender({ usedBytes: 2048 });
		expect(bar).toHaveAttribute('aria-valuenow', '100');
		expect(bar).toHaveAccessibleName(/2.0 KB of 1.0 KB used/);
		await rerender({ usedBytes: -12 });
		expect(bar).toHaveAttribute('aria-valuenow', '0');
	});

	it.each([0, -1, null, Number.NaN, Number.POSITIVE_INFINITY])(
		'keeps a finite progress value for an unavailable or unlimited quota (%s)',
		(quotaBytes) => {
			const { container } = setup({ quotaBytes });
			const bar = screen.getByRole('progressbar');
			expect(bar).toHaveAttribute('aria-valuenow', '0');
			expect(bar).toHaveAccessibleName(quotaBytes === null ? /No storage limit/ : /Quota unavailable/);
			expect(container.innerHTML).not.toMatch(/NaN|Infinity/);
		}
	);

	it('changes just the requested folder and protects pinned and excluded copies', async () => {
		const { options } = setup();
		expect(modeFor('Reports')).toHaveValue('always-keep');
		expect(modeFor('Archive')).toHaveValue('excluded');
		expect(screen.getByRole('button', { name: /Free up space.*Reports/ })).toBeDisabled();
		expect(screen.getByRole('button', { name: /Free up space.*Archive/ })).toBeDisabled();
		for (const mode of ['always-keep', 'excluded', 'on-demand']) {
			await fireEvent.change(modeFor('Design'), { target: { value: mode } });
			await waitFor(() => expect(modeFor('Design')).toBeEnabled());
			expect(options.onModeChange).toHaveBeenLastCalledWith(8, mode);
			expect(modeFor('Design')).toHaveValue(mode);
			expect(modeFor('Reports')).toHaveValue('always-keep');
		}
		expect(options.folders[0].mode).toBe('on-demand');
		expect(options.onFreeUpSpace).not.toHaveBeenCalled();
	});

	it('restores the previous mode after failure without disclosing native details', async () => {
		const onModeChange = vi.fn().mockRejectedValueOnce(new Error('private detail'));
		const { container } = setup({
			onModeChange, folders: [{ id: 8, name: 'private-parent/Design', mode: 'on-demand' }]
		});
		await fireEvent.change(modeFor('Design'), { target: { value: 'excluded' } });
		expect(await screen.findByRole('alert')).toHaveTextContent(/Try again/);
		expect(modeFor('Design')).toHaveValue('on-demand');
		expect(container.innerHTML).not.toContain('private');
		expect(freeDesign()).toBeEnabled();
	});

	it('traps focus, returns it on Escape and supports explicit cancellation', async () => {
		const { options } = setup();
		const trigger = freeDesign();
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: /Free up space on this device/ });
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveTextContent('Design');
		expect(dialog).toHaveTextContent('Files stay in Drive');
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(within(dialog).getByRole('button', { name: 'Free up space' })).toHaveFocus();
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(trigger).toHaveFocus();
		expect(options.onFreeUpSpace).not.toHaveBeenCalled();
	});

	it('evicts only the confirmed folder and guards against duplicate actions', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onFreeUpSpace = vi.fn(() => pending);
		setup({ onFreeUpSpace });
		freeDesign().focus();
		await fireEvent.click(freeDesign());
		expect(onFreeUpSpace).not.toHaveBeenCalled();
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Free up space' }));
		expect(freeDesign()).toHaveFocus();
		expect(freeDesign()).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(freeDesign());
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(onFreeUpSpace).toHaveBeenCalledExactlyOnceWith(8);
		finish();
		expect(await screen.findByText('Local copies removed')).toBeInTheDocument();
		expect(modeFor('Design')).toHaveValue('on-demand');
	});

	it('invalidates a confirmation when offline or when the folder disappears', async () => {
		const { options, rerender } = setup();
		await fireEvent.click(freeDesign());
		await rerender({ offline: true });
		expect(screen.getByRole('status')).toHaveTextContent('Offline');
		expect(freeDesign()).toBeDisabled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		await rerender({ offline: false });
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		await fireEvent.click(freeDesign());
		await rerender({ folders: [] });
		expect(screen.getByText('No folders to sync')).toBeInTheDocument();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(options.onFreeUpSpace).not.toHaveBeenCalled();
	});

	it('retires a confirmation when the parent changes but the displayed leaf stays the same', async () => {
		const folder = { id: 8, name: 'First/Design', mode: 'on-demand' } as const;
		const { options, rerender } = setup({ folders: [folder] });
		await fireEvent.click(freeDesign());
		await rerender({ folders: [{ ...folder }] });
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		expect(document.body.textContent).not.toContain('First/');
		await rerender({ folders: [{ ...folder, name: 'Second/Design' }] });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(document.body.textContent).not.toContain('Second/');
		expect(options.onFreeUpSpace).not.toHaveBeenCalled();
	});

	it('pauses and resumes independently of the connection status', async () => {
		const { options, rerender } = setup();
		await fireEvent.click(screen.getByRole('button', { name: 'Pause sync' }));
		expect(options.onPausedChange).toHaveBeenCalledWith(true);
		await rerender({ offline: true });
		expect(screen.getByRole('status')).toHaveTextContent('Offline · Paused');
		await fireEvent.click(screen.getByRole('button', { name: 'Resume sync' }));
		expect(options.onPausedChange).toHaveBeenLastCalledWith(false);
		expect(screen.getByRole('status')).toHaveTextContent('Offline · Sync enabled');
	});

	it('keeps a newer host resume when an earlier pause finishes late', async () => {
		const pending = Promise.withResolvers<void>();
		const onPausedChange = vi.fn().mockReturnValueOnce(pending.promise);
		const { rerender } = setup({ onPausedChange });
		await fireEvent.click(screen.getByRole('button', { name: 'Pause sync' }));
		await rerender({ paused: true });
		expect(screen.getByRole('button', { name: 'Resume sync' })).toBeDisabled();
		await rerender({ paused: false });
		pending.resolve();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Pause sync' })).toBeEnabled());
		await fireEvent.click(screen.getByRole('button', { name: 'Pause sync' }));
		expect(onPausedChange).toHaveBeenNthCalledWith(2, true);
	});

	it('keeps edits across status refreshes and accepts changed host settings', async () => {
		const { rerender } = setup();
		const upload = screen.getByRole('spinbutton', { name: 'Upload (KB/s)' });
		await fireEvent.change(modeFor('Design'), { target: { value: 'always-keep' } });
		await fireEvent.input(upload, { target: { value: '512' } });
		await rerender({ offline: true, usedBytes: 400 });
		expect(upload).toHaveValue(512);
		expect(modeFor('Design')).toHaveValue('always-keep');
		await rerender({ folders: [{ id: 8, name: 'Design', mode: 'excluded' }], uploadKbps: 42 });
		expect(upload).toHaveValue(42);
		expect(modeFor('Design')).toHaveValue('excluded');
	});

	it('rejects negative and empty limits, then submits both rates including unlimited', async () => {
		const { options } = setup();
		const upload = screen.getByRole('spinbutton', { name: 'Upload (KB/s)' });
		const download = screen.getByRole('spinbutton', { name: 'Download (KB/s)' });
		expect(upload).toHaveValue(0);
		expect(download).toHaveValue(128);
		expect(upload).toHaveAccessibleDescription(/0 for unlimited/);
		for (const input of [upload, download]) {
			for (const value of ['-1', '']) {
				await fireEvent.input(input, { target: { value } });
				expect(input).toHaveAttribute('aria-invalid', 'true');
				expect(input).toHaveAccessibleDescription(/greater than or equal to 0/);
				expect(save()).toBeDisabled();
				await fireEvent.submit(screen.getByRole('form', { name: 'Bandwidth limits' }));
			}
			await fireEvent.input(input, { target: { value: '0' } });
		}
		expect(options.onBandwidthChange).not.toHaveBeenCalled();
		await fireEvent.input(upload, { target: { value: '64.5' } });
		await fireEvent.click(save());
		expect(options.onBandwidthChange).toHaveBeenCalledExactlyOnceWith({ uploadKbps: 64.5, downloadKbps: 0 });
		expect(await screen.findByText('Settings saved')).toBeInTheDocument();
	});
});

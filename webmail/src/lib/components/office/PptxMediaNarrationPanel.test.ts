import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import Panel, { type PptxMediaClip, type RecordingPermission } from './PptxMediaNarrationPanel.svelte';

vi.mock('$lib/i18n', () => ({ t: () => 'Close' }));

const webvtt = 'WEBVTT\n\n00:00.000 --> 00:02.000\nWelcome';
const audio: PptxMediaClip = {
	objectId: 7, name: 'Intro.wav', kind: 'audio', durationMs: 8250,
	startMs: 0, endMs: 8250, volume: 75000, muted: false, looping: false, autoplay: false
};
const video: PptxMediaClip = {
	...audio, objectId: 9, name: 'Demo.mp4', kind: 'video', durationMs: 16000, endMs: 12000,
	captions: { language: 'en', webvtt }
};

function setup(options: {
	clips?: PptxMediaClip[];
	permission?: RecordingPermission;
	readOnly?: boolean;
	revoked?: boolean;
} = {}) {
	const panelOptions = {
		slideId: 42, clips: [audio, video],
		onSave: vi.fn<(slideId: number, clips: PptxMediaClip[]) => Promise<void>>().mockResolvedValue(undefined),
		onRecord: vi.fn<(slideId: number, signal: AbortSignal) => Promise<void>>().mockResolvedValue(undefined),
		onExport: vi.fn().mockResolvedValue(undefined),
		...options
	};
	return { ...render(Panel, panelOptions), ...panelOptions };
}

const button = (name: string) => screen.getByRole('button', { name });
const trim = (end: 'start' | 'end') => screen.getByRole('spinbutton', { name: 'Trim ' + end + ' (s)' });
const input = (control: HTMLElement, value: string) => fireEvent.input(control, { target: { value } });

// jsdom omits the default activation click for native button key events.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	expect(control).toBeInstanceOf(HTMLButtonElement);
	control.focus();
	if (!await fireEvent.keyDown(control, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(control, { key })) return;
	await fireEvent.click(control);
}

describe('PPTX media and narration', () => {
	it('names the clip panel and wraps vertical tab navigation with a single tab stop', async () => {
		setup();
		const list = screen.getByRole('tablist', { name: 'Embedded clips' });
		expect(list).toHaveAttribute('aria-orientation', 'vertical');
		const [first, second] = within(list).getAllByRole('tab');
		expect(first).toHaveAccessibleName('Intro.wav Audio · 8.25 s');
		expect(first).toHaveAttribute('aria-controls', screen.getByRole('tabpanel').id);
		expect(first).toHaveAttribute('aria-selected', 'true');
		expect(second).toHaveAttribute('tabindex', '-1');
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
		expect(button('Save changes')).toBeDisabled();
		first.focus();
		for (const modifier of ['altKey', 'ctrlKey', 'metaKey', 'shiftKey', 'isComposing']) {
			expect(await fireEvent.keyDown(first, { key: 'ArrowDown', [modifier]: true })).toBe(true);
			expect(first).toHaveFocus();
			expect(first).toHaveAttribute('aria-selected', 'true');
		}
		await fireEvent.keyDown(first, { key: 'ArrowUp' });
		expect(second).toHaveFocus();
		expect(second).toHaveAttribute('tabindex', '0');
		expect(screen.getByRole('tabpanel')).toHaveAccessibleName('Demo.mp4 Video · 16 s');
		expect(screen.getByText('WebVTT · en')).toBeInTheDocument();
		await fireEvent.keyDown(second, { key: 'ArrowDown' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'End' });
		expect(second).toHaveFocus();
		await fireEvent.keyDown(second, { key: 'Home' });
		expect(first).toHaveFocus();
	});

	it('withholds media actions for invalid slide or clip IDs and discards the old draft', async () => {
		const { rerender, onSave } = setup({ permission: 'granted' });
		await input(trim('start'), '1');
		for (const slideId of [0, 1.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
			await rerender({ slideId });
			expect(screen.getByRole('alert')).toHaveTextContent('Media unavailable');
			expect(screen.queryByRole('button')).toBeNull();
		}
		for (const objectId of [0, -1, 1.5, 0x100000000, audio.objectId]) {
			await rerender({ slideId: 42, clips: [audio, { ...video, objectId }] });
			expect(screen.getByRole('alert')).toHaveTextContent('unique object ID');
			expect(screen.queryByRole('tab')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}
		await rerender({ clips: [audio, video] });
		expect(trim('start')).toHaveValue(0);
		expect(button('Record narration')).toBeEnabled();
		expect(onSave).not.toHaveBeenCalled();
	});

	it.each([
		{ startMs: null }, { endMs: '12000' }, { autoplay: 'false' }, { kind: 'unknown' },
		{ volume: null }, { volume: '75000' }, { name: null }, { captions: { language: 'en', webvtt: null } }
	])('blocks malformed clip settings before drafting %o', async change => {
		const malformed = { ...video, ...change } as unknown as PptxMediaClip;
		const { rerender, onSave } = setup({ clips: [audio, malformed], permission: 'granted' });
		expect(screen.getByRole('alert')).toHaveTextContent('Media unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ clips: [audio, video] });
		expect(button('Save changes')).toBeDisabled();
		expect(button('Export')).toBeEnabled();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('aborts recording when a refresh makes clip identity ambiguous', async () => {
		const { rerender, onRecord } = setup({ permission: 'granted' });
		const take = Promise.withResolvers<void>();
		onRecord.mockReturnValueOnce(take.promise);
		await fireEvent.click(button('Record narration'));
		await rerender({ clips: [audio, { ...video, objectId: audio.objectId }] });
		expect(onRecord.mock.calls[0][1].aborted).toBe(true);
		await rerender({ clips: [audio, video] });
		take.resolve();
		await take.promise;
		expect(screen.getByRole('status')).not.toHaveTextContent('Narration saved.');
	});

	it.each([-1, 0.5, 100001, Number.NaN])('blocks invalid volume %s even on an unselected clip', async volume => {
		const { onSave } = setup({ clips: [audio, { ...video, volume }], permission: 'granted' });
		expect(button('Record narration')).toBeDisabled();
		expect(button('Export')).toBeDisabled();
		await input(trim('start'), '1');
		expect(button('Save changes')).toBeDisabled();
		await fireEvent.click(button('Save changes'));
		expect(onSave).not.toHaveBeenCalled();
		const tab = screen.getByRole('tab', { name: /Demo/ });
		expect(tab).toHaveTextContent('Check volume');
		await fireEvent.click(tab);
		expect(screen.getByRole('slider')).toHaveAttribute('aria-invalid', 'true');
		await input(screen.getByRole('slider'), '0');
		expect(button('Save changes')).toBeEnabled();
		await input(screen.getByRole('slider'), '100000');
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith(42, [{ ...audio, startMs: 1000 }, { ...video, volume: 100000 }]);
	});

	it('keeps a volume repair when the host republishes the same nonfinite value', async () => {
		const clip = { ...audio, startMs: -0, volume: Number.NaN };
		const { rerender, onSave } = setup({ clips: [clip] });
		await input(screen.getByRole('slider'), '40000');
		expect(button('Save changes')).toBeEnabled();
		await rerender({ clips: [{ ...clip, startMs: 0 }] });
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith(42, [{ ...audio, volume: 40000 }]);
	});

	it('preserves individual edits while switching clips and saves exact source units', async () => {
		const { onSave } = setup();
		await input(trim('start'), '0.125');
		await input(trim('end'), '3.25');
		expect(screen.getByText('Playback length · 3.125 s')).toBeInTheDocument();
		const volume = screen.getByRole('slider', { name: 'Volume' });
		await input(volume, '40000');
		expect(volume).toHaveAttribute('aria-valuetext', '40%');
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Mute' }));
		expect(volume).toBeDisabled();
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Loop' }));
		await activate(screen.getByRole('tab', { name: /Demo/ }), ' ');
		expect(trim('end')).toHaveValue(12);
		expect(screen.getByRole('slider')).toBeEnabled();
		await fireEvent.click(screen.getByRole('checkbox', { name: 'Autoplay' }));
		expect(button('Export')).toBeDisabled();
		await activate(button('Save changes'), 'Enter');
		expect(onSave).toHaveBeenCalledExactlyOnceWith(42, [
			{ ...audio, startMs: 125, endMs: 3250, volume: 40000, muted: true, looping: true },
			{ ...video, autoplay: true }
		]);
		expect(audio.startMs).toBe(0);
		expect(video.autoplay).toBe(false);
		expect(screen.getByRole('status')).toHaveTextContent('Media changes saved.');
		expect(button('Save changes')).toBeDisabled();
		await input(trim('end'), '16');
		expect(button('Save changes')).toBeEnabled();
		await fireEvent.click(button('Discard changes'));
		expect(trim('end')).toHaveValue(12);
		expect(screen.getByRole('checkbox', { name: 'Autoplay' })).toBeChecked();
	});

	it.each([
		['-1', '1', /nonnegative/],
		['', '3', /nonnegative/],
		['0.0001', '4', /decimal places/],
		['1', '1', /after trim start/],
		['5', '2', /after trim start/],
		['0', '8.251', /exceeds the clip duration/]
	] as const)('blocks invalid trims from %s to %s across tabs', async (start, end, error) => {
		const { onSave } = setup();
		await input(trim('start'), start);
		await input(trim('end'), end);
		expect(screen.getByRole('alert')).toHaveTextContent(error);
		expect(trim('end')).toHaveAccessibleDescription(error);
		expect(trim('start')).toHaveAttribute('aria-invalid', 'true');
		await fireEvent.click(screen.getByRole('tab', { name: /Demo/ }));
		expect(button('Save changes')).toBeDisabled();
		await fireEvent.click(button('Save changes'));
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.click(button('Discard changes'));
		expect(button('Export')).toBeEnabled();
	});

	it('validates WebVTT and language before staging a new track', async () => {
		const { onSave } = setup();
		const attach = button('Attach captions');
		expect(attach).toHaveAttribute('aria-haspopup', 'dialog');
		await activate(attach, 'Enter');
		const dialog = screen.getByRole('dialog', { name: 'WebVTT captions' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		const track = within(dialog).getByRole('textbox', { name: 'WebVTT track' });
		const language = within(dialog).getByRole('textbox', { name: 'Language' });
		await input(track, 'bad header');
		expect(track).toHaveAccessibleDescription(/Start with WEBVTT/);
		await input(track, 'WEBVTT\n\nSome text');
		expect(track).toHaveAccessibleDescription(/timed cue/);
		await input(track, webvtt);
		await input(language, 'bad tag');
		expect(language).toHaveAttribute('aria-invalid', 'true');
		expect(button('Apply captions')).toBeDisabled();
		await input(language, 'en-US');
		await fireEvent.click(button('Apply captions'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByText('WebVTT · en-US')).toBeInTheDocument();
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledWith(42, [{ ...audio, captions: { language: 'en-US', webvtt } }, video]);
	});

	it('traps focus, cancels caption edits with Escape and restores the trigger', async () => {
		setup({ clips: [video] });
		const edit = button('Edit captions');
		await activate(edit, ' ');
		const dialog = screen.getByRole('dialog');
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(button('Apply captions')).toHaveFocus();
		const track = screen.getByRole('textbox', { name: 'WebVTT track' });
		expect(track).toHaveValue(webvtt);
		await input(track, webvtt + ' back');
		await fireEvent.keyDown(track, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(edit).toHaveFocus();
		expect(button('Save changes')).toBeDisabled();
		await fireEvent.click(edit);
		expect(screen.getByRole('textbox', { name: 'WebVTT track' })).toHaveValue(webvtt);
	});

	it('requires an explicit microphone grant even on a slide without clips', async () => {
		const { rerender, onRecord } = setup({ clips: [] });
		expect(screen.getByText(/No embedded audio/)).toBeInTheDocument();
		const record = button('Record narration');
		expect(record).toHaveAccessibleDescription(/Allow microphone access/);
		expect(record).toBeDisabled();
		await rerender({ permission: 'denied' });
		expect(record).toHaveAccessibleDescription(/access denied/);
		await fireEvent.click(record);
		expect(onRecord).not.toHaveBeenCalled();
		await rerender({ permission: 'granted' });
		expect(record).toBeEnabled();
		await fireEvent.click(record);
		expect(onRecord).toHaveBeenCalledOnce();
		expect(onRecord.mock.calls[0][0]).toBe(42);
		expect(onRecord.mock.calls[0][1].aborted).toBe(false);
		expect(screen.getByRole('status')).toHaveTextContent('Narration saved.');
	});

	it('keeps recording and selection through host clip updates before and after completion', async () => {
		const { rerender, onRecord } = setup({ permission: 'granted' });
		const take = Promise.withResolvers<void>();
		const narration = { ...audio, objectId: 11, name: 'Narration.wav' };
		onRecord.mockImplementationOnce(async () => {
			await rerender({ clips: [narration, audio, video] });
			await take.promise;
		});
		await fireEvent.click(screen.getByRole('tab', { name: /Demo/ }));
		await fireEvent.click(button('Record narration'));
		expect(await screen.findByRole('tab', { name: /Narration/ })).toBeInTheDocument();
		const signal = onRecord.mock.calls[0][1];
		expect(signal.aborted).toBe(false);
		expect(button('Cancel recording')).toBeEnabled();
		expect(button('Export')).toBeDisabled();
		expect(screen.getByRole('tab', { selected: true })).toHaveTextContent('Demo.mp4');
		take.resolve();
		expect(await screen.findByText('Narration saved.')).toBeInTheDocument();
		await rerender({ clips: [audio, video, narration] });
		expect(screen.getByRole('status')).toHaveTextContent('Narration saved.');
		expect(screen.getByRole('tab', { selected: true })).toHaveTextContent('Demo.mp4');
		expect(button('Record narration')).toBeEnabled();
		expect(signal.aborted).toBe(false);
	});

	it.each([{ slideId: 43 }, { readOnly: true }, { revoked: true }])(
		'aborts a take and resets selection on %o even if access returns before completion',
		async (change) => {
			const { rerender, onRecord } = setup({ permission: 'granted' });
			const take = Promise.withResolvers<void>();
			onRecord.mockReturnValueOnce(take.promise);
			await fireEvent.click(screen.getByRole('tab', { name: /Demo/ }));
			await fireEvent.click(button('Record narration'));
			await rerender(change);
			expect(onRecord.mock.calls[0][1].aborted).toBe(true);
			await rerender({ readOnly: false, revoked: false });
			expect(screen.getByRole('tab', { selected: true })).toHaveTextContent('Intro.wav');
			take.resolve();
			await take.promise;
			expect(screen.getByRole('status')).not.toHaveTextContent('Narration saved.');
		}
	);

	it('aborts an active take on microphone revocation and ignores late success', async () => {
		const { rerender, onRecord } = setup({ permission: 'granted' });
		const take = Promise.withResolvers<void>();
		onRecord.mockReturnValueOnce(take.promise);
		await fireEvent.click(button('Record narration'));
		const signal = onRecord.mock.calls[0][1];
		expect(signal.aborted).toBe(false);
		expect(button('Export')).toBeDisabled();
		await rerender({ permission: 'revoked' });
		expect(signal.aborted).toBe(true);
		expect(button('Record narration')).toBeDisabled();
		expect(button('Record narration')).toHaveAccessibleDescription(/access revoked/);
		take.resolve();
		await take.promise;
		expect(await screen.findByRole('button', { name: 'Record narration' })).toBeDisabled();
		expect(screen.getByRole('status')).not.toHaveTextContent('Narration saved.');
		expect(button('Export')).toBeEnabled();
	});

	it('keeps the new take active if a canceled take finishes late', async () => {
		const { onRecord, unmount } = setup({ permission: 'granted' });
		const first = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		onRecord.mockReturnValueOnce(first.promise).mockReturnValueOnce(next.promise);
		await fireEvent.click(button('Record narration'));
		await fireEvent.click(button('Cancel recording'));
		expect(onRecord.mock.calls[0][1].aborted).toBe(true);
		await fireEvent.click(button('Record narration'));
		first.resolve();
		await first.promise;
		expect(button('Cancel recording')).toBeEnabled();
		expect(button('Export')).toBeDisabled();
		unmount();
		expect(onRecord.mock.calls[1][1].aborted).toBe(true);
		next.resolve();
	});

	it('makes playback, narration and export inert in read-only mode', async () => {
		const { onRecord, onExport, onSave } = setup({ readOnly: true, permission: 'granted' });
		expect(screen.getByText('Read-only presentation')).toBeInTheDocument();
		for (const control of [trim('start'), trim('end'), screen.getByRole('slider'),
			...screen.getAllByRole('checkbox'), screen.getByRole('combobox'), ...screen.getAllByRole('button')]) {
			expect(control).toBeDisabled();
		}
		await fireEvent.click(button('Record narration'));
		await fireEvent.click(button('Export'));
		await fireEvent.click(button('Save changes'));
		expect(onRecord).not.toHaveBeenCalled();
		expect(onExport).not.toHaveBeenCalled();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('clears private drafts and the open dialog when presentation access is revoked', async () => {
		const { rerender } = setup();
		await input(trim('start'), '2');
		await fireEvent.click(button('Attach captions'));
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent(/revoked/);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Intro.wav')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ revoked: false });
		expect(trim('start')).toHaveValue(0);
		expect(button('Save changes')).toBeDisabled();
	});

	it('keeps trim and caption edits across equivalent refreshes and a delayed save echo', async () => {
		const { rerender, onSave } = setup();
		await input(trim('start'), '1');
		await fireEvent.click(button('Save changes'));
		expect(await screen.findByText('Media changes saved.')).toBeInTheDocument();
		await input(trim('start'), '2');
		await fireEvent.click(button('Attach captions'));
		await input(screen.getByRole('textbox', { name: 'WebVTT track' }), webvtt);
		await rerender({ clips: [{ ...audio }, { ...video }] });
		expect(screen.getByRole('textbox', { name: 'WebVTT track' })).toHaveValue(webvtt);
		await rerender({ clips: [{ ...audio, startMs: 1000 }, { ...video }] });
		await fireEvent.click(button('Apply captions'));
		expect(trim('start')).toHaveValue(2);
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenLastCalledWith(42, [
			{ ...audio, startMs: 2000, captions: { language: 'en', webvtt } }, video
		]);
	});

	it('keeps the save lock and uses the latest host clips when the save resolves', async () => {
		const { rerender, onSave, onExport } = setup();
		const save = Promise.withResolvers<void>();
		const normalized = { ...video, startMs: 1500 };
		onSave.mockImplementationOnce(async () => {
			await rerender({ clips: [audio, normalized] });
			await save.promise;
		});
		await fireEvent.click(screen.getByRole('tab', { name: /Demo/ }));
		await input(trim('start'), '1.49');
		await fireEvent.click(button('Save changes'));
		expect(trim('start')).toHaveValue(1.5);
		expect(trim('start')).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Saving changes…');
		expect(button('Export')).toBeDisabled();
		await fireEvent.click(button('Save changes'));
		await fireEvent.click(button('Export'));
		expect(onSave).toHaveBeenCalledOnce();
		expect(onExport).not.toHaveBeenCalled();
		save.resolve();
		expect(await screen.findByText('Media changes saved.')).toBeInTheDocument();
		expect(trim('start')).toHaveValue(1.5);
		expect(button('Export')).toBeEnabled();
		await rerender({ clips: [audio, { ...normalized }] });
		expect(screen.getByRole('status')).toHaveTextContent('Media changes saved.');
		expect(screen.getByRole('tab', { selected: true })).toHaveTextContent('Demo.mp4');
	});

	it('prevents duplicate saves and keeps failed drafts available for retry', async () => {
		const { onSave } = setup();
		const save = Promise.withResolvers<void>();
		onSave.mockReturnValueOnce(save.promise);
		await input(trim('start'), '1');
		await fireEvent.click(button('Save changes'));
		expect(trim('start')).toBeDisabled();
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledOnce();
		save.reject(new Error('private detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save. Try again.');
		expect(trim('start')).toHaveValue(1);
		await fireEvent.click(button('Save changes'));
		expect(onSave).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('sends the selected export format and announces the request', async () => {
		const { onExport } = setup();
		const select = screen.getByRole('combobox', { name: 'Export format' });
		expect(select).toHaveDisplayValue('PPTX copy');
		for (const [value, label] of [['pptx', 'PPTX copy'], ['pdf', 'PDF handout'], ['video', 'Video package']]) {
			await fireEvent.change(select, { target: { value } });
			expect(select).toHaveDisplayValue(label);
			await fireEvent.click(button('Export'));
			expect(onExport).toHaveBeenLastCalledWith(value);
			expect(screen.getByRole('status')).toHaveTextContent('Export requested.');
		}
		expect(onExport).toHaveBeenCalledTimes(3);
	});
});

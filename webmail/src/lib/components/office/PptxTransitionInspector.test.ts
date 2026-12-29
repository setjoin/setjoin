import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import PptxTransitionInspector, { type PptxTransition, type TransitionChange } from './PptxTransitionInspector.svelte';

const fade: PptxTransition = {
	effect: 'fade', variant: 'smooth', durationMs: 1200, sound: 'none', advanceAfterMs: null
};
const button = (name: string) => screen.getByRole('button', { name });
const tab = (name: string) => screen.getByRole('tab', { name });
const duration = () => screen.getByRole('spinbutton', { name: 'Duration (seconds)' });
const delay = () => screen.getByRole('spinbutton', { name: 'Delay (seconds)' });
const input = (field: HTMLElement, value: string) => fireEvent.input(field, { target: { value } });
const select = (name: string, value: string) =>
	fireEvent.change(screen.getByRole('combobox', { name }), { target: { value } });

// jsdom omits the browser's default button activation after key events.
async function activate(target: HTMLElement, key: 'Enter' | ' ') {
	expect(target).toBeInstanceOf(HTMLButtonElement);
	target.focus();
	expect(target).toHaveFocus();
	if (!await fireEvent.keyDown(target, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(target, { key })) return;
	await fireEvent.click(target);
}

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

describe('PptxTransitionInspector', () => {
	it('shows the current settings, labelled controls and a persistent polite status', () => {
		render(PptxTransitionInspector, { slideId: 3, value: fade, onSave: vi.fn() });
		expect(screen.getByRole('region', { name: 'Slide transition' })).toBeInTheDocument();
		const tabs = screen.getByRole('tablist', { name: 'Transition categories' });
		expect(within(tabs).getAllByRole('tab').map(item => item.textContent?.trim()))
			.toEqual(['Subtle', 'Exciting', 'Dynamic', 'Morph']);
		expect(tab('Subtle')).toHaveAttribute('aria-selected', 'true');
		const panel = screen.getByRole('tabpanel', { name: 'Subtle' });
		expect(tab('Subtle')).toHaveAttribute('aria-controls', panel.id);
		expect(button('Fade')).toHaveAttribute('aria-pressed', 'true');
		expect(screen.getByRole('combobox', { name: 'Fade variant' })).toHaveDisplayValue('Smooth');
		expect(duration()).toHaveValue(1.2);
		expect(screen.getByRole('slider')).toHaveAttribute('aria-valuetext', '1.2 seconds');
		expect(screen.getByRole('radio', { name: 'On click' })).toBeChecked();
		expect(screen.getByRole('combobox', { name: 'Sound' })).toHaveDisplayValue('No sound');
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Fade selected.');
	});

	it('roves focus across categories without editing and resets variants only on a new selection', async () => {
		const onSave = vi.fn();
		render(PptxTransitionInspector, { slideId: 7, value: fade, onSave });
		tab('Subtle').focus();
		for (const modifier of ['altKey', 'ctrlKey', 'metaKey', 'shiftKey', 'isComposing']) {
			expect(await fireEvent.keyDown(tab('Subtle'), { key: 'ArrowLeft', [modifier]: true })).toBe(true);
			expect(tab('Subtle')).toHaveFocus();
			expect(tab('Subtle')).toHaveAttribute('aria-selected', 'true');
		}
		await fireEvent.keyDown(tab('Subtle'), { key: 'ArrowLeft' });
		expect(tab('Morph')).toHaveFocus();
		expect(tab('Subtle')).toHaveAttribute('tabindex', '-1');
		expect(screen.getByRole('status')).toHaveTextContent('Fade selected.');
		await activate(button('Morph'), ' ');
		await select('Morph variant', 'characters');
		await activate(button('Morph'), 'Enter');
		expect(screen.getByRole('combobox', { name: 'Morph variant' })).toHaveValue('characters');
		await fireEvent.keyDown(tab('Morph'), { key: 'ArrowRight' });
		expect(tab('Subtle')).toHaveFocus();
		await fireEvent.keyDown(tab('Subtle'), { key: 'End' });
		expect(tab('Morph')).toHaveFocus();
		await fireEvent.keyDown(tab('Morph'), { key: 'Home' });
		expect(tab('Subtle')).toHaveFocus();
		await activate(tab('Exciting'), 'Enter');
		await fireEvent.click(button('Ripple'));
		expect(screen.getByRole('combobox', { name: 'Ripple variant' })).toHaveValue('center');
		await fireEvent.click(button('Dissolve'));
		expect(screen.queryByRole('combobox', { name: /variant/ })).toBeNull();
		await fireEvent.click(tab('Dynamic'));
		await fireEvent.click(button('Pan'));
		expect(screen.getByRole('combobox', { name: 'Pan direction' })).toHaveDisplayValue('Left');
		expect(onSave).not.toHaveBeenCalled();
	});

	it('saves direction, embedded sound and automatic timing in milliseconds, then switches to click', async () => {
		const onSave = vi.fn();
		render(PptxTransitionInspector, {
			slideId: 'intro', onSave, sounds: [{ relId: 'rId8', name: 'Chime' }]
		});
		await fireEvent.click(button('Push'));
		await select('Push direction', 'u');
		await input(screen.getByRole('slider'), '2.5');
		expect(duration()).toHaveValue(2.5);
		await select('Sound', 'play:rId8');
		await fireEvent.click(screen.getByRole('radio', { name: 'Automatically after' }));
		await input(delay(), '3.125');
		await activate(button('Save'), 'Enter');
		const transition = {
			effect: 'push', variant: 'u', durationMs: 2500, sound: { relId: 'rId8' }, advanceAfterMs: 3125
		};
		expect(onSave).toHaveBeenCalledWith({ slideId: 'intro', scope: 'slide', transition });
		expect(screen.getByRole('status')).toHaveTextContent('Transition saved.');
		await select('Sound', 'stopPrevious');
		await fireEvent.click(screen.getByRole('radio', { name: 'On click' }));
		expect(screen.queryByRole('spinbutton', { name: /Delay/ })).toBeNull();
		await fireEvent.click(button('Save'));
		expect(onSave).toHaveBeenLastCalledWith({
			slideId: 'intro', scope: 'slide', transition: { ...transition, sound: 'stopPrevious', advanceAfterMs: null }
		});
	});

	it('keeps drafts and save announcements when a controlled parent replaces the value', async () => {
		const pending = Promise.withResolvers<void>();
		let parentValue: PptxTransition = { ...fade, sound: { relId: 'rId8' } };
		const { rerender } = render(PptxTransitionInspector, {
			slideId: 1, value: parentValue, sounds: [{ relId: 'rId8', name: 'Chime' }],
			onSave: async ({ scope, transition }: TransitionChange): Promise<void> => {
				parentValue = structuredClone(transition);
				if (scope === 'slide') {
					await rerender({ value: parentValue });
					await pending.promise;
				}
			}
		});
		await input(duration(), '2.5');
		await rerender({ value: structuredClone(parentValue) });
		expect(duration()).toHaveValue(2.5);
		await fireEvent.click(button('Save'));
		expect(button('Save')).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Saving transition');
		pending.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Transition saved.'));
		await rerender({ value: structuredClone(parentValue) });
		expect(screen.getByRole('status')).toHaveTextContent('Transition saved.');

		await input(duration(), '3');
		await fireEvent.click(button('Apply to all'));
		await fireEvent.click(button('Apply to all slides'));
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Transition applied to all slides.'));
		await rerender({ value: parentValue });
		expect(screen.getByRole('status')).toHaveTextContent('Transition applied to all slides.');
		await input(duration(), '4');
		await fireEvent.click(button('Cancel'));
		expect(duration()).toHaveValue(3);
		await rerender({ value: fade });
		expect(duration()).toHaveValue(1.2);
	});

	it('blocks empty or out-of-range duration and accepts both endpoints', async () => {
		const onSave = vi.fn();
		render(PptxTransitionInspector, { slideId: 1, value: fade, onSave });
		for (const value of ['', '0', '0.09', '10.01', '1.2345', '1.00000000000000001', '1e0']) {
			await input(duration(), value);
			expect(duration()).toHaveAttribute('aria-invalid', 'true');
			expect(duration()).toHaveAccessibleDescription(/0.1 to 10.0 seconds/);
			expect(button('Apply to all')).toBeDisabled();
			expect(button('Save')).toBeDisabled();
			await fireEvent.click(button('Save'));
		}
		expect(onSave).not.toHaveBeenCalled();
		await input(duration(), '2.500');
		expect(screen.getByRole('slider')).toHaveAttribute('aria-valuetext', '2.5 seconds');
		for (const value of ['0.1', '1.125', '10']) {
			await input(duration(), value);
			expect(screen.getByRole('slider')).toHaveValue(value);
			await fireEvent.click(button('Save'));
			expect(onSave).toHaveBeenLastCalledWith({
				slideId: 1, scope: 'slide', transition: { ...fade, durationMs: Number(value) * 1000 }
			});
		}
	});

	it('validates delay only for automatic advance and preserves zero', async () => {
		const onSave = vi.fn();
		render(PptxTransitionInspector, { slideId: 4, value: { ...fade, advanceAfterMs: 0 }, onSave });
		expect(delay()).toHaveValue(0);
		for (const value of ['', '-1', '-0.0001', '86400.001', '86400.000000000001']) {
			await input(delay(), value);
			expect(delay()).toHaveAttribute('aria-invalid', 'true');
			expect(delay()).toHaveAccessibleDescription(/86,400 seconds/);
			expect(button('Save')).toBeDisabled();
		}
		await fireEvent.click(screen.getByRole('radio', { name: 'On click' }));
		expect(button('Save')).toBeEnabled();
		await fireEvent.click(screen.getByRole('radio', { name: 'Automatically after' }));
		for (const value of ['-0', '0']) {
			await input(delay(), value);
			await fireEvent.click(button('Save'));
			expect(onSave).toHaveBeenLastCalledWith({ slideId: 4, scope: 'slide', transition: { ...fade, advanceAfterMs: 0 } });
		}
	});

	it('traps focus and requires explicit confirmation for the whole deck', async () => {
		const onSave = vi.fn();
		const onCancel = vi.fn();
		render(PptxTransitionInspector, { slideId: 1, value: fade, onSave, onCancel });
		await select('Fade variant', 'thruBlk');
		const apply = button('Apply to all');
		await activate(apply, ' ');
		const dialog = screen.getByRole('dialog', { name: 'Apply to all slides?' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(button('Apply to all slides')).toHaveFocus();
		await fireEvent.keyDown(button('Apply to all slides'), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(apply).toHaveFocus();
		await fireEvent.click(apply);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
		expect(onSave).not.toHaveBeenCalled();
		expect(onCancel).not.toHaveBeenCalled();
		await fireEvent.click(apply);
		await activate(button('Apply to all slides'), 'Enter');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onSave).toHaveBeenCalledExactlyOnceWith({
			slideId: 1, scope: 'all', transition: { ...fade, variant: 'thruBlk' }
		});
		expect(screen.getByRole('status')).toHaveTextContent('Transition applied to all slides.');
	});

	it('discards unsaved edits and protects read-only and revoked slides', async () => {
		const onSave = vi.fn();
		const onCancel = vi.fn();
		const { rerender } = render(PptxTransitionInspector, { slideId: 2, value: fade, onSave, onCancel });
		await fireEvent.click(button('Wipe'));
		await input(duration(), '2');
		await fireEvent.click(button('Cancel'));
		expect(onCancel).toHaveBeenCalledOnce();
		expect(duration()).toHaveValue(1.2);
		expect(button('Fade')).toHaveAttribute('aria-pressed', 'true');
		await rerender({ readOnly: true });
		expect(screen.getByRole('status')).toHaveTextContent('read-only');
		for (const control of [tab('Morph'), button('Push'), duration(), button('Save'), button('Apply to all')]) {
			expect(control).toBeDisabled();
		}
		await fireEvent.click(button('Save'));
		await rerender({ readOnly: false });
		await fireEvent.click(button('Apply to all'));
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		await rerender({ revoked: true });
		expect(screen.getByRole('status')).toHaveTextContent('revoked');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('slider')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
		expect(onSave).not.toHaveBeenCalled();
	});

	it('withholds transition edits for invalid slide IDs and recovers on a valid slide', async () => {
		const onSave = vi.fn();
		const { rerender } = render(PptxTransitionInspector, { slideId: 3, value: fade, onSave });
		await fireEvent.click(button('Apply to all'));
		for (const slideId of [NaN, Infinity, 1.5, 0, '', ' intro ']) {
			await rerender({ slideId });
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
			expect(screen.queryByRole('button', { name: 'Apply to all' })).toBeNull();
		}
		expect(onSave).not.toHaveBeenCalled();
		await rerender({ slideId: 'intro' });
		await fireEvent.click(button('Save'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith({ slideId: 'intro', scope: 'slide', transition: fade });
	});

	it('keeps unknown transitions intact and requires a valid sound selection', async () => {
		const onSave = vi.fn();
		const { rerender } = render(PptxTransitionInspector, { slideId: 3, value: 'unknown', onSave });
		expect(screen.getByRole('status')).toHaveTextContent('will be preserved');
		expect(screen.queryByRole('button', { name: 'Apply to all' })).toBeNull();
		await rerender({ value: { ...fade, sound: { relId: 'missing' } } });
		expect(screen.getByRole('status')).toHaveTextContent('sound is unavailable');
		expect(button('Save')).toBeDisabled();
		await select('Sound', 'none');
		expect(button('Save')).toBeEnabled();
	});

	it.each([
		{ effect: ['fade'] }, { variant: ['smooth'] }, { durationMs: '1200' }, { advanceAfterMs: undefined },
		{ sound: 'play:rId8' }, { sound: { relId: ['rId8'] } }, { sound: null }
	])('preserves malformed transition fields instead of coercing them into a draft %o', change => {
		render(PptxTransitionInspector, {
			slideId: 3, value: { ...fade, ...change } as unknown as PptxTransition,
			sounds: [{ relId: 'rId8', name: 'Chime' }], onSave: vi.fn()
		});
		expect(screen.getByRole('status')).toHaveTextContent('will be preserved');
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Apply to all' })).toBeNull();
	});

	it('requires a unique nonblank relationship for an embedded sound', async () => {
		const onSave = vi.fn();
		const sound = { relId: 'rId8', name: 'Chime' };
		const { rerender } = render(PptxTransitionInspector, {
			slideId: 3, value: { ...fade, sound: { relId: sound.relId } }, onSave,
			sounds: [sound, { ...sound, name: 'Bell' }, { relId: '', name: 'Blank' }]
		});
		expect(screen.getByRole('status')).toHaveTextContent('sound is unavailable');
		expect(button('Save')).toBeDisabled();
		expect(button('Apply to all')).toBeDisabled();
		expect(screen.queryByRole('option', { name: 'Blank' })).toBeNull();
		await rerender({ sounds: [sound] });
		await fireEvent.click(button('Save'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith({
			slideId: 3, scope: 'slide', transition: { ...fade, sound: { relId: sound.relId } }
		});
	});

	it('blocks duplicate saves, reports failure without exposing details and isolates late results', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const onSave = vi.fn().mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const { rerender } = render(PptxTransitionInspector, { slideId: 1, value: fade, onSave });
		await input(duration(), '3');
		await fireEvent.click(button('Save'));
		expect(screen.getByRole('status')).toHaveTextContent('Saving');
		expect(button('Save')).toBeDisabled();
		await fireEvent.click(button('Save'));
		expect(onSave).toHaveBeenCalledOnce();
		first.reject(new Error('internal detail'));
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Try again'));
		expect(screen.queryByText(/internal detail/)).toBeNull();
		expect(duration()).toHaveValue(3);
		await fireEvent.click(button('Save'));
		await rerender({ slideId: 2 });
		expect(duration()).toHaveValue(1.2);
		second.resolve();
		await second.promise;
		expect(screen.getByRole('status')).toHaveTextContent('Fade selected.');
		expect(button('Save')).toBeEnabled();
	});

	it('tracks reduced motion changes without modifying the slide and unregisters on close', async () => {
		const media = {
			matches: true,
			addEventListener: vi.fn<(event: string, handler: () => void) => void>(),
			removeEventListener: vi.fn()
		};
		const matchMedia = vi.fn(() => media);
		vi.stubGlobal('matchMedia', matchMedia);
		const onSave = vi.fn();
		const { unmount } = render(PptxTransitionInspector, { slideId: 6, value: fade, onSave });
		expect(matchMedia).toHaveBeenCalledWith('(prefers-reduced-motion: reduce)');
		expect(screen.getByText(/Reduced motion is on/)).toBeInTheDocument();
		const refresh = media.addEventListener.mock.calls[0][1];
		media.matches = false;
		refresh();
		await waitFor(() => expect(screen.queryByText(/Reduced motion is on/)).toBeNull());
		expect(duration()).toHaveValue(1.2);
		expect(onSave).not.toHaveBeenCalled();
		unmount();
		expect(media.removeEventListener).toHaveBeenCalledWith('change', refresh);
	});
});

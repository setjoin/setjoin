import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import PptxAnimationTimeline, { type AnimationStep } from './PptxAnimationTimeline.svelte';

const targets = [{ id: 7, label: 'Title' }, { id: 12, label: 'Chart' }];
const title: AnimationStep = {
	targetId: 7, effect: 'entrance', trigger: 'on-click', durationMs: 500, delayMs: 0,
};
const chart: AnimationStep = {
	targetId: 12, effect: 'emphasis', trigger: 'after-previous', durationMs: 300, delayMs: 50,
};

function setup(steps: AnimationStep[] = [title, chart], readOnly = false) {
	const onChange = vi.fn<(next: AnimationStep[]) => void>();
	const props = { steps, targets, readOnly, onChange };
	return { ...render(PptxAnimationTimeline, { props }), props, onChange };
}

const button = (name: string) => screen.getByRole('button', { name });
const rows = () => within(screen.getByRole('list', { name: 'Animation steps' })).getAllByRole('button');
const duration = () => screen.getByRole('spinbutton', { name: 'Duration (ms)' });
const delay = () => screen.getByRole('spinbutton', { name: 'Delay (ms)' });
const status = () => screen.getByRole('status');

// jsdom needs the native activation click after an uncancelled key event.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	expect(control).toBeInstanceOf(HTMLButtonElement);
	control.focus();
	expect(control).toHaveFocus();
	if (!await fireEvent.keyDown(control, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(control, { key })) return;
	await fireEvent.click(control);
}

afterEach(() => {
	vi.useRealTimers();
});

describe('PPTX animation timeline', () => {
	it('names the region, ordered steps, selected editor and live status', async () => {
		setup();
		expect(screen.getByRole('region', { name: 'Animation timeline' })).toBeInTheDocument();
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(rows()[0]).toHaveAccessibleName(/1 Title Entrance · On click 500 ms/);
		expect(rows()[1]).toHaveAccessibleName(/2 Chart Emphasis · After previous 300 ms \(\+50 ms\)/);
		expect(rows()[0]).toHaveAttribute('aria-pressed', 'true');
		expect(rows()[0]).toHaveAttribute('aria-controls', screen.getByRole('group', { name: 'Step 1 · Title' }).id);
		expect(status()).toHaveAttribute('aria-live', 'polite');
		expect(status()).toHaveAttribute('aria-atomic', 'true');
		expect(button('Move up')).toBeDisabled();
		await activate(rows()[1], ' ');
		expect(button('Move down')).toBeDisabled();
		expect(screen.getByLabelText('Effect category')).toHaveValue('emphasis');
		expect(screen.getByLabelText('Trigger')).toHaveValue('after-previous');
		expect(duration()).toHaveValue(300);
		expect(delay()).toHaveValue(50);
	});

	it('adds the chosen object and emits independent snapshots of edited steps', async () => {
		const { props, onChange } = setup([]);
		expect(screen.getByText('No animations on this slide.')).toBeInTheDocument();
		expect(button('Preview sequence')).toBeDisabled();
		await fireEvent.change(screen.getByLabelText('Target object'), { target: { value: '12' } });
		await activate(button('Add animation'), 'Enter');
		expect(rows()[0]).toHaveFocus();
		await fireEvent.change(screen.getByLabelText('Effect category'), { target: { value: 'motion-path' } });
		await fireEvent.change(screen.getByLabelText('Trigger'), { target: { value: 'with-previous' } });
		await fireEvent.input(duration(), { target: { value: '850' } });
		await fireEvent.input(delay(), { target: { value: '25' } });
		expect(rows()[0]).toHaveTextContent('Motion path · With previous');
		expect(onChange).toHaveBeenNthCalledWith(1, [{ ...title, targetId: 12 }]);
		expect(onChange).toHaveBeenLastCalledWith([{
			targetId: 12, effect: 'motion-path', trigger: 'with-previous', durationMs: 850, delayMs: 25,
		}]);
		expect(props.steps).toEqual([]);
		await fireEvent.click(button('Delete step'));
		expect(onChange).toHaveBeenLastCalledWith([]);
		expect(button('Add animation')).toHaveFocus();
	});

	it('keeps selection and focus on the moved step and its successor after deletion', async () => {
		const { onChange, props } = setup();
		await fireEvent.click(button('Move down'));
		expect(onChange).toHaveBeenLastCalledWith([chart, title]);
		expect(rows()[1]).toHaveFocus();
		expect(rows()[1]).toHaveAttribute('aria-pressed', 'true');
		expect(status()).toHaveTextContent('Moved to step 2 of 2.');
		await fireEvent.click(button('Move up'));
		expect(onChange).toHaveBeenLastCalledWith([title, chart]);
		await fireEvent.click(button('Delete step'));
		expect(onChange).toHaveBeenLastCalledWith([chart]);
		expect(rows()[0]).toHaveFocus();
		expect(rows()[0]).toHaveTextContent('Chart');
		expect(props.steps).toEqual([title, chart]);
	});

	it('roves focus with arrows and Home/End, and reorders with Alt+Arrow', async () => {
		const { onChange } = setup();
		const [first, last] = rows();
		first.focus();
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		expect(last).toHaveFocus();
		expect(first).toHaveAttribute('tabindex', '-1');
		await fireEvent.keyDown(last, { key: 'Home' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'End' });
		expect(last).toHaveFocus();
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.keyDown(last, { key: 'ArrowUp', altKey: true });
		expect(onChange).toHaveBeenLastCalledWith([chart, title]);
		expect(rows()[0]).toHaveFocus();
		await fireEvent.keyDown(rows()[0], { key: 'ArrowUp', altKey: true });
		expect(onChange).toHaveBeenCalledOnce();
	});

	it('withholds invalid drafts across selection changes and accepts both timing boundaries', async () => {
		const { onChange } = setup();
		for (const value of ['', '0', '1.5', '600001']) {
			await fireEvent.input(duration(), { target: { value } });
			expect(duration()).toHaveAttribute('aria-invalid', 'true');
			expect(duration()).toHaveAccessibleDescription('Enter a whole number from 1 to 600000 ms.');
		}
		await fireEvent.click(rows()[1]);
		for (const value of ['-1', '0.5', '3600001']) {
			await fireEvent.input(delay(), { target: { value } });
			expect(delay()).toHaveAccessibleDescription('Enter a whole number from 0 to 3600000 ms.');
		}
		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(button('Preview sequence')).toBeDisabled();
		expect(button('Add animation')).toBeDisabled();
		await fireEvent.input(delay(), { target: { value: '3600000' } });
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.click(rows()[0]);
		await fireEvent.input(duration(), { target: { value: '1' } });
		expect(onChange).toHaveBeenLastCalledWith([{ ...title, durationMs: 1 }, { ...chart, delayMs: 3600000 }]);
		await fireEvent.input(duration(), { target: { value: '600000' } });
		expect(onChange).toHaveBeenLastCalledWith([{ ...title, durationMs: 600000 }, { ...chart, delayMs: 3600000 }]);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button('Preview sequence')).toBeEnabled();
	});

	it('rejects fractional milliseconds that round into range before publishing', async () => {
		const { onChange } = setup();
		await fireEvent.input(duration(), { target: { value: '600000.00000000001' } });
		expect(duration()).toHaveAttribute('aria-invalid', 'true');
		await fireEvent.input(delay(), { target: { value: '1e-999' } });
		expect(delay()).toHaveAttribute('aria-invalid', 'true');
		await fireEvent.input(duration(), { target: { value: '6.0e5' } });
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.input(delay(), { target: { value: '10e-1' } });
		expect(onChange).toHaveBeenCalledExactlyOnceWith([{ ...title, durationMs: 600000, delayMs: 1 }, chart]);
	});

	it('prevents adding beyond the slide limit and rejects unavailable targets', async () => {
		const { onChange, rerender, props } = setup(Array.from({ length: 256 }, () => ({ ...title })));
		expect(screen.getByText(/up to 256 steps/)).toBeInTheDocument();
		expect(screen.getByText('Add animation')).toBeDisabled();
		await rerender({ ...props, steps: [title], targets: [] });
		expect(rows()[0]).toHaveTextContent('Missing object');
		expect(button('Add animation')).toBeDisabled();
		expect(button('Preview sequence')).toBeDisabled();
		expect(onChange).not.toHaveBeenCalled();
	});

	it.each([{ trigger: ['on-click'] }, { effect: ['entrance'] }])(
		'blocks preview and publication of a coerced animation key %o', async change => {
			const { onChange } = setup([title, { ...chart, ...change } as unknown as AnimationStep]);
			expect(button('Preview sequence')).toBeDisabled();
			expect(rows()[1]).toHaveTextContent('Check step');
			await fireEvent.input(duration(), { target: { value: '600' } });
			expect(onChange).not.toHaveBeenCalled();
		}
	);

	it('withholds ambiguous animation targets until their IDs are unique again', async () => {
		const { rerender, onChange } = setup();
		await rerender({ targets: [...targets, { id: title.targetId, label: 'Other title' }] });
		expect(rows()[0]).toHaveTextContent('Missing object');
		expect(screen.getByLabelText('Target object')).toHaveDisplayValue('Chart');
		expect(button('Preview sequence')).toBeDisabled();
		await fireEvent.input(duration(), { target: { value: '600' } });
		expect(onChange).not.toHaveBeenCalled();
		await rerender({ targets });
		expect(button('Preview sequence')).toBeEnabled();
		await fireEvent.input(duration(), { target: { value: '700' } });
		expect(onChange).toHaveBeenCalledExactlyOnceWith([{ ...title, durationMs: 700 }, chart]);
	});

	it('previews overlapping steps, relative delays and subsequent clicks without mutating', async () => {
		vi.useFakeTimers();
		const { onChange } = setup([
			{ ...title, delayMs: 10 },
			{ ...chart, trigger: 'with-previous', durationMs: 100 },
			{ ...title, trigger: 'after-previous', delayMs: 5, durationMs: 50 },
			{ ...chart, effect: 'exit', trigger: 'on-click', delayMs: 0 },
		]);
		await activate(button('Preview sequence'), 'Enter');
		expect(status()).toHaveTextContent('Preview delayed.');
		expect(button('Delete step')).toBeDisabled();
		await vi.advanceTimersByTimeAsync(10);
		expect(rows()[0]).toHaveAttribute('aria-current', 'step');
		expect(rows()[1]).not.toHaveAttribute('aria-current');
		await vi.advanceTimersByTimeAsync(50);
		expect(status()).toHaveTextContent('Playing 1. Title, 2. Chart');
		await vi.advanceTimersByTimeAsync(100);
		expect(rows()[1]).not.toHaveAttribute('aria-current');
		expect(rows()[2]).not.toHaveAttribute('aria-current');
		await vi.advanceTimersByTimeAsync(5);
		expect(status()).toHaveTextContent('Playing 1. Title, 3. Title');
		await vi.advanceTimersByTimeAsync(345);
		expect(status()).toHaveTextContent('Waiting for a click at step 4.');
		await activate(button('Next click'), ' ');
		expect(status()).toHaveTextContent('Playing 4. Chart');
		expect(button('Stop preview')).toHaveFocus();
		await vi.advanceTimersByTimeAsync(300);
		expect(status()).toHaveTextContent('Preview complete.');
		expect(button('Delete step')).toBeEnabled();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('allows read-only inspection and Escape to stop preview while blocking edits', async () => {
		vi.useFakeTimers();
		const { onChange } = setup([title, chart], true);
		expect(status()).toHaveTextContent('Read only.');
		for (const control of screen.getAllByRole('combobox')) expect(control).toBeDisabled();
		expect(duration()).toBeDisabled();
		expect(delay()).toBeDisabled();
		for (const name of ['Move up', 'Move down', 'Delete step', 'Add animation']) {
			expect(button(name)).toBeDisabled();
			await fireEvent.click(button(name));
		}
		await fireEvent.keyDown(rows()[0], { key: 'ArrowDown', altKey: true });
		await fireEvent.input(duration(), { target: { value: '42' } });
		await fireEvent.click(rows()[1]);
		await fireEvent.click(rows()[0]);
		expect(duration()).toHaveValue(500);
		await fireEvent.click(button('Preview sequence'));
		expect(rows()[0]).toHaveAttribute('aria-current', 'step');
		await fireEvent.keyDown(rows()[0], { key: 'Escape' });
		expect(button('Preview sequence')).toHaveFocus();
		await vi.advanceTimersByTimeAsync(1000);
		expect(rows()[1]).not.toHaveAttribute('aria-current');
		expect(onChange).not.toHaveBeenCalled();
	});

	it('discards invalid edits on permission loss and clears active preview on revocation', async () => {
		vi.useFakeTimers();
		const { rerender, props, onChange } = setup();
		await fireEvent.input(duration(), { target: { value: '0' } });
		await rerender({ ...props, readOnly: true });
		expect(duration()).toHaveValue(500);
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.click(button('Preview sequence'));
		await rerender({ ...props, revoked: true });
		expect(status()).toHaveTextContent('Access revoked.');
		expect(screen.queryByText('Title')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await vi.advanceTimersByTimeAsync(1000);
		await rerender({ ...props, revoked: false, steps: [chart] });
		expect(rows()).toHaveLength(1);
		expect(rows()[0]).toHaveTextContent('Chart');
		expect(button('Preview sequence')).toBeEnabled();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('cancels pending preview timers on replacement and unmount', async () => {
		vi.useFakeTimers();
		const { rerender, props, unmount } = setup();
		await fireEvent.click(button('Preview sequence'));
		// Flush Svelte's zero-delay event cleanup before counting preview timers.
		await vi.advanceTimersByTimeAsync(0);
		expect(vi.getTimerCount()).toBeGreaterThan(0);
		await rerender({ ...props, steps: [{ ...chart, trigger: 'after-previous' }] });
		expect(vi.getTimerCount()).toBe(0);
		expect(button('Preview sequence')).toBeEnabled();
		await fireEvent.click(button('Preview sequence'));
		await vi.advanceTimersByTimeAsync(50);
		expect(status()).toHaveTextContent('Playing 1. Chart');
		unmount();
		expect(vi.getTimerCount()).toBe(0);
	});
});

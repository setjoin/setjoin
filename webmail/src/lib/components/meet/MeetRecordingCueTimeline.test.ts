import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { registerEscapeLayer } from '$lib/actions/focusTrap';
import { setLocale } from '$lib/i18n';
import MeetRecordingCueTimeline, { type RecordingCue } from './MeetRecordingCueTimeline.svelte';
import timelineSource from './MeetRecordingCueTimeline.svelte?raw';

type Props = ComponentProps<typeof MeetRecordingCueTimeline>;
const cues = [
	{ atUs: 14_000_000, kind: 'doc', label: 'Minutes' },
	{ atUs: 0, kind: 'chapter', label: 'Opening' },
	{ atUs: 2_000_000, kind: 'slide', label: 'Agenda' },
	{ atUs: 8_000_123, kind: 'sheet', label: 'Budget' },
	{ atUs: 8_000_123, kind: 'chapter', label: 'Finance' },
] as const satisfies readonly RecordingCue[];

function setup(overrides: Partial<Props> = {}) {
	const onSeek = vi.fn<(atUs: number) => void>();
	const view = render(MeetRecordingCueTimeline, {
		props: { durationUs: 20_000_000, currentUs: 3_000_000, cues, ...overrides, onSeek },
	});
	return { ...view, onSeek, slider: screen.getByRole('slider') };
}

const button = (name: RegExp) => screen.getByRole('button', { name });

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Meet recording cue timeline', () => {
	it('overrides the desktop cue button height at equal specificity on touch and narrow screens', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(timelineSource.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const desktop = rules.findIndex(rule => rule instanceof CSSStyleRule && rule.selectorText === '.track :global(button)');
		const touch = rules.find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(pointer: coarse), (max-width: 767px)');
		expect(desktop).toBeGreaterThanOrEqual(0);
		expect(touch && rules.indexOf(touch)).toBeGreaterThan(desktop);
		const targets = touch && Array.from(touch.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === 'input, .track :global(button)');
		expect(targets?.style.minHeight).toBe('var(--touch-target-min)');
		expect(targets?.style.minWidth).toBe('var(--touch-target-min)');
	});

	it('tracks both lanes at exact cue boundaries, including backward playback', async () => {
		const { slider, rerender, onSeek } = setup();
		expect(screen.getByRole('region', { name: 'Recording timeline' })).toBeVisible();
		expect(slider).toHaveAccessibleName('Playback position');
		expect(slider).toHaveAccessibleDescription(/Enter to seek/);
		expect(slider).toHaveAttribute('aria-valuetext', '00:03 of 00:20, Chapter Opening, Slide Agenda');
		expect(screen.getByText('00:03 / 00:20')).toBeVisible();
		expect(within(screen.getByRole('list', { name: 'Office cues' })).getAllByRole('button'))
			.toEqual([button(/Slide Agenda/), button(/Sheet Budget/), button(/Document Minutes/)]);
		await rerender({ currentUs: 8_000_122 });
		expect(button(/Agenda/)).toHaveAttribute('aria-current', 'time');
		await rerender({ currentUs: 8_000_123 });
		expect(button(/Agenda/)).not.toHaveAttribute('aria-current');
		expect(button(/Budget/)).toHaveAttribute('aria-current', 'time');
		expect(button(/Finance/)).toHaveAttribute('aria-current', 'time');
		await rerender({ currentUs: 19_000_000 });
		expect(button(/Minutes/)).toHaveAttribute('aria-current', 'time');
		expect(button(/Finance/)).toHaveAttribute('aria-current', 'time');
		await rerender({ currentUs: 0 });
		expect(button(/Opening/)).toHaveAttribute('aria-current', 'time');
		expect(slider).toHaveAttribute('aria-valuetext', '00:00 of 00:20, Chapter Opening');
		expect(onSeek).not.toHaveBeenCalled();
	});

	it('seeks directly from markers and native range input with microsecond precision', async () => {
		const { slider, onSeek, rerender } = setup();
		await fireEvent.click(button(/00:08 Sheet Budget/));
		expect(button(/Agenda/)).toHaveAttribute('aria-current', 'time');
		await rerender({ currentUs: 8_000_123 });
		expect(slider).toHaveValue('8000123');
		await fireEvent.click(button(/Chapter Opening/));
		await fireEvent.input(slider, { target: { value: '12345678' } });
		expect(onSeek.mock.calls).toEqual([[8_000_123], [0], [12_345_678]]);
		expect(slider).toHaveValue('8000123');
		await rerender({ currentUs: 12_345_678 });
		expect(slider).toHaveValue('12345678');
	});

	it('previews keyboard movement and commits a bounded position with Enter', async () => {
		const { slider, onSeek, rerender } = setup();
		const press = (key: string) => fireEvent.keyDown(slider, { key });
		slider.focus();
		expect(await press('ArrowRight')).toBe(false);
		await press('ArrowRight');
		expect(slider).toHaveValue('13000000');
		expect(slider).toHaveAttribute('aria-valuetext', 'Preview, 00:13 of 00:20, Chapter Finance, Sheet Budget');
		await rerender({ currentUs: 4_000_000 });
		await press('ArrowLeft');
		expect(slider).toHaveValue('8000000');
		expect(onSeek).not.toHaveBeenCalled();
		expect(await press('Enter')).toBe(false);
		expect(slider).toHaveValue('4000000');
		await press('End');
		await press('ArrowRight');
		await press('Enter');
		await press('Home');
		await press('ArrowLeft');
		await press('Enter');
		expect(onSeek.mock.calls).toEqual([[8_000_000], [20_000_000], [0]]);
		expect(slider).toHaveFocus();
	});

	it('previews bounded page steps without a native seek until Enter', async () => {
		const { slider, onSeek } = setup({ durationUs: 50_000_000 });
		const press = (key: string) => fireEvent.keyDown(slider, { key });
		expect(await press('PageDown')).toBe(false);
		expect(slider).toHaveValue('0');
		await press('Escape');
		expect(slider).toHaveValue('3000000');
		expect(await press('PageUp')).toBe(false);
		expect(slider).toHaveValue('33000000');
		await press('PageUp');
		expect(slider).toHaveValue('50000000');
		await press('PageDown');
		expect(slider).toHaveValue('20000000');
		expect(onSeek).not.toHaveBeenCalled();
		await press('Enter');
		expect(onSeek).toHaveBeenCalledExactlyOnceWith(20_000_000);
		expect(slider).toHaveValue('3000000');
	});

	it('consumes Escape only while cancelling a preview inside an overlay', async () => {
		const { slider, onSeek } = setup();
		const close = vi.fn();
		const unregister = registerEscapeLayer(close);
		try {
			await fireEvent.keyDown(slider, { key: 'End' });
			expect(await fireEvent.keyDown(slider, { key: 'Escape' })).toBe(false);
			expect(slider).toHaveValue('3000000');
			expect(onSeek).not.toHaveBeenCalled();
			expect(close).not.toHaveBeenCalled();
			await fireEvent.keyDown(slider, { key: 'Escape' });
			expect(close).toHaveBeenCalledOnce();
		} finally {
			unregister();
		}
	});

	it('cancels a preview on blur and leaves other shortcuts alone', async () => {
		const { slider, onSeek } = setup();
		await fireEvent.keyDown(slider, { key: 'Home' });
		await fireEvent.blur(slider);
		expect(await fireEvent.keyDown(slider, { key: 'Tab' })).toBe(true);
		expect(await fireEvent.keyDown(slider, { key: 'ArrowLeft', altKey: true })).toBe(true);
		expect(await fireEvent.keyDown(slider, { key: 'Enter', isComposing: true })).toBe(true);
		await fireEvent.keyDown(document.body, { key: 'End' });
		expect(slider).toHaveValue('3000000');
		expect(onSeek).not.toHaveBeenCalled();
	});

	it('bounds a pending seek after a duration change and drops it when playback is unavailable', async () => {
		const { slider, onSeek, rerender } = setup();
		await fireEvent.keyDown(slider, { key: 'End' });
		await rerender({ durationUs: 5_000_000 });
		expect(slider).toHaveValue('5000000');
		expect(screen.queryByRole('button', { name: /Budget/ })).toBeNull();
		await fireEvent.keyDown(slider, { key: 'Enter' });
		expect(onSeek).toHaveBeenCalledExactlyOnceWith(5_000_000);
		await fireEvent.keyDown(slider, { key: 'Home' });
		await rerender({ durationUs: NaN });
		expect(slider).toBeDisabled();
		await rerender({ durationUs: 20_000_000 });
		expect(slider).toHaveValue('3000000');
		expect(slider).toHaveAttribute('aria-valuetext', '00:03 of 00:20, Chapter Opening, Slide Agenda');
	});

	it.each([0, -1, NaN, Infinity, -Infinity])('disables seeking for duration %s', async (durationUs) => {
		const { slider, onSeek } = setup({ durationUs });
		expect(slider).toBeDisabled();
		expect(slider).toHaveValue('0');
		expect(slider).toHaveAccessibleDescription('Recording duration unavailable');
		expect(screen.getByText('00:00 / 00:00')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		await fireEvent.keyDown(slider, { key: 'Enter' });
		await fireEvent.input(slider);
		expect(onSeek).not.toHaveBeenCalled();
	});

	it.each([
		[NaN, 0], [-1, 0], [Infinity, 0], [1_123_456.9, 1_123_456], [21_000_000, 20_000_000],
	])('clamps playback time %s to %s', async (currentUs, expected) => {
		const { slider, onSeek } = setup({ currentUs });
		expect(slider).toHaveValue(String(expected));
		await fireEvent.keyDown(slider, { key: 'Enter' });
		expect(onSeek).toHaveBeenCalledExactlyOnceWith(expected);
	});

	it('skips invalid markers, preserves ties and escapes labels', () => {
		const { container } = setup({ cues: [
			...[-1, NaN, Infinity, 20_000_001, 1.5].map((atUs) => ({ ...cues[0], atUs })),
			{ ...cues[2], label: '<em>First</em>' },
			{ ...cues[2], label: 'Second' },
		] });
		expect(screen.getAllByRole('button')).toHaveLength(2);
		expect(button(/<em>First<\/em>/)).not.toHaveAttribute('aria-current');
		expect(container.querySelector('em')).toBeNull();
		expect(button(/Second/)).toHaveAttribute('aria-current', 'time');
	});

	it('ignores malformed cues without replacing the active slide or breaking seeking', async () => {
		const { container, slider, onSeek, rerender } = setup({ cues: [
			cues[2], null, { ...cues[2], label: null }, { ...cues[2], kind: 'unknown' },
		] as unknown as RecordingCue[] });
		expect(container.querySelectorAll('datalist option')).toHaveLength(1);
		expect(slider).toHaveAttribute('aria-valuetext', '00:03 of 00:20, Slide Agenda');
		await fireEvent.click(button(/Slide Agenda/));
		expect(onSeek).toHaveBeenCalledExactlyOnceWith(cues[2].atUs);
		await rerender({ cues: null as unknown as RecordingCue[] });
		expect(screen.getByText('No markers in this recording')).toBeVisible();
	});

	it('isolates the label from the time and kind and removes bidi controls from every cue description', () => {
		const { container, slider } = setup({ cues: [{ ...cues[2], label: '\u202eتقرير\u202c \u20662026\u2069' }] });
		const marker = button(/00:02 Slide تقرير 2026/);
		expect(marker.querySelector('bdi[dir="auto"]')?.textContent).toBe('تقرير 2026');
		expect(slider).toHaveAttribute('aria-valuetext', '00:03 of 00:20, Slide تقرير 2026');
		expect(container.querySelector('datalist option')?.textContent).toBe('Slide تقرير 2026');
	});

	it('keeps long recordings seekable without cues', async () => {
		const { slider, onSeek } = setup({ currentUs: 3_661_000_000, durationUs: 7_200_000_000, cues: [] });
		expect(screen.getByText('01:01:01 / 02:00:00')).toBeVisible();
		expect(screen.getByText('No markers in this recording')).toBeVisible();
		await fireEvent.keyDown(slider, { key: 'End' });
		await fireEvent.keyDown(slider, { key: 'Enter' });
		expect(onSeek).toHaveBeenCalledExactlyOnceWith(7_200_000_000);
	});

	it('localizes controls, cues and descriptions without losing focus', async () => {
		const { slider } = setup();
		slider.focus();
		setLocale('zh');
		await tick();
		expect(slider).toHaveAccessibleName('播放位置');
		expect(slider).toHaveAttribute('aria-valuetext', '00:03 共 00:20, 章节 Opening, 幻灯片 Agenda');
		expect(button(/工作表 Budget/)).toBeVisible();
		setLocale('de');
		await tick();
		expect(slider).toHaveAccessibleName('Wiedergabeposition');
		expect(slider).toHaveAccessibleDescription(/Eingabe bestätigt/);
		expect(button(/Dokument Minutes/)).toBeVisible();
		expect(slider).toHaveFocus();
	});
});

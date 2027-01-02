import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as i18n from '$lib/i18n';
import Panel, { type RecordingCaptionTrack } from './RecordingCaptionSyncPanel.svelte';
import source from './RecordingCaptionSyncPanel.svelte?raw';

const interval = (startMs: number, endMs: number) => ({ startMs, endMs });
const track = {
	label: 'English',
	cues: [interval(0, 500), interval(0, 200), interval(250, 700)],
	consentGaps: [],
	driftMs: 0,
	driftToleranceMs: 100,
} as const satisfies RecordingCaptionTrack;

function setup(snapshot: RecordingCaptionTrack | null = track) {
	const onRecheck = vi.fn<() => void | Promise<void>>();
	const view = render(Panel, { props: { track: snapshot, onRecheck } });
	return { ...view, onRecheck, status: screen.getByRole('status') };
}

afterEach(() => {
	cleanup();
	i18n.setLocale('en');
});

describe('Recording caption sync', () => {
	it('allows equal starts and overlapping WebVTT cues in a read-only report', () => {
		render(Panel, { props: { track } });
		const panel = screen.getByRole('region', { name: 'Caption sync' });
		expect(panel).toBeVisible();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('bdi, dl')).toBeNull();
		expect(status).toHaveTextContent('Cue start times are in order.');
		const details = panel.querySelector('dl');
		expect(details).toHaveTextContent(/Caption offset\s*0 ms/);
		expect(details).toHaveTextContent(/WebVTT cues\s*3/);
		expect(details).toHaveTextContent(/missing consent\s*0/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		[-101, '-101 ms', 'Captions appear too early.'],
		[-100, '-100 ms', ''],
		[100, '+100 ms', ''],
		[101, '+101 ms', 'Captions appear too late.'],
	] as const)('checks signed drift of %i ms against an inclusive tolerance', (driftMs, delta, warning) => {
		const { status } = setup({ ...track, driftMs });
		expect(screen.getByText('Caption offset').nextElementSibling).toHaveTextContent(delta);
		expect(screen.getByText('Allowed offset').nextElementSibling).toHaveTextContent('±100 ms');
		if (warning) {
			expect(status).toHaveTextContent(warning);
			expect(screen.getByRole('button')).toHaveAccessibleDescription(/check the timing before playback/);
		} else {
			expect(status).not.toHaveTextContent(/too early|too late|before playback/);
		}
	});

	it('counts each intersecting cue once, including regressions, without reading caption payloads', async () => {
		const readText = vi.fn(() => 'withheld words');
		const cues = [
			interval(0, 100),   // Ends exactly at the first gap.
			interval(100, 101),
			interval(190, 350), // Spans two gaps.
			interval(200, 300), // Between the two gaps.
			interval(400, 450),
			interval(50, 150),  // Regresses into the first gap.
		].map(range => ({ ...range, get text() { return readText(); } }));
		const consentGaps = [interval(100, 200), interval(300, 400)];
		const { status, container, onRecheck, rerender } = setup({ ...track, cues, consentGaps, driftMs: -150 });
		expect(status).toHaveTextContent('Cue start times are out of order.');
		expect(status).toHaveTextContent('Captions appear too early.');
		expect(container.querySelector('dl')).toHaveTextContent(/WebVTT cues\s*6/);
		expect(container.querySelector('dl')).toHaveTextContent(/missing consent\s*3/);
		await fireEvent.click(screen.getByRole('button'));
		expect(onRecheck).toHaveBeenCalledExactlyOnceWith();
		expect(container.innerHTML).not.toContain('withheld words');
		await rerender({ track: { ...track, cues, consentGaps: [interval(0, 450)] } });
		expect(container.querySelector('dl')).toHaveTextContent(/missing consent\s*6/);
		expect(container.innerHTML).not.toContain('withheld words');
		expect(readText).not.toHaveBeenCalled();
	});

	it('isolates the label and removes formatting, bidi and control characters before display', () => {
		setup({ ...track, label: ' \u202eالعربية\u2069\u0000\u0085\n\u2028\u200b <img src=x> ' });
		const label = screen.getByText('العربية <img src=x>');
		expect(label.tagName).toBe('BDI');
		expect(label).toHaveAttribute('dir', 'auto');
		expect(label.textContent).toBe('العربية <img src=x>');
		expect(screen.queryByRole('img')).toBeNull();
	});

	it('keeps a live status on null and moves focus before removing the action on revocation', async () => {
		const { rerender, status, onRecheck } = setup(null);
		expect(status).toHaveTextContent('Caption timing unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ track });
		const button = screen.getByRole('button', { name: 'Check again' });
		button.focus();
		await rerender({ track: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Caption timing unavailable.');
		expect(screen.getByRole('region')).not.toHaveTextContent(/English|WebVTT|offset/);
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onRecheck).not.toHaveBeenCalled();
	});

	it('retains focus on callback removal and leaves other panels alone', async () => {
		const first = setup();
		const second = render(Panel, { props: { track, onRecheck: vi.fn() } });
		const [button, other] = screen.getAllByRole('button');
		other.focus();
		await first.rerender({ track: null });
		expect(button).not.toBeInTheDocument();
		expect(other).toHaveFocus();
		await second.rerender({ onRecheck: undefined });
		expect(screen.getAllByRole('heading')[1]).toHaveFocus();
	});

	it('withholds the whole report for malformed, incomplete or excessive metadata', async () => {
		const { rerender, status, onRecheck } = setup();
		for (const invalid of [
			{ label: 'x'.repeat(257) }, { cues: [] }, { cues: [null] }, { cues: [interval(-1, 0)] },
			{ cues: [interval(10, 10)] }, { cues: [interval(20, 10)] }, { cues: [interval(0, 86_400_001)] },
			{ cues: [interval(0.1, 1)] }, { cues: Array(86_401).fill(interval(0, 1)) },
			{ consentGaps: undefined }, { consentGaps: [interval(0, NaN)] },
			{ consentGaps: [interval(5, 10), interval(4, 6)] },
			{ consentGaps: [interval(0, 10), interval(9, 15)] },
			{ driftMs: Infinity }, { driftMs: '0' }, { driftToleranceMs: -1 }, { driftToleranceMs: NaN },
		]) {
			await rerender({ track: { ...track, ...invalid } as unknown as RecordingCaptionTrack });
			expect(status).toHaveTextContent(/^Caption timing unavailable\.$/);
			expect(screen.getByRole('region').querySelector('bdi, dl')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}
		expect(onRecheck).not.toHaveBeenCalled();
	});

	it('blocks duplicate checks, keeps focus and never echoes callback errors', async () => {
		const { status, onRecheck } = setup();
		const request = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(request.promise);
		const button = screen.getByRole('button');
		expect(button).toHaveAccessibleDescription('Cue start times are in order.');
		button.focus();
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^Checking timing…$/);
		expect(button).toHaveAccessibleDescription('Checking timing…');
		expect(screen.getByText('WebVTT cues')).toBeVisible();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(button);
		expect(onRecheck).toHaveBeenCalledOnce();
		request.reject(new Error('withheld words'));
		await screen.findByText('Timing check failed. Please try again.');
		expect(status).toHaveTextContent('Timing check failed. Please try again.');
		expect(status).not.toHaveTextContent('Checking timing…');
		expect(document.body.innerHTML).not.toContain('withheld words');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRecheck).toHaveBeenCalledTimes(2);
		expect(status).not.toHaveTextContent('failed');
	});

	it('keeps the same report locked when the parent supplies a fresh callback', async () => {
		const { onRecheck, rerender } = setup();
		const request = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(request.promise);
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		const replacement = vi.fn();
		await rerender({ onRecheck: replacement });
		expect(button).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(button);
		expect(replacement).not.toHaveBeenCalled();
		request.resolve();
		await tick();
		await fireEvent.click(button);
		expect(replacement).toHaveBeenCalledOnce();
	});

	it('ignores late failures after replacement', async () => {
		const { onRecheck, rerender, status } = setup();
		const request = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(request.promise);
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ track: { ...track, label: 'French' } });
		request.reject(new Error());
		await tick();
		expect(screen.getByText('French')).toBeVisible();
		expect(status).not.toHaveTextContent(/French|failed|Checking/);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it('switches formal warnings, number formatting and actions in place', async () => {
		const { status } = setup({ ...track, driftMs: 1200 });
		const button = screen.getByRole('button');
		expect(status).toHaveTextContent('Cue start times are in order. Captions appear too late. Please check the timing before playback.');
		button.focus();
		i18n.setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Die Untertitel erscheinen zu spät. Bitte prüfen Sie');
		expect(screen.getByText('+1.200 ms')).toBeVisible();
		expect(button).toHaveAccessibleName('Erneut prüfen');
		i18n.setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('字幕开始时间顺序正确。字幕显示过晚。请您在播放前检查字幕时间。');
		expect(status.querySelector('strong')).toHaveTextContent('字幕显示过晚。');
		expect(screen.getByText('+1,200 ms')).toBeVisible();
		expect(button).toHaveAccessibleName('重新检查');
		expect(button).toHaveFocus();
	});

	it('joins a Chinese ordering warning directly to the review advice when drift is in range', () => {
		i18n.setLocale('zh');
		const { status } = setup({ ...track, cues: [interval(100, 200), interval(0, 100)] });
		expect(status).toHaveTextContent('字幕开始时间顺序有误。请您在播放前检查字幕时间。');
		expect(status.querySelector('strong')).toBeNull();
	});

	it('uses the active regional locale for both offset formatters after a live switch', async () => {
		setup({ ...track, driftMs: -2345, driftToleranceMs: 1234 });
		// Distinguish the resolved formatting locale from the UI language.
		const code = vi.spyOn(i18n, 'localeCode').mockReturnValue('de-DE');
		try {
			i18n.setLocale('zh');
			await tick();
			expect(screen.getByRole('heading')).toHaveTextContent('字幕同步');
			expect(screen.getByText('-2.345 ms')).toBeVisible();
			expect(screen.getByText('±1.234 ms')).toBeVisible();
		} finally {
			code.mockRestore();
		}
	});
});

describe('Caption sync accessibility styles', () => {
	it('wraps actions, enlarges touch targets and supplies system focus colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const media = (query: string) => Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === query)?.cssRules;
		const style = (rules: CSSRuleList | undefined, selector: string) =>
			Array.from(rules ?? []).find((rule): rule is CSSStyleRule =>
				rule instanceof CSSStyleRule && rule.selectorText.replace(/\s+/g, ' ') === selector)?.style;
		const button = '.caption-sync :global(button.sj-btn)';
		const focus = 'h2:focus-visible, .caption-sync :global(button.sj-btn:focus-visible)';
		const disabled = ".caption-sync :global(button.sj-btn[aria-disabled='true'])";
		const disabledHover = ".caption-sync :global(button.sj-btn[aria-disabled='true']:hover)";
		const pending = `${disabled}, ${disabledHover}`;
		expect(style(sheet.cssRules, button)?.height).toBe('auto');
		expect(style(sheet.cssRules, button)?.paddingBlock).toBe('var(--space-1)');
		expect(style(sheet.cssRules, button)?.whiteSpace).toBe('normal');
		expect(style(sheet.cssRules, pending)?.background).toBe('var(--surface-sunken)');
		expect(style(sheet.cssRules, pending)?.borderColor).toBe('var(--text-caption)');
		const touch = style(media('(pointer: coarse), (max-width: 767px)'), button);
		expect(touch?.minWidth).toBe('var(--touch-target-min)');
		expect(touch?.minHeight).toBe('var(--touch-target-min)');
		const colors = media('(forced-colors: none)');
		expect(style(colors, button)?.borderColor).toBe('var(--text-caption)');
		const normal = style(colors, focus);
		expect(normal?.outline).toBe('none');
		expect(normal?.boxShadow).toBe('var(--focus-ring)');
		const forced = media('(forced-colors: active)');
		expect(style(forced, focus)?.boxShadow).toBe('none');
		expect(style(forced, focus)?.outline).toMatch(/2px solid Highlight/i);
		expect(style(forced, button)?.borderColor).toBe('buttonborder');
		expect(style(forced, pending)?.color).toBe('graytext');
		expect(style(forced, pending)?.borderColor).toBe('graytext');
	});
});

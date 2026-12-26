import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type RecordingWatermarkPolicy } from './RecordingWatermarkPolicyPanel.svelte';
import source from './RecordingWatermarkPolicyPanel.svelte?raw';

const ready = {
	templateStatus: 'ready',
	templateName: 'Internal review',
	placement: { opacity: 0.375, x: 0.5, y: 1 },
	legalHold: 'clear',
	downloadDlp: 'allow',
	mayDownload: true,
} as const satisfies RecordingWatermarkPolicy;

function setup(policy: RecordingWatermarkPolicy | null = ready) {
	const onDownload = vi.fn<() => void | Promise<void>>();
	const view = render(Panel, { props: { policy, onDownload } });
	return { ...view, onDownload, button: screen.getByRole('button'), status: screen.getByRole('status') };
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Recording watermark policy', () => {
	it('previews placement within the remaining frame and provides a read-only text equivalent', () => {
		render(Panel, { props: { policy: ready } });
		expect(screen.getByRole('region', { name: 'Recording watermark' })).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Template ready');
		const figure = screen.getByRole('figure');
		expect(figure).toHaveTextContent('Internal review');
		expect(figure).toHaveTextContent(/Opacity\s*37\.5%\s*From left\s*50%\s*From top\s*100%/);
		const mark = figure.querySelector('rect');
		expect(mark).toHaveAttribute('x', '60');
		expect(mark).toHaveAttribute('y', '74');
		expect(mark).toHaveAttribute('fill-opacity', '0.375');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('slider')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
	});

	it('isolates plain text and removes bidi, format, line and control characters', () => {
		setup({ ...ready, templateName: '\u202eمراجعة\u2069\u0000\u0085\n\u2028\u200b <img src=x>' });
		const name = screen.getByText('مراجعة <img src=x>');
		expect(name.tagName).toBe('BDI');
		expect(name).toHaveAttribute('dir', 'auto');
		expect(name.textContent).toBe('مراجعة <img src=x>');
		expect(screen.queryByRole('img')).toBeNull();
	});

	it('keeps both clearance states separate from the global badge styles', async () => {
		const { rerender } = setup();
		const allowed = screen.getByText('Download allowed');
		expect(allowed).toHaveClass('clearance');
		expect(allowed).not.toHaveClass('badge');
		expect(allowed).not.toHaveClass('locked');
		await rerender({ policy: null });
		const locked = screen.getByText('Download locked');
		expect(locked).toHaveClass('clearance', 'locked');
		expect(locked).not.toHaveClass('badge');
	});

	it('moves focus to the heading when the focused download action is removed', async () => {
		const { button, rerender } = setup();
		const heading = screen.getByRole('heading', { name: 'Recording watermark' });
		expect(heading).toHaveAttribute('tabindex', '-1');
		button.focus();
		await rerender({ onDownload: undefined });
		expect(screen.queryByRole('button')).toBeNull();
		expect(heading).toHaveFocus();
	});

	it('leaves focus in another panel when the download action is removed', async () => {
		const { rerender } = setup();
		const other = render(Panel, { props: { policy: ready, onDownload: vi.fn() } });
		const button = within(other.container).getByRole('button');
		button.focus();
		await rerender({ onDownload: undefined });
		expect(button).toHaveFocus();
	});

	it('starts locked without policy, admits an explicit grant and clears the preview on revocation', async () => {
		const { rerender, button, status, onDownload } = setup(null);
		expect(status).toHaveTextContent('Watermark policy unavailable');
		expect(button).toHaveAccessibleDescription(/Download locked/);
		button.focus();
		await fireEvent.click(button);
		expect(onDownload).not.toHaveBeenCalled();
		await rerender({ policy: ready });
		expect(button).toHaveFocus();
		expect(button).toHaveAccessibleDescription(/Download allowed/);
		expect(screen.getByText(ready.templateName)).toBeVisible();
		await fireEvent.click(button);
		expect(onDownload).toHaveBeenCalledExactlyOnceWith();
		await rerender({ policy: null });
		expect(status).toHaveTextContent('Download locked');
		expect(screen.queryByRole('figure')).toBeNull();
		expect(screen.queryByText(ready.templateName)).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onDownload).toHaveBeenCalledOnce();
	});

	it.each([
		[{ legalHold: 'active' }, /legal hold/],
		[{ downloadDlp: 'block' }, /DLP/],
		[{ legalHold: 'active', downloadDlp: 'block' }, /legal hold.*DLP/],
		[{ legalHold: 'unknown' }, /could not be verified/],
		[{ downloadDlp: 'unknown' }, /could not be verified/],
		[{ mayDownload: false }, /do not have permission/],
	] as const)('locks downloads for %o without hiding the template', async (changes, reason) => {
		const { button, onDownload, status } = setup({ ...ready, ...changes });
		expect(status).toHaveTextContent('Download locked');
		expect(button).toHaveAccessibleDescription(reason);
		expect(screen.getByRole('figure')).toBeVisible();
		await fireEvent.click(button);
		expect(onDownload).not.toHaveBeenCalled();
	});

	it.each([
		['missing', 'No watermark template'],
		['invalid', 'Invalid watermark template'],
	] as const)('withholds a stale preview for a %s template', async (templateStatus, message) => {
		const { button, onDownload, status } = setup({ ...ready, templateStatus });
		expect(status).toHaveTextContent(message);
		expect(screen.queryByRole('figure')).toBeNull();
		await fireEvent.click(button);
		expect(onDownload).not.toHaveBeenCalled();
	});

	it('requires explicit, well-typed clearance at runtime', async () => {
		const { rerender, button, onDownload } = setup();
		for (const change of [{ legalHold: undefined }, { downloadDlp: 'other' }, { mayDownload: 1 }]) {
			await rerender({ policy: { ...ready, ...change } as unknown as RecordingWatermarkPolicy });
			expect(button).toHaveAttribute('aria-disabled', 'true');
			await fireEvent.click(button);
		}
		expect(onDownload).not.toHaveBeenCalled();
	});

	it('accepts boundary values and fails closed on invalid geometry and unusable names', async () => {
		const { rerender, status, onDownload, button } = setup();
		for (const opacity of [0.1, 1]) {
			await rerender({ policy: { ...ready, placement: { opacity, x: 1, y: 0 } } });
			expect(status).toHaveTextContent('Download allowed');
		}
		for (const change of [
			{ templateName: '\u2068 \u2069' }, { templateName: '水'.repeat(171) }, { templateName: 'x'.repeat(513) },
			...[{ opacity: 0.099 }, { opacity: 1.1 }, { opacity: NaN }, { x: -1 }, { x: Infinity },
				{ y: 1.01 }, { y: NaN }].map(values => ({ placement: { ...ready.placement, ...values } })),
		]) {
			await rerender({ policy: { ...ready, ...change } });
			expect(status).toHaveTextContent('Watermark policy unavailable');
			expect(screen.queryByRole('figure')).toBeNull();
			await fireEvent.click(button);
		}
		expect(onDownload).not.toHaveBeenCalled();
	});

	it('guards repeat activation, retains focus and exposes only a generic retry message', async () => {
		const { button, onDownload } = setup();
		const request = Promise.withResolvers<void>();
		onDownload.mockReturnValueOnce(request.promise);
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(button);
		expect(onDownload).toHaveBeenCalledOnce();
		request.reject(new Error('private detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Download failed. Please try again.');
		expect(document.body).not.toHaveTextContent('private detail');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onDownload).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('ignores a late failure after access was withdrawn and restored', async () => {
		const { button, onDownload, rerender } = setup();
		const request = Promise.withResolvers<void>();
		onDownload.mockReturnValueOnce(request.promise);
		await fireEvent.click(button);
		await rerender({ policy: null });
		await rerender({ policy: ready });
		expect(button).toHaveAttribute('aria-disabled', 'false');
		request.reject(new Error());
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('updates formal copy and percentage formatting without replacing the focused control', async () => {
		const { button, status } = setup({ ...ready, mayDownload: false });
		button.focus();
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Download gesperrt');
		expect(status).toHaveTextContent('Sie dürfen diese Aufnahme nicht herunterladen.');
		expect(screen.getByRole('figure')).toHaveTextContent(/Deckkraft\s*37,5 %/);
		expect(button).toHaveAccessibleName('Aufnahme herunterladen');
		setLocale('zh');
		await tick();
		expect(status).toHaveTextContent('下载已锁定');
		expect(status).toHaveTextContent('您无权下载此录制文件。');
		expect(screen.getByRole('figure')).toHaveTextContent(/不透明度\s*37\.5%/);
		expect(button).toHaveAccessibleName('下载录制文件');
		expect(button).toHaveFocus();
	});
});

describe('Recording watermark styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = (query: string) => Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
		rule instanceof CSSMediaRule && rule.conditionText === query)?.cssRules;
	const style = (rules: CSSRuleList | undefined, selector: string) =>
		Array.from(rules ?? []).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === selector)?.style;

	it('wraps clearance text in sentence case with a distinct background for each state', () => {
		const clearance = style(sheet.cssRules, '.clearance');
		expect(clearance?.height).toBe('auto');
		expect(clearance?.maxWidth).toBe('100%');
		expect(clearance?.whiteSpace).toBe('normal');
		expect(clearance?.overflowWrap).toBe('anywhere');
		expect(clearance?.fontSize).toBe('var(--text-sm)');
		expect(clearance?.lineHeight).toBe('var(--leading-normal)');
		expect(clearance?.textTransform).toBe('none');
		expect(clearance?.letterSpacing).toBe('normal');
		expect(clearance?.color).toBe('var(--text-primary)');
		expect(clearance?.background).toBe('var(--success-bg)');
		expect(style(sheet.cssRules, '.locked')?.background).toBe('var(--warning-bg)');
	});

	it('keeps wrapping touch targets and visible focus in both color modes', () => {
		const button = 'section :global(button)';
		const focus = 'h2:focus-visible, section :global(button:focus-visible)';
		expect(style(sheet.cssRules, button)?.height).toBe('auto');
		expect(style(sheet.cssRules, button)?.whiteSpace).toBe('normal');
		const touch = style(media('(pointer: coarse), (max-width: 767px)'), button);
		expect(touch?.minWidth).toBe('var(--touch-target-min)');
		expect(touch?.minHeight).toBe('var(--touch-target-min)');
		expect(style(media('(forced-colors: none)'), focus)?.boxShadow).toBe('var(--focus-ring)');
		const forced = media('(forced-colors: active)');
		expect(style(forced, focus)?.boxShadow).toBe('none');
		expect(style(forced, focus)?.outline).toMatch(/2px solid Highlight/i);
		expect(style(forced, button)?.borderColor).toBe('buttonborder');
		expect(style(forced, "section :global(button[aria-disabled='true'])")?.color).toBe('graytext');
	});
});

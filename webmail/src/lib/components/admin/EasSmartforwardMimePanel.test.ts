import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type EasSmartforwardMimeSummary } from './EasSmartforwardMimePanel.svelte';
import source from './EasSmartforwardMimePanel.svelte?raw';

const summary: EasSmartforwardMimeSummary = {
	admittedForwards: 1234, recipientCapDenials: 17, headerInjectionBlocks: 9, wipeFencedRefusals: 2
};
const empty: EasSmartforwardMimeSummary = {
	admittedForwards: -0, recipientCapDenials: 0, headerInjectionBlocks: -0, wipeFencedRefusals: 0
};
const warnings = {
	recipientCapDenials: 'ActiveSync denied requests with too many recipients.',
	headerInjectionBlocks: 'ActiveSync blocked attempts to inject MIME headers.',
	wipeFencedRefusals: 'A remote wipe blocked requests from affected devices.'
};
const allWarnings = Object.values(warnings).join(' ');
const noEvents = 'No admissions or blocks reported.';
const clear = 'Forwards admitted. No blocks reported.';
const unavailable = 'SmartForward and SmartReply counts are unavailable. Please try again later.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(message);
	expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
	expect(status.classList.contains('warning')).toBe(warning);
}

describe('ActiveSync SmartForward and SmartReply', () => {
	it('reads only the four aggregates once and shows every active warning', () => {
		const read = vi.fn((key: keyof EasSmartforwardMimeSummary) => summary[key]);
		const data = {
			get admittedForwards() { return read('admittedForwards'); },
			get recipientCapDenials() { return read('recipientCapDenials'); },
			get headerInjectionBlocks() { return read('headerInjectionBlocks'); },
			get wipeFencedRefusals() { return read('wipeFencedRefusals'); },
			email: 'private-email', subject: 'private-subject', deviceId: 'private-device', mimeBody: 'private-body',
			get metadata() { throw new Error('Unexpected metadata access'); }
		};
		const { container } = render(Panel, { props: { summary: data } });
		expect(screen.getByRole('region', { name: 'ActiveSync SmartForward and SmartReply' })).toHaveAttribute('lang', 'en');
		expect(read.mock.calls.flat()).toEqual(Object.keys(summary));
		expect(container.innerHTML).not.toContain('private');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Admitted forwards', 'Requests denied for too many recipients',
			'Header injection attempts blocked', 'Requests denied after remote wipe'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '17', '9', '2']);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, allWarnings, true);
	});

	it('keeps one live region for unavailable, zero and each independent warning', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		await rerender({ summary: empty });
		expectStatus(status, noEvents, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ summary: { ...empty, admittedForwards: 12 } });
		expectStatus(status, clear, false);
		for (const [field, message] of Object.entries(warnings)) {
			await rerender({ summary: { ...empty, [field]: Number.MAX_SAFE_INTEGER } });
			expectStatus(status, message, true);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ summary: { ...summary, recipientCapDenials: 0 } });
		expectStatus(status, warnings.headerInjectionBlocks + ' ' + warnings.wipeFencedRefusals, true);
	});

	it('strips controls, format marks, line and paragraph separators and grapheme joiners', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u000c\u0085\u034f\u061c\u202e' + original(n) + '\u2028\u2029\u2069\u034f\u{e0020}');
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '17', '9', '2']);
	});

	it('withdraws all counts and refresh for malformed, missing or inherited fields', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			undefined, {}, 'private', Object.assign([], summary), Object.assign(() => {}, summary),
			{ ...summary, admittedForwards: Number.MAX_SAFE_INTEGER + 1 }, { ...summary, recipientCapDenials: NaN },
			{ ...summary, headerInjectionBlocks: Infinity }, { ...summary, wipeFencedRefusals: 0.1 },
			{ ...summary, admittedForwards: '1' }, { ...summary, recipientCapDenials: null },
			{ ...summary, headerInjectionBlocks: false }
		];
		for (const key of Object.keys(summary)) {
			const missing = { ...summary };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, summary), { ...summary, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ summary: value as EasSmartforwardMimeSummary });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, button')).toBeNull();
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('fails closed on a throwing getter without rendering its error or earlier counts', () => {
		const data = { ...summary, get wipeFencedRefusals(): number { throw new Error('private failure'); } };
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it.each([
		'recipientCapDenials', 'headerInjectionBlocks', 'wipeFencedRefusals'
	])('never reads a prototype fallback if an earlier getter deletes %s', field => {
		const inherited = vi.fn(() => 5);
		const data = {
			...summary,
			get admittedForwards(): number {
				Reflect.deleteProperty(this, field);
				return 1;
			}
		};
		Object.setPrototypeOf(data, { get [field]() { return inherited(); } });
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, field)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});
});

describe('Refresh counts', () => {
	it('preserves focus and warnings, blocks duplicate clicks and allows retry after a redacted failure', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		request.reject(new Error('private error'));
		await expect(request.promise).rejects.toThrow('private error');
		await tick();
		expectStatus(status, allWarnings + ' Refresh failed. Please try again.', true);
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces a synchronous failure even with zero counts and relocalizes in place', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { summary: empty, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, noEvents + ' Refresh failed. Please try again.', true);
		await rerender({ summary: { ...summary, recipientCapDenials: 1234 } });
		expectStatus(status, allWarnings, true);
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Anfragen mit zu vielen Empfängern').nextElementSibling).toHaveTextContent('1.234');
		expectStatus(status, [
			'ActiveSync hat Anfragen mit zu vielen Empfängern abgelehnt.',
			'ActiveSync hat Versuche blockiert, MIME-Kopfzeilen einzuschleusen.',
			'Eine Fernlöschung hat Anfragen der betroffenen Geräte blockiert.',
			'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		].join(' '), true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('因收件人过多而拒绝的请求数').nextElementSibling).toHaveTextContent('1,234');
		expectStatus(status, 'ActiveSync 已拒绝收件人数超限的请求。ActiveSync 已拦截 MIME 邮件头注入尝试。' +
			'远程擦除已阻止受影响设备的请求。刷新失败。请您重试。', true);
		expect(button).toHaveFocus();
	});

	it('keeps admitted forwards informational during refresh and discards feedback on withdrawal', async () => {
		const request = Promise.withResolvers<void>();
		const { rerender } = render(Panel, {
			props: { summary: { ...empty, admittedForwards: 1 }, onRefresh: () => request.promise }
		});
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expectStatus(status, clear + ' Refreshing counts…', false);
		request.resolve();
		await request.promise;
		await tick();
		expectStatus(status, clear + ' Refresh requested.', false);
		await rerender({ summary: null });
		expectStatus(status, unavailable, true);
	});

	it.each(['summary', 'callback', 'withdrawal'])('ignores stale results after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ summary: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ summary: { ...summary } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(status, allWarnings, true);
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('obsolete'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it.each(['summary', 'callback'])('moves focus before disconnect only in the panel losing its %s', async change => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const other = within(second.container);
		const button = panel.getByRole('button');
		const outside = other.getByRole('button');
		const status = panel.getByRole('status');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'summary' ? { summary: null } : { onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
		outside.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});
});

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.smartforward-mime :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves touch targets', () => {
		expect(style('.smartforward-mime')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('preserves the busy button border and foreground at rest, on hover and on press', () => {
		const hover = '.smartforward-mime :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.smartforward-mime :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.smartforward-mime :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
		}
	});

	it('keeps the heading and button focus visible with and without forced colors', () => {
		for (const selector of ['h2:focus', '.smartforward-mime :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.smartforward-mime', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.warning .status-dot')?.background).toBe('var(--warning-solid)');
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type EasGetAttachCapSummary } from './EasGetAttachCapPanel.svelte';
import source from './EasGetAttachCapPanel.svelte?raw';

const summary: EasGetAttachCapSummary = {
	admittedFetches: 1234, rangeCapDenials: 52, blockedMimeRefusals: 8, wipeFencedLatches: 3
};
const zero: EasGetAttachCapSummary = {
	admittedFetches: 0, rangeCapDenials: 0, blockedMimeRefusals: 0, wipeFencedLatches: 0
};
const unavailable = 'GetAttachment counts are unavailable. Please try again later.';
const quiet = 'No fetch denials or remote wipe blocks reported.';
const cap = 'Requested byte ranges exceeded the limit.';
const mime = 'MIME type restrictions blocked attachment fetches.';
const wipe = 'Remote wipe blocks remain in effect.';
const combined = [cap, mime, wipe].join(' ');

function expectStatus(message: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(message);
	expect(status.classList.contains('warning')).toBe(warning);
	expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
}

function counts() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('ActiveSync GetAttachment', () => {
	it('reads each aggregate once and never inspects or exposes attachment or device data', () => {
		const read = vi.fn();
		const data = {
			...summary, filename: 'private-file.pdf', attachmentId: 'private-attachment',
			deviceId: 'private-device', email: 'private@example.invalid'
		};
		for (const [key, value] of Object.entries(summary)) {
			Object.defineProperty(data, key, { get() { read(key); return value; } });
		}
		Object.defineProperty(data, 'details', { enumerable: true, get() { throw new Error('private-detail'); } });
		const { container } = render(Panel, { props: { summary: data } });
		const region = screen.getByRole('region', { name: 'ActiveSync GetAttachment' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Admitted fetches', 'Fetches denied by the range limit',
			'Fetches denied by MIME type', 'Active remote wipe blocks'
		]);
		expect(counts()).toEqual(['1,234', '52', '8', '3']);
		expectStatus(combined, true);
		expect(read.mock.calls).toEqual(Object.keys(summary).map(key => [key]));
		expect(container.innerHTML).not.toContain('private');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('announces each warning independently and together in the same live region', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(unavailable, true);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ summary: zero });
		expectStatus(quiet, false);
		expect(counts()).toEqual(['0', '0', '0', '0']);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		for (const [key, message] of Object.entries({
			admittedFetches: quiet, rangeCapDenials: cap, blockedMimeRefusals: mime, wipeFencedLatches: wipe
		})) {
			await rerender({ summary: { ...zero, [key]: Number.MAX_SAFE_INTEGER } });
			expectStatus(message, key !== 'admittedFetches');
			expect(counts()).toContain('9,007,199,254,740,991');
		}
		for (const [absent, message] of Object.entries({
			rangeCapDenials: mime + ' ' + wipe,
			blockedMimeRefusals: cap + ' ' + wipe,
			wipeFencedLatches: cap + ' ' + mime
		})) {
			await rerender({ summary: { ...summary, [absent]: 0 } });
			expectStatus(message, true);
		}
		await rerender({ summary });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(combined, true);
	});

	it('normalizes negative zero and removes controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u034f\u0000\u000c\u0085\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2066\u034f');
		render(Panel, { props: { summary: { ...summary, rangeCapDenials: -0 } } });
		expect(counts()).toEqual(['1234', '0', '8', '3']);
		expectStatus([mime, wipe].join(' '), true);
	});

	it('withdraws the entire summary for missing, inherited or unsafe counters', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [undefined, null, 'private-data', {}, Object.assign([], summary), Object.assign(() => {}, summary)];
		for (const key of Object.keys(summary)) {
			const missing = { ...summary };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, summary));
			for (const value of [-1, 0.1, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '0', 'private-value', null, false]) {
				invalid.push({ ...summary, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ summary: value as EasGetAttachCapSummary | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('hides all counts and the refresh action when a getter throws', () => {
		const data = {
			...summary,
			get wipeFencedLatches(): number { throw new Error('private-state'); }
		};
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expectStatus(unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-state');
	});

	it('withdraws previously valid counts when an ownership check throws', async () => {
		const { container, rerender } = render(Panel, { props: { summary, onRefresh: vi.fn() } });
		const data = new Proxy(summary, {
			getOwnPropertyDescriptor(target, key) {
				if (key === 'blockedMimeRefusals') throw new Error('private-metadata');
				return Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		await rerender({ summary: data });
		expectStatus(unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-metadata');
	});

	it.each(['rangeCapDenials', 'blockedMimeRefusals', 'wipeFencedLatches'])(
		'rejects prototype fallback when the first getter deletes %s', key => {
			const inherited = vi.fn(() => 42);
			const data = Object.setPrototypeOf({ ...summary }, { get [key]() { return inherited(); } });
			Object.defineProperty(data, 'admittedFetches', {
				get() {
					Reflect.deleteProperty(data, key);
					return 1;
				}
			});
			expect(Object.hasOwn(data, key)).toBe(true);
			const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
			expect(Object.hasOwn(data, key)).toBe(false);
			expect(inherited).not.toHaveBeenCalled();
			expectStatus(unavailable, true);
			expect(container.querySelector('dl, button')).toBeNull();
		}
	);

	it('localizes warnings and formal retry guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(combined + ' Refresh failed. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(counts()[0]).toBe('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus('Angeforderte Bytebereiche überschritten das Limit. '
			+ 'Abrufe wurden wegen des MIME-Typs blockiert. Sperren durch Fernlöschung bleiben aktiv. '
			+ 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'ActiveSync GetAttachment' })).toHaveAttribute('lang', 'zh');
		expect(counts()[0]).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus('请求的字节范围超过上限。MIME 类型限制已阻止附件提取。远程擦除访问限制仍然生效。刷新失败。请您重试。', true);
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('keeps focus, blocks duplicate requests, hides errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary: zero, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(quiet + ' Refreshing counts…', false);
		task.reject(new Error('private-detail'));
		await Promise.allSettled([task.promise]);
		await tick();
		expectStatus(quiet + ' Refresh failed. Please try again.', true);
		expect(container.innerHTML).not.toMatch(/private-detail/);
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(quiet + ' Refresh requested.', false);
	});

	it.each(['summary', 'callback'])('ignores late results after replacing the %s', async change => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const run = vi.fn<() => Promise<void>>().mockReturnValueOnce(first.promise).mockReturnValue(second.promise);
		const handler = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { summary, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'summary') await rerender({ summary: { ...summary } });
		else {
			handler.current = () => second.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'summary') first.resolve();
		else first.reject(new Error('stale'));
		await Promise.allSettled([first.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(combined + ' Refreshing counts…', true);
		second.resolve();
		await second.promise;
		await tick();
		expectStatus(combined + ' Refresh requested.', true);
	});

	it.each(['summary', 'callback'])('blurs the connected button before %s withdrawal in its own panel', async change => {
		const task = Promise.withResolvers<void>();
		const onRefresh = () => task.promise;
		const first = render(Panel, { props: { summary, onRefresh } });
		const second = render(Panel, { props: { summary, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		const status = own.getByRole('status');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await fireEvent.click(button);
		await first.rerender(change === 'summary' ? { summary: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(status.textContent).toBe(change === 'summary' ? unavailable : combined);
		expect(button.isConnected).toBe(false);
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ summary, onRefresh });
		task.reject(new Error('stale'));
		await tick();
		expect(own.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(combined);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});
});

describe('GetAttachment panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const panel = '.eas-get-attach';
	const button = panel + ' :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and keeps touch targets at least 44 by 44', () => {
		expect(style(panel)?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = panel + ' :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves focus visibility and system borders in forced colors', () => {
		for (const selector of ['h2:focus', panel + ' :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of [panel, button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.status-dot')?.background).toBe('var(--info-solid)');
		expect(style('.warning .status-dot')?.background).toBe('var(--warning-solid)');
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('maintains full contrast while busy, including hover and active states', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = panel + ' :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled)?.opacity).toBeFalsy();
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});

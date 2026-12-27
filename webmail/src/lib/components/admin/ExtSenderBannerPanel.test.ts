import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type ExtSenderBannerReport } from './ExtSenderBannerPanel.svelte';
import source from './ExtSenderBannerPanel.svelte?raw';

const report: ExtSenderBannerReport = {
	injectedBanners: 1234, dedupSkips: 56, unsafeHtmlBlocks: 7, bypassGrantDenials: 8
};
const empty: ExtSenderBannerReport = {
	injectedBanners: -0, dedupSkips: 0, unsafeHtmlBlocks: -0, bypassGrantDenials: 0
};
const blocked = 'Unsafe HTML or scripts were blocked.';
const denied = 'Banner bypass requests were denied.';
const both = blocked + ' ' + denied;
const unavailable = 'Banner counts are unavailable. Please try again later.';
const failed = 'Could not refresh the counts. Please try again.';

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.banner-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('External sender warning banners', () => {
	it('reads only the four authorized counts once and pairs each with its label', () => {
		const data = { ...report };
		const reads = Object.entries(report).map(([key, value]) => {
			const read = vi.fn(() => value);
			Object.defineProperty(data, key, { get: read });
			return read;
		});
		const privateField = vi.fn(() => 'private-metadata');
		for (const key of ['senderDomain', 'recipientDomain', 'subject', 'bannerHtml', 'senderEmail', 'recipientEmail']) {
			Object.defineProperty(data, key, { enumerable: true, get: privateField });
		}
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'External sender warning banners' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toHaveAttribute('aria-labelledby', screen.getByRole('heading', { level: 2 }).id);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => [
			term.textContent, term.nextElementSibling?.querySelector('bdi[dir="auto"]')?.textContent
		])).toEqual([
			['Warning banners added', '1,234'],
			['Duplicate banners skipped', '56'],
			['Unsafe HTML or scripts blocked', '7'],
			['Banner bypass requests denied', '8']
		]);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, both, true);
		for (const read of reads) expect(read).toHaveBeenCalledOnce();
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-metadata');
	});

	it('announces each warning independently and distinguishes routine activity from zero counts', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, 'No banner activity reported.', false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const key of ['injectedBanners', 'dedupSkips']) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expectStatus(status, 'No blocks or bypass denials reported.', false);
		}
		await rerender({ report: { ...empty, unsafeHtmlBlocks: 1 } });
		expectStatus(status, blocked, true);
		await rerender({ report: { ...empty, bypassGrantDenials: 1 } });
		expectStatus(status, denied, true);
		await rerender({ report });
		expectStatus(status, both, true);
		await rerender({ report: empty });
		expectStatus(status, 'No banner activity reported.', false);
	});

	it('strips controls, directional marks, line separators and grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1234', '56', '7', '8']);
	});

	it('withdraws counts and refresh together for malformed reports, inherited or invalid values', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, '0', false, null]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as ExtSenderBannerReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ report });
		expectStatus(status, both, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('redacts a throwing counter getter and discards the partially read report', () => {
		const data = {
			...report,
			get bypassGrantDenials(): number { throw new Error('private-detail'); }
		};
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('rejects cross-field TOCTOU without reading a prototype fallback after a getter deletes a counter', () => {
		const fallback = vi.fn(() => 42);
		const data = { ...report };
		Object.setPrototypeOf(data, { get bypassGrantDenials() { return fallback(); } });
		Object.defineProperty(data, 'injectedBanners', {
			get() {
				Reflect.deleteProperty(data, 'bypassGrantDenials');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'bypassGrantDenials')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
	});
});

describe('Banner count refresh', () => {
	it('keeps warning text and focus, blocks duplicate requests and permits retry after a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		expect(button.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.banner-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expectStatus(status, both + ' Refreshing counts…', true);
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expectStatus(status, both + ' ' + failed, true);
		expect(container.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, both + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('warns on refresh failure alone and updates formal guidance and numbers in place', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { rerender } = render(Panel, { props: { report: empty, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, 'No banner activity reported. ' + failed, true);
		expect(region.innerHTML).not.toContain('private-detail');
		await rerender({ report });
		expectStatus(status, both, true);
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(screen.getByText('1.234')).toBeVisible();
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Die Bannerprüfung hat unsichere HTML-Inhalte oder Skripte blockiert. ' +
			'Die Bannerprüfung hat Ausnahmeanträge abgelehnt. Die Zahlen konnten nicht aktualisiert werden. ' +
			'Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '横幅检查已拦截不安全的 HTML 或脚本。横幅检查已拒绝豁免申请。无法刷新统计信息。请您重试。', true);
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('ignores late refresh results after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report: empty, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...empty } });
		else await rerender({ onRefresh: () => next.promise });
		expectStatus(status, 'No banner activity reported.', false);
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.resolve();
		else old.reject(new Error('stale'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, 'No banner activity reported. Refreshing counts…', false);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, 'No banner activity reported. Refresh requested.', false);
	});

	it.each(['report', 'callback'])('moves focus before %s withdrawal only in the affected panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		const status = own.getByRole('status');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		expect(own.getByRole('status')).toBe(status);
		outside.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('Banner panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.ext-sender-banner :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('aligns the spinner, wraps long labels and reserves a 44 by 44 touch target', () => {
		expect(style('.banner-spinner')?.display).toBe('inline-flex');
		expect(style('.ext-sender-banner')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves busy contrast at rest, on hover and while pressed', () => {
		const hover = '.ext-sender-banner :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		for (const state of ['', ':hover', ':active']) {
			const disabled = '.ext-sender-banner :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			if (state) expect(style(disabled)).toBeUndefined();
			else expect(style(disabled)?.cssText).toBe('cursor: wait;');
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

	it('keeps focus visible on the heading and button and preserves boundaries in forced colors', () => {
		for (const selector of ['h2:focus', '.ext-sender-banner :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.ext-sender-banner', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.banner-dot')?.background).toBe('var(--info-solid)');
		expect(style('.banner-dot.warning')?.background).toBe('var(--warning-solid)');
		expect(style('.banner-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
	});
});

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type TransferEncSmuggleReport } from './TransferEncSmugglePanel.svelte';
import source from './TransferEncSmugglePanel.svelte?raw';

const report: TransferEncSmuggleReport = {
	allowlistDenials: 1234, duplicateCteBlocks: 21, compositePartEncodingRefusals: 9,
	malformedBase64Rejections: 5, malformedQpRejections: 2
};
const quiet: TransferEncSmuggleReport = {
	allowlistDenials: -0, duplicateCteBlocks: 0, compositePartEncodingRefusals: -0,
	malformedBase64Rejections: 0, malformedQpRejections: -0
};
const warnings = {
	allowlistDenials: 'Unlisted encodings denied.',
	duplicateCteBlocks: 'Duplicate encoding fields blocked.',
	compositePartEncodingRefusals: 'Composite part encodings refused.',
	malformedBase64Rejections: 'Malformed Base64 rejected.',
	malformedQpRejections: 'Malformed quoted-printable rejected.'
} satisfies Record<keyof TransferEncSmuggleReport, string>;
const noBlocks = 'No transfer encoding rejections reported.';
const unavailable = 'The transfer encoding report is unavailable. Please try again later.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(status).toHaveAttribute('role', 'status');
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

describe('MIME transfer encoding metrics', () => {
	it('reads only the five counters once and pairs each reason with its count', () => {
		const metadata = vi.fn(() => 'private-message');
		const data = {
			...report,
			get headers() { return metadata(); },
			get filename() { return metadata(); },
			get body() { return metadata(); },
			get sender() { return metadata(); }
		};
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const guarded = new Proxy(data, { ownKeys() { throw new Error('Unexpected enumeration'); } });
		const { container } = render(Panel, { props: { report: guarded } });
		const region = screen.getByRole('region', { name: 'MIME smuggling protection' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(region).toHaveTextContent('Content-Transfer-Encoding (RFC 2045)');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => [term.textContent, term.nextElementSibling?.textContent])).toEqual([
			['Encodings outside the allowlist', '1,234'],
			['Duplicate Content-Transfer-Encoding fields', '21'],
			['Disallowed encodings on composite parts', '9'],
			['Malformed Base64', '5'],
			['Malformed quoted-printable', '2']
		]);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, Object.values(warnings).join(' '), true);
		for (const read of reads) expect(read).toHaveBeenCalledOnce();
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-message');
	});

	it('normalizes signed zero and announces each warning independently in the same status', async () => {
		const { rerender } = render(Panel, { props: { report: quiet } });
		const status = screen.getByRole('status');
		expectStatus(status, noBlocks, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0', '0']);
		for (const [key, warning] of Object.entries(warnings)) {
			await rerender({ report: { ...quiet, [key]: Number.MAX_SAFE_INTEGER } });
			expectStatus(status, warning, true);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ report: quiet });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, noBlocks, false);
	});

	it('isolates counts and strips controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '21', '9', '5', '2']);
	});

	it.each(Object.keys(report))('rejects missing, inherited and throwing %s counters', async key => {
		const missing = { ...report };
		Reflect.deleteProperty(missing, key);
		const inherited = Object.setPrototypeOf({ ...missing }, report);
		const get = vi.fn(() => { throw new Error('private-exception'); });
		const throwing = Object.defineProperty({ ...report }, key, { get });
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		for (const value of [missing, inherited, throwing]) {
			await rerender({ report: value });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
		}
		expect(get).toHaveBeenCalledOnce();
		expect(container.innerHTML).not.toContain('private-exception');
	});

	it('rejects cross-field TOCTOU before a deleted counter can fall back to its prototype', () => {
		const fallback = vi.fn(() => 42);
		const data = { ...report };
		Object.setPrototypeOf(data, { get duplicateCteBlocks() { return fallback(); } });
		Object.defineProperty(data, 'allowlistDenials', {
			get() {
				Reflect.deleteProperty(data, 'duplicateCteBlocks');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'duplicateCteBlocks')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, allowlistDenials: '1' },
		{ ...report, duplicateCteBlocks: NaN }, { ...report, compositePartEncodingRefusals: Infinity },
		{ ...report, malformedBase64Rejections: -1 }, { ...report, malformedQpRejections: 0.5 },
		{ ...report, allowlistDenials: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, duplicateCteBlocks: null }, { ...report, malformedQpRejections: false }
	].map(value => ({ value })))('withdraws all counts and actions for invalid report %# and recovers', async ({ value }) => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as TransferEncSmuggleReport | null });
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		await rerender({ report: quiet });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, noBlocks, false);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getAllByRole('definition')).toHaveLength(5);
	});
});

describe('MIME transfer encoding refresh', () => {
	it('calls refresh unbound and once while busy, keeps warnings visible and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const data = { ...quiet, duplicateCteBlocks: 3 };
		const { container } = render(Panel, { props: { report: data, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon?.parentElement).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, 'Duplicate encoding fields blocked. Refreshing report…', true);
		pending.reject(new Error('private-error'));
		await expect(pending.promise).rejects.toThrow('private-error');
		await tick();
		expectStatus(status, 'Duplicate encoding fields blocked. Could not refresh the report. Please try again later.', true);
		expect(container.innerHTML).not.toContain('private-error');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, 'Duplicate encoding fields blocked. Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces failure even with zero counts and relocalizes formal guidance in place', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { rerender } = render(Panel, { props: { report: quiet, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, noBlocks + ' Could not refresh the report. Please try again later.', true);
		expect(region.innerHTML).not.toContain('private-error');
		await rerender({ report: { ...quiet, malformedBase64Rejections: 1234 } });
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Fehlerhaftes Base64');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expectStatus(status, 'Fehlerhaftes Base64 abgelehnt. Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('格式错误的 Base64');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		expectStatus(status, '已拒绝格式错误的 Base64。无法刷新报告。请您稍后再试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取传输编码报告。请您稍后再试。', true);
	});

	it.each(['report', 'callback'])('ignores stale completion after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report: quiet, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...quiet } });
		else await rerender({ onRefresh: () => next.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(status, noBlocks, false);
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('stale'));
		else old.resolve();
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, noBlocks + ' Refreshing report…', false);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, noBlocks + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('MIME transfer encoding panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.transfer-enc-smuggle :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style('.transfer-enc-smuggle')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.transfer-enc-smuggle')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.transfer-enc-smuggle :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.transfer-enc-smuggle :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.transfer-enc-smuggle :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('shows keyboard and programmatic focus and preserves status contrast in forced colors', () => {
		for (const selector of ['h2:focus', '.transfer-enc-smuggle :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.transfer-enc-smuggle', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

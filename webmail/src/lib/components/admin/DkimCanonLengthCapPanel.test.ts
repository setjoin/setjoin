import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type DkimCanonLengthCapReport } from './DkimCanonLengthCapPanel.svelte';
import source from './DkimCanonLengthCapPanel.svelte?raw';

const report: DkimCanonLengthCapReport = {
	compliantSignatures: 1234, bodyLengthDenials: 17, canonDowngradeRefusals: 9, disabledDomainLatches: 3
};
const quiet: DkimCanonLengthCapReport = {
	compliantSignatures: -0, bodyLengthDenials: -0, canonDowngradeRefusals: -0, disabledDomainLatches: -0
};
const warnings = {
	bodyLengthDenials: 'Signatures were rejected because the policy bans the l= tag.',
	canonDowngradeRefusals: 'Canonicalization fell below the policy minimum.',
	disabledDomainLatches: 'Signing remains blocked for disabled domains.'
};
const summary = Object.values(warnings).join(' ');
const empty = 'No DKIM activity reported.';
const clear = 'All reported signatures meet the policy.';
const unavailable = 'DKIM counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectWithdrawn(status: HTMLElement) {
	expectStatus(status, unavailable, true);
	expect(screen.getByRole('region').querySelector('dl, bdi, button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DKIM signature policy', () => {
	it('reads only the four counters once and never enumerates or displays private metadata', () => {
		const metadata = vi.fn(() => 'private-marker');
		const read = vi.fn((key: keyof DkimCanonLengthCapReport) => report[key]);
		const guarded = new Proxy({
			get compliantSignatures() { return read('compliantSignatures'); },
			get bodyLengthDenials() { return read('bodyLengthDenials'); },
			get canonDowngradeRefusals() { return read('canonDowngradeRefusals'); },
			get disabledDomainLatches() { return read('disabledDomainLatches'); },
			get domain() { return metadata(); },
			get selector() { return metadata(); },
			get signature() { return metadata(); },
			get headers() { return metadata(); },
			get body() { return metadata(); }
		}, { ownKeys() { throw new Error('private-marker'); } });
		const { container } = render(Panel, { props: { report: guarded } });
		const region = screen.getByRole('region', { name: 'DKIM signature policy (RFC 6376)' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Compliant signatures', 'Rejections for the body length tag (l=)',
			'Canonicalization downgrades refused', 'Domains locked as disabled'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '17', '9', '3']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, summary, true);
		expect(read.mock.calls.flat()).toEqual(Object.keys(report));
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-marker');
	});

	it('normalizes signed zero and states each reason independently in the persistent status', async () => {
		const { rerender } = render(Panel, { props: { report: quiet } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, empty, false);
		await rerender({ report: { ...quiet, compliantSignatures: 1 } });
		expectStatus(status, clear, false);
		for (const [key, warning] of Object.entries(warnings)) {
			await rerender({ report: { ...quiet, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expectStatus(status, warning, true);
		}
		await rerender({ report: quiet });
		expectStatus(status, empty, false);
	});

	it('isolates counts and removes controls, bidi marks, separators and the combining grapheme joiner', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u000c\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '17', '9', '3']);
	});

	it.each(Object.keys(report))('withdraws the report for inherited or throwing %s', async key => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		await rerender({ report: inherited });
		expectWithdrawn(status);

		await rerender({ report });
		expectStatus(status, summary, true);
		const get = vi.fn(() => { throw new Error('private-error'); });
		await rerender({ report: Object.defineProperty({ ...report }, key, { get }) });
		expect(get).toHaveBeenCalledTimes(1);
		expectWithdrawn(status);
		expect(container.innerHTML).not.toContain('private-error');
	});

	it.each([
		['compliantSignatures', 'bodyLengthDenials'],
		['bodyLengthDenials', 'canonDowngradeRefusals'],
		['canonDowngradeRefusals', 'disabledDomainLatches']
	] as const)('blocks cross-field TOCTOU when reading %s deletes %s', (first, later) => {
		const fallback = vi.fn(() => 1);
		const changed = { ...report };
		Object.setPrototypeOf(changed, Object.defineProperty({}, later, { get: fallback }));
		Object.defineProperty(changed, first, {
			get() {
				Reflect.deleteProperty(changed, later);
				return report[first];
			}
		});
		render(Panel, { props: { report: changed, onRefresh: vi.fn() } });
		expectWithdrawn(screen.getByRole('status'));
		expect(Object.hasOwn(changed, later)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
	});

	it('withdraws the report when an ownership check throws', () => {
		const guarded = new Proxy(report, {
			getOwnPropertyDescriptor(target, key) {
				if (key === 'canonDowngradeRefusals') throw new Error('private-error');
				return Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		const { container } = render(Panel, { props: { report: guarded, onRefresh: vi.fn() } });
		expectWithdrawn(screen.getByRole('status'));
		expect(container.innerHTML).not.toContain('private-error');
	});

	it.each([
		null, {}, Object.assign([], report), 'private', { ...report, compliantSignatures: '1' },
		{ ...report, bodyLengthDenials: NaN }, { ...report, canonDowngradeRefusals: Infinity },
		{ ...report, disabledDomainLatches: -1 }, { ...report, compliantSignatures: 0.5 },
		{ ...report, bodyLengthDenials: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, canonDowngradeRefusals: null }, { ...report, disabledDomainLatches: false }
	].map(value => ({ value })))('hides stale counts and refresh for malformed report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as DkimCanonLengthCapReport | null });
		expectWithdrawn(status);
		await rerender({ report });
		expectStatus(status, summary, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('updates number grouping and formal recovery guidance without remounting', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container, rerender } = render(Panel, { props: { report: quiet, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, empty + ' Could not refresh DKIM counts. Please try again later.', true);
		expect(container.innerHTML).not.toContain('private');
		await rerender({ report: { ...quiet, bodyLengthDenials: 1234 } });
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Signaturen wurden abgelehnt, weil die Richtlinie das l=-Tag verbietet. Die DKIM-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus(status, '策略禁止使用 l= 标签，已拒绝含此标签的签名。无法刷新 DKIM 统计数据。请您稍后再试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取 DKIM 统计数据。请您稍后再试。', true);
	});
});

describe('Scoped DKIM refresh', () => {
	it('calls refresh once without arguments or receiver, keeps warnings and permits retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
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
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, summary + ' Refreshing DKIM counts…', true);
		pending.reject(new Error('private'));
		await expect(pending.promise).rejects.toThrow('private');
		await tick();
		expectStatus(status, summary + ' Could not refresh DKIM counts. Please try again later.', true);
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, summary + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('retires a late failure after report replacement', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: quiet });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(screen.getByRole('status'), empty, false);
	});

	it('ignores stale success after the same callback is reinstated', async () => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(Panel, { props: { report: quiet, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ onRefresh: undefined });
		expectStatus(status, empty, false);
		await rerender({ onRefresh });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		stale.resolve();
		await stale.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, empty + ' Refreshing DKIM counts…', false);
		current.resolve();
		await current.promise;
		await tick();
		expectStatus(status, empty + ' Refresh requested.', false);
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
		const otherStatus = within(second.container).getByRole('status');
		expect(otherStatus.id).not.toBe(status.id);
		expect(other).toHaveAttribute('aria-describedby', otherStatus.id);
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
		expect(status.textContent).toBe(unavailable);
		expect(otherStatus.textContent).toBe(summary);
	});
});

describe('DKIM panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.dkim-canon-length-cap :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style('.dkim-canon-length-cap')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.dkim-canon-length-cap')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.dkim-canon-length-cap :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.dkim-canon-length-cap :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.dkim-canon-length-cap :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.dkim-canon-length-cap :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.dkim-canon-length-cap', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

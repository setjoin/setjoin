import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type EstEnrollPolicyReport } from './EstEnrollPolicyPanel.svelte';
import source from './EstEnrollPolicyPanel.svelte?raw';

const report: EstEnrollPolicyReport = {
	admittedEnrollments: 1234, weakKeyDenials: 2, disallowedSanRefusals: 3, revokedAccountLatches: 4
};
const empty: EstEnrollPolicyReport = {
	admittedEnrollments: -0, weakKeyDenials: 0, disallowedSanRefusals: -0, revokedAccountLatches: 0
};
const allWarnings = 'Weak keys were rejected. Disallowed subject alternative names were rejected. Revoked accounts remain blocked.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

describe('EST certificate enrollment (RFC 7030)', () => {
	it('reads only the four aggregates once and leaves certificate and account data untouched', () => {
		const privateRead = vi.fn(() => 'private-metadata');
		const data = {
			...report,
			get domain() { return privateRead(); },
			get csr() { return privateRead(); },
			get sans() { return privateRead(); },
			get accountId() { return privateRead(); }
		};
		const reads = Object.entries(report).map(([field, count]) => {
			const get = vi.fn(() => count);
			Object.defineProperty(data, field, { get });
			return get;
		});
		const guarded = new Proxy(data, {
			ownKeys() { throw new Error('The panel must not enumerate enrollment details'); }
		});
		const { container } = render(Panel, { props: { report: guarded } });
		const panel = screen.getByRole('region', { name: 'EST certificate enrollment (RFC 7030)' });
		expect(panel).toHaveAttribute('lang', 'en');
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, allWarnings, true);
		expect(status.querySelector('dl')).toBeNull();
		expect(within(panel).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Admitted enrollments', 'Requests denied for weak keys',
			'Requests refused for disallowed subject alternative names (SANs)', 'Revoked accounts still blocked'
		]);
		expect(within(panel).getAllByRole('definition').map(node => node.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '2', '3', '4']);
		for (const read of reads) expect(read).toHaveBeenCalledOnce();
		expect(privateRead).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-metadata');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('names each warning independently and distinguishes admissions from zero activity', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, 'No enrollment activity reported.', false);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		for (const [field, message, warning] of [
			['admittedEnrollments', 'Enrollment requests were admitted.', false],
			['weakKeyDenials', 'Weak keys were rejected.', true],
			['disallowedSanRefusals', 'Disallowed subject alternative names were rejected.', true],
			['revokedAccountLatches', 'Revoked accounts remain blocked.', true]
		] as const) {
			await rerender({ report: { ...empty, [field]: Number.MAX_SAFE_INTEGER } });
			expectStatus(status, message, warning);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
	});

	it('strips controls, format marks, separators and combining grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u2066\u202e' + n + '\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1234', '2', '3', '4']);
	});
});

describe('Report validation', () => {
	function expectUnavailable() {
		expectStatus(screen.getByRole('status'), 'EST enrollment counts are unavailable. Please try again later.', true);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	}

	it('withdraws the whole snapshot and refresh action until a valid replacement arrives', async () => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		for (const invalid of [
			null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, admittedEnrollments: '1' }, { ...report, weakKeyDenials: -1 },
			{ ...report, disallowedSanRefusals: 0.25 }, { ...report, disallowedSanRefusals: NaN },
			{ ...report, revokedAccountLatches: Number.MAX_SAFE_INTEGER + 1 },
			{ ...report, revokedAccountLatches: Infinity }, { ...report, weakKeyDenials: false }
		]) {
			await rerender({ report: invalid as EstEnrollPolicyReport | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ report });
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		expect(screen.getAllByRole('definition')).toHaveLength(4);
	});

	it.each(Object.keys(report))('refuses an inherited %s', field => {
		const data = { ...report };
		Object.setPrototypeOf(data, report);
		Reflect.deleteProperty(data, field);
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it.each(Object.keys(report))('contains a throwing %s getter without exposing errors or partial data', field => {
		const data = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-detail'); }
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it.each(['weakKeyDenials', 'disallowedSanRefusals', 'revokedAccountLatches'])(
		'prevents cross-field prototype fallback when a getter deletes %s', field => {
			const inherited = vi.fn(() => 0);
			const data = {
				...report,
				get admittedEnrollments() {
					Reflect.deleteProperty(this, field);
					return 1;
				}
			};
			Object.setPrototypeOf(data, { get [field]() { return inherited(); } });
			render(Panel, { props: { report: data, onRefresh: vi.fn() } });
			expect(Object.hasOwn(data, field)).toBe(false);
			expect(inherited).not.toHaveBeenCalled();
			expectUnavailable();
		}
	);
});

describe('Refresh counts', () => {
	it('preserves the warning and focus, suppresses duplicates and redacts failures and results', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAccessibleDescription(allWarnings + ' Refreshing counts…');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-error'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expectStatus(status, allWarnings + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-error');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(container.innerHTML).not.toContain('private-result');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback', 'withdrawal'])('ignores stale completions after %s changes', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ report: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ report: { ...report } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') stale.resolve();
		else stale.reject(new Error('obsolete'));
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(screen.getByRole('status'), allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await waitFor(() => expectStatus(screen.getByRole('status'), allWarnings + ' Refresh requested.', true));
	});

	it.each(['report', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal only in its own panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const other = within(second.container);
		const button = panel.getByRole('button');
		const outside = other.getByRole('button');
		const status = panel.getByRole('status');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		if (change === 'report') await first.rerender({ report: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
		outside.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});

	it('announces a refresh failure even when no guard fired, then clears the warning on retry', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private-error')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: empty, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		expectStatus(status, 'No enrollment activity reported. Could not refresh counts. Please try again.', true);
		await fireEvent.click(button);
		expectStatus(status, 'No enrollment activity reported. Refresh requested.', false);
	});

	it('switches locale while busy and localizes synchronous failures without moving focus', async () => {
		const task = Promise.withResolvers<void>();
		const germanWarnings = 'Schwache Schlüssel wurden abgelehnt. Unzulässige Alternativnamen wurden abgelehnt. Widerrufene Konten bleiben gesperrt.';
		const onRefresh = vi.fn<() => void | Promise<void>>(() => { throw new Error('private-error'); })
			.mockReturnValueOnce(task.promise);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(panel).toHaveAccessibleName('EST-Zertifikatsregistrierung (RFC 7030)');
		expectStatus(status, germanWarnings + ' Statistik wird aktualisiert…', true);
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expectStatus(status, germanWarnings + ' Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(panel).toHaveAccessibleName('EST 证书注册（RFC 7030）');
		expectStatus(status, '密钥强度不足的请求已被拒绝。主题备用名称不符合策略的请求已被拒绝。已撤销的账号仍处于禁用状态。无法刷新统计数据。请您重试。', true);
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-error');
		expect(button).toHaveFocus();
	});
});

describe('EST enrollment panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.est-enroll :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style('.est-enroll')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.est-enroll')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.est-enroll :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.est-enroll :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.est-enroll :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.est-enroll :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.est-enroll', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SmtpEtrnRejectAuditReport } from './SmtpEtrnRejectAuditPanel.svelte';
import source from './SmtpEtrnRejectAuditPanel.svelte?raw';

const report: SmtpEtrnRejectAuditReport = {
	uniformRejections: 1234, rateLimitedBuckets: 57, expiredBucketEvictions: 9, revokedListenerLatches: 2
};
const empty: SmtpEtrnRejectAuditReport = {
	uniformRejections: -0, rateLimitedBuckets: 0, expiredBucketEvictions: -0, revokedListenerLatches: 0
};
const clear = 'No rejections, rate limits, bucket evictions or listener locks reported.';
const messages = {
	uniformRejections: 'Commands received a uniform rejection reply.',
	rateLimitedBuckets: 'Some buckets reached the rate limit.',
	expiredBucketEvictions: 'Expired buckets were removed.',
	revokedListenerLatches: 'The server locked revoked listeners.'
} satisfies Record<keyof SmtpEtrnRejectAuditReport, string>;
const allMessages = Object.values(messages).join(' ');
const keys = Object.keys(report) as (keyof SmtpEtrnRejectAuditReport)[];

function expectStatus(text: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus('SMTP rejection counts are unavailable. Please try again later.', true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SMTP legacy command rejection audit', () => {
	it('reads only the four counters once, even across locale changes', async () => {
		const metadata = vi.fn(() => 'private-detail');
		const data = { ...report };
		for (const field of ['email', 'ip', 'peerIp', 'sessionId', 'listenerId', 'command', 'argument']) {
			Object.defineProperty(data, field, { enumerable: true, get: metadata });
		}
		const reads = keys.map(key => {
			const get = vi.fn(() => report[key]);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const guarded = new Proxy(data, {
			ownKeys() { throw new Error('Unexpected enumeration'); }
		});
		const { container } = render(Panel, { props: { report: guarded } });
		const panel = screen.getByRole('region', { name: 'SMTP rejections for VRFY, EXPN, ETRN and ATRN' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Uniform rejections', 'Rate-limited buckets', 'Expired buckets evicted', 'Locks triggered by listener revocation'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '57', '9', '2']);
		expect(screen.getByRole('status')).toHaveAttribute('aria-atomic', 'true');
		expectStatus(allMessages, true);
		setLocale('de');
		await tick();
		expect(screen.getByText('1.234')).toBeVisible();
		for (const read of reads) expect(read).toHaveBeenCalledOnce();
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('announces exactly the nonzero counters for all combinations in one persistent status', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(clear, false);
		for (let mask = 1; mask < 2 ** keys.length; mask++) {
			const active = keys.filter((_, index) => mask & (1 << index));
			const counts = { ...empty };
			for (const key of active) counts[key] = Number.MAX_SAFE_INTEGER;
			await rerender({ report: counts });
			expect(screen.getAllByText('9,007,199,254,740,991')).toHaveLength(active.length);
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(active.map(key => messages[key]).join(' '), active.some(key => key !== 'expiredBucketEvictions'));
		}
	});

	it.each([
		['controls, bidi marks and line separators', '\u0000\u000c\u0085\u2066\u202e\u2028\u2029'],
		['combining grapheme joiners', '\u034f\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs spaces', ' \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000']
	])('strips %s from each isolated count', (_, marks) => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) => marks + n + marks);
		const { container } = render(Panel, { props: { report } });
		const numbers = container.querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1234', '57', '9', '2']);
	});

	it('withdraws all counts and refresh on invalid input, then recovers in place', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const malformed: unknown[] = [null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of keys) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			malformed.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', 1n, true, null, [1]]) {
				malformed.push({ ...report, [key]: value });
			}
		}
		for (const value of malformed) {
			await rerender({ report: value as SmtpEtrnRejectAuditReport | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allMessages, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each(keys)('fails closed when the %s getter throws', field => {
		const input = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-getter'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-getter');
	});

	it.each(keys.flatMap((earlier, index) =>
		keys.slice(index + 1).map(later => [earlier, later] as const)
	))('rejects prototype fallback if reading %s removes %s', (earlier, later) => {
		const inherited = vi.fn(() => 88);
		const changing = { ...report };
		Object.setPrototypeOf(changing, Object.defineProperty({}, later, { get: inherited }));
		Object.defineProperty(changing, earlier, {
			get() {
				Reflect.deleteProperty(changing, later);
				return 1;
			}
		});
		render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expect(Object.hasOwn(changing, later)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('never coerces a counter object or treats an invalid callback as an action', async () => {
		const valueOf = vi.fn(() => 1);
		const input = { ...report, rateLimitedBuckets: { valueOf } } as unknown as SmtpEtrnRejectAuditReport;
		const { rerender } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(valueOf).not.toHaveBeenCalled();
		await rerender({ report, onRefresh: 'private' as unknown as () => void });
		expectStatus(allMessages, true);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('rejects a report when the ownership check itself throws', () => {
		const input = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private-descriptor'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-descriptor');
	});
});

describe('SMTP rejection count refresh', () => {
	it('keeps focus, suppresses duplicates and preserves messages through failure and retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allMessages + ' Refreshing counts…', true);
		pending.reject(new Error('private-error'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expectStatus(allMessages + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(allMessages + ' Refresh requested.', true);
		expect(container.innerHTML).not.toContain('private-');
		expect(button).toHaveFocus();
	});

	it('localizes formal guidance and synchronous failures without losing focus or counts', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(allMessages + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveAccessibleName('SMTP-Ablehnungen für VRFY, EXPN, ETRN und ATRN');
		expect(panel).toHaveTextContent('Buckets mit erreichtem Ratenlimit');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus('Der Server hat Befehle mit einer einheitlichen Antwort abgelehnt. ' +
			'Einige Buckets haben das Ratenlimit erreicht. Abgelaufene Buckets wurden entfernt. ' +
			'Der Server hat widerrufene Listener gesperrt. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveAccessibleName('SMTP 命令 VRFY、EXPN、ETRN 和 ATRN 的拒绝统计');
		expect(panel).toHaveTextContent('已清理的过期桶数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus('服务器已使用统一回复拒绝命令。部分桶已达到速率上限。服务器已清理过期桶。服务器已锁定被吊销的监听器。无法刷新统计。请您重试。', true);
		await rerender({ report: empty });
		await fireEvent.click(button);
		expectStatus('未报告命令拒绝、限速、过期桶清理或监听器锁定事件。无法刷新统计。请您重试。', true);
		await rerender({ report: null });
		expectStatus('暂时无法获取 SMTP 拒绝统计。请您稍后再试。', true);
		setLocale('de');
		await tick();
		expectStatus('Die Statistik zu SMTP-Ablehnungen ist nicht verfügbar. Versuchen Sie es später erneut.', true);
	});

	it.each(['report', 'callback'])('ignores late completions after replacing the %s', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report: empty, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender(change === 'report' ? { report: { ...empty } } : { onRefresh: () => next.promise });
		expectStatus(clear, false);
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') stale.reject(new Error('stale'));
		else stale.resolve();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(clear + ' Refreshing counts…', false);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(clear + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
		const pending = Promise.withResolvers<void>();
		const props = { report, onRefresh: () => pending.promise };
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
		await fireEvent.click(button);
		expect(status.textContent).toBe(allMessages + ' Refreshing counts…');
		expect(otherStatus.textContent).toBe(allMessages);
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		pending.reject(new Error('stale'));
		await tick();
		expect(status.textContent).toBe(allMessages);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('SMTP rejection audit panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.smtp-etrn-reject-audit :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style('.smtp-etrn-reject-audit')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.smtp-etrn-reject-audit')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minWidth: 'var(--control-height)', minHeight: 'var(--control-height)',
			paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(import.meta.dirname, '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.smtp-etrn-reject-audit :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.smtp-etrn-reject-audit :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.smtp-etrn-reject-audit :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.smtp-etrn-reject-audit :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.smtp-etrn-reject-audit', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

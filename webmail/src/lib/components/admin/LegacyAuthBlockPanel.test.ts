import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type LegacyAuthBlockReport } from './LegacyAuthBlockPanel.svelte';
import source from './LegacyAuthBlockPanel.svelte?raw';

const report: LegacyAuthBlockReport = {
	basicImapBlocks: 1234, basicSmtpBlocks: 23, basicPop3Blocks: 45, ntlmBlocks: 67, easV12Blocks: 89,
	activeScopedExceptions: 3, adminHardBlocks: 5, latchedRevocations: 7
};
const empty: LegacyAuthBlockReport = {
	basicImapBlocks: -0, basicSmtpBlocks: 0, basicPop3Blocks: 0, ntlmBlocks: 0, easV12Blocks: 0,
	activeScopedExceptions: 0, adminHardBlocks: 0, latchedRevocations: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function counts() {
	return screen.getAllByRole('definition').map(node => node.querySelector('bdi[dir="auto"]')?.textContent);
}

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent(/^Legacy authentication counts are unavailable\. Please try again later\.$/);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('Legacy authentication blocks', () => {
	it('reads only the eight approved counts, once each, and separates protocols from policy', () => {
		const privateRead = vi.fn(() => 'private detail');
		const reads = vi.fn();
		const data = new Proxy({
			...report,
			get email() { return privateRead(); },
			get clientIp() { return privateRead(); },
			get clientBanner() { return privateRead(); },
			get exceptionId() { return privateRead(); }
		}, {
			get(target, key) {
				if (typeof key === 'string') reads(key);
				return Reflect.get(target, key);
			},
			ownKeys() { throw new Error('Unexpected enumeration'); }
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Legacy authentication blocks' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Legacy sign-ins were blocked. Active exceptions apply only within their approved scope. Revoked exceptions remain blocked.');
		expect(status.querySelector('dl')).toBeNull();
		const lists = region.querySelectorAll('dl');
		expect(lists).toHaveLength(2);
		expect(lists[0]).toHaveAccessibleName('Blocked sign-ins by protocol');
		expect(lists[1]).toHaveAccessibleName('Exceptions and restrictions');
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Basic (IMAP)', 'Basic (SMTP)', 'Basic (POP3)', 'NTLM', 'Exchange ActiveSync (EAS v12)',
			'Active scoped exceptions', 'Admin sign-ins blocked without exception', 'Exceptions permanently revoked'
		]);
		expect(counts()).toEqual(['1,234', '23', '45', '67', '89', '3', '5', '7']);
		expect(reads.mock.calls.flat()).toEqual(Object.keys(report));
		expect(privateRead).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private detail');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes zero activity, protocol and admin blocks, scoped exceptions and persistent revocations', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No blocked sign-ins reported\.$/);
		expect(counts()).toEqual(Array(8).fill('0'));
		for (const key of ['basicImapBlocks', 'basicSmtpBlocks', 'basicPop3Blocks', 'ntlmBlocks', 'easV12Blocks', 'adminHardBlocks']) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(status).toHaveTextContent(/^Legacy sign-ins were blocked\.$/);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ report: { ...empty, activeScopedExceptions: 1 } });
		expect(status).toHaveTextContent(/^No blocked sign-ins reported\. Active exceptions apply only within their approved scope\.$/);
		await rerender({ report: { ...empty, latchedRevocations: 1 } });
		expect(status).toHaveTextContent(/^No blocked sign-ins reported\. Revoked exceptions remain blocked\.$/);
	});

	it('strips controls, directional marks, separators and grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u034f\u202e' + n + '\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		expect(counts()).toEqual(['1234', '23', '45', '67', '89', '3', '5', '7']);
	});

	it.each(Object.keys(report))('rejects an inherited %s count', key => {
		const inherited = { ...report };
		Reflect.deleteProperty(inherited, key);
		Object.setPrototypeOf(inherited, report);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('never falls back to the prototype when an earlier getter deletes a later counter', () => {
		const fallback = vi.fn(() => 7);
		const changed = {
			...report,
			get basicImapBlocks() {
				Reflect.deleteProperty(this, 'latchedRevocations');
				return 1234;
			}
		};
		Object.setPrototypeOf(changed, { get latchedRevocations() { return fallback(); } });
		render(Panel, { props: { report: changed, onRefresh: vi.fn() } });
		expect(Object.hasOwn(changed, 'latchedRevocations')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('withdraws previous counts and refresh on a throwing getter, then recovers with a fresh report', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const read = vi.fn(() => { throw new Error('private detail'); });
		await rerender({ report: { ...report, get adminHardBlocks() { return read(); } } });
		expect(read).toHaveBeenCalledOnce();
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private detail');
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it.each([
		null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
		{ ...report, basicImapBlocks: '1234' }, { ...report, basicSmtpBlocks: -1 },
		{ ...report, basicPop3Blocks: 0.3 }, { ...report, ntlmBlocks: NaN }, { ...report, easV12Blocks: Infinity },
		{ ...report, activeScopedExceptions: null }, { ...report, adminHardBlocks: false },
		{ ...report, latchedRevocations: Number.MAX_SAFE_INTEGER + 1 }
	].map(value => ({ value })))('hides the full report and action for malformed input %#', ({ value }) => {
		render(Panel, { props: { report: value as LegacyAuthBlockReport | null, onRefresh: vi.fn() } });
		expectUnavailable();
	});
});

describe('Legacy authentication refresh', () => {
	it('retains focus and warnings, blocks duplicate requests and allows retry after a redacted failure', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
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
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Revoked exceptions remain blocked. Refreshing counts…');
		pending.reject(new Error('private detail'));
		await waitFor(() => expect(status).toHaveTextContent('Could not refresh counts. Please try again.'));
		expect(container.innerHTML).not.toContain('private detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Revoked exceptions remain blocked. Refresh requested.');
		expect(button).toHaveFocus();
	});

	it('localizes counts and synchronous failure guidance without remounting', async () => {
		const onRefresh = () => { throw new Error('private detail'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private detail');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(region).toHaveTextContent('1.234');
		expect(status).toHaveTextContent('Widerrufene Ausnahmen bleiben gesperrt. Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(region).toHaveTextContent('1,234');
		expect(status).toHaveTextContent('已撤销的例外仍不可用。无法刷新统计数据。请您重试。');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('ignores stale completion after replacing the %s', async change => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else await rerender({ onRefresh: () => current.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') stale.reject(new Error('stale'));
		else stale.resolve();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		current.resolve();
		await waitFor(() => expect(status).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal within the focused panel', async change => {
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

describe('Legacy authentication panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.legacy-auth :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and provides a 44 by 44 touch target', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button)).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('keeps busy controls opaque and bordered at rest, on hover and while pressed', () => {
		const hover = '.legacy-auth :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.legacy-auth :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.legacy-auth :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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

	it('preserves keyboard focus, heading focus and visible boundaries in forced colors', () => {
		for (const selector of ['h2:focus', '.legacy-auth :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.legacy-auth', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type TotpBackupCodeEntropyReport } from './TotpBackupCodeEntropyPanel.svelte';
import source from './TotpBackupCodeEntropyPanel.svelte?raw';

const report: TotpBackupCodeEntropyReport = {
	verifiedBurns: 1234, weakEntropyDenials: 5, regenCapBlocks: 6, compromisedUserLatches: 7
};
const empty: TotpBackupCodeEntropyReport = {
	verifiedBurns: -0, weakEntropyDenials: 0, regenCapBlocks: -0, compromisedUserLatches: 0
};

const clear = 'No denials, blocked requests or compromised accounts reported.';
const weak = 'Some backup codes had too little entropy and were rejected.';
const blocked = 'The regeneration limit blocked some requests.';
const latched = 'Some accounts remain flagged as compromised.';
const warnings = [weak, blocked, latched].join(' ');
const unavailable = 'Backup code counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('TOTP backup code entropy', () => {
	it('reads only the four authorized counts once and never reads codes, hashes or identifiers', () => {
		const data = { ...report };
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const forbidden = vi.fn(() => { throw new Error('sensitive-detail'); });
		for (const key of ['code', 'backupCodes', 'hash', 'userId', 'tenantId']) {
			Object.defineProperty(data, key, { enumerable: true, get: forbidden });
		}
		const { container } = render(Panel, { props: { report: new Proxy(data, {
			ownKeys() { throw new Error('sensitive-detail'); }
		}) } });
		expect(screen.getByRole('region', { name: 'TOTP backup code entropy' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(forbidden).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive-');
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(4);
		expect(count('Backup codes verified and spent')?.textContent).toBe('1,234');
		expect(count('Denials for insufficient entropy')?.textContent).toBe('5');
		expect(count('Regenerations blocked by the limit')?.textContent).toBe('6');
		expect(count('Accounts flagged as compromised')?.textContent).toBe('7');
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, warnings, true);
		expect(status.querySelector('dl')).toBeNull();
		expect(status.id).not.toBe('');
		expect(screen.getByRole('region')).toHaveAttribute('aria-labelledby', screen.getByRole('heading', { level: 2 }).id);
	});

	it('keeps verified burns neutral and names every active warning in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, clear, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const [key, message] of Object.entries({
			verifiedBurns: clear, weakEntropyDenials: weak,
			regenCapBlocks: blocked, compromisedUserLatches: latched
		})) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, message, key !== 'verifiedBurns');
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ report: { ...report, compromisedUserLatches: 0 } });
		expectStatus(status, weak + ' ' + blocked, true);
		await rerender({ report: { ...report, regenCapBlocks: 0 } });
		expectStatus(status, weak + ' ' + latched, true);
		await rerender({ report: { ...report, weakEntropyDenials: 0 } });
		expectStatus(status, blocked + ' ' + latched, true);
		await rerender({ report });
		expectStatus(status, warnings, true);
	});

	it.each(Object.keys(report))('discards partial counts and exception details when the %s getter throws', key => {
		const get = vi.fn(() => { throw new Error('sensitive-detail'); });
		const unreadable = Object.defineProperty({ ...report }, key, { get });
		const { container } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive-detail');
	});

	it.each(['weakEntropyDenials', 'regenCapBlocks', 'compromisedUserLatches'])(
		'prevents cross-field TOCTOU when an earlier getter exposes a prototype fallback for %s', key => {
			const fallback = vi.fn(() => 0);
			const prototype = Object.defineProperty({}, key, { get: fallback });
			const mutating = {
				...report,
				get verifiedBurns() {
					Reflect.deleteProperty(this, key);
					return 1;
				}
			};
			Object.setPrototypeOf(mutating, prototype);
			const { container } = render(Panel, { props: { report: mutating, onRefresh: vi.fn() } });
			expect(Object.hasOwn(mutating, key)).toBe(false);
			expect(fallback).not.toHaveBeenCalled();
			expectStatus(screen.getByRole('status'), unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
		}
	);

	it('withdraws all counts and actions for missing, inherited or unsafe values', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			new Proxy(report, { getOwnPropertyDescriptor() { throw new Error('sensitive-detail'); } })
		];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 1.5, 1n, '0', 'sensitive-detail', false, null, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as TotpBackupCodeEntropyReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('sensitive-detail');
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ report });
		expectStatus(status, warnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it.each([
		['controls, bidi marks and line separators', '\u0000\u000c\u0085\u061c\u202e\u2028\u2029\ufeff'],
		['combining grapheme joiners', '\u034f\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs spaces', '\u0020\u00a0\u1680\u2003\u2007\u202f\u205f\u3000']
	])('strips %s from every isolated count while retaining grouping punctuation', (_, marks) => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => marks + original(n).split('').join(marks) + marks
		);
		const { container } = render(Panel, { props: { report } });
		const counts = container.querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1,234', '5', '6', '7']);
	});

	it('localizes counts and formal retry guidance without losing focus or leaking synchronous errors', async () => {
		const onRefresh = () => { throw new Error('sensitive-detail'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, warnings + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('sensitive-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('Geprüfte und verbrauchte Ersatzcodes')?.textContent).toBe('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus(status, 'Einige Ersatzcodes wurden wegen zu geringer Entropie abgelehnt. ' +
			'Das Limit für Neuausstellungen hat einige Anfragen blockiert. ' +
			'Einige Konten bleiben als kompromittiert markiert. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('已验证并核销的备用码数')?.textContent).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '部分备用码因熵值不足而被拒绝。部分重新生成请求因达到上限而被拦截。部分账户仍标记为已失陷。无法刷新统计数据。请您重试。', true);
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('blocks duplicate activation, hides spinner announcements and recovers from a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, clear + ' Refreshing counts…', false);
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expectStatus(status, clear + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		expect(count('Backup codes verified and spent')?.textContent).toBe('0');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, clear + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('ignores stale results after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const run = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			callback.current = () => next.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(status, warnings, true);
		await fireEvent.click(button);
		if (change === 'report') old.resolve();
		else old.reject(new Error('private-detail'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, warnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, warnings + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('moves focus before %s withdrawal only in the affected panel', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('TOTP backup code entropy panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.totp-backup-entropy :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses the 44px touch target in both dimensions', () => {
		expect(style('.totp-backup-entropy')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.status-dot')?.background).toBe('var(--info-solid)');
		expect(style('.status-dot.warning')?.background).toBe('var(--warning-solid)');
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', maxWidth: '100%' });
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves heading and button focus and system borders in forced colors', () => {
		for (const selector of ['h2:focus', '.totp-backup-entropy :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.totp-backup-entropy', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy text and borders legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.totp-backup-entropy :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});

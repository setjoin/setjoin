import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type StarttlsStripDetectReport } from './StarttlsStripDetectPanel.svelte';
import source from './StarttlsStripDetectPanel.svelte?raw';

const report: StarttlsStripDetectReport = {
	verifiedUpgrades: 1234,
	injectedPostStarttlsCommandBlocks: 17,
	plaintextAuthRefusals: 9,
	latchedStripAborts: 3
};
const quiet: StarttlsStripDetectReport = {
	verifiedUpgrades: -0,
	injectedPostStarttlsCommandBlocks: 0,
	plaintextAuthRefusals: -0,
	latchedStripAborts: 0
};
const quietText = 'No STARTTLS activity reported.';
const clear = 'Upgrades verified. No blocks, refusals or aborts reported.';
const unavailable = 'The STARTTLS report is unavailable. Please try again later.';
const findings = 'Command injection blocked after STARTTLS. Authentication refused on plaintext connections. ' +
	'Connections aborted because STARTTLS was removed.';

function checkStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(status.textContent?.trim()).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SMTP STARTTLS downgrade detection', () => {
	it('reads each aggregate once without enumerating or reading session data', () => {
		const metadata = vi.fn(() => 'sensitive');
		const extra = {
			...report,
			get sender() { return metadata(); },
			get hostname() { return metadata(); },
			get ip() { return metadata(); },
			get banner() { return metadata(); },
			get auth() { return metadata(); }
		};
		const reads: string[] = [];
		const guarded = new Proxy(extra, {
			ownKeys() { throw new Error('sensitive'); },
			get(target, key, receiver) {
				if (typeof key === 'string') reads.push(key);
				return Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Panel, { props: { report: guarded } });
		const region = screen.getByRole('region', { name: 'SMTP STARTTLS downgrade detection' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Verified TLS upgrades', 'Injected commands blocked after STARTTLS',
			'Authentication attempts refused on plaintext connections',
			'Connections aborted by the STARTTLS stripping latch'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '17', '9', '3']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		checkStatus(status, findings, true);
		expect(reads).toEqual(Object.keys(report));
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive');
	});

	it.each([
		['verifiedUpgrades', clear, false],
		['injectedPostStarttlsCommandBlocks', 'Command injection blocked after STARTTLS.', true],
		['plaintextAuthRefusals', 'Authentication refused on plaintext connections.', true],
		['latchedStripAborts', 'Connections aborted because STARTTLS was removed.', true]
	] as const)('announces %s alone and resets to a neutral status for zero counts', async (key, text, warning) => {
		const { rerender } = render(Panel, { props: { report } });
		const status = screen.getByRole('status');
		await rerender({ report: { ...quiet, [key]: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		checkStatus(status, text, warning);
		await rerender({ report: quiet });
		expect(screen.getByRole('status')).toBe(status);
		checkStatus(status, quietText, false);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
	});

	it('isolates counts and removes controls, bidi marks, separators and the combining grapheme joiner', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '17', '9', '3']);
	});

	it.each(Object.keys(report))('fails closed for inherited and throwing %s', async key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		const { container, rerender } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		checkStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();

		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		const get = vi.fn(() => { throw new Error('sensitive'); });
		await rerender({ report: Object.defineProperty({ ...report }, key, { get }) });
		expect(get).toHaveBeenCalledTimes(1);
		checkStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive');
	});

	it.each(['injectedPostStarttlsCommandBlocks', 'plaintextAuthRefusals', 'latchedStripAborts'])(
		'prevents cross-field TOCTOU prototype fallback when the first getter deletes %s', key => {
			const fallback = vi.fn(() => 17);
			const mutated = { ...report };
			Object.setPrototypeOf(mutated, { get [key]() { return fallback(); } });
			Object.defineProperty(mutated, 'verifiedUpgrades', {
				get() {
					Reflect.deleteProperty(mutated, key);
					return 1;
				}
			});
			const { container } = render(Panel, { props: { report: mutated, onRefresh: vi.fn() } });
			checkStatus(screen.getByRole('status'), unavailable, true);
			expect(Object.hasOwn(mutated, key)).toBe(false);
			expect(fallback).not.toHaveBeenCalled();
			expect(container.querySelector('dl, bdi, button')).toBeNull();
		}
	);

	it('withdraws the report if checking counter ownership throws', () => {
		const guarded = new Proxy(report, {
			getOwnPropertyDescriptor(target, key) {
				if (key === 'latchedStripAborts') throw new Error('sensitive');
				return Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		const { container } = render(Panel, { props: { report: guarded, onRefresh: vi.fn() } });
		checkStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive');
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, verifiedUpgrades: '1' },
		{ ...report, injectedPostStarttlsCommandBlocks: NaN }, { ...report, plaintextAuthRefusals: Infinity },
		{ ...report, latchedStripAborts: -1 }, { ...report, verifiedUpgrades: 0.5 },
		{ ...report, injectedPostStarttlsCommandBlocks: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, plaintextAuthRefusals: null }, { ...report, latchedStripAborts: false }
	].map(value => ({ value })))('withdraws counts and actions for invalid snapshot %#', async ({ value }) => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as StarttlsStripDetectReport | null });
		expect(screen.getByRole('status')).toBe(status);
		checkStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		await rerender({ report });
		checkStatus(status, findings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('localizes totals, findings and formal recovery guidance without losing focus', async () => {
		const onRefresh = () => { throw new Error('sensitive'); };
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('sensitive');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Verifizierte TLS-Upgrades');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		checkStatus(status, 'Eingeschleuste Befehle nach STARTTLS blockiert. Anmeldung über unverschlüsselte Verbindungen abgelehnt. ' +
			'Verbindungen abgebrochen, weil STARTTLS entfernt wurde. Der Bericht konnte nicht aktualisiert werden. ' +
			'Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('STARTTLS 后拦截的注入命令数');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		checkStatus(status, '已拦截 STARTTLS 后的命令注入。已拒绝明文连接上的身份验证。检测到 STARTTLS 被移除，已中止连接。无法刷新报告。请您稍后再试。', true);
		await rerender({ report: null });
		checkStatus(status, '暂时无法获取 STARTTLS 报告。请您稍后再试。', true);
	});
});

describe('STARTTLS refresh', () => {
	it('prevents duplicate requests without dropping focus or hiding warnings, redacts failures and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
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
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleName('Refresh report');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		checkStatus(status, findings + ' Refreshing the report…', true);
		pending.reject(new Error('private'));
		await waitFor(() => checkStatus(status, findings + ' Could not refresh the report. Please try again later.', true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		checkStatus(status, findings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('warns on a failed refresh even when all counts are zero', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error()).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: quiet, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		checkStatus(status, quietText + ' Could not refresh the report. Please try again later.', true);
		await fireEvent.click(button);
		checkStatus(status, quietText + ' Refresh requested.', false);
	});

	it('retires pending feedback when the parent replaces the report', async () => {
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
		checkStatus(screen.getByRole('status'), quietText, false);
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after the original callback returns', async settle => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		callback.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		callback.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		checkStatus(screen.getByRole('status'), findings + ' Refreshing the report…', true);
		current.resolve();
		await waitFor(() => checkStatus(screen.getByRole('status'), findings + ' Refresh requested.', true));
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

describe('STARTTLS panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.starttls-strip :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style('.starttls-strip')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.starttls-strip')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.starttls-strip :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.starttls-strip :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.starttls-strip :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.starttls-strip :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.starttls-strip', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

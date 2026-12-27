import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type AdminAuditSinkPinReport } from './AdminAuditSinkPinPanel.svelte';
import source from './AdminAuditSinkPinPanel.svelte?raw';

const empty: AdminAuditSinkPinReport = {
	chainedRecords: 0, pinMismatchDenials: 0, disableAttemptBlocks: 0, compromisedSinkLatches: 0
};
const report: AdminAuditSinkPinReport = {
	chainedRecords: 1234, pinMismatchDenials: 2, disableAttemptBlocks: 3, compromisedSinkLatches: 4
};
const warnings = {
	pinMismatchDenials: 'Writes were denied because the audit sink did not match its pin.',
	disableAttemptBlocks: 'Attempts to disable the audit sink were blocked.',
	compromisedSinkLatches: 'The audit sink was locked after a compromise was detected.'
};
const allWarnings = Object.values(warnings).join(' ');
const unavailable = 'Audit sink counts are unavailable. Please try again later.';
const quiet = 'No chained records or pinning incidents were reported.';
const clear = 'Audit records were chained. No pinning incidents were reported.';

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	expect(status.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Audit sink pinning', () => {
	it('reads each count once, ignores sensitive metadata and reports simultaneous incidents', () => {
		const reads: PropertyKey[] = [];
		const data = new Proxy({
			...report, endpoint: 'private-endpoint', digest: 'private-digest',
			secret: 'private-secret', actor: 'private-actor'
		}, {
			get(target, key) {
				reads.push(key);
				return Reflect.get(target, key);
			},
			ownKeys() { throw new Error('Unexpected enumeration'); }
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Audit sink pinning' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getAllByRole('term').map(dt => [dt.textContent, dt.nextElementSibling?.textContent])).toEqual([
			['Chained records', '1,234'],
			['Pin mismatch denials', '2'],
			['Blocked disable attempts', '3'],
			['Compromised sink latches', '4']
		]);
		expect(reads).toEqual(Object.keys(report));
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expectStatus(status, allWarnings, true);
	});

	it.each(Object.entries(warnings))('explains %s even when it is the only warning', (key, message) => {
		render(Panel, { props: { report: { ...empty, [key]: 1 } } });
		expectStatus(screen.getByRole('status'), message, true);
	});

	it('distinguishes unavailable, zero and chained counts and normalizes signed zero', async () => {
		const { rerender } = render(Panel, { props: { report: null } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		await rerender({ report: { ...empty, chainedRecords: -0, compromisedSinkLatches: -0 } });
		expectStatus(status, quiet, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, chainedRecords: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, clear, false);
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
	});

	it('withdraws all counts and refresh on missing, inherited or malformed inputs', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, chainedRecords: Number.MAX_SAFE_INTEGER + 1 }, { ...report, pinMismatchDenials: NaN },
			{ ...report, disableAttemptBlocks: 0.5 }, { ...report, compromisedSinkLatches: Infinity },
			{ ...report, chainedRecords: 'private-value' }, { ...report, pinMismatchDenials: false }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.assign(Object.create(report), incomplete), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as AdminAuditSinkPinReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('redacts throwing getters and recovers on a fresh complete report', async () => {
		const unreadable = {
			...report, get disableAttemptBlocks(): number { throw new Error('private-detail'); }
		};
		const { container, rerender } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(container.innerHTML).not.toContain('private-detail');
		expect(container.querySelector('dl, button')).toBeNull();
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('never reads the prototype if an earlier getter deletes a later counter', () => {
		const inherited = vi.fn(() => 0);
		const prototype = Object.defineProperty({}, 'compromisedSinkLatches', { get: inherited });
		const data = {
			...report,
			get chainedRecords() {
				Reflect.deleteProperty(this, 'compromisedSinkLatches');
				return 1;
			}
		};
		Object.setPrototypeOf(data, prototype);
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'compromisedSinkLatches')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it.each([
		['controls and line separators', '\u000c\u0085\u202e\u2066\u2028\u2029'],
		['combining grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['space separators (Zs)', ' \u00a0\u1680\u2007\u202f\u205f\u3000']
	])('strips %s from every isolated number', (_, characters) => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => characters + format(n) + characters
		);
		const { container } = render(Panel, { props: { report } });
		const values = container.querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(values, value => value.textContent)).toEqual(['1,234', '2', '3', '4']);
	});
});

describe('Refresh counts', () => {
	it('retains focus and warnings through duplicate clicks, redacted rejection and retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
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
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		request.reject(new Error('private-error'));
		await expect(request.promise).rejects.toThrow('private-error');
		await tick();
		expectStatus(status, allWarnings + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-error');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('keeps the status and focus through a synchronous failure and locale changes', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { rerender } = render(Panel, { props: { report: { ...empty, chainedRecords: 1234 }, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, clear + ' Could not refresh the counts. Please try again.', true);
		expect(region.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Pinning des Auditprotokollziels');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Verkettete Einträge').nextElementSibling?.textContent).toBe('1.234');
		expectStatus(status, 'Auditprotokolleinträge wurden verkettet. Es wurden keine Pinning-Vorfälle gemeldet. '
			+ 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('审计日志接收端固定');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('已入链的审计记录数').nextElementSibling?.textContent).toBe('1,234');
		expectStatus(status, '审计记录已入链，未报告接收端固定异常。无法刷新统计。请您重试。', true);
		expect(button).toHaveFocus();
		await rerender({ report });
		expectStatus(status, '审计日志接收端与固定值不符，已拒绝写入。已阻止停用审计日志接收端的尝试。'
			+ '检测到审计日志接收端受损，已将其锁定。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取审计日志接收端统计。请您稍后再试。', true);
	});

	it.each(['report', 'callback'])('ignores an obsolete refresh after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const run = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report: empty, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...empty } });
		else {
			callback.current = () => next.promise;
			await tick();
		}
		expectStatus(status, quiet, false);
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') {
			old.reject(new Error('obsolete'));
			await expect(old.promise).rejects.toThrow('obsolete');
		} else {
			old.resolve();
			await old.promise;
		}
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, quiet + ' Refreshing counts…', false);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, quiet + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('blurs before disconnect on %s loss only in the focused panel', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(render(Panel, { props: { report, onRefresh } }).container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('Audit sink pinning styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.admin-audit-sink-pin :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves desktop and touch targets', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', maxWidth: '100%'
		});
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.admin-audit-sink-pin :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves focus and system boundaries in forced colors', () => {
		for (const selector of ['h2:focus', '.admin-audit-sink-pin :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.admin-audit-sink-pin', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the wait cursor and full-contrast busy border at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.admin-audit-sink-pin :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cssText).toBe('cursor: wait;');
			else expect(style(disabled)).toBeUndefined();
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

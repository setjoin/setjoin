import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type AuditExportScopeReport } from './AuditExportScopePanel.svelte';
import source from './AuditExportScopePanel.svelte?raw';

const empty: AuditExportScopeReport = {
	admittedExports: 0, sodClassRefusals: 0, windowCeilingDenials: 0, rowCeilingDenials: 0, legalHoldBlocks: 0
};
const report: AuditExportScopeReport = {
	admittedExports: 1234, sodClassRefusals: 2, windowCeilingDenials: 3, rowCeilingDenials: 4, legalHoldBlocks: 5
};
const warnings = {
	sodClassRefusals: 'The separation-of-duties class did not permit export.',
	windowCeilingDenials: 'The requested time window exceeded the limit.',
	rowCeilingDenials: 'The requested row count exceeded the limit.',
	legalHoldBlocks: 'Legal holds blocked export to preserve audit records.'
};
const allWarnings = Object.values(warnings).join(' ');
const unavailable = 'Audit export counts are unavailable. Please try again later.';
const noRequests = 'No export requests were reported.';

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

describe('Audit export scope', () => {
	it('reads only the five counters once and names every simultaneous denial', () => {
		const reads: PropertyKey[] = [];
		const data = new Proxy({
			...report, rows: ['private-row'], actorEmail: 'private-actor@example.invalid',
			exportId: 'private-id', query: 'private-query'
		}, {
			get(target, key) {
				reads.push(key);
				return Reflect.get(target, key);
			},
			ownKeys() { throw new Error('Unexpected enumeration'); }
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Audit log exports' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getAllByRole('term').map(dt => [dt.textContent, dt.nextElementSibling?.textContent])).toEqual([
			['Exports admitted', '1,234'],
			['Refusals by separation-of-duties class', '2'],
			['Time window denials', '3'],
			['Row limit denials', '4'],
			['Legal hold blocks', '5']
		]);
		expect(reads).toEqual(Object.keys(report));
		expect(container.innerHTML).not.toMatch(/private-|@example\.invalid/);
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expectStatus(status, allWarnings, true);
	});

	it.each(Object.entries(warnings))('explains %s even when it is the only warning', (key, message) => {
		render(Panel, { props: { report: { ...empty, [key]: 1 } } });
		expectStatus(screen.getByRole('status'), message, true);
	});

	it('distinguishes no requests from admissions and normalizes signed zero', async () => {
		const { rerender } = render(Panel, { props: { report: { ...empty, admittedExports: -0 } } });
		const status = screen.getByRole('status');
		expectStatus(status, noRequests, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0', '0']);
		await rerender({ report: { ...empty, admittedExports: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, 'Exports were admitted. No denials were reported.', false);
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
	});

	it('withdraws all counts and refresh on missing, inherited or malformed inputs', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, admittedExports: Number.MAX_SAFE_INTEGER + 1 }, { ...report, sodClassRefusals: NaN },
			{ ...report, windowCeilingDenials: 0.5 }, { ...report, rowCeilingDenials: Infinity },
			{ ...report, legalHoldBlocks: 'private-value' }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.assign(Object.create(report), incomplete), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as AuditExportScopeReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('redacts throwing getters and recovers on a fresh complete report', async () => {
		const unreadable = {
			...report, get rowCeilingDenials(): number { throw new Error('private-row'); }
		};
		const { container, rerender } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(container.innerHTML).not.toContain('private-row');
		expect(container.querySelector('dl, button')).toBeNull();
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('never reads the prototype if an earlier getter deletes a later counter', () => {
		const inherited = vi.fn(() => 0);
		const prototype = Object.defineProperty({}, 'legalHoldBlocks', { get: inherited });
		const data = {
			...report,
			get admittedExports() {
				Reflect.deleteProperty(this, 'legalHoldBlocks');
				return 1;
			}
		};
		Object.setPrototypeOf(data, prototype);
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'legalHoldBlocks')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('isolates numbers and strips controls, separators, fillers and variation selectors', () => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u000c\u0085\u202e\u034f\u115f\u1160\u3164\uffa0' + format(n)
				+ '\u034f\u2028\u2029\u2066\ufe00\ufe0f\u{e0100}\u{e01ef}'
		);
		const { container } = render(Panel, { props: { report } });
		const values = container.querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(values, value => value.textContent)).toEqual(['1,234', '2', '3', '4', '5']);
	});

	it('keeps focus and localizes a synchronous failure and hold warning in place', async () => {
		const onRefresh = () => { throw new Error('private-query'); };
		render(Panel, { props: { report: { ...empty, admittedExports: 1234, legalHoldBlocks: 1 }, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, warnings.legalHoldBlocks + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-query');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Exporte des Auditprotokolls' })).toHaveAttribute('lang', 'de');
		expect(screen.getByText('Zugelassene Exporte').nextElementSibling).toHaveTextContent(/^1\.234$/);
		expectStatus(status, 'Aufbewahrungspflichten verhinderten den Export zum Schutz der Auditdaten. '
			+ 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '审计日志导出' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('获准导出次数').nextElementSibling).toHaveTextContent(/^1,234$/);
		expectStatus(status, '为保全审计记录，诉讼保留措施已阻止导出。无法刷新统计。请您重试。', true);
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('calls refresh unbound once, preserves focus and allows retry after failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expectStatus(status, noRequests + ' Refreshing counts…', false);
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		task.reject(new Error('private-error'));
		await expect(task.promise).rejects.toThrow('private-error');
		await tick();
		expectStatus(status, noRequests + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-error');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, noRequests + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('ignores stale completion after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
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
		expectStatus(status, allWarnings, true);
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('private-stale'));
		else old.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('moves focus before disconnect when withdrawing the %s', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report: empty, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(button).toHaveAttribute('aria-describedby', own.getByRole('status').id);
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
		expect(other.getByRole('status').textContent).toBe(noRequests);
	});
});

describe('Audit export scope styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.audit-export-scope :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and increases touch targets only on small or coarse screens', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal'
		});
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.audit-export-scope :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible boundaries and focus for the button and fallback heading', () => {
		for (const selector of ['h2:focus', '.audit-export-scope :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.audit-export-scope', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
	});

	it('keeps the busy border and text fully opaque at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.audit-export-scope :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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

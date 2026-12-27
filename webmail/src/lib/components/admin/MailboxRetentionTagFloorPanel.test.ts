import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MailboxRetentionTagFloorReport } from './MailboxRetentionTagFloorPanel.svelte';
import source from './MailboxRetentionTagFloorPanel.svelte?raw';

const report: MailboxRetentionTagFloorReport = {
	admittedTags: 1234, shortenRefusalBlocks: 9, tagCapDenials: 8, legalHoldLatches: 7
};
const empty: MailboxRetentionTagFloorReport = {
	admittedTags: -0, shortenRefusalBlocks: 0, tagCapDenials: -0, legalHoldLatches: 0
};
const quiet = 'No blocked reductions, tag limit denials or legal hold latches reported.';
const unavailable = 'Retention tag counts are unavailable. Please try again later.';
const warnings = [
	['shortenRefusalBlocks', 'Attempts to reduce retention below the minimum number of days were blocked.'],
	['tagCapDenials', 'Tags were denied because the tag limit was reached.'],
	['legalHoldLatches', 'Legal holds were latched to prevent further changes.']
] as const;
const allWarnings = warnings.map(([, message]) => message).join(' ');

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

describe('Minimum retention period for MRM tags', () => {
	it('projects only four counters, reading each once without inspecting private metadata', () => {
		const metadata = vi.fn(() => 'private-detail');
		const data = {
			...report, tagName: 'private-tag', mailboxId: 'private-mailbox', actor: 'private-actor',
			get details() { return metadata(); }
		};
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Minimum retention period for MRM tags' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Tags admitted', 'Blocked attempts to shorten retention', 'Denials at the tag limit', 'Legal holds latched'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '9', '8', '7']);
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes zero counts from unavailable data and formats the full safe range', async () => {
		const { rerender } = render(Panel, { props: { report: null } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		await rerender({ report: empty });
		expectStatus(status, quiet, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, admittedTags: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, quiet, false);
		expect(screen.getByText('Tags admitted').nextElementSibling?.textContent).toBe('9,007,199,254,740,991');
	});

	it.each(warnings)('announces %s independently even without admissions', (field, message) => {
		render(Panel, { props: { report: { ...empty, [field]: 1 } } });
		expectStatus(screen.getByRole('status'), message, true);
	});

	it('withdraws every count and the action on malformed, missing or inherited input', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, admittedTags: Number.MAX_SAFE_INTEGER + 1 },
			{ ...report, shortenRefusalBlocks: 1.5 }, { ...report, tagCapDenials: '0' },
			{ ...report, legalHoldLatches: false }, { ...report, admittedTags: NaN },
			{ ...report, tagCapDenials: Infinity }
		];
		for (const field of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, field);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report), { ...report, [field]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as MailboxRetentionTagFloorReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('redacts a throwing counter getter and recovers only with a complete replacement', async () => {
		const unreadable = {
			...report, get tagCapDenials(): number { throw new Error('private-detail'); }
		};
		const { container, rerender } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('rejects a prototype fallback when an earlier getter deletes a later own counter', () => {
		const inherited = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, { get legalHoldLatches() { return inherited(); } });
		Object.defineProperty(data, 'admittedTags', {
			get() {
				Reflect.deleteProperty(data, 'legalHoldLatches');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'legalHoldLatches')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('strips controls, bidi marks, separators, joiners, fillers and variation selectors from numbers', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u000c\u0085\u00a0\u034f\u202e\u115f\u1160\u3164\uffa0' + original(n)
			+ '\u2028\u2029\u2069\u034f\ufe00\ufe0f\u{e0100}\u{e01ef}');
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '9', '8', '7']);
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

	it('localizes all simultaneous warnings without dropping the status region', async () => {
		render(Panel, { props: { report } });
		const status = screen.getByRole('status');
		setLocale('de');
		await tick();
		expectStatus(status, 'Verkürzungen unter die Mindestanzahl an Tagen wurden blockiert. '
			+ 'Tags wurden abgelehnt, weil das Tag-Limit erreicht war. '
			+ 'Gesetzliche Aufbewahrungssperren wurden gegen weitere Änderungen gesichert.', true);
		setLocale('zh');
		await tick();
		expectStatus(status, '已阻止将保留期缩短至最低天数以下的尝试。因标签数量已达上限，部分标签被拒绝。'
			+ '已锁定法律保留措施，防止进一步更改。', true);
	});

	it('announces a synchronous failure even with no denials and switches language in place', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { rerender } = render(Panel, { props: { report: { ...empty, admittedTags: 1234 }, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, quiet + ' Could not refresh the counts. Please try again.', true);
		expect(region.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Mindestaufbewahrungsfrist für MRM-Tags');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Zugelassene Tags').nextElementSibling?.textContent).toBe('1.234');
		expectStatus(status, 'Keine blockierten Verkürzungen, Ablehnungen wegen des Tag-Limits oder Aufbewahrungssperren gemeldet. '
			+ 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('MRM 标签的最短保留期');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('获准使用的标签数').nextElementSibling?.textContent).toBe('1,234');
		expectStatus(status, '未报告缩短保留期被阻止、标签超限被拒绝或法律保留锁定的情况。无法刷新统计。请您重试。', true);
		expect(button).toHaveFocus();
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取保留标签统计。请您稍后再试。', true);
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

describe('MRM tag panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.mailbox-retention-tag-floor :global(button.sj-btn)';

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
		const hover = '.mailbox-retention-tag-floor :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves focus and system boundaries in forced colors', () => {
		for (const selector of ['h2:focus', '.mailbox-retention-tag-floor :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.mailbox-retention-tag-floor', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the wait cursor and full-contrast busy border at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.mailbox-retention-tag-floor :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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

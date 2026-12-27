import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type MailboxOofExternalCapReport } from './MailboxOofExternalCapPanel.svelte';
import source from './MailboxOofExternalCapPanel.svelte?raw';

const report: MailboxOofExternalCapReport = {
	admittedReplies: 1234, loopSuppressions: 17,
	externalDenials: 9, legalHoldLatches: 3
};
const empty: MailboxOofExternalCapReport = {
	admittedReplies: -0, loopSuppressions: 0,
	externalDenials: -0, legalHoldLatches: 0
};
const loops = 'Replies were suppressed to prevent loops.';
const denied = 'Replies to external senders were denied.';
const held = 'Legal hold protection was triggered.';
const warnings = [loops, denied, held].join(' ');
const unavailable = 'Reply counts are unavailable. Please try again later.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

describe('Limits on external out-of-office replies', () => {
	it('reads each counter only once without enumerating or exposing message metadata', () => {
		const metadata = vi.fn(() => 'private');
		const data = {
			...report,
			get email() { return metadata(); },
			get senderEmail() { return metadata(); },
			get displayName() { return metadata(); },
			get subject() { return metadata(); },
			get replyBody() { return metadata(); },
			get mailboxId() { return metadata(); }
		};
		const reads: PropertyKey[] = [];
		const guarded = new Proxy(data, {
			ownKeys() { throw new Error('private'); },
			get(target, key) {
				reads.push(key);
				return Reflect.get(target, key);
			}
		});
		const { container } = render(Panel, { props: { report: guarded } });
		const region = screen.getByRole('region', { name: 'Limits on external out-of-office replies' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => [
			term.textContent, term.nextElementSibling?.textContent
		])).toEqual([
			['Admitted replies', '1,234'],
			['Loop suppressions', '17'],
			['External denials', '9'],
			['Legal hold latches', '3']
		]);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, warnings, true);
		expect(reads).toEqual(Object.keys(report));
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('distinguishes inactivity, allowed replies and every individual warning', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, 'No out-of-office reply activity reported.', false);
		await rerender({ report: { ...empty, admittedReplies: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(status, 'No suppressions, denials or legal holds were reported.', false);
		await rerender({ report: { ...empty, loopSuppressions: 1 } });
		expectStatus(status, loops, true);
		await rerender({ report: { ...empty, externalDenials: 1 } });
		expectStatus(status, denied, true);
		await rerender({ report: { ...empty, legalHoldLatches: 1 } });
		expectStatus(status, held, true);
		await rerender({ report: { ...report, loopSuppressions: 0 } });
		expectStatus(status, denied + ' ' + held, true);
		await rerender({ report: { ...report, externalDenials: 0 } });
		expectStatus(status, loops + ' ' + held, true);
		await rerender({ report: { ...report, legalHoldLatches: 0 } });
		expectStatus(status, loops + ' ' + denied, true);
		expect(screen.getByRole('status')).toBe(status);
	});

	it.each([
		['control, format, line and paragraph characters', '\u0000\u000c\u0085\u2066\u202e\u2028\u2029\u2069'],
		['combining grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['space separators (Zs)', '\u0020\u00a0\u1680\u2007\u2009\u202f\u205f\u3000']
	])('isolates counts and strips %s throughout formatted numbers', (_, hidden) => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => hidden + format(n).split('').join(hidden) + hidden
		);
		render(Panel, { props: { report: { ...report, legalHoldLatches: -0 } } });
		const counts = screen.getByRole('region').querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1,234', '17', '9', '0']);
	});

	it.each(Object.keys(report))('fails closed for an inherited or throwing %s', async key => {
		const inherited = Object.setPrototypeOf({ ...report }, report);
		Reflect.deleteProperty(inherited, key);
		const { container, rerender } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();

		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		const get = vi.fn(() => { throw new Error('private'); });
		await rerender({ report: Object.defineProperty({ ...report }, key, { get }) });
		expect(get).toHaveBeenCalledOnce();
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it.each(Object.keys(report).slice(1))('prevents cross-field TOCTOU fallback to inherited %s', key => {
		const fallback = vi.fn(() => 42);
		const prototype = Object.defineProperty({}, key, { get: fallback });
		const mutated = Object.setPrototypeOf({
			...report,
			get admittedReplies() {
				Reflect.deleteProperty(this, key);
				return 1;
			}
		}, prototype);
		const { container } = render(Panel, { props: { report: mutated, onRefresh: vi.fn() } });
		expect(Object.hasOwn(mutated, key)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('fails closed when a proxy throws during the ownership check', () => {
		const guarded = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private'); }
		});
		const { container } = render(Panel, { props: { report: guarded, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it.each([
		null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
		{ ...report, admittedReplies: '1' },
		{ ...report, loopSuppressions: NaN }, { ...report, externalDenials: Infinity },
		{ ...report, legalHoldLatches: -1 }, { ...report, admittedReplies: 0.5 },
		{ ...report, loopSuppressions: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, externalDenials: null }, { ...report, legalHoldLatches: false }
	].map(value => ({ value })))('withdraws all counts and refresh for invalid report %#', async ({ value }) => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as MailboxOofExternalCapReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, warnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('localizes counts, warnings and formal recovery guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Limits für externe Abwesenheitsantworten');
		expect(within(region).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Zugelassene Antworten', 'Zur Vermeidung von Schleifen unterdrückte Antworten',
			'Abgelehnte externe Antworten', 'Sperren zur Beweissicherung'
		]);
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Antworten wurden unterdrückt, um Schleifen zu vermeiden. ' +
			'Antworten an externe Absender wurden abgelehnt. Die Sperre zur Beweissicherung wurde ausgelöst. ' +
			'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('外出自动回复的对外发送限制');
		expect(within(region).getAllByRole('term').map(term => term.textContent)).toEqual([
			'允许的回复数', '为防止循环而拦截的回复数', '被拒绝的对外回复数', '法律保留锁定次数'
		]);
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus(status, '已拦截可能引发循环的回复。已拒绝向外部发件人发送回复。' +
			'已触发法律保留锁定。无法刷新统计数据。请您重试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取回复统计数据。请您稍后再试。', true);
	});
});

describe('External reply limit refresh', () => {
	it('prevents duplicate requests without dropping focus or hiding warnings, redacts failures and allows retry', async () => {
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
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, warnings + ' Refreshing counts…', true);
		expect(button).toHaveAccessibleDescription(status.textContent);
		pending.reject(new Error('private'));
		await expect(pending.promise).rejects.toThrow('private');
		await tick();
		expectStatus(status, warnings + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, warnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even when the report has no warnings', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, 'No out-of-office reply activity reported. Could not refresh counts. Please try again.', true);
		await fireEvent.click(button);
		expectStatus(status, 'No out-of-office reply activity reported. Refresh requested.', false);
	});

	it('retires pending feedback when the parent replaces the report', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: empty });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(screen.getByRole('status'), 'No out-of-office reply activity reported.', false);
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
		expectStatus(screen.getByRole('status'), warnings + ' Refreshing counts…', true);
		current.resolve();
		await current.promise;
		await tick();
		expectStatus(screen.getByRole('status'), warnings + ' Refresh requested.', true);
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
		expect(other).toHaveAttribute('aria-describedby', within(second.container).getByRole('status').id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveBeenCalledOnce();
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(heading).toHaveAttribute('tabindex', '-1');
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('External reply limit panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.mailbox-oof-external-cap :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style('.mailbox-oof-external-cap')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.mailbox-oof-external-cap')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', paddingBlock: 'var(--space-1)',
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.mailbox-oof-external-cap :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.mailbox-oof-external-cap :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.mailbox-oof-external-cap :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.mailbox-oof-external-cap :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.mailbox-oof-external-cap', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.warning')?.background).toBe('var(--warning-solid)');
		expect(style('.status-dot')?.background).toBe('var(--info-solid)');
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

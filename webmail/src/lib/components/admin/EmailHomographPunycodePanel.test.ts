import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type EmailHomographPunycodeReport } from './EmailHomographPunycodePanel.svelte';
import source from './EmailHomographPunycodePanel.svelte?raw';

const report: EmailHomographPunycodeReport = {
	inspectedHeaders: 1234, mixedScriptBlocks: 17, malformedXnDenials: 9, blockedSenderLatches: 3
};
const empty: EmailHomographPunycodeReport = {
	inspectedHeaders: -0, mixedScriptBlocks: -0, malformedXnDenials: -0, blockedSenderLatches: -0
};
const quiet = { ...empty, inspectedHeaders: 1 };
const findings = {
	mixedScriptBlocks: 'The server blocked messages that mixed writing systems in a domain name.',
	malformedXnDenials: 'The server rejected malformed Punycode.',
	blockedSenderLatches: 'Sender blocks remain in effect.'
} satisfies Record<Exclude<keyof EmailHomographPunycodeReport, 'inspectedHeaders'>, string>;
const allFindings = Object.values(findings).join(' ');
const noFindings = 'No blocks or Punycode rejections recorded.';
const unavailable = 'IDN and Punycode counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent?.trim()).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable(status: HTMLElement) {
	expectStatus(status, unavailable, true);
	expect(screen.queryAllByRole('definition')).toHaveLength(0);
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('IDN homograph and Punycode checks', () => {
	it('reads each aggregate once without enumerating the report or exposing message metadata', () => {
		const metadata = vi.fn(() => 'private');
		const reads: string[] = [];
		const guarded = new Proxy({
			...report,
			get domain() { return metadata(); },
			get email() { return metadata(); },
			get label() { return metadata(); },
			get subject() { return metadata(); }
		}, {
			ownKeys() { throw new Error('private'); },
			get(target, key, receiver) {
				if (typeof key === 'string' && Object.hasOwn(report, key)) reads.push(key);
				return Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Panel, { props: { report: guarded } });
		const region = screen.getByRole('region', { name: 'IDN homograph and Punycode checks' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Headers inspected', 'Mixed-script blocks', 'Malformed Punycode (xn--) rejections', 'Senders still blocked'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '17', '9', '3']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allFindings, true);
		expect(reads).toEqual(Object.keys(report));
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('distinguishes no inspections from inspections without findings and names each warning in the same status', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, 'No headers inspected.', false);
		await rerender({ report: quiet });
		expectStatus(status, noFindings, false);
		for (const [key, text] of Object.entries(findings)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expectStatus(status, text, true);
		}
		await rerender({ report: { ...quiet, blockedSenderLatches: 2, mixedScriptBlocks: 1 } });
		expectStatus(status, findings.mixedScriptBlocks + ' ' + findings.blockedSenderLatches, true);
		await rerender({ report: quiet });
		expectStatus(status, noFindings, false);
	});

	it('isolates counts and removes controls, bidi marks, separators and the combining grapheme joiner', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u000c\u0085\u2066\u034f\u115f\u1160\u3164\uffa0' +
				n + '\u202e\u2028\u2029\u2069\u034f\u00a0\ufe00\ufe0f\u{e0100}\u{e01ef}'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '17', '9', '3']);
	});

	it.each(Object.keys(report))('rejects inherited or unreadable %s without rendering partial counts', async key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		const { container, rerender } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectUnavailable(status);

		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		const get = vi.fn(() => { throw new Error('private'); });
		await rerender({ report: Object.defineProperty({ ...report }, key, { get }) });
		expect(get).toHaveBeenCalledTimes(1);
		expectUnavailable(status);
		expect(container.innerHTML).not.toContain('private');
	});

	it.each([
		['inspectedHeaders', 'mixedScriptBlocks'],
		['inspectedHeaders', 'malformedXnDenials'],
		['inspectedHeaders', 'blockedSenderLatches'],
		['mixedScriptBlocks', 'blockedSenderLatches'],
		['mixedScriptBlocks', 'malformedXnDenials'],
		['malformedXnDenials', 'blockedSenderLatches']
	])('rejects a prototype fallback when reading %s deletes %s', (earlier, later) => {
		const inherited = vi.fn(() => 42);
		const mutated = { ...report };
		Object.setPrototypeOf(mutated, Object.defineProperty({}, later, { get: inherited }));
		Object.defineProperty(mutated, earlier, {
			get() {
				Reflect.deleteProperty(mutated, later);
				return 1;
			}
		});
		render(Panel, { props: { report: mutated, onRefresh: vi.fn() } });
		expectUnavailable(screen.getByRole('status'));
		expect(Object.hasOwn(mutated, later)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
	});

	it('fails closed when an ownership check throws or a report proxy is revoked', async () => {
		const guarded = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private'); }
		});
		const { container, rerender } = render(Panel, { props: { report: guarded, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectUnavailable(status);
		expect(container.innerHTML).not.toContain('private');

		const { proxy, revoke } = Proxy.revocable(report, {});
		revoke();
		await rerender({ report: proxy });
		expectUnavailable(status);
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, inspectedHeaders: '1' },
		{ ...report, mixedScriptBlocks: NaN }, { ...report, malformedXnDenials: Infinity },
		{ ...report, blockedSenderLatches: -1 }, { ...report, inspectedHeaders: 0.5 },
		{ ...report, mixedScriptBlocks: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, malformedXnDenials: null }, { ...report, blockedSenderLatches: false }
	].map(value => ({ value })))('withdraws all counts and actions for invalid snapshot %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as EmailHomographPunycodeReport | null });
		expectUnavailable(status);
		await rerender({ report });
		expectStatus(status, allFindings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('updates all findings and formal recovery guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, allFindings + ' Could not refresh the counts. Please try again later.', true);
		expect(container.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Geprüfte Kopfzeilen');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Der Server hat Nachrichten mit gemischten Schriftsystemen im Domainnamen blockiert. ' +
			'Der Server hat fehlerhaften Punycode abgelehnt. ' +
			'Absendersperren bleiben in Kraft. ' +
			'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('已检查的邮件头数');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus(status, '服务器已拦截域名中混用多种文字系统的邮件。服务器已拒绝格式错误的 Punycode 编码。' +
			'发件人封锁仍然生效。无法刷新统计数据。请您稍后再试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取国际化域名与 Punycode 检查的统计数据。请您稍后再试。', true);
	});
});

describe('IDN and Punycode refresh', () => {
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
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allFindings + ' Refreshing counts…', true);
		pending.reject(new Error('private'));
		await waitFor(() => expectStatus(status, allFindings + ' Could not refresh the counts. Please try again later.', true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allFindings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even without homograph findings and clears it on retry', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: quiet, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, noFindings + ' Could not refresh the counts. Please try again later.', true);
		await fireEvent.click(button);
		expectStatus(status, noFindings + ' Refresh requested.', false);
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
		expectStatus(screen.getByRole('status'), noFindings, false);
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
		const status = screen.getByRole('status');
		expectStatus(status, allFindings + ' Refreshing counts…', true);
		current.resolve();
		await waitFor(() => expectStatus(status, allFindings + ' Refresh requested.', true));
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
		expect(button).toHaveAttribute('aria-describedby', status.id);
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

describe('IDN and Punycode panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.email-homograph-punycode :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style('.email-homograph-punycode')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.email-homograph-punycode')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.email-homograph-punycode :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.email-homograph-punycode :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.email-homograph-punycode :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.email-homograph-punycode :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.email-homograph-punycode', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

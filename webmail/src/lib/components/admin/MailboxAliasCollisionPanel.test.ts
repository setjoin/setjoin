import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MailboxAliasCollisionReport } from './MailboxAliasCollisionPanel.svelte';
import source from './MailboxAliasCollisionPanel.svelte?raw';

const report: MailboxAliasCollisionReport = {
	admittedAliases: 1234, collisionDenials: 56, primaryUniquenessBlocks: 7, legalHoldLatches: 2
};
const empty: MailboxAliasCollisionReport = {
	admittedAliases: 0, collisionDenials: 0, primaryUniquenessBlocks: 0, legalHoldLatches: 0
};
const quiet = 'No collisions, duplicate primary addresses or legal holds reported.';
const unavailable = 'Alias counts are unavailable. Please try again later.';
const collision = 'Address collisions prevented alias additions.';
const primary = 'Duplicate primary addresses were blocked.';
const hold = 'Legal holds took effect.';
const allWarnings = [collision, primary, hold].join(' ');

function counts() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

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

describe('Mailbox alias collisions', () => {
	it('reads only the four authorized counts once and ignores address and mailbox details', () => {
		const metadata = vi.fn(() => 'private-detail');
		const data = {
			...report,
			get email() { return metadata(); },
			get alias() { return metadata(); },
			get mailboxId() { return metadata(); },
			get domain() { return metadata(); },
			proxyAddresses: ['private-proxy']
		};
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Mailbox alias collisions' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Aliases admitted', 'Aliases denied due to collisions',
			'Duplicate primary addresses blocked', 'Persistent legal holds applied'
		]);
		expect(counts()).toEqual(['1,234', '56', '7', '2']);
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('names each combination of collisions, primary conflicts and holds in one persistent status', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: empty });
		expectStatus(status, quiet, false);
		expect(counts()).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, admittedAliases: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, quiet, false);
		expect(counts()[0]).toBe('9,007,199,254,740,991');
		for (const [collisionDenials, primaryUniquenessBlocks, legalHoldLatches, text] of [
			[1, 0, 0, collision], [0, 1, 0, primary], [0, 0, 1, hold],
			[1, 1, 0, collision + ' ' + primary], [1, 0, 1, collision + ' ' + hold],
			[0, 1, 1, primary + ' ' + hold], [1, 1, 1, allWarnings]
		] as const) {
			await rerender({ report: {
				admittedAliases: 0, collisionDenials, primaryUniquenessBlocks, legalHoldLatches
			} });
			expectStatus(status, text, true);
		}
	});

	it('withdraws all counts and refresh for malformed, missing or inherited fields', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.1, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '0', 'private-name', null, true]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as MailboxAliasCollisionReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-name');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('redacts a throwing getter and recovers on a complete replacement', async () => {
		const unreadable = {
			...report, get legalHoldLatches(): number { throw new Error('private-detail'); }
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

	it('rejects prototype fallback when a getter deletes a later own counter', () => {
		const inherited = vi.fn(() => 99);
		const data = { ...report };
		Object.setPrototypeOf(data, { get primaryUniquenessBlocks() { return inherited(); } });
		Object.defineProperty(data, 'collisionDenials', {
			get() {
				Reflect.deleteProperty(data, 'primaryUniquenessBlocks');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'primaryUniquenessBlocks')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('normalizes signed zero and strips controls, bidi marks, separators and joiners from numbers', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u034f\u0000\u0085\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2066\u034f');
		render(Panel, { props: { report: { ...report, collisionDenials: -0 } } });
		expect(counts()).toEqual(['1234', '0', '7', '2']);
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
		await fireEvent.click(button);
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
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces a synchronous failure even with no alias warnings and relocalizes in place', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { rerender } = render(Panel, { props: { report: { ...empty, admittedAliases: 1234 }, onRefresh } });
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
		expect(region).toHaveAccessibleName('Konflikte bei Postfachaliasen');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(counts()[0]).toBe('1.234');
		expectStatus(status, 'Keine Adresskonflikte, doppelten Primäradressen oder Aufbewahrungspflichten gemeldet. '
			+ 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		await rerender({ report });
		expectStatus(status, 'Adresskonflikte verhinderten das Hinzufügen von Aliasen. '
			+ 'Doppelte Primäradressen wurden blockiert. '
			+ 'Gesetzliche Aufbewahrungspflichten traten in Kraft.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('邮箱别名冲突');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(counts()[0]).toBe('1,234');
		expectStatus(status, '因地址冲突，部分别名未能添加。已拦截重复的主地址。法律保留已生效。', true);
		expect(button).toHaveFocus();
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取别名统计信息。请您稍后再试。', true);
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

	it.each(['report', 'callback'])('blurs the connected button before %s withdrawal in its own panel', async change => {
		const task = Promise.withResolvers<void>();
		const onRefresh = () => task.promise;
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		const status = own.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await fireEvent.click(button);
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(status.textContent).toBe(change === 'report' ? unavailable : allWarnings);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		task.reject(new Error('stale'));
		await tick();
		expect(own.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(allWarnings);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('Mailbox alias collision styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const panel = '.mailbox-alias-collision';
	const button = panel + ' :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and keeps touch targets at least 44 by 44', () => {
		expect(style(panel)?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = panel + ' :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves focus visibility and system borders in forced colors', () => {
		for (const selector of ['h2:focus', panel + ' :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of [panel, button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('maintains full contrast while busy, including hover and active states', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = panel + ' :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled)?.opacity).toBeFalsy();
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

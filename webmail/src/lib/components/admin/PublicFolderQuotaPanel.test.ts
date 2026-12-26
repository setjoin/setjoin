import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type PublicFolderQuotaReport } from './PublicFolderQuotaPanel.svelte';
import source from './PublicFolderQuotaPanel.svelte?raw';

const report: PublicFolderQuotaReport = {
	warningFolders: 1234, prohibitPostFolders: 12, nestingDepthAlerts: 3,
	zeroByteCleanupAllowances: 4, deniedAclRequests: 5
};
const quiet: PublicFolderQuotaReport = {
	warningFolders: 0, prohibitPostFolders: 0, nestingDepthAlerts: 0,
	zeroByteCleanupAllowances: 0, deniedAclRequests: 0
};

function values() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent('The public folder report is unavailable. Please try again later.');
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Public folder quotas and nesting depth', () => {
	it('reads only the five totals and keeps folder names and mailbox IDs out of the DOM', () => {
		const readName = vi.fn(() => 'private-folder');
		const readId = vi.fn(() => 'private-mailbox');
		const extra = {
			...report,
			get folderName() { return readName(); },
			get mailboxId() { return readId(); }
		};
		const { container } = render(Panel, { props: { report: extra } });
		const panel = screen.getByRole('region', { name: 'Public folder quotas and nesting depth' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(within(panel).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Folders with quota warnings', 'Folders where quotas block new posts', 'Nesting depth alerts',
			'Zero-byte cleanup requests allowed over quota', 'Denied access control list (ACL) requests'
		]);
		expect(values()).toEqual(['1,234', '12', '3', '4', '5']);
		expect(readName).not.toHaveBeenCalled();
		expect(readId).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private-folder|private-mailbox/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('normalizes negative zero and strips controls, bidi marks, separators and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u0085\u061c\u202e\u034f' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2069\u034f');
		render(Panel, { props: { report: { ...report, warningFolders: -0, deniedAclRequests: -0 } } });
		expect(values()).toEqual(['0', '12', '3', '4', '0']);
	});

	it('keeps one live status outside the counts through withdrawal, recovery and individual alerts', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectUnavailable();
		await rerender({ report: quiet });
		expect(values()).toEqual(['0', '0', '0', '0', '0']);
		expect(status).toHaveTextContent(/^No quota warnings/);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		await rerender({ report: { ...quiet, zeroByteCleanupAllowances: Number.MAX_SAFE_INTEGER } });
		expect(values()[3]).toBe('9,007,199,254,740,991');
		expect(status).toHaveTextContent(/^No quota warnings/);
		await rerender({ report: { ...quiet, warningFolders: 1 } });
		expect(status.textContent).toBe('Some folders reached the quota warning threshold.');
		const blocked = 'Some folders cannot accept new posts.';
		const depth = 'Please review the nesting depth alerts.';
		const denied = 'Some ACL requests were denied.';
		await rerender({ report: { ...quiet, prohibitPostFolders: 1 } });
		expect(status.textContent).toBe(blocked);
		await rerender({ report: { ...quiet, nestingDepthAlerts: 1 } });
		expect(status.textContent).toBe(depth);
		await rerender({ report: { ...quiet, deniedAclRequests: 1 } });
		expect(status.textContent).toBe(denied);
		await rerender({ report });
		expect(status.textContent).toBe([blocked, depth, denied].join(' '));
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expectUnavailable();
	});

	it.each(Object.keys(report))('withdraws the whole report for missing, inherited or invalid %s', async key => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const missing = { ...report };
		Reflect.deleteProperty(missing, key);
		await rerender({ report: missing });
		expectUnavailable();
		const inherited = Object.setPrototypeOf({ ...missing }, report);
		await rerender({ report: inherited });
		expectUnavailable();
		for (const invalid of [-1, 0.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '1', null, true]) {
			await rerender({ report: { ...report, [key]: invalid } });
			expectUnavailable();
		}
	});

	it('rejects arrays with named counts and non-object reports', async () => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		await rerender({ report: Object.assign([], report) });
		expectUnavailable();
		await rerender({ report: 'private-folder' as unknown as PublicFolderQuotaReport });
		expectUnavailable();
	});

	it('keeps keyboard focus, blocks duplicate refreshes, redacts failures and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(1);
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing the report… Some folders cannot accept new posts.');
		pending.reject(new Error('private marker hidden@example.invalid'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expect(status).toHaveTextContent('Could not refresh the report. Please try again later.');
		expect(container.innerHTML).not.toMatch(/@|private marker/);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('blurs the connected button before %s withdrawal in its own panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const here = within(first.container);
		const button = here.getByRole('button');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', here.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(here.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
	});

	it.each(['resolve', 'reject'] as const)('fences stale callback results (%s) even after reinstatement', async settle => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn<() => Promise<void>>().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const handler = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		handler.current = vi.fn<() => Promise<void>>();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		handler.current = original;
		await tick();
		await fireEvent.click(button);
		expect(original).toHaveBeenCalledTimes(2);
		old[settle]();
		await Promise.allSettled([old.promise]);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing the report…');
		expect(button).toHaveAttribute('aria-busy', 'true');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
	});

	it('discards late failures after replacement with an identical report', async () => {
		const stale = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => stale.promise } });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ report: { ...report } });
		stale.reject();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(/^Some folders cannot accept new posts/);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it('localizes labels, grouping and formal retry guidance in place after a synchronous failure', async () => {
		render(Panel, { props: { report, onRefresh: () => { throw new Error(); } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Kontingente und Verschachtelungstiefe öffentlicher Ordner' })).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es später erneut.');
		expect(status).toHaveTextContent('Prüfen Sie die Warnungen zur Verschachtelungstiefe.');
		expect(screen.getAllByRole('term')[2]).toHaveTextContent('Warnungen zur Verschachtelungstiefe');
		expect(values()).toEqual(['1.234', '12', '3', '4', '5']);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '公用文件夹配额和嵌套深度' })).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(status.textContent).toBe('无法刷新报告。请您稍后再试。部分文件夹已禁止发帖。请您查看嵌套深度警报。部分 ACL 请求被拒绝。');
		expect(screen.getAllByRole('term')[2]).toHaveTextContent('嵌套深度警报数');
		expect(values()).toEqual(['1,234', '12', '3', '4', '5']);
	});
});

describe('Public folder quota panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.public-folder-quota :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === condition);
		const rules = condition ? media?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('allows wrapping and preserves touch targets and focus indicators', () => {
		expect(style('.public-folder-quota')).toMatchObject({
			minWidth: '0px', gridTemplateColumns: 'minmax(0, 1fr)'
		});
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		for (const selector of ['h2:focus', '.public-folder-quota :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.public-folder-quota', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.quota-dot')?.verticalAlign).toBe('middle');
		expect(style('.quota-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('strengthens enabled hover contrast and keeps disabled hover and press inert', () => {
		const hover = '.public-folder-quota :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.public-folder-quota :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.public-folder-quota :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				opacity: '', background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});
});

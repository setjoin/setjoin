import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MailboxImportQuotaReport } from './MailboxImportQuotaPanel.svelte';
import source from './MailboxImportQuotaPanel.svelte?raw';

const report: MailboxImportQuotaReport = {
	belowWarning: 1234, warning: 56, sendBlocked: 17, sendReceiveBlocked: 8,
	oversizedBlobDenials: 9, readOnlyFolderBlocks: 4, holdLatchedImports: 2
};
const quiet: MailboxImportQuotaReport = {
	belowWarning: 0, warning: 0, sendBlocked: 0, sendReceiveBlocked: 0,
	oversizedBlobDenials: 0, readOnlyFolderBlocks: 0, holdLatchedImports: 0
};

function counts() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('JMAP and IMAP mailbox import quotas', () => {
	it('separates quota bands from import outcomes without reading message or mailbox details', () => {
		const read = vi.fn(() => 'private-filename');
		const data = {
			...report, get filename() { return read(); }, subject: 'private-subject',
			messageId: 'private-message', blobHash: 'private-hash', email: 'private-address'
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'JMAP and IMAP mailbox import quotas' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('heading', { level: 3 }).map(h => h.textContent)).toEqual([
			'Mailboxes by quota usage', 'Import denials and holds'
		]);
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Below the warning threshold', 'Warning threshold reached', 'Sending blocked',
			'Sending and receiving blocked', 'Imports denied for oversized blobs',
			'Imports blocked by read-only folders', 'Imports under a persistent hold'
		]);
		expect(counts()).toEqual(['1,234', '56', '17', '8', '9', '4', '2']);
		expect(read).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('announces quota pressure, denials and persistent holds independently in one live region', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Import counts are unavailable. Please try again later.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: quiet });
		expect(status).toHaveTextContent(/^No quota warnings, restrictions, import denials or holds reported\.$/);
		expect(counts()).toEqual(Array(7).fill('0'));
		expect(status.querySelector('dl')).toBeNull();
		const limited = 'Some mailboxes have reached a quota limit.';
		const denied = 'Some imports were denied.';
		const held = 'Some imports remain on hold.';
		for (const [key, summary] of Object.entries({
			belowWarning: status.textContent, warning: 'Some mailboxes have reached the warning threshold.',
			sendBlocked: limited, sendReceiveBlocked: limited, oversizedBlobDenials: denied,
			readOnlyFolderBlocks: denied, holdLatchedImports: held
		})) {
			await rerender({ report: { ...quiet, [key]: Number.MAX_SAFE_INTEGER } });
			expect(status.textContent).toBe(summary);
			expect(counts()).toContain('9,007,199,254,740,991');
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(status.textContent).toBe([limited, denied, held].join(' '));
	});

	it('reads each count once and normalizes negative zero before isolating cleaned numbers', () => {
		const read = vi.fn(() => -0);
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u034f\u0000\u0085\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2066\u034f');
		render(Panel, { props: { report: { ...report, get warning() { return read(); } } } });
		expect(counts()).toEqual(['1234', '0', '17', '8', '9', '4', '2']);
		expect(read).toHaveBeenCalledTimes(1);
	});

	it('withdraws every count and the action for malformed, missing or inherited data', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.1, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '0', 'private-name', null, true]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as MailboxImportQuotaReport | null });
			expect(status).toHaveTextContent('Import counts are unavailable.');
			expect(container.querySelector('h3, dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-name');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('fails closed on a throwing getter without displaying its exception', () => {
		const data = { ...report, get holdLatchedImports(): number { throw new Error('private-subject'); } };
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('Import counts are unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-subject');
	});

	it('rejects a prototype fallback when a getter deletes the next own count during validation', () => {
		const inherited = vi.fn(() => 99);
		const data = Object.setPrototypeOf({
			...report,
			get oversizedBlobDenials() {
				Reflect.deleteProperty(this, 'readOnlyFolderBlocks');
				return 4;
			}
		}, { get readOnlyFolderBlocks() { return inherited(); } });
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'readOnlyFolderBlocks')).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('Import counts are unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('switches languages without losing focus or disclosing a synchronous refresh error', async () => {
		const onRefresh = () => { throw new Error('private-message'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private-message');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Postfachkontingente für JMAP- und IMAP-Importe' })).toHaveAttribute('lang', 'de');
		expect(counts()[0]).toBe('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(status).toHaveTextContent('erreicht. Einige Importe wurden abgelehnt.');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'JMAP 和 IMAP 邮箱导入配额' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('因文件夹只读而阻止的导入次数')).toBeVisible();
		expect(counts()[0]).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent).toBe('部分邮箱已达到配额限制。部分导入请求被拒绝。部分导入仍受保留措施约束。无法刷新统计信息。请您重试。');
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('keeps focus, blocks duplicate requests, hides errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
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
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing counts…');
		task.reject(new Error('private-blob'));
		await Promise.allSettled([task.promise]);
		await tick();
		expect(status).toHaveTextContent('Could not refresh the counts. Please try again.');
		expect(container.innerHTML).not.toMatch(/private-blob/);
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Some imports remain on hold. Refresh requested.');
		expect(status).not.toHaveTextContent('Could not refresh');
	});

	it.each(['report', 'callback'])('ignores late results after replacing the %s', async change => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const run = vi.fn<() => Promise<void>>().mockReturnValueOnce(first.promise).mockReturnValue(second.promise);
		const handler = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			handler.current = () => second.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') first.resolve();
		else first.reject(new Error('stale'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		second.resolve();
		await second.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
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
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await fireEvent.click(button);
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		task.reject(new Error('stale'));
		await tick();
		expect(own.getByRole('status')).toBe(status);
		expect(status).not.toHaveTextContent(/refresh/i);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('Mailbox import quota styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const panel = '.mailbox-import-quota';
	const button = panel + ' :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and keeps touch targets at least 44 by 44', () => {
		expect(style(panel)?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', borderColor: 'var(--border-hover)' });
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

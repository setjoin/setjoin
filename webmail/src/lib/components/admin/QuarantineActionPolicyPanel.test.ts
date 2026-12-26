import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type QuarantineActionPolicyReport } from './QuarantineActionPolicyPanel.svelte';
import source from './QuarantineActionPolicyPanel.svelte?raw';

const report: QuarantineActionPolicyReport = {
	releaseCap: 25, rejectCap: 50, actionCapDenials: 3,
	malwareReleaseBlocks: 1234, sodApprovalDenials: 7, latchedHoldItems: 12
};
const quiet: QuarantineActionPolicyReport = {
	releaseCap: 0, rejectCap: 0, actionCapDenials: 0,
	malwareReleaseBlocks: 0, sodApprovalDenials: 0, latchedHoldItems: 0
};

function counts() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Quarantine action policy', () => {
	it('shows only batch limits and protection counts without reading message metadata', () => {
		const read = vi.fn(() => 'private-subject');
		const blocked = vi.fn(() => 1234);
		const data = {
			...report, get malwareReleaseBlocks() { return blocked(); },
			get subject() { return read(); }, sender: 'private-sender', recipients: ['private-recipient'],
			messageId: 'private-id', ruleName: 'private-rule'
		};
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'Quarantine action policy' })).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('heading', { level: 3 }).map(h => h.textContent)).toEqual([
			'Maximum items per batch', 'Quarantine safeguards'
		]);
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Release', 'Reject', 'Actions denied for exceeding a limit', 'Blocked malware releases',
			'Approvals denied by separation of duties (SoD)', 'Items still protected by a hold'
		]);
		expect(counts()).toEqual(['25', '50', '3', '1,234', '7', '12']);
		expect(screen.getByText('Malware cannot be released. Requesters cannot approve their own releases.')).toBeVisible();
		expect(blocked).toHaveBeenCalledTimes(1);
		expect(read).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes denials from ongoing hold protection in a persistent status', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('The quarantine report is unavailable. Please try again later.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: quiet });
		expect(status.textContent).toBe('No denials or protected items reported.');
		expect(counts()).toEqual(['0', '0', '0', '0', '0', '0']);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByText(/Malware cannot be released/)).toBeVisible();
		const denied = 'Some actions were denied.';
		const held = 'Holds still prevent permanent deletion.';
		for (const key of ['actionCapDenials', 'malwareReleaseBlocks', 'sodApprovalDenials']) {
			await rerender({ report: { ...quiet, [key]: Number.MAX_SAFE_INTEGER } });
			expect(status.textContent).toBe(denied);
			expect(counts()).toContain('9,007,199,254,740,991');
		}
		await rerender({ report: { ...quiet, latchedHoldItems: 1 } });
		expect(status.textContent).toBe(held);
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(denied + ' ' + held);
	});

	it('normalizes negative zero and removes controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u034f\u0000\u0085\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2066\u034f');
		render(Panel, { props: { report: { ...report, rejectCap: -0, latchedHoldItems: -0 } } });
		expect(counts()).toEqual(['25', '0', '3', '1234', '7', '0']);
	});

	it('fails closed when an allowed field throws without exposing the exception', async () => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const unreadable = { ...report, get latchedHoldItems(): number { throw new Error('private-hold'); } };
		await rerender({ report: unreadable });
		expect(status).toHaveTextContent('The quarantine report is unavailable.');
		expect(container.querySelector('dl, h3, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-hold');
	});

	it('rejects cross-field TOCTOU when an earlier getter deletes a later own property', () => {
		const onRefresh = vi.fn();
		const mutating = Object.assign(Object.create(report), report);
		Object.defineProperty(mutating, 'releaseCap', {
			enumerable: true,
			configurable: true,
			get() {
				Reflect.deleteProperty(this, 'latchedHoldItems');
				return 10;
			}
		});
		const { container } = render(Panel, { props: { report: mutating as QuarantineActionPolicyReport, onRefresh } });
		expect(screen.getByRole('status')).toHaveTextContent('The quarantine report is unavailable.');
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('withdraws all counts and actions on malformed, incomplete or unreadable reports', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report)
		];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.1, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '0', 'private-mail', null]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as QuarantineActionPolicyReport | null });
			expect(status).toHaveTextContent('The quarantine report is unavailable.');
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-mail');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('updates localized labels, formatting and formal guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-mail'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private-mail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Richtlinie für Quarantäneaktionen' })).toHaveAttribute('lang', 'de');
		expect(counts()[3]).toBe('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('abgelehnt. Aufbewahrungssperren');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '隔离邮件操作策略' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('因职责分离（SoD）而被拒绝的审批次数')).toBeVisible();
		expect(counts()[3]).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(status.textContent).toBe('部分操作被拒绝。保留措施仍禁止永久删除受保护的邮件。无法刷新报告。请您重试。');
		expect(button).toHaveFocus();
	});
});

describe('Refresh report', () => {
	it('keeps focus, blocks duplicate requests, hides errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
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
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing report…');
		task.reject(new Error('private-mail hidden@example.invalid'));
		await Promise.allSettled([task.promise]);
		await tick();
		expect(status).toHaveTextContent('Could not refresh the report. Please try again.');
		expect(container.innerHTML).not.toMatch(/private-mail|hidden@/);
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Holds still prevent permanent deletion. Refresh requested.');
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
		expect(status).toHaveTextContent('Refreshing report…');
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

describe('Quarantine panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const panel = '.quarantine-policy';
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

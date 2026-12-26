import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type EdiscoveryHoldCapReport } from './EdiscoveryHoldCapPanel.svelte';
import source from './EdiscoveryHoldCapPanel.svelte?raw';

const report: EdiscoveryHoldCapReport = {
	caseId: 12345, activeHolds: 1234, releasedHolds: 12, pendingReleaseApprovals: 3,
	blockedDeletes: 7, custodians: 18, custodianLimit: 25
};

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('eDiscovery legal holds', () => {
	it('shows only case aggregates and explains the two-person release rule', () => {
		const data = {
			...report, query: 'subject:private', custodianEmail: 'hidden@example.test',
			caseName: '\u202e<img>\u2028\u2029', reviewer: 'private-reviewer'
		};
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'eDiscovery legal holds' })).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { name: 'Case 12345' }).querySelector('svg')).toHaveAttribute('width', '16');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private|hidden@|<img|\p{Cf}|\p{Zl}|\p{Zp}/u);
		expect(container.querySelectorAll('bdi[dir="auto"]')).toHaveLength(8);
		expect(count('Active holds')).toHaveTextContent(/^1,234$/);
		expect(count('Released holds')).toHaveTextContent(/^12$/);
		expect(count('Pending release approvals')).toHaveTextContent(/^3$/);
		expect(count('Blocked deletions')).toHaveTextContent(/^7$/);
		expect(count('Custodians')).toHaveTextContent(/^18$/);
		expect(count('Custodian limit')).toHaveTextContent(/^25$/);
		expect(count('Remaining custodian slots')).toHaveTextContent(/^7$/);
		expect(screen.getByText('Two different people must approve each hold release.')).toBeVisible();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Release approvals are pending. Legal holds blocked attempts');
	});

	it('distinguishes current protection, past blocks and zero counts without granting deletion', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const status = screen.getByRole('status');
		const inactive = { ...report, activeHolds: -0, pendingReleaseApprovals: -0 };
		await rerender({ report: inactive });
		expect(status).toHaveTextContent('No release approvals are pending. Legal holds blocked attempts');
		await rerender({ report: { ...report, blockedDeletes: 0 } });
		expect(status).toHaveTextContent('Items under an active hold cannot be permanently deleted.');
		await rerender({ report: { ...inactive, releasedHolds: -0, blockedDeletes: -0, custodians: -0 } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0', '0', '25', '25']);
		expect(status).toHaveTextContent(/^No release approvals are pending\.$/);
	});

	it.each([
		[25, 25, 'Custodian limit reached.'],
		[26, 25, 'Custodian limit exceeded.'],
		[0, 0, 'Custodian limit reached.']
	] as const)('keeps actual usage at %i of %i and floors headroom at zero', (custodians, custodianLimit, message) => {
		render(Panel, { props: { report: { ...report, custodians, custodianLimit } } });
		expect(count('Custodians')).toHaveTextContent(String(custodians));
		expect(count('Custodian limit')).toHaveTextContent(String(custodianLimit));
		expect(count('Remaining custodian slots')).toHaveTextContent(/^0$/);
		expect(screen.getByRole('status')).toHaveTextContent(message);
	});

	it('strips control, format and line separator characters from formatted numbers', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u061c\u202e\u200b' + original(n) + '\u2066\u2028\u2029\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(count('Active holds')?.textContent).toBe('1,234');
	});

	it('withdraws all details and refresh on null, incomplete, inherited or invalid data', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, Object.assign([], report), Object.assign(() => {}, report), {},
			{ ...report, caseId: 0 }, { ...report, caseId: 'hidden@example.test' },
			{ ...report, activeHolds: 0 }, { ...report, custodians: 1.2 },
			{ ...report, custodianLimit: Infinity }, { ...report, releasedHolds: NaN },
			{ ...report, pendingReleaseApprovals: '0' }, { ...report, blockedDeletes: Number.MAX_SAFE_INTEGER + 1 }
		];
		for (const key of Object.keys(report)) {
			const inherited = { ...report };
			Reflect.deleteProperty(inherited, key);
			Object.setPrototypeOf(inherited, report);
			invalid.push(inherited, { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as EdiscoveryHoldCapReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('Hold counts are unavailable. Please try again later.');
			expect(container.querySelector('dl, bdi, button, h3')).toBeNull();
			expect(container.innerHTML).not.toContain('hidden@');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('updates labels, numbers and sentence spacing in place, including formal error guidance', async () => {
		const onRefresh = () => { throw new Error('sensitive'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('Aktive Sperren')).toHaveTextContent('1.234');
		expect(status).toHaveTextContent('Genehmigungen stehen aus. Rechtliche Sperren');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('生效中的保留')).toHaveTextContent('1,234');
		expect(status).toHaveTextContent('有待完成的解除审批。诉讼保留已阻止永久删除操作。无法刷新统计信息。请您重试。');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('guards repeated clicks, retains focus and reports failures without exposing the error', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		task.reject(new Error('sensitive query'));
		await expect(task.promise).rejects.toThrow('sensitive query');
		await tick();
		expect(status).toHaveTextContent('Could not refresh the counts. Please try again.');
		expect(document.body.innerHTML).not.toContain('sensitive query');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(status).not.toHaveTextContent('Could not refresh');
		expect(status).toHaveTextContent('Legal holds blocked attempts');
	});

	it.each(['report', 'callback'])('ignores a stale completion after replacing the %s', async change => {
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
		await fireEvent.click(button);
		if (change === 'callback') old.reject(new Error('stale'));
		else old.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it('keeps the same status through withdrawal and ignores a late failure after restoring the case', async () => {
		const task = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report: null, onRefresh: () => task.promise } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Hold counts are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ report: null });
		expect(status).toHaveTextContent('Hold counts are unavailable.');
		await rerender({ report });
		task.reject(new Error('stale'));
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Release approvals are pending.');
		expect(status).not.toHaveTextContent(/refresh/i);
		expect(screen.getByRole('button')).toHaveAttribute('aria-disabled', 'false');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal, scoped to the owning panel', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: true as unknown as () => void });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.ediscovery-hold :global(button.sj-btn)';
	const hover = '.ediscovery-hold :global(button.sj-btn:hover:not([aria-disabled="true"]))';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('keeps long labels wrappable, touch targets large and enabled hover borders distinct', () => {
		expect(style('.ediscovery-hold')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps heading focus visible and preserves system boundaries in forced colors', () => {
		for (const selector of ['h2:focus', '.ediscovery-hold :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.ediscovery-hold', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.hold-dot')?.verticalAlign).toBe('middle');
		expect(style('.hold-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy controls distinct even on hover and reserves GrayText for those controls', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.ediscovery-hold :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (suffix === '') expect(style(disabled)?.cursor).toBe('wait');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled, normal)?.background).toBe('var(--surface-disabled)');
			expect(style(disabled, normal)?.borderColor).toBe('var(--border-active)');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		for (const rule of Array.from(media.find(rule => rule.conditionText === forced)?.cssRules ?? [])) {
			if (rule instanceof CSSStyleRule && /GrayText/i.test(rule.style.cssText)) {
				for (const selector of rule.selectorText.split(',')) expect(selector).toContain('aria-disabled');
			}
		}
	});
});

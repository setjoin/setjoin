import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import GitLfsBatchCapPanel, { type GitLfsBatchCapReport } from './GitLfsBatchCapPanel.svelte';
import source from './GitLfsBatchCapPanel.svelte?raw';

const empty: GitLfsBatchCapReport = {
	maxBatchObjects: 100,
	oversizedBatches: 0,
	quotaExceededBlocks: 0,
	invalidPolicyBlocks: 0,
	nonBasicTransferRefusals: 0,
	invalidOidRejections: 0,
};
const report: GitLfsBatchCapReport = {
	maxBatchObjects: 80,
	oversizedBatches: 1,
	quotaExceededBlocks: 2_345,
	invalidPolicyBlocks: 3,
	nonBasicTransferRefusals: 4,
	invalidOidRejections: 5,
};

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('GitLfsBatchCapPanel', () => {
	it('shows only the limit and aggregate rejection counts, even with extra host data', () => {
		const input = {
			...report, oid: 'a'.repeat(64), repoPath: '../private-repo', transfer: 'private-method',
			error: '<img src="private-detail">\u202e',
		};
		const { container } = render(GitLfsBatchCapPanel, { report: input });
		const panel = screen.getByRole('region', { name: 'Git LFS batch limits and quota' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(within(panel).getByRole('heading', { level: 2 })).toHaveAttribute('tabindex', '-1');
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(within(panel).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Maximum objects per batch', 'Batches over the object limit',
			'Requests blocked for exceeding quota', 'Requests blocked by an invalid quota policy',
			'Non-basic transfers refused', 'Invalid object IDs rejected',
		]);
		expect(Array.from(panel.querySelectorAll('dd > bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['80', '1', '2,345', '3', '4', '5']);
		expect(container.innerHTML).not.toMatch(/a{64}|private-|<img|\u202e/u);
		expect(panel.querySelector('button, a')).toBeNull();
	});

	it.each([
		['oversizedBatches', 'Split oversized batches into smaller requests.'],
		['quotaExceededBlocks', 'Some requests exceeded the quota.'],
		['invalidPolicyBlocks', 'Ask your administrator to correct the quota policy.'],
		['nonBasicTransferRefusals', 'Use the basic transfer method.'],
		['invalidOidRejections', 'Check the rejected object IDs.'],
	])('announces %s independently and keeps the live region across withdrawals', async (key, advice) => {
		const { container, rerender } = render(GitLfsBatchCapPanel, { report: null, onRefresh: vi.fn() });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('unavailable');
		expect(container.querySelector('dl, button')).toBeNull();
		await rerender({ report: empty });
		expect(status.textContent).toBe('No rejections reported.');
		expect(screen.getByText('100')).toBeVisible();
		await rerender({ report: { ...empty, [key]: 1 } });
		expect(status.textContent).toBe(advice);
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('unavailable');
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('normalizes negative zero and isolates formatted counts stripped of controls and joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const format = new Intl.NumberFormat('en').format;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u2066\u034f\u202e' + format(n) + '\u0085\u2028\u2029\u2069\u034f');
		render(GitLfsBatchCapPanel, { report: { ...empty, maxBatchObjects: 1, oversizedBatches: -0,
			quotaExceededBlocks: -0, invalidPolicyBlocks: -0, nonBasicTransferRefusals: -0,
			invalidOidRejections: Number.MAX_SAFE_INTEGER } });
		expect(screen.getAllByRole('definition').map(node => node.textContent))
			.toEqual(['1', '0', '0', '0', '0', '9,007,199,254,740,991']);
	});

	it.each([
		{ maxBatchObjects: 0 }, { maxBatchObjects: 101 }, { maxBatchObjects: 1.5 },
		{ oversizedBatches: -1 }, { quotaExceededBlocks: Number.NaN }, { invalidPolicyBlocks: null },
		{ invalidPolicyBlocks: 'private-detail' }, { nonBasicTransferRefusals: Infinity },
		{ nonBasicTransferRefusals: false }, { invalidOidRejections: 2 ** 53 },
	])('withdraws the entire report and refresh action on malformed input %#', async change => {
		const { container, rerender } = render(GitLfsBatchCapPanel, { report, onRefresh: vi.fn() });
		await rerender({ report: { ...report, ...change } as GitLfsBatchCapReport });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(container.querySelector('button, dl')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private-|2,345/);
	});

	it('rejects missing or inherited counts and arrays with named properties', async () => {
		const { container, rerender } = render(GitLfsBatchCapPanel, { onRefresh: vi.fn() });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		const inputs = Object.keys(report).map(key => {
			const partial = { ...report };
			Reflect.deleteProperty(partial, key);
			Object.setPrototypeOf(partial, report);
			return partial;
		});
		for (const input of [Object.assign([], report), ...inputs]) {
			await rerender({ report: input });
			expect(container.querySelector('button, dl')).toBeNull();
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		}
	});

	it('retains focus and rejection guidance, prevents duplicate refreshes and allows a safe retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>()
			.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(GitLfsBatchCapPanel, { report, onRefresh });
		const button = screen.getByRole('button', { name: 'Refresh batch details' });
		const status = screen.getByRole('status');
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAttribute('aria-busy', 'false');
		button.focus();
		await fireEvent.click(button);
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/rejected object IDs\. Refreshing batch details/);
		pending.reject(new Error('private-error'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(container.innerHTML).not.toContain('private-error');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(status).not.toHaveTextContent('try again');
		expect(status).toHaveTextContent('exceeded the quota. Ask your administrator');
		expect(button).toHaveFocus();
	});

	it('isolates pending work across callback replacement, report replacement and withdrawal', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const third = Promise.withResolvers<void>();
		const { rerender } = render(GitLfsBatchCapPanel, { report, onRefresh: () => first.promise });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		await rerender({ onRefresh: vi.fn().mockReturnValueOnce(second.promise).mockReturnValueOnce(third.promise) });
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		first.resolve();
		await first.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: empty });
		second.reject(new Error('obsolete'));
		await expect(second.promise).rejects.toThrow('obsolete');
		await tick();
		expect(status.textContent).toBe('No rejections reported.');
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: null });
		await rerender({ report: empty });
		third.reject(new Error('withdrawn'));
		await expect(third.promise).rejects.toThrow('withdrawn');
		await tick();
		expect(status.textContent).toBe('No rejections reported.');
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it('moves focus to the local heading before the focused button disconnects', async () => {
		const first = render(GitLfsBatchCapPanel, { report, onRefresh: vi.fn() });
		const second = render(GitLfsBatchCapPanel, { report, onRefresh: vi.fn() });
		const panel = within(second.container);
		const status = panel.getByRole('status');
		expect(status.id).not.toBe(within(first.container).getByRole('status').id);
		for (const change of [{ report: null }, { onRefresh: undefined }, { report: { ...report, maxBatchObjects: 0 } }]) {
			const button = panel.getByRole('button');
			expect(button).toHaveAttribute('aria-describedby', status.id);
			const connected: boolean[] = [];
			button.addEventListener('blur', () => connected.push(button.isConnected));
			button.focus();
			await first.rerender({ report: null });
			expect(button).toHaveFocus();
			await second.rerender(change);
			expect(connected).toEqual([true]);
			expect(button).not.toBeInTheDocument();
			expect(panel.getByRole('heading')).toHaveFocus();
			await second.rerender({ report, onRefresh: vi.fn() });
		}
	});

	it('switches language, number grouping and formal retry advice in place after a synchronous error', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { container } = render(GitLfsBatchCapPanel, { report, onRefresh });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git LFS 批次限制与配额' })).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('部分请求超出了配额。请您联系管理员修正配额策略。');
		expect(status).toHaveTextContent('对象 ID。无法刷新批次详情，请您重试。');
		expect(button).toHaveAccessibleName('刷新批次详情');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Git LFS – Stapelgrenzen und Kontingent' })).toHaveAttribute('lang', 'de');
		expect(screen.getByText('2.345')).toBeVisible();
		expect(status).toHaveTextContent('Verwenden Sie das Übertragungsverfahren basic.');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Stapeldetails aktualisieren');
		expect(button).toHaveFocus();
		expect(container.innerHTML).not.toContain('private-error');
	});
});

describe('GitLfsBatchCapPanel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const button = '.lfs-batch :global(button.sj-btn)';
	const hover = '.lfs-batch :global(button.sj-btn:hover:not([aria-disabled="true"]))';

	function media(condition: string) {
		const rule = Array.from(sheet.cssRules).find((item): item is CSSMediaRule =>
			item instanceof CSSMediaRule && item.conditionText === condition);
		if (!rule) throw new Error('Missing media query ' + condition);
		return rule.cssRules;
	}

	function style(rules: CSSRuleList, selector: string) {
		const rule = Array.from(rules).find((item): item is CSSStyleRule =>
			item instanceof CSSStyleRule && item.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector));
		if (!rule) throw new Error('Missing selector ' + selector);
		return rule.style;
	}

	it('wraps long copy and gives the button a 44 by 44 minimum on coarse pointers and mobile', () => {
		const panel = style(sheet.cssRules, '.lfs-batch');
		expect(panel.minWidth).toMatch(/^0(?:px)?$/);
		expect(panel.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(sheet.cssRules, button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', overflowWrap: 'anywhere', paddingBlock: 'var(--space-1)',
			borderColor: 'var(--border-hover)',
		});
		expect(style(sheet.cssRules, hover).borderColor).toBe('var(--border-active)');
		const touch = style(media('(pointer: coarse), (max-width: 767px)'), button);
		expect(touch.minWidth).toBe('var(--touch-target-min)');
		expect(touch.minHeight).toBe('var(--touch-target-min)');
		const tokens = new CSSStyleSheet();
		const spacing = join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css');
		tokens.replaceSync(readFileSync(spacing, 'utf8'));
		expect(style(tokens.cssRules, ':root').getPropertyValue('--touch-target-min').trim()).toBe('44px');
	});

	it('keeps disabled borders and text at full contrast on hover and press in both modes', () => {
		const regular = media('(forced-colors: none)');
		const forced = media('(forced-colors: active)');
		const disabled = '.lfs-batch :global(button.sj-btn[aria-disabled="true"]';
		expect(style(sheet.cssRules, disabled + ')').cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const selector = disabled + suffix + ')';
			expect(style(regular, selector)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1',
			});
			const control = style(forced, selector);
			expect(control.background).toMatch(/^ButtonFace$/i);
			expect(control.opacity).toBe('1');
			expect(control.color).toMatch(/^GrayText$/i);
			expect(control.borderColor).toMatch(/^GrayText$/i);
		}
		expect(style(forced, hover).borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps both focus targets and the status marker visible in forced colors', () => {
		const regular = media('(forced-colors: none)');
		const forced = media('(forced-colors: active)');
		for (const selector of ['h2:focus', '.lfs-batch :global(button.sj-btn:focus-visible)']) {
			expect(style(regular, selector).outline).toBe('none');
			expect(style(regular, selector).boxShadow).toBe('var(--focus-ring)');
			expect(style(forced, selector).outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(forced, selector).outlineOffset).toBe('var(--space-0-5)');
			expect(style(forced, selector).boxShadow).toBe('none');
		}
		expect(style(forced, 'p::before').border).toMatch(/^1px solid CanvasText$/i);
		expect(style(forced, button).borderColor).toMatch(/^ButtonBorder$/i);
		expect(style(forced, 'dt').color).toMatch(/^CanvasText$/i);
	});
});

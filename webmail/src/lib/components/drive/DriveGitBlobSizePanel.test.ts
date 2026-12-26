import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitBlobSizePanel, { type DriveGitBlobSizeReport } from './DriveGitBlobSizePanel.svelte';
import source from './DriveGitBlobSizePanel.svelte?raw';

const report: DriveGitBlobSizeReport = {
	maxBlobBytes: 1_024,
	lfsRedirectedUploads: 3,
	blockedTraversalSymlinks: 2,
	repoUsedBytes: 4_096,
	repoQuotaBytes: 10_000,
};

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DriveGitBlobSizePanel', () => {
	it('reports the cap, redirect and block counts and calculated headroom without exposing host details', () => {
		const input = {
			...report, path: '../private-path', oid: 'a'.repeat(40), target: '\u202eprivate-target',
			diagnostic: '<img src="private-detail">', remainingBytes: 999,
		};
		const { container } = render(DriveGitBlobSizePanel, { report: input });
		const panel = screen.getByRole('region', { name: 'Git blob size and storage' });
		expect(panel).toHaveAttribute('lang', 'en');
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Oversized uploads were redirected to Git LFS. Symbolic links that point outside the repository were blocked.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Size limit per blob (bytes)', 'Oversized uploads redirected to Git LFS',
			'Symbolic links blocked for path traversal', 'Repository usage (bytes)',
			'Repository quota (bytes)', 'Space remaining (bytes)',
		]);
		expect(Array.from(panel.querySelectorAll('dd > bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['1,024', '3', '2', '4,096', '10,000', '5,904']);
		expect(container.innerHTML).not.toMatch(/private-|a{40}|<img|\u202e/u);
		expect(container.querySelector('a, button')).toBeNull();
	});

	it('strips controls, bidi marks and line separators from every formatted number', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const format = new Intl.NumberFormat('en').format;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u2066\u202e' + format(n) + '\u0085\u2028\u2029\u2069');
		render(DriveGitBlobSizePanel, { report });
		expect(screen.getAllByRole('definition').map(node => node.textContent))
			.toEqual(['1,024', '3', '2', '4,096', '10,000', '5,904']);
	});

	it('keeps a single live status through withdrawal, empty usage, full quota and a reduced quota', async () => {
		const { container, rerender } = render(DriveGitBlobSizePanel, { report: null, onRefresh: vi.fn() });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Git blob size information is unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		const empty = { ...report, lfsRedirectedUploads: -0, blockedTraversalSymlinks: -0, repoUsedBytes: -0 };
		await rerender({ report: empty });
		expect(status).toHaveTextContent(/^The repository has space left\.$/);
		expect(screen.getAllByRole('definition').map(node => node.textContent))
			.toEqual(['1,024', '0', '0', '0', '10,000', '10,000']);
		await rerender({ report: { ...empty, repoUsedBytes: empty.repoQuotaBytes } });
		expect(status).toHaveTextContent('reached its quota');
		expect(screen.getByText('Space remaining (bytes)').nextElementSibling).toHaveTextContent(/^0$/);
		await rerender({ report: { ...empty, repoUsedBytes: Number.MAX_SAFE_INTEGER } });
		expect(status).toHaveTextContent('exceeds its quota');
		expect(screen.getByText('Space remaining (bytes)').nextElementSibling).toHaveTextContent(/^0$/);
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('unavailable');
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it.each([
		{ maxBlobBytes: 0 }, { maxBlobBytes: Infinity }, { maxBlobBytes: '1024' },
		{ lfsRedirectedUploads: -1 }, { lfsRedirectedUploads: Number.NaN },
		{ blockedTraversalSymlinks: 1.5 }, { blockedTraversalSymlinks: false },
		{ repoUsedBytes: 2 ** 53 }, { repoUsedBytes: null }, { repoQuotaBytes: 0 },
		{ repoQuotaBytes: 'private-value\u2028' },
	])('withdraws all metrics and the callback for invalid input %#', async change => {
		const { container, rerender } = render(DriveGitBlobSizePanel, { report, onRefresh: vi.fn() });
		await rerender({ report: { ...report, ...change } as DriveGitBlobSizeReport });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private-|1,024|5,904/);
	});

	it('rejects arrays and inherited metrics even when their values appear valid', async () => {
		const { container, rerender } = render(DriveGitBlobSizePanel, { report, onRefresh: vi.fn() });
		const inherited = Object.keys(report).map(key => {
			const input = { ...report };
			Reflect.deleteProperty(input, key);
			Object.setPrototypeOf(input, report);
			return input;
		});
		for (const input of [Object.assign([], report), ...inherited]) {
			await rerender({ report: input });
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(container.querySelector('dl, button')).toBeNull();
		}
	});

	it('retains focus, guards duplicate refreshes and permits retry without disclosing errors', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(undefined);
		const { container } = render(DriveGitBlobSizePanel, { report, onRefresh });
		const button = screen.getByRole('button', { name: 'Refresh storage details' });
		const status = screen.getByRole('status');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		expect(button.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAttribute('aria-busy', 'false');
		button.focus();
		await fireEvent.click(button);
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/were blocked\. Refreshing storage details/);
		pending.reject(new Error('private-detail'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(container.innerHTML).not.toContain('private-detail');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(status).not.toHaveTextContent('try again');
		expect(status).toHaveTextContent('were blocked.');
		expect(button).toHaveFocus();
	});

	it('ignores late completion after callback replacement and late failure after report replacement', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const { rerender } = render(DriveGitBlobSizePanel, { report, onRefresh: () => first.promise });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender({ onRefresh: () => second.promise });
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		first.resolve();
		await first.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: { ...report, blockedTraversalSymlinks: 0 } });
		second.reject(new Error('stale'));
		await expect(second.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(screen.getByRole('status')).toHaveTextContent(/^The repository has space left\. Oversized uploads were redirected to Git LFS\.$/);
	});

	it('moves focus before disconnecting the button, scoped to the panel losing its action', async () => {
		const first = render(DriveGitBlobSizePanel, { report, onRefresh: vi.fn() });
		const second = render(DriveGitBlobSizePanel, { report, onRefresh: vi.fn() });
		const panel = within(second.container);
		const status = panel.getByRole('status');
		expect(status.id).not.toBe(within(first.container).getByRole('status').id);
		const connected: boolean[] = [];
		for (const change of [{ onRefresh: undefined }, { report: null }]) {
			const button = panel.getByRole('button');
			expect(button).toHaveAttribute('aria-describedby', status.id);
			button.addEventListener('blur', () => connected.push(button.isConnected));
			button.focus();
			await first.rerender({ report: null });
			expect(button).toHaveFocus();
			await second.rerender(change);
			expect(button).not.toBeInTheDocument();
			expect(panel.getByRole('heading')).toHaveFocus();
			await second.rerender({ report, onRefresh: vi.fn() });
		}
		expect(connected).toEqual([true, true]);
	});

	it('retires pending feedback when access is withdrawn even if the same snapshot returns', async () => {
		const pending = Promise.withResolvers<void>();
		const snapshot = { ...report, lfsRedirectedUploads: 0 };
		const { rerender } = render(DriveGitBlobSizePanel, {
			report: snapshot, onRefresh: () => pending.promise,
		});
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(status).toHaveTextContent('unavailable');
		await rerender({ report: snapshot });
		pending.reject(new Error('withdrawn'));
		await expect(pending.promise).rejects.toThrow('withdrawn');
		await tick();
		expect(status).toHaveTextContent('were blocked.');
		expect(status).not.toHaveTextContent(/Git LFS|Refreshing|try again/);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it('updates language and formal retry guidance in place when the callback throws', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { container } = render(DriveGitBlobSizePanel, { report, onRefresh });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		const status = screen.getByRole('status');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git Blob 大小与存储空间' })).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('Git LFS。指向仓库外部的符号链接已被拦截。无法刷新存储详情，请您重试。');
		expect(button).toHaveAccessibleName('刷新存储详情');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Git-Blob-Größe und Speicherplatz' })).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('umgeleitet. Symbolische Links');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(screen.getByText('5.904')).toBeVisible();
		expect(button).toHaveAccessibleName('Speicherdetails aktualisieren');
		expect(button).toHaveFocus();
		expect(container.innerHTML).not.toContain('private-detail');
	});
});

describe('DriveGitBlobSizePanel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const button = '.blob-size :global(button.sj-btn)';
	const hover = '.blob-size :global(button.sj-btn:hover:not([aria-disabled="true"]))';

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

	it('wraps the panel and control and enlarges both touch dimensions', () => {
		const panel = style(sheet.cssRules, '.blob-size');
		expect(panel.minWidth).toMatch(/^0(?:px)?$/);
		expect(panel.gridTemplateColumns).toBe('minmax(0, 1fr)');
		const control = style(sheet.cssRules, button);
		expect(control.height).toBe('auto');
		expect(control.whiteSpace).toBe('normal');
		expect(control.overflowWrap).toBe('anywhere');
		expect(control.paddingBlock).toBe('var(--space-1)');
		expect(control.borderColor).toBe('var(--border-hover)');
		expect(style(sheet.cssRules, hover).borderColor).toBe('var(--border-active)');
		const touch = style(media('(pointer: coarse), (max-width: 767px)'), button);
		expect(touch.minWidth).toBe('var(--touch-target-min)');
		expect(touch.minHeight).toBe('var(--touch-target-min)');
	});

	it('keeps pending controls inert on hover and press in both color modes', () => {
		const regular = media('(forced-colors: none)');
		const forced = media('(forced-colors: active)');
		const disabled = '.blob-size :global(button.sj-btn[aria-disabled="true"]';
		expect(style(sheet.cssRules, disabled + ')').cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const selector = disabled + suffix + ')';
			expect(style(regular, selector)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)',
			});
			expect(style(forced, selector).color).toMatch(/^GrayText$/i);
			expect(style(forced, selector).borderColor).toMatch(/^GrayText$/i);
		}
		expect(style(forced, hover).borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves the status dot, visible boundaries and keyboard focus in forced colors', () => {
		const regular = media('(forced-colors: none)');
		const forced = media('(forced-colors: active)');
		for (const selector of ['h2:focus', '.blob-size :global(button.sj-btn:focus-visible)']) {
			expect(style(regular, selector).outline).toBe('none');
			expect(style(regular, selector).boxShadow).toBe('var(--focus-ring)');
			expect(style(forced, selector).outline).toMatch(/^2px solid Highlight$/i);
			expect(style(forced, selector).boxShadow).toBe('none');
		}
		expect(style(sheet.cssRules, 'p::before').verticalAlign).toBe('middle');
		expect(style(forced, 'p::before').border).toMatch(/^1px solid CanvasText$/i);
		expect(style(forced, button).borderColor).toMatch(/^ButtonBorder$/i);
		expect(style(forced, 'dt').color).toMatch(/^CanvasText$/i);
	});
});

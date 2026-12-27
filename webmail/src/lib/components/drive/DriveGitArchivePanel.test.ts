import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitArchivePanel, { type DriveGitArchiveStatus } from './DriveGitArchivePanel.svelte';
import source from './DriveGitArchivePanel.svelte?raw';

const passed: DriveGitArchiveStatus = {
	decision: 'passed',
	entryCount: 12,
	uncompressedBytes: 1_024,
	maxUncompressedBytes: 1_024,
	blockedSymlinks: 0,
	blockedTraversals: 0,
};
const blocked: DriveGitArchiveStatus = {
	...passed, decision: 'blocked', blockedSymlinks: 2, blockedTraversals: 1,
};

afterEach(() => setLocale('en'));

describe('DriveGitArchivePanel', () => {
	it('keeps one live message outside the metrics across unavailable, empty and checked states', async () => {
		const { rerender, container } = render(DriveGitArchivePanel, { status: null, onRefresh: vi.fn() });
		const panel = screen.getByRole('region', { name: 'Git archive preflight' });
		expect(panel).toHaveAttribute('lang', 'en');
		const message = within(panel).getByRole('status');
		expect(message).toHaveAttribute('aria-atomic', 'true');
		expect(message).toHaveTextContent('Archive checks are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.querySelector('dl')).toBeNull();

		await rerender({ status: { ...passed, entryCount: -0, uncompressedBytes: 0 } });
		expect(message).toHaveTextContent('Archive passed the checks.');
		expect(screen.getAllByRole('definition')[0]).toHaveTextContent(/^0$/);
		await rerender({ status: passed });
		expect(message).toHaveTextContent('Archive passed the checks.');
		expect(message.querySelector('dl')).toBeNull();
		expect(screen.getByRole('button', { name: 'Refresh results' })).toBeVisible();

		await rerender({ status: { ...passed, decision: 'blocked', uncompressedBytes: 1_025 } });
		expect(message).toHaveTextContent('Archive blocked. The uncompressed size exceeds the limit.');
		expect(screen.getAllByRole('definition')[1]).toHaveTextContent('1,025');
		await rerender({ status: { ...passed, decision: 'blocked' } });
		expect(message).toHaveTextContent('Archive blocked.');
		await rerender({ status: null });
		expect(screen.getByRole('status')).toBe(message);
		expect(message).toHaveTextContent('unavailable');
		expect(container.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('shows only isolated aggregate values, without paths, diagnostics or links', () => {
		const status = {
			...blocked, path: '../private-marker', repository: 'private-repo',
			target: '\u202eprivate-target\u2069', diagnostic: '\u0000<img>\u2028private-detail\u2029',
		};
		const { container } = render(DriveGitArchivePanel, { status });
		expect(screen.getByRole('status')).toHaveTextContent('Review the symbolic links and paths');
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Entries', 'Uncompressed size (bytes)', 'Size limit (bytes)',
			'Blocked symbolic links', 'Blocked path traversals',
		]);
		expect(Array.from(container.querySelectorAll('dd > bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['12', '1,024', '1,024', '2', '1']);
		expect(container.innerHTML).not.toMatch(/private-|<img|[\p{Cf}\p{Zl}\p{Zp}]/u);
		expect(container.innerHTML).not.toContain('\u0000');
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		{ issue: 'missing verdict', change: { decision: undefined } },
		{ issue: 'spoofed verdict', change: { decision: 'pa\u202e\u0000\u2066ss\u2028ed\u2029' } },
		{ issue: 'unknown verdict', change: { decision: 'private-message' } },
		{ issue: 'missing count', change: { blockedTraversals: undefined } },
		{ issue: 'numeric string', change: { blockedSymlinks: '0' } },
		{ issue: 'fractional count', change: { entryCount: 2.5 } },
		{ issue: 'negative count', change: { blockedTraversals: -1 } },
		{ issue: 'unsafe size', change: { uncompressedBytes: Number.MAX_SAFE_INTEGER + 1 } },
		{ issue: 'non-finite limit', change: { maxUncompressedBytes: Infinity } },
		{ issue: 'zero limit', change: { maxUncompressedBytes: 0 } },
		{ issue: 'size without entries', change: { entryCount: 0 } },
		{ issue: 'excess blocked entries', change: { ...blocked, entryCount: 2 } },
		{ issue: 'pass over limit', change: { uncompressedBytes: 1_025 } },
		{ issue: 'pass with blocked link', change: { blockedSymlinks: 1 } },
		{ issue: 'pass with traversal', change: { blockedTraversals: 1 } },
	])('withdraws results and actions for $issue', async ({ change }) => {
		const { rerender, container } = render(DriveGitArchivePanel, { status: passed, onRefresh: vi.fn() });
		await rerender({ status: { ...passed, ...change } as DriveGitArchiveStatus });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private-|[\p{Cf}\p{Zl}\p{Zp}]/u);
	});

	it('rejects arrays and reports with any inherited verdict or metric', async () => {
		const { rerender } = render(DriveGitArchivePanel, { status: passed, onRefresh: vi.fn() });
		const inherited = Object.keys(passed).map(key => {
			const value = { ...passed };
			Reflect.deleteProperty(value, key);
			Object.setPrototypeOf(value, passed);
			return value;
		});
		for (const status of [Object.assign([], passed), ...inherited]) {
			await rerender({ status });
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(screen.queryByRole('definition')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}
	});

	it('keeps focus during refresh, suppresses duplicate activation and allows retry after a failure', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(undefined);
		const { container } = render(DriveGitArchivePanel, { status: blocked, onRefresh });
		const button = screen.getByRole('button');
		const message = screen.getByRole('status');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		expect(button.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
		expect(button).toHaveAttribute('aria-describedby', message.id);
		expect(button).toHaveAttribute('aria-busy', 'false');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/Refreshing results/);
		expect(button).toHaveFocus();
		expect(message).toHaveTextContent('Refreshing results');
		expect(message).toHaveTextContent('Archive blocked.');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		pending.reject(new Error('private-diagnostic'));
		await waitFor(() => expect(message).toHaveTextContent('Please try again.'));
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(message).not.toHaveTextContent(/try again|Refreshing results/));
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
	});

	it('fences late results across callback and report replacements', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const { rerender } = render(DriveGitArchivePanel, { status: passed, onRefresh: () => first.promise });
		const button = screen.getByRole('button');
		const message = screen.getByRole('status');
		await fireEvent.click(button);
		await rerender({ onRefresh: () => second.promise });
		await fireEvent.click(button);
		first.resolve();
		await first.promise;
		await tick();
		expect(message).toHaveTextContent('Refreshing results');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		await rerender({ status: blocked });
		second.reject(new Error('old request'));
		await expect(second.promise).rejects.toThrow('old request');
		await tick();
		expect(message).toHaveTextContent('Archive blocked.');
		expect(message).not.toHaveTextContent(/try again|Refreshing results/);
		expect(button).not.toHaveAttribute('aria-disabled', 'true');
	});

	it('discards a pending refresh when access is withdrawn, even if the same report returns', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(DriveGitArchivePanel, { status: passed, onRefresh: () => pending.promise });
		const button = screen.getByRole('button');
		const message = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		await rerender({ status: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		expect(message).toHaveTextContent('unavailable');
		await rerender({ status: passed });
		pending.reject(new Error('withdrawn'));
		await expect(pending.promise).rejects.toThrow('withdrawn');
		await tick();
		expect(message).toHaveTextContent(/^Archive passed the checks\.$/);
		expect(screen.getByRole('button')).not.toHaveAttribute('aria-disabled', 'true');
	});

	it('moves focus before removing the active action and leaves other panels alone', async () => {
		const first = render(DriveGitArchivePanel, { status: passed, onRefresh: vi.fn() });
		const second = render(DriveGitArchivePanel, { status: blocked, onRefresh: vi.fn() });
		const panel = within(second.container);
		const button = panel.getByRole('button');
		expect(button).toHaveAccessibleDescription(/Review the symbolic links and paths/);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender({ status: null });
		expect(button).toHaveFocus();
		await second.rerender({ onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(panel.getByRole('heading')).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		await second.rerender({ onRefresh: vi.fn() });
		const replacement = panel.getByRole('button');
		replacement.addEventListener('blur', () => connected.push(replacement.isConnected));
		replacement.focus();
		await second.rerender({ status: null });
		expect(connected).toEqual([true, true]);
		expect(panel.getByRole('heading')).toHaveFocus();
	});

	it('keeps both block reasons through locale changes and refresh failure without replacing the button', async () => {
		const onRefresh = () => { throw new Error('private-marker'); };
		const status = { ...blocked, uncompressedBytes: 1_025 };
		const { container } = render(DriveGitArchivePanel, { status, onRefresh });
		const button = screen.getByRole('button');
		expect(button).toHaveAccessibleDescription(
			'Archive blocked. The uncompressed size exceeds the limit. Review the symbolic links and paths before trying again.'
		);
		button.focus();
		await fireEvent.click(button);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git 归档预检' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('status')).toHaveTextContent('归档已被拦截。解压后大小超出限制。请您检查符号链接和路径');
		expect(screen.getByRole('status')).toHaveTextContent('请您重试');
		expect(button).toHaveAccessibleName('刷新结果');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Vorprüfung des Git-Archivs' })).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('status')).toHaveTextContent('Archiv blockiert. Die entpackte Größe überschreitet den Grenzwert. Prüfen Sie');
		expect(screen.getByRole('status')).toHaveTextContent('Versuchen Sie es erneut.');
		expect(screen.getAllByRole('definition')[2]).toHaveTextContent('1.024');
		expect(button).toHaveAccessibleName('Ergebnisse aktualisieren');
		expect(button).toHaveFocus();
		expect(container.innerHTML).not.toContain('private-marker');
	});
});

describe('DriveGitArchivePanel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const button = '.git-archive :global(button.sj-btn)';
	const hover = '.git-archive :global(button.sj-btn:hover:not([aria-disabled="true"]))';
	const disabledHover = '.git-archive :global(button.sj-btn[aria-disabled="true"]:hover)';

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

	it('overrides shared button dimensions, wrapping and disabled hover at the panel boundary', () => {
		const panel = style(sheet.cssRules, '.git-archive');
		expect(panel.minWidth).toMatch(/^0(?:px)?$/);
		expect(panel.gridTemplateColumns).toBe('minmax(0, 1fr)');
		const control = style(sheet.cssRules, button);
		expect(control.height).toBe('auto');
		expect(control.whiteSpace).toBe('normal');
		expect(control.overflowWrap).toBe('anywhere');
		expect(control.paddingBlock).toBe('var(--space-1)');
		expect(control.borderColor).toBe('var(--border-hover)');
		expect(style(sheet.cssRules, hover).borderColor).toBe('var(--border-active)');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.git-archive :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(sheet.cssRules, disabled)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-disabled)'
			});
		}
		const touch = style(media('(pointer: coarse), (max-width: 767px)'), button);
		expect(touch.minWidth).toBe('var(--touch-target-min)');
		expect(touch.minHeight).toBe('var(--touch-target-min)');
	});

	it('preserves visible focus, dot boundaries and disabled contrast in forced colors', () => {
		const regular = media('(forced-colors: none)');
		const forced = media('(forced-colors: active)');
		for (const selector of ['h2:focus', '.git-archive :global(button.sj-btn:focus-visible)']) {
			expect(style(regular, selector).boxShadow).toBe('var(--focus-ring)');
			expect(style(forced, selector).outline).toMatch(/^2px solid Highlight$/i);
			expect(style(forced, selector).boxShadow).toBe('none');
		}
		expect(style(forced, button).borderColor).toMatch(/^ButtonBorder$/i);
		expect(style(forced, '.archive-dot').border).toMatch(/^1px solid CanvasText$/i);
		expect(style(forced, 'dt').color).toMatch(/^CanvasText$/i);
		expect(style(forced, hover).borderColor).toMatch(/^Highlight$/i);
		expect(style(forced, disabledHover).color).toMatch(/^GrayText$/i);
		expect(style(forced, disabledHover).borderColor).toMatch(/^GrayText$/i);
	});
});

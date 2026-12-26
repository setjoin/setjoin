import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitSubrepoPanel, { type DriveGitSubrepoReport } from './DriveGitSubrepoPanel.svelte';
import source from './DriveGitSubrepoPanel.svelte?raw';

const passed = {
	decision: 'passed', declarations: 2, gitlinks: 2, pinned: 2, findings: [],
} satisfies DriveGitSubrepoReport;
const blocked = {
	decision: 'blocked', declarations: 5, gitlinks: 4, pinned: 1,
	findings: [
		{ line: 3, reason: 'file' }, { line: 6, reason: 'ext' },
		{ line: 9, reason: 'ip' }, { line: 11, reason: 'traversal' },
	],
} satisfies DriveGitSubrepoReport;

afterEach(() => setLocale('en'));

describe('DriveGitSubrepoPanel', () => {
	it('keeps one scoped live region across unavailable, empty, pinned and withdrawn snapshots', async () => {
		const { rerender } = render(DriveGitSubrepoPanel, { onRefresh: vi.fn() });
		const region = screen.getByRole('region', { name: 'Git submodule pins' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: { ...passed, declarations: -0, gitlinks: -0, pinned: -0 } });
		expect(status).toHaveTextContent('No submodules found.');
		expect(screen.getAllByRole('definition').map(el => el.textContent)).toEqual(['0', '0', '0']);
		await rerender({ report: passed });
		expect(status).toHaveTextContent('All submodules are pinned to commits.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByRole('button')).toHaveAccessibleDescription(status.textContent?.trim());
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('shows only counts, isolated line numbers and allowlisted reasons, including traversal refusals', () => {
		const raw = ['file:///private-marker', 'ext::private-marker', 'https://192.0.2.1/private-marker', '../private-marker'];
		const findings = blocked.findings.map((row, i) => ({
			...row, url: raw[i], path: raw[i], name: raw[i], diagnostic: 'private-detail',
		}));
		const { container } = render(DriveGitSubrepoPanel, { report: { ...blocked, findings } });
		expect(screen.getByRole('status')).toHaveTextContent('Submodules blocked by policy.');
		expect(screen.getAllByRole('term').map(el => el.textContent)).toEqual([
			'.gitmodules entries', 'Gitlinks', 'Verified commit pins',
		]);
		expect(screen.getAllByRole('definition').map(el => el.textContent)).toEqual(['5', '4', '1']);
		expect(screen.getByText(/matching gitlink pinned to a commit/)).toBeVisible();
		const list = screen.getByRole('list', { name: 'Blocked entries in .gitmodules' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows).toHaveLength(4);
		expect(rows[0]).toHaveTextContent('Line 3 Local file URL blocked (file://)');
		expect(rows[1]).toHaveTextContent('Line 6 External command blocked (ext::)');
		expect(rows[2]).toHaveTextContent('Line 9 URL with an IP address blocked');
		expect(rows[3]).toHaveTextContent('Line 11 Path traversal refused');
		for (const row of rows) expect(row.querySelectorAll('bdi[dir="auto"]')).toHaveLength(2);
		expect(container.innerHTML).not.toMatch(/private-|192\.0\.2\.1|\.\.\//);
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps a host block even with matching counts and no URL findings', () => {
		render(DriveGitSubrepoPanel, { report: { ...passed, decision: 'blocked' } });
		expect(screen.getByRole('status')).toHaveTextContent('Submodules blocked by policy.');
		expect(screen.queryByText(/matching gitlink/)).toBeNull();
	});

	it('strips formatting controls from refusal codes without displaying untrusted text', () => {
		const findings = [{ line: 1, reason: '\u202ef\u0000i\u2066l\u2028e\u2029\ufeff' }];
		const { container } = render(DriveGitSubrepoPanel, {
			report: { ...blocked, findings } as DriveGitSubrepoReport,
		});
		expect(screen.getByText('Local file URL blocked (file://)')).toBeVisible();
		expect(container.innerHTML).not.toMatch(/[\p{Cf}\p{Zl}\p{Zp}]/u);
		expect(container.innerHTML).not.toContain('\u0000');
	});

	it.each([
		['inherited decision', Object.create(passed)],
		['array report', Object.assign([], passed)],
		['missing counts', { decision: 'passed', findings: [] }],
		['unknown decision', { ...passed, decision: 'constructor' }],
		['altered decision', { ...passed, decision: 'pass\u202eed' }],
		['negative count', { ...blocked, pinned: -1 }],
		['fractional count', { ...blocked, gitlinks: 2.5 }],
		['unsafe count', { ...blocked, declarations: Number.MAX_SAFE_INTEGER + 1 }],
		['missing declaration', { ...blocked, declarations: 0 }],
		['missing gitlink', { ...blocked, gitlinks: 0 }],
		['pass with unpinned submodule', { ...passed, pinned: 1 }],
		['pass with orphan gitlink', { ...passed, gitlinks: 3 }],
		['pass with refusal', { ...passed, findings: blocked.findings }],
		['pass above the checkout limit', { ...passed, pinned: 65, declarations: 65, gitlinks: 65 }],
		['array-like findings', { ...passed, findings: { length: 0 } }],
		['oversized findings', { ...blocked, findings: Array.from({ length: 1025 }, (_, i) => ({ line: i + 1, reason: 'ip' })) }],
		['sparse findings', { ...blocked, findings: Array(1) }],
		['inherited finding', { ...blocked, findings: [Object.create(blocked.findings[0])] }],
		['invalid line', { ...blocked, findings: [{ line: 0, reason: 'file' }] }],
		['duplicate line', { ...blocked, findings: [...blocked.findings, { line: 3, reason: 'ip' }] }],
		['unknown reason', { ...blocked, findings: [{ line: 1, reason: '__proto__' }] }],
		['oversized code', { ...blocked, findings: [{ line: 1, reason: 'ip' + '\u200b'.repeat(64) }] }],
		['partial evidence', { ...blocked, findings: [...blocked.findings, { line: 15, reason: 'private-marker' }] }],
	])('withdraws the entire report and action for %s', async (_, input: unknown) => {
		const { container, rerender } = render(DriveGitSubrepoPanel, { report: blocked, onRefresh: vi.fn() });
		await rerender({ report: input as DriveGitSubrepoReport });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-marker');
	});

	it('retains focus, prevents duplicate refreshes and permits retry without exposing errors', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(DriveGitSubrepoPanel, { report: blocked, onRefresh });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-busy', 'false');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing report');
		expect(status).toHaveTextContent('Submodules blocked by policy.');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		request.reject(new Error('private-detail'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(container.innerHTML).not.toContain('private-detail');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(button).toHaveAttribute('aria-disabled', 'false'));
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(status).not.toHaveTextContent(/try again|Refreshing/);
		expect(button).toHaveFocus();
	});

	it('isolates late success and failure across callback replacement and report withdrawal', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const { rerender } = render(DriveGitSubrepoPanel, { report: passed, onRefresh: () => first.promise });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		await rerender({ onRefresh: () => second.promise });
		await fireEvent.click(button);
		first.resolve();
		await first.promise;
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing report');
		await rerender({ report: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		await rerender({ report: passed });
		second.reject(new Error('expired'));
		await expect(second.promise).rejects.toThrow('expired');
		await tick();
		expect(status).toHaveTextContent(/^All submodules are pinned to commits\.$/);
		expect(screen.getByRole('button')).toHaveAttribute('aria-disabled', 'false');
	});

	it('returns focus to the owning heading only when its action disappears', async () => {
		const first = render(DriveGitSubrepoPanel, { report: passed, onRefresh: vi.fn() });
		const second = render(DriveGitSubrepoPanel, { report: blocked, onRefresh: vi.fn() });
		const panel = within(second.container);
		const button = panel.getByRole('button');
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender({ report: null });
		expect(button).toHaveFocus();
		await second.rerender({ onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
	});

	it('switches the language and formal guidance without remounting the focused control', async () => {
		const report = { ...blocked, declarations: 1234 };
		render(DriveGitSubrepoPanel, { report, onRefresh: vi.fn() });
		const button = screen.getByRole('button');
		expect(screen.getByText('1,234')).toBeVisible();
		button.focus();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git 子模块提交锁定' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText(/请您确认/)).toBeVisible();
		expect(screen.getByText('已拒绝路径遍历')).toBeVisible();
		expect(button).toHaveAccessibleName('刷新报告');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Commit-Bindung der Git-Submodule' })).toHaveAttribute('lang', 'de');
		expect(screen.getByText(/Prüfen Sie/)).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(screen.getByText('URL mit IP-Adresse blockiert')).toBeVisible();
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(button).toHaveFocus();
	});
});

describe('DriveGitSubrepoPanel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const button = '.subrepo-pin :global(button.sj-btn)';
	const hover = ".subrepo-pin :global(button.sj-btn:not([aria-disabled='true']):hover)";
	const regular = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? Array.from(sheet.cssRules)
			.find((rule): rule is CSSMediaRule => rule instanceof CSSMediaRule && rule.conditionText === condition)
			?.cssRules : sheet.cssRules;
		const match = Array.from(rules ?? []).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText.replaceAll('"', "'").split(/,\s*/).includes(selector));
		if (!match) throw new Error('Missing CSS rule for ' + selector);
		return match.style;
	}

	it('wraps long labels and preserves both touch dimensions', () => {
		expect(style('.subrepo-pin').gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', overflowWrap: 'anywhere', paddingBlock: 'var(--space-1)',
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
		});
	});

	it('distinguishes enabled hover from disabled controls in both color modes', () => {
		expect(style(button, regular).borderColor).toBe('var(--text-caption)');
		expect(style(hover, regular).borderColor).toBe('var(--text-primary)');
		expect(style(button, forced).borderColor).toMatch(/^ButtonBorder$/i);
		expect(style(hover, forced).borderColor).toMatch(/^Highlight$/i);
		for (const state of ['', ':hover', ':active']) {
			const disabled = ".subrepo-pin :global(button.sj-btn[aria-disabled='true']" + state + ')';
			expect(style(disabled, regular)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)',
			});
			expect(style(disabled, forced).background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced).color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced).borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('preserves the dot boundary and visible keyboard focus in high contrast', () => {
		expect(style('.subrepo-dot').verticalAlign).toBe('middle');
		expect(style('.subrepo-dot', forced).border).toMatch(/^1px solid CanvasText$/i);
		expect(style('dt', forced).color).toMatch(/^CanvasText$/i);
		for (const selector of ['h2:focus', '.subrepo-pin :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, regular)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced).outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced).boxShadow).toBe('none');
		}
	});
});

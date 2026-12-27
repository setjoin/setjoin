import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitSubmodulePanel, { type DriveGitSubmoduleReport } from './DriveGitSubmodulePanel.svelte';
import source from './DriveGitSubmodulePanel.svelte?raw';

const report = {
	findings: [
		{ line: 3, reason: 'ext' },
		{ line: 6, reason: 'file' },
		{ line: 9, reason: 'ssh' },
		{ line: 12, reason: 'ip' },
		{ line: 15, reason: 'traversal' },
		{ line: 18, reason: 'optionInjection' },
	],
} satisfies DriveGitSubmoduleReport;

afterEach(() => setLocale('en'));

describe('DriveGitSubmodulePanel', () => {
	it('keeps the live region mounted across missing, empty, blocked and withdrawn reports', async () => {
		const { rerender } = render(DriveGitSubmodulePanel, { onReview: vi.fn() });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: { findings: [] } });
		expect(status).toHaveTextContent('No blocked submodule URLs in .gitmodules.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		expect(status).toHaveTextContent('Blocked submodule URLs · 6');
		expect(screen.getByRole('button')).toBeEnabled();
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('shows all six reasons by source line without exposing URL data or diagnostics', () => {
		const urls = [
			'ext::private-marker',
			'file:///private-marker',
			'ssh://private-marker@git.example.org/repo',
			'https://192.0.2.1/private-marker',
			'../private-marker',
			'--upload-pack=private-marker',
		];
		const findings = report.findings.map((finding, i) => ({
			...finding, url: urls[i], name: urls[i], path: urls[i], diagnostic: 'private-detail',
		}));
		const { container } = render(DriveGitSubmodulePanel, { report: { findings } });
		const list = screen.getByRole('list', { name: 'Blocked submodule URLs' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows).toHaveLength(6);
		expect(rows[0]).toHaveTextContent('Line 3 External command (ext::)');
		expect(rows[1]).toHaveTextContent('Line 6 Local file (file://)');
		expect(rows[2]).toHaveTextContent('Line 9 SSH connection (ssh://)');
		expect(rows[3]).toHaveTextContent('Line 12 IP address');
		expect(rows[4]).toHaveTextContent('Line 15 Path traversal');
		expect(rows[5]).toHaveTextContent('Line 18 Git option injection');
		expect(container.innerHTML).not.toMatch(/private-|git\.example|192\.0\.2\.1|upload-pack/);
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('strips bidi and control characters before matching a fixed reason and isolates the result', () => {
		const input = { findings: [{ line: 7, reason: '\u202es\u0000s\u2066h\u2029' }] };
		const { container } = render(DriveGitSubmodulePanel, { report: input as DriveGitSubmoduleReport });
		const reason = screen.getByText('SSH connection (ssh://)');
		expect(reason.matches('bdi[dir="auto"]')).toBe(true);
		expect(container.innerHTML).not.toMatch(/[\p{Cf}\p{Zp}]/u);
		expect(container.innerHTML).not.toContain('\u0000');
	});

	it.each([
		{ issue: 'non-array', findings: { length: 0 } },
		{ issue: 'missing row', findings: [null] },
		{ issue: 'unsafe line', findings: [{ line: Number.MAX_SAFE_INTEGER + 1, reason: 'ip' }] },
		{ issue: 'zero line', findings: [{ line: 0, reason: 'ip' }] },
		{ issue: 'duplicate line', findings: [...report.findings, { line: 3, reason: 'ssh' }] },
		{ issue: 'raw diagnostic', findings: [...report.findings, { line: 20, reason: 'private-marker' }] },
		{ issue: 'inherited key', findings: [{ line: 1, reason: 'constructor' }] },
		{ issue: 'oversized code', findings: [{ line: 1, reason: 'ext' + '\u2066'.repeat(64) }] },
		{ issue: 'oversized report', findings: Array.from({ length: 1025 }, (_, i) => ({ line: i + 1, reason: 'ip' })) },
	])('withdraws all findings and actions for $issue', async ({ findings }) => {
		const { container, rerender } = render(DriveGitSubmodulePanel, { report, onReview: vi.fn() });
		await rerender({ report: { findings } as unknown as DriveGitSubmoduleReport });
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-marker');
	});

	it('calls only the host review action and preserves focus before disabling or removing it', async () => {
		const onReview = vi.fn();
		const { rerender } = render(DriveGitSubmodulePanel, { report, onReview });
		const button = screen.getByRole('button', { name: 'Review .gitmodules' });
		const heading = screen.getByRole('heading', { name: 'Git submodules' });
		await fireEvent.click(button);
		expect(onReview.mock.calls).toEqual([[]]);
		button.focus();
		await rerender({ busy: true });
		expect(heading).toHaveFocus();
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onReview).toHaveBeenCalledTimes(1);
		await rerender({ busy: false });
		button.focus();
		await rerender({ report: null });
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
	});

	it('keeps focus within the correct panel when a host withdraws its callback', async () => {
		const first = render(DriveGitSubmodulePanel, { report, onReview: vi.fn() });
		const second = render(DriveGitSubmodulePanel, { report, onReview: vi.fn() });
		const button = within(second.container).getByRole('button');
		button.focus();
		await first.rerender({ onReview: undefined });
		expect(button).toHaveFocus();
		await second.rerender({ onReview: undefined });
		expect(within(second.container).getByRole('heading')).toHaveFocus();
	});

	it('switches to formal Chinese and German without replacing the focused action', async () => {
		render(DriveGitSubmodulePanel, { report, onReview: vi.fn() });
		const button = screen.getByRole('button');
		button.focus();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'Git 子模块' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('status')).toHaveTextContent('已拦截的子模块网址');
		expect(screen.getByText(/您的凭据/)).toBeVisible();
		expect(screen.getByText('路径遍历')).toBeVisible();
		expect(button).toHaveAccessibleName('查看 .gitmodules');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Git-Submodule' })).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('status')).toHaveTextContent('Blockierte Submodul-URLs');
		expect(screen.getByText(/Prüfen Sie/)).toBeVisible();
		expect(screen.getByText('Einschleusen von Git-Optionen')).toBeVisible();
		expect(button).toHaveAccessibleName('.gitmodules prüfen');
		expect(button).toHaveFocus();
	});

	it('wraps review text and preserves touch targets, blocked dots and keyboard focus', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
		function style(selector: string, condition?: string) {
			const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(/,\s*/).includes(selector))?.style;
		}
		const button = 'header :global(.sj-btn)';
		const forced = '(forced-colors: active)';
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', overflowWrap: 'anywhere', paddingBlock: 'var(--space-1)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('.submodule-blocked::before', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		expect(style(button, forced)?.borderColor).toMatch(/^ButtonBorder$/i);
		expect(style('header :global(.sj-btn:disabled)', forced)?.color).toMatch(/^GrayText$/i);
		for (const selector of ['h2:focus-visible', 'header :global(.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
	});
});

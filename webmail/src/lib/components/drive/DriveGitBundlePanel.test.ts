import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitBundlePanel, { type DriveGitBundleReport } from './DriveGitBundlePanel.svelte';
import source from './DriveGitBundlePanel.svelte?raw';

const report: DriveGitBundleReport = {
	version: 3,
	objectFormat: 'sha256',
	verified: true,
	prerequisiteCount: 2,
	maxPrerequisites: 8,
	refCount: 5,
	maxRefs: 16,
	byteCount: 12345,
	maxBytes: 65536,
	rejectedProtectedRefs: 0,
};

afterEach(() => setLocale('en'));

describe('DriveGitBundlePanel', () => {
	it('shows isolated aggregate values only, even when the host supplies extra fields', () => {
		const input = {
			...report, repository: 'private-repo', path: 'private-path', refs: ['private-ref'],
			diagnostic: '<img src="private-detail">\u0000\u0085\u202e\u2066\u2028\u2029',
		};
		const { container } = render(DriveGitBundlePanel, { report: input });
		const region = screen.getByRole('region', { name: 'Git bundle import' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveTextContent('Preflight passed.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Bundle format', 'Object format', 'Prerequisites', 'Refs', 'Bundle size in bytes', 'Rejected protected refs',
		]);
		expect(Array.from(region.querySelectorAll('dd bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['v3', 'SHA-256', '2', '8', '5', '16', '12,345', '65,536', '0']);
		expect(container.innerHTML).not.toMatch(/private-|<img|[\p{Cf}\u0085\u2028\u2029]/u);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([2, 3] as const)('accepts SHA-1 in v%i, including zero prerequisites and inclusive caps', version => {
		render(DriveGitBundlePanel, { report: {
			...report, version, objectFormat: 'sha1', prerequisiteCount: 0, maxPrerequisites: 0,
			refCount: report.maxRefs, byteCount: report.maxBytes,
		} });
		expect(screen.getByText('v' + version)).toBeVisible();
		expect(screen.getByText('SHA-1')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Preflight passed.');
		expect(screen.queryByText('Limit exceeded')).toBeNull();
	});

	it('shows unsigned zeros for negative zero counts and limits', () => {
		render(DriveGitBundlePanel, { report: {
			...report, prerequisiteCount: -0, maxPrerequisites: -0, rejectedProtectedRefs: -0,
		} });
		expect(screen.getByRole('status')).toHaveTextContent('Preflight passed.');
		expect(screen.getByText('Prerequisites').nextElementSibling).toHaveTextContent(/^0 · Limit 0$/);
		expect(screen.getByText('Rejected protected refs').nextElementSibling).toHaveTextContent(/^0$/);
	});

	it.each(Object.keys(report))('withholds evidence and actions when %s is inherited', field => {
		const input = { ...report };
		Object.setPrototypeOf(input, report);
		Reflect.deleteProperty(input, field);
		const { container } = render(DriveGitBundlePanel, { report: input, onRefresh: vi.fn() });
		expect(screen.getByRole('status')).toHaveTextContent('Bundle verification is unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it.each([
		{ label: 'Prerequisites', change: { prerequisiteCount: 9 } },
		{ label: 'Refs', change: { refCount: 17 } },
		{ label: 'Bundle size in bytes', change: { byteCount: 65537 } },
	])('identifies the exceeded $label limit even with a positive verdict', ({ label, change }) => {
		render(DriveGitBundlePanel, { report: { ...report, ...change } });
		expect(screen.getByRole('status')).toHaveTextContent('Import blocked.');
		expect(screen.getByText(label).nextElementSibling).toHaveTextContent('Limit exceeded');
		expect(screen.getAllByText('Limit exceeded')).toHaveLength(1);
	});

	it('requires explicit verification and zero protected ref rejections', async () => {
		const { rerender } = render(DriveGitBundlePanel, { report: { ...report, verified: false } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Import blocked.');
		await rerender({ report: { ...report, rejectedProtectedRefs: 3 } });
		expect(status).toHaveTextContent('Import blocked.');
		expect(screen.getByText('Rejected protected refs').nextElementSibling).toHaveTextContent('3');
		expect(screen.queryByText('Limit exceeded')).toBeNull();
	});

	it.each([
		{ version: 1 }, { version: 2 }, { version: 'v3' }, { verified: 'true' }, { verified: undefined },
		{ objectFormat: 'private-format' }, { objectFormat: 'sha\u202e25\u20696' },
		{ objectFormat: 'sha\u0000\u0085256' }, { objectFormat: 'sha\u20282\u202956' },
		{ objectFormat: null }, { objectFormat: 'x'.repeat(5000) },
		{ prerequisiteCount: -1 }, { maxPrerequisites: Number.NaN }, { refCount: 0 }, { maxRefs: 1.5 },
		{ byteCount: 0 }, { byteCount: 2 ** 53 }, { maxBytes: Infinity }, { maxBytes: '65536' },
		{ rejectedProtectedRefs: -1 }, { rejectedProtectedRefs: 6 }, { rejectedProtectedRefs: undefined },
	])('withdraws all evidence and actions on malformed input %#', async change => {
		const { container, rerender } = render(DriveGitBundlePanel, { report, onRefresh: vi.fn() });
		await rerender({ report: { ...report, ...change } as unknown as DriveGitBundleReport });
		expect(screen.getByRole('status')).toHaveTextContent('Bundle verification is unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private-|SHA-|passed|12,345|[\p{Cf}\u0085\u2028\u2029]/u);
	});

	it('keeps the status mounted and moves focus before report or callback withdrawal', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(DriveGitBundlePanel, { report: null, onRefresh });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('unavailable');
		expect(container.querySelector('dl, button')).toBeNull();
		await rerender({ report });
		expect(status).toHaveTextContent('Preflight passed.');
		screen.getByRole('button').focus();
		await rerender({ onRefresh: undefined });
		expect(screen.getByRole('heading')).toHaveFocus();
		await rerender({ onRefresh });
		screen.getByRole('button').focus();
		await rerender({ report: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('unavailable');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('isolates status and focus between panels', async () => {
		const first = render(DriveGitBundlePanel, { report, onRefresh: vi.fn() });
		const second = render(DriveGitBundlePanel, { report, onRefresh: vi.fn() });
		const button = within(second.container).getByRole('button');
		const status = within(second.container).getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(status.id).not.toBe(within(first.container).getByRole('status').id);
		button.focus();
		await first.rerender({ report: null });
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('Preflight passed.');
	});

	it('retains focus while pending, prevents duplicate calls and fences replaced callbacks', async () => {
		const old = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => old.promise);
		const { rerender } = render(DriveGitBundlePanel, { report, onRefresh });
		const button = screen.getByRole('button', { name: 'Check again' });
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(status).toHaveTextContent('Checking the bundle');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		await rerender({ onRefresh: () => current.promise });
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		old.reject(new Error('private-failure'));
		await tick();
		expect(status).toHaveTextContent('Checking the bundle');
		await rerender({ report: { ...report, verified: false } });
		current.reject(new Error('private-failure'));
		await tick();
		expect(status).toHaveTextContent('Import blocked.');
		expect(button).toHaveAttribute('aria-disabled', 'false');
	});

	it('localizes counts and retry feedback in place without exposing errors or inferring success', async () => {
		const onRefresh = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private-detail')).mockResolvedValueOnce(undefined);
		const { container } = render(DriveGitBundlePanel, { report: { ...report, verified: false }, onRefresh });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Please try again.');
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '导入 Git 包' })).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('请您重试');
		expect(button).toHaveAccessibleName('重新检查');
		expect(button).toHaveFocus();
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Git-Bundle-Import' })).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(screen.getByText('12.345')).toBeVisible();
		expect(button).toHaveAccessibleName('Erneut prüfen');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Import blockiert.');
	});

	it('overrides the shared button sizing, disabled hover and system focus rules', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const button = rules.find((rule): rule is CSSStyleRule => rule instanceof CSSStyleRule
			&& rule.selectorText === '.git-bundle :global(button.sj-btn)');
		expect(button?.style.height).toBe('auto');
		expect(button?.style.whiteSpace).toBe('normal');
		expect(button?.style.overflowWrap).toBe('anywhere');
		expect(button?.style.getPropertyValue('padding-block')).toBe('var(--space-1)');
		const disabledHover = /button\.sj-btn\[aria-disabled=['"]true['"]\]:hover/;
		const disabled = rules.find(rule => rule instanceof CSSStyleRule && disabledHover.test(rule.selectorText));
		expect(disabled?.cssText).toContain('background: var(--surface-card)');
		expect(disabled?.cssText).toContain('cursor: not-allowed');
		function media(query: string) {
			return rules.find((rule): rule is CSSMediaRule => rule instanceof CSSMediaRule && rule.conditionText === query);
		}
		const touch = media('(pointer: coarse), (max-width: 767px)')?.cssText;
		expect(touch).toContain('min-width: var(--touch-target-min)');
		expect(touch).toContain('min-height: var(--touch-target-min)');
		expect(media('(forced-colors: none)')?.cssText).toMatch(/h2:focus[^}]*:focus-visible[^}]*var\(--focus-ring\)/);
		const forced = media('(forced-colors: active)');
		expect(forced?.cssText).toMatch(/border-color: ButtonBorder;[^}]*box-shadow: none/i);
		expect(forced?.cssText).toMatch(/p::before[^}]*border: 1px solid CanvasText/i);
		expect(forced?.cssText).toMatch(/h2:focus[^}]*:focus-visible[^}]*outline: 2px solid Highlight;[^}]*box-shadow: none/i);
		const forcedRules = Array.from(forced?.cssRules ?? []);
		const selector = '.git-bundle :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		const enabledHover = forcedRules.find((rule): rule is CSSStyleRule => rule instanceof CSSStyleRule
			&& rule.selectorText.replaceAll("'", '"') === selector);
		expect(enabledHover?.style.borderColor).toMatch(/^Highlight$/i);
		const gray = forcedRules.filter(rule => /GrayText/i.test(rule.cssText));
		expect(gray).toHaveLength(1);
		expect(gray[0].cssText).toMatch(disabledHover);
		expect(gray[0].cssText).toMatch(/color: GrayText;[^}]*border-color: GrayText/i);
	});
});

import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DriveGitRefDeletePanel, { type DriveGitRefDeleteReport } from './DriveGitRefDeletePanel.svelte';
import source from './DriveGitRefDeletePanel.svelte?raw';

const report: DriveGitRefDeleteReport = {
	protectedRefBlocks: 1234,
	immutableReleaseTagLocks: 7,
	maintainerApprovals: 3,
	staleCasRefusals: 2,
};

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DriveGitRefDeletePanel', () => {
	it('keeps one live status outside the counts as access changes', async () => {
		const { rerender } = render(DriveGitRefDeletePanel, { report: null, onRefresh: vi.fn() });
		const panel = screen.getByRole('region', { name: 'Git ref deletion' });
		expect(panel).toHaveAttribute('lang', 'en');
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('The ref deletion report is unavailable.');
		expect(panel.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();

		await rerender({ report });
		expect(status.textContent?.trim()).toBe(
			'Protected refs and locked release tags cannot be deleted. Only maintainers can approve other deletions.',
		);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Blocked attempts to delete protected refs', 'Locked release tags',
			'Maintainer approvals', 'Refusals because the ref changed (CAS)',
		]);
		expect(Array.from(panel.querySelectorAll('dd > bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['1,234', '7', '3', '2']);
		const button = screen.getByRole('button', { name: 'Refresh report' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');

		await rerender({ report: null });
		expect(within(panel).getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('unavailable');
		expect(panel.querySelector('dl')).toBeNull();
		expect(button).not.toBeInTheDocument();
	});

	it('shows zero counts without granting access or exposing extra fields in the DOM', () => {
		const snapshot = {
			protectedRefBlocks: -0, immutableReleaseTagLocks: -0, maintainerApprovals: 0, staleCasRefusals: -0,
			refName: 'refs/heads/private-branch', tag: 'refs/tags/private-tag',
			oldOid: '0123456789abcdef'.repeat(4), newOid: 'fedcba9876'.repeat(4),
			diagnostic: '<img>private-detail\u202e\u034f\u2028\u2029',
		};
		const { container } = render(DriveGitRefDeletePanel, { report: snapshot });
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expect(screen.getByRole('status')).toHaveTextContent('cannot be deleted');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/refs\/|private-|<img|01234567|fedcba98/);
	});

	it('strips control, bidi, separator and combining grapheme joiner characters from formatted counts', () => {
		// Intl exposes format as an accessor returning a bound function.
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u2066\u202e\u034f' + n + '\u2028\u2029\u034f\u2069');
		render(DriveGitRefDeletePanel, { report });
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1234', '7', '3', '2']);
	});

	it.each([
		{ issue: 'array with named counts', value: Object.assign([], report) },
		{ issue: 'inherited counts', value: Object.create(report) as unknown },
		{ issue: 'missing count', value: { protectedRefBlocks: 0, immutableReleaseTagLocks: 0, maintainerApprovals: 0 } },
		{ issue: 'negative count', value: { ...report, protectedRefBlocks: -1 } },
		{ issue: 'unsafe count', value: { ...report, immutableReleaseTagLocks: Number.MAX_SAFE_INTEGER + 1 } },
		{ issue: 'fraction', value: { ...report, maintainerApprovals: 0.5 } },
		{ issue: 'numeric string', value: { ...report, staleCasRefusals: '0' } },
		{ issue: 'non-finite count', value: { ...report, immutableReleaseTagLocks: Infinity } },
		{ issue: 'NaN', value: { ...report, staleCasRefusals: NaN } },
		{ issue: 'boolean', value: { ...report, maintainerApprovals: true } },
	])('withdraws the entire report and refresh action for $issue', async ({ value }) => {
		const { rerender } = render(DriveGitRefDeletePanel, { report, onRefresh: vi.fn() });
		await rerender({ report: value as DriveGitRefDeleteReport });
		expect(screen.getByRole('status')).toHaveTextContent(/^The ref deletion report is unavailable\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('retains focus, suppresses duplicate refreshes and permits retry without exposing errors', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce(undefined);
		const { container } = render(DriveGitRefDeletePanel, { report, onRefresh });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-busy', 'false');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('other deletions. Refreshing report…');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		pending.reject(new Error('refs/heads/private-diagnostic'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(container.innerHTML).not.toContain('private-diagnostic');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		await waitFor(() => expect(status).not.toHaveTextContent(/try again|Refreshing/));
		expect(onRefresh.mock.calls).toEqual([[], []]);
		expect(button).not.toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
	});

	it('fences late success and failure when the callback or report changes', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const { rerender } = render(DriveGitRefDeletePanel, { report, onRefresh: () => first.promise });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		await rerender({ onRefresh: () => second.promise });
		await fireEvent.click(button);
		first.resolve();
		await first.promise;
		await tick();
		expect(status).toHaveTextContent('Refreshing report');
		expect(button).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: { ...report, staleCasRefusals: 42 } });
		second.reject(new Error('stale'));
		await expect(second.promise).rejects.toThrow('stale');
		await tick();
		expect(status).not.toHaveTextContent(/try again|Refreshing/);
		expect(screen.getByText('42')).toBeVisible();
		expect(button).toHaveAttribute('aria-busy', 'false');
	});

	it('moves focus before disconnecting the focused button and leaves other panels alone', async () => {
		const pending = Promise.withResolvers<void>();
		const first = render(DriveGitRefDeletePanel, { report, onRefresh: vi.fn() });
		const second = render(DriveGitRefDeletePanel, { report, onRefresh: () => pending.promise });
		const panel = within(second.container);
		const heading = panel.getByRole('heading');
		const button = panel.getByRole('button');
		const status = panel.getByRole('status');
		expect(status.id).not.toBe(within(first.container).getByRole('status').id);
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await first.rerender({ report: null });
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(connectedAtBlur).toEqual([]);
		await second.rerender({ report: null });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(heading).toHaveFocus();
		await second.rerender({ report });
		pending.reject(new Error('withdrawn'));
		await expect(pending.promise).rejects.toThrow('withdrawn');
		await tick();
		expect(status).not.toHaveTextContent(/try again|Refreshing/);
		const replacement = panel.getByRole('button');
		replacement.addEventListener('blur', () => connectedAtBlur.push(replacement.isConnected));
		replacement.focus();
		await second.rerender({ onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true, true]);
		expect(heading).toHaveFocus();
		expect(panel.queryByRole('button')).toBeNull();
	});

	it('switches language in place, including formal retry instructions after a synchronous error', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		render(DriveGitRefDeletePanel, { report, onRefresh });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		const status = screen.getByRole('status');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '删除 Git 引用' })).toHaveAttribute('lang', 'zh');
		expect(status.textContent).toContain('无法删除。只有维护者可以批准其他删除请求。无法刷新报告，请您重试。');
		expect(screen.getByText('已锁定的发布标签数')).toBeVisible();
		expect(screen.getByText(/因引用已更改/)).toBeVisible();
		expect(button).toHaveAccessibleName('刷新报告');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Löschen von Git-Referenzen' })).toHaveAttribute('lang', 'de');
		expect(status.textContent).toContain('gelöscht werden. Nur Maintainer');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(screen.getByText('Gesperrte Release-Tags')).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(button).toHaveFocus();
	});
});

describe('DriveGitRefDeletePanel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const button = '.ref-delete :global(button.sj-btn)';
	const hover = ".ref-delete :global(button.sj-btn:not([aria-disabled='true']):hover)";
	const disabled = ".ref-delete :global(button.sj-btn[aria-disabled='true'])";

	function media(query: string) {
		const rule = Array.from(sheet.cssRules).find((item): item is CSSMediaRule =>
			item instanceof CSSMediaRule && item.conditionText === query);
		if (!rule) throw new Error('Missing media query ' + query);
		return rule.cssRules;
	}

	function style(rules: CSSRuleList, selector: string) {
		const normalize = (value: string) => value.replaceAll('"', "'");
		const rule = Array.from(rules).find((item): item is CSSStyleRule =>
			item instanceof CSSStyleRule && normalize(item.selectorText).split(/,\s*/).includes(normalize(selector)));
		if (!rule) throw new Error('Missing selector ' + selector);
		return rule.style;
	}

	it('wraps labels in narrow layouts and preserves both touch target dimensions', () => {
		const panel = style(sheet.cssRules, '.ref-delete');
		expect(panel.minWidth).toMatch(/^0(px)?$/);
		expect(panel.gridTemplateColumns).toBe('minmax(0, 1fr)');
		const control = style(sheet.cssRules, button);
		expect(control.height).toBe('auto');
		expect(control.whiteSpace).toBe('normal');
		expect(control.paddingBlock).toBe('var(--space-1)');
		expect(control.overflowWrap).toBe('anywhere');
		expect(control.borderColor).toBe('var(--text-caption)');
		expect(style(sheet.cssRules, hover).borderColor).toBe('var(--text-primary)');
		const touch = style(media('(pointer: coarse), (max-width: 767px)'), button);
		expect(touch.minWidth).toBe('var(--touch-target-min)');
		expect(touch.minHeight).toBe('var(--touch-target-min)');
	});

	it.each(['', ':hover', ':active'])('keeps busy%s distinct in both color modes', state => {
		expect(style(sheet.cssRules, disabled).cursor).toBe('wait');
		const selector = disabled.slice(0, -1) + state + ')';
		const regular = style(media('(forced-colors: none)'), selector);
		expect(regular.opacity).toBe('');
		expect(regular.background).toBe('var(--surface-disabled)');
		expect(regular.borderColor).toBe('var(--border-active)');
		expect(regular.color).toBe('var(--text-secondary)');
		const forced = style(media('(forced-colors: active)'), selector);
		expect(forced.opacity).toBe('1');
		expect(forced.background).toMatch(/^ButtonFace$/i);
		expect(forced.color).toMatch(/^GrayText$/i);
		expect(forced.borderColor).toMatch(/^GrayText$/i);
	});

	it('preserves focus indicators, system borders, hover and the status dot', () => {
		const regular = media('(forced-colors: none)');
		const forced = media('(forced-colors: active)');
		for (const selector of ['h2:focus', '.ref-delete :global(button.sj-btn:focus-visible)']) {
			expect(style(regular, selector).outline).toBe('none');
			expect(style(regular, selector).boxShadow).toBe('var(--focus-ring)');
			expect(style(forced, selector).outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(forced, selector).boxShadow).toBe('none');
		}
		expect(style(forced, button).borderColor).toMatch(/^ButtonBorder$/i);
		expect(style(forced, hover).borderColor).toMatch(/^Highlight$/i);
		expect(style(forced, 'dt').color).toMatch(/^CanvasText$/i);
		expect(style(sheet.cssRules, '.ref-delete-dot').verticalAlign).toBe('middle');
		expect(style(forced, '.ref-delete-dot').border).toMatch(/^1px solid CanvasText$/i);
	});
});

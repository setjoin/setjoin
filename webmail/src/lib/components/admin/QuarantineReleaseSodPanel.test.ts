import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type QuarantineReleaseSodSummary } from './QuarantineReleaseSodPanel.svelte';
import source from './QuarantineReleaseSodPanel.svelte?raw';

const summary: QuarantineReleaseSodSummary = {
	pendingDualApprovals: 1234, deniedDualApprovals: 31, confirmedMalwareBlocks: 7,
	selfApprovalRejections: 4, expiredReleaseTickets: 2
};
const empty: QuarantineReleaseSodSummary = {
	pendingDualApprovals: -0, deniedDualApprovals: 0, confirmedMalwareBlocks: 0,
	selfApprovalRejections: 0, expiredReleaseTickets: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Quarantine release', () => {
	it('shows only the five aggregates and prioritizes the malware block over pending approvals', () => {
		const metadata = vi.fn(() => 'private-subject');
		const extra = Object.defineProperty({
			...summary, messageId: 'private-id', sender: 'private@example.invalid', sha256: 'a'.repeat(64)
		}, 'subject', { enumerable: true, get: metadata });
		const { container } = render(Panel, { props: { summary: extra } });
		const region = screen.getByRole('region', { name: 'Quarantine release' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('confirmed malware cannot be released, even with dual approval.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Awaiting dual approval', 'Denied during dual approval', 'Releases blocked for confirmed malware',
			'Self-approval attempts rejected', 'Expired release tickets'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '31', '7', '4', '2']);
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private|@|a{64}/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps one live status across unavailable, zero and distinct approval outcomes', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ summary: empty });
		expect(status).toHaveTextContent('No release requests');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0', '0']);
		await rerender({ summary: { ...empty, pendingDualApprovals: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status).toHaveTextContent('Two different reviewers');
		await rerender({ summary: { ...empty, deniedDualApprovals: 1 } });
		expect(status).toHaveTextContent('Denied requests cannot');
		await rerender({ summary: { ...empty, expiredReleaseTickets: 1 } });
		expect(status).toHaveTextContent('Expired tickets cannot');
		await rerender({ summary: { ...summary, confirmedMalwareBlocks: 0 } });
		expect(status).toHaveTextContent('cannot approve their own release requests');
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it('removes controls, directional marks, separators and grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u2066' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1234', '31', '7', '4', '2']);
	});

	it('withdraws all counts and refresh on missing, inherited, unreadable or invalid data', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			{}, 'private', Object.assign([], summary), { ...summary, confirmedMalwareBlocks: '0' },
			{ ...summary, pendingDualApprovals: Number.MAX_SAFE_INTEGER + 1 },
			{ ...summary, deniedDualApprovals: NaN }, { ...summary, selfApprovalRejections: Infinity },
			{ ...summary, expiredReleaseTickets: 1.5 }, { ...summary, confirmedMalwareBlocks: false },
			{ ...summary, get confirmedMalwareBlocks() { throw new Error('private'); } }
		];
		for (const field of Object.keys(summary)) {
			const inherited = { ...summary };
			Reflect.deleteProperty(inherited, field);
			Object.setPrototypeOf(inherited, summary);
			invalid.push(inherited, { ...summary, [field]: -1 });
		}
		for (const value of invalid) {
			await rerender({ summary: value as QuarantineReleaseSodSummary });
			expect(status).toHaveTextContent('unavailable');
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
			await rerender({ summary });
			expect(screen.getByRole('button')).toBeVisible();
			expect(screen.getByText('1,234')).toBeVisible();
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('retains focus and the hard block during duplicate clicks, redacted failure and retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAccessibleDescription(/even with dual approval\. Refreshing counts/);
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		request.reject(new Error('private@example.invalid'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(status).toHaveTextContent('even with dual approval. Could not refresh the counts. Please try again.');
		expect(container.innerHTML).not.toMatch(/private|@/);
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('even with dual approval. Refresh requested.');
		expect(button).toHaveFocus();
	});

	it.each(['summary', 'callback', 'withdrawal'])('ignores a stale refresh after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ summary: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ summary: change === 'withdrawal' ? summary : { ...summary } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('obsolete'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['summary', 'callback'])('blurs before disconnect on %s loss only in the focused panel', async change => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const own = within(first.container);
		const other = within(render(Panel, { props }).container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'summary' ? { summary: null } : { onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});

	it('localizes counts and formal retry guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private'); };
		render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status.textContent).toContain('gesperrt. Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Offene Anträge im Vier-Augen-Verfahren').nextElementSibling).toHaveTextContent('1.234');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status.textContent).toContain('也不能放行。无法刷新统计。请您重试。');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('待双人审批的申请数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveFocus();
	});
});

describe('Quarantine release styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.release-sod :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels and preserves spinner alignment and touch targets', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('preserves visible focus and system boundaries', () => {
		for (const selector of ['h2:focus', '.release-sod :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.release-sod', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the wait cursor and full-contrast disabled borders through hover and press', () => {
		expect(style('.release-sod :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.release-sod :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: ''
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});

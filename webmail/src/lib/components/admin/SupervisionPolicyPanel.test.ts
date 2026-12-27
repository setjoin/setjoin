import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SupervisionPolicySummary } from './SupervisionPolicyPanel.svelte';
import source from './SupervisionPolicyPanel.svelte?raw';

const summary: SupervisionPolicySummary = {
	activePolicies: 1234, selfSupervisionDenials: 3, sodClassRejections: 2, queuedReviews: 8, queueCap: 10
};
const empty: SupervisionPolicySummary = {
	activePolicies: -0, selfSupervisionDenials: 0, sodClassRejections: 0, queuedReviews: -0, queueCap: 1
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Supervision policies', () => {
	it('renders only approved aggregates and never reads identity, message or policy details', () => {
		const sensitive = vi.fn(() => 'private@example.invalid');
		const read = vi.fn(() => summary.queuedReviews);
		const input = {
			...summary,
			get queuedReviews() { return read(); },
			get reviewerEmail() { return sensitive(); },
			get monitoredEmail() { return sensitive(); },
			get subject() { return sensitive(); },
			get messageId() { return sensitive(); },
			get policyNotes() { return sensitive(); }
		};
		const { container } = render(Panel, { props: { summary: input } });
		const region = screen.getByRole('region', { name: 'Supervision policies' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Active supervision policies', 'Self-supervision denials',
			'Separation of duties (SoD) class rejections', 'Queued reviews', 'Policy queue limit'
		]);
		expect(within(region).getAllByRole('definition').map(node => node.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '3', '2', '8', '10']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('below its limit. Reviewers cannot review their own messages.');
		expect(status).toHaveTextContent('role class must match the required class.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(read).toHaveBeenCalledTimes(1);
		expect(sensitive).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private|@/);
	});

	it('keeps one status across missing data and all queue bands, including a lowered cap', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ summary: empty });
		expect(status.textContent).toBe('No reviews are queued.');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0', '1']);
		await rerender({ summary: { ...empty, activePolicies: 1, queuedReviews: 1023, queueCap: 1024 } });
		expect(status.textContent).toBe('The review queue is below its limit.');
		await rerender({ summary: { ...summary, queuedReviews: 1024, queueCap: 1024, sodClassRejections: 0 } });
		expect(status.textContent).toBe('The review queue has reached its limit. Reviewers cannot review their own messages.');
		await rerender({ summary: { ...summary, queuedReviews: 1024, selfSupervisionDenials: 0 } });
		expect(status.textContent).toBe('The review queue exceeds its current limit. The reviewer’s role class must match the required class.');
		expect(screen.getByText('Queued reviews').nextElementSibling).toHaveTextContent('1,024');
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it('strips controls, bidi marks, separators and combining grapheme joiners after formatting', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u2066' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1234', '3', '2', '8', '10']);
	});

	it('withdraws all figures and refresh on malformed, inherited or out-of-range inputs', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			{}, 'private', Object.assign([], summary), { ...summary, activePolicies: '1' },
			{ ...summary, selfSupervisionDenials: Number.MAX_SAFE_INTEGER + 1 },
			{ ...summary, sodClassRejections: NaN }, { ...summary, queuedReviews: Infinity },
			{ ...summary, queuedReviews: 1025 }, { ...summary, queueCap: 1025 },
			{ ...summary, queueCap: 0 }, { ...summary, queueCap: 1.5 }, { ...summary, queuedReviews: true }
		];
		for (const field of Object.keys(summary)) {
			const inherited = { ...summary };
			Reflect.deleteProperty(inherited, field);
			Object.setPrototypeOf(inherited, summary);
			invalid.push(inherited, { ...summary, [field]: -1 });
		}
		for (const input of invalid) {
			await rerender({ summary: input as SupervisionPolicySummary });
			expect(status).toHaveTextContent('unavailable');
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
			await rerender({ summary });
			expect(screen.getByRole('button')).toBeVisible();
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('contains throwing getters without revealing the exception or partial counts', () => {
		const input = { ...summary, get queueCap(): number { throw new Error('private'); } };
		const { container } = render(Panel, { props: { summary: input, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it('prevents prototype fallback when an earlier getter deletes a later own field', () => {
		const fallback = vi.fn(() => 10);
		const input = {
			...summary,
			get activePolicies() {
				Reflect.deleteProperty(this, 'queueCap');
				return 1;
			}
		};
		Object.setPrototypeOf(input, { get queueCap() { return fallback(); } });
		const { container } = render(Panel, { props: { summary: input, onRefresh: vi.fn() } });
		expect(Object.hasOwn(input, 'queueCap')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('calls refresh once without arguments or receiver and keeps focus through failure and retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAccessibleDescription(/required class\. Refreshing counts/);
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		pending.reject(new Error('private@example.invalid'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(status).toHaveTextContent('required class. Could not refresh the counts. Please try again.');
		expect(container.innerHTML).not.toMatch(/private|@/);
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('required class. Refresh requested.');
		expect(button).toHaveFocus();
	});

	it.each(['summary', 'callback', 'withdrawal'])('retires a stale refresh after %s changes', async change => {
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

	it('switches locale in place and joins formal retry guidance after a synchronous failure', async () => {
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
		expect(status.textContent).toContain('entsprechen. Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Aktive Aufsichtsrichtlinien').nextElementSibling).toHaveTextContent('1.234');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status.textContent).toContain('一致。无法刷新统计。请您重试。');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('生效中的监督策略数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveFocus();
	});
});

describe('Supervision policy styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.supervision-policy :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves touch targets', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('preserves visible focus and system boundaries', () => {
		for (const selector of ['h2:focus', '.supervision-policy :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.supervision-policy', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the wait cursor and opaque disabled border through hover and press', () => {
		expect(style('.supervision-policy :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.supervision-policy :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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

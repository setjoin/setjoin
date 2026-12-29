import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type AutoForwardLoopReport } from './AutoForwardLoopPanel.svelte';
import source from './AutoForwardLoopPanel.svelte?raw';

const report: AutoForwardLoopReport = {
	tier: 'allowlist', maxHops: 5, externalRefusals: 1234,
	hopLimitRefusals: 7, cycleRefusals: 3, adminOverrides: 2
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Automatic forwarding', () => {
	it('shows only policy and aggregate counts, with a separate precedence alert', () => {
		const extra = {
			...report, destination: 'private@example.invalid', priorForwarders: ['private trace'],
			get ruleText(): never { throw new Error('Private field accessed'); }
		};
		const { container } = render(Panel, { props: { report: extra } });
		const region = screen.getByRole('region', { name: 'Automatic forwarding' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('External forwarding is limited to approved domains.');
		expect(status.querySelector('dl')).toBeNull();
		expect(within(region).getByText('Loops blocked')).toHaveClass('badge');
		const alert = within(region).getByRole('alert');
		expect(status).not.toContainElement(alert);
		expect(alert).toHaveTextContent('Admin policy took precedence over user forwarding rules.');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Maximum hops', 'External forwards blocked by policy', 'Forwards blocked at the hop limit',
			'Forwards blocked by cycle detection', 'Admin overrides'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['5', '1,234', '7', '3', '2']);
		expect(container.innerHTML).not.toMatch(/@|private|example\.invalid/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('requires a fresh confirmation after an uncertain save and hides failure details', async () => {
		const check = { hops: 1, external: false, loopDetected: false };
		const onSave = vi.fn<() => Promise<boolean>>()
			.mockRejectedValueOnce(new Error('private failure')).mockResolvedValueOnce(false);
		const { container } = render(Panel, { props: { report, check, onSave } });
		const consent = screen.getByRole('checkbox', { name: /within my organization/ });
		const save = screen.getByRole('button', { name: 'Save' });
		for (const attempts of [1, 2]) {
			await fireEvent.click(consent);
			await fireEvent.click(save);
			await tick();
			expect(screen.getByText(/Save could not be confirmed/)).toBeVisible();
			expect(container).not.toHaveTextContent('private failure');
			expect(consent).not.toBeChecked();
			expect(save).toHaveAttribute('aria-disabled', 'true');
			await fireEvent.click(save);
			expect(onSave).toHaveBeenCalledTimes(attempts);
		}
	});

	it('rechecks in-place forwarding changes before using consent', async () => {
		const check = { hops: 1, external: false, loopDetected: false };
		const onSave = vi.fn<() => Promise<boolean>>();
		render(Panel, { props: { report, check, onSave } });
		await fireEvent.click(screen.getByRole('checkbox'));
		check.hops = 2;
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(onSave).not.toHaveBeenCalled();
		expect(screen.getByText('2 / 5')).toBeVisible();
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		check.loopDetected = true;
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(onSave).not.toHaveBeenCalled();
		expect(screen.getByText('Loop detected')).toBeVisible();
		expect(screen.queryByRole('checkbox')).toBeNull();
	});

	it('revokes confirmation on policy or callback replacement and returns focus on withdrawal', async () => {
		const check = { hops: 2, external: false, loopDetected: false };
		const onSave = vi.fn<() => Promise<boolean>>();
		const { rerender } = render(Panel, { props: { report, check, onSave } });
		const consent = screen.getByRole('checkbox');
		await fireEvent.click(consent);
		await rerender({ report: { ...report } });
		expect(consent).not.toBeChecked();
		await fireEvent.click(consent);
		await rerender({ onSave: vi.fn<() => Promise<boolean>>() });
		expect(consent).not.toBeChecked();
		consent.focus();
		await rerender({ report: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes each policy tier and confirmed zero counts from a missing report', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		const zero = { maxHops: 1, externalRefusals: -0, hopLimitRefusals: 0, cycleRefusals: -0, adminOverrides: 0 };
		for (const [tier, text] of [
			['off', 'disabled for all domains'], ['internal', 'External forwarding is blocked'],
			['allowlist', 'limited to approved domains'], ['on', 'allows forwarding to all external domains']
		] as const) {
			await rerender({ report: { tier, ...zero } });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(text);
			expect(screen.queryByRole('alert')).toBeNull();
			expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1', '0', '0', '0', '0']);
		}
		await rerender({ report: { ...report, maxHops: 10 } });
		expect(screen.getByText('10')).toBeVisible();
		expect(screen.getByRole('alert')).toBeVisible();
		await rerender({ report: null });
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it.each([
		Object.create(report) as unknown, Object.assign([], report), {}, { ...report, tier: 'constructor' },
		{ ...report, tier: 'on\u202e' }, { ...report, tier: ['on'] }, { ...report, maxHops: 0 },
		{ ...report, maxHops: 11 }, { ...report, maxHops: 1.5 }, { ...report, externalRefusals: -1 },
		{ ...report, hopLimitRefusals: NaN }, { ...report, cycleRefusals: Infinity },
		{ ...report, adminOverrides: Number.MAX_SAFE_INTEGER + 1 }, { ...report, adminOverrides: false },
		{ ...report, cycleRefusals: '1' }, { ...report, hopLimitRefusals: null }
	])('withholds the whole snapshot and refresh action for malformed input (case %#)', invalid => {
		render(Panel, { props: { report: invalid as AutoForwardLoopReport, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('strips controls, bidi marks and line separators from formatted numbers', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u0000\u0085\u061c\u202e1\u2028,\u2029234\u2069\ufeff'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(5).fill('1,234'));
	});

	it('keeps focus and policy while pending, suppresses duplicates, redacts errors and retries', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh status' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(status).toHaveTextContent('approved domains. Refreshing status…');
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		pending.reject(new Error('private@example.invalid'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(container.innerHTML).not.toMatch(/@|private/);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(status).toHaveTextContent(/^External forwarding is limited to approved domains\.$/));
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('moves focus before disconnecting the button on %s withdrawal', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const heading = within(first.container).getByRole('heading', { level: 2 });
		const status = within(first.container).getByRole('status');
		const button = within(first.container).getByRole('button');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		let connectedAtBlur = false;
		button.addEventListener('blur', () => { connectedAtBlur = button.isConnected; }, { once: true });
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connectedAtBlur).toBe(true);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		expect(within(first.container).getByRole('status')).toBe(status);
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
	});

	it.each(['report', 'callback', 'withdrawal'])('fences stale results after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ report: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ report: { ...report } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') {
			old.resolve();
			await old.promise;
		} else {
			old.reject(new Error('stale failure'));
			await expect(old.promise).rejects.toThrow('stale failure');
		}
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status…');
		expect(button).toHaveAttribute('aria-busy', 'true');
		next.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
	});

	it('updates formal guidance, sentence spacing and numbers in place on locale changes', async () => {
		const onRefresh = () => { throw new Error('private detail'); };
		render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(screen.getByText('1.234')).toBeVisible();
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(screen.getByRole('alert')).toHaveTextContent('Benutzer. Prüfen Sie');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(status).toHaveTextContent('邮件。无法刷新转发状态。请您重试。');
		expect(screen.getByRole('alert')).toHaveTextContent('生效。请您');
		expect(button).toHaveFocus();
	});

	it('keeps wrapping, touch targets, keyboard focus and contrast in the panel styles', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
		function style(selector: string, query?: string) {
			const rules = query ? media.find(rule => rule.conditionText === query)?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		const normal = '(forced-colors: none)';
		const forced = '(forced-colors: active)';
		const button = '.auto-forward :global(button.sj-btn)';
		const hover = '.auto-forward :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		const dot = '[role="status"]::before';
		expect(style('.auto-forward')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.auto-forward')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', paddingBlock: 'var(--space-1)', whiteSpace: 'normal',
			overflowWrap: 'anywhere'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		for (const selector of ['h2:focus', '.auto-forward :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^2px solid Highlight$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.auto-forward', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('dt', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style(dot)?.verticalAlign).toBe('middle');
		expect(style(dot, forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const state of ['', ':hover', ':active']) {
			const disabled = '.auto-forward :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			if (state) expect(style(disabled)).toBeUndefined();
			else expect(style(disabled)).toMatchObject({ cursor: 'wait', opacity: '' });
			expect(style(disabled, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(disabled, forced)?.opacity).toBe('');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});

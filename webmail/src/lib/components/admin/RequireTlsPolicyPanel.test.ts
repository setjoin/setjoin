import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type RequireTlsPolicy } from './RequireTlsPolicyPanel.svelte';
import panelSource from './RequireTlsPolicyPanel.svelte?raw';

const policy: RequireTlsPolicy = {
	enforced: true, mtaStsBacked: true, daneBacked: false, refusedConflicts: 1234
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('REQUIRETLS policy status', () => {
	it('reports enforcement independently of both backing mechanisms and distinguishes zero from missing data', async () => {
		const { rerender } = render(Panel, { props: { policy } });
		const panel = screen.getByRole('region', { name: 'REQUIRETLS policy (RFC 8689)' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(within(panel).getAllByRole('term').map(term => term.textContent)).toEqual([
			'REQUIRETLS', 'MTA-STS backing', 'DANE backing', 'Refused conflicts with TLS-Required: No'
		]);
		const values = () => within(panel).getAllByRole('definition').map(value => value.textContent);
		expect(values()).toEqual(['Enforced', 'Active', 'Inactive', '1,234']);
		await rerender({ policy: { enforced: false, mtaStsBacked: false, daneBacked: true, refusedConflicts: 0 } });
		expect(values()).toEqual(['Not enforced', 'Inactive', 'Active', '0']);
		await rerender({ policy: { ...policy, mtaStsBacked: false } });
		expect(values()).toEqual(['Enforced', 'Inactive', 'Inactive', '1,234']);
	});

	it.each(Object.keys(policy))('rejects inherited %s even when its value is valid', field => {
		const inherited = { ...policy };
		Object.setPrototypeOf(inherited, policy);
		Reflect.deleteProperty(inherited, field);
		render(Panel, { props: { policy: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('Policy status unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		{ enforced: 'true' }, { mtaStsBacked: 1 }, { daneBacked: undefined },
		{ refusedConflicts: -1 }, { refusedConflicts: 0.5 }, { refusedConflicts: NaN },
		{ refusedConflicts: Infinity }, { refusedConflicts: Number.MAX_SAFE_INTEGER + 1 },
		{ refusedConflicts: '0\u202e' }
	])('withdraws all data and actions for malformed fields %o', async fields => {
		const { rerender } = render(Panel, { props: { policy, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ policy: { ...policy, ...fields } as RequireTlsPolicy });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Policy status unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps one atomic live region for feedback only through recovery, refresh and withdrawal', async () => {
		const { rerender } = render(Panel, { props: { policy: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Policy status unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ policy });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toBeEmptyDOMElement();
		expect(screen.getByText('Enforced')).toBeVisible();
		await rerender({ busy: true });
		expect(screen.getByRole('status')).toBe(status);
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent(/^Refreshing policy status…$/);
		await rerender({ busy: false });
		expect(status).toBeEmptyDOMElement();
		screen.getByRole('button').focus();
		await rerender({ policy: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Policy status unavailable.');
		expect(status).not.toHaveTextContent(/Enforced|1,234/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('isolates the count and removes control, format and line separator characters', () => {
		// Intl exposes a bound function through a getter, typed as a method in TypeScript.
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get')
			.mockReturnValue(() => '\u20661,\u00002\u00853\u20284\u2029\u202e\u2069');
		render(Panel, { props: { policy } });
		const count = screen.getByRole('region').querySelector('dl bdi[dir="auto"]');
		expect(count?.textContent).toBe('1,234');
	});

	it('localizes live data, formal recovery instructions and number grouping without replacing the control', async () => {
		const { rerender } = render(Panel, { props: { policy, onRefresh: vi.fn() } });
		const button = screen.getByRole('button');
		const panel = screen.getByRole('region');
		button.focus();
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(panel).toHaveTextContent('Erzwungen');
		expect(panel).toHaveTextContent('1.234');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
		expect(panel).toHaveTextContent('已强制执行');
		expect(panel).toHaveTextContent('1,234');
		await rerender({ policy: null });
		expect(panel).toHaveTextContent('请您检查策略来源');
		setLocale('de');
		await tick();
		expect(panel).toHaveTextContent('Prüfen Sie die Richtlinienquelle');
	});
});

describe('Refresh callback', () => {
	it('passes no data, hides private fields and errors, and permits a retry without claiming a new status', async () => {
		const extra = { ...policy, recipient: 'hidden@example.invalid', body: 'private content' };
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error(extra.body)).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { policy: extra, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		expect(button).toHaveAttribute('type', 'button');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(screen.getByRole('status')).toHaveTextContent(/^Refresh failed\. Please try again\.$/);
		expect(container.innerHTML).not.toContain(extra.recipient);
		expect(container.innerHTML).not.toContain(extra.body);
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent(/^Refresh requested\.$/);
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('blocks repeated requests and discards late failures after policy replacement', async () => {
		let reject!: () => void;
		const pending = new Promise<void>((_, fail) => { reject = fail; });
		const onRefresh = vi.fn(() => pending);
		const { rerender } = render(Panel, { props: { policy, onRefresh } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing policy status…');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(1);
		await rerender({ policy: { ...policy, refusedConflicts: 42 } });
		reject();
		await tick();
		expect(button).toBeEnabled();
		expect(screen.getByText('42')).toBeVisible();
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
	});

	it.each(['resolve', 'reject'] as const)('ignores late refresh results after a callback change (%s)', async settle => {
		const pending = Promise.withResolvers<void>();
		const original = vi.fn(() => pending.promise);
		const replacement = vi.fn();
		// A full rerender also invalidates the policy snapshot. Change only the callback.
		const callback = fromStore(writable<() => void | Promise<void>>(original));
		render(Panel, { props: { policy, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const live = screen.getByRole('status');
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		callback.current = replacement;
		await tick();
		expect(button).toBeEnabled();
		expect(live).toBeEmptyDOMElement();
		callback.current = original;
		await tick();
		expect(button).toBeEnabled();
		pending[settle]();
		await tick();
		expect(live).toBeEmptyDOMElement();
		callback.current = replacement;
		await tick();
		await fireEvent.click(button);
		expect(replacement).toHaveBeenCalledExactlyOnceWith();
		expect(live).toHaveTextContent('Refresh requested.');
		callback.current = original;
		await tick();
		expect(live).toBeEmptyDOMElement();
	});

	it('moves focus before external disable or removal and leaves another panel alone', async () => {
		const { rerender } = render(Panel, { props: { policy, onRefresh: vi.fn() } });
		const button = screen.getByRole('button');
		const heading = screen.getByRole('heading');
		button.focus();
		await rerender({ busy: true });
		expect(heading).toHaveFocus();
		expect(button).toBeDisabled();
		await rerender({ busy: false });
		button.focus();
		render(Panel, { props: { policy: null } });
		expect(button).toHaveFocus();
		await rerender({ onRefresh: undefined });
		expect(heading).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
	});
});

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
	const button = '.requiretls-panel :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === condition);
		const rules = condition ? media?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
	}

	it('allows labels to wrap and keeps a full touch target on coarse pointers and small screens', () => {
		expect(style(button)).toMatchObject({
			paddingBlock: 'var(--space-1)', height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('guards the focus ring and keeps system outlines, boundaries and status dots in forced colors', () => {
		const forced = '(forced-colors: active)';
		for (const selector of ['h2:focus', '.requiretls-panel :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		for (const selector of ['.requiretls-panel', button]) {
			expect(style(selector, forced)?.border.toLowerCase()).toBe('1px solid buttonborder');
		}
		expect(style('.requiretls-state::before', forced)?.border.toLowerCase()).toBe('1px solid canvastext');
		const disabled = style('.requiretls-panel :global(button.sj-btn:disabled)', forced);
		expect(disabled?.color.toLowerCase()).toBe('graytext');
		expect(disabled?.borderColor.toLowerCase()).toBe('graytext');
	});
});

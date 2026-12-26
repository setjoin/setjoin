import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type SpamVerdictFloorReport } from './SpamVerdictFloorPanel.svelte';
import source from './SpamVerdictFloorPanel.svelte?raw';

const report: SpamVerdictFloorReport = {
	spamFloor: 'quarantine', sclFloor: 7, auditedAdminOverrides: 12,
	refusedMalware: 1234, refusedHighConfidencePhish: 56, refusedDmarcReject: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Spam verdict floors', () => {
	it('separates the policy and audited overrides from refusals by verdict', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'Spam verdict floors' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Users cannot override these verdicts with a safe sender list.');
		expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('Refused safe sender bypass attempts');
		expect(within(panel).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Minimum spam action', 'Minimum spam confidence level (SCL)', 'Audited admin overrides',
			'Malware', 'High-confidence phishing', 'DMARC reject'
		]);
		const values = () => within(panel).getAllByRole('definition').map(dd => dd.textContent);
		expect(values()).toEqual(['Quarantine', '7', '12', '1,234', '56', '0']);
		await rerender({ report: { ...report, spamFloor: 'reject', sclFloor: 9, auditedAdminOverrides: 0 } });
		expect(values()).toEqual(['Reject', '9', '0', '1,234', '56', '0']);
		await rerender({ report: {
			spamFloor: 'junk', sclFloor: -0, auditedAdminOverrides: -0,
			refusedMalware: -0, refusedHighConfidencePhish: -0, refusedDmarcReject: -0
		} });
		expect(values()).toEqual(['Move to junk', '0', '0', '0', '0', '0']);
	});

	it('isolates every formatted number and strips controls, bidi marks and line separators', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => `\u2066\u0000\u0085\u202e${n}\u2028\u2029\u2069`
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['7', '12', '1234', '56', '0']);
	});

	it.each(Object.keys(report))('rejects an inherited %s', field => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, field);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('The spam verdict report is unavailable.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		null, Object.assign([], report), {}, { ...report, spamFloor: 'toString' },
		{ ...report, spamFloor: 'reject\u202e' }, { ...report, sclFloor: -1 },
		{ ...report, sclFloor: 10 }, { ...report, sclFloor: 5.5 }, { ...report, sclFloor: '7' },
		{ ...report, refusedMalware: NaN }, { ...report, refusedHighConfidencePhish: Infinity },
		{ ...report, refusedDmarcReject: -1 }, { ...report, auditedAdminOverrides: 0.5 },
		{ ...report, auditedAdminOverrides: Number.MAX_SAFE_INTEGER + 1 }
	].map(value => ({ value })))('withdraws the entire snapshot for invalid report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		await rerender({ report: value as SpamVerdictFloorReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^The spam verdict report is unavailable\. Please try again later\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('updates localized labels, number grouping and formal recovery instructions in place', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('In Quarantäne verschieben');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('高置信度网络钓鱼');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('无法刷新报告。请您重试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('垃圾邮件判定报告暂不可用。请您稍后再试。');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Der Spambericht ist nicht verfügbar. Versuchen Sie es später erneut.');
	});
});

describe('Refresh', () => {
	it('passes no arguments, hides message details and callback failures, and permits retry', async () => {
		const extra = { ...report, sender: 'hidden@example.invalid', subject: 'Private subject' };
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error(extra.subject)).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report: extra, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(screen.getByRole('status')).toHaveTextContent('Could not refresh the report. Please try again.');
		expect(container.innerHTML).not.toContain(extra.sender);
		expect(container.innerHTML).not.toContain(extra.subject);
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('keeps focus during refresh, guards duplicate clicks and retires late failures on replacement', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledTimes(1);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(status).toHaveTextContent('Refreshing report…');
		await rerender({ report: { ...report, refusedMalware: 42 } });
		pending.reject(new Error('late'));
		await expect(pending.promise).rejects.toThrow('late');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(status).toHaveTextContent('Users cannot override');
		expect(screen.getByText('42')).toBeVisible();
	});

	it.each(['resolve', 'reject'] as const)('fences stale callback results even after reinstatement (%s)', async settle => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const handler = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		handler.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		handler.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing report…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal, scoped to one panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.spam-floor :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule).find(rule => {
			const selectors = rule.selectorText.replaceAll("'", '"');
			return selectors === selector || selectors.split(/,\s*/).includes(selector);
		})?.style;
	}

	it('wraps labels and preserves touch targets', () => {
		expect(style('.spam-floor')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.spam-floor')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('distinguishes enabled hover and overrides disabled hover and active states', () => {
		const hover = '.spam-floor :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.spam-floor :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = `.spam-floor :global(button.sj-btn[aria-disabled="true"]${state})`;
			expect(style(selector, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('keeps programmatic heading focus, keyboard focus and status visible in forced colors', () => {
		for (const selector of ['h2:focus', '.spam-floor :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		for (const selector of ['.spam-floor', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.spam-floor-dot')?.verticalAlign).toBe('middle');
		expect(style('.spam-floor-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

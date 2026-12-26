import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SniHostnamePolicySummary } from './SniHostnamePolicyPanel.svelte';
import source from './SniHostnamePolicyPanel.svelte?raw';

const summary: SniHostnamePolicySummary = {
	missingSniRefusals: 1234, ipLiteralDenials: 37, wildcardDenials: 13,
	crossTenantSanMismatches: 5, rejectedAlpnOffers: 2
};
const empty: SniHostnamePolicySummary = {
	missingSniRefusals: -0, ipLiteralDenials: 0, wildcardDenials: -0,
	crossTenantSanMismatches: 0, rejectedAlpnOffers: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('TLS hostname policy', () => {
	it('reads only the five counters and keeps handshake details out of the DOM', () => {
		const metadata = vi.fn(() => 'private');
		const extra = {
			...summary,
			get hostname() { return metadata(); },
			get sans() { return metadata(); },
			get certificate() { return metadata(); },
			get ip() { return metadata(); },
			get alpn() { return metadata(); }
		};
		const { container } = render(Panel, { props: { summary: extra } });
		const region = screen.getByRole('region', { name: 'TLS hostname policy (SNI) and ALPN' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Connections refused for missing SNI', 'IP literals denied in SNI', 'Wildcards denied in SNI',
			'Cross-tenant SAN mismatches', 'Rejected ALPN offers'
		]);
		expect(within(region).getAllByRole('definition').map(node => node.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '37', '13', '5', '2']);
		expect(screen.queryByRole('button')).toBeNull();
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('keeps one live status and updates guidance for each kind of refusal', async () => {
		const { rerender } = render(Panel, { props: { summary: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent(/^No TLS policy violations reported\.$/);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0', '0']);
		for (const key of ['missingSniRefusals', 'ipLiteralDenials', 'wildcardDenials']) {
			await rerender({ summary: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expect(status).toHaveTextContent(/^Check that clients send a DNS hostname in SNI\.$/);
		}
		await rerender({ summary: { ...empty, crossTenantSanMismatches: 1 } });
		expect(status).toHaveTextContent(/^Check which tenant owns each certificate name\.$/);
		await rerender({ summary: { ...empty, rejectedAlpnOffers: 1 } });
		expect(status).toHaveTextContent(/^Check that clients offer a protocol the server supports\.$/);
		await rerender({ summary });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('certificate name. Check that clients send a DNS hostname in SNI. Check that clients offer');
	});

	it('strips control, format, line and paragraph separators and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u202e\u2066' + n + '\u2028\u2029\u2069\ufeff\u034f'
		);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1234', '37', '13', '5', '2']);
	});

	it.each(Object.keys(summary))('rejects inherited %s even with all other counts present', key => {
		const inherited = { ...summary };
		Object.setPrototypeOf(inherited, summary);
		Reflect.deleteProperty(inherited, key);
		render(Panel, { props: { summary: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		null, {}, Object.assign([], summary), { ...summary, missingSniRefusals: -1 },
		{ ...summary, ipLiteralDenials: 0.5 }, { ...summary, wildcardDenials: NaN },
		{ ...summary, crossTenantSanMismatches: Infinity }, { ...summary, rejectedAlpnOffers: Number.MAX_SAFE_INTEGER + 1 },
		{ ...summary, wildcardDenials: '2' }, { ...summary, crossTenantSanMismatches: null },
		{ ...summary, missingSniRefusals: false }, { ...summary, ipLiteralDenials: undefined }
	].map(value => ({ value })))('withdraws all counts and refresh for invalid input %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { summary, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ summary: value as SniHostnamePolicySummary | null });
		expect(status).toHaveTextContent(/^TLS policy counts are unavailable\. Please try again later\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ summary });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('fails closed if an allowed getter throws and never renders the exception', () => {
		const broken = { ...summary, get rejectedAlpnOffers(): number { throw new Error('private'); } };
		const { container } = render(Panel, { props: { summary: broken, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});
});

describe('TLS count refresh', () => {
	it('retains focus and warnings, suppresses duplicates, redacts errors and supports retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.sni-spinner .sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleDescription(/certificate name\..*Refreshing counts…/);
		pending.reject(new Error('private'));
		await waitFor(() => expect(status).toHaveTextContent('Could not refresh the counts. Please try again.'));
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent(/certificate name\..*Refresh requested\./);
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'summary', 'withdrawal'])('ignores stale results after %s changes', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'callback') {
			await rerender({ onRefresh: () => next.promise });
		} else {
			if (change === 'withdrawal') await rerender({ summary: null });
			await rerender({ summary: { ...summary } });
		}
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') stale.resolve();
		else stale.reject(new Error('obsolete'));
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['summary', 'callback'])('moves focus before disconnect on %s withdrawal only within its own panel', async change => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const other = within(second.container);
		const button = panel.getByRole('button');
		const outside = other.getByRole('button');
		expect(panel.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'summary' ? { summary: null } : { onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});

	it('localizes counts and formal retry guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(screen.getByText('Wegen fehlender SNI abgelehnte Verbindungen').nextElementSibling).toHaveTextContent('1.234');
		expect(status.textContent).toContain('anbieten. Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('因缺少 SNI 而被拒绝的连接数').nextElementSibling).toHaveTextContent('1,234');
		expect(status.textContent).toContain('受服务器支持。无法刷新统计数据。请您重试。');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
	});
});

describe('TLS panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.sni-policy :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('supports wrapping, inline spinner alignment and 44px touch targets', () => {
		expect(style('.sni-policy')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.sni-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.sni-policy :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps the heading and button focus visible in both color modes', () => {
		for (const selector of ['h2:focus', '.sni-policy :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.sni-policy', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.sni-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('maintains the busy border and foreground on hover and press without dimming', () => {
		expect(style('.sni-policy :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const selector = '.sni-policy :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, normal)?.opacity).toBe('');
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});

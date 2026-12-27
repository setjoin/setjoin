import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import panelSource from './ChatWebhookSecurityPanel.svelte?raw';
import ChatWebhookSecurityPanel, { type ChatWebhookSecurityState } from './ChatWebhookSecurityPanel.svelte';

const state: ChatWebhookSecurityState = {
	replayProtection: 'enforced',
	replayWindowSeconds: 300,
	replayRejections: 17,
	hmacRotation: 'rotating',
	nonceCacheUsed: 768,
	nonceCacheCapacity: 1024,
	tenantRateRejections: [
		{ tenant: 'North', rejected: 1234 },
		{ tenant: 'South', rejected: 0 },
	],
};

function refreshButton() {
	return screen.getByRole('button', { name: 'Refresh status' });
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('ChatWebhookSecurityPanel', () => {
	it('keeps 44px touch targets, wrapping labels and visible focus in forced colors', () => {
		const sheet = new CSSStyleSheet();
		const spacing = join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css');
		sheet.replaceSync(readFileSync(spacing, 'utf8'));
		const root = Array.from(sheet.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === ':root');
		expect(root?.style.getPropertyValue('--touch-target-min').trim()).toBe('44px');

		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
		function style(selector: string, query?: string) {
			const rules = query ? media.find(rule => rule.conditionText === query)?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(/,\s*/).includes(selector))?.style;
		}
		const button = 'header :global(button.sj-btn)';
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const forced = '(forced-colors: active)';
		for (const selector of ['h2:focus-visible', 'header :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		expect(style(button, forced)?.borderColor).toMatch(/^ButtonBorder$/i);
		const disabled = style("header :global(button.sj-btn[aria-disabled='true']:hover)", forced);
		expect(disabled?.color).toMatch(/^GrayText$/i);
		expect(disabled?.borderColor).toMatch(/^GrayText$/i);
		expect(style('strong::before', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('separates replay rejections from tenant rate limits and displays only the supplied summary', () => {
		const extra = { signingSecret: 'private-key-marker', payload: 'private-body-marker', nonce: 'private-nonce-marker' };
		const snapshot = { ...state, ...extra, tenantRateRejections: state.tenantRateRejections.map(row => ({ ...row, ...extra })) };
		const { container } = render(ChatWebhookSecurityPanel, { state: snapshot });
		expect(screen.getByRole('region', { name: 'Chat webhook security' })).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Replay protection enabled');
		expect(screen.getByText('Replay window').nextElementSibling).toHaveTextContent('300 seconds');
		expect(screen.getByText('Replays rejected').nextElementSibling).toHaveTextContent(/^17$/);
		expect(screen.getByText('HMAC key rotation').nextElementSibling).toHaveTextContent('In progress');
		expect(screen.getByText('Nonce cache usage').nextElementSibling).toHaveTextContent('768 / 1,024');
		expect(screen.getByRole('heading', { name: 'Deliveries rejected by tenant rate limits' })).toBeVisible();
		expect(screen.getByText('North').closest('dt')?.nextElementSibling).toHaveTextContent(/^1,234$/);
		expect(screen.getByText('South').closest('dt')?.nextElementSibling).toHaveTextContent(/^0$/);
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes an explicitly disabled window, a full cache and an empty report from unavailable data', async () => {
		const { rerender } = render(ChatWebhookSecurityPanel, { state: {
			...state, replayProtection: 'disabled', replayWindowSeconds: 0, nonceCacheUsed: 1024,
			hmacRotation: 'overdue', tenantRateRejections: [],
		} });
		expect(screen.getByRole('status')).toHaveTextContent('Replay protection disabled');
		expect(screen.getByText('0 seconds')).toBeVisible();
		expect(screen.getByText('Overdue')).toBeVisible();
		expect(screen.getByText('Nonce cache usage').nextElementSibling).toHaveTextContent('1,024 / 1,024 Full');
		expect(screen.getByText('No tenant data reported.')).toBeVisible();
		await rerender({ state: { ...state, hmacRotation: 'failed', replayWindowSeconds: 1, nonceCacheUsed: 0 } });
		expect(screen.getByText('Failed')).toBeVisible();
		expect(screen.getByText('1 second')).toBeVisible();
		expect(screen.getByText('0 / 1,024')).toBeVisible();
		expect(screen.queryByText('Full')).toBeNull();
	});

	it('formats negative zero as zero for every metric that permits zero', () => {
		render(ChatWebhookSecurityPanel, { state: {
			...state, replayProtection: 'disabled', replayWindowSeconds: -0, replayRejections: -0,
			nonceCacheUsed: -0, tenantRateRejections: [{ tenant: 'North', rejected: -0 }],
		} });
		expect(screen.getByText('Replay window').nextElementSibling).toHaveTextContent(/^0 seconds$/);
		expect(screen.getByText('Replays rejected').nextElementSibling).toHaveTextContent(/^0$/);
		expect(screen.getByText('Nonce cache usage').nextElementSibling).toHaveTextContent(/^0 \/ 1,024$/);
		expect(screen.getByText('North').closest('dt')?.nextElementSibling).toHaveTextContent(/^0$/);
	});

	it('isolates stripped tenant labels and escapes markup', () => {
		const { container } = render(ChatWebhookSecurityPanel, { state: {
			...state, tenantRateRejections: [
				{ tenant: '\u2066مثال\u2069\u0000', rejected: 1 },
				{ tenant: '<b>\u202eNorth\u0085</b>\u2028', rejected: 2 },
			],
		} });
		expect([...container.querySelectorAll('bdi[dir="auto"]')].map(node => node.textContent))
			.toEqual(['مثال', '<b>North</b>']);
		expect(container.querySelector('b')).toBeNull();
	});

	it.each([
		{ reason: 'no snapshot', snapshot: null },
		{ reason: 'an unknown protection state', snapshot: { ...state, replayProtection: 'unknown' } },
		{ reason: 'an unknown rotation state', snapshot: { ...state, hmacRotation: 'toString' } },
		{ reason: 'a zero enforced window', snapshot: { ...state, replayWindowSeconds: 0 } },
		{ reason: 'a fractional window', snapshot: { ...state, replayWindowSeconds: 0.5 } },
		{ reason: 'unsafe totals', snapshot: { ...state, replayRejections: Number.MAX_SAFE_INTEGER + 1 } },
		{ reason: 'a non-finite count', snapshot: { ...state, nonceCacheUsed: NaN } },
		{ reason: 'an impossible occupancy', snapshot: { ...state, nonceCacheUsed: 1025 } },
		{ reason: 'no capacity', snapshot: { ...state, nonceCacheUsed: 0, nonceCacheCapacity: 0 } },
		{ reason: 'a missing report', snapshot: { ...state, tenantRateRejections: null } },
		{ reason: 'an invalid row', snapshot: { ...state, tenantRateRejections: [null] } },
		{ reason: 'a negative count', snapshot: { ...state, tenantRateRejections: [{ tenant: 'North', rejected: -1 }] } },
		{ reason: 'an empty label', snapshot: { ...state, tenantRateRejections: [{ tenant: '\u200f ', rejected: 0 }] } },
		{ reason: 'an oversized label', snapshot: { ...state, tenantRateRejections: [{ tenant: 'a'.repeat(254), rejected: 0 }] } },
		{ reason: 'ambiguous tenants', snapshot: { ...state, tenantRateRejections: [
			...state.tenantRateRejections, { tenant: 'Nor\u202eth', rejected: 2 },
		] } },
		{ reason: 'an oversized report', snapshot: { ...state, tenantRateRejections:
			Array.from({ length: 257 }, (_, index) => ({ tenant: String(index), rejected: 0 })) } },
	])('withholds all metrics and actions for $reason', ({ snapshot }) => {
		const { container } = render(ChatWebhookSecurityPanel, {
			state: snapshot as ChatWebhookSecurityState | null, onRefresh: vi.fn(),
		});
		expect(screen.getByRole('status')).toHaveTextContent('Webhook security status is unavailable');
		expect(container.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('moves focus before disabling refresh, prevents duplicate requests and allows a safe retry', async () => {
		let rejectRequest!: (error: Error) => void;
		const request = new Promise<void>((_, reject) => { rejectRequest = reject; });
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request).mockResolvedValueOnce(undefined);
		const { container } = render(ChatWebhookSecurityPanel, { state, onRefresh });
		const button = refreshButton();
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('heading', { name: 'Chat webhook security' })).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status');
		rejectRequest(new Error('private-error-marker'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not refresh');
		expect(container.innerHTML).not.toContain('private-error-marker');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it.each([{ state: null }, { onRefresh: undefined }])('retains focus when refresh disappears (%j)', async change => {
		const { rerender } = render(ChatWebhookSecurityPanel, { state, onRefresh: vi.fn() });
		refreshButton().focus();
		await rerender(change);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('heading', { name: 'Chat webhook security' })).toHaveFocus();
	});

	it('ignores late failures and leaves focus in another panel on snapshot loss', async () => {
		let fail!: () => void;
		const request = new Promise<void>((_, reject) => { fail = () => reject(new Error('late')); });
		const { rerender } = render(ChatWebhookSecurityPanel, { state, onRefresh: () => request });
		await fireEvent.click(refreshButton());
		await rerender({ state: { ...state, hmacRotation: 'current', tenantRateRejections: [] } });
		fail();
		await tick();
		expect(screen.getByText('Up to date')).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(refreshButton()).toBeEnabled();
		const other = render(ChatWebhookSecurityPanel, { state, onRefresh: vi.fn() });
		const outside = other.container.querySelector('button');
		outside?.focus();
		await rerender({ state: null });
		expect(outside).toHaveFocus();
	});

	it('switches languages in place and uses formal unavailable copy', async () => {
		const { rerender } = render(ChatWebhookSecurityPanel, { state, onRefresh: vi.fn() });
		const panel = screen.getByRole('region');
		expect(panel).toHaveAttribute('lang', 'en');
		refreshButton().focus();
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('button', { name: 'Status aktualisieren' })).toHaveFocus();
		expect(screen.getByText('300 Sekunden')).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('button', { name: '刷新状态' })).toHaveFocus();
		expect(screen.getByText('HMAC 密钥轮换').nextElementSibling).toHaveTextContent('轮换中');
		await rerender({ state: null });
		expect(screen.getByRole('status')).toHaveTextContent('请您');
		setLocale('de');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Prüfen Sie');
	});
});

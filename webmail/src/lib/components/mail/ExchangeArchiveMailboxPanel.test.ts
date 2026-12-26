import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type ExchangeArchiveMailbox } from './ExchangeArchiveMailboxPanel.svelte';
import source from './ExchangeArchiveMailboxPanel.svelte?raw';

const GiB = 1024 ** 3;
const archive: ExchangeArchiveMailbox = {
	mailboxId: 'private-id',
	displayName: 'Finance',
	state: 'Active',
	primaryUsedBytes: 12.5 * GiB,
	primaryQuotaBytes: 50 * GiB,
	archiveUsedBytes: 90 * GiB,
	archiveQuotaBytes: 120 * GiB,
	autoExpandThresholdBytes: 90 * GiB,
	hold: 'Litigation',
	retentionPolicy: 'Seven years'
};

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('ExchangeArchiveMailboxPanel', () => {
	it('shows independent named meters and the inclusive auto-expand trigger', async () => {
		const { rerender } = render(Panel, { archives: [archive] });
		expect(screen.getByRole('region', { name: 'In-Place Archive' })).toBeVisible();
		expect(screen.getByText('Active')).toBeVisible();
		expect(screen.getByText('Litigation hold')).toBeVisible();
		expect(screen.getByText('Seven years')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		const primary = screen.getByRole('meter', { name: 'Primary mailbox' });
		expect(primary).toHaveAccessibleDescription('Finance');
		expect(primary).toHaveAttribute('value', String(12.5 * GiB));
		expect(primary).toHaveAttribute('max', String(50 * GiB));
		expect(primary).toHaveAttribute('aria-valuetext', '12.5 GiB / 50 GiB');
		const secondary = screen.getByRole('meter', { name: 'Archive mailbox' });
		expect(secondary).toHaveAccessibleDescription('Finance');
		expect(secondary).toHaveAttribute('value', String(90 * GiB));
		expect(secondary).toHaveAttribute('max', String(120 * GiB));
		expect(secondary).toHaveAttribute('aria-valuetext', '90 GiB / 120 GiB');
		expect(screen.getByText('On · Usage threshold')).toBeVisible();
		expect(screen.getByText('90 GiB')).toBeVisible();
		expect(screen.getByText('Threshold reached')).toBeVisible();
		await rerender({ archives: [{ ...archive, archiveUsedBytes: 90 * GiB - 1 }] });
		expect(screen.queryByText('Threshold reached')).toBeNull();
	});

	it('caps only the meter and preserves actual usage, fixed capacity and unknown hold status', () => {
		render(Panel, { archives: [{
			...archive, primaryUsedBytes: 60 * GiB, archiveUsedBytes: 120 * GiB,
			autoExpandThresholdBytes: null, hold: null, retentionPolicy: null
		}] });
		const primary = screen.getByRole('meter', { name: 'Primary mailbox' });
		expect(primary).toHaveAttribute('value', String(50 * GiB));
		expect(primary).toHaveAttribute('aria-valuetext', '60 GiB / 50 GiB');
		expect(screen.getByText('Quota exceeded')).toBeVisible();
		expect(screen.getByText('Quota reached')).toBeVisible();
		expect(screen.getByText('Off')).toBeVisible();
		expect(screen.queryByText('Threshold reached')).toBeNull();
		expect(screen.getByText('Hold status unknown')).toBeVisible();
		expect(screen.getByText('Not assigned')).toBeVisible();
	});

	it('separates mailboxes and isolates plain text after stripping controls', () => {
		const { container } = render(Panel, { archives: [
			{ ...archive, displayName: 'م\u0000\u2066ail\u202e', retentionPolicy: '<i>年\u200f\u0085\u2029</i>' },
			{ ...archive, mailboxId: 'second', displayName: 'Sales', state: 'Disabled',
				autoExpandThresholdBytes: null, hold: 'None' }
		] });
		const [first, second] = screen.getAllByRole('listitem');
		expect(within(first).getByText('مail').matches('bdi[dir="auto"]')).toBe(true);
		expect(within(first).getByText('<i>年</i>').matches('bdi[dir="auto"]')).toBe(true);
		expect(container.innerHTML).not.toMatch(/private-id|<i>|[\p{Cf}\u0085\u2029]/u);
		expect(within(second).getByText('Disabled')).toBeVisible();
		expect(within(second).getByText('No hold')).toBeVisible();
		expect(within(second).getByRole('meter', { name: 'Archive mailbox' })).toHaveAccessibleDescription('Sales');
	});

	it('shows an unprovisioned archive only with zero usage', async () => {
		const row: ExchangeArchiveMailbox = {
			...archive, state: 'Unprovisioned', archiveUsedBytes: 0, autoExpandThresholdBytes: null
		};
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { archives: [row], onRefresh });
		expect(screen.getByText('Not provisioned')).toBeVisible();
		expect(screen.getByRole('meter', { name: 'Archive mailbox' })).toHaveAttribute('value', '0');
		expect(screen.getByText('Off')).toBeVisible();
		await rerender({ archives: [{ ...row, archiveUsedBytes: 1 }] });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps the status mounted and moves focus to the heading when refresh disappears', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { archives: [], onRefresh });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No archive mailboxes');
		await rerender({ archives: [archive], onRefresh });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^$/);
		screen.getByRole('button').focus();
		await rerender({ archives: null, onRefresh });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^$/);
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByText('Finance')).toBeNull();
		expect(screen.queryByRole('meter')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each([
		['duplicate identity', [archive, archive]],
		['invalid identity', [{ ...archive, mailboxId: 'id\u202e' }]],
		['missing row', [archive, null]],
		['control-only label', [{ ...archive, displayName: '\u2066\u0000' }]],
		['oversize policy', [{ ...archive, retentionPolicy: 'A'.repeat(257) }]],
		['revoked state', [{ ...archive, state: 'Revoked' }]],
		['unknown hold value', [{ ...archive, hold: 'constructor' }]],
		['unsafe usage', [{ ...archive, primaryUsedBytes: Number.MAX_SAFE_INTEGER + 1 }]],
		['negative usage', [{ ...archive, archiveUsedBytes: -1 }]],
		['zero quota', [{ ...archive, primaryQuotaBytes: 0 }]],
		['nonfinite quota', [{ ...archive, archiveQuotaBytes: Infinity }]],
		['fractional trigger', [{ ...archive, autoExpandThresholdBytes: 0.5 }]],
		['disabled with trigger', [{ ...archive, state: 'Disabled' }]],
		['non-array', {}],
		['oversize snapshot', Array.from({ length: 501 }, (_, i) => ({ ...archive, mailboxId: String(i) }))]
	] as const)('withholds the entire snapshot for %s', (_, input) => {
		render(Panel, { archives: input as unknown as ExchangeArchiveMailbox[], onRefresh: vi.fn() });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('retains focus, prevents duplicate refresh and allows retry without disclosing errors', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		render(Panel, { archives: [archive], onRefresh });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^$/);
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledOnce();
		pending.reject(new Error('private detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not refresh');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^$/);
		expect(document.body).not.toHaveTextContent('private detail');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(button).toHaveAttribute('aria-disabled', 'false'));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button).toHaveFocus();
	});

	it('ignores a late failure after the parent replaces the snapshot', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { rerender } = render(Panel, { archives: [archive], onRefresh });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ archives: [{ ...archive, mailboxId: 'next', hold: 'Discovery' }], onRefresh });
		expect(screen.getByRole('button')).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(screen.getByRole('button'));
		expect(onRefresh).toHaveBeenCalledTimes(2);
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(screen.getByText('eDiscovery hold')).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('wraps refresh text, expands touch targets and preserves focus and borders in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, query?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(query ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		const button = 'section :global(.sj-btn)';
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const forced = '(forced-colors: active)';
		expect(style(button, forced)).toMatchObject({ borderColor: 'buttonborder', boxShadow: 'none' });
		expect(style('meter', forced)?.border).toBe('1px solid canvastext');
		expect(style('section :global(.sj-btn[aria-disabled="true"])', forced)?.color).toBe('graytext');
		for (const focus of ['h2:focus-visible', 'section :global(.sj-btn:focus-visible)']) {
			expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
			expect(style(focus, forced)?.outline).toMatch(/solid Highlight/i);
			expect(style(focus, forced)?.boxShadow).toBe('none');
		}
	});

	it('switches language in place with localized numbers and formal guidance', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { archives: [archive], onRefresh });
		screen.getByRole('button').focus();
		setLocale('de');
		await tick();
		expect(screen.getByRole('button', { name: 'Status aktualisieren' })).toHaveFocus();
		expect(screen.getByRole('meter', { name: 'Primäres Postfach' })).toHaveAttribute('aria-valuetext', '12,5 GiB / 50 GiB');
		expect(screen.getByText('Schwellenwert erreicht')).toBeVisible();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('button', { name: '刷新状态' })).toHaveFocus();
		expect(screen.getByText('诉讼保留')).toBeVisible();
		expect(screen.getByText('已达到阈值')).toBeVisible();
		await rerender({ archives: null, onRefresh });
		expect(screen.getByRole('alert')).toHaveTextContent('请您稍后重试');
		setLocale('de');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('Versuchen Sie es später erneut');
	});
});

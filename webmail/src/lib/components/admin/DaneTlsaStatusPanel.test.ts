import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type DaneTlsaEntry } from './DaneTlsaStatusPanel.svelte';
import source from './DaneTlsaStatusPanel.svelte?raw';

const record = { usage: 3, selector: 1, matching: 1 };
const verified: DaneTlsaEntry = {
	domain: 'mx.example.org', dnssecAd: true, pinned: true, downgradeRefused: false, records: [record]
};

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('DANE/TLSA status', () => {
	it('pairs the numeric TLSA parameters with their meanings for every record', () => {
		const records = [
			record,
			{ usage: 2, selector: 0, matching: 2 },
			{ usage: 1, selector: 1, matching: 0 },
			{ usage: 0, selector: 0, matching: 1 }
		];
		render(Panel, { props: { entries: [{ ...verified, records }] } });
		const panel = within(screen.getByRole('region', { name: 'DANE/TLSA pinning' }));
		expect(panel.getByRole('heading', { name: verified.domain })).toBeVisible();
		expect(panel.getByText('DNSSEC AD set')).toBeVisible();
		expect(panel.getByText('Pin verified')).toBeVisible();
		expect(panel.getAllByRole('term').map(term => term.textContent)).toEqual(
			records.flatMap(() => ['Usage', 'Selector', 'Matching type'])
		);
		expect(panel.getAllByRole('definition').map(field => field.textContent)).toEqual([
			'3 · DANE-EE', '1 · SPKI', '1 · SHA-256',
			'2 · DANE-TA', '0 · Full certificate', '2 · SHA-512',
			'1 · PKIX-EE', '1 · SPKI', '0 · Exact match',
			'0 · PKIX-TA', '0 · Full certificate', '1 · SHA-256'
		]);
		expect(panel.queryByRole('button')).toBeNull();
		expect(panel.queryByRole('alert')).toBeNull();
	});

	it('requires AD, a supported record and a confirmed match, with refusal taking precedence', () => {
		const entries = [
			verified,
			{ ...verified, domain: 'unsigned.example', dnssecAd: false },
			{ ...verified, domain: 'unmatched.example', pinned: false },
			{ ...verified, domain: 'absent.example', records: [] },
			{ ...verified, domain: 'unknown.example', records: [{ usage: 4, selector: 2, matching: 255 }] },
			{ ...verified, domain: 'refused.example', downgradeRefused: true }
		];
		render(Panel, { props: { entries } });
		expect(screen.getByRole('status')).toHaveTextContent('Domains with verified pins · 1 / 6');
		const rows = screen.getAllByRole('listitem');
		expect(rows[1]).toHaveTextContent('DNSSEC AD not set');
		expect(rows[2]).toHaveTextContent('DNSSEC AD set');
		expect(rows[3]).toHaveTextContent('No TLSA records');
		expect(rows[4]).toHaveTextContent('4 · Unsupported');
		expect(rows[4]).toHaveTextContent('2 · Unsupported');
		expect(rows[4]).toHaveTextContent('255 · Unsupported');
		for (const index of [1, 2, 4, 5]) expect(rows[index]).toHaveTextContent('Pin not verified');
		expect(screen.getByRole('alert')).toHaveTextContent('refused.example · TLS downgrade refused');
	});

	it('isolates all domain mentions and omits controls, association data and diagnostic fields', () => {
		const hidden = 'private-fixture-value';
		const entry = {
			...verified, domain: '\u202eبريد\u2069.\u0000example\u0085\u200f\u2028\u2029',
			records: [{ ...record, association: hidden }], certificate: hidden,
			downgradeRefused: true, reason: hidden
		};
		const { container } = render(Panel, { props: { entries: [entry] } });
		const domains = screen.getAllByText('بريد.example');
		expect(domains).toHaveLength(2);
		for (const domain of domains) {
			expect(domain.tagName).toBe('BDI');
			expect(domain).toHaveAttribute('dir', 'auto');
			expect(domain.textContent).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
		}
		expect(container.innerHTML).not.toContain(hidden);
	});

	it('does not attribute a verified pin to a different name after stripping controls', () => {
		const entry = { ...verified, domain: 'mx.\u2066example.org\u2069' };
		render(Panel, { props: { entries: [entry] } });
		expect(screen.getByRole('heading', { name: verified.domain })).toBeVisible();
		expect(screen.getByText('Pin not verified')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('0 / 1');
	});

	it.each([
		['invalid list', {}],
		['missing domain', [null]],
		['invalid domain', [{ ...verified, domain: 'mx.<em>example</em>' }]],
		['control-only domain', [{ ...verified, domain: '\u202e\u0000' }]],
		['oversized domain', [{ ...verified, domain: 'a'.repeat(254) }]],
		['invalid AD', [{ ...verified, dnssecAd: 'false' }]],
		['invalid pin', [{ ...verified, pinned: 1 }]],
		['missing refusal state', [{ ...verified, downgradeRefused: undefined }]],
		['missing records', [{ ...verified, records: null }]],
		['missing record', [{ ...verified, records: [null] }]],
		['invalid usage', [{ ...verified, records: [{ ...record, usage: -1 }] }]],
		['invalid selector', [{ ...verified, records: [{ ...record, selector: 0.5 }] }]],
		['invalid matching type', [verified, { ...verified, records: [{ ...record, matching: 256 }] }]],
		['too many records', [{ ...verified, records: Array.from({ length: 65 }, () => record) }]],
		['too many domains', Array.from({ length: 201 }, () => verified)]
	] as const)('withholds the whole snapshot and callback for %s', (_, invalid) => {
		render(Panel, { props: { entries: invalid as unknown as DaneTlsaEntry[], onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('withdraws stale results on null and moves focus before removing refresh', async () => {
		const view = render(Panel, { props: { entries: [verified], onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		screen.getByRole('button').focus();
		await view.rerender({ entries: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText(verified.domain)).toBeNull();
		expect(status).toHaveTextContent('unavailable');
		await view.rerender({ entries: [] });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No domains to display.');
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('keeps the unavailable state inert on initial render and leaves unrelated focus alone', async () => {
		const view = render(Panel, { props: { entries: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ entries: [verified] });
		expect(status).toHaveTextContent('1 / 1');
		await view.rerender({ entries: null });
		expect(document.body).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
	});

	it('prevents repeated refreshes, retains keyboard focus and reports errors without details', async () => {
		let reject!: (reason: Error) => void;
		const onRefresh = vi.fn<() => Promise<void>>()
			.mockReturnValueOnce(new Promise<void>((_, fail) => { reject = fail; }))
			.mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { entries: [verified], onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh status' });
		button.focus();
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(status).toHaveTextContent('Refreshing');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		reject(new Error('private-diagnostic'));
		await waitFor(() => expect(status).toHaveTextContent('Could not refresh'));
		expect(container.innerHTML).not.toContain('private-diagnostic');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('1 / 1');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('ignores a late failure after the parent replaces the snapshot', async () => {
		let reject!: () => void;
		const onRefresh = () => new Promise<void>((_, fail) => { reject = fail; });
		const view = render(Panel, { props: { entries: [verified], onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		await view.rerender({ entries: [{ ...verified, pinned: false }] });
		reject();
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('0 / 1');
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('updates formal operator guidance in place without moving focus on locale changes', async () => {
		const entries = [{ ...verified, downgradeRefused: true }];
		const view = render(Panel, { props: { entries, onRefresh: vi.fn() } });
		const region = screen.getByRole('region');
		expect(region).toHaveAttribute('lang', 'en');
		const button = screen.getByRole('button');
		button.focus();
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(screen.getByRole('alert')).toHaveTextContent('请您检查 TLSA 记录');
		expect(screen.getByText('DNSSEC AD 位已设置')).toBeVisible();
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(screen.getByRole('alert')).toHaveTextContent('Prüfen Sie die TLSA-Einträge');
		expect(screen.getByText('DNSSEC-AD-Bit gesetzt')).toBeVisible();
		expect(button).toHaveFocus();
		await view.rerender({ onRefresh: undefined });
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
	});

	it('wraps the refresh label and preserves touch targets, AD dots and keyboard focus', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
		function style(selector: string, condition?: string) {
			const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(/,\s*/).includes(selector))?.style;
		}
		const button = '.dane-actions :global(button)';
		const forced = '(forced-colors: active)';
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', overflowWrap: 'anywhere', paddingBlock: 'var(--space-1)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('.dane-ad::before', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style(button, forced)?.color).toMatch(/^ButtonText$/i);
		expect(style('.dane-actions :global(button:disabled)', forced)?.color).toMatch(/^GrayText$/i);
		for (const selector of ['h2:focus-visible', '.dane-actions :global(button:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
	});
});

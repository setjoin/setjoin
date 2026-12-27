import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type CaChainDepthReport } from './CaChainDepthPanel.svelte';
import source from './CaChainDepthPanel.svelte?raw';

const report: CaChainDepthReport = {
	pathLenConstraintDenials: 1234, crossSignCycleRejections: 8, weakHashBlocks: 13,
	weakKeyBlocks: 5, latchedRevokedAnchors: 2
};
const empty: CaChainDepthReport = {
	pathLenConstraintDenials: -0, crossSignCycleRejections: 0, weakHashBlocks: -0,
	weakKeyBlocks: 0, latchedRevokedAnchors: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function values() {
	return screen.getAllByRole('definition').map(node => node.textContent);
}

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent(/^CA chain counts are unavailable\. Please try again later\.$/);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('CA chain reports', () => {
	it('reads each aggregate once without enumerating or disclosing certificate metadata', () => {
		const metadata = vi.fn(() => 'private-detail');
		const extra = {
			...report, get subjectCn() { return metadata(); }, get serial() { return metadata(); },
			get fingerprint() { return metadata(); }, get issuer() { return metadata(); }, get url() { return metadata(); }
		};
		const reads: string[] = [];
		const input = new Proxy(extra, {
			ownKeys() { throw new Error('private-detail'); },
			get(target, key, receiver) {
				if (typeof key === 'string') reads.push(key);
				return Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Panel, { props: { report: input } });
		const region = screen.getByRole('region', { name: 'CA chain depth and security' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Chains exceeding the intermediate CA limit (pathLenConstraint)',
			'Chains rejected for cross-signing cycles', 'Chains blocked for weak signature hashes',
			'Chains blocked for weak public keys', 'Revoked trust anchors still blocked'
		]);
		expect(values()).toEqual(['1,234', '8', '13', '5', '2']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Please review the rejected chains. Revoked trust anchors remain blocked');
		expect(reads).toEqual(Object.keys(report));
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('distinguishes zero events, denials and latched revocations without inferring trust', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(values()).toEqual(['0', '0', '0', '0', '0']);
		expect(status).toHaveTextContent(/^No chain denials or revoked trust anchors reported\.$/);
		for (const key of ['pathLenConstraintDenials', 'crossSignCycleRejections', 'weakHashBlocks', 'weakKeyBlocks']) {
			await rerender({ report: { ...empty, [key]: 1 } });
			expect(status).toHaveTextContent(/^Please review the rejected chains\.$/);
		}
		await rerender({ report: { ...empty, latchedRevokedAnchors: Number.MAX_SAFE_INTEGER } });
		expect(status).toHaveTextContent(/^Revoked trust anchors remain blocked even if the chain changes\.$/);
		expect(values()).toEqual(['0', '0', '0', '0', '9,007,199,254,740,991']);
	});

	it('isolates formatted counts and strips controls, separators, bidi marks and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '8', '13', '5', '2']);
	});

	it.each(Object.keys(report))('requires an own %s property', key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('rejects prototype fallback when an earlier getter deletes a later own property', () => {
		const fallback = vi.fn(() => 0);
		const input = {
			...report,
			get pathLenConstraintDenials() {
				Reflect.deleteProperty(this, 'latchedRevokedAnchors');
				return 1;
			}
		};
		Object.setPrototypeOf(input, { get latchedRevokedAnchors() { return fallback(); } });
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(Object.hasOwn(input, 'latchedRevokedAnchors')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('fails closed without exposing a throwing getter or partially read data', () => {
		const read = vi.fn(() => { throw new Error('private-detail'); });
		const broken = { ...report, get latchedRevokedAnchors() { return read(); } };
		const { container } = render(Panel, { props: { report: broken, onRefresh: vi.fn() } });
		expect(read).toHaveBeenCalledTimes(1);
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, pathLenConstraintDenials: '1' },
		{ ...report, crossSignCycleRejections: false }, { ...report, weakHashBlocks: null },
		{ ...report, weakKeyBlocks: -1 }, { ...report, latchedRevokedAnchors: 0.5 },
		{ ...report, crossSignCycleRejections: NaN }, { ...report, weakHashBlocks: Infinity },
		{ ...report, pathLenConstraintDenials: Number.MAX_SAFE_INTEGER + 1 }
	].map(value => ({ value })))('withdraws malformed counts and the action together %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as CaChainDepthReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expectUnavailable();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});
});

describe('CA chain refresh', () => {
	it('preserves warnings and focus, suppresses duplicate requests, redacts failures and permits retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.ca-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Revoked trust anchors remain blocked');
		expect(status).toHaveTextContent('Refreshing CA chain counts…');
		pending.reject(new Error('private'));
		await waitFor(() => expect(status).toHaveTextContent('Could not refresh CA chain counts. Please try again later.'));
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(status).toHaveTextContent('Revoked trust anchors remain blocked');
		expect(button).toHaveFocus();
	});

	it('localizes the same panel, counts and synchronous failure in place', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(values()).toEqual(['1.234', '8', '13', '5', '2']);
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(status).toHaveTextContent('Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es später erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(values()).toEqual(['1,234', '8', '13', '5', '2']);
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('。无法刷新 CA 证书链统计。请您稍后再试。');
		expect(region.innerHTML).not.toContain('private');
		await rerender({ report: null });
		expect(status).toHaveTextContent('暂时无法获取 CA 证书链统计。请您稍后再试。');
	});

	it('retires pending feedback even on replacement with identical values', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: { ...report } });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(screen.getByRole('status')).not.toHaveTextContent(/refresh/i);
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after the original callback returns', async settle => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		callback.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		callback.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing CA chain counts…');
		current.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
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

describe('CA chain panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.ca-chain-depth :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.ca-spinner')?.display).toBe('inline-flex');
		expect(style('.ca-chain-depth')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.ca-chain-depth')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.ca-chain-depth :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.ca-chain-depth :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.ca-chain-depth :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('shows keyboard and programmatic focus and preserves status contrast in forced colors', () => {
		for (const selector of ['h2:focus', '.ca-chain-depth :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.ca-chain-depth', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.ca-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

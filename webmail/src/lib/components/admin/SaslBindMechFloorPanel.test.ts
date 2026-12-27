import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SaslBindMechFloorReport } from './SaslBindMechFloorPanel.svelte';
import source from './SaslBindMechFloorPanel.svelte?raw';

const report: SaslBindMechFloorReport = {
	digestMd5Denials: 1234, cramMd5Denials: 2, ntlmDenials: 3, loginDenials: 4,
	cleartextPlainBlocks: 5, anonymousBindRefusals: 6, downgradeRejections: 7
};
const empty: SaslBindMechFloorReport = {
	digestMd5Denials: -0, cramMd5Denials: 0, ntlmDenials: 0, loginDenials: -0,
	cleartextPlainBlocks: 0, anonymousBindRefusals: 0, downgradeRejections: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent('Bind counts are unavailable. Please try again later.');
	expect(screen.getByRole('region').querySelector('button, h3, dl, bdi')).toBeNull();
	expect(document.body.innerHTML).not.toContain('private-detail');
}

describe('LDAP SASL bind rejections', () => {
	it('pairs each count with its reason and reads only the allowed fields once', () => {
		const extra = vi.fn(() => 'private-detail');
		const data = { ...report };
		for (const key of ['dn', 'password', 'token', 'ip', 'clientBanner']) {
			Object.defineProperty(data, key, { enumerable: true, get: extra });
		}
		const read = vi.fn(() => report.digestMd5Denials);
		Object.defineProperty(data, 'digestMd5Denials', { get: read });
		render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'LDAP SASL bind rejections' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('heading', { level: 3 }).map(h => h.textContent))
			.toEqual(['Weak mechanisms denied', 'Other bind rejections']);
		expect(Array.from(region.querySelectorAll('dt'), dt => [dt.textContent, dt.nextElementSibling?.textContent]))
			.toEqual([
				['DIGEST-MD5', '1,234'], ['CRAM-MD5', '2'], ['NTLM', '3'], ['LOGIN', '4'],
				['PLAIN over a cleartext connection', '5'], ['Anonymous binds', '6'], ['Downgrade attempts', '7']
			]);
		expect(region.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(7);
		expect(read).toHaveBeenCalledOnce();
		expect(extra).not.toHaveBeenCalled();
		expect(region.outerHTML).not.toContain('private-detail');
	});

	it('distinguishes zero from a block in any category without adding counts', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No blocked bind attempts reported\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array(7).fill('0'));
		for (const key of Object.keys(report)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(status).toHaveTextContent(/^Some bind attempts were blocked\.$/);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
	});

	it('withdraws the whole report and refresh action for malformed or inherited counts', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, ntlmDenials: 'private-detail' }, { ...report, loginDenials: false },
			{ ...report, cleartextPlainBlocks: Infinity }, { ...report, downgradeRejections: NaN }
		];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const n of [-1, 0.5, '0', Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: n });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as SaslBindMechFloorReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectUnavailable();
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		expect(status).toHaveTextContent('Some bind attempts were blocked.');
	});

	it('contains a throwing getter even after reading the weak mechanism counts', () => {
		const data = {
			...report,
			get downgradeRejections(): number { throw new Error('private-detail'); }
		};
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('never falls back to a prototype when an earlier getter deletes a later own count', () => {
		const fallback = vi.fn(() => 9);
		const prototype = Object.defineProperty({}, 'downgradeRejections', { get: fallback });
		const data = Object.setPrototypeOf({ ...report }, prototype);
		Object.defineProperty(data, 'digestMd5Denials', {
			get() {
				Reflect.deleteProperty(data, 'downgradeRejections');
				return 1;
			}
		});
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'downgradeRejections')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('strips controls, bidi marks, separators and grapheme joiners from formatted counts', () => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u202e\u034f' + format(n) + '\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent))
			.toEqual(['1,234', '2', '3', '4', '5', '6', '7']);
	});
});

describe('Refresh counts', () => {
	it('keeps one focused, busy action and one live status through failure and retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.sasl-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing counts…');
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expect(status).toHaveTextContent('Could not refresh the counts. Please try again.');
		expect(document.body.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent(/^Some bind attempts were blocked\. Refresh requested\.$/);
	});

	it('localizes the same report and redacted synchronous failure in place', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(document.body.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByText('Downgrade-Versuche')).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(status).toHaveTextContent('blockiert. Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('匿名绑定')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status).toHaveTextContent('部分绑定尝试已被阻止。无法刷新统计。请您重试。');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('ignores stale completion after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const run = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			callback.current = () => next.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.resolve();
		else old.reject(new Error('private-detail'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal in this panel only', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('SASL panel accessibility styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.sasl-bind :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps the action label and keeps a 44px target with an aligned spinner', () => {
		expect(style(button)).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)',
			maxWidth: '100%', height: 'auto', whiteSpace: 'normal'
		});
		expect(style('.sasl-spinner')?.display).toBe('inline-flex');
	});

	it('shows heading and keyboard focus with the appropriate theme or system ring', () => {
		for (const selector of ['h2:focus', '.sasl-bind :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.sasl-bind', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
	});

	it('preserves busy contrast at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.sasl-bind :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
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

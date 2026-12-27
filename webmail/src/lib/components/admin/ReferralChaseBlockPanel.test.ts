import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type ReferralChaseBlockReport } from './ReferralChaseBlockPanel.svelte';
import source from './ReferralChaseBlockPanel.svelte?raw';

const report: ReferralChaseBlockReport = {
	referralChaseBlocks: 1234, crossForestDowngradeDenials: 5,
	privateIpSsrfRejections: 6, latchedConnectorSuspensions: 7
};
const empty: ReferralChaseBlockReport = {
	referralChaseBlocks: -0, crossForestDowngradeDenials: 0,
	privateIpSsrfRejections: -0, latchedConnectorSuspensions: 0
};

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('LDAP referral protection', () => {
	it('reads only approved counters once and keeps directory and connection data out of the DOM', () => {
		const read = vi.fn(() => report.referralChaseBlocks);
		const forbidden = vi.fn(() => { throw new Error('sensitive-detail'); });
		const data = {
			...report, get referralChaseBlocks() { return read(); },
			dn: 'sensitive-dn', hostname: 'sensitive-host', ipAddress: 'sensitive-address',
			referralUrl: 'sensitive-url', bindCredentials: 'sensitive-bind'
		};
		Object.defineProperty(data, 'connection', { enumerable: true, get: forbidden });
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'LDAP referral protection' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(read).toHaveBeenCalledTimes(1);
		expect(forbidden).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive-');
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(4);
		expect(count('Blocked attempts to follow referrals')).toHaveTextContent(/^1,234$/);
		expect(count('Cross-forest downgrades denied')).toHaveTextContent(/^5$/);
		expect(count('Private IP requests rejected by SSRF protection')).toHaveTextContent(/^6$/);
		expect(count('Connectors still suspended')).toHaveTextContent(/^7$/);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(/^LDAP referrals were blocked\. Connector suspensions remain in effect\.$/);
		expect(status.querySelector('dl')).toBeNull();
	});

	it('distinguishes zero, each denial and persistent suspensions without adding event and state counts', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No blocks or suspensions reported\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const key of Object.keys(report)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(status.textContent).toBe(key === 'latchedConnectorSuspensions'
				? 'Connector suspensions remain in effect.' : 'LDAP referrals were blocked.');
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
	});

	it('fails closed if a getter for the last allowed counter throws', () => {
		const get = vi.fn(() => { throw new Error('sensitive-detail'); });
		const unreadable = Object.defineProperty({ ...report }, 'latchedConnectorSuspensions', { get });
		const { container } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('status')).toHaveTextContent('LDAP referral counts are unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive-detail');
	});

	it('rejects cross-field TOCTOU when an earlier getter deletes a later own property', () => {
		const onRefresh = vi.fn();
		const mutating = Object.assign(Object.create(report), report);
		Object.defineProperty(mutating, 'referralChaseBlocks', {
			enumerable: true,
			configurable: true,
			get() {
				Reflect.deleteProperty(this, 'latchedConnectorSuspensions');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: mutating as ReferralChaseBlockReport, onRefresh } });
		expect(screen.getByRole('status')).toHaveTextContent('LDAP referral counts are unavailable.');
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('withdraws all counts and actions for missing, inherited or unsafe values', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 1.5, '0', 'sensitive-detail', false, null, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as ReferralChaseBlockReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('LDAP referral counts are unavailable. Please try again later.');
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('sensitive-detail');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('strips controls, formatting marks, separators and combining grapheme joiners from formatted counts', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u061c\u034f\u202e' + original(n) + '\u2028\u2029\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(count('Blocked attempts to follow referrals')?.textContent).toBe('1,234');
	});

	it('localizes counts and formal retry guidance without losing focus or leaking synchronous errors', async () => {
		const onRefresh = () => { throw new Error('sensitive-detail'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(document.body.innerHTML).not.toContain('sensitive-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('Blockierte Versuche, Verweisen zu folgen')).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(status).toHaveTextContent('Konnektorsperren bleiben aktiv. Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('已阻止的转介跟踪次数')).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status).toHaveTextContent('已阻止 LDAP 转介。连接器暂停措施仍然生效。无法刷新统计信息。请您重试。');
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('blocks duplicate activation, hides spinner announcements and recovers from a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(status).toHaveTextContent('Connector suspensions remain in effect.');
		expect(button.querySelector('.referral-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing counts…');
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expect(status).toHaveTextContent('Could not refresh the counts. Please try again.');
		expect(document.body.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		expect(count('Connectors still suspended')).toHaveTextContent('7');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('LDAP referrals were blocked. Connector suspensions remain in effect. Refresh requested.');
		expect(status).not.toHaveTextContent('Could not refresh');
	});

	it.each(['report', 'callback'])('ignores stale results after replacing the %s', async change => {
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

	it.each(['report', 'callback'])('moves focus before %s withdrawal only in the affected panel', async change => {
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
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: true as unknown as () => void });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('LDAP referral panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.referral-blocks :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses the 44px touch target in both dimensions', () => {
		expect(style('.referral-blocks')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.referral-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves heading and button focus and system borders in forced colors', () => {
		for (const selector of ['h2:focus', '.referral-blocks :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.referral-blocks', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.referral-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy text and borders legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.referral-blocks :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled)?.opacity || '1').toBe('1');
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});

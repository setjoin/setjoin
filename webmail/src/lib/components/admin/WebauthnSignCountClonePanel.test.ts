import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type WebauthnSignCountCloneSummary } from './WebauthnSignCountClonePanel.svelte';
import source from './WebauthnSignCountClonePanel.svelte?raw';

const summary: WebauthnSignCountCloneSummary = {
	verifiedAssertions: 1234, regressionDenials: 5, zeroCountAnomalies: 9, compromisedCredentialLatches: 2
};
const empty: WebauthnSignCountCloneSummary = {
	verifiedAssertions: -0, regressionDenials: -0, zeroCountAnomalies: 0, compromisedCredentialLatches: 0
};
const unavailable = 'Counter data is unavailable. Please try again later.';
const blocked = 'Some assertions were denied because a positive counter did not increase. This may indicate cloning.';
const compromised = 'Compromised credentials remain blocked.';
const zero = 'Some signature counters unexpectedly returned zero.';
const warnings = [blocked, compromised, zero].join(' ');

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('WebAuthn clone detection', () => {
	it('renders only aggregate counts and announces all concurrent findings', () => {
		const privateRead = vi.fn(() => 'private');
		const data = {
			...summary, get credentialId() { return privateRead(); }, get userId() { return privateRead(); },
			get rpId() { return privateRead(); }, get challenge() { return privateRead(); }
		};
		const { container } = render(Panel, { props: { summary: data } });
		const region = screen.getByRole('region', { name: 'WebAuthn clone detection (signCount)' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Verified assertions', 'Assertions denied for counter regression',
			'Zero-count anomalies', 'Compromised credentials permanently blocked'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '5', '9', '2']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.textContent).toBe(warnings);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(privateRead).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('keeps one live region for unavailable, empty, clear and individual findings', async () => {
		const { rerender } = render(Panel, { props: { summary: null } });
		const status = screen.getByRole('status');
		expect(status.textContent).toBe(unavailable);
		expect(status).toHaveClass('warning');
		await rerender({ summary: empty });
		expect(status.textContent).toBe('No assertion activity or blocked credentials reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ summary: { ...empty, verifiedAssertions: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status.textContent).toBe('No counter anomalies or compromised credentials reported.');
		expect(status).not.toHaveClass('warning');
		await rerender({ summary: { ...empty, zeroCountAnomalies: 1 } });
		expect(status.textContent).toBe(zero);
		expect(status).not.toHaveClass('critical');
		expect(status).toHaveClass('warning');
		await rerender({ summary: { ...empty, regressionDenials: 1 } });
		expect(status.textContent).toBe(blocked);
		expect(status).toHaveClass('critical');
		await rerender({ summary: { ...empty, compromisedCredentialLatches: 1 } });
		expect(status.textContent).toBe(compromised);
		expect(status).toHaveClass('critical');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('withdraws the entire view and action for incomplete, inherited and invalid counts', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			undefined, null, {}, 'private', Object.assign([], summary), Object.assign(() => {}, summary),
			{ ...summary, verifiedAssertions: Number.MAX_SAFE_INTEGER + 1 }, { ...summary, zeroCountAnomalies: false },
			{ ...summary, regressionDenials: '1' }, { ...summary, compromisedCredentialLatches: NaN },
			{ ...summary, regressionDenials: Infinity }, { ...summary, compromisedCredentialLatches: 0.1 }
		];
		for (const field of Object.keys(summary)) {
			const inherited = { ...summary };
			Object.setPrototypeOf(inherited, summary);
			Reflect.deleteProperty(inherited, field);
			invalid.push(inherited, { ...summary, [field]: -1 });
		}
		for (const value of invalid) {
			await rerender({ summary: value as WebauthnSignCountCloneSummary | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status.textContent).toBe(unavailable);
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ summary });
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it('contains a throwing count getter without disclosing its error or a partial snapshot', () => {
		const data = { ...summary, get regressionDenials(): number { throw new Error('private-error'); } };
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expect(screen.getByRole('status').textContent).toBe(unavailable);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-error');
	});

	it.each([
		['verifiedAssertions', 'regressionDenials'],
		['regressionDenials', 'zeroCountAnomalies'],
		['zeroCountAnomalies', 'compromisedCredentialLatches']
	])('rejects a prototype fallback when reading %s deletes %s', (first, later) => {
		const fallback = vi.fn(() => 0);
		const data = { ...summary };
		Object.setPrototypeOf(data, { get [later]() { return fallback(); } });
		const read = vi.fn(() => {
			Reflect.deleteProperty(data, later);
			return 1;
		});
		Object.defineProperty(data, first, { get: read });
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expect(read).toHaveBeenCalledOnce();
		expect(fallback).not.toHaveBeenCalled();
		expect(screen.getByRole('status').textContent).toBe(unavailable);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('reads each counter once, even when switching locales', async () => {
		const data = { ...summary };
		const reads = Object.entries(summary).map(([field, n]) => {
			const read = vi.fn(() => n);
			Object.defineProperty(data, field, { get: read });
			return read;
		});
		render(Panel, { props: { summary: data } });
		setLocale('de');
		await tick();
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1.234', '5', '9', '2']);
		for (const read of reads) expect(read).toHaveBeenCalledOnce();
	});

	it.each([
		['controls and separators', '\u0000\u000c\u0085\u202e\u061c\u2066\u2028\u200b\u2029\u2069\ufeff'],
		['combining grapheme joiner', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs space separators', ' \u00a0\u1680\u2000\u2007\u2009\u202f\u205f\u3000']
	])('strips %s from formatted numbers while preserving punctuation', (_, marks) => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => marks + '1,' + marks + '234' + marks
		);
		render(Panel, { props: { summary } });
		for (const dd of screen.getAllByRole('definition')) {
			expect(dd.textContent).toBe('1,234');
			expect(dd.textContent).not.toMatch(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/u);
		}
	});
});

describe('Refresh counts', () => {
	it('invokes a bare callback once, preserves warnings and focus, redacts errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAccessibleDescription(warnings + ' Refreshing counts…');
		expect(status.textContent).toBe(warnings + ' Refreshing counts…');
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-failure'));
		await expect(task.promise).rejects.toThrow('private-failure');
		await tick();
		expect(status.textContent).toBe(warnings + ' Could not refresh the counts. Please try again.');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status.textContent).toBe(warnings + ' Refresh requested.');
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even when the counters show no warnings', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private'));
		render(Panel, { props: { summary: empty, onRefresh } });
		const status = screen.getByRole('status');
		expect(status).not.toHaveClass('warning');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveClass('warning');
		expect(status.textContent).toBe('No assertion activity or blocked credentials reported. Could not refresh the counts. Please try again.');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).not.toHaveClass('warning');
		expect(status.textContent).toBe('No assertion activity or blocked credentials reported. Refresh requested.');
	});

	it.each(['summary', 'callback', 'withdrawal'])('ignores obsolete feedback after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') {
			await rerender({ summary: null });
			expect(status.textContent).toBe(unavailable);
			await rerender({ summary });
		} else if (change === 'callback') {
			await rerender({ onRefresh: () => next.promise });
		} else {
			await rerender({ summary: { ...summary } });
		}
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('obsolete'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it.each(['summary', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal', async change => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		if (change === 'summary') await first.rerender({ summary: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connectedAtBlur).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});

	it('localizes pending work and synchronous failures in place with formal retry guidance', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => void | Promise<void>>(() => { throw new Error('private'); })
			.mockReturnValueOnce(task.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('WebAuthn-Klonerkennung (signCount)');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		const german = 'Einige Assertions wurden abgelehnt, weil ein positiver Zählerstand nicht gestiegen ist. Das kann auf Klonen hindeuten. '
			+ 'Kompromittierte Anmeldedaten bleiben gesperrt. Einige Signaturzähler meldeten unerwartet den Wert null.';
		expect(status.textContent).toBe(german + ' Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await task.promise;
		await tick();
		await fireEvent.click(button);
		expect(status.textContent).toBe(german + ' Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent).toBe('部分断言因非零计数值未递增而被拒绝，凭据可能已被克隆。已泄露的凭据将保持停用状态。'
			+ '部分签名计数器意外返回了零值。无法刷新统计数据。请您重试。');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(region.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
		await rerender({ summary: null });
		expect(status.textContent).toBe('暂时无法获取计数器数据。请您稍后再试。');
	});
});

describe('Clone detection panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.signcount-clone :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves both touch dimensions', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%', minHeight: 'var(--control-height)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.signcount-clone :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button)?.borderColor).toBe('var(--border-active)');
		expect(style(hover)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps the busy button opaque with a visible border at rest, on hover and on press', () => {
		expect(style('.signcount-clone :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.signcount-clone :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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

	it('preserves the panel boundary and visible focus on the heading and refresh button', () => {
		for (const selector of ['.signcount-clone', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const selector of ['h2:focus', '.signcount-clone :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
	});
});

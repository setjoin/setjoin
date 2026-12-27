import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type ScimWebhookHmacReport } from './ScimWebhookHmacPanel.svelte';
import source from './ScimWebhookHmacPanel.svelte?raw';

const report: ScimWebhookHmacReport = {
	invalidSignatureRejections: 1234, replayNonceBlocks: 5, timestampSkewDenials: 6, latchedSecretRotations: 7
};
const empty: ScimWebhookHmacReport = {
	invalidSignatureRejections: -0, replayNonceBlocks: 0, timestampSkewDenials: -0, latchedSecretRotations: 0
};

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SCIM webhook HMAC verification', () => {
	it('reads each counter once without reading or displaying private webhook fields', () => {
		const extra = vi.fn(() => 'private-value');
		const counter = vi.fn(() => report.invalidSignatureRejections);
		const data = { ...report, signature: 'private-signature', userEmail: 'private-email' };
		Object.defineProperty(data, 'invalidSignatureRejections', { get: counter });
		for (const key of ['webhookUrl', 'secret', 'nonce', 'payload', 'token']) {
			Object.defineProperty(data, key, { enumerable: true, get: extra });
		}
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'SCIM webhook HMAC verification' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(counter).toHaveBeenCalledTimes(1);
		expect(extra).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(4);
		expect(count('Invalid signatures rejected')).toHaveTextContent(/^1,234$/);
		expect(count('Replays blocked for nonce reuse')).toHaveTextContent(/^5$/);
		expect(count('Requests rejected for timestamp skew')).toHaveTextContent(/^6$/);
		expect(count('Latched secret rotations')).toHaveTextContent(/^7$/);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Some SCIM webhooks were rejected. Previous secrets remain blocked after rotation.');
		expect(status.querySelector('dl')).toBeNull();
	});

	it('distinguishes a zero report from each individual denial without summing counters', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No SCIM webhook rejections reported\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const key of ['invalidSignatureRejections', 'replayNonceBlocks', 'timestampSkewDenials']) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(status).toHaveTextContent(/^Some SCIM webhooks were rejected\.$/);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
	});

	it('reports latched rotations separately from rejected webhooks', () => {
		render(Panel, { props: { report: { ...empty, latchedSecretRotations: 2 } } });
		expect(count('Latched secret rotations')).toHaveTextContent(/^2$/);
		expect(screen.getByRole('status')).toHaveTextContent(
			'No SCIM webhook rejections reported. Previous secrets remain blocked after rotation.'
		);
	});

	it('fails closed if an allowed getter throws after the other counters were read', () => {
		const unreadable = Object.defineProperty({ ...report }, 'latchedSecretRotations', {
			get() { throw new Error('private-detail'); }
		});
		const { container } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('SCIM webhook counts are unavailable.');
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('rejects cross-field TOCTOU when an earlier getter deletes a later own property', () => {
		const onRefresh = vi.fn();
		const mutated = Object.assign(Object.create(report), report);
		Object.defineProperty(mutated, 'invalidSignatureRejections', {
			enumerable: true,
			configurable: true,
			get() {
				Reflect.deleteProperty(this, 'latchedSecretRotations');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: mutated as ScimWebhookHmacReport, onRefresh } });
		expect(screen.getByRole('status')).toHaveTextContent('SCIM webhook counts are unavailable.');
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('withdraws all counters and actions when any required own value is missing or unsafe', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, invalidSignatureRejections: 'private-email' }, { ...report, replayNonceBlocks: Infinity },
			{ ...report, timestampSkewDenials: NaN }, { ...report, latchedSecretRotations: false }
		];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 1.5, '0', Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as ScimWebhookHmacReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('SCIM webhook counts are unavailable. Please try again later.');
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('strips control, format, line and paragraph separators and combining grapheme joiners', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u061c\u034f\u202e' + original(n) + '\u2028\u2029\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(count('Invalid signatures rejected')?.textContent).toBe('1,234');
	});

	it('localizes numbers, formal retry guidance and sentence spacing without losing focus', async () => {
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
		expect(count('Abgelehnte ungültige Signaturen')).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(status).toHaveTextContent('abgelehnt. Alte Schlüssel bleiben nach dem Wechsel gesperrt. Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('因签名无效而拒绝的请求数')).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status).toHaveTextContent('部分 SCIM Webhook 请求已被拒绝。密钥轮换后，旧密钥仍处于禁用状态。无法刷新统计信息。请您重试。');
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
		expect(button.querySelector('.scim-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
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
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Some SCIM webhooks were rejected. Previous secrets remain blocked after rotation. Refresh requested.');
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

describe('SCIM webhook panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.scim-hmac :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses the 44px touch target in both dimensions', () => {
		expect(style('.scim-hmac')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.scim-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves heading and button focus and system borders in forced colors', () => {
		for (const selector of ['h2:focus', '.scim-hmac :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.scim-hmac', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.scim-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy text and borders legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.scim-hmac :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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

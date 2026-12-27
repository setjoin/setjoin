import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SubmissionUndoWindowReport } from './SubmissionUndoWindowPanel.svelte';
import source from './SubmissionUndoWindowPanel.svelte?raw';

const report: SubmissionUndoWindowReport = {
	queuedHolds: 1234, cancelledInWindowSaves: 11, releasedSends: 985, lateCancelDenials: 3
};
const empty: SubmissionUndoWindowReport = {
	queuedHolds: 0, cancelledInWindowSaves: 0, releasedSends: 0, lateCancelDenials: 0
};

const clear = 'No late cancellations were denied.';
const denied = 'Some cancellation requests were denied because the undo window had closed.';
const unavailable = 'Undo send counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('JMAP undo send', () => {
	it('reads just the four counters once and omits all message metadata', () => {
		const data = { ...report };
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const privateField = vi.fn(() => { throw new Error('private-detail'); });
		for (const key of ['subject', 'recipients', 'submissionId', 'email', 'sender']) {
			Object.defineProperty(data, key, { enumerable: true, get: privateField });
		}

		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'JMAP undo send' })).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Messages held for undo', 'Sends cancelled within the undo window',
			'Messages released for sending', 'Late cancellation requests denied'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '11', '985', '3']);
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, denied, true);
		expect(status.querySelector('dl')).toBeNull();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private-detail|subject|recipients|submissionId|email|sender|@/i);
	});

	it('announces only late denials as warnings and preserves the status through withdrawal and recovery', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, clear, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const key of Object.keys(report)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			const late = key === 'lateCancelDenials';
			expectStatus(status, late ? denied : clear, late);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ report: null });
		expectStatus(status, unavailable, true);
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, denied, true);
	});

	it('discards partial counts and exception details when the last getter throws', () => {
		const get = vi.fn(() => { throw new Error('sensitive-detail'); });
		const unreadable = Object.defineProperty({ ...report }, 'lateCancelDenials', { get });
		const { container } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive-detail');
	});

	it('prevents cross-field TOCTOU when an earlier getter exposes a prototype fallback', () => {
		const fallback = vi.fn(() => 0);
		const prototype = Object.defineProperty({}, 'lateCancelDenials', { get: fallback });
		const mutating = {
			...report,
			get queuedHolds() {
				Reflect.deleteProperty(this, 'lateCancelDenials');
				return 1;
			}
		};
		Object.setPrototypeOf(mutating, prototype);
		const { container } = render(Panel, { props: { report: mutating, onRefresh: vi.fn() } });
		expect(Object.hasOwn(mutating, 'lateCancelDenials')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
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
			await rerender({ report: value as SubmissionUndoWindowReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, unavailable, true);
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
		render(Panel, { props: { report: { ...report, cancelledInWindowSaves: -0 } } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '0', '985', '3']);
	});

	it('keeps the late denial visible through errors and locale changes without disclosing exceptions', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, denied + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-detail');

		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'JMAP-Versand rückgängig machen' })).toHaveAttribute('lang', 'de');
		expect(count('Zum Widerruf zurückgehaltene Nachrichten')?.textContent).toBe('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus(status, 'Einige Abbruchanfragen wurden nach Ablauf der Frist abgelehnt. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);

		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'JMAP 撤销发送' })).toHaveAttribute('lang', 'zh');
		expect(count('暂缓发送的邮件数')?.textContent).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '部分撤销请求因超过时限而被拒绝。无法刷新统计信息。请您重试。', true);
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('blocks duplicate activation, hides spinner announcements and recovers from a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report: empty, onRefresh } });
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
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, clear + ' Refreshing counts…', false);
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expectStatus(status, clear + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		expect(count('Messages held for undo')?.textContent).toBe('0');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, clear + ' Refresh requested.', false);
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
		expectStatus(status, denied + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, denied + ' Refresh requested.', true);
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

describe('Submission undo window panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.submission-undo :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses the 44px touch target in both dimensions', () => {
		expect(style('.submission-undo')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves heading and button focus and system borders in forced colors', () => {
		for (const selector of ['h2:focus', '.submission-undo :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.submission-undo', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy text and borders legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.submission-undo :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled)?.opacity).toBeFalsy();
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

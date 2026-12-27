import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, {
	type MailTransportRuleDlpHit, type MailTransportRuleDlpReport
} from './MailTransportRuleDlpPanel.svelte';
import source from './MailTransportRuleDlpPanel.svelte?raw';

const held: MailTransportRuleDlpHit = {
	id: 'opaque-42', policyName: 'Payroll', matchCount: 1234, confidence: 'high', action: 'quarantine'
};
const blocked: MailTransportRuleDlpHit = {
	id: 'opaque-43', policyName: 'Finance', matchCount: 3, confidence: 'medium', action: 'block'
};
const notified: MailTransportRuleDlpHit = {
	id: 'opaque-44', policyName: 'Contracts', matchCount: 1, confidence: 'low', action: 'notify'
};
const report = { hits: [held, blocked, notified] };
const css = source.split('<style>')[1].split('</style>')[0];

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Transport rule DLP reports', () => {
	it('pairs the three action badges with their policy, match count and confidence', () => {
		render(Panel, { props: { report } });
		const region = screen.getByRole('region', { name: 'Transport rule DLP hits' });
		expect(region).toHaveClass('panel');
		expect(region).not.toHaveClass('card');
		const panel = within(region);
		expect(panel.getByText(/Matched content is hidden/)).toBeVisible();
		const rows = panel.getAllByRole('listitem');
		expect(rows).toHaveLength(3);
		[
			['Payroll', 'Quarantine', '1,234', 'High'],
			['Finance', 'Block', '3', 'Medium'],
			['Contracts', 'Notify', '1', 'Low']
		].forEach(([name, action, count, confidence], index) => {
			const row = within(rows[index]);
			expect(row.getByRole('heading', { name })).toBeVisible();
			expect(row.getByText(action)).toHaveClass('badge');
			expect(row.getAllByRole('term').map(node => node.textContent)).toEqual(['Matches', 'Confidence']);
			expect(row.getAllByRole('definition').map(node => node.textContent)).toEqual([count, confidence]);
		});
		expect(panel.queryByRole('button')).toBeNull();
	});

	it('isolates policy names and never exposes evidence, unknown fields or review keys in the DOM', async () => {
		const secret = 'private-matched-text';
		const hit = {
			...held, policyName: '\u202eرواتب\u2069\u0000\u0085\u200f\u2028\u2029 <em>',
			snippet: secret, rawMatch: secret, evidence: { value: secret }
		};
		const snapshot = { hits: [hit], matchedText: secret };
		const onReviewQuarantine = vi.fn();
		const { container } = render(Panel, { props: { report: snapshot, onReviewQuarantine } });
		const label = screen.getByText('رواتب <em>');
		expect(label.tagName).toBe('BDI');
		expect(label).toHaveAttribute('dir', 'auto');
		expect(container.querySelector('em')).toBeNull();
		expect(label.textContent).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
		expect(container.innerHTML).not.toMatch(/\p{Bidi_Control}/u);
		expect(container.innerHTML).not.toContain(secret);
		expect(container.innerHTML).not.toContain(held.id);
		await fireEvent.click(screen.getByRole('button', { name: 'Review quarantine رواتب <em>' }));
		expect(onReviewQuarantine.mock.calls).toEqual([[held.id]]);
	});

	it('withdraws stale results on null and distinguishes a valid empty report', async () => {
		const view = render(Panel, { props: { report, onReviewQuarantine: vi.fn() } });
		const style = document.createElement('style');
		style.textContent = css;
		view.container.append(style);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toBeEmptyDOMElement();
		expect(status).toBeVisible();
		const button = screen.getByRole('button');
		button.focus();
		await view.rerender({ report: null });
		expect(screen.getByRole('alert')).toHaveTextContent('The DLP report is unavailable.');
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toBeEmptyDOMElement();
		await view.rerender({ report: { hits: [] } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No DLP policies matched.');
		expect(screen.queryByRole('alert')).toBeNull();
		await view.rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toBeEmptyDOMElement();
		expect(status).toBeVisible();
	});

	it.each([
		['missing hits', {}],
		['non-array hits', { hits: 'private-value' }],
		['null row', { hits: [held, null] }],
		['duplicate key', { hits: [held, { ...blocked, id: held.id }] }],
		['ambiguous key', { hits: [held, { ...blocked, id: 'id\u202e' }] }],
		['oversized key', { hits: [{ ...held, id: 'x'.repeat(129) }] }],
		['blank label', { hits: [{ ...held, policyName: ' \u2066\n' }] }],
		['oversized label', { hits: [{ ...held, policyName: 'x'.repeat(257) }] }],
		['unknown confidence', { hits: [held, { ...blocked, confidence: 'private-value' }] }],
		['unknown action', { hits: [held, { ...blocked, action: 'constructor' }] }],
		['oversized report', { hits: Array.from({ length: 201 }, (_, i) => ({ ...held, id: String(i) })) }]
	] as const)('fails closed for %s', (_, invalid) => {
		const { container } = render(Panel, { props: {
			report: invalid as unknown as MailTransportRuleDlpReport, onReviewQuarantine: vi.fn()
		} });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-value');
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '2'])(
		'rejects invalid match count %s without showing a partial report', matchCount => {
			const invalid = { hits: [held, { ...blocked, matchCount }] };
			render(Panel, { props: { report: invalid as MailTransportRuleDlpReport } });
			expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
			expect(screen.queryByRole('list')).toBeNull();
		}
	);

	it('switches formal copy, counts and accessible names in place', async () => {
		render(Panel, { props: { report, onReviewQuarantine: vi.fn() } });
		const panel = screen.getByRole('region');
		expect(panel).toHaveAttribute('lang', 'en');
		const button = screen.getByRole('button', { name: 'Review quarantine Payroll' });
		button.focus();
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(screen.getByText(/Sie sehen/)).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(screen.getByText('Hoch')).toBeVisible();
		expect(screen.getByRole('button', { name: 'Quarantäne prüfen Payroll' })).toHaveFocus();
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(screen.getByText(/您可以查看/)).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(screen.getByText('隔离')).toBeVisible();
		expect(screen.getByRole('button', { name: '查看隔离邮件 Payroll' })).toHaveFocus();
	});
});

describe('Quarantine review', () => {
	it('forgets a removed action even if its blur handler never runs', async () => {
		const { container, rerender } = render(Panel, { props: { report, onReviewQuarantine: vi.fn() } });
		const outside = document.createElement('button');
		container.append(outside);
		const action = screen.getByRole('button', { name: 'Review quarantine Payroll' });
		action.addEventListener('blur', event => event.stopImmediatePropagation(), { capture: true });
		action.focus();
		await rerender({ report: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		outside.focus();
		await rerender({ report: { hits: [blocked] } });
		expect(outside).toHaveFocus();
	});

	it('keeps review failures local and follows the focused policy when the report changes', async () => {
		const second = { ...held, id: 'second', policyName: 'Planning' };
		const onReviewQuarantine = vi.fn((id: string) => {
			if (id === held.id) throw new Error('private detail');
		});
		const view = render(Panel, { props: { report: { hits: [held, second] }, onReviewQuarantine } });
		await fireEvent.click(screen.getByRole('button', { name: 'Review quarantine Payroll' }));
		const button = screen.getByRole('button', { name: 'Review quarantine Planning' });
		button.focus();
		await fireEvent.click(button);
		expect(onReviewQuarantine.mock.calls).toEqual([[held.id], [second.id]]);
		expect(within(screen.getAllByRole('listitem')[0]).getByRole('alert')).toBeVisible();
		expect(within(screen.getAllByRole('listitem')[1]).queryByRole('alert')).toBeNull();
		await view.rerender({ report: { hits: [second, held] } });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('button', { name: 'Review quarantine Planning' })).toHaveFocus();
		await view.rerender({ report: { hits: [held] } });
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
	});

	it('only offers review for quarantine and retains focus while suppressing repeat activation', async () => {
		let finish!: () => void;
		const request = new Promise<void>(resolve => { finish = resolve; });
		const onReviewQuarantine = vi.fn(() => request);
		const view = render(Panel, { props: { report, onReviewQuarantine } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Opening quarantine');
		await view.rerender({ report: { hits: [{ ...held }] } });
		await fireEvent.click(button);
		expect(onReviewQuarantine.mock.calls).toEqual([[held.id]]);
		finish();
		await waitFor(() => expect(button).toHaveAttribute('aria-disabled', 'false'));
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toBeEmptyDOMElement();
	});

	it.each(['report withdrawal', 'handler swap'])('retires a pending review on %s, even for a reused ID', async change => {
		const first = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onReviewQuarantine = vi.fn().mockReturnValueOnce(first.promise);
		const { rerender } = render(Panel, { props: { report, onReviewQuarantine } });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('button')).toHaveAttribute('aria-disabled', 'true');

		const review = change === 'handler swap' ? vi.fn() : onReviewQuarantine;
		review.mockReturnValueOnce(next.promise);
		if (change === 'report withdrawal') {
			await rerender({ report: null });
			await rerender({ report: { hits: [{ ...held }] } });
		} else {
			await rerender({ onReviewQuarantine: review });
		}
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		await fireEvent.click(button);
		expect(review).toHaveBeenLastCalledWith(held.id);
		first.reject(new Error('retired review'));
		await expect(first.promise).rejects.toThrow('retired review');
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Opening quarantine');
		next.resolve();
		await next.promise;
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('uses a generic error and never carries a rejected review into a replacement report', async () => {
		let reject!: (error: Error) => void;
		const request = new Promise<void>((_, fail) => { reject = fail; });
		const reason = new Error('private callback detail');
		const onReviewQuarantine = vi.fn().mockRejectedValueOnce(reason).mockReturnValueOnce(request);
		const view = render(Panel, { props: { report, onReviewQuarantine } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(screen.getByRole('alert')).toHaveTextContent('Could not open quarantine');
		expect(view.container.innerHTML).not.toContain(reason.message);
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		await view.rerender({ report: { hits: [{ ...held, matchCount: 9 }] } });
		reject(reason);
		await waitFor(() => expect(screen.getByRole('status')).toBeEmptyDOMElement());
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByText('9')).toBeVisible();
		expect(button).toHaveFocus();
		await view.rerender({ onReviewQuarantine: undefined });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
	});

	it('wraps controls, sizes both touch dimensions and uses system colors for high contrast', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(css);
		const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
		function style(selector: string, condition?: string) {
			const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		const button = '.review :global(button)';
		const forced = '(forced-colors: active)';
		expect(style('.panel')).toMatchObject({
			background: 'var(--surface-card)', border: '1px solid var(--border-default)',
			borderRadius: 'var(--radius-md)', padding: 'var(--space-5)'
		});
		for (const selector of ['.details header > :global(span)', button]) {
			expect(style(selector)).toMatchObject({
				height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', fontSize: 'var(--text-sm)'
			});
		}
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		for (const selector of ['h2:focus-visible', '.review :global(button:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		for (const selector of ['.panel', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		const hover = '.review :global(button[aria-disabled="true"]:hover)';
		expect(style(hover, '(forced-colors: none)')).toMatchObject({
			background: 'var(--surface-card)', borderColor: 'var(--border-default)'
		});
		for (const selector of ['.review :global(button[aria-disabled="true"])', hover]) {
			const disabled = style(selector, forced);
			expect(disabled?.background).toMatch(/^ButtonFace$/i);
			expect(disabled?.color).toMatch(/^GrayText$/i);
			expect(disabled?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});

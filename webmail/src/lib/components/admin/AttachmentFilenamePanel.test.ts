import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type AttachmentFilenameReport } from './AttachmentFilenamePanel.svelte';
import source from './AttachmentFilenamePanel.svelte?raw';

const report: AttachmentFilenameReport = {
	traversalBlocks: 1234, bidiSpoofingDenials: 19, doubleExtensionBlocks: 7, reservedNameRefusals: 2
};
const empty: AttachmentFilenameReport = {
	traversalBlocks: -0, bidiSpoofingDenials: 0, doubleExtensionBlocks: -0, reservedNameRefusals: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Attachment filename blocks', () => {
	it('reads only aggregate counters, once each, and associates each reason with its own count', () => {
		const privateField = vi.fn(() => 'private-metadata');
		const read = vi.fn(() => report.bidiSpoofingDenials);
		const data = {
			...report,
			get bidiSpoofingDenials() { return read(); },
			get filename() { return privateField(); },
			get messageId() { return privateField(); },
			get subject() { return privateField(); },
			get email() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Attachment filename blocks' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => [
			term.textContent, term.nextElementSibling?.textContent
		])).toEqual([
			['Path traversal', '1,234'],
			['Bidirectional text spoofing (RTLO and other bidi controls)', '19'],
			['Executable files with double extensions', '7'],
			['Reserved names', '2']
		]);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Filename checks blocked attachments');
		expect(read).toHaveBeenCalledOnce();
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-metadata');
	});

	it('distinguishes zero counts from a single active reason without summing the counts', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No filename blocks reported\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const key of Object.keys(report)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(status).toHaveTextContent('Filename checks blocked attachments');
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
	});

	it('isolates formatted counts and removes controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '19', '7', '2']);
	});

	it.each(Object.keys(report))('rejects missing, inherited and negative values for %s', async key => {
		const incomplete = { ...report };
		Reflect.deleteProperty(incomplete, key);
		const inherited = Object.setPrototypeOf({ ...incomplete }, report);
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		for (const value of [incomplete, inherited, { ...report, [key]: -1 }]) {
			await rerender({ report: value });
			expect(screen.getByRole('status')).toHaveTextContent('The filename report is unavailable.');
			expect(container.querySelector('dl, button')).toBeNull();
		}
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, traversalBlocks: '1' },
		{ ...report, bidiSpoofingDenials: NaN }, { ...report, doubleExtensionBlocks: Infinity },
		{ ...report, reservedNameRefusals: 0.5 }, { ...report, traversalBlocks: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, bidiSpoofingDenials: false }, { ...report, doubleExtensionBlocks: null }
	].map(value => ({ value })))('withdraws the entire report and action for malformed input %#', async ({ value }) => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as AttachmentFilenameReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^The filename report is unavailable\. Please try again later\.$/);
		expect(container.querySelector('dl, button')).toBeNull();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('fails closed without disclosing the exception when an allowed counter getter throws', () => {
		const data = {
			...report,
			get doubleExtensionBlocks(): number { throw new Error('private-details'); }
		};
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('The filename report is unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-details');
	});

	it('relocalizes counts and formal error guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-details'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(region.innerHTML).not.toContain('private-details');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Ausführbare Dateien mit doppelter Dateiendung');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es später erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('双向文本欺骗（RTLO 等双向控制字符）');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('拦截了附件。无法刷新报告。请您稍后再试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('暂时无法获取文件名拦截报告。请您稍后再试。');
	});
});

describe('Attachment filename report refresh', () => {
	it('prevents duplicate requests, keeps focus, redacts errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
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
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.filename-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing report…');
		task.reject(new Error('private-details'));
		await expect(task.promise).rejects.toThrow('private-details');
		await tick();
		expect(status).toHaveTextContent('Could not refresh the report. Please try again later.');
		expect(container.innerHTML).not.toContain('private-details');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(status).not.toHaveTextContent('Could not refresh');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('ignores late completion after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else await rerender({ onRefresh: () => next.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('stale'));
		else old.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing report…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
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

describe('Attachment filename panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.attachment-filename :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.filename-spinner')?.display).toBe('inline-flex');
		expect(style('.attachment-filename')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.attachment-filename')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.attachment-filename :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		for (const state of ['', ':hover', ':active']) {
			const selector = '.attachment-filename :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			if (state) expect(style(selector)).toBeUndefined();
			else expect(style(selector)?.cssText).toBe('cursor: wait;');
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: ''
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('shows keyboard and programmatic focus and preserves status contrast in forced colors', () => {
		for (const selector of ['h2:focus', '.attachment-filename :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.attachment-filename', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.filename-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});

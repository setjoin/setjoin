import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type ImapQuotaReport } from './ImapQuotaStatusPanel.svelte';
import source from './ImapQuotaStatusPanel.svelte?raw';

const root = { usedKiB: 1536, limitKiB: 2048 };
const report: ImapQuotaReport = {
	roots: [root], deniedUserSetQuota: 1234, crossTenantBlocks: 17, i64CeilingWarnings: 0
};
const max = '9223372036854775807';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('IMAP quota status', () => {
	it('projects only anonymous storage rows and the three server counters', () => {
		const data = {
			...report, mailboxId: 97531468, address: 'private@example.invalid',
			roots: [{ ...root, name: 'private@example.invalid', mailboxId: 97531468, tenant: 'private' }]
		};
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'IMAP quota status' })).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('GETQUOTA storage used / limit (KiB)');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Denied user SETQUOTA attempts', 'Blocked cross-tenant requests', 'i64::MAX warnings', 'Quota root 1'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual([
			'1,234', '17', '0', '1,536 / 2,048', '75%'
		]);
		expect(container.innerHTML).not.toMatch(/private|@|97531468|97,531,468/);
		expect(container.querySelectorAll('bdi[dir="auto"]')).toHaveLength(7);
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent(/^All roots are below quota\.$/);
	});

	it('keeps the exact signed ceiling distinct from one unit below it and warns on usage or limit', async () => {
		const below = '9223372036854775806';
		const { rerender } = render(Panel, { props: { report: { ...report, roots: [
			{ usedKiB: below, limitKiB: max }, { usedKiB: 1, limitKiB: below }
		] } } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('below quota. Please check the storage values for possible overflow at i64::MAX.');
		expect(screen.getByText('At i64::MAX')).toBeVisible();
		expect(screen.getByText('99.9%')).toBeVisible();
		expect(screen.getByText('<0.1%')).toBeVisible();
		expect(screen.getByText('9,223,372,036,854,775,807')).toBeVisible();
		expect(screen.getAllByText('9,223,372,036,854,775,806')).toHaveLength(2);
		await rerender({ report: { ...report, roots: [{ usedKiB: max, limitKiB: below }] } });
		expect(screen.getByText('Over quota')).toBeVisible();
		expect(screen.getByText('At i64::MAX')).toBeVisible();
		expect(status).toHaveTextContent('at or over quota. Please check');
	});

	it('shows hard zero limits, exact fills and overages without dividing by zero or clipping usage', () => {
		render(Panel, { props: { report: { ...report, roots: [
			{ usedKiB: -0, limitKiB: -0 }, { usedKiB: 7, limitKiB: 0 }, { usedKiB: 5, limitKiB: 5 }
		] } } });
		expect(screen.getAllByRole('definition').slice(3).map(dd => dd.textContent)).toEqual([
			'0 / 0', 'Zero limit', '7 / 0', 'Over quota', '5 / 5', '100%'
		]);
		expect(screen.getByRole('status')).toHaveTextContent('at or over quota.');
	});

	it('distinguishes unavailable, empty and zero counts and keeps historical warnings independent', async () => {
		const { rerender, container } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/unavailable/);
		expect(container.querySelector('button, dl, h3')).toBeNull();
		const empty = { roots: [], deniedUserSetQuota: -0, crossTenantBlocks: -0, i64CeilingWarnings: -0 };
		await rerender({ report: empty });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^No quota roots\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0']);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		await rerender({ report: { ...empty, i64CeilingWarnings: 3 } });
		expect(status).toHaveTextContent('No quota roots. Please check');
		expect(screen.getByText('3')).toBeVisible();
	});

	it('withholds the whole report and action on malformed counters, roots or inherited data', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		await rerender({ report: { ...report, roots: Array(64).fill(root) } });
		expect(screen.getAllByRole('term')).toHaveLength(67);
		const invalid: unknown[] = [
			{}, Object.assign([], report), Object.create(report), { ...report, roots: null },
			{ ...report, roots: { 0: root, length: 1 } }, { ...report, roots: Array(65).fill(root) },
			{ ...report, roots: new Array(1) }, { ...report, deniedUserSetQuota: 1.5 },
			{ ...report, crossTenantBlocks: '2' }, { ...report, i64CeilingWarnings: NaN },
			{ ...report, deniedUserSetQuota: Number.MAX_SAFE_INTEGER + 1 }
		];
		for (const key of Object.keys(report)) {
			const inherited = { ...report };
			Reflect.deleteProperty(inherited, key);
			Object.setPrototypeOf(inherited, report);
			invalid.push(inherited, { ...report, [key]: -1 });
		}
		for (const badRoot of [null, {}, Object.create(root), Object.assign([], root), { usedKiB: 1 }]) {
			invalid.push({ ...report, roots: [root, badRoot] });
		}
		for (const bad of [-1, 0.5, Infinity, Number(max), null, '01', '1e3', '1\u202e2', '1\n',
			'9223372036854775808', '9'.repeat(100), 'private@example.invalid']) {
			for (const key of ['usedKiB', 'limitKiB']) {
				invalid.push({ ...report, roots: [root, { ...root, [key]: bad }] });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as ImapQuotaReport });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(/unavailable/);
			expect(container.querySelector('dl, h3, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('strips controls, directional marks, separators and combining grapheme joiners from formatted values', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u0000\u0085\u202e1\u034f2\u2028\u2029\u2069\ufeff\u200b'
		);
		const { container } = render(Panel, { props: { report } });
		expect(Array.from(container.querySelectorAll('bdi[dir="auto"]'), el => el.textContent)).toEqual(Array(7).fill('12'));
	});

	it('switches language, number formatting and formal retry guidance without losing focus or warnings', async () => {
		const onRefresh = () => { throw new Error('private'); };
		render(Panel, { props: { report: { ...report, i64CeilingWarnings: 1 }, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('i64::MAX. Could not refresh the status. Please try again.');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByText('1.234')).toBeVisible();
		expect(status).toHaveTextContent('Limit. Prüfen Sie');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(status).toHaveTextContent('上限。请您检查');
		expect(status).toHaveTextContent('风险。无法刷新状态。请您重试。');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
	});
});

describe('IMAP quota refresh', () => {
	it('guards duplicate clicks, retains focus, redacts errors and permits retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(status).toHaveTextContent('Refreshing status…');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		task.reject(new Error('private@example.invalid'));
		await expect(task.promise).rejects.toThrow('private');
		await tick();
		expect(status).toHaveTextContent('Please try again.');
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh complete.');
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'report', 'withdrawal'])('fences obsolete results after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ report: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ report: { ...report } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') {
			old.resolve();
			await old.promise;
		} else {
			old.reject(new Error('obsolete'));
			await expect(old.promise).rejects.toThrow('obsolete');
		}
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status…');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refresh complete.');
	});

	it.each(['callback', 'report'])('blurs before disconnect on %s loss and only moves focus locally', async loss => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const panel = within(first.container);
		const other = within(render(Panel, { props }).container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(loss === 'callback' ? { onRefresh: undefined } : { report: null });
		expect(connected).toEqual([true]);
		expect(button.isConnected).toBe(false);
		expect(heading).toHaveFocus();
		await first.rerender(props);
		const outside = other.getByRole('button');
		outside.focus();
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		expect(panel.getByRole('status').id).not.toBe(other.getByRole('status').id);
	});
});

describe('IMAP quota panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.imap-quota :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps narrow content, preserves touch targets and strengthens enabled hover borders', () => {
		expect(style('.imap-quota')).toMatchObject({ minWidth: '0px', gridTemplateColumns: 'minmax(0, 1fr)' });
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.imap-quota :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps programmatic heading focus and button focus visible in both color modes', () => {
		for (const selector of ['h2:focus', '.imap-quota :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.imap-quota', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.quota-dot')?.verticalAlign).toBe('middle');
		expect(style('.quota-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps a wait cursor and overrides shared hover and active states while busy', () => {
		expect(style('.imap-quota :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.imap-quota :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});

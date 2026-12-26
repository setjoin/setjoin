import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import panelSource from './ExchangeImpersonationPolicyPanel.svelte?raw';
import ExchangeImpersonationPolicyPanel, {
	type ExchangeImpersonationScope
} from './ExchangeImpersonationPolicyPanel.svelte';

const ou: ExchangeImpersonationScope = {
	id: 'assignment-1',
	actor: 'sync@example.test',
	scopeType: 'ou',
	target: 'OU=Support,DC=example,DC=test',
	excludeAdmins: true,
	status: 'active'
};
const filter: ExchangeImpersonationScope = {
	...ou,
	id: 'assignment-2',
	scopeType: 'mailbox_filter',
	target: "Department -eq 'Sales'",
	excludeAdmins: false
};
const revoked: ExchangeImpersonationScope = { ...filter, id: 'assignment-3', status: 'revoked' };

function mountPanel() {
	const onRevoke = vi.fn<(id: string) => Promise<void>>().mockResolvedValue(undefined);
	const props = { scopes: [ou, filter, revoked], readOnly: false, onRevoke };
	return { ...render(ExchangeImpersonationPolicyPanel, props), props, onRevoke };
}

const trigger = () => screen.getByRole('button', { name: /^Revoke .*assignment-2$/ });
const confirmButton = () => within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke' });

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('ExchangeImpersonationPolicyPanel', () => {
	it('wraps zoomed actions and preserves focus, borders and disabled states in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, forced?: 'none' | 'active') {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === `(forced-colors: ${forced})`);
			const rules = forced ? media?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		expect(style('.policy :global(button.sj-btn)')).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal'
		});
		for (const selector of ['h2:focus-visible', '.policy :global(button:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, 'none')).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, 'active')).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		expect(style('.policy', 'active')?.border).toBe('1px solid buttonborder');
		expect(style('.policy :global(button.sj-btn:disabled)', 'active')).toMatchObject({
			color: 'graytext', borderColor: 'graytext', opacity: '1'
		});
	});

	it('identifies each assignment, including the scope and admin exclusion for a repeated actor', () => {
		mountPanel();
		const panel = screen.getByRole('region', { name: 'ApplicationImpersonation scopes' });
		const rows = within(panel).getAllByRole('listitem');
		expect(rows).toHaveLength(3);
		const first = within(rows[0]);
		expect(Array.from(rows[0].querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual([ou.actor, ou.target, ou.id]);
		for (const label of [ou.actor, 'Organizational unit (OU)', ou.target, 'Admins excluded', 'Active']) {
			expect(first.getByText(label)).toBeVisible();
		}
		const second = within(rows[1]);
		for (const label of [filter.actor, 'Mailbox filter', filter.target, 'Admins not excluded', 'Active']) {
			expect(second.getByText(label)).toBeVisible();
		}
		expect(trigger()).toHaveAccessibleName(
			`Revoke — ${filter.actor} — Mailbox filter — ${filter.target} — ${filter.id}`
		);
		expect(trigger()).toHaveAttribute('aria-haspopup', 'dialog');
		expect(within(rows[2]).getByText('Revoked')).toBeVisible();
		expect(within(rows[2]).queryByRole('button')).toBeNull();
	});

	it('distinguishes an empty snapshot from unavailable data', async () => {
		const { props, rerender } = mountPanel();
		await rerender({ ...props, scopes: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No impersonation scopes');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ ...props, scopes: null });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['duplicate ID with different details', [ou, { ...filter, id: ou.id }]],
		['unknown scope type', [ou, { ...filter, scopeType: 'all' }]],
		['unknown status', [ou, { ...filter, status: 'pending' }]],
		['non-boolean exclusion', [ou, { ...filter, excludeAdmins: 'false' }]],
		['missing actor', [ou, { ...filter, actor: undefined }]],
		['blank target', [ou, { ...filter, target: '  ' }]],
		['padded ID', [ou, { ...filter, id: ' assignment-1' }]],
		['direction override', [ou, { ...filter, actor: 'sync\u202e@example.test' }]],
		['oversized filter', [ou, { ...filter, target: 'x'.repeat(4097) }]],
		['null row', [ou, null]],
		['sparse array', Array<ExchangeImpersonationScope>(1)],
		['non-array', { scopes: [ou] }]
	] as const)('rejects the entire snapshot for %s', (_, invalid) => {
		render(ExchangeImpersonationPolicyPanel, {
			scopes: invalid as unknown as ExchangeImpersonationScope[], readOnly: false, onRevoke: vi.fn()
		});
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByText(ou.actor)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('requires explicit write access and a handler', async () => {
		const { rerender } = render(ExchangeImpersonationPolicyPanel, { scopes: [ou], onRevoke: vi.fn() });
		expect(screen.getByText(/cannot revoke/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ scopes: [ou], readOnly: false, onRevoke: undefined });
		expect(screen.getByText(ou.actor)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('shows the exact scope and restores focus on Escape or cancellation without sending an intent', async () => {
		const { onRevoke } = mountPanel();
		const button = trigger();
		button.focus();
		await fireEvent.click(button);
		const dialog = screen.getByRole('dialog', { name: 'Revoke this scope?' });
		expect(dialog).toHaveFocus();
		expect(Array.from(dialog.querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual([filter.actor, filter.target, filter.id]);
		for (const label of [filter.actor, filter.id, filter.target, 'Mailbox filter', 'Admins not excluded']) {
			expect(within(dialog).getByText(label)).toBeVisible();
		}
		expect(dialog).toHaveTextContent('Other assignments will stay in effect');
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button).toHaveFocus();
		expect(onRevoke).not.toHaveBeenCalled();
	});

	it('emits only the confirmed ID once, leaving the status to the parent', async () => {
		const { onRevoke, props, rerender } = mountPanel();
		const pending = Promise.withResolvers<void>();
		onRevoke.mockReturnValueOnce(pending.promise);
		await fireEvent.click(trigger());
		await fireEvent.click(confirmButton());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Requesting revocation');
		for (const button of screen.getAllByRole('button')) expect(button).toBeDisabled();
		await fireEvent.click(trigger());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onRevoke).toHaveBeenCalledExactlyOnceWith(filter.id);
		pending.resolve();
		await pending.promise;
		await tick();
		const row = within(screen.getAllByRole('listitem')[1]);
		expect(row.getByRole('status')).toHaveTextContent('Revocation requested');
		expect(row.getByText('Active')).toBeVisible();
		expect(row.queryByRole('button')).toBeNull();
		expect(screen.getByRole('button', { name: /assignment-1/ })).toBeEnabled();
		await rerender({ ...props, scopes: [ou, { ...filter, status: 'revoked' }] });
		expect(screen.queryByRole('status')).toBeNull();
		expect(screen.getByText('Revoked')).toBeVisible();
		expect(screen.getAllByRole('button')).toHaveLength(1);
	});

	it.each(['read-only', 'handler', 'snapshot'])('retires a pending revocation on a %s change', async change => {
		const { onRevoke, props, rerender } = mountPanel();
		const pending = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		onRevoke.mockReturnValueOnce(pending.promise);
		const other = screen.getByRole('button', { name: /assignment-1/ });
		await fireEvent.click(trigger());
		await fireEvent.click(other);
		expect(screen.getByRole('dialog')).toHaveTextContent(filter.id);
		await fireEvent.click(confirmButton());
		expect(onRevoke).toHaveBeenCalledExactlyOnceWith(filter.id);

		expect(screen.getByRole('list')).toHaveAttribute('aria-busy', 'true');
		const replacement = change === 'handler' ? vi.fn() : onRevoke;
		replacement.mockReturnValueOnce(next.promise);
		if (change === 'read-only') {
			await rerender({ ...props, readOnly: true });
			expect(screen.getByRole('list')).toHaveAttribute('aria-busy', 'false');
			expect(screen.queryByRole('button')).toBeNull();
		}
		await rerender({ ...props, onRevoke: replacement, scopes: change === 'snapshot' ? [filter] : props.scopes });
		expect(screen.getByRole('list')).toHaveAttribute('aria-busy', 'false');
		expect(screen.queryByRole('status')).toBeNull();
		expect(trigger()).toBeEnabled();
		await fireEvent.click(trigger());
		await fireEvent.click(confirmButton());
		expect(replacement).toHaveBeenCalledTimes(change === 'handler' ? 1 : 2);
		expect(replacement).toHaveBeenLastCalledWith(filter.id);
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('list')).toHaveAttribute('aria-busy', 'true');
		expect(trigger()).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Requesting revocation');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('list')).toHaveAttribute('aria-busy', 'false');
		expect(screen.getByRole('status')).toHaveTextContent('Revocation requested');
	});

	it('retires confirmation on scope replacement, invalid data, handler changes and lost access', async () => {
		const { props, onRevoke, rerender } = mountPanel();
		const replacement = vi.fn();
		for (const change of [
			{ scopes: [ou, { ...filter, target: 'Department -eq "HR"' }] },
			{ scopes: [ou, { ...filter, status: 'revoked' as const }] },
			{ scopes: [filter, filter] },
			{ scopes: null },
			{ onRevoke: replacement },
			{ readOnly: true }
		]) {
			await fireEvent.click(trigger());
			expect(screen.getByRole('dialog')).toBeVisible();
			await rerender({ ...props, ...change });
			expect(screen.queryByRole('dialog')).toBeNull();
			await rerender(props);
			expect(screen.queryByRole('dialog')).toBeNull();
		}
		expect(onRevoke).not.toHaveBeenCalled();
		expect(replacement).not.toHaveBeenCalled();
	});

	it('revalidates the reviewed scope even when the source changes without a rerender', async () => {
		const { props, onRevoke } = mountPanel();
		await fireEvent.click(trigger());
		const button = confirmButton();
		props.scopes[1] = { ...filter, excludeAdmins: true };
		await fireEvent.click(button);
		expect(onRevoke).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('allows retry after failure and discards errors arriving after a snapshot change', async () => {
		const { onRevoke, props, rerender } = mountPanel();
		onRevoke.mockRejectedValueOnce(new Error('private detail'));
		await fireEvent.click(trigger());
		await fireEvent.click(confirmButton());
		expect(screen.getByRole('alert')).toHaveTextContent('Could not request revocation');
		expect(screen.queryByText(/private detail/)).toBeNull();
		expect(trigger()).toBeEnabled();
		const pending = Promise.withResolvers<void>();
		onRevoke.mockReturnValueOnce(pending.promise);
		await fireEvent.click(trigger());
		await fireEvent.click(confirmButton());
		await rerender({ ...props, scopes: [ou] });
		pending.reject(new Error('late failure'));
		await expect(pending.promise).rejects.toThrow('late failure');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('updates labels and the open dialog when the locale changes', async () => {
		const { onRevoke } = mountPanel();
		await fireEvent.click(trigger());
		for (const [language, title, type, exclusion, active, cancel] of [
			['zh', '撤销此作用域？', '邮箱筛选器', '未排除管理员', '生效中', '取消'],
			['de', 'Diesen Bereich widerrufen?', 'Postfachfilter', 'Administratoren nicht ausgeschlossen', 'Aktiv', 'Abbrechen']
		] as const) {
			setLocale(language);
			await tick();
			const dialog = within(screen.getByRole('dialog', { name: title }));
			for (const label of [type, exclusion, active, filter.target]) expect(dialog.getByText(label)).toBeVisible();
			expect(dialog.getByRole('button', { name: cancel })).toBeVisible();
		}
		expect(onRevoke).not.toHaveBeenCalled();
	});
});

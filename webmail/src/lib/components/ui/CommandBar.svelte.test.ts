import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { createRawSnippet, tick } from 'svelte';
import { hasActiveEscapeLayer, registerEscapeLayer } from '$lib/actions/focusTrap';
import { setLocale } from '$lib/i18n';
import CommandBar from './CommandBar.svelte';
import Dialog from './Dialog.svelte';
import type { CommandBarItem } from './commandBar';

function makeItems(overrides: Partial<CommandBarItem>[] = []): CommandBarItem[] {
	const base: CommandBarItem[] = [
		{ id: 'new', label: 'New', kind: 'button', variant: 'primary', priority: 10, width: 72, onclick: vi.fn() },
		{ id: 'sep1', label: 'Separator', kind: 'separator', width: 9 },
		{ id: 'archive', label: 'Archive', kind: 'button', variant: 'secondary', priority: 8, width: 80, onclick: vi.fn() },
		{ id: 'disabled', label: 'Locked', kind: 'button', variant: 'secondary', priority: 7, width: 80, disabled: true, onclick: vi.fn() },
		{ id: 'mute', label: 'Mute', kind: 'button', variant: 'secondary', priority: 2, width: 72, onclick: vi.fn() },
		{ id: 'rule', label: 'Create rule', kind: 'button', variant: 'secondary', priority: 1, width: 96, onclick: vi.fn() }
	];
	return base.map((b, i) => ({ ...b, ...(overrides[i] ?? {}) }));
}

function dropdownCommand(kind: 'menu' | 'split'): CommandBarItem {
	const options = [{ id: 'one', label: 'One' }, { id: 'two', label: 'Two' }];
	return kind === 'menu'
		? { id: 'menu', kind, label: 'Options', menuItems: options }
		: { id: 'split', kind, label: 'Send', menuLabel: 'Options', splitItems: options };
}

describe('CommandBar', () => {
	beforeEach(() => {
		setLocale('en');
	});

	it('renders role="toolbar" with aria-label and exactly one Tab stop (tabindex=0)', () => {
		render(CommandBar, {
			props: {
				label: 'Message actions',
				items: makeItems(),
				maxVisibleWidth: 800
			}
		});

		const toolbar = screen.getByRole('toolbar', { name: 'Message actions' });
		expect(toolbar).toBeInTheDocument();

		const buttons = screen.getAllByRole('button');
		const tabStops = buttons.filter((b) => b.getAttribute('tabindex') === '0');
		const nonTabStops = buttons.filter((b) => b.getAttribute('tabindex') === '-1');
		expect(tabStops).toHaveLength(1);
		expect(tabStops[0]).toHaveAccessibleName('New');
		expect(nonTabStops).toHaveLength(buttons.length - 1);
	});

	it('moves focus and roving tabindex with ArrowRight, ArrowLeft, Home, End, skipping disabled and separators', async () => {
		render(CommandBar, {
			props: {
				label: 'Message actions',
				items: makeItems(),
				maxVisibleWidth: 800
			}
		});

		const btnNew = screen.getByRole('button', { name: 'New' });
		const btnArchive = screen.getByRole('button', { name: 'Archive' });
		const btnMute = screen.getByRole('button', { name: 'Mute' });
		const btnRule = screen.getByRole('button', { name: 'Create rule' });

		btnNew.focus();
		expect(btnNew).toHaveFocus();

		// Skips separator -> Archive
		await fireEvent.keyDown(btnNew, { key: 'ArrowRight' });
		expect(btnArchive).toHaveFocus();
		expect(btnArchive).toHaveAttribute('tabindex', '0');
		expect(btnNew).toHaveAttribute('tabindex', '-1');

		// Skips disabled 'Locked' -> Mute
		await fireEvent.keyDown(btnArchive, { key: 'ArrowRight' });
		expect(btnMute).toHaveFocus();

		// End -> Create rule
		await fireEvent.keyDown(btnMute, { key: 'End' });
		expect(btnRule).toHaveFocus();

		// Wrap ArrowRight -> New
		await fireEvent.keyDown(btnRule, { key: 'ArrowRight' });
		expect(btnNew).toHaveFocus();

		// Wrap ArrowLeft -> Create rule
		await fireEvent.keyDown(btnNew, { key: 'ArrowLeft' });
		expect(btnRule).toHaveFocus();

		// Home -> New
		await fireEvent.keyDown(btnRule, { key: 'Home' });
		expect(btnNew).toHaveFocus();
	});

	it('leaves modified navigation keys to browser and system shortcuts', async () => {
		render(CommandBar, { label: 'Actions', items: makeItems(), maxVisibleWidth: 800 });
		const first = screen.getByRole('button', { name: 'New' });
		first.focus();
		for (const init of [
			{ key: 'ArrowLeft', altKey: true },
			{ key: 'End', ctrlKey: true },
			{ key: 'ArrowRight', metaKey: true }
		]) {
			expect(await fireEvent.keyDown(first, init)).toBe(true);
			expect(first).toHaveFocus();
			expect(first.tabIndex).toBe(0);
		}
	});

	it('exposes the pressed state only for toggle icons', async () => {
		const toggle = { id: 'star', kind: 'icon', label: 'Star', active: false } as const;
		const action = { id: 'archive', kind: 'icon', label: 'Archive' } as const;
		const { rerender } = render(CommandBar, { label: 'Actions', items: [toggle, action] });
		const star = screen.getByRole('button', { name: 'Star' });
		expect(star).toHaveAttribute('aria-pressed', 'false');
		expect(screen.getByRole('button', { name: 'Archive' })).not.toHaveAttribute('aria-pressed');
		await rerender({ items: [{ ...toggle, active: true }, action] });
		expect(star).toHaveAttribute('aria-pressed', 'true');
	});

	it('leaves focus and navigation keys to controls inside an anchored popover', async () => {
		const popover = createRawSnippet(() => ({
			render: () => '<div><input aria-label="Find"><button type="button">Apply</button></div>'
		}));
		render(CommandBar, {
			label: 'Actions',
			items: [
				{ id: 'archive', label: 'Archive' },
				{ id: 'filter', kind: 'icon', label: 'Filter', popover, expanded: true }
			]
		});
		const input = screen.getByRole('textbox', { name: 'Find' });
		const apply = screen.getByRole('button', { name: 'Apply' });
		for (const control of [input, apply]) {
			control.focus();
			for (const key of ['ArrowLeft', 'ArrowRight', 'Home', 'End']) {
				expect(await fireEvent.keyDown(control, { key })).toBe(true);
				expect(control).toHaveFocus();
			}
			expect(screen.getByRole('button', { name: 'Archive' })).toHaveAttribute('tabindex', '0');
		}
	});

	it('roves between both halves of a split button inside a dialog with one toolbar Tab stop', async () => {
		const onClose = vi.fn();
		render(Dialog, {
			open: true,
			title: 'Message',
			onClose,
			children: createRawSnippet(() => ({ render: () => '<div data-testid="actions"></div>' }))
		});
		render(CommandBar, {
			target: screen.getByTestId('actions'),
			props: {
				label: 'Message actions',
				items: [
					{
						id: 'reply', kind: 'split', label: 'Reply', menuLabel: 'Reply options',
						splitItems: [{ id: 'all', label: 'Reply all' }]
					},
					{ id: 'archive', label: 'Archive' }
				]
			}
		});
		const toolbar = screen.getByRole('toolbar', { name: 'Message actions' });
		const primary = screen.getByRole('button', { name: 'Reply' });
		const trigger = screen.getByRole('button', { name: 'Reply options' });
		const archive = screen.getByRole('button', { name: 'Archive' });
		const tabStops = () => Array.from(toolbar.querySelectorAll('[tabindex="0"]'));
		expect(tabStops()).toEqual([primary]);
		primary.focus();
		await fireEvent.keyDown(primary, { key: 'ArrowRight', isComposing: true });
		expect(primary).toHaveFocus();
		await fireEvent.keyDown(primary, { key: 'ArrowRight' });
		expect(trigger).toHaveFocus();
		expect(tabStops()).toEqual([trigger]);
		await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
		await tick();
		const item = screen.getByRole('menuitem', { name: 'Reply all' });
		await fireEvent.keyDown(item, { key: 'ArrowRight' });
		expect(item).toHaveFocus();
		await fireEvent.keyDown(item, { key: 'Escape' });
		expect(onClose).not.toHaveBeenCalled();
		expect(trigger).toHaveFocus();
		expect(tabStops()).toEqual([trigger]);
		await fireEvent.keyDown(trigger, { key: 'ArrowRight' });
		expect(archive).toHaveFocus();
		expect(tabStops()).toEqual([archive]);
		await fireEvent.keyDown(archive, { key: 'Tab' });
		expect(screen.getByRole('button', { name: 'Close' })).toHaveFocus();
	});

	it.each(['menu', 'split'] as const)('roves from the directly focused %s item', async (kind) => {
		render(CommandBar, { label: 'Actions', items: [dropdownCommand(kind)] });
		await fireEvent.click(screen.getByRole('button', { name: 'Options' }));
		await tick();
		const [first, second] = screen.getAllByRole('menuitem');
		expect(first).toHaveFocus();
		second.focus();
		await tick();
		expect(second.tabIndex).toBe(0);
		expect(first.tabIndex).toBe(-1);
		await fireEvent.keyDown(second, { key: 'ArrowDown' });
		expect(first).toHaveFocus();
	});

	it.each(['menu', 'split'] as const)('leaves modified %s navigation to system shortcuts', async (kind) => {
		render(CommandBar, { label: 'Actions', items: [dropdownCommand(kind)] });
		const trigger = screen.getByRole('button', { name: 'Options' });
		trigger.focus();
		expect(await fireEvent.keyDown(trigger, { key: 'ArrowDown', metaKey: true })).toBe(true);
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
		await tick();
		const first = screen.getByRole('menuitem', { name: 'One' });
		expect(await fireEvent.keyDown(first, { key: 'End', ctrlKey: true })).toBe(true);
		expect(await fireEvent.keyDown(first, { key: 'Home', altKey: true })).toBe(true);
		expect(first).toHaveFocus();
	});

	it.each(['menu', 'split'] as const)('respects composition and Escape ownership for %s items', async (kind) => {
		render(CommandBar, { label: 'Actions', items: [dropdownCommand(kind)] });
		const trigger = screen.getByRole('button', { name: 'Options' });
		await fireEvent.keyDown(trigger, { key: 'ArrowDown', keyCode: 229 });
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
		await tick();
		const menu = screen.getByRole('menu', { name: 'Options' });
		const first = screen.getByRole('menuitem', { name: 'One' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'ArrowDown', isComposing: true });
		expect(first).toHaveFocus();
		expect(await fireEvent.keyDown(first, { key: 'Escape', isComposing: true })).toBe(true);
		expect(await fireEvent.keyDown(first, { key: 'Escape', keyCode: 229 })).toBe(true);
		const canceled = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
		canceled.preventDefault();
		await fireEvent(first, canceled);
		expect(first).toHaveFocus();

		const dismiss = vi.fn();
		const unregister = registerEscapeLayer(dismiss);
		try {
			await fireEvent.keyDown(first, { key: 'Escape' });
			expect(dismiss).toHaveBeenCalledTimes(1);
			expect(menu).toBeInTheDocument();
			expect(trigger).toHaveAttribute('aria-expanded', 'true');
		} finally {
			unregister();
		}
		await fireEvent.keyDown(first, { key: 'Escape' });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(trigger).toHaveFocus();
	});

	it.each(['menu', 'split'] as const)('releases the %s Escape layer when actions become unavailable', async (kind) => {
		const command = dropdownCommand(kind);
		const { rerender } = render(CommandBar, { label: 'Actions', items: [command] });
		const trigger = screen.getByRole('button', { name: 'Options' });
		await fireEvent.click(trigger);
		expect(trigger).toHaveAttribute('aria-expanded', 'true');
		expect(hasActiveEscapeLayer()).toBe(true);

		const unavailable = kind === 'menu' ? { disabled: true } : { splitItems: [] };
		await rerender({ label: 'Actions', items: [{ ...command, ...unavailable }] });
		expect(trigger).toBeDisabled();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByRole('menu')).toBeNull();
		expect(hasActiveEscapeLayer()).toBe(false);
	});

	it.each(['menu', 'split'] as const)('tracks %s focus by ID and closes when the active option disappears', async (kind) => {
		const command = dropdownCommand(kind);
		const { rerender } = render(CommandBar, { label: 'Actions', items: [command] });
		const trigger = screen.getByRole('button', { name: 'Options' });
		await fireEvent.keyDown(trigger, { key: 'ArrowUp' });
		await tick();
		const two = screen.getByRole('menuitem', { name: 'Two' });
		expect(two).toHaveFocus();
		const options = kind === 'menu' ? 'menuItems' : 'splitItems';
		const reversed = [...command[options]!].reverse();
		await rerender({ items: [{ ...command, [options]: reversed }] });
		expect(two).toHaveAttribute('tabindex', '0');
		await rerender({ items: [{ ...command, [options]: reversed.slice(1) }] });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(hasActiveEscapeLayer()).toBe(false);
		expect(trigger).toHaveFocus();
	});

	it('enforces at most one primary button on the visible toolbar', () => {
		const items: CommandBarItem[] = [
			{ id: 'one', label: 'Primary One', kind: 'button', variant: 'primary', priority: 10 },
			{ id: 'two', label: 'Primary Two', kind: 'button', variant: 'primary', priority: 9 }
		];
		render(CommandBar, {
			props: {
				label: 'Actions',
				items,
				maxVisibleWidth: 600
			}
		});

		const first = screen.getByRole('button', { name: 'Primary One' });
		const second = screen.getByRole('button', { name: 'Primary Two' });
		expect(first).toHaveClass('sj-btn--primary');
		expect(second).toHaveClass('sj-btn--secondary');
		expect(second).not.toHaveClass('sj-btn--primary');
	});

	it('collapses lower-priority items into overflow Menu when maxVisibleWidth narrows and activates them on select', async () => {
		const items = makeItems();
		const ruleHandler = items[5].onclick as ReturnType<typeof vi.fn>;
		const muteHandler = items[4].onclick as ReturnType<typeof vi.fn>;

		render(CommandBar, {
			props: {
				label: 'Message actions',
				items,
				maxVisibleWidth: 220
			}
		});

		expect(screen.getByRole('button', { name: 'New' })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Archive' })).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Mute' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Create rule' })).toBeNull();

		const moreBtn = screen.getByRole('button', { name: 'More actions' });
		expect(moreBtn).toHaveAttribute('aria-haspopup', 'menu');
		await fireEvent.click(moreBtn);
		await tick();

		const muteItem = screen.getByRole('menuitem', { name: 'Mute' });
		const ruleItem = screen.getByRole('menuitem', { name: 'Create rule' });
		expect(muteItem).toBeInTheDocument();
		expect(ruleItem).toBeInTheDocument();

		await fireEvent.click(ruleItem);
		expect(ruleHandler).toHaveBeenCalledTimes(1);
		expect(muteHandler).not.toHaveBeenCalled();
	});

	it('supports window resize measurement fallback when maxVisibleWidth is not set', async () => {
		const { container } = render(CommandBar, {
			props: {
				label: 'Resizable toolbar',
				items: makeItems()
			}
		});

		const toolbar = container.querySelector('[role="toolbar"]') as HTMLElement;
		Object.defineProperty(toolbar, 'clientWidth', { value: 210, configurable: true });
		await fireEvent(window, new Event('resize'));
		await tick();

		expect(screen.getByRole('button', { name: 'More actions' })).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Create rule' })).toBeNull();
	});

	it('includes the trailing overflow trigger in roving ArrowRight/End navigation', async () => {
		render(CommandBar, {
			props: {
				label: 'Message actions',
				items: makeItems(),
				maxVisibleWidth: 220
			}
		});

		const btnNew = screen.getByRole('button', { name: 'New' });
		const moreBtn = screen.getByRole('button', { name: 'More actions' });

		btnNew.focus();
		await fireEvent.keyDown(btnNew, { key: 'End' });
		expect(moreBtn).toHaveFocus();
		expect(moreBtn).toHaveAttribute('tabindex', '0');

		// Open menu via ArrowDown, skipping disabled 'Locked' item and keeping focus inside menu on ArrowRight
		await fireEvent.keyDown(moreBtn, { key: 'ArrowDown' });
		await tick();
		const menuitems = screen.getAllByRole('menuitem');
		expect(menuitems[0]).toBeDisabled();
		const firstEnabledMenuitem = menuitems[1];
		expect(firstEnabledMenuitem).toHaveFocus();
		await fireEvent.keyDown(firstEnabledMenuitem, { key: 'ArrowRight' });
		expect(firstEnabledMenuitem).toHaveFocus();
	});

	it('keeps a single Tab stop when a command ID matches the former overflow key', async () => {
		render(CommandBar, {
			label: 'Actions',
			items: [{ id: '__sj_cmdbar_overflow__', label: 'Archive' }],
			overflowItems: [{ id: 'print', label: 'Print' }]
		});
		const archive = screen.getByRole('button', { name: 'Archive' });
		const more = screen.getByRole('button', { name: 'More actions' });
		archive.focus();
		expect(archive.tabIndex).toBe(0);
		expect(more.tabIndex).toBe(-1);
		await fireEvent.keyDown(archive, { key: 'ArrowRight' });
		expect(more).toHaveFocus();
		expect(archive.tabIndex).toBe(-1);
		expect(more.tabIndex).toBe(0);
		await fireEvent.keyDown(more, { key: 'ArrowLeft' });
		expect(archive).toHaveFocus();
	});

	it('keeps separators out of the overflow menu and its width reservation', async () => {
		const separator: CommandBarItem = { id: 'sep', label: 'Separator', kind: 'separator' };
		const { rerender } = render(CommandBar, {
			label: 'Actions', items: [{ id: 'a', label: 'Archive', width: 70 }],
			maxVisibleWidth: 70, overflowItems: [separator]
		});
		expect(screen.getByRole('button', { name: 'Archive' })).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull();
		await rerender({ items: [], overflowItems: [separator, { id: 'print', label: 'Print' }] });
		await fireEvent.click(screen.getByRole('button', { name: 'More actions' }));
		await tick();
		expect(screen.getAllByRole('menuitem')).toHaveLength(1);
		expect(screen.getByRole('menuitem', { name: 'Print' })).toHaveFocus();
	});

	it('never turns an empty menu into a standalone action in overflow', async () => {
		const onclick = vi.fn();
		const menu: CommandBarItem = { id: 'menu', kind: 'menu', label: 'Options', onclick };
		const print = { id: 'print', label: 'Print', width: 88, onclick: vi.fn() };
		const { rerender } = render(CommandBar, {
			label: 'Actions', items: [print, { ...menu, menuItems: [] }], maxVisibleWidth: 32
		});
		await fireEvent.click(screen.getByRole('button', { name: 'More actions' }));
		expect(screen.queryByRole('menuitem', { name: 'Options' })).toBeNull();
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Print' }));
		expect(print.onclick).toHaveBeenCalledTimes(1);
		expect(onclick).not.toHaveBeenCalled();

		await rerender({ maxVisibleWidth: 88 });
		expect(screen.getByRole('button', { name: 'Print' })).toHaveAttribute('tabindex', '0');
		expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull();

		await rerender({ items: [menu], maxVisibleWidth: 32 });
		expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull();
		await rerender({ items: [print], maxVisibleWidth: 88, overflowItems: [menu] });
		expect(screen.getByRole('button', { name: 'Print' })).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull();
	});

	it.each(['menu', 'split'] as const)('dispatches distinct top-level and nested %s actions with overlapping IDs', async (kind) => {
		const onclick = vi.fn();
		const select = vi.fn();
		render(CommandBar, {
			label: 'Actions', items: [],
			overflowItems: [
				{ id: kind + '::one', label: 'Standalone', onclick },
				{ ...dropdownCommand(kind), onMenuSelect: select, onSplitSelect: select }
			]
		});
		const more = screen.getByRole('button', { name: 'More actions' });
		await fireEvent.click(more);
		await fireEvent.click(screen.getByRole('menuitem', { name: 'One' }));
		expect(select).toHaveBeenCalledTimes(1);
		expect(select).toHaveBeenCalledWith('one');
		expect(onclick).not.toHaveBeenCalled();
		await fireEvent.click(more);
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Standalone' }));
		expect(onclick).toHaveBeenCalledTimes(1);
		expect(select).toHaveBeenCalledTimes(1);
	});

	it('keeps matching toolbar and overflow IDs distinct when the toolbar narrows', async () => {
		const reply = vi.fn();
		const replyAll = vi.fn();
		const forward = vi.fn();
		const forwardAsAttachment = vi.fn();
		const { rerender } = render(CommandBar, {
			label: 'Actions', maxVisibleWidth: 300,
			items: [{
				id: 'send', kind: 'split', label: 'Reply', onclick: reply,
				splitItems: [{ id: 'extra', label: 'Reply all' }], onSplitSelect: replyAll
			}],
			overflowItems: [{
				id: 'send', kind: 'split', label: 'Forward', onclick: forward,
				splitItems: [{ id: 'extra', label: 'Forward as attachment' }], onSplitSelect: forwardAsAttachment
			}]
		});
		expect(screen.getByRole('button', { name: 'Reply' })).toBeInTheDocument();
		const more = screen.getByRole('button', { name: 'More actions' });
		await fireEvent.click(more);
		await tick();
		const original = screen.getByRole('menuitem', { name: 'Forward' });
		expect(original).toHaveFocus();
		await rerender({ maxVisibleWidth: 32 });
		expect(screen.getAllByRole('menuitem')).toHaveLength(4);
		expect(original).toHaveFocus();
		await fireEvent.click(original);
		expect(forward).toHaveBeenCalledTimes(1);
		expect(reply).not.toHaveBeenCalled();
		await fireEvent.click(more);
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Forward as attachment' }));
		expect(forwardAsAttachment).toHaveBeenCalledTimes(1);
		expect(forwardAsAttachment).toHaveBeenCalledWith('extra');
		expect(replyAll).not.toHaveBeenCalled();
	});

	it('supports explicit overflowItems fallback prop', async () => {
		render(CommandBar, {
			props: {
				label: 'Actions',
				items: [
					{ id: 'a', label: 'Archive', kind: 'button', width: 70 }
				],
				overflowItems: [
					{ id: 'print', label: 'Print', kind: 'button', onclick: vi.fn() }
				],
				maxVisibleWidth: 500
			}
		});

		const moreBtn = screen.getByRole('button', { name: 'More actions' });
		await fireEvent.click(moreBtn);
		await tick();
		expect(screen.getByRole('menuitem', { name: 'Print' })).toBeInTheDocument();
	});

	it('renders popover snippets for overflowed items inside .sj-cmdbar__overflow when activated', async () => {
		let open = false;
		const snoozePopover = createRawSnippet(() => ({
			render: () => '<div role="dialog" data-testid="overflow-popover">Snooze picker</div>'
		}));
		const buildItems = (showPopover: boolean): CommandBarItem[] => [
			{ id: 'archive', label: 'Archive', kind: 'button', priority: 10, width: 80, onclick: vi.fn() },
			{
				id: 'snooze',
				label: 'Snooze',
				kind: 'icon',
				priority: 1,
				width: 26,
				expanded: showPopover,
				popover: showPopover ? snoozePopover : undefined,
				onclick: () => {
					open = true;
				}
			}
		];

		const { container, rerender } = render(CommandBar, {
			props: {
				label: 'Message actions',
				items: buildItems(false),
				overflowItems: [
					{
						id: 'extra-pop',
						label: 'Extra popover',
						kind: 'icon',
						popover: createRawSnippet(() => ({
							render: () => '<div data-testid="explicit-overflow-popover">Extra</div>'
						}))
					}
				],
				maxVisibleWidth: 100
			}
		});

		const overflowContainer = container.querySelector('.sj-cmdbar__overflow');
		expect(overflowContainer).not.toBeNull();
		expect(screen.getByTestId('explicit-overflow-popover')).toBeInTheDocument();

		const moreBtn = screen.getByRole('button', { name: 'More actions' });
		await fireEvent.click(moreBtn);
		await tick();
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Snooze' }));
		expect(open).toBe(true);

		await rerender({
			label: 'Message actions',
			items: buildItems(true),
			maxVisibleWidth: 100
		});
		await tick();

		const dialog = screen.getByTestId('overflow-popover');
		expect(dialog).toBeInTheDocument();
		expect(dialog.closest('.sj-cmdbar__overflow')).not.toBeNull();
	});

	it('renders kind="split" with SplitButton in visible bar and flattens primary + splitItems when overflowed', async () => {
		const onReply = vi.fn();
		const onReplyMode = vi.fn();
		const items: CommandBarItem[] = [
			{
				id: 'reply',
				label: 'Reply',
				kind: 'split',
				variant: 'primary',
				priority: 1,
				width: 110,
				onclick: onReply,
				splitItems: [
					{ id: 'reply-all', label: 'Reply all' },
					{ id: 'forward', label: 'Forward' }
				],
				menuLabel: 'More reply options',
				onSplitSelect: onReplyMode
			},
			{ id: 'archive', label: 'Archive', kind: 'button', priority: 10, width: 80, onclick: vi.fn() }
		];

		const { rerender } = render(CommandBar, {
			props: { label: 'Message actions', items, maxVisibleWidth: 300 }
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Reply' }));
		expect(onReply).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: 'More reply options' }));
		await tick();
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Reply all' }));
		expect(onReplyMode).toHaveBeenCalledWith('reply-all');

		// Narrow toolbar so 'reply' collapses into overflow Menu
		await rerender({ label: 'Message actions', items, maxVisibleWidth: 140 });
		await tick();
		expect(screen.queryByRole('button', { name: 'Reply' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'More actions' }));
		await tick();
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Forward' }));
		expect(onReplyMode).toHaveBeenCalledWith('forward');
	});

	it('uses semantic tokens only, forced-colors rules, and zero press-scale', () => {
		const src = readFileSync(
			join(dirname(fileURLToPath(import.meta.url)), 'CommandBar.svelte'),
			'utf-8'
		);
		expect(src).toContain('@media (forced-colors: active)');
		expect(src).not.toMatch(/var\(--(gray|indigo)-/);
		expect(src).not.toMatch(/transform:\s*scale/);
	});
});

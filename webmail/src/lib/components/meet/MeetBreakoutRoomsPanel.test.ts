import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import MeetBreakoutRoomsPanel, { type BreakoutRoomsState } from './MeetBreakoutRoomsPanel.svelte';
import panelSource from './MeetBreakoutRoomsPanel.svelte?raw';

type Props = ComponentProps<typeof MeetBreakoutRoomsPanel>;
const alice = { identity: 'u:1', displayName: 'Alice' };
const first = { breakoutId: 20, idx: 1, title: 'Planning', assignees: [alice] };
const second = { breakoutId: 21, idx: 2, title: null, assignees: [] };
const open = { phase: 'Open', isHost: true, rooms: [first, second] } as const;
const closing = (remainingSeconds: number): BreakoutRoomsState => ({
	...open, phase: 'Closing', remainingSeconds,
});

function setup(state: Props['state'] = open) {
	const actions = {
		onOpen: vi.fn<() => void>(),
		onBroadcast: vi.fn<(text: string) => void | Promise<void>>(),
		onRecall: vi.fn<(seconds: number) => void>(),
		onClose: vi.fn<() => void>(),
	};
	const view = render(MeetBreakoutRoomsPanel, { props: { state, ...actions } });
	return { ...view, ...actions };
}

const button = (name: string) => screen.getByRole('button', { name });
const message = () => screen.getByRole('textbox');
const delay = () => screen.getByRole('spinbutton');
const enter = (input: HTMLElement, value: string) => fireEvent.input(input, { target: { value } });

function expectUnavailable() {
	expect(screen.getByRole('status')).toHaveTextContent('Breakout rooms unavailable');
	expect(screen.queryByRole('list')).toBeNull();
	expect(screen.queryByRole('timer')).toBeNull();
	expect(screen.queryByRole('textbox')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Meet breakout room snapshots', () => {
	it('preserves primary and focused borders and keeps the card and status visible in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const media = (query: string) => rules.find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === query);
		const normal = Array.from(media('(forced-colors: none)')?.cssRules ?? []);
		const border = normal.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.style.borderColor === 'var(--text-caption)');
		expect(border?.selectorText).toContain("input:enabled:not([aria-invalid='true'], :focus-visible)");
		expect(border?.selectorText).toContain('button:enabled:not(.sj-btn--primary, :focus-visible)');
		const forced = Array.from(media('(forced-colors: active)')?.cssRules ?? []);
		const style = (selector: string) => forced.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === selector)?.style;
		expect(style('section')?.border).toBe('1px solid buttonborder');
		expect(style("[role='status']::before")?.border).toBe('1px solid canvastext');
		const disabled = style('.controls :global(:is(button, input):disabled)');
		expect(disabled?.color).toBe('graytext');
		expect(disabled?.borderColor).toBe('graytext');
		expect(style('.controls :global(:is(button, input):focus-visible)')?.outline).toMatch(/2px solid Highlight/i);
	});

	it('fails closed on null at mount and clears a live roster and draft on loss of state', async () => {
		const { rerender, onBroadcast } = setup(null);
		expectUnavailable();
		await rerender({ state: open });
		expect(screen.getByRole('region', { name: 'Breakout rooms' })).toBeVisible();
		const rows = within(screen.getByRole('list', { name: 'Breakout rooms' })).getAllByRole('listitem');
		expect(rows).toHaveLength(2);
		expect(within(rows[0]).getByRole('heading', { name: 'Planning' })).toBeVisible();
		expect(rows[0]).toHaveTextContent('Alice');
		expect(rows[1]).toHaveTextContent('Breakout 2');
		expect(rows[1]).toHaveTextContent('No participants');
		await enter(message(), 'Unsent');
		await rerender({ state: null });
		expectUnavailable();
		await rerender({ state: open });
		expect(message()).toHaveValue('');
		expect(onBroadcast).not.toHaveBeenCalled();
	});

	it.each([
		['duplicate room ID', [first, { ...second, breakoutId: first.breakoutId }]],
		['duplicate room slot', [first, { ...second, idx: first.idx }]],
		['duplicate participant in one room', [{ ...first, assignees: [alice, alice] }]],
		['same participant in two rooms', [first, { ...second, assignees: [{ ...alice, displayName: 'Other' }] }]],
		['invalid room ID', [{ ...first, breakoutId: Number.MAX_SAFE_INTEGER + 1 }]],
		['invalid slot', [{ ...first, idx: 0 }]],
		['blank identity', [{ ...first, assignees: [{ ...alice, identity: ' ' }] }]],
		['missing room', [null]],
		['missing assignee', [{ ...first, assignees: [null] }]],
		['empty plan', []],
		['invalid roster', [{ ...first, assignees: {} }]],
	] as const)('rejects the entire snapshot for %s', async (_, rooms) => {
		const { rerender } = setup();
		await rerender({ state: { ...open, rooms } as unknown as BreakoutRoomsState });
		expectUnavailable();
	});

	it('rejects unknown phases, non-boolean privileges and contradictory countdowns', async () => {
		const { rerender } = setup();
		for (const change of [{ phase: 'Other' }, { isHost: 'true' }, { phase: 'Closing' }, { remainingSeconds: 5 }]) {
			await rerender({ state: { ...open, ...change } as BreakoutRoomsState });
			expectUnavailable();
		}
	});

	it('enforces the room, per-room and overall roster limits independently', async () => {
		const rooms = Array.from({ length: 20 }, (_, i) => ({
			breakoutId: i + 1, idx: i + 1, title: null,
			assignees: Array.from({ length: i < 5 ? 100 : 0 }, (_, j) => ({
				identity: String(i * 100 + j), displayName: 'Shared name',
			})),
		}));
		const { rerender } = setup({ ...open, rooms });
		expect(screen.getAllByRole('listitem')).toHaveLength(20);
		expect(screen.getAllByText('Shared name')).toHaveLength(500);
		await rerender({ state: { ...open, rooms: [...rooms, { ...first, breakoutId: 30, idx: 21 }] } });
		expectUnavailable();
		await rerender({ state: { ...open, rooms: [{ ...first, assignees: [...rooms[0].assignees, alice] }] } });
		expectUnavailable();
		await rerender({ state: { ...open, rooms: [...rooms.slice(0, 5), { ...first, idx: 6 }] } });
		expectUnavailable();
	});

	it('renders labels as plain text without exposing participant identities', () => {
		const { container } = setup({ ...open, rooms: [{
			...first, title: '<em>Design</em>', assignees: [{ ...alice, displayName: '<b>Alice</b>' }],
		}] });
		expect(screen.getByText('<em>Design</em>')).toBeVisible();
		expect(screen.getByText('<b>Alice</b>')).toBeVisible();
		expect(container.querySelector('em, b')).toBeNull();
		expect(container).not.toHaveTextContent(alice.identity);
	});
});

describe('Host intents', () => {
	it('waits for parent confirmation and gates each intent by phase', async () => {
		const { rerender, onOpen, onBroadcast, onRecall, onClose } = setup({ ...open, phase: 'Draft' });
		expect(screen.getByRole('status')).toHaveTextContent('Draft');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('spinbutton')).toBeNull();
		expect(button('Broadcast')).toBeDisabled();
		expect(button('Recall everyone')).toBeDisabled();
		expect(button('Close rooms now')).toBeDisabled();
		await fireEvent.click(button('Open breakouts'));
		expect(onOpen).toHaveBeenCalledExactlyOnceWith();
		expect(screen.getByRole('status')).toHaveTextContent('Draft');
		await rerender({ state: open });
		expect(button('Open breakouts')).toBeDisabled();
		expect(message()).toHaveAccessibleName('Message to all rooms');
		expect(delay()).toHaveAccessibleName('Return delay in seconds');
		expect(button('Broadcast')).toBeDisabled();
		await enter(message(), '  Meet in the lobby  ');
		await fireEvent.click(button('Broadcast'));
		expect(onBroadcast).toHaveBeenCalledExactlyOnceWith('Meet in the lobby');
		expect(message()).toHaveValue('');
		await fireEvent.click(button('Recall everyone'));
		expect(onRecall).toHaveBeenCalledExactlyOnceWith(30);
		await fireEvent.click(button('Close rooms now'));
		expect(onClose).toHaveBeenCalledExactlyOnceWith();
		expect(screen.getByRole('status')).toHaveTextContent('Open');
		expect(screen.queryByRole('timer')).toBeNull();
	});

	it('keeps all controls inert for members even after a host downgrade', async () => {
		const { rerender, onOpen, onBroadcast, onRecall, onClose } = setup();
		await enter(message(), 'Host draft');
		for (const phase of ['Open', 'Draft'] as const) {
			await rerender({ state: { ...open, phase, isHost: false } });
			if (phase === 'Open') {
				expect(message()).toBeDisabled();
				expect(message()).toHaveValue('');
				expect(delay()).toBeDisabled();
			}
			expect(screen.getByText('Planning')).toBeVisible();
			expect(screen.queryByText('Alice')).toBeNull();
			expect(screen.getByText('Only the host can manage rooms.')).toBeVisible();
			expect(screen.getAllByRole('button')).toHaveLength(4);
			for (const control of screen.getAllByRole('button')) {
				expect(control).toBeDisabled();
				await fireEvent.click(control);
			}
		}
		for (const action of [onOpen, onBroadcast, onRecall, onClose]) expect(action).not.toHaveBeenCalled();
	});

	it('keeps the draft and pending guard across ordinary roster refreshes', async () => {
		const { rerender, onBroadcast } = setup();
		const request = Promise.withResolvers<void>();
		onBroadcast.mockReturnValueOnce(request.promise);
		await enter(message(), 'Still sending');
		await fireEvent.click(button('Broadcast'));
		await rerender({ state: { ...open, rooms: [second] } });
		expect(screen.queryByText('Planning')).toBeNull();
		expect(message()).toHaveValue('Still sending');
		expect(button('Broadcast')).toBeDisabled();
		request.resolve();
		await request.promise;
		await tick();
		expect(message()).toHaveValue('');
	});

	it('disables actions with missing callbacks', async () => {
		const { rerender } = render(MeetBreakoutRoomsPanel, { props: { state: open } });
		expect(message()).toBeDisabled();
		expect(delay()).toBeDisabled();
		for (const control of screen.getAllByRole('button')) expect(control).toBeDisabled();
		await rerender({ state: { ...open, phase: 'Draft' } });
		expect(button('Open breakouts')).toBeDisabled();
	});

	it('checks raw UTF-8 size and rejects markup, controls, separators and bidi overrides', async () => {
		const { onBroadcast } = setup();
		for (const text of ['   ', '<tag>', 'a\u0001b', 'a\u2028b', 'a\u202eb', 'a\ud800b', '界'.repeat(171), ' '.repeat(512) + 'a']) {
			await enter(message(), text);
			expect(message()).toHaveAttribute('aria-invalid', 'true');
			expect(message()).toHaveAccessibleDescription(/512 bytes/);
			expect(button('Broadcast')).toBeDisabled();
			await fireEvent.click(button('Broadcast'));
		}
		const exact = '界'.repeat(170) + 'ab';
		await enter(message(), exact);
		await fireEvent.click(button('Broadcast'));
		expect(onBroadcast).toHaveBeenCalledExactlyOnceWith(exact);
	});

	it('accepts only whole seconds within the recall window', async () => {
		const { onRecall } = setup();
		for (const value of ['', '-1', '1.5', '301']) {
			await enter(delay(), value);
			expect(delay()).toHaveAccessibleDescription(/0 to 300/);
			expect(button('Recall everyone')).toBeDisabled();
			await fireEvent.click(button('Recall everyone'));
		}
		for (const value of ['0', '300']) {
			await enter(delay(), value);
			await fireEvent.click(button('Recall everyone'));
		}
		expect(onRecall.mock.calls).toEqual([[0], [300]]);
	});

	it('blocks concurrent actions and retains a failed broadcast for retry', async () => {
		const { onBroadcast, onClose } = setup();
		const request = Promise.withResolvers<void>();
		onBroadcast.mockReturnValueOnce(request.promise);
		await enter(message(), 'Retry me');
		await fireEvent.click(button('Broadcast'));
		expect(message()).toBeDisabled();
		await fireEvent.click(button('Broadcast'));
		await fireEvent.click(button('Close rooms now'));
		expect(onBroadcast).toHaveBeenCalledTimes(1);
		expect(onClose).not.toHaveBeenCalled();
		request.reject(new Error('private reason'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not complete the action. Try again.');
		expect(message()).toHaveValue('Retry me');
		await fireEvent.click(button('Broadcast'));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(message()).toHaveValue('');
	});

	it('ignores a late reply after access was lost and restored', async () => {
		const { rerender, onBroadcast } = setup();
		const request = Promise.withResolvers<void>();
		onBroadcast.mockReturnValueOnce(request.promise);
		await enter(message(), 'Old');
		await fireEvent.click(button('Broadcast'));
		await rerender({ state: null });
		await rerender({ state: open });
		await enter(message(), 'New');
		request.resolve();
		await request.promise;
		await tick();
		expect(message()).toHaveValue('New');
	});
});

describe('Recall countdown', () => {
	it('shows authoritative ticks through zero without emitting a close or changing phase', async () => {
		const { rerender, onClose } = setup(closing(300));
		const timer = screen.getByRole('timer', { name: 'Time until return to the main room' });
		expect(timer).toHaveTextContent('05:00');
		expect(screen.queryByRole('spinbutton')).toBeNull();
		for (const control of screen.getAllByRole('button')) expect(control).toBeDisabled();
		await rerender({ state: closing(61) });
		expect(timer).toHaveTextContent('01:01');
		await rerender({ state: { ...closing(0), isHost: false } });
		expect(timer).toHaveTextContent('00:00');
		expect(screen.getByRole('status')).toHaveTextContent('Closing');
		await rerender({ state: { ...open, phase: 'Closed', rooms: [] } });
		expect(screen.getByRole('status')).toHaveTextContent('Closed');
		expect(screen.queryByRole('timer')).toBeNull();
		for (const control of screen.getAllByRole('button')) expect(control).toBeDisabled();
		expect(onClose).not.toHaveBeenCalled();
	});

	it.each([-1, 301, 3.5, NaN, Infinity])('rejects invalid remaining seconds %s', (seconds) => {
		setup(closing(seconds));
		expectUnavailable();
	});

	it('updates labels, phase and countdown in place for Chinese and German', async () => {
		const { rerender } = setup();
		message().focus();
		setLocale('zh');
		await tick();
		expect(message()).toHaveFocus();
		expect(message()).toHaveAccessibleName('发送给所有分组的消息');
		expect(button('广播')).toBeVisible();
		await rerender({ state: closing(9) });
		expect(screen.getByRole('region', { name: '分组讨论室' })).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('正在关闭');
		expect(screen.getByRole('timer', { name: '距离返回主会场还有' })).toHaveTextContent('00:09');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Gruppenräume' })).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('Wird geschlossen');
		expect(screen.getByRole('timer', { name: 'Zeit bis zur Rückkehr in den Hauptraum' })).toHaveTextContent('00:09');
		expect(button('Alle zurückrufen')).toBeDisabled();
		await rerender({ state: null });
		expect(screen.getByRole('status')).toHaveTextContent('Gruppenräume nicht verfügbar');
	});
});

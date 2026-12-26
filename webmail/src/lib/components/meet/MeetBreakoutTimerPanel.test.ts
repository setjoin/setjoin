import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import MeetBreakoutTimerPanel, { type BreakoutTimerSession } from './MeetBreakoutTimerPanel.svelte';
import panelSource from './MeetBreakoutTimerPanel.svelte?raw';

const room = { breakoutId: 7, idx: 1, title: 'Planning' };
const ready = {
	sessionId: 'first', isHost: true, phase: 'Ready',
	rooms: [room, { breakoutId: 8, idx: 2, title: null }],
} as const;
const running = { ...ready, phase: 'Running', remainingSeconds: 125 } as const;

function setup(session: BreakoutTimerSession | null = running) {
	const actions = {
		onStart: vi.fn<(duration: number, grace: number) => void | Promise<void>>(),
		onBroadcast: vi.fn<(message: string) => void | Promise<void>>(),
		onCloseAll: vi.fn<() => void | Promise<void>>(),
	};
	return { ...render(MeetBreakoutTimerPanel, { props: { session, ...actions } }), ...actions };
}

const button = (name: string) => screen.getByRole('button', { name });
const message = () => screen.getByRole('textbox');
const enter = (input: HTMLElement, value: string) => fireEvent.input(input, { target: { value } });
const close = () => button('Close all rooms');

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	setLocale('en');
});

describe('Breakout room snapshots', () => {
	it('fails closed on missing or inconsistent session data', async () => {
		const { rerender } = setup(null);
		expect(screen.getByRole('status')).toHaveTextContent('Breakout timer unavailable');
		for (const change of [
			{ sessionId: '' }, { isHost: 'true' }, { phase: 'Unknown' }, { phase: 'Ready' },
			{ remainingSeconds: 0 }, { remainingSeconds: 1.5 }, { remainingSeconds: NaN },
			{ remainingSeconds: 14401 }, { phase: 'Grace', remainingSeconds: 301 },
			{ rooms: [] }, { rooms: [null] }, { rooms: [room, { ...room, idx: 2 }] },
			{ rooms: [room, { ...room, breakoutId: 9 }] }, { rooms: [{ ...room, idx: 21 }] },
			{ rooms: [{ ...room, breakoutId: 0 }] }, { rooms: [{ ...room, title: '\u202e' }] },
		]) {
			await rerender({ session: { ...running, ...change } as unknown as BreakoutTimerSession });
			expect(screen.getByRole('status')).toHaveTextContent('Breakout timer unavailable');
			for (const role of ['list', 'timer', 'button', 'textbox']) expect(screen.queryByRole(role)).toBeNull();
		}
	});

	it('isolates room names, strips controls and renders markup literally', () => {
		const title = '\u200f<em>الفريق\u0001</em>\u202e\u2066';
		const { container } = setup({ ...running, rooms: [{ ...room, title }, ready.rooms[1]] });
		const list = screen.getByRole('list', { name: 'Breakout rooms' });
		expect(within(list).getAllByRole('listitem')).toHaveLength(2);
		expect(within(list).getByText('<em>الفريق</em>').closest('bdi')).toHaveAttribute('dir', 'auto');
		expect(within(list).getByText('Breakout 2')).toBeVisible();
		expect(container.querySelector('em')).toBeNull();
	});

	it('shows the countdown without host actions to members or when callbacks are absent', async () => {
		const { rerender } = render(MeetBreakoutTimerPanel, { props: { session: running } });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender({ session: { ...running, isHost: false }, onBroadcast: vi.fn(), onCloseAll: vi.fn() });
		expect(screen.getByRole('timer')).toHaveTextContent('02:05');
		expect(screen.getByText('Planning')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ session: { ...ready, isHost: false }, onStart: vi.fn() });
		expect(screen.queryByRole('spinbutton')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps mobile targets and high-contrast focus independent of theme shadows', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).filter((rule): rule is CSSMediaRule => rule instanceof CSSMediaRule);
		const rules = (query: string) => Array.from(media.find(rule => rule.conditionText.includes(query))?.cssRules ?? [])
			.filter((rule): rule is CSSStyleRule => rule instanceof CSSStyleRule);
		for (const query of ['pointer: coarse', 'max-width: 767px']) {
			const controls = rules(query).find(rule => rule.selectorText.includes('button, input'));
			expect(controls?.style.minHeight).toBe('var(--touch-target-min)');
			expect(controls?.style.minWidth).toBe('var(--touch-target-min)');
		}
		const focus = (query: string) => rules(query).find(rule => rule.selectorText.includes('input') && rule.style.outline);
		expect(focus('forced-colors: none')?.style.boxShadow).toBe('var(--focus-ring)');
		expect(focus('forced-colors: active')?.style.outline).toMatch(/2px solid Highlight/i);
		expect(focus('forced-colors: active')?.style.boxShadow).toBe('none');
	});
});

describe('Host countdown', () => {
	it('limits duration and grace, sends seconds once and waits for an authorized tick', async () => {
		const { onStart, rerender } = setup(ready);
		const [duration, grace] = screen.getAllByRole('spinbutton');
		const start = button('Start timer');
		for (const value of ['', '0', '-1', '1.2', '14401']) {
			await enter(duration, value);
			expect(start).toBeDisabled();
		}
		await enter(duration, '14400');
		for (const value of ['', '-1', '2.5', '301']) {
			await enter(grace, value);
			expect(start).toBeDisabled();
		}
		await enter(grace, '0');
		start.focus();
		await fireEvent.click(start);
		await fireEvent.click(start);
		expect(onStart).toHaveBeenCalledExactlyOnceWith(14400, 0);
		expect(start).toHaveFocus();
		expect(screen.queryByRole('timer')).toBeNull();
		await rerender({ session: { ...running, remainingSeconds: 14400 } });
		expect(screen.getByRole('timer', { name: 'Time remaining' })).toHaveTextContent('04:00:00');
		expect(screen.getByRole('heading')).toHaveFocus();
	});

	it('ticks locally, resyncs from the parent and never closes rooms on expiry', async () => {
		vi.useFakeTimers();
		const { rerender, onCloseAll, unmount } = setup();
		const timer = screen.getByRole('timer');
		await vi.advanceTimersByTimeAsync(3000);
		expect(timer).toHaveTextContent('02:02');
		await rerender({ session: { ...running, remainingSeconds: 1 } });
		expect(timer).toHaveTextContent('00:01');
		await fireEvent.click(close());
		await vi.advanceTimersByTimeAsync(2000);
		expect(timer).toHaveTextContent('00:00');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({ session: { ...running, phase: 'Grace', remainingSeconds: 300 } });
		expect(timer).toHaveAccessibleName('Time until return to the main room');
		expect(timer).toHaveTextContent('05:00');
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender({ session: { ...ready, phase: 'Returned', rooms: [] } });
		expect(screen.queryByRole('timer')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Timer ended');
		expect(onCloseAll).not.toHaveBeenCalled();
		await rerender({ session: running });
		unmount();
		expect(vi.getTimerCount()).toBe(0);
	});
});

describe('Plain text broadcasts', () => {
	it('checks character and byte limits before trimming and rejects controls and markup', async () => {
		const { onBroadcast } = setup();
		const send = button('Broadcast');
		expect(send).toBeDisabled();
		for (const text of ['   ', '<b>hello</b>', 'a\u202eb', '\u0001x', 'a\u206fb', 'x\u2028', 'a'.repeat(513), '界'.repeat(342)]) {
			await enter(message(), text);
			expect(message()).toHaveAttribute('aria-invalid', 'true');
			expect(send).toBeDisabled();
			await fireEvent.click(send);
		}
		expect(onBroadcast).not.toHaveBeenCalled();
		for (const exact of ['a'.repeat(512), '界'.repeat(341) + 'a']) {
			await enter(message(), exact);
			send.focus();
			await fireEvent.click(send);
			expect(onBroadcast).toHaveBeenLastCalledWith(exact);
			expect(message()).toHaveValue('');
			expect(message()).toHaveFocus();
		}
	});

	it('serializes host commands across ticks and keeps failed drafts for retry', async () => {
		const { onBroadcast, rerender } = setup();
		const request = Promise.withResolvers<void>();
		onBroadcast.mockReturnValueOnce(request.promise);
		await enter(message(), '  Two minutes left  ');
		await fireEvent.click(button('Broadcast'));
		await rerender({ session: { ...running, remainingSeconds: 120 } });
		await fireEvent.click(button('Broadcast'));
		await fireEvent.click(close());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onBroadcast).toHaveBeenCalledExactlyOnceWith('Two minutes left');
		request.reject(new Error('private detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('The request failed. Please try again.');
		expect(document.body).not.toHaveTextContent('private detail');
		expect(message()).toHaveValue('  Two minutes left  ');
		await fireEvent.click(button('Broadcast'));
		expect(screen.queryByRole('alert')).toBeNull();
		expect(message()).toHaveValue('');
	});

	it('discards drafts on revocation and ignores replies for retired sessions', async () => {
		const { rerender, onBroadcast } = setup();
		const request = Promise.withResolvers<void>();
		onBroadcast.mockReturnValueOnce(request.promise);
		await enter(message(), 'Old message');
		await fireEvent.click(button('Broadcast'));
		await rerender({ session: { ...running, sessionId: 'second' } });
		expect(message()).toHaveValue('');
		await enter(message(), 'New message');
		request.resolve();
		await request.promise;
		await tick();
		expect(message()).toHaveValue('New message');
		await rerender({ session: null });
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender({ session: running });
		expect(message()).toHaveValue('');
	});
});

describe('Close all rooms', () => {
	it('traps focus, returns it on cancellation and requires explicit confirmation', async () => {
		const { onCloseAll, rerender } = setup();
		const trigger = close();
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: 'Close all breakout rooms?' });
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveTextContent('return to the main room');
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		expect(within(dialog).getByRole('button', { name: 'Close all rooms' })).toHaveFocus();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		await fireEvent.click(button('Cancel'));
		expect(trigger).toHaveFocus();
		expect(onCloseAll).not.toHaveBeenCalled();
		await fireEvent.click(trigger);
		await rerender({ session: { ...running, remainingSeconds: 110 } });
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Close all rooms' }));
		expect(onCloseAll).toHaveBeenCalledExactlyOnceWith();
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('retires confirmation when the room set changes or the host loses access', async () => {
		const { rerender, onCloseAll } = setup();
		for (const session of [{ ...running, sessionId: 'other' }, { ...running, rooms: [room] }, { ...running, isHost: false }, null]) {
			close().focus();
			await fireEvent.click(close());
			await rerender({ session });
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(document.activeElement).not.toBe(document.body);
			await rerender({ session: running });
			expect(screen.queryByRole('dialog')).toBeNull();
		}
		expect(onCloseAll).not.toHaveBeenCalled();
	});

	it('updates formal Chinese and German copy without remounting the focused field or dialog', async () => {
		setup();
		message().focus();
		setLocale('zh');
		await tick();
		expect(message()).toHaveFocus();
		expect(message()).toHaveAccessibleName('发送给所有分组的消息');
		await fireEvent.click(button('关闭所有分组讨论室'));
		const dialog = screen.getByRole('dialog', { name: /您确定/ });
		setLocale('de');
		await tick();
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveAccessibleName('Möchten Sie alle Gruppenräume schließen?');
		expect(screen.getByRole('timer', { name: 'Verbleibende Zeit' })).toHaveTextContent('02:05');
	});
});

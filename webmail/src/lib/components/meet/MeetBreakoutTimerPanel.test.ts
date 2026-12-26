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
const liveStatus = () => screen.getAllByRole('status').find(node => node.getAttribute('aria-live') === 'polite');

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	setLocale('en');
});

describe('Breakout room snapshots', () => {
	it('fails closed on missing or inconsistent session data', async () => {
		const { rerender } = setup(null);
		expect(screen.getByText('Breakout timer unavailable')).toHaveAttribute('role', 'status');
		for (const change of [
			{ sessionId: '' }, { isHost: 'true' }, { phase: 'Unknown' }, { phase: 'Ready' },
			{ remainingSeconds: 0 }, { remainingSeconds: 1.5 }, { remainingSeconds: NaN },
			{ remainingSeconds: 14401 }, { phase: 'Grace', remainingSeconds: 301 },
			{ rooms: [] }, { rooms: [null] }, { rooms: [room, { ...room, idx: 2 }] },
			{ rooms: [room, { ...room, breakoutId: 9 }] }, { rooms: [{ ...room, idx: 21 }] },
			{ rooms: [{ ...room, breakoutId: 0 }] }, { rooms: [{ ...room, title: '\u202e' }] },
		]) {
			await rerender({ session: { ...running, ...change } as unknown as BreakoutTimerSession });
			expect(screen.getByText('Breakout timer unavailable')).toHaveAttribute('role', 'status');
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

	it('keeps the polite status exposed while empty and announces updates in the same element', async () => {
		const { container, rerender } = setup(null);
		// Vitest omits component CSS. Apply it so a display rule on :empty is observable.
		const style = document.createElement('style');
		style.textContent = panelSource.split('<style>')[1].split('</style>')[0];
		container.append(style);
		const status = liveStatus();
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toBeEmptyDOMElement();
		expect(status).toBeVisible();
		await rerender({ session: running });
		expect(liveStatus()).toBe(status);
		await enter(message(), 'Hello');
		await fireEvent.click(button('Broadcast'));
		expect(status).toHaveTextContent('Message sent');
		await enter(message(), 'Next');
		expect(liveStatus()).toBe(status);
		expect(status).toBeEmptyDOMElement();
		expect(status).toBeVisible();
	});

	it('keeps mobile targets and high-contrast focus independent of theme shadows', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).filter((rule): rule is CSSMediaRule => rule instanceof CSSMediaRule);
		const rules = (query: string) => Array.from(media.find(rule => rule.conditionText.includes(query))?.cssRules ?? [])
			.filter((rule): rule is CSSStyleRule => rule instanceof CSSStyleRule);
		const action = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText === '.controls :global(.sj-btn)');
		expect(action?.style.paddingBlock).toBe('var(--space-1)');
		for (const query of ['pointer: coarse', 'max-width: 767px']) {
			const controls = rules(query).find(rule => rule.selectorText.includes('button, input'));
			expect(controls?.style.minHeight).toBe('var(--touch-target-min)');
			expect(controls?.style.minWidth).toBe('var(--touch-target-min)');
		}
		const focus = (query: string) => rules(query).find(rule => rule.selectorText.includes('input') && rule.style.outline);
		expect(focus('forced-colors: none')?.style.boxShadow).toBe('var(--focus-ring)');
		expect(focus('forced-colors: active')?.style.outline).toMatch(/2px solid Highlight/i);
		expect(focus('forced-colors: active')?.style.boxShadow).toBe('none');
		const normal = rules('forced-colors: none');
		const hover = (variant: string) => normal.find(rule =>
			rule.selectorText === `.controls :global(.sj-btn--${variant}[aria-disabled='true']:hover)`)?.style;
		expect(hover('primary')?.background).toBe('var(--accent)');
		expect(hover('secondary')).toMatchObject({
			background: 'var(--surface-card)', borderColor: 'var(--text-caption)'
		});
		const forced = rules('forced-colors: active');
		const disabled = forced.find(rule =>
			rule.selectorText.includes(".controls :global(button[aria-disabled='true']:hover)"))?.style;
		expect(disabled?.background).toMatch(/^ButtonFace$/i);
		expect(disabled?.color).toMatch(/^GrayText$/i);
		expect(disabled?.borderColor).toMatch(/^GrayText$/i);
		const divider = forced.find(rule => rule.selectorText === 'li')?.style;
		expect(divider?.getPropertyValue('border-block-start-color')).toMatch(/^ButtonBorder$/i);
		expect(divider?.getPropertyValue('border')).toBe('');
		expect(forced.find(rule => rule.selectorText.includes('::before'))?.style.border).toMatch(/^1px solid CanvasText$/i);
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

	it('resets the countdown and deadline on a fresh snapshot with identical seconds', async () => {
		vi.useFakeTimers();
		const session = { ...running, remainingSeconds: 3 };
		const { rerender, onBroadcast } = setup(session);
		const timer = screen.getByRole('timer');
		await enter(message(), 'Still running');
		await vi.advanceTimersByTimeAsync(2000);
		expect(timer).toHaveTextContent('00:01');
		await rerender({ session: { ...session } });
		expect(timer).toHaveTextContent('00:03');
		await vi.advanceTimersByTimeAsync(1000);
		expect(timer).toHaveTextContent('00:02');
		await fireEvent.click(button('Broadcast'));
		expect(onBroadcast).toHaveBeenCalledExactlyOnceWith('Still running');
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
		expect(screen.getByText('Timer ended')).toHaveAttribute('role', 'status');
		expect(onCloseAll).not.toHaveBeenCalled();
		await rerender({ session: running });
		unmount();
		expect(vi.getTimerCount()).toBe(0);
	});
});

describe('Host callback changes', () => {
	it('unlocks a replacement start handler and drops late failures and retired waiting feedback', async () => {
		const { onStart, rerender } = setup(ready);
		const first = Promise.withResolvers<void>();
		onStart.mockReturnValueOnce(first.promise);
		await fireEvent.click(button('Start timer'));
		const replacement = vi.fn();
		await rerender({ onStart: replacement });
		expect(liveStatus()).toBeEmptyDOMElement();
		await fireEvent.click(button('Start timer'));
		expect(replacement).toHaveBeenCalledExactlyOnceWith(600, 30);
		first.reject(new Error('retired start'));
		await expect(first.promise).rejects.toThrow('retired start');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(liveStatus()).toHaveTextContent('Waiting for an update');
		await rerender({ onStart: undefined });
		expect(liveStatus()).toBeEmptyDOMElement();
	});

	it('keeps a broadcast locked across unrelated changes and protects a replacement draft and request', async () => {
		const { onBroadcast, rerender } = setup();
		const first = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		onBroadcast.mockReturnValueOnce(first.promise);
		await enter(message(), 'Original');
		await fireEvent.click(button('Broadcast'));
		await rerender({ onCloseAll: vi.fn() });
		expect(message()).toHaveAttribute('readonly');
		const replacement = vi.fn(() => next.promise);
		await rerender({ onBroadcast: replacement });
		expect(message()).not.toHaveAttribute('readonly');
		await enter(message(), 'Replacement');
		await fireEvent.click(button('Broadcast'));
		expect(replacement).toHaveBeenCalledExactlyOnceWith('Replacement');
		first.resolve();
		await first.promise;
		await tick();
		expect(message()).toHaveValue('Replacement');
		expect(liveStatus()).toHaveTextContent('Sending request');
		expect(close()).toHaveAttribute('aria-disabled', 'true');
		next.resolve();
		await next.promise;
		await tick();
		expect(liveStatus()).toHaveTextContent('Message sent');
		await rerender({ onBroadcast: undefined });
		expect(liveStatus()).toBeEmptyDOMElement();
	});

	it('allows broadcasts immediately when a pending close is revoked', async () => {
		const { onCloseAll, onBroadcast, rerender } = setup();
		const first = Promise.withResolvers<void>();
		onCloseAll.mockReturnValueOnce(first.promise);
		await fireEvent.click(close());
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Close all rooms' }));
		expect(onCloseAll).toHaveBeenCalledOnce();
		await rerender({ onCloseAll: undefined });
		expect(message()).not.toHaveAttribute('readonly');
		await enter(message(), 'Still open');
		await fireEvent.click(button('Broadcast'));
		expect(onBroadcast).toHaveBeenCalledExactlyOnceWith('Still open');
		first.resolve();
		await first.promise;
		await tick();
		expect(liveStatus()).toHaveTextContent('Message sent');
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
		const panel = screen.getByRole('region');
		expect(panel).toHaveAttribute('lang', 'en');
		message().focus();
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(message()).toHaveFocus();
		expect(message()).toHaveAccessibleName('发送给所有分组的消息');
		await fireEvent.click(button('关闭所有分组讨论室'));
		const dialog = screen.getByRole('dialog', { name: /您确定/ });
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveAccessibleName('Möchten Sie alle Gruppenräume schließen?');
		expect(screen.getByRole('timer', { name: 'Verbleibende Zeit' })).toHaveTextContent('02:05');
	});
});

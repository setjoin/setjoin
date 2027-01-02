import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import NotesSectionLockPanel, { type NotesSectionLock } from './NotesSectionLockPanel.svelte';
import panelSource from './NotesSectionLockPanel.svelte?raw';

const start = Date.UTC(2026, 0, 1);
const locked = {
	id: 'opaque-1', locked: true, idleTtlSeconds: 600
} satisfies NotesSectionLock;
const open = {
	id: 'opaque-2', locked: false, title: 'Finance', idleTtlSeconds: 90, relockAtMs: start + 2500
} satisfies NotesSectionLock;

function setup(sections: readonly NotesSectionLock[] | null) {
	const onUnlock = vi.fn<(id: string) => Promise<void>>().mockResolvedValue(undefined);
	const onLock = vi.fn<(id: string) => Promise<void>>().mockResolvedValue(undefined);
	const view = render(NotesSectionLockPanel, { sections, onUnlock, onLock });
	return { ...view, onUnlock, onLock };
}

async function advance(ms: number) {
	await vi.advanceTimersByTimeAsync(ms);
	await tick();
}

beforeEach(() => {
	vi.useFakeTimers({ now: start });
});
afterEach(() => {
	vi.useRealTimers();
	setLocale('en');
});

describe('Protected section metadata', () => {
	it('uses the system highlight outline for both focus targets in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const forced = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const styles = Array.from(forced?.cssRules ?? []).filter(rule => rule instanceof CSSStyleRule);
		for (const selector of ['h2:focus-visible', 'li :global(.sj-btn:focus-visible)']) {
			const focus = styles.find(rule => rule.selectorText.split(', ').includes(selector));
			expect(focus?.style).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
	});

	it('distinguishes unavailable from empty and returns focus when a row disappears', async () => {
		const { rerender, container } = setup([open]);
		const heading = screen.getByRole('heading', { level: 2 });
		screen.getByRole('button').focus();
		await rerender({ sections: null });
		expect(heading).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Section lock status is unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain(open.title);
		await rerender({ sections: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No password-protected sections.');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('never reads a locked title or renders private fields in text, markup or accessible labels', async () => {
		const privateRow = {
			...locked, get title(): string { throw new Error('Locked title read'); },
			preview: 'private-preview', content: 'private-body', pages: [{ title: 'private-page' }]
		};
		const { container, onUnlock } = setup([privateRow]);
		const button = screen.getByRole('button', { name: 'Unlock Section 1' });
		expect(button).toHaveAccessibleDescription('Idle timeout 10 min');
		expect(screen.getByRole('status')).toHaveTextContent('Locked');
		expect(container.innerHTML).not.toMatch(/opaque-1|private-/);
		expect(container.querySelector('input')).toBeNull();
		await fireEvent.click(button);
		expect(onUnlock.mock.calls).toEqual([[locked.id]]);
		expect(screen.getByRole('status')).toHaveTextContent('Locked');
	});

	it('isolates cleaned titles, ignores previews and keeps the action focused across lock changes', async () => {
		const row = { ...open, title: '\u202eميزانية\u0000\u0085\u2069<img>', preview: 'private-preview' };
		const { container, rerender, onLock } = setup([row]);
		const label = screen.getByRole('heading', { level: 3 });
		expect(label.querySelector('bdi[dir="auto"]')?.textContent).toBe('ميزانية<img>');
		expect(container.innerHTML).not.toMatch(/\p{Bidi_Control}|private-preview|opaque-2/u);
		expect(container.querySelector('img')).toBeNull();
		const button = screen.getByRole('button', { name: 'Lock now ميزانية<img>' });
		button.focus();
		await fireEvent.click(button);
		expect(onLock.mock.calls).toEqual([[open.id]]);
		await rerender({ sections: [{ ...locked, id: open.id }] });
		expect(button).toHaveFocus();
		expect(button).toHaveAccessibleName('Unlock Section 1');
		expect(container.innerHTML).not.toContain('ميزانية');
	});

	it.each([
		[open, open], [null], [{ ...open, id: 'bad\u202e' }], [{ ...open, locked: null }],
		[{ ...open, relockAtMs: undefined }], [{ ...open, relockAtMs: NaN }],
		[{ ...open, relockAtMs: start + 90_001 }], [{ ...open, retryAtMs: start + 1 }],
		[{ ...locked, idleTtlSeconds: 0 }], [{ ...locked, idleTtlSeconds: 86_401 }],
		[{ ...locked, idleTtlSeconds: 0.5 }], [{ ...locked, retryAtMs: Infinity }],
		[{ ...locked, retryAtMs: start + 300_001 }]
	].map(sections => ({ sections })))('rejects ambiguous or malformed snapshot %#', ({ sections }) => {
		const { container } = setup(sections as unknown as NotesSectionLock[]);
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain(open.title);
	});

	it('withholds actions without the corresponding callback', async () => {
		const onLock = vi.fn();
		render(NotesSectionLockPanel, { sections: [locked, open], onLock });
		const unlock = screen.getByRole('button', { name: 'Unlock Section 1' });
		expect(unlock).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(unlock);
		expect(onLock).not.toHaveBeenCalled();
	});
});

describe('Idle lock and backoff', () => {
	it('does not read the title of an already expired grant, even on first render', () => {
		setup([{ ...open, relockAtMs: start, get title(): string { throw new Error('Expired title read'); } }]);
		expect(screen.getByRole('button')).toHaveAccessibleName('Unlock Section 1');
		expect(screen.getByRole('status')).toHaveTextContent('Locked');
		expect(vi.getTimerCount()).toBe(0);
	});

	it('redacts exactly at expiry without restarting on refresh or changing focus', async () => {
		const { rerender, container, onUnlock, onLock } = setup([open]);
		const button = screen.getByRole('button');
		button.focus();
		expect(button).toHaveAccessibleDescription(/Idle timeout 1 min 30 s.*Locks in 3 s/);
		await advance(1000);
		await rerender({ sections: [{ ...open }] });
		expect(screen.getByRole('timer')).toHaveTextContent('Locks in 2 s');
		await advance(1499);
		expect(screen.getByRole('timer')).toHaveTextContent('Locks in 1 s');
		await advance(1);
		expect(container.innerHTML).not.toContain(open.title);
		expect(screen.queryByRole('timer')).toBeNull();
		expect(button).toHaveFocus();
		expect(button).toHaveAccessibleName('Unlock Section 1');
		expect(screen.getByRole('status')).toHaveTextContent('Locked');
		expect(onLock).not.toHaveBeenCalled();
		await fireEvent.click(button);
		expect(onUnlock.mock.calls).toEqual([[open.id]]);
	});

	it('honors a renewed deadline, catches up on return and never reopens after clock rollback', async () => {
		const { rerender, container } = setup([open]);
		await advance(2000);
		await rerender({ sections: [{ ...open, relockAtMs: start + 5000 }] });
		await advance(1000);
		expect(screen.getByRole('timer')).toHaveTextContent('Locks in 2 s');
		vi.setSystemTime(start + 6000);
		await fireEvent(document, new Event('visibilitychange'));
		expect(container.innerHTML).not.toContain(open.title);
		vi.setSystemTime(start);
		await fireEvent(window, new Event('pageshow'));
		expect(container.innerHTML).not.toContain(open.title);
	});

	it('expires the remaining grant after a clock advance followed by rollback', async () => {
		const { container } = setup([open]);
		vi.setSystemTime(open.relockAtMs - 500);
		await fireEvent(window, new Event('pageshow'));
		expect(screen.getByRole('timer')).toHaveTextContent('Locks in 1 s');
		vi.setSystemTime(start);
		await advance(500);
		expect(container.innerHTML).not.toContain(open.title);
		expect(screen.getByRole('button')).toHaveAccessibleName('Unlock Section 1');
	});

	it('ignores a stale lock click if a background timer was throttled', async () => {
		const { onLock, onUnlock } = setup([open]);
		vi.setSystemTime(open.relockAtMs);
		await fireEvent.click(screen.getByRole('button'));
		expect(onLock).not.toHaveBeenCalled();
		expect(onUnlock).not.toHaveBeenCalled();
		expect(screen.getByRole('button')).toHaveAccessibleName('Unlock Section 1');
	});

	it('blocks early retries, rounds up and clears the timer when unmounted', async () => {
		const { onUnlock, unmount } = setup([{ ...locked, retryAtMs: start + 1500 }, open]);
		const section = within(screen.getAllByRole('listitem')[0]);
		const button = section.getByRole('button');
		button.focus();
		expect(section.getByRole('timer')).toHaveTextContent('Try again in 2 s');
		await advance(1499);
		expect(section.getByRole('timer')).toHaveTextContent('Try again in 1 s');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(button);
		expect(onUnlock).not.toHaveBeenCalled();
		await advance(1);
		expect(section.queryByRole('timer')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onUnlock.mock.calls).toEqual([[locked.id]]);
		expect(vi.getTimerCount()).toBe(1);
		unmount();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('fences duplicate attempts across refreshes and discards late errors', async () => {
		const { onUnlock, rerender } = setup([locked]);
		const pending = Promise.withResolvers<void>();
		onUnlock.mockReturnValueOnce(pending.promise);
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ sections: [{ ...locked }] });
		expect(screen.getByRole('status')).toHaveTextContent('Request in progress');
		await fireEvent.click(button);
		expect(button).toHaveFocus();
		expect(onUnlock).toHaveBeenCalledOnce();
		await rerender({ sections: [{ ...open, id: locked.id }] });
		expect(button).toHaveAttribute('aria-disabled', 'false');
		pending.reject(new Error('private detail'));
		await advance(0);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button).toHaveAccessibleName('Lock now Finance');
	});

	it('reports a pending failure on the current row after an equivalent refresh', async () => {
		const { onUnlock, rerender, container } = setup([locked]);
		const pending = Promise.withResolvers<void>();
		onUnlock.mockReturnValueOnce(pending.promise);
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ sections: [{ ...locked }] });
		expect(screen.getByRole('status')).toHaveTextContent('Request in progress');
		pending.reject(new Error('private detail'));
		await advance(0);
		expect(screen.getByRole('alert')).toHaveTextContent('Check the lock status');
		expect(container.innerHTML).not.toContain('private detail');
		await fireEvent.click(screen.getByRole('button'));
		expect(onUnlock.mock.calls).toEqual([[locked.id], [locked.id]]);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('retires the previous unlock and lock error when the same section relocks', async () => {
		const { onUnlock, onLock, rerender } = setup([locked]);
		const previous = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		onUnlock.mockReturnValueOnce(previous.promise).mockReturnValueOnce(current.promise);
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender({ sections: [{ ...open, id: locked.id }] });
		await advance(2500);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onUnlock).toHaveBeenCalledTimes(2);
		previous.reject(new Error('stale'));
		await advance(0);
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(screen.queryByRole('alert')).toBeNull();
		current.resolve();
		await advance(0);

		await rerender({ sections: [{ ...open, id: locked.id, relockAtMs: start + 5000 }] });
		onLock.mockRejectedValueOnce(new Error('failed'));
		await fireEvent.click(button);
		expect(screen.getByRole('alert')).toHaveTextContent('Check the lock status');
		await advance(2500);
		expect(button).toHaveAccessibleName('Unlock Section 1');
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('keeps a new request pending when an earlier grant for the same ID settles', async () => {
		const { onUnlock, rerender } = setup([locked]);
		const previous = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		onUnlock.mockReturnValueOnce(previous.promise).mockReturnValueOnce(current.promise);
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ sections: null });
		await rerender({ sections: [locked] });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(onUnlock).toHaveBeenCalledTimes(2);
		previous.reject(new Error('private detail'));
		await advance(0);
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(screen.queryByRole('alert')).toBeNull();
		current.resolve();
		await advance(0);
		expect(button).toHaveAttribute('aria-disabled', 'false');
	});

	it('keeps formal recovery copy and focus through live locale changes', async () => {
		const { onUnlock, container } = setup([locked]);
		const panel = screen.getByRole('region');
		expect(panel).toHaveAttribute('lang', 'en');
		const button = screen.getByRole('button');
		button.focus();
		onUnlock.mockRejectedValueOnce(new Error('private detail'));
		await fireEvent.click(button);
		expect(screen.getByRole('alert')).toHaveTextContent('Check the lock status');
		expect(container.innerHTML).not.toContain('private detail');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('解锁 分区 1');
		expect(screen.getByRole('alert')).toHaveTextContent('请您');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Entsperren Abschnitt 1');
		expect(screen.getByRole('alert')).toHaveTextContent('Prüfen Sie');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onUnlock).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});
});

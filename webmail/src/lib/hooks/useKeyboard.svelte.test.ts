import { describe, it, expect, vi, afterEach } from 'vitest';
import { tick } from 'svelte';

const cleanups: Array<() => void> = [];
afterEach(() => {
	while (cleanups.length > 0) cleanups.pop()?.();
});

// Simulate keyboard events on document.body
function press(
	key: string,
	ctrlKey = false,
	metaKey = false,
	shiftKey = false,
	target: EventTarget = document.body
) {
	target.dispatchEvent(
		new KeyboardEvent('keydown', { key, ctrlKey, metaKey, shiftKey, bubbles: true })
	);
}

describe('useKeyboard', () => {
	it('registers a single-key shortcut and fires callback', async () => {
		const fn = vi.fn();
		const cleanup = (await import('./useKeyboard.svelte')).registerShortcut('r', fn);
		press('r');
		await tick();
		expect(fn).toHaveBeenCalledTimes(1);
		cleanup();
	});

	it('does not fire single-key shortcuts when Cmd or Ctrl is held', async () => {
		const rFn = vi.fn();
		const cFn = vi.fn();
		const qFn = vi.fn();
		const mod = await import('./useKeyboard.svelte');
		cleanups.push(mod.registerShortcut('r', rFn));
		cleanups.push(mod.registerShortcut('c', cFn));
		cleanups.push(mod.registerShortcut('?', qFn));

		press('r', false, true); // Cmd+R
		press('c', true, false); // Ctrl+C
		press('?', true, false, true); // Ctrl+?
		press('?', false, true, true); // Cmd+?
		await tick();

		expect(rFn).not.toHaveBeenCalled();
		expect(cFn).not.toHaveBeenCalled();
		expect(qFn).not.toHaveBeenCalled();
	});

	it('leaves Alt and Ctrl+Alt combinations to the browser', async () => {
		const { registerShortcut } = await import('./useKeyboard.svelte');
		const archive = vi.fn();
		const palette = vi.fn();
		cleanups.push(registerShortcut('e', archive));
		cleanups.push(registerShortcut('k', palette, { ctrl: true }));

		const init = { altKey: true, bubbles: true, cancelable: true };
		const altE = new KeyboardEvent('keydown', { ...init, key: 'e' });
		const ctrlAltK = new KeyboardEvent('keydown', { ...init, key: 'k', ctrlKey: true });
		document.body.dispatchEvent(altE);
		document.body.dispatchEvent(ctrlAltK);
		expect(archive).not.toHaveBeenCalled();
		expect(palette).not.toHaveBeenCalled();
		expect(altE.defaultPrevented).toBe(false);
		expect(ctrlAltK.defaultPrevented).toBe(false);
	});

	it('fires ? shortcut with or without shiftKey outside text inputs', async () => {
		const fn = vi.fn();
		const mod = await import('./useKeyboard.svelte');
		cleanups.push(mod.registerShortcut('?', fn));

		press('?', false, false, true);
		await tick();
		expect(fn).toHaveBeenCalledTimes(1);
	});

	it('does not fire when input field is focused', async () => {
		const fn = vi.fn();
		const input = document.createElement('input');
		document.body.appendChild(input);
		input.focus();
		const cleanup = (await import('./useKeyboard.svelte')).registerShortcut('r', fn);
		press('r');
		await tick();
		expect(fn).not.toHaveBeenCalled();
		document.body.removeChild(input);
		cleanup();
	});

	it('does not fire when event target is a textarea or contenteditable even without focus', async () => {
		const fn = vi.fn();
		const textarea = document.createElement('textarea');
		const editable = document.createElement('div');
		editable.setAttribute('contenteditable', 'true');
		document.body.append(textarea, editable);

		const cleanup = (await import('./useKeyboard.svelte')).registerShortcut('?', fn);
		press('?', false, false, true, textarea);
		press('?', false, false, true, editable);
		await tick();
		expect(fn).not.toHaveBeenCalled();

		textarea.remove();
		editable.remove();
		cleanup();
	});

	it('leaves typing inside a shadow root alone when the document sees the host', async () => {
		const { registerShortcut } = await import('./useKeyboard.svelte');
		const archive = vi.fn();
		cleanups.push(registerShortcut('e', archive));
		const host = document.createElement('div');
		const input = document.createElement('input');
		host.attachShadow({ mode: 'open' }).append(input);
		document.body.append(host);
		try {
			input.focus();
			expect(document.activeElement).toBe(host);
			const event = new KeyboardEvent('keydown', {
				key: 'e', bubbles: true, composed: true, cancelable: true
			});
			input.dispatchEvent(event);
			expect(archive).not.toHaveBeenCalled();
			expect(event.defaultPrevented).toBe(false);
		} finally {
			host.remove();
		}
	});

	it('fires Ctrl+K for command palette', async () => {
		const fn = vi.fn();
		const cleanup = (await import('./useKeyboard.svelte')).registerShortcut('k', fn, { ctrl: true });
		press('k', true, false);
		await tick();
		expect(fn).toHaveBeenCalledTimes(1);
		cleanup();
	});
});

it('skips shortcuts without throwing when storage is blocked and retries on the next key', async () => {
	const { registerShortcut } = await import('./useKeyboard.svelte');
	const archive = vi.fn();
	cleanups.push(registerShortcut('e', archive));
	const onError = vi.fn();
	const read = vi.spyOn(Storage.prototype, 'getItem').mockImplementationOnce(() => {
		throw new DOMException('Storage blocked', 'SecurityError');
	});
	window.addEventListener('error', onError);
	try {
		const event = new KeyboardEvent('keydown', { key: 'e', bubbles: true, cancelable: true });
		document.body.dispatchEvent(event);
		expect(read).toHaveBeenCalledWith('sj-keyboard-shortcuts');
		expect(onError).not.toHaveBeenCalled();
		expect(archive).not.toHaveBeenCalled();
		expect(event.defaultPrevented).toBe(false);
		press('e');
		expect(archive).toHaveBeenCalledTimes(1);
	} finally {
		window.removeEventListener('error', onError);
		read.mockRestore();
	}
});

it('checks the mail preference at dispatch without registering twice', async () => {
	const { registerShortcut, EMAIL_SHORTCUTS } = await import('./useKeyboard.svelte');
	const archive = vi.fn();
	cleanups.push(registerShortcut(EMAIL_SHORTCUTS.archive, archive));
	try {
		localStorage.setItem('sj-keyboard-shortcuts', 'false');
		press('e');
		expect(archive).not.toHaveBeenCalled();
		localStorage.setItem('sj-keyboard-shortcuts', 'true');
		press('e');
		expect(archive).toHaveBeenCalledTimes(1);
	} finally {
		localStorage.removeItem('sj-keyboard-shortcuts');
	}
});

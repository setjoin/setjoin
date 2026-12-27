import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { createRawSnippet } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { Dialog, SplitButton } from '$lib/components/ui';
import { MeetRoom } from '$lib/meet/room.svelte';
import CaptionsOverlay from './meet/CaptionsOverlay.svelte';
import ControlsBar from './meet/ControlsBar.svelte';

afterEach(cleanup);

describe('Keyboard focus', () => {
	it('wraps Tab in both directions and returns focus to the opener after Escape', async () => {
		const opener = document.createElement('button');
		document.body.append(opener);
		try {
			opener.focus();
			let closeRequests = 0;
			const dialog = render(Dialog, {
				open: true,
				title: 'Transcript',
				focusableBody: true,
				children: createRawSnippet(() => ({ render: () => '<p>Meeting notes</p>' })),
				onClose: () => closeRequests++
			});
			const modal = screen.getByRole('dialog', { name: 'Transcript' });
			const close = within(modal).getByRole('button', { name: /.+/ });
			const body = within(modal).getByRole('region', { name: 'Transcript' });
			expect(modal.getAttribute('aria-modal')).toBe('true');
			expect(document.activeElement).toBe(modal);
			await fireEvent.keyDown(modal, { key: 'Tab' });
			expect(document.activeElement).toBe(close);
			await fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
			expect(document.activeElement).toBe(body);
			await fireEvent.keyDown(body, { key: 'Tab' });
			expect(document.activeElement).toBe(close);

			opener.focus();
			expect(document.activeElement).toBe(modal);
			await fireEvent.keyDown(modal, { key: 'Escape' });
			expect(closeRequests).toBe(1);
			await dialog.rerender({ open: false });
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(document.activeElement).toBe(opener);
		} finally {
			opener.remove();
		}
	});

	it('keeps the menu tab stop on the focused enabled item and restores the collapsed trigger', async () => {
		render(SplitButton, {
			label: 'Send',
			menuLabel: 'Delivery options',
			items: [
				{ id: 'now', label: 'Now' },
				{ id: 'later', label: 'Later', disabled: true },
				{ id: 'tomorrow', label: 'Tomorrow' }
			]
		});
		const trigger = screen.getByRole('button', { name: 'Delivery options', expanded: false });
		trigger.focus();
		await fireEvent.keyDown(trigger, { key: 'ArrowUp' });
		expect(trigger.getAttribute('aria-expanded')).toBe('true');
		const menu = screen.getByRole('menu', { name: 'Delivery options' });
		const items = within(menu).getAllByRole('menuitem');
		expect(document.activeElement).toBe(items[2]);
		expect(items.map(item => item.tabIndex)).toEqual([-1, -1, 0]);
		await fireEvent.keyDown(items[2], { key: 'ArrowUp' });
		expect(document.activeElement).toBe(items[0]);
		expect(items.map(item => item.tabIndex)).toEqual([0, -1, -1]);
		await fireEvent.keyDown(items[0], { key: 'ArrowUp' });
		expect(document.activeElement).toBe(items[2]);
		await fireEvent.keyDown(items[2], { key: 'Escape' });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(trigger.getAttribute('aria-expanded')).toBe('false');
		expect(document.activeElement).toBe(trigger);
	});
});

describe('Live captions', () => {
	it('keeps focus and updates the action name and pressed state together as captions change', async () => {
		const room = new MeetRoom('vp8');
		const unexpected = () => { throw new Error('Unexpected meeting action'); };
		try {
			const bar = render(ControlsBar, {
				room, selfRole: 'cohost', locked: false, view: 'gallery', participants: [],
				whiteboardOpen: false, breakoutsEnabled: false, recordingEnabled: false,
				recordingState: 'idle', captionsEnabled: true, captionsConfigured: true,
				onViewChange: unexpected, onLock: unexpected, onKick: unexpected,
				onSetRole: unexpected, onLeave: unexpected, onEndForAll: unexpected,
				onStartRecording: unexpected, onStopRecording: unexpected,
				onStartCaptions: unexpected, onStopCaptions: unexpected
			});
			const start = { name: 'Turn on live captions', pressed: false };
			const stop = { name: 'Turn off live captions', pressed: true };
			const button = screen.getByRole('button', start);
			expect(button.tabIndex).toBe(0);
			button.focus();
			await bar.rerender({ captionsOn: true });
			expect(screen.getByRole('button', stop)).toBe(button);
			expect(document.activeElement).toBe(button);
			await bar.rerender({ captionsOn: false });
			expect(screen.getByRole('button', start)).toBe(button);
			expect(document.activeElement).toBe(button);
			await bar.rerender({ selfRole: 'member' });
			expect(screen.queryByRole('button', { name: /live captions/i })).toBeNull();
		} finally {
			room.disconnect();
		}
	});

	it('keeps one polite log mounted and excludes interim speech from announcements', async () => {
		const overlay = render(CaptionsOverlay, {
			captionsOn: false, segments: [], participantNames: { speaker: 'Alex' }
		});
		const log = screen.getByRole('log');
		expect(log.getAttribute('aria-live')).toBe('polite');
		const draft = { sid: '1', identity: 'speaker', text: 'Good', final: false };
		await overlay.rerender({ captionsOn: true, segments: [draft] });
		expect(screen.getByText('Good').closest('[aria-hidden="true"]')).not.toBeNull();
		expect(log.textContent).toBe('');

		const final = { ...draft, text: 'Good morning', final: true };
		await overlay.rerender({ segments: [final], finalsLog: [final] });
		const line = within(log).getByText('Alex: Good morning');
		await overlay.rerender({ segments: [], hideTranscript: true });
		expect(within(log).getByText('Alex: Good morning')).toBe(line);
		await overlay.rerender({ captionsOn: false, finalsLog: [] });
		expect(screen.getByRole('log')).toBe(log);
		expect(log.textContent).toBe('');
	});
});

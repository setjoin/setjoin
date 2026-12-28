import { describe, expect, it } from 'vitest';
import { captionStatus, isMuteShortcut, meetingControls, type MeetingState } from './controls';
import { copy } from './copy';

const joined = {
	phase: 'joined', muted: false, share: 'idle', captions: 'authorized-live',
} as const satisfies MeetingState;

describe('member caption status', () => {
	it.each(['en', 'zh', 'de'] as const)('provides distinct visible, announced reasons in %s', language => {
		const reasons = [
			'authorized-service-lost', 'feature-disabled', 'not-configured',
			'access-denied', 'authorization-unknown',
		] as const;
		const texts = reasons.map(reason => {
			const status = captionStatus(language, reason);
			expect(status).toStrictEqual({
				role: 'status', 'aria-live': 'polite', 'aria-atomic': true,
				text: copy[language].captions[reason], announceFinals: false,
			});
			expect(status.text.trim()).not.toBe('');
			return status.text;
		});
		expect(new Set(texts).size).toBe(reasons.length);
		expect(captionStatus(language)).toStrictEqual(captionStatus(language, 'authorization-unknown'));
	});

	it('limits announcements to an authorized live feed without requesting activation', () => {
		expect(captionStatus('en', 'authorized-live')).toStrictEqual({
			role: 'status', 'aria-live': 'polite', 'aria-atomic': true,
			text: 'Live captions are on.', announceFinals: true,
		});
		const lost = meetingControls('en', { ...joined, captions: 'authorized-service-lost' }, joined);
		expect(lost).toMatchObject({
			focus: null,
			captions: { announceFinals: false, text: expect.stringContaining('connection was lost') },
		});
		expect(meetingControls('en', { phase: 'left', captions: 'authorized-live' })).not.toHaveProperty('captions');
	});

	it('uses formal access explanations', () => {
		expect(captionStatus('zh', 'access-denied').text).toContain('您无权');
		expect(captionStatus('de', 'access-denied').text).toContain('Sie dürfen');
	});
});

describe('meeting control states', () => {
	it('keeps joining gated, identifies retry and returns to entry after leaving', () => {
		expect(meetingControls('en', { phase: 'ready' })).toMatchObject({ join: { disabled: true } });
		expect(meetingControls('en', { phase: 'join-failed', canJoin: true })).toStrictEqual({
			focus: 'join', join: { label: 'Try joining again', disabled: false },
			status: 'You couldn’t join the meeting. Try again.',
		});
		expect(meetingControls('en', joined).focus).toBe('controls');
		const left = meetingControls('en', { phase: 'left' }, joined);
		expect(left.focus).toBe('entry');
		expect(left).toHaveProperty('status', expect.stringContaining('Other participants can continue'));
		expect(left).not.toHaveProperty('mute');
	});

	it('keeps mute state, shortcut and label in sync without moving focus', () => {
		const active = meetingControls('en', joined);
		expect(active).toHaveProperty('mute', {
			label: 'Mute microphone', disabled: false, 'aria-pressed': false,
			'aria-keyshortcuts': 'M', status: 'Microphone on',
		});
		const muted = meetingControls('en', { ...joined, muted: true }, joined);
		expect(muted.focus).toBeNull();
		expect(muted).toMatchObject({
			mute: { label: 'Unmute microphone', 'aria-pressed': true, status: 'Microphone muted' },
		});
		const unavailable = meetingControls('en', { phase: 'joined' });
		expect(unavailable).toMatchObject({
			mute: { disabled: true, 'aria-keyshortcuts': undefined },
			share: { 'aria-disabled': true },
			leave: { label: 'Leave meeting' },
		});
	});

	it.each([
		{ share: 'sharing', disabled: false, pressed: true, status: 'Select Stop sharing' },
		{ share: 'cancelled', disabled: false, pressed: false, status: 'cancelled' },
		{ share: 'denied', disabled: true, pressed: false, status: 'permission' },
	] as const)('returns focus to the share control on $share', ({ share, disabled, pressed, status }) => {
		const state = { ...joined, share };
		const controls = meetingControls('en', state, joined);
		expect(controls.focus).toBe('share');
		expect(controls).toHaveProperty('share', {
			label: pressed ? 'Stop sharing' : 'Share screen',
			'aria-pressed': pressed, 'aria-disabled': disabled, status: expect.stringContaining(status),
		});
		expect(meetingControls('de', state, state).focus).toBeNull();
	});
});

describe('mute shortcut', () => {
	it('matches plain M only with an active, known microphone', () => {
		for (const key of ['m', 'M']) {
			const event = new KeyboardEvent('keydown', { key });
			expect(isMuteShortcut(event, joined)).toBe(true);
			expect(isMuteShortcut(new KeyboardEvent('keyup', { key }), joined)).toBe(false);
			expect(isMuteShortcut(event, { phase: 'left', muted: true })).toBe(false);
			expect(isMuteShortcut(event, { phase: 'joined' })).toBe(false);
		}
	});

	it('respects an editor inside a shadow root during dispatch', () => {
		const host = document.createElement('div');
		const editor = document.createElement('textarea');
		host.attachShadow({ mode: 'open' }).append(editor);
		const matches: boolean[] = [];
		host.addEventListener('keydown', event => matches.push(isMuteShortcut(event, joined)));
		editor.dispatchEvent(new KeyboardEvent('keydown', { key: 'm', composed: true, bubbles: true }));
		expect(matches).toEqual([false]);
	});

	it('leaves native activation, composition, modifiers, repetition and consumed keys alone', () => {
		for (const init of [
			{ key: 'Enter' }, { key: ' ' }, { key: 'Tab' }, { key: 'Escape' },
			{ repeat: true }, { isComposing: true }, { altKey: true }, { ctrlKey: true },
			{ metaKey: true }, { shiftKey: true },
		]) {
			expect(isMuteShortcut(new KeyboardEvent('keydown', { key: 'm', ...init }), joined)).toBe(false);
		}
		const consumed = new KeyboardEvent('keydown', { key: 'm', cancelable: true });
		consumed.preventDefault();
		expect(isMuteShortcut(consumed, joined)).toBe(false);
	});

	it('does not consume typing in form controls or nested rich text and ARIA editors', () => {
		const editable = document.createElement('div');
		editable.setAttribute('contenteditable', 'true');
		const textbox = document.createElement('div');
		textbox.setAttribute('role', 'textbox');
		for (const target of [
			document.createElement('input'), document.createElement('textarea'), document.createElement('select'),
			editable.appendChild(document.createElement('span')), textbox.appendChild(document.createElement('span')),
		]) {
			const event = new KeyboardEvent('keydown', { key: 'm', bubbles: true });
			target.dispatchEvent(event);
			expect(isMuteShortcut(event, joined)).toBe(false);
			expect(event.defaultPrevented).toBe(false);
		}
	});
});

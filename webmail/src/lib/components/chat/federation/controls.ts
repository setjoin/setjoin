import type { Locale } from '$lib/i18n';
import { copy } from './copy';

export type CaptionState = keyof typeof copy.en.captions;

export interface MeetingState {
	readonly phase: 'ready' | 'join-failed' | 'joined' | 'left';
	readonly canJoin?: boolean;
	readonly muted?: boolean;
	readonly captions?: CaptionState;
	readonly share?: 'idle' | 'sharing' | 'cancelled' | 'denied';
}

/** A member can follow an existing feed. Reading status never requests media. */
export function captionStatus(language: Locale, state?: CaptionState) {
	const labels = copy[language].captions;
	const known = typeof state === 'string' && Object.hasOwn(labels, state);
	return {
		role: 'status',
		'aria-live': 'polite',
		'aria-atomic': true,
		text: known ? labels[state] : labels['authorization-unknown'],
		announceFinals: state === 'authorized-live',
	} as const;
}

/**
 * Render actions as native buttons in this order for Tab, Shift+Tab, Enter and Space.
 * Keep the caption status outside the tab order. Pass the last snapshot to
 * avoid moving focus on caption, language or microphone updates.
 */
export function meetingControls(language: Locale, state: MeetingState, previous?: MeetingState) {
	const labels = copy[language];
	if (state.phase !== 'joined') {
		const failed = state.phase === 'join-failed';
		return {
			focus: previous?.phase === state.phase ? null : state.canJoin === true ? 'join' : 'entry',
			join: { label: failed ? labels.retry : labels.join, disabled: state.canJoin !== true },
			status: failed ? labels.joinFailed : state.phase === 'left' ? labels.left : '',
		} as const;
	}

	const micKnown = typeof state.muted === 'boolean';
	const sharing = state.share === 'sharing';
	const pickerClosed = previous?.share !== state.share &&
		(sharing || state.share === 'denied' || state.share === 'cancelled');
	const shareStatus = sharing ? labels.sharing
		: state.share === 'denied' ? labels.denied
		: state.share === 'cancelled' ? labels.cancelled : '';
	return {
		focus: previous?.phase !== 'joined' ? 'controls' : pickerClosed ? 'share' : null,
		mute: {
			label: state.muted === true ? labels.unmute : labels.mute,
			disabled: !micKnown,
			'aria-pressed': micKnown ? state.muted : undefined,
			'aria-keyshortcuts': micKnown ? 'M' : undefined,
			status: !micKnown ? labels.micUnknown : state.muted ? labels.muted : labels.unmuted,
		},
		captions: captionStatus(language, state.captions),
		share: {
			label: sharing ? labels.stop : labels.share,
			// Remain focusable after a denied picker. Guard activation with this flag.
			'aria-disabled': !sharing && state.share !== 'idle' && state.share !== 'cancelled',
			'aria-pressed': sharing,
			status: shareStatus,
		},
		leave: { label: labels.leave },
	} as const;
}

/** Call from the meeting's keydown handler. Leave editing and native activation alone. */
export function isMuteShortcut(event: KeyboardEvent, state: MeetingState): boolean {
	if (event.type !== 'keydown' || state.phase !== 'joined' || typeof state.muted !== 'boolean' ||
		(event.key !== 'm' && event.key !== 'M') || event.defaultPrevented || event.repeat ||
		event.isComposing || event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) {
		return false;
	}
	// A shadow host can mask the editor that actually received the keystroke.
	const target = event.composedPath()[0] ?? event.target;
	return !(target instanceof Element && target.closest(
		'input, textarea, select, [contenteditable], [role="textbox"], [role="searchbox"], [role="combobox"]',
	));
}

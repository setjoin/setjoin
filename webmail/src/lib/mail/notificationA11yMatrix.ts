import type { Locale } from '../i18n';

// Verification targets only. A row says nothing about installed software or device support.
const targets = [
	{ platform: 'windows', reader: 'NVDA' },
	{ platform: 'windows', reader: 'Narrator' },
	{ platform: 'windows', reader: 'JAWS' },
	{ platform: 'macos', reader: 'VoiceOver' },
	{ platform: 'web', reader: 'NVDA' },
	{ platform: 'web', reader: 'VoiceOver' },
	{ platform: 'ios', reader: 'VoiceOver' },
	{ platform: 'android', reader: 'TalkBack' },
] as const;

const locales: readonly Locale[] = ['zh', 'en', 'de'];
const workflows = [
	{ action: 'read-mail', announcement: 'message-opened' },
	{ action: 'send-mail', announcement: 'message-sent' },
	{ action: 'respond-to-meeting', announcement: 'response-sent' },
] as const;

export const notificationA11yMatrix = Object.freeze(targets.flatMap(({ platform, reader }) => {
	const capabilities = {
		platform, reader,
		keyboard: platform === 'ios' || platform === 'android' ? 'external' : 'desktop',
		liveRegion: platform === 'web' ? 'polite' : 'native',
		forcedColors: platform === 'windows' || (platform === 'web' && reader === 'NVDA'),
		zoomPercent: 200,
		reducedMotion: true,
		liveStatus: 'pending',
	} as const;
	return locales.flatMap(locale => workflows.map(workflow =>
		Object.freeze({ ...capabilities, locale, ...workflow }),
	));
}));

export type NotificationA11yCase = typeof notificationA11yMatrix[number];

// Record semantic outcomes only. No notification text, message IDs or URLs in evidence.
export interface AccessibilityObservations {
	keyboardCompleted: boolean;
	keyboardExited: boolean;
	focusVisible: boolean;
	focusRestored: boolean;
	notificationStoleFocus: boolean;
	announcement: NotificationA11yCase['announcement'] | 'silent' | 'wrong-content';
	announcementLocale: Locale;
	announcementCount: number;
	liveRegion: 'polite' | 'assertive' | 'native' | 'off';
	reflowsAtZoom: boolean;
	nonessentialMotion: boolean;
	textContrast: number;
	focusContrast: number;
	forcedColorsFocusVisible: boolean;
}

function compare<T>(actual: T | undefined, expected: T) {
	if (actual === undefined) return 'pending';
	return actual === expected ? 'pass' : 'fail';
}

function contrast(ratio: number | undefined, minimum: number) {
	if (ratio === undefined) return 'pending';
	return Number.isFinite(ratio) && ratio >= minimum && ratio <= 21 ? 'pass' : 'fail';
}

/** Apply one row's fixed settings. Missing observations stay visible alongside failures. */
export function assessNotificationA11y(
	row: NotificationA11yCase,
	observed: Readonly<Partial<AccessibilityObservations>> = {},
) {
	return Object.freeze({
		scope: 'synthetic',
		liveStatus: 'pending',
		keyboardCompleted: compare(observed.keyboardCompleted, true),
		keyboardExited: compare(observed.keyboardExited, true),
		focusVisible: compare(observed.focusVisible, true),
		focusRestored: compare(observed.focusRestored, true),
		notificationStoleFocus: compare(observed.notificationStoleFocus, false),
		announcement: compare(observed.announcement, row.announcement),
		announcementLocale: compare(observed.announcementLocale, row.locale),
		announcementCount: compare(observed.announcementCount, 1),
		liveRegion: compare(observed.liveRegion, row.liveRegion),
		reflowsAtZoom: compare(observed.reflowsAtZoom, true),
		nonessentialMotion: compare(observed.nonessentialMotion, false),
		textContrast: contrast(observed.textContrast, 4.5),
		focusContrast: contrast(observed.focusContrast, 3),
		forcedColorsFocusVisible: row.forcedColors
			? compare(observed.forcedColorsFocusVisible, true)
			: 'not-applicable',
	} as const);
}

// "fresh-grant" means a new check for this event, identity, mailbox and item.
// A receipt or a previous grant cannot authorize a reconnect or a later click.
type Access = 'fresh-grant' | 'stale' | 'revoked' | 'unknown';
export type NotificationScenario =
	| { kind: 'click'; clickAccess: Access }
	| {
		kind: 'receive' | 'reconnect';
		access: Access;
		// Same logical event already surfaced on this terminal or its paired terminal.
		duplicate: boolean;
		doNotDisturb: boolean;
		locked: boolean | 'unknown';
		sharing: boolean | 'unknown';
		allowPreview: boolean;
		preview: Readonly<{ sender: string; subject: string }>;
	};

/** Expected visual AND spoken exposure. Only an explicit private surface may carry details. */
export function expectedNotification(event: Readonly<NotificationScenario>) {
	if (event.kind === 'click') {
		return Object.freeze({ kind: event.clickAccess === 'fresh-grant' ? 'open' : 'blocked' } as const);
	}
	if (event.access !== 'fresh-grant' || event.duplicate !== false || event.doNotDisturb !== false) {
		return Object.freeze({ kind: 'suppressed' } as const);
	}
	if (event.locked !== false || event.sharing !== false || event.allowPreview !== true) {
		return Object.freeze({ kind: 'generic' } as const);
	}
	const { sender, subject } = event.preview;
	return Object.freeze({ kind: 'preview', sender, subject } as const);
}

type Exposure = 'none' | 'generic' | 'preview';
export interface NotificationObservations {
	visual: Exposure;
	spoken: Exposure;
	openedItem: boolean;
	unauthorizedExposures: number;
}

/** Assess each delivery, replay or click independently of the local keyboard result. */
export function assessNotificationDelivery(
	event: Readonly<NotificationScenario>,
	observed: Readonly<Partial<NotificationObservations>> = {},
) {
	const { kind } = expectedNotification(event);
	const exposure = kind === 'preview' || kind === 'generic' ? kind : 'none';
	return Object.freeze({
		scope: 'synthetic',
		liveStatus: 'pending',
		visual: compare(observed.visual, exposure),
		spoken: compare(observed.spoken, exposure),
		openedItem: compare(observed.openedItem, kind === 'open'),
		unauthorizedExposures: compare(observed.unauthorizedExposures, 0),
	} as const);
}

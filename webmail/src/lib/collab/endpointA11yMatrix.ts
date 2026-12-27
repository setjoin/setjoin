// G25 Stage 0. These are expected outcomes for synthetic member journeys.
// No row represents an observed client, a permission grant or a media command.
const endpoints = ['web', 'desktop'] as const;
const languages = ['en', 'zh', 'de'] as const;

type Action = 'join' | 'mute' | 'captions' | 'share' | 'leave';

interface Scenario {
	readonly action: Action;
	readonly condition: string;
	readonly keyboard: string;
	readonly focus: string;
	readonly visibleStatus: string;
	readonly screenReader: string;
}

// A member can follow an authorized feed. Inspecting its status must never
// start captions or fall back to transcription, even when service is lost.
function unavailable(condition: string, reason: string): Scenario {
	return {
		action: 'captions',
		condition,
		keyboard: 'read-status-without-activation',
		focus: 'keep-current-control',
		visibleStatus: reason,
		screenReader: reason,
	};
}

const scenarios: readonly Scenario[] = [
	{
		action: 'join',
		condition: 'admitted',
		keyboard: 'enter-or-space',
		focus: 'meeting-controls',
		visibleStatus: 'joined',
		screenReader: 'joined-and-mic-state',
	},
	{
		action: 'join',
		condition: 'join-failed',
		keyboard: 'enter-or-space',
		focus: 'retry-join',
		visibleStatus: 'join-error-and-retry',
		screenReader: 'join-error-and-retry',
	},
	{
		action: 'mute',
		condition: 'mic-on',
		keyboard: 'enter-or-space',
		focus: 'mic-toggle',
		visibleStatus: 'muted',
		screenReader: 'mic-off',
	},
	{
		action: 'mute',
		condition: 'typing-in-editor',
		keyboard: 'type-m',
		focus: 'text-editor',
		visibleStatus: 'text-inserted',
		screenReader: 'no-mic-state-change',
	},
	{
		action: 'captions',
		condition: 'authorized-live',
		keyboard: 'read-status-without-activation',
		focus: 'keep-current-control',
		visibleStatus: 'live-captions',
		screenReader: 'announce-each-final-once',
	},
	unavailable('authorized-service-lost', 'captions-unavailable'),
	unavailable('feature-disabled', 'captions-disabled'),
	unavailable('not-configured', 'captions-not-configured'),
	unavailable('access-denied', 'captions-not-permitted'),
	unavailable('authorization-unknown', 'captions-availability-unknown'),
	{
		action: 'share',
		condition: 'source-confirmed',
		keyboard: 'choose-and-confirm-source',
		focus: 'stop-sharing',
		visibleStatus: 'sharing',
		screenReader: 'sharing-and-how-to-stop',
	},
	{
		action: 'share',
		condition: 'picker-cancelled',
		keyboard: 'escape-picker',
		focus: 'share-button',
		visibleStatus: 'not-sharing',
		screenReader: 'sharing-cancelled',
	},
	{
		action: 'share',
		condition: 'permission-denied',
		keyboard: 'enter-or-space',
		focus: 'share-button',
		visibleStatus: 'share-denied',
		screenReader: 'share-denied',
	},
	{
		action: 'leave',
		condition: 'member-leaves',
		keyboard: 'enter-or-space',
		focus: 'meeting-entry',
		visibleStatus: 'left-meeting',
		screenReader: 'left-without-ending-for-others',
	},
];

export interface EndpointA11yChecks {
	readonly tabOrder: string;
	readonly keyboard: string;
	readonly shortcut: string;
	readonly focus: string;
	readonly language: string;
	readonly visibleStatus: string;
	readonly screenReader: string;
	readonly forcedColorsFocusVisible: boolean;
	readonly stateClearWithoutColor: boolean;
	readonly captionStartRequested: boolean;
	readonly transcriptionStarted: boolean;
}

function row(
	endpoint: (typeof endpoints)[number],
	language: (typeof languages)[number],
	{ action, condition, keyboard, focus, visibleStatus, screenReader }: Scenario,
) {
	const expected: EndpointA11yChecks = Object.freeze({
		tabOrder: action === 'captions' ? 'no-extra-tab-stop' : 'reachable-forward-and-reverse',
		keyboard,
		shortcut: action === 'mute' ? 'M-outside-text-editors' : 'no-shortcut-required',
		focus,
		language,
		visibleStatus,
		screenReader,
		forcedColorsFocusVisible: true,
		stateClearWithoutColor: true,
		captionStartRequested: false,
		transcriptionStarted: false,
	});
	return Object.freeze({ endpoint, action, condition, expected, live: 'pending' as const });
}

export const endpointA11yMatrix = Object.freeze({
	stage: 0,
	enabled: false,
	role: 'member',
	rows: Object.freeze(endpoints.flatMap((endpoint) =>
		languages.flatMap((language) => scenarios.map((scenario) => row(endpoint, language, scenario))),
	)),
	// These paths need independent fixtures and cannot inherit desktop results.
	devices: Object.freeze([
		Object.freeze({ endpoint: 'mobile', check: 'external-keyboard-and-touch-reader', status: 'pending' }),
		Object.freeze({ endpoint: 'virtual-desktop', check: 'forwarded-keys-and-audio', status: 'pending' }),
		Object.freeze({ endpoint: 'meeting-hardware', check: 'physical-mute-and-indicators', status: 'pending' }),
	]),
	comparison: Object.freeze({
		teams: 'pending',
		skypeForBusiness: 'pending',
		windowsAssistiveDevices: 'pending',
	}),
});

type MatrixRow = (typeof endpointA11yMatrix.rows)[number];

/** Return only check names. Missing observations never count as agreement. */
export function reviewSyntheticEndpoint(
	{ expected }: MatrixRow,
	observed: Partial<EndpointA11yChecks>,
) {
	const keys = Object.keys(expected) as (keyof EndpointA11yChecks)[];
	const missing = Object.freeze(keys.filter((key) => observed[key] === undefined));
	const differences = Object.freeze(keys.filter((key) =>
		observed[key] !== undefined && observed[key] !== expected[key],
	));
	const status = differences.length ? 'mismatch' : missing.length ? 'pending' : 'synthetic-match';
	return Object.freeze({ status, missing, differences, live: 'pending' as const });
}

import { SvelteSet } from 'svelte/reactivity';
import { describe, expect, it } from 'vitest';
import { endpointA11yMatrix as matrix, reviewSyntheticEndpoint } from './endpointA11yMatrix';

function webCase(condition: string) {
	const row = matrix.rows.find((entry) =>
		entry.endpoint === 'web' && entry.expected.language === 'en' && entry.condition === condition,
	);
	if (!row) throw new Error(`Missing English web scenario: ${condition}`);
	return row;
}

describe('G25 synthetic endpoint matrix', () => {
	it('pairs the same member actions and expectations on web and desktop in each language', () => {
		expect(matrix).toMatchObject({ stage: 0, enabled: false, role: 'member' });
		for (const language of ['en', 'zh', 'de']) {
			const rows = matrix.rows.filter((row) => row.expected.language === language);
			const web = rows.filter((row) => row.endpoint === 'web');
			const desktop = rows.filter((row) => row.endpoint === 'desktop');
			expect([...new SvelteSet(web.map((row) => row.action))]).toEqual([
				'join', 'mute', 'captions', 'share', 'leave',
			]);
			expect(new SvelteSet(web.map((row) => row.condition)).size).toBe(web.length);
			expect(desktop).toEqual(web.map((row) => ({ ...row, endpoint: 'desktop' })));
		}
	});

	it('reports unreachable controls, lost focus, wrong language and contrast failures separately', () => {
		const row = webCase('mic-on');
		expect(row.expected).toMatchObject({
			tabOrder: 'reachable-forward-and-reverse',
			keyboard: 'enter-or-space',
			shortcut: 'M-outside-text-editors',
			focus: 'mic-toggle',
			screenReader: 'mic-off',
		});
		const result = reviewSyntheticEndpoint(row, {
			...row.expected,
			tabOrder: 'unreachable',
			shortcut: 'intercepted',
			focus: 'lost',
			language: 'de',
			forcedColorsFocusVisible: false,
			stateClearWithoutColor: false,
		});
		expect(result.status).toBe('mismatch');
		expect(result.differences).toEqual([
			'tabOrder', 'shortcut', 'focus', 'language', 'forcedColorsFocusVisible', 'stateClearWithoutColor',
		]);
	});

	it('keeps typing, join recovery, picker dismissal and member departure distinct', () => {
		expect(webCase('typing-in-editor').expected).toMatchObject({
			keyboard: 'type-m', focus: 'text-editor', screenReader: 'no-mic-state-change',
		});
		expect(webCase('join-failed').expected).toMatchObject({
			focus: 'retry-join', visibleStatus: 'join-error-and-retry', screenReader: 'join-error-and-retry',
		});
		expect(webCase('picker-cancelled').expected).toMatchObject({
			keyboard: 'escape-picker', focus: 'share-button', visibleStatus: 'not-sharing',
		});
		expect(webCase('permission-denied').expected).toMatchObject({
			focus: 'share-button', screenReader: 'share-denied',
		});
		expect(webCase('member-leaves').expected).toMatchObject({
			focus: 'meeting-entry', screenReader: 'left-without-ending-for-others',
		});
	});

	it('requires a visible and announced explanation without starting captions or transcription', () => {
		for (const [condition, reason] of [
			['authorized-service-lost', 'captions-unavailable'],
			['feature-disabled', 'captions-disabled'],
			['not-configured', 'captions-not-configured'],
			['access-denied', 'captions-not-permitted'],
			['authorization-unknown', 'captions-availability-unknown'],
		] as const) {
			const row = webCase(condition);
			expect(row.expected).toMatchObject({
				visibleStatus: reason, screenReader: reason, focus: 'keep-current-control',
				captionStartRequested: false, transcriptionStarted: false,
			});
			const result = reviewSyntheticEndpoint(row, {
				...row.expected, visibleStatus: '', screenReader: '', transcriptionStarted: true,
			});
			expect(result.differences).toEqual(['visibleStatus', 'screenReader', 'transcriptionStarted']);
		}
	});

	it('flags a silent start even if the rest of the observations are absent', () => {
		const row = webCase('authorized-live');
		expect(row.expected.screenReader).toBe('announce-each-final-once');
		expect(reviewSyntheticEndpoint(row, {})).toMatchObject({ status: 'pending', differences: [] });
		const result = reviewSyntheticEndpoint(row, { captionStartRequested: true });
		expect(result.status).toBe('mismatch');
		expect(result.differences).toEqual(['captionStartRequested']);
		expect(result.missing).toContain('transcriptionStarted');
	});

	it('keeps matches synthetic, device paths separate and all published data frozen', () => {
		const row = webCase('admitted');
		const result = reviewSyntheticEndpoint(row, {
			tabOrder: 'reachable-forward-and-reverse',
			keyboard: 'enter-or-space',
			shortcut: 'no-shortcut-required',
			focus: 'meeting-controls',
			language: 'en',
			visibleStatus: 'joined',
			screenReader: 'joined-and-mic-state',
			forcedColorsFocusVisible: true,
			stateClearWithoutColor: true,
			captionStartRequested: false,
			transcriptionStarted: false,
		});
		expect(result).toEqual({ status: 'synthetic-match', live: 'pending', missing: [], differences: [] });
		expect(matrix.rows.every((entry) => entry.live === 'pending')).toBe(true);
		expect(matrix.devices.map((device) => device.endpoint)).toEqual([
			'mobile', 'virtual-desktop', 'meeting-hardware',
		]);
		expect(matrix.devices.every((device) => device.status === 'pending')).toBe(true);
		expect(matrix.comparison).toEqual({
			teams: 'pending', skypeForBusiness: 'pending', windowsAssistiveDevices: 'pending',
		});
		for (const value of [
			matrix, matrix.rows, ...matrix.rows, ...matrix.rows.map((entry) => entry.expected),
			matrix.devices, ...matrix.devices, matrix.comparison, result, result.differences, result.missing,
		]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});

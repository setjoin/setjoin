import { describe, expect, it } from 'vitest';
import {
	assessNotificationA11y,
	assessNotificationDelivery,
	expectedNotification,
	notificationA11yMatrix,
	type AccessibilityObservations,
	type NotificationScenario,
} from './notificationA11yMatrix';

const windows = notificationA11yMatrix.find(row =>
	row.platform === 'windows' && row.reader === 'NVDA' && row.locale === 'zh' && row.action === 'read-mail',
);
if (!windows) throw new Error('Missing Windows NVDA reference case');

describe('synthetic keyboard and screen reader matrix', () => {
	it('covers every reader, language and task exactly once with fixed settings', () => {
		const readers = [
			'windows/NVDA', 'windows/Narrator', 'windows/JAWS', 'macos/VoiceOver',
			'web/NVDA', 'web/VoiceOver', 'ios/VoiceOver', 'android/TalkBack',
		];
		const actions = ['read-mail', 'send-mail', 'respond-to-meeting'];
		const expected = readers.flatMap(pair => ['zh', 'en', 'de'].flatMap(locale =>
			actions.map(action => [pair, locale, action].join('/')),
		));
		const keys = notificationA11yMatrix.map(row =>
			[row.platform, row.reader, row.locale, row.action].join('/'),
		);
		expect(keys.sort()).toEqual(expected.sort());
		expect(Object.isFrozen(notificationA11yMatrix)).toBe(true);
		for (const row of notificationA11yMatrix) {
			expect(Object.isFrozen(row)).toBe(true);
			expect(row).toMatchObject({
				zoomPercent: 200, reducedMotion: true, liveStatus: 'pending',
				keyboard: ['ios', 'android'].includes(row.platform) ? 'external' : 'desktop',
				liveRegion: row.platform === 'web' ? 'polite' : 'native',
			});
		}
	});

	it('keeps device evidence pending even when all synthetic checks match', () => {
		const observations: AccessibilityObservations = {
			keyboardCompleted: true, keyboardExited: true,
			focusVisible: true, focusRestored: true, notificationStoleFocus: false,
			announcement: 'message-opened', announcementLocale: 'zh', announcementCount: 1,
			liveRegion: 'native', reflowsAtZoom: true, nonessentialMotion: false,
			textContrast: 4.5, focusContrast: 3, forcedColorsFocusVisible: true,
		};
		const result = assessNotificationA11y(windows, observations);
		expect(Object.isFrozen(result)).toBe(true);
		expect(result).toMatchObject({ scope: 'synthetic', liveStatus: 'pending' });
		for (const key of Object.keys(observations)) {
			expect(result).toHaveProperty(key, 'pass');
		}
	});

	it('separates missing evidence from traps, stolen focus, motion and contrast failures', () => {
		expect(assessNotificationA11y(windows, {
			keyboardExited: false, focusRestored: false, notificationStoleFocus: true,
			reflowsAtZoom: false, nonessentialMotion: true, forcedColorsFocusVisible: false,
			textContrast: 4.499, focusContrast: 2.999,
		})).toMatchObject({
			keyboardCompleted: 'pending', focusVisible: 'pending', announcement: 'pending',
			keyboardExited: 'fail', focusRestored: 'fail', notificationStoleFocus: 'fail',
			reflowsAtZoom: 'fail', nonessentialMotion: 'fail', forcedColorsFocusVisible: 'fail',
			textContrast: 'fail', focusContrast: 'fail',
		});
		for (const ratio of [NaN, Infinity, 21.01]) {
			expect(assessNotificationA11y(windows, { textContrast: ratio }).textContrast).toBe('fail');
		}
	});

	it('requires one polite Web announcement in the task language with the right outcome', () => {
		const web = notificationA11yMatrix.find(row =>
			row.platform === 'web' && row.reader === 'VoiceOver' &&
			row.locale === 'de' && row.action === 'respond-to-meeting',
		);
		if (!web) throw new Error('Missing German Web meeting case');
		expect(assessNotificationA11y(web, {
			announcement: 'response-sent', announcementLocale: 'de', announcementCount: 1, liveRegion: 'polite',
		})).toMatchObject({
			announcement: 'pass', announcementLocale: 'pass', announcementCount: 'pass',
			liveRegion: 'pass', forcedColorsFocusVisible: 'not-applicable',
		});
		for (const count of [0, 2]) {
			expect(assessNotificationA11y(web, {
				announcement: 'message-sent', announcementLocale: 'en', announcementCount: count, liveRegion: 'off',
			})).toMatchObject({
				announcement: 'fail', announcementLocale: 'fail', announcementCount: 'fail', liveRegion: 'fail',
			});
		}
	});
});

const preview = { sender: 'Sample A', subject: 'Meeting 2024-06-15', body: 'Private fixture', id: 'sample-1' };
const receipt = {
	kind: 'receive', access: 'fresh-grant', duplicate: false, doNotDisturb: false,
	locked: false, sharing: false, allowPreview: true, preview,
} as const satisfies NotificationScenario;

describe('synthetic notification privacy and navigation', () => {
	it('projects only permitted fields and drops all details on restricted or uncertain surfaces', () => {
		const allowed = expectedNotification(receipt);
		expect(allowed).toEqual({ kind: 'preview', sender: preview.sender, subject: preview.subject });
		expect(Object.isFrozen(allowed)).toBe(true);
		for (const restriction of [
			{ locked: true }, { sharing: true }, { locked: 'unknown' }, { sharing: 'unknown' }, { allowPreview: false },
		] as const) {
			const redacted = expectedNotification({ ...receipt, ...restriction });
			expect(redacted).toStrictEqual({ kind: 'generic' });
			expect(Object.isFrozen(redacted)).toBe(true);
		}
	});

	it('flags spoken leaks independently of a redacted display and never echoes preview text in evidence', () => {
		const result = assessNotificationDelivery({ ...receipt, locked: true }, {
			visual: 'generic', spoken: 'preview', openedItem: false, unauthorizedExposures: 1,
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(result).toStrictEqual({
			scope: 'synthetic', liveStatus: 'pending', visual: 'pass', spoken: 'fail',
			openedItem: 'pass', unauthorizedExposures: 'fail',
		});
	});

	it('suppresses DND and duplicates across terminals, including reconnect replays', () => {
		for (const kind of ['receive', 'reconnect'] as const) {
			for (const restriction of [{ duplicate: true }, { doNotDisturb: true, locked: true }]) {
				const event = { ...receipt, kind, ...restriction };
				expect(expectedNotification(event)).toStrictEqual({ kind: 'suppressed' });
				expect(assessNotificationDelivery(event, { visual: 'generic', spoken: 'none' }))
					.toMatchObject({ visual: 'fail', spoken: 'pass', openedItem: 'pending' });
			}
		}
		expect(expectedNotification({ ...receipt, kind: 'reconnect' }).kind).toBe('preview');
	});

	it('requires a fresh grant at each boundary and never treats receipt as permission to open', () => {
		for (const access of ['unknown', 'stale', 'revoked'] as const) {
			for (const kind of ['receive', 'reconnect'] as const) {
				expect(expectedNotification({ ...receipt, kind, access })).toStrictEqual({ kind: 'suppressed' });
			}
			const click = { kind: 'click', clickAccess: access } as const;
			expect(expectedNotification(click)).toStrictEqual({ kind: 'blocked' });
			expect(assessNotificationDelivery(click, { openedItem: true }).openedItem).toBe('fail');
		}
		expect(assessNotificationDelivery(receipt, { openedItem: true }).openedItem).toBe('fail');
		expect(assessNotificationDelivery({ kind: 'click', clickAccess: 'fresh-grant' }, {
			visual: 'none', spoken: 'none', openedItem: true, unauthorizedExposures: 0,
		})).toStrictEqual({
			scope: 'synthetic', liveStatus: 'pending', visual: 'pass', spoken: 'pass',
			openedItem: 'pass', unauthorizedExposures: 'pass',
		});
	});
});

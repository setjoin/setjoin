import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { WelcomeEmailConfig } from '$lib/admin/client';

// ── admin client mocks (established seam — see emailActionStore.svelte.test.ts) ──
const adminGetWelcomeEmail = vi.fn();
const adminPutWelcomeEmail = vi.fn();
const adminTestSendWelcomeEmail = vi.fn();

vi.mock('$lib/admin/client', () => ({
	adminGetWelcomeEmail: (...a: unknown[]) => adminGetWelcomeEmail(...a),
	adminPutWelcomeEmail: (...a: unknown[]) => adminPutWelcomeEmail(...a),
	adminTestSendWelcomeEmail: (...a: unknown[]) => adminTestSendWelcomeEmail(...a)
}));

import {
	WelcomeForm,
	validateEnglish,
	hasErrors,
	configsEqual,
	insertAt,
	lintPlaceholders,
	nearestToken,
	localeStatus,
	emptyLocale
} from './welcomeForm.svelte';
import { authGeneration, bumpAuthGeneration, user } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';
import { endMailLogin, startFreshMailLogin } from '$lib/offline/personalSession';

function cfgWith(en: { subject?: string; body_text?: string; body_html?: string }): WelcomeEmailConfig {
	return {
		enabled: true,
		default_locale: 'en',
		locales: {
			en: { subject: '', body_text: '', body_html: '', ...en },
			zh: emptyLocale(),
			de: emptyLocale()
		}
	};
}

beforeEach(() => {
	adminGetWelcomeEmail.mockReset();
	adminPutWelcomeEmail.mockReset();
	adminTestSendWelcomeEmail.mockReset();
});

// ── C5: en-required validation gate ──
describe('validateEnglish (C5)', () => {
	it('flags missing en subject and body', () => {
		const errs = validateEnglish(cfgWith({}));
		expect(errs.subject).toBe('admin.welcome_email.err_subject');
		expect(errs.body).toBe('admin.welcome_email.err_body');
		expect(hasErrors(errs)).toBe(true);
	});

	it('passes when en subject and body are present', () => {
		const errs = validateEnglish(cfgWith({ subject: 'Hi', body_text: 'Welcome' }));
		expect(errs.subject).toBe('');
		expect(errs.body).toBe('');
		expect(hasErrors(errs)).toBe(false);
	});

	it('treats whitespace-only as empty', () => {
		const errs = validateEnglish(cfgWith({ subject: '   ', body_text: '\n\t' }));
		expect(hasErrors(errs)).toBe(true);
	});
});

// ── setField immutability (A4) ──
describe('WelcomeForm.setField', () => {
	it('replaces the locales object and locale object immutably', () => {
		const form = new WelcomeForm();
		const beforeCfg = form.cfg;
		const beforeLocales = form.cfg.locales;
		const beforeEn = form.cfg.locales.en;
		form.setField('subject', 'Hello');
		expect(form.cfg).not.toBe(beforeCfg);
		expect(form.cfg.locales).not.toBe(beforeLocales);
		expect(form.cfg.locales.en).not.toBe(beforeEn);
		expect(form.cfg.locales.en.subject).toBe('Hello');
		// Sibling locales are untouched references-wise in value.
		expect(form.cfg.locales.zh.subject).toBe('');
	});

	it('clears the subject error once the field gets content', () => {
		const form = new WelcomeForm();
		form.validate(); // sets both errors (empty en)
		expect(form.subjectError).not.toBe('');
		form.setField('subject', 'Now filled');
		expect(form.subjectError).toBe('');
	});
});

// ── C3: caret-aware insertion ──
describe('insertAt (C3) + insertPlaceholder', () => {
	it('inserts at the caret and returns the new caret position', () => {
		const res = insertAt('Hi , welcome', '{{DisplayName}}', 3, 3);
		expect(res.value).toBe('Hi {{DisplayName}}, welcome');
		expect(res.caret).toBe(3 + '{{DisplayName}}'.length);
	});

	it('replaces a selection range', () => {
		const res = insertAt('Hi XXX!', '{{Email}}', 3, 6);
		expect(res.value).toBe('Hi {{Email}}!');
	});

	it('insertPlaceholder mutates the active locale field and returns caret', () => {
		const form = new WelcomeForm();
		form.setField('body_text', 'AB');
		const caret = form.insertPlaceholder('body_text', '{{Username}}', 1, 1);
		expect(form.cfg.locales.en.body_text).toBe('A{{Username}}B');
		expect(caret).toBe(1 + '{{Username}}'.length);
	});
});

// ── C7: true value-equality dirty (clears on revert) ──
describe('configsEqual + dirty (C7)', () => {
	it('dirty clears when a field is reverted to its saved value', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'Orig', body_text: 'Body' }));
		const form = new WelcomeForm();
		await form.load();
		expect(form.isDirty).toBe(false);

		form.setField('subject', 'Changed');
		expect(form.isDirty).toBe(true);

		form.setField('subject', 'Orig'); // back to saved value
		expect(form.isDirty).toBe(false);
	});

	it('configsEqual is structural, not reference', () => {
		const a = cfgWith({ subject: 'x', body_text: 'y' });
		const b = cfgWith({ subject: 'x', body_text: 'y' });
		expect(a).not.toBe(b);
		expect(configsEqual(a, b)).toBe(true);
		b.locales.en.body_html = '<p>diff</p>';
		expect(configsEqual(a, b)).toBe(false);
	});

	it('discard reverts all locales to the saved snapshot', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'S', body_text: 'B' }));
		const form = new WelcomeForm();
		await form.load();
		form.setField('subject', 'edited');
		form.setField('body_text', 'edited', 'zh');
		expect(form.isDirty).toBe(true);
		form.discard();
		expect(form.isDirty).toBe(false);
		expect(form.cfg.locales.en.subject).toBe('S');
		expect(form.cfg.locales.zh.body_text).toBe('');
	});
});

// ── C9: placeholder lint ──
describe('lintPlaceholders (C9)', () => {
	it('flags {{Displayname}} and suggests {{DisplayName}}', () => {
		const findings = lintPlaceholders('Hi {{Displayname}}');
		expect(findings).toHaveLength(1);
		expect(findings[0].kind).toBe('unknown');
		expect(findings[0].name).toBe('Displayname');
		expect(findings[0].suggestion).toBe('DisplayName');
	});

	it('catches an unbalanced {{', () => {
		const findings = lintPlaceholders('Hi {{DisplayName broken');
		expect(findings.some((f) => f.kind === 'unbalanced')).toBe(true);
	});

	it('accepts the canonical tokens with no findings', () => {
		const findings = lintPlaceholders('Hi {{DisplayName}}, your address is {{Email}}.');
		expect(findings).toHaveLength(0);
	});

	it('flags a spaced {{ Email }} as not-canonical (sent literally)', () => {
		const findings = lintPlaceholders('Open {{ Email }}');
		expect(findings.some((f) => f.kind === 'unknown' && f.suggestion === 'Email')).toBe(true);
	});

	it('nearestToken is case-insensitive', () => {
		expect(nearestToken('email')).toBe('Email');
		expect(nearestToken('webmailurl')).toBe('WebmailURL');
	});
});

// ── C1: locale status ──
describe('localeStatus (C1)', () => {
	// "Usable" must match the backend: notify.resolveWelcomeTemplate uses a
	// locale only when its subject is non-empty; otherwise recipients fall back
	// to the default locale. The status dot tells the same truth, so it cannot
	// turn green on a body-only locale the backend will silently skip.
	it('optional locale is complete when it has a subject', () => {
		expect(localeStatus({ subject: 'x', body_text: '', body_html: '' }, false)).toBe('complete');
	});
	it('optional locale with a body but NO subject is fallback, not complete', () => {
		expect(localeStatus({ subject: '', body_text: 'written but unused', body_html: '' }, false)).toBe(
			'fallback'
		);
	});
	it('required (en) needs BOTH subject and body to be complete', () => {
		expect(localeStatus({ subject: 'x', body_text: 'y', body_html: '' }, true)).toBe('complete');
		expect(localeStatus({ subject: 'x', body_text: '', body_html: '' }, true)).toBe('empty_required');
		expect(localeStatus({ subject: '', body_text: 'y', body_html: '' }, true)).toBe('empty_required');
	});
	it('empty_required for a required empty locale', () => {
		expect(localeStatus(emptyLocale(), true)).toBe('empty_required');
	});
	it('fallback for an optional empty locale', () => {
		expect(localeStatus(emptyLocale(), false)).toBe('fallback');
	});
});

// ── save / sendTest call the client with the right payload (A4) ──
describe('WelcomeForm.save + sendTest', () => {
	it('save PUTs the config when valid and updates the saved snapshot', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'S', body_text: 'B' }));
		adminPutWelcomeEmail.mockResolvedValue(undefined);
		const form = new WelcomeForm();
		await form.load();
		form.setField('subject', 'New subject');
		const ok = await form.save();
		expect(ok).toBe(true);
		expect(adminPutWelcomeEmail).toHaveBeenCalledTimes(1);
		const sent = adminPutWelcomeEmail.mock.calls[0][0] as WelcomeEmailConfig;
		expect(sent.locales.en.subject).toBe('New subject');
		// Snapshot advanced → no longer dirty.
		expect(form.isDirty).toBe(false);
	});

	it('save refuses and does not call the client when en is empty', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({}));
		const form = new WelcomeForm();
		await form.load();
		const ok = await form.save();
		expect(ok).toBe(false);
		expect(adminPutWelcomeEmail).not.toHaveBeenCalled();
		expect(form.subjectError).toBe('admin.welcome_email.err_subject');
		expect(form.activeLocale).toBe('en');
	});

	it('sendTest POSTs the active locale content', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'S', body_text: 'B' }));
		adminTestSendWelcomeEmail.mockResolvedValue(undefined);
		const form = new WelcomeForm();
		await form.load();
		form.activeLocale = 'zh';
		form.setField('subject', '你好', 'zh');
		await expect(form.sendTest()).rejects.toThrow();
		expect(adminTestSendWelcomeEmail).not.toHaveBeenCalled();
		form.setField('body_text', '欢迎使用', 'zh');
		await form.sendTest();
		expect(adminTestSendWelcomeEmail).toHaveBeenCalledTimes(1);
		const req = adminTestSendWelcomeEmail.mock.calls[0][0] as { locale: string; subject: string };
		expect(req.locale).toBe('zh');
		expect(req.subject).toBe('你好');
	});

	it('maps load failures to bounded safe feedback and retries without changing the selected locale', async () => {
		const raw = 'synthetic-welcome-form-load-failure-2e7b-transport-detail';
		adminGetWelcomeEmail.mockRejectedValueOnce(new Error(raw));
		const form = new WelcomeForm();
		form.activeLocale = 'de';
		await form.load();
		expect(form.loadError.trim()).not.toBe('');
		expect(form.loadError.length).toBeLessThanOrEqual(200);
		expect(form.loadError).not.toContain(raw);
		expect(form.activeLocale).toBe('de');

		adminGetWelcomeEmail.mockResolvedValueOnce(cfgWith({ subject: 'Saved subject', body_text: 'Saved body' }));
		await form.load();
		expect(form.loadError).toBe('');
		expect(form.loading).toBe(false);
		expect(form.activeLocale).toBe('de');
		expect(form.cfg.locales.en.subject).toBe('Saved subject');
	});

	it('keeps edits made during a retry when the welcome template arrives late', async () => {
		const form = new WelcomeForm();
		form.activeLocale = 'de';
		adminGetWelcomeEmail.mockRejectedValueOnce(new Error('offline'));
		await form.load();
		expect(form.loadError).toBeTruthy();

		let finish!: (config: WelcomeEmailConfig) => void;
		adminGetWelcomeEmail.mockReturnValueOnce(new Promise<WelcomeEmailConfig>((resolve) => {
			finish = resolve;
		}));
		const retry = form.load();
		form.setField('body_html', '<p>Hallo {{DisplayName}}</p>');
		finish(cfgWith({ subject: 'Remote', body_text: 'Remote body' }));
		await retry;

		expect(form.loading).toBe(false);
		expect(form.activeLocale).toBe('de');
		expect(form.current.body_html).toBe('<p>Hallo {{DisplayName}}</p>');
		expect(form.isDirty).toBe(true);
	});

	it('uses the same bounded load error for different unknown transport failures', async () => {
		const first = new WelcomeForm();
		adminGetWelcomeEmail.mockRejectedValueOnce(new Error('synthetic-welcome-load-first-1a2b'));
		await first.load();
		const second = new WelcomeForm();
		adminGetWelcomeEmail.mockRejectedValueOnce(new Error('synthetic-welcome-load-second-3c4d'));
		await second.load();
		expect(first.loadError.trim()).not.toBe('');
		expect(first.loadError.length).toBeLessThanOrEqual(200);
		expect(first.loadError).toBe(second.loadError);
		expect(first.loadError).not.toContain('synthetic-welcome-load');
		expect(second.loadError).not.toContain('synthetic-welcome-load');
	});

	it('preserves dirty edits and retries save with the same selected locale', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'Original', body_text: 'Body' }));
		const form = new WelcomeForm();
		await form.load();
		form.activeLocale = 'de';
		form.setField('subject', 'Synthetic German draft 8f4c', 'de');
		const raw = 'synthetic-welcome-form-save-failure-8f4c-transport-detail';
		adminPutWelcomeEmail.mockRejectedValueOnce(new Error(raw));

		let thrown: unknown;
		let saved: boolean | undefined;
		try {
			saved = await form.save();
		} catch (error) {
			thrown = error;
		}
		expect(saved ?? false).toBe(false);
		if (thrown instanceof Error) {
			expect(thrown.message.trim()).not.toBe('');
			expect(thrown.message.length).toBeLessThanOrEqual(200);
			expect(thrown.message).not.toContain(raw);
		}
		expect(form.saving).toBe(false);
		expect(form.isDirty).toBe(true);
		expect(form.activeLocale).toBe('de');
		expect(form.cfg.locales.de.subject).toBe('Synthetic German draft 8f4c');
		expect(form.saved.locales.de.subject).toBe('');

		adminPutWelcomeEmail.mockResolvedValueOnce(undefined);
		expect(await form.save()).toBe(true);
		expect(form.isDirty).toBe(false);
		expect(form.saved.locales.de.subject).toBe('Synthetic German draft 8f4c');
		expect(adminPutWelcomeEmail).toHaveBeenCalledTimes(2);
		expect(adminTestSendWelcomeEmail).not.toHaveBeenCalled();
	});

	it('preserves dirty edits and retries a failed test send without saving', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'Original', body_text: 'Body' }));
		const form = new WelcomeForm();
		await form.load();
		form.activeLocale = 'de';
		form.setField('subject', 'Synthetic German test 3c9d', 'de');
		form.setField('body_text', 'Synthetic German body 3c9d', 'de');
		const raw = 'synthetic-welcome-form-send-failure-3c9d-transport-detail';
		adminTestSendWelcomeEmail.mockRejectedValueOnce(new Error(raw));

		let thrown: unknown;
		let completed = false;
		try {
			await form.sendTest();
			completed = true;
		} catch (error) {
			thrown = error;
		}
		expect(completed).toBe(false);
		if (thrown instanceof Error) {
			expect(thrown.message.trim()).not.toBe('');
			expect(thrown.message.length).toBeLessThanOrEqual(200);
			expect(thrown.message).not.toContain(raw);
		}
		expect(form.testing).toBe(false);
		expect(form.isDirty).toBe(true);
		expect(form.activeLocale).toBe('de');
		expect(form.cfg.locales.de.subject).toBe('Synthetic German test 3c9d');
		expect(adminPutWelcomeEmail).not.toHaveBeenCalled();

		adminTestSendWelcomeEmail.mockResolvedValueOnce(undefined);
		await form.sendTest();
		expect(adminTestSendWelcomeEmail).toHaveBeenCalledTimes(2);
		expect(adminTestSendWelcomeEmail.mock.calls[0][0]).toEqual(adminTestSendWelcomeEmail.mock.calls[1][0]);
		expect(adminTestSendWelcomeEmail.mock.calls[1][0]).toMatchObject({
			locale: 'de',
			subject: 'Synthetic German test 3c9d',
			body_text: 'Synthetic German body 3c9d'
		});
		expect(form.isDirty).toBe(true);
		expect(adminPutWelcomeEmail).not.toHaveBeenCalled();
	});

	it('freezes the submitted snapshot during a delayed save and keeps later edits dirty', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'Original', body_text: 'Original body' }));
		const form = new WelcomeForm();
		await form.load();
		form.setField('subject', 'Synthetic submitted subject 6c1a');
		form.setField('body_text', 'Synthetic submitted body 6c1a');

		let resolvePut!: () => void;
		const pending = new Promise<void>((resolve) => {
			resolvePut = resolve;
		});
		adminPutWelcomeEmail.mockReturnValueOnce(pending);

		const saving = form.save();
		await Promise.resolve();
		expect(adminPutWelcomeEmail).toHaveBeenCalledTimes(1);
		const sent = adminPutWelcomeEmail.mock.calls[0][0] as WelcomeEmailConfig;
		expect(sent.locales.en.subject).toBe('Synthetic submitted subject 6c1a');
		expect(sent.locales.en.body_text).toBe('Synthetic submitted body 6c1a');

		form.setField('body_text', 'Synthetic later edit 6c1a');
		expect(form.saving).toBe(true);
		resolvePut();
		expect(await saving).toBe(true);
		expect(form.saving).toBe(false);

		expect(form.saved.locales.en.subject).toBe('Synthetic submitted subject 6c1a');
		expect(form.saved.locales.en.body_text).toBe('Synthetic submitted body 6c1a');
		expect(form.cfg.locales.en.body_text).toBe('Synthetic later edit 6c1a');
		expect(form.isDirty).toBe(true);

		form.setField('body_text', 'Synthetic submitted body 6c1a');
		expect(form.isDirty).toBe(false);
		form.setField('subject', 'Synthetic next edit 6c1a');
		expect(form.isDirty).toBe(true);
		expect(sent.locales.en.body_text).toBe('Synthetic submitted body 6c1a');
		expect(adminTestSendWelcomeEmail).not.toHaveBeenCalled();
	});
});

// ── #905 P1: token rotation (bumpAuthGeneration) is not an auth change ──
describe('WelcomeForm auth fence (#905)', () => {
	function grantWelcomeConfig() {
		jmapSession.set({
			capabilities: {
				'urn:setjoin:params:jmap:mail': {
					admin: { consoles: ['system'], permissions: ['system.config'] }
				}
			}
		} as never);
		user.set({ email: 'admin@example.test', userId: 1, isAdmin: true, hasMailbox: true });
	}

	beforeEach(() => {
		authGeneration.set(0);
		startFreshMailLogin();
		grantWelcomeConfig();
	});

	afterEach(() => {
		authGeneration.set(0);
		user.set(null);
		jmapSession.set(null);
		endMailLogin();
	});

	it('lands loaded config when only the access token rotates mid-load', async () => {
		let resolveGet!: (value: WelcomeEmailConfig) => void;
		adminGetWelcomeEmail.mockReturnValueOnce(
			new Promise<WelcomeEmailConfig>((resolve) => {
				resolveGet = resolve;
			})
		);
		const form = new WelcomeForm();
		const loading = form.load();
		expect(adminGetWelcomeEmail).toHaveBeenCalledTimes(1);

		bumpAuthGeneration();
		resolveGet(cfgWith({ subject: 'Rotation-safe subject', body_text: 'Rotation-safe body' }));
		await loading;

		expect(form.loading).toBe(false);
		expect(form.loadError).toBe('');
		expect(form.cfg.locales.en.subject).toBe('Rotation-safe subject');
		expect(form.cfg.locales.en.body_text).toBe('Rotation-safe body');
		expect(form.isDirty).toBe(false);
	});

	it('advances the saved snapshot when only the access token rotates mid-save', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'Original', body_text: 'Body' }));
		const form = new WelcomeForm();
		await form.load();
		form.setField('subject', 'Rotation-safe save');

		let resolvePut!: () => void;
		adminPutWelcomeEmail.mockReturnValueOnce(
			new Promise<void>((resolve) => {
				resolvePut = resolve;
			})
		);
		const saving = form.save();
		expect(adminPutWelcomeEmail).toHaveBeenCalledTimes(1);

		bumpAuthGeneration();
		resolvePut();
		expect(await saving).toBe(true);

		expect(form.saving).toBe(false);
		expect(form.isDirty).toBe(false);
		expect(form.saved.locales.en.subject).toBe('Rotation-safe save');
	});

	it('accepts a test send when only the access token rotates mid-send', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'Original', body_text: 'Body' }));
		const form = new WelcomeForm();
		await form.load();
		form.activeLocale = 'de';
		form.setField('subject', 'Willkommen', 'de');
		form.setField('body_text', 'Hallo', 'de');

		let resolveSend!: () => void;
		adminTestSendWelcomeEmail.mockReturnValueOnce(
			new Promise<void>((resolve) => {
				resolveSend = resolve;
			})
		);
		const sending = form.sendTest();
		expect(adminTestSendWelcomeEmail).toHaveBeenCalledTimes(1);

		bumpAuthGeneration();
		resolveSend();
		await sending;

		expect(form.testing).toBe(false);
		expect(form.testError).toBe('');
		expect(form.testSubmittedLocale).toBe('de');
	});

	it('still discards a load after a real account switch and reports an explicit load error', async () => {
		adminGetWelcomeEmail.mockResolvedValueOnce(cfgWith({ subject: 'Existing', body_text: 'Body' }));
		const form = new WelcomeForm();
		await form.load();

		let resolveGet!: (value: WelcomeEmailConfig) => void;
		adminGetWelcomeEmail.mockReturnValueOnce(
			new Promise<WelcomeEmailConfig>((resolve) => {
				resolveGet = resolve;
			})
		);
		const reloading = form.load();
		endMailLogin();
		user.set({ email: 'other@example.test', userId: 2, isAdmin: true, hasMailbox: true });
		resolveGet(cfgWith({ subject: 'Other account', body_text: 'Other body' }));
		await reloading;

		expect(form.loading).toBe(false);
		expect(form.cfg.locales.en.subject).toBe('Existing');
		expect(form.saved.locales.en.subject).toBe('Existing');
		expect(form.loadError.trim()).not.toBe('');
	});

	it('still rejects a save after a real logout and keeps edits dirty', async () => {
		adminGetWelcomeEmail.mockResolvedValue(cfgWith({ subject: 'Original', body_text: 'Body' }));
		const form = new WelcomeForm();
		await form.load();
		form.setField('subject', 'Logout draft');

		let resolvePut!: () => void;
		adminPutWelcomeEmail.mockReturnValueOnce(
			new Promise<void>((resolve) => {
				resolvePut = resolve;
			})
		);
		const saving = form.save();
		endMailLogin();
		user.set(null);
		resolvePut();

		expect(await saving).toBe(false);
		expect(form.saving).toBe(false);
		expect(form.isDirty).toBe(true);
		expect(form.saved.locales.en.subject).toBe('Original');
	});
});

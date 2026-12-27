import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { authGeneration, bumpAuthGeneration, user } from '$lib/stores/auth';
import { clearToasts, toasts } from '$lib/components/ui';
import { endMailLogin, startFreshMailLogin } from '$lib/offline/personalSession';

const api = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn(), send: vi.fn() }));
const nav = vi.hoisted(() => ({
	callbacks: [] as Array<(arg: { cancel: () => void; to: { url: URL } | null; type: string }) => void>,
	beforeNavigate: vi.fn((cb: (arg: { cancel: () => void; to: { url: URL } | null; type: string }) => void) => {
		nav.callbacks.push(cb);
	}),
	goto: vi.fn(async () => {}),
}));
vi.mock('$lib/admin/client', () => ({
	adminGetWelcomeEmail: api.get,
	adminPutWelcomeEmail: api.put,
	adminTestSendWelcomeEmail: api.send,
}));
vi.mock('$app/navigation', () => ({ beforeNavigate: nav.beforeNavigate, goto: nav.goto }));

import Page from './+page.svelte';

const config = {
	enabled: true,
	default_locale: 'en',
	locales: {
		en: { subject: 'Welcome {{DisplayName}}', body_text: 'Open {{WebmailURL}}', body_html: '<p>Welcome</p>' },
		zh: { subject: '', body_text: '', body_html: '' },
		de: { subject: 'Willkommen', body_text: 'Hallo', body_html: '' },
	}
};

function grant(permissions = ['system.config']) {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, branding: { name: 'Setjoin Test' }, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions } }
	} } as never);
}

async function renderPage() {
	await renderAsUser(Page, {}, { userId: 1, email: 'admin@example.test', isAdmin: true });
	grant();
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
}

describe('admin welcome email page', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		clearToasts();
		authGeneration.set(0);
		startFreshMailLogin();
		nav.callbacks.length = 0;
		api.get.mockResolvedValue(structuredClone(config));
		api.put.mockResolvedValue(undefined);
		api.send.mockResolvedValue(undefined);
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		clearToasts();
		authGeneration.set(0);
		endMailLogin();
		resetStores();
	});

	it('edits locales, inserts placeholders, discards, and keyboard-navigates tabs', async () => {
		await renderPage();
		const tabs = screen.getAllByRole('tab');
		await fireEvent.keyDown(tabs[0], { key: 'End' });
		expect(tabs[2]).toHaveFocus();
		await fireEvent.keyDown(tabs[2], { key: 'ArrowRight' });
		expect(tabs[0]).toHaveFocus();
		await fireEvent.click(tabs[1]);
		expect(screen.getAllByRole('note').some((note) => note.textContent?.includes('Chinese is empty'))).toBe(true);

		const subject = screen.getByLabelText('Subject');
		await fireEvent.input(subject, { target: { value: '你好 {{Unknown}}' } });
		expect(screen.getByText(/Unknown placeholder \{\{Unknown\}\}/)).toBeInTheDocument();
		await fireEvent.focus(subject);
		await fireEvent.click(screen.getByRole('button', { name: /\{\{Email\}\}/ }));
		expect((subject as HTMLInputElement).value).toContain('{{Email}}');
		expect(screen.getByText(/Inserted/)).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
		const dialog = screen.getByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Discard changes' }));
		expect(screen.getByLabelText('Subject')).toHaveValue('');
	});

	// #905 T65: moving to the chip toolbar must preserve the field and its
	// selection, including when editing a non-default language.
	it.each([
		['Subject', 'Hello ', '!'],
		['Body (plain text)', 'Hello\n', ' from the team'],
		['Body (HTML, optional)', '<p>Hello ', '!</p>'],
	])('replaces only the selected text in %s and restores the caret', async (label, before, after) => {
		await renderPage();
		const german = screen.getByRole('tab', { name: /^German/ });
		await fireEvent.click(german);
		const field = screen.getByLabelText(label) as HTMLInputElement | HTMLTextAreaElement;
		field.focus();
		await fireEvent.input(field, { target: { value: before + 'guest' + after } });
		field.setSelectionRange(before.length, before.length + 5);

		const chip = screen.getByRole('button', { name: /\{\{Email\}\}/ });
		chip.focus();
		await fireEvent.click(chip);
		expect(field).toHaveValue(before + '{{Email}}' + after);
		expect(field).toHaveFocus();
		const caret = before.length + '{{Email}}'.length;
		expect(field.selectionStart).toBe(caret);
		expect(field.selectionEnd).toBe(caret);

		await fireEvent.click(screen.getByRole('button', { name: /\{\{OrgName\}\}/ }));
		const updated = before + '{{Email}}{{OrgName}}' + after;
		expect(field).toHaveValue(updated);
		expect(field).toHaveFocus();
		expect(field.selectionStart).toBe(caret + '{{OrgName}}'.length);
		expect(field.selectionEnd).toBe(field.selectionStart);

		const preview = () => screen.getByRole('region', { name: /preview/i });
		const rendered = before + 'sample@example.testExample Organization' + after;
		expect(preview().textContent).toContain(rendered);
		await fireEvent.click(screen.getByRole('tab', { name: /^English/ }));
		expect(preview().textContent).toContain(config.locales.en.body_html);
		expect(preview().textContent).not.toContain(rendered);
		expect(screen.getByLabelText('Subject')).toHaveValue(config.locales.en.subject);
		expect(screen.getByLabelText('Body (plain text)')).toHaveValue(config.locales.en.body_text);
		expect(screen.getByLabelText('Body (HTML, optional)')).toHaveValue(config.locales.en.body_html);
		await fireEvent.click(german);
		expect(preview().textContent).toContain(rendered);
		expect(screen.getByLabelText('Subject')).toHaveValue(label === 'Subject' ? updated : 'Willkommen');
		expect(screen.getByLabelText('Body (plain text)')).toHaveValue(
			label === 'Body (plain text)' ? updated : 'Hallo'
		);
		expect(screen.getByLabelText('Body (HTML, optional)')).toHaveValue(
			label === 'Body (HTML, optional)' ? updated : ''
		);
		expect(api.put).not.toHaveBeenCalled();
		expect(api.send).not.toHaveBeenCalled();
	});

	it('keeps the draft and blocks test send and Ctrl+S after losing system.config', async () => {
		await renderPage();
		const subject = screen.getByLabelText('Subject');
		await fireEvent.input(subject, { target: { value: 'Unsubmitted welcome' } });
		const save = screen.getByRole('button', { name: 'Save' });
		const send = screen.getByRole('button', { name: 'Send test to me' });
		expect(save).toBeEnabled();
		expect(send).toBeEnabled();

		grant([]);
		await waitFor(() => expect(save).toBeDisabled());
		expect(send).toBeDisabled();
		await fireEvent.keyDown(window, { key: 's', ctrlKey: true });
		expect(screen.getByText('You do not have permission to change welcome email settings.')).toBeVisible();
		expect(subject).toHaveValue('Unsubmitted welcome');
		expect(api.put).not.toHaveBeenCalled();
		expect(api.send).not.toHaveBeenCalled();
	});

	it('validates, saves with Ctrl+S, sends a test, and confirms disablement', async () => {
		await renderPage();
		const subject = screen.getByLabelText('Subject');
		await fireEvent.input(subject, { target: { value: '' } });
		await fireEvent.input(screen.getByLabelText('Body (plain text)'), { target: { value: '' } });
		await fireEvent.keyDown(window, { key: 's', ctrlKey: true });
		expect(await screen.findByText('Subject is required for English')).toBeInTheDocument();

		await fireEvent.input(subject, { target: { value: 'Updated welcome' } });
		await fireEvent.input(screen.getByLabelText('Body (plain text)'), { target: { value: 'Updated body' } });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'de' } });
		await fireEvent.keyDown(window, { key: 's', ctrlKey: true });
		await waitFor(() => expect(api.put).toHaveBeenCalledWith(expect.objectContaining({ default_locale: 'de' })));

		await fireEvent.click(screen.getByRole('button', { name: 'Send test to me' }));
		await waitFor(() => expect(api.send).toHaveBeenCalled());

		const enabled = screen.getByLabelText('Send a welcome email to new mailboxes');
		await fireEvent.click(enabled);
		const dialog = screen.getByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Turn off' }));
		expect(enabled).not.toBeChecked();

		await fireEvent.click(enabled);
		expect(enabled).toBeChecked();
	});

	it('shows exact localized safe feedback on load failure and recovers through retry', async () => {
		const raw = 'welcome unavailable';
		api.get.mockRejectedValueOnce(new Error(raw));
		await renderPage();

		const expected = 'Could not load welcome email settings. Try again.';
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent(expected);
		expect(alert).not.toHaveTextContent(raw);
		expect(document.body.textContent ?? '').not.toContain(raw);
		expect(api.get).toHaveBeenCalledTimes(1);

		const transient = 'synthetic-welcome-retry-failure-9d4e';
		api.get.mockRejectedValueOnce(new Error(transient));
		await fireEvent.click(screen.getByRole('button', { name: /retry|try again/i }));
		await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
		const retryAlert = await screen.findByRole('alert');
		expect(retryAlert).toHaveTextContent(expected);
		expect(retryAlert).not.toHaveTextContent(transient);
		expect(document.body.textContent ?? '').not.toContain(transient);

		api.get.mockResolvedValueOnce(structuredClone(config));
		await fireEvent.click(screen.getByRole('button', { name: /retry|try again/i }));
		expect(await screen.findByLabelText('Subject')).toHaveValue(config.locales.en.subject);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('tab', { name: /^English/ })).toHaveAttribute('aria-selected', 'true');
		expect(api.put).not.toHaveBeenCalled();
		expect(api.send).not.toHaveBeenCalled();
	});

	it('guards dirty navigation with useUnsavedGuard Dialog instead of native confirm', async () => {
		const confirmSpy = vi.spyOn(window, 'confirm').mockImplementation(() => {
			throw new Error('confirm() must not be called');
		});
		await renderPage();
		await fireEvent.input(screen.getByLabelText('Subject'), { target: { value: 'Changed subject' } });
		expect(nav.callbacks.length).toBeGreaterThan(0);

		const cancel = vi.fn();
		nav.callbacks[0]({
			cancel,
			to: { url: new URL('/admin/system', window.location.origin) },
			type: 'link',
		});
		expect(confirmSpy).not.toHaveBeenCalled();
		expect(cancel).toHaveBeenCalledTimes(1);

		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Stay on page' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(nav.goto).not.toHaveBeenCalled();

		nav.callbacks[0]({
			cancel: vi.fn(),
			to: { url: new URL('/admin/system', window.location.origin) },
			type: 'link',
		});
		const leaveDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(leaveDialog).getByRole('button', { name: 'Discard changes' }));
		await waitFor(() => expect(nav.goto).toHaveBeenCalledWith('/admin/system'));
	});

	it('handles HTML body input, body token insertion, chip keyboard navigation, and unbalanced placeholder lint', async () => {
		await renderPage();

		const body = screen.getByLabelText('Body (plain text)') as HTMLTextAreaElement;
		await fireEvent.focus(body);
		await fireEvent.click(screen.getByRole('button', { name: /\{\{Email\}\}/ }));
		expect(body.value).toContain('{{Email}}');

		const html = document.getElementById('we-html-en') as HTMLTextAreaElement;
		expect(html).not.toBeNull();
		await fireEvent.input(html, { target: { value: '<p>Updated HTML</p>' } });
		expect(html.value).toBe('<p>Updated HTML</p>');

		const chips = within(screen.getByRole('toolbar')).getAllByRole('button');
		expect(chips.length).toBeGreaterThan(2);
		chips[0].focus();
		await fireEvent.keyDown(chips[0], { key: 'ArrowRight' });
		expect(chips[1]).toHaveFocus();
		await fireEvent.keyDown(chips[1], { key: 'ArrowLeft' });
		expect(chips[0]).toHaveFocus();
		await fireEvent.keyDown(chips[0], { key: 'End' });
		expect(chips[chips.length - 1]).toHaveFocus();
		await fireEvent.keyDown(chips[chips.length - 1], { key: 'Home' });
		expect(chips[0]).toHaveFocus();

		const subject = screen.getByLabelText('Subject');
		await fireEvent.input(subject, { target: { value: 'Hi {{DisplayName' } });
		expect(screen.getByText('Unclosed placeholder — check your {{ }} braces.')).toBeInTheDocument();
	});

	it('shows bounded safe load feedback and recovers through retry', async () => {
		const raw = 'synthetic-welcome-load-failure-4c1f-transport-detail';
		api.get.mockRejectedValueOnce(new Error(raw));
		await renderPage();

		const alert = screen.getByRole('alert');
		expect(alert.textContent?.trim()).not.toBe('');
		expect((alert.textContent ?? '').length).toBeLessThanOrEqual(200);
		expect(alert).not.toHaveTextContent(raw);
		expect(document.body.textContent ?? '').not.toContain(raw);

		api.get.mockResolvedValueOnce(structuredClone(config));
		await fireEvent.click(screen.getByRole('button', { name: /retry|try again/i }));

		expect(await screen.findByLabelText('Subject')).toHaveValue(config.locales.en.subject);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('tab', { name: /^English/ })).toHaveAttribute('aria-selected', 'true');
		expect(api.put).not.toHaveBeenCalled();
		expect(api.send).not.toHaveBeenCalled();
	});

	it('preserves dirty edits and retries on the same tab after a failed save', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: /^German/ }));
		const subject = screen.getByLabelText('Subject');
		await fireEvent.input(subject, { target: { value: 'Synthetic German subject 4f2a' } });
		const body = screen.getByLabelText('Body (plain text)');
		await fireEvent.input(body, { target: { value: 'Synthetic German body 4f2a' } });
		const raw = 'synthetic-welcome-save-failure-9b2d-transport-detail';
		api.put.mockRejectedValueOnce(new Error(raw));

		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1));
		const noticePattern = /could not|unable|fail|error|try again|not saved|couldn't/i;
		await waitFor(() => {
			const notices = screen.getAllByText(noticePattern).filter((el) => {
				const text = el.textContent?.trim() ?? '';
				return text.length > 0 && text.length <= 200;
			});
			expect(notices.length).toBeGreaterThan(0);
		});
		expect(document.body.textContent ?? '').not.toContain(raw);
		expect(subject).toHaveValue('Synthetic German subject 4f2a');
		expect(body).toHaveValue('Synthetic German body 4f2a');
		await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
		expect(screen.getByRole('tab', { name: /^German/ })).toHaveAttribute('aria-selected', 'true');

		api.put.mockResolvedValueOnce(undefined);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.put).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled());
		expect(screen.getByRole('tab', { name: /^German/ })).toHaveAttribute('aria-selected', 'true');
		expect(subject).toHaveValue('Synthetic German subject 4f2a');
		expect(api.send).not.toHaveBeenCalled();
	});

	it('preserves edits and retries a failed test send on the same locale without saving', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: /^German/ }));
		const subject = screen.getByLabelText('Subject');
		await fireEvent.input(subject, { target: { value: 'Synthetic German test subject 7a3e' } });
		const raw = 'synthetic-welcome-send-failure-7a3e-transport-detail';
		api.send.mockRejectedValueOnce(new Error(raw));

		await fireEvent.click(screen.getByRole('button', { name: 'Send test to me' }));
		await waitFor(() => expect(api.send).toHaveBeenCalledTimes(1));
		const noticePattern = /could not|unable|fail|error|try again|not sent|couldn't/i;
		await waitFor(() => {
			const notices = screen.getAllByText(noticePattern).filter((el) => {
				const text = el.textContent?.trim() ?? '';
				return text.length > 0 && text.length <= 200;
			});
			expect(notices.length).toBeGreaterThan(0);
		});
		expect(document.body.textContent ?? '').not.toContain(raw);
		expect(subject).toHaveValue('Synthetic German test subject 7a3e');
		expect(screen.getByRole('tab', { name: /^German/ })).toHaveAttribute('aria-selected', 'true');
		await waitFor(() => expect(screen.getByRole('button', { name: 'Send test to me' })).toBeEnabled());
		expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
		expect(api.put).not.toHaveBeenCalled();

		api.send.mockResolvedValueOnce(undefined);
		await fireEvent.click(screen.getByRole('button', { name: 'Send test to me' }));
		await waitFor(() => expect(api.send).toHaveBeenCalledTimes(2));
		const first = api.send.mock.calls[0][0] as { locale: string; subject: string; body_text: string };
		const second = api.send.mock.calls[1][0] as { locale: string; subject: string; body_text: string };
		expect(first.locale).toBe('de');
		expect(second).toEqual(first);
		expect(screen.getByRole('tab', { name: /^German/ })).toHaveAttribute('aria-selected', 'true');
		expect(subject).toHaveValue('Synthetic German test subject 7a3e');
		expect(api.put).not.toHaveBeenCalled();
	});

	it('keeps the local preview read-only and preserves dirty edits without a request', async () => {
		await renderPage();
		const readsBefore = api.get.mock.calls.length;
		const subject = screen.getByLabelText('Subject');
		const draft = 'Synthetic preview subject 5d8a';
		await fireEvent.input(subject, { target: { value: draft } });
		const previewLabels = await screen.findAllByText(/preview/i);
		expect(previewLabels.length).toBeGreaterThan(0);
		expect(subject).toHaveValue(draft);
		expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
		expect(api.get).toHaveBeenCalledTimes(readsBefore);
		expect(api.put).not.toHaveBeenCalled();
		expect(api.send).not.toHaveBeenCalled();
	});

	it('substitutes only supported placeholders and keeps preview HTML source inert', async () => {
		await renderPage();
		const readsBefore = api.get.mock.calls.length;
		const fetchSpy = vi.fn();
		vi.stubGlobal('fetch', fetchSpy);
		const hrefBefore = window.location.href;

		const subject = screen.getByLabelText('Subject');
		const body = screen.getByLabelText('Body (plain text)');
		const html = screen.getByLabelText('Body (HTML, optional)');
		await fireEvent.input(subject, {
			target: {
				value:
					'Hi {{DisplayName}}, {{Email}}, {{Username}}, {{OrgName}}, {{WebmailURL}} ' +
					'{{Unknown}} {{email}} {{Email }}'
			}
		});
		await fireEvent.input(body, {
			target: { value: 'Plain {{Email}} then {{Broken' }
		});
		await fireEvent.input(html, {
			target: {
				value:
					'<p>HTML {{DisplayName}} <img src="https://example.test/tracker.png" alt="tracker">' +
					'<a href="https://example.test/next">next</a> {{Displayname}} {{Broken</p>'
			}
		});

		const preview = await screen.findByRole('region', { name: /preview/i });
		await waitFor(() => expect(preview.textContent ?? '').not.toContain('{{DisplayName}}'));
		const text = preview.textContent ?? '';
		for (const token of ['{{Email}}', '{{Username}}', '{{OrgName}}', '{{WebmailURL}}']) {
			expect(text).not.toContain(token);
		}
		expect(text).toContain('{{Unknown}}');
		expect(text).toContain('{{email}}');
		expect(text).toContain('{{Email }}');
		expect(text).toContain('{{Displayname}}');
		expect(text).toContain('{{Broken');
		expect(text).toContain('HTML source');
		expect(text).toContain('<img src="https://example.test/tracker.png" alt="tracker">');
		expect(text).toContain('<a href="https://example.test/next">next</a>');
		expect(within(preview).queryByRole('img')).toBeNull();
		expect(within(preview).queryByRole('link')).toBeNull();

		expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
		expect(api.get).toHaveBeenCalledTimes(readsBefore);
		expect(api.put).not.toHaveBeenCalled();
		expect(api.send).not.toHaveBeenCalled();
		expect(fetchSpy).not.toHaveBeenCalled();
		expect(nav.goto).not.toHaveBeenCalled();
		expect(window.location.href).toBe(hrefBefore);
	});

	// ── #905 P1: DPoP replay token rotation must not drop successful results ──
	it('renders loaded config when only the access token rotates mid-load', async () => {
		let resolveGet!: (value: unknown) => void;
		api.get.mockReturnValueOnce(
			new Promise((resolve) => {
				resolveGet = resolve;
			})
		);
		await renderAsUser(Page, {}, { userId: 1, email: 'admin@example.test', isAdmin: true });
		grant();
		await waitFor(() => expect(api.get).toHaveBeenCalledTimes(1));

		bumpAuthGeneration();
		resolveGet(structuredClone(config));

		expect(await screen.findByLabelText('Subject')).toHaveValue(config.locales.en.subject);
		expect(screen.getByLabelText('Body (plain text)')).toHaveValue(config.locales.en.body_text);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByText('Could not load welcome email settings. Try again.')).toBeNull();
	});

	it('shows the saved toast when only the access token rotates mid-save', async () => {
		await renderPage();
		await fireEvent.input(screen.getByLabelText('Subject'), {
			target: { value: 'Rotation-safe welcome' }
		});
		await fireEvent.input(screen.getByLabelText('Body (plain text)'), {
			target: { value: 'Rotation-safe body' }
		});

		let resolvePut!: () => void;
		api.put.mockReturnValueOnce(
			new Promise<void>((resolve) => {
				resolvePut = resolve;
			})
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1));

		bumpAuthGeneration();
		resolvePut();

		await waitFor(() =>
			expect(toasts.some((item) => item.message === 'Welcome email saved')).toBe(true)
		);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled());
	});

	it('shows the test-accepted toast when only the access token rotates mid-send', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: /^German/ }));
		await fireEvent.input(screen.getByLabelText('Subject'), {
			target: { value: 'Willkommen Test' }
		});
		await fireEvent.input(screen.getByLabelText('Body (plain text)'), {
			target: { value: 'Hallo Test' }
		});

		let resolveSend!: () => void;
		api.send.mockReturnValueOnce(
			new Promise<void>((resolve) => {
				resolveSend = resolve;
			})
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Send test to me' }));
		await waitFor(() => expect(api.send).toHaveBeenCalledTimes(1));

		bumpAuthGeneration();
		resolveSend();

		await waitFor(() =>
			expect(
				toasts.some(
					(item) =>
						item.message === 'Test email in German accepted for admin@example.test.'
				)
			).toBe(true)
		);
	});

	it('reports an explicit load error instead of an empty form when the login changes mid-load', async () => {
		let resolveGet!: (value: unknown) => void;
		api.get.mockReturnValueOnce(
			new Promise((resolve) => {
				resolveGet = resolve;
			})
		);
		await renderAsUser(Page, {}, { userId: 1, email: 'admin@example.test', isAdmin: true });
		grant();
		await waitFor(() => expect(api.get).toHaveBeenCalledTimes(1));

		endMailLogin();
		user.set(null);
		resolveGet(structuredClone(config));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not load welcome email settings. Try again.');
		expect(screen.queryByLabelText('Subject')).toBeNull();
	});

	it('discards an in-flight save without a toast or saved snapshot after a real logout', async () => {
		await renderPage();
		await fireEvent.input(screen.getByLabelText('Subject'), {
			target: { value: 'Logout draft subject' }
		});
		await fireEvent.input(screen.getByLabelText('Body (plain text)'), {
			target: { value: 'Logout draft body' }
		});

		let resolvePut!: () => void;
		api.put.mockReturnValueOnce(
			new Promise<void>((resolve) => {
				resolvePut = resolve;
			})
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1));
		expect(screen.getByRole('button', { name: 'Saving…' })).toHaveAttribute('aria-busy', 'true');

		endMailLogin();
		user.set(null);
		resolvePut();

		await waitFor(() =>
			expect(screen.getByRole('button', { name: 'Save' })).toHaveAttribute('aria-busy', 'false')
		);
		expect(toasts.some((item) => item.message === 'Welcome email saved')).toBe(false);
		expect(screen.getByLabelText('Subject')).toHaveValue('Logout draft subject');
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
	});
});

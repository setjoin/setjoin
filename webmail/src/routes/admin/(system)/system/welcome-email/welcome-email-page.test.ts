import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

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

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, branding: { name: 'Setjoin Test' }, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['system.config'] } }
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
		nav.callbacks.length = 0;
		api.get.mockResolvedValue(structuredClone(config));
		api.put.mockResolvedValue(undefined);
		api.send.mockResolvedValue(undefined);
	});
	afterEach(() => { vi.unstubAllGlobals(); resetStores(); });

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

		await fireEvent.click(screen.getByRole('tab', { name: /^English/ }));
		expect(screen.getByLabelText('Subject')).toHaveValue(config.locales.en.subject);
		expect(screen.getByLabelText('Body (plain text)')).toHaveValue(config.locales.en.body_text);
		expect(screen.getByLabelText('Body (HTML, optional)')).toHaveValue(config.locales.en.body_html);
		await fireEvent.click(german);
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

	it('shows load and action failures without escaping the page', async () => {
		api.get.mockRejectedValueOnce(new Error('welcome unavailable'));
		await renderPage();
		expect(screen.getByRole('alert')).toHaveTextContent('welcome unavailable');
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
});

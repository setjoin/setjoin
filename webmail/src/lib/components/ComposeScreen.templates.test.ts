import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, fireEvent, screen, waitFor } from '@testing-library/svelte/svelte5';
import { composeStore } from '$lib/stores/compose';
import { jmapSession } from '$lib/stores/session';
import ComposeScreen from './ComposeScreen.svelte';

// A template body carrying an XSS payload. The security contract is that this
// NEVER reaches the editor raw — it must pass through sanitizeHTML on insert.
const MALICIOUS = '<img src=x onerror="boom()"><p>Hello template</p>';
const CLEAN = '<p>CLEAN_SENTINEL</p>';

// sanitizeHTML is mocked to a recognizable sentinel so we can prove BOTH sides:
// (1) it is called with the RAW template body, and (2) its return — not the raw
// body — is what lands in the editor.
const sanitizeMock = vi.fn((_h: string) => CLEAN);
vi.mock('$lib/sanitize', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/sanitize')>(),
	sanitizeHTML: (h: string) => sanitizeMock(h),
}));

vi.mock('$lib/jmap/emailTemplates', () => ({
	emailTemplateList: vi.fn(async () => [
		{ id: '1', name: 'Greeting', subject: 'Tpl subject', bodyHtml: MALICIOUS },
	]),
}));

vi.mock('$lib/jmap/offline-client', () => ({
	emailSet: vi.fn(async () => ({ kind: 'online', response: { created: {}, notCreated: {} } })),
	emailSubmissionSet: vi.fn(async () => ({ kind: 'online', response: { created: {} } })),
}));

vi.mock('$lib/jmap/client', async (orig) => {
	const actual = (await orig()) as Record<string, unknown>;
	return {
		...actual,
		loadSession: vi.fn(async () => ({})),
		mailboxGet: vi.fn(async () => [{ id: 'drafts-mb', role: 'drafts', name: 'Drafts' }]),
		emailGet: vi.fn(async () => []),
		galSearch: vi.fn(async () => []),
		uploadBlob: vi.fn(async () => ({ blobId: 'b1', size: 1 })),
		emailSubmissionCancel: vi.fn(async () => ({})),
		assistComplete: vi.fn(async () => ''),
	};
});

describe('ComposeScreen — Insert Template (Quick Parts) sanitizes on insert', () => {
	beforeEach(() => {
		composeStore.close();
		jmapSession.set(null);
		sanitizeMock.mockClear();
		vi.stubGlobal('fetch', vi.fn((url: string) => {
			if (url === '/settings/signatures')
				return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({ delegates: [], email: 'me@corp.test' }), text: async () => '' });
		}));
	});
	afterEach(() => vi.unstubAllGlobals());

	it('routes the template body through sanitizeHTML and inserts the SANITIZED output, never raw', async () => {
		composeStore.open();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));

		// Open the template menu and pick the (only) template.
		await fireEvent.click(screen.getByTestId('insert-template-btn'));
		await waitFor(() => screen.getByTestId('tpl-item-1'));
		await fireEvent.click(screen.getByTestId('tpl-item-1'));

		// (1) sanitizeHTML was called with the RAW malicious body.
		expect(sanitizeMock).toHaveBeenCalledWith(MALICIOUS);

		// (2) The sanitized output — not the raw body — is what reached the editor.
		await waitFor(() => {
			const pm = document.querySelector('.ProseMirror');
			expect(pm?.textContent ?? '').toContain('CLEAN_SENTINEL');
		});
		const pm = document.querySelector('.ProseMirror');
		expect(pm?.innerHTML ?? '').not.toContain('onerror');
		expect(pm?.textContent ?? '').not.toContain('boom');
	});

	it('fills the subject from the template when the compose subject is empty', async () => {
		composeStore.open();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));

		await fireEvent.click(screen.getByTestId('insert-template-btn'));
		await waitFor(() => screen.getByTestId('tpl-item-1'));
		await fireEvent.click(screen.getByTestId('tpl-item-1'));

		const subject = screen.getByLabelText('Subject') as HTMLInputElement;
		await waitFor(() => expect(subject.value).toBe('Tpl subject'));
	});

	it('ignores a stale legacy flag on an explicit none signature when choosing the new-compose default', async () => {
		let releaseSignatures: (() => void) | undefined;
		const signaturesGate = new Promise<void>((resolve) => {
			releaseSignatures = resolve;
		});
		vi.stubGlobal('fetch', vi.fn(async (url: string) => {
			if (url.includes('/api/settings/signatures-list')) {
				await signaturesGate;
				return {
					ok: true, status: 200, text: async () => '',
					json: async () => [{
						id: 9051,
						alias_email: 'from-905@example.test',
						signature_text: 'EXCLUDED_NONE_SIGNATURE_TEXT',
						signature_html: '<p>EXCLUDED_NONE_SIGNATURE_HTML</p>',
						default_for: 'none',
						is_default: true,
					}],
				};
			}
			return {
				ok: true, status: 200, text: async () => '',
				json: async () => ({ delegates: [], email: 'from-905@example.test' }),
			};
		}));

		composeStore.open();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await waitFor(() => {
			expect(document.querySelector('.ProseMirror')).toBeTruthy();
		});
		releaseSignatures?.();
		await fireEvent.click(screen.getByTestId('insert-signature-btn'));
		await waitFor(() => screen.getByRole('menuitem', { name: 'from-905@example.test' }));

		const item = screen.getByRole('menuitem', { name: 'from-905@example.test' });
		expect(item.getAttribute('aria-current')).toBeNull();
		await waitFor(() => {
			const pm = document.querySelector('.ProseMirror');
			expect(pm?.textContent ?? '').not.toContain('EXCLUDED_NONE_SIGNATURE_TEXT');
		});
	});

	it('does not select a reply-only signature for a new compose when it matches From and carries a stale legacy flag', async () => {
		let releaseSignatures: (() => void) | undefined;
		const signaturesGate = new Promise<void>((resolve) => {
			releaseSignatures = resolve;
		});
		vi.stubGlobal('fetch', vi.fn(async (url: string) => {
			if (url.includes('/api/settings/signatures-list')) {
				await signaturesGate;
				return {
					ok: true, status: 200, text: async () => '',
					json: async () => [{
						id: 9052,
						alias_email: 'from-905@example.test',
						signature_text: 'EXCLUDED_REPLY_ONLY_SIGNATURE_TEXT',
						signature_html: '<p>EXCLUDED_REPLY_ONLY_SIGNATURE_HTML</p>',
						default_for: 'reply',
						is_default: 'true',
					}],
				};
			}
			return {
				ok: true, status: 200, text: async () => '',
				json: async () => ({ delegates: [], email: 'from-905@example.test' }),
			};
		}));

		composeStore.open();
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await waitFor(() => {
			expect(document.querySelector('.ProseMirror')).toBeTruthy();
		});
		releaseSignatures?.();
		await fireEvent.click(screen.getByTestId('insert-signature-btn'));
		await waitFor(() => screen.getByRole('menuitem', { name: 'from-905@example.test' }));

		const item = screen.getByRole('menuitem', { name: 'from-905@example.test' });
		expect(item.getAttribute('aria-current')).toBeNull();
		await waitFor(() => {
			const pm = document.querySelector('.ProseMirror');
			expect(pm?.textContent ?? '').not.toContain('EXCLUDED_REPLY_ONLY_SIGNATURE_TEXT');
		});
	});
	it('selects a matching reply signature arriving after the quoted reply context and preserves the quote', async () => {
		const { emailGet } = await import('$lib/jmap/client');
		const replyEmail = {
			id: 'reply-905.test',
			from: [{ name: 'Quoted Sender', email: 'quoted-905@example.test' }],
			bodyText: 'ORIGINAL_QUOTED_REPLY_CONTEXT_905',
		} as Awaited<ReturnType<typeof emailGet>>[number];
		let releaseReply: (() => void) | undefined;
		const replyGate = new Promise<void>((resolve) => {
			releaseReply = resolve;
		});
		vi.mocked(emailGet).mockImplementationOnce(async () => {
			await replyGate;
			return [replyEmail];
		});

		let releaseSignatures: (() => void) | undefined;
		const signaturesGate = new Promise<void>((resolve) => {
			releaseSignatures = resolve;
		});
		vi.stubGlobal('fetch', vi.fn(async (url: string) => {
			if (url.includes('/api/settings/signatures-list')) {
				await signaturesGate;
				return {
					ok: true, status: 200, text: async () => '',
					json: async () => [{
						id: 9053,
						alias_email: 'sender-905@example.test',
						signature_text: 'LATE_REPLY_SIGNATURE_905',
						signature_html: '',
						default_for: 'reply',
						is_default: false,
					}],
				};
			}
			return {
				ok: true, status: 200, text: async () => '',
				json: async () => ({ delegates: [], email: 'sender-905@example.test' }),
			};
		}));

		composeStore.open({ replyTo: 'reply-905.test', from: 'sender-905@example.test' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await waitFor(() => expect(document.querySelector('.ProseMirror')).toBeTruthy());

		releaseReply?.();
		await waitFor(() => {
			const pm = document.querySelector('.ProseMirror');
			expect(pm?.textContent ?? '').toContain('ORIGINAL_QUOTED_REPLY_CONTEXT_905');
		});

		releaseSignatures?.();
		await fireEvent.click(screen.getByTestId('insert-signature-btn'));
		await waitFor(() => screen.getByRole('menuitem', { name: 'sender-905@example.test' }));

		const item = screen.getByRole('menuitem', { name: 'sender-905@example.test' });
		expect(item.getAttribute('aria-current')).toBe('true');
		await waitFor(() => {
			const pm = document.querySelector('.ProseMirror');
			expect(pm?.textContent ?? '').toContain('ORIGINAL_QUOTED_REPLY_CONTEXT_905');
			expect(pm?.textContent ?? '').toContain('LATE_REPLY_SIGNATURE_905');
		});
	});

	it('prefers the reply signature matching the current From alias while ignoring stale legacy flags on explicit roles', async () => {
		let releaseSignatures: (() => void) | undefined;
		const signaturesGate = new Promise<void>((resolve) => {
			releaseSignatures = resolve;
		});
		vi.stubGlobal('fetch', vi.fn(async (url: string) => {
			if (url.includes('/api/settings/signatures-list')) {
				await signaturesGate;
				return {
					ok: true, status: 200, text: async () => '',
					json: async () => [
						{
							id: 9054,
							alias_email: 'other-905@example.test',
							signature_text: 'OTHER_REPLY_SIGNATURE_905',
							signature_html: '',
							default_for: 'reply',
							is_default: true,
						},
						{
							id: 9055,
							alias_email: 'sender-905@example.test',
							signature_text: 'MATCHED_REPLY_SIGNATURE_905',
							signature_html: '',
							default_for: 'reply',
							is_default: false,
						},
					],
				};
			}
			return {
				ok: true, status: 200, text: async () => '',
				json: async () => ({ delegates: [], email: 'sender-905@example.test' }),
			};
		}));

		composeStore.open({ replyTo: 'reply-905.test', from: 'sender-905@example.test' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await waitFor(() => expect(document.querySelector('.ProseMirror')).toBeTruthy());

		releaseSignatures?.();
		await fireEvent.click(screen.getByTestId('insert-signature-btn'));
		await waitFor(() => screen.getByRole('menuitem', { name: 'sender-905@example.test' }));
		await waitFor(() => screen.getByRole('menuitem', { name: 'other-905@example.test' }));

		expect(screen.getByRole('menuitem', { name: 'sender-905@example.test' }).getAttribute('aria-current')).toBe('true');
		expect(screen.getByRole('menuitem', { name: 'other-905@example.test' }).getAttribute('aria-current')).toBeNull();
		await waitFor(() => {
			const pm = document.querySelector('.ProseMirror');
			expect(pm?.textContent ?? '').toContain('MATCHED_REPLY_SIGNATURE_905');
			expect(pm?.textContent ?? '').not.toContain('OTHER_REPLY_SIGNATURE_905');
		});
	});

	it('does not auto-select a new-only signature in reply mode despite a matching alias and stale legacy flag, but allows manual insertion', async () => {
		let releaseSignatures: (() => void) | undefined;
		const signaturesGate = new Promise<void>((resolve) => {
			releaseSignatures = resolve;
		});
		vi.stubGlobal('fetch', vi.fn(async (url: string) => {
			if (url.includes('/api/settings/signatures-list')) {
				await signaturesGate;
				return {
					ok: true, status: 200, text: async () => '',
					json: async () => [{
						id: 9056,
						alias_email: 'sender-905@example.test',
						signature_text: 'NEW_ONLY_SIGNATURE_905',
						signature_html: '',
						default_for: 'new',
						is_default: true,
					}],
				};
			}
			return {
				ok: true, status: 200, text: async () => '',
				json: async () => ({ delegates: [], email: 'sender-905@example.test' }),
			};
		}));

		composeStore.open({ replyTo: 'reply-905.test', from: 'sender-905@example.test' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await waitFor(() => expect(document.querySelector('.ProseMirror')).toBeTruthy());

		releaseSignatures?.();
		await fireEvent.click(screen.getByTestId('insert-signature-btn'));
		await waitFor(() => screen.getByRole('menuitem', { name: 'sender-905@example.test' }));

		const item = screen.getByRole('menuitem', { name: 'sender-905@example.test' });
		expect(item.getAttribute('aria-current')).toBeNull();
		expect(document.querySelector('.ProseMirror')?.textContent ?? '').not.toContain('NEW_ONLY_SIGNATURE_905');

		await fireEvent.click(item);
		await waitFor(() => {
			const pm = document.querySelector('.ProseMirror');
			expect(pm?.textContent ?? '').toContain('NEW_ONLY_SIGNATURE_905');
		});
	});

	it('does not append an HTML-only signature again when From returns to the same alias', async () => {
		vi.stubGlobal('fetch', vi.fn(async (url: string) => {
			if (url.includes('/api/settings/signatures-list')) {
				return {
					ok: true, status: 200, text: async () => '',
					json: async () => [{
						id: 9057,
						alias_email: 'sender-905@example.test',
						signature_text: '',
						signature_html: '<p>HTML_ONLY_SIGNATURE_905</p>',
						default_for: 'both',
						is_default: false,
					}],
				};
			}
			return {
				ok: true, status: 200, text: async () => '',
				json: async () => ({
					email: 'sender-905@example.test',
					delegates: [
						{ email: 'sender-905@example.test', name: 'Sender' },
						{ email: 'other-905@example.test', name: 'Other' },
					],
				}),
			};
		}));

		composeStore.open({ from: 'sender-905@example.test' });
		render(ComposeScreen);
		await waitFor(() => screen.getByTestId('compose-screen'));
		await waitFor(() => {
			expect(document.querySelector('.ProseMirror')?.textContent ?? '').toContain('CLEAN_SENTINEL');
		});

		const from = screen.getByLabelText('From') as HTMLSelectElement;
		await fireEvent.change(from, { target: { value: 'd:other-905@example.test' } });
		await fireEvent.change(from, { target: { value: 'd:sender-905@example.test' } });
		await waitFor(() => {
			const text = document.querySelector('.ProseMirror')?.textContent ?? '';
			expect((text.match(/CLEAN_SENTINEL/g) ?? []).length).toBe(1);
		});
	});
});

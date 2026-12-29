import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within, cleanup } from '@testing-library/svelte/svelte5';
import { beforeNavigate } from '$app/navigation';
import { toasts, clearToasts } from '$lib/components/ui';
import { t } from '$lib/i18n';
import SignaturesPage from './+page.svelte';

const SIGS = [
	{ id: 1, alias_email: 'me@corp.test', signature_html: '<p>Best, Me</p>',
	  signature_text: 'Best, Me', default_for: 'new' },
	{ id: 2, alias_email: 'sales@corp.test', signature_html: '<p>Sales</p>',
	  signature_text: 'Sales', default_for: 'none' },
];

describe('Signatures settings card (Task 3)', () => {
	beforeEach(() => {
		clearToasts();
		// The $lib/http seam always sends an explicit method (GET for the list);
		// accept both the seam's shape and the legacy init-less raw fetch shape.
		vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => SIGS, text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		}));
	});
	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
	});

	it('lists existing signatures by alias', async () => {
		render(SignaturesPage);
		await waitFor(() => expect(screen.getByText('me@corp.test')).toBeInTheDocument());
		expect(screen.getByText('sales@corp.test')).toBeInTheDocument();
	});

	it('protects signature edits on section navigation and unload until saved', async () => {
		vi.mocked(beforeNavigate).mockClear();
		render(SignaturesPage);
		await screen.findByTestId('sig-default-new-1');
		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
		const unload = () => window.dispatchEvent(new Event('beforeunload', { cancelable: true }));
		expect(unload()).toBe(true);
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Draft text' } });
		expect(unload()).toBe(false);

		const navigate = vi.mocked(beforeNavigate).mock.calls.at(-1)?.[0] as
			(nav: { cancel: () => void; to: { url: URL } | null; type: string }) => void;
		const cancel = vi.fn();
		navigate({ cancel, to: { url: new URL('/settings', window.location.origin) }, type: 'link' });
		expect(cancel).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog', { name: t('common.unsaved_title') });
		await fireEvent.click(within(dialog).getByRole('button', { name: t('common.unsaved_stay') }));
		expect(screen.getByLabelText('Signature')).toHaveValue('Draft text');
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() => expect(screen.queryByLabelText('Signature')).toBeNull());
		expect(unload()).toBe(true);
	});

	it.each([
		{ reason: 'failed request', response: () => new Response(null, { status: 503 }) },
		{ reason: 'missing list', response: () => Response.json(null) },
		{ reason: 'duplicate ID', response: () => Response.json([SIGS[0], { ...SIGS[1], id: 1 }]) },
		{ reason: 'imprecise ID', response: () => Response.json([{ ...SIGS[0], id: Number.MAX_SAFE_INTEGER + 1 }]) },
		{ reason: 'unknown default', response: () => Response.json([{ ...SIGS[0], default_for: 'all' }]) },
		{ reason: 'invalid text', response: () => Response.json([{ ...SIGS[0], signature_text: null }]) }
	])('waits for confirmed defaults before saving an open draft after a refresh with $reason', async ({ response }) => {
		const refresh = Promise.withResolvers<Response>();
		let reads = 0;
		const writes: string[] = [];
		vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
			if (url === '/api/settings/signatures-list') {
				reads++;
				if (reads === 2) return refresh.promise;
				return Response.json(reads === 1 ? SIGS : [{ ...SIGS[0], default_for: 'both' }, SIGS[1]]);
			}
			if (init?.method === 'PUT') writes.push(String(init.body));
			return Response.json({});
		}));
		render(SignaturesPage);
		await screen.findByTestId('sig-default-new-1');
		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'New text' } });
		await fireEvent.click(screen.getByTestId('sig-default-reply-1'));
		await waitFor(() => expect(reads).toBe(2));
		const save = screen.getByTestId('sig-save-btn');
		expect(save).toBeDisabled();
		refresh.resolve(response());
		const retry = await screen.findByTestId('sig-retry-btn');
		expect(screen.queryByTestId('sig-new-btn')).toBeNull();
		expect(screen.queryByText(t('settings.signatures.empty'))).toBeNull();
		expect(save).toBeDisabled();
		save.removeAttribute('disabled');
		await fireEvent.click(save);
		expect(writes).toHaveLength(1);
		save.setAttribute('disabled', '');
		await fireEvent.click(retry);
		await screen.findByTestId('sig-default-reply-1');
		await waitFor(() => expect(save).toBeEnabled());
		await fireEvent.click(save);
		await waitFor(() => expect(writes).toHaveLength(2));
		expect(JSON.parse(writes[1])).toMatchObject({ default_for: 'both', signature_text: 'New text' });
	});

	it('keeps a draft when a refresh assigns its unchanged alias to another signature', async () => {
		let rows = SIGS;
		const writes: string[] = [];
		vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
			if (url === '/api/settings/signatures-list') return Response.json(rows);
			if (init?.method === 'PUT') writes.push(String(init.body));
			return Response.json({});
		}));
		render(SignaturesPage);
		await screen.findByTestId('sig-default-new-1');
		await fireEvent.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'My draft' } });
		rows = [{ ...SIGS[0], id: 3, signature_text: 'Replacement' }, SIGS[1]];
		await fireEvent.click(screen.getByTestId('sig-default-reply-2'));
		await screen.findByTestId('sig-default-new-3');
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		expect(screen.getByRole('alert')).toHaveTextContent(t('settings.signatures.aliasExists'));
		expect(screen.getByLabelText('Signature')).toHaveValue('My draft');
		expect(writes).toHaveLength(1);
		expect(JSON.parse(writes[0]).alias_email).toBe(SIGS[1].alias_email);
	});

	it('blocks alias-only default changes for duplicate aliases but keeps ID-based deletion available', async () => {
		const rows = [SIGS[0], { ...SIGS[1], alias_email: SIGS[0].alias_email }];
		const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => Response.json(rows));
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		const toggle = await screen.findByTestId('sig-default-new-1');
		expect(toggle).toBeDisabled();
		expect(screen.getByTestId('sig-default-reply-2')).toBeDisabled();
		toggle.removeAttribute('disabled');
		await fireEvent.click(toggle);
		expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
		expect(screen.getByTestId('sig-delete-2')).toBeEnabled();
	});

	it('marks the new-mail default', async () => {
		render(SignaturesPage);
		await waitFor(() => expect(screen.getByTestId('sig-default-new-1')).toBeInTheDocument());
		expect((screen.getByTestId('sig-default-new-1') as HTMLInputElement).checked).toBe(true);
	});

	it('PUTs a new signature on save', async () => {
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-new-btn'));
		await fireEvent.click(screen.getByTestId('sig-new-btn'));
		await fireEvent.input(screen.getByLabelText('Alias'), { target: { value: 'new@corp.test' } });
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Cheers' } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() => {
			const calls = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls;
			expect(calls.some(([u, i]) =>
				u === '/api/settings/signatures' && i?.method === 'PUT')).toBe(true);
		});
	});

	it('regenerates signature_html from edited text instead of sending the previous rich HTML (T35-5)', async () => {
		const rich = [{
			id: 7, alias_email: 'me@corp.test',
			signature_html: '<p><strong>Old rich</strong> <em>legacy</em></p>',
			signature_text: 'Old plain', default_for: 'new',
		}];
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => rich, text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);

		await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
		expect((screen.getByLabelText('Signature') as HTMLTextAreaElement).value).toBe('Old plain');
		await fireEvent.input(screen.getByLabelText('Signature'), {
			target: { value: 'Fresh & clear\nSecond line' },
		});
		await fireEvent.click(screen.getByTestId('sig-save-btn'));

		await waitFor(() => {
			const put = fetchMock.mock.calls.find(([u, i]) =>
				u === '/api/settings/signatures' && i?.method === 'PUT');
			expect(put).toBeDefined();
			const body = JSON.parse((put![1] as RequestInit).body as string);
			expect(body.signature_text).toBe('Fresh & clear\nSecond line');
			// The edited plain text is the source of truth: the PUT carries fresh,
			// escaped HTML and none of the previous rich-text version.
			expect(body.signature_html).toBe('<p>Fresh &amp; clear<br>Second line</p>');
			expect(body.signature_html).not.toContain('Old rich');
			expect(body.signature_html).not.toContain('legacy');
			expect(body.signature_html).not.toContain('<strong>');
			expect(body.signature_html).not.toContain('Old plain');
		});
	});

	it('preserves stored rich signature_html when the signature text is unchanged (T35-5)', async () => {
		const rich = [{
			id: 8, alias_email: 'me@corp.test',
			signature_html: '<p><strong>Keep format</strong></p>',
			signature_text: 'Keep format', default_for: 'none',
		}];
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => rich, text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);

		await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() => {
			const put = fetchMock.mock.calls.find(([u, i]) =>
				u === '/api/settings/signatures' && i?.method === 'PUT');
			expect(put).toBeDefined();
			const body = JSON.parse((put![1] as RequestInit).body as string);
			expect(body.signature_text).toBe('Keep format');
			expect(body.signature_html).toBe('<p><strong>Keep format</strong></p>');
		});
	});

	it('names each delete control with a localized action and visible alias_email', async () => {
		const rows = [
			{ id: 21, alias_email: 'billing@example.test', signature_html: '<p>Billing team</p>', signature_text: 'Billing team', default_for: 'reply' },
			{ id: 22, alias_email: 'support@example.test', signature_html: '<p>Support team</p>', signature_text: 'Support team', default_for: 'none' },
		];
		vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => rows, text: async () => '' });
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		}));
		render(SignaturesPage);
		await waitFor(() => expect(screen.getByTestId('sig-delete-21')).toBeInTheDocument());
		const labelOf = (button: HTMLElement) =>
			(button.getAttribute('aria-label') ?? button.getAttribute('title') ?? button.textContent ?? '').trim();
		const billing = screen.getByRole('button', { name: /billing@example\.test/ });
		const support = screen.getByRole('button', { name: /support@example\.test/ });
		expect(billing).toBe(screen.getByTestId('sig-delete-21'));
		expect(support).toBe(screen.getByTestId('sig-delete-22'));
		const billingLabel = labelOf(billing);
		const supportLabel = labelOf(support);
		expect(billingLabel).toContain('billing@example.test');
		expect(billingLabel.replace('billing@example.test', '').replace(/[^A-Za-z]/g, '').length).toBeGreaterThan(0);
		expect(billingLabel).not.toContain('Billing team');
		expect(supportLabel).toContain('support@example.test');
		expect(supportLabel.replace('support@example.test', '').replace(/[^A-Za-z]/g, '').length).toBeGreaterThan(0);
		expect(supportLabel).not.toContain('Support team');
	});

	it('cancels deletion without writing and restores the trigger', async () => {
		render(SignaturesPage);
		const button = await screen.findByTestId('sig-delete-2');
		button.focus();
		await fireEvent.click(button);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(SIGS[1].alias_email);
		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(button).toHaveFocus());
		expect(vi.mocked(fetch).mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false);
	});

	it('warns before deleting the edited signature with unsaved changes (T34)', async () => {
		let rows = SIGS.map((s) => ({ ...s }));
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => rows, text: async () => '' });
			if (url === '/api/settings/signatures/1' && method === 'DELETE') {
				rows = rows.filter((s) => s.id !== 1);
				return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-delete-1'));
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Draft sig' } });

		const trigger = screen.getByTestId('sig-delete-1');
		await fireEvent.click(trigger);
		const discard = await screen.findByRole('dialog', { name: t('settings.signatures.discardTitle') });
		expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false);
		expect(
			screen.queryByRole('dialog', { name: t('settings.signatures.deleteTitle') })
		).not.toBeInTheDocument();
		expect(screen.getByLabelText('Signature')).toHaveValue('Draft sig');

		await fireEvent.click(within(discard).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(trigger).toHaveFocus());
		expect(screen.getByLabelText('Signature')).toHaveValue('Draft sig');
		expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false);

		await fireEvent.click(trigger);
		const confirmDiscard = await screen.findByRole('dialog', {
			name: t('settings.signatures.discardTitle'),
		});
		await fireEvent.click(
			within(confirmDiscard).getByRole('button', { name: t('settings.signatures.discard') })
		);
		const deleteDialog = await screen.findByRole('dialog', {
			name: t('settings.signatures.deleteTitle'),
		});
		expect(deleteDialog).toHaveTextContent(SIGS[0].alias_email);
		expect(screen.queryByLabelText('Signature')).not.toBeInTheDocument();
		expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false);

		await fireEvent.click(within(deleteDialog).getByRole('button', { name: /delete|remove/i }));
		await waitFor(() =>
			expect(
				fetchMock.mock.calls.some(
					([u, i]) => u === '/api/settings/signatures/1' && i?.method === 'DELETE'
				)
			).toBe(true)
		);
	});

	it('keeps a dirty signature draft when deleting a different signature (T34)', async () => {
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-delete-2'));
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Draft sig' } });

		await fireEvent.click(screen.getByTestId('sig-delete-2'));
		const deleteDialog = await screen.findByRole('dialog', {
			name: t('settings.signatures.deleteTitle'),
		});
		expect(deleteDialog).toHaveTextContent(SIGS[1].alias_email);
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: /delete|remove/i }));

		await waitFor(() => {
			const calls = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls;
			expect(calls.some(([u, i]) => u === '/api/settings/signatures/2' && i?.method === 'DELETE')).toBe(
				true
			);
		});
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.getByLabelText('Signature')).toHaveValue('Draft sig');
	});

	it('DELETEs a signature', async () => {
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-delete-2'));
		await fireEvent.click(screen.getByTestId('sig-delete-2'));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(SIGS[1].alias_email);
		expect(vi.mocked(fetch).mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false);
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));
		await waitFor(() => {
			const calls = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls;
			expect(calls.some(([u, i]) =>
				u === '/api/settings/signatures/2' && i?.method === 'DELETE')).toBe(true);
		});
	});

	it('moves focus to the new signature button after a confirmed delete', async () => {
		let rows = SIGS.map((s) => ({ ...s }));
		vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => rows, text: async () => '' });
			if (url === '/api/settings/signatures/2' && method === 'DELETE') {
				rows = rows.filter((s) => s.id !== 2);
				return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		}));
		render(SignaturesPage);
		await fireEvent.click(await screen.findByTestId('sig-delete-2'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(screen.queryByText('sales@corp.test')).not.toBeInTheDocument());
		await waitFor(() => expect(screen.getByTestId('sig-new-btn')).toHaveFocus());
	});

	it('moves focus to the retry button when the post-delete reload fails', async () => {
		let listReads = 0;
		vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET') {
				listReads += 1;
				if (listReads === 1)
					return Promise.resolve({ ok: true, status: 200, json: async () => SIGS, text: async () => '' });
				return Promise.resolve({ ok: false, status: 503, json: async () => ({}), text: async () => '' });
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		}));
		render(SignaturesPage);
		await fireEvent.click(await screen.findByTestId('sig-delete-2'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		const retry = await screen.findByTestId('sig-retry-btn');
		await waitFor(() => expect(retry).toHaveFocus());
		expect(screen.queryByTestId('sig-new-btn')).not.toBeInTheDocument();
	});

	it('does not start a follow-up list load or toast when unmounted during save', async () => {
		let resolvePut!: (value: Response) => void;
		const putPending = new Promise<Response>((resolve) => { resolvePut = resolve; });
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => SIGS, text: async () => '' });
			if (url === '/api/settings/signatures' && method === 'PUT')
				return putPending;
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		const { unmount } = render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-new-btn'));
		await fireEvent.click(screen.getByTestId('sig-new-btn'));
		await fireEvent.input(screen.getByLabelText('Alias'), { target: { value: 'new@corp.test' } });
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Cheers' } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() => {
			expect(fetchMock.mock.calls.some(([u, i]) =>
				u === '/api/settings/signatures' && (i as RequestInit | undefined)?.method === 'PUT')).toBe(true);
		});
		const listReadsBefore = fetchMock.mock.calls.filter(([u, i]) =>
			u === '/api/settings/signatures-list' && ((i as RequestInit | undefined)?.method ?? 'GET') === 'GET').length;
		expect(listReadsBefore).toBe(1);

		unmount();
		resolvePut({ ok: true, status: 200, json: async () => ({}), text: async () => '' } as Response);
		await new Promise((r) => setTimeout(r, 0));
		const listReadsAfter = fetchMock.mock.calls.filter(([u, i]) =>
			u === '/api/settings/signatures-list' && ((i as RequestInit | undefined)?.method ?? 'GET') === 'GET').length;
		expect(listReadsAfter).toBe(1);
		expect(toasts.find((item) => item.message === t('settings.signatures.saved'))).toBeUndefined();
		expect(toasts.find((item) => item.message === t('settings.signatures.saveError'))).toBeUndefined();
	});

	it('ignores a failed default change after leaving signatures', async () => {
		const pending = Promise.withResolvers<Response>();
		const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
			if (url === '/api/settings/signatures-list') return Response.json(SIGS);
			if (init?.method === 'PUT') return pending.promise;
			return Response.json({});
		});
		vi.stubGlobal('fetch', fetchMock);
		const { unmount } = render(SignaturesPage);
		await fireEvent.click(await screen.findByTestId('sig-default-reply-1'));
		await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/settings/signatures', expect.objectContaining({ method: 'PUT' })));
		unmount();
		pending.resolve(new Response(null, { status: 503 }));
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(fetchMock.mock.calls.filter(([url]) => url === '/api/settings/signatures-list')).toHaveLength(1);
		expect(toasts.some((toast) => toast.message === t('settings.signatures.saveError'))).toBe(false);
	});

	it('does not reload or announce an error when unmounted during a confirmed delete', async () => {
		let resolveDelete!: (value: Response) => void;
		const deletePending = new Promise<Response>((resolve) => { resolveDelete = resolve; });
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => SIGS, text: async () => '' });
			if (url === '/api/settings/signatures/2' && method === 'DELETE')
				return deletePending;
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		const { unmount } = render(SignaturesPage);
		await fireEvent.click(await screen.findByTestId('sig-delete-2'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));
		await waitFor(() => {
			expect(fetchMock.mock.calls.some(([u, i]) =>
				u === '/api/settings/signatures/2' && (i as RequestInit | undefined)?.method === 'DELETE')).toBe(true);
		});

		unmount();
		resolveDelete({ ok: true, status: 200, json: async () => ({}), text: async () => '' } as Response);
		await new Promise((r) => setTimeout(r, 0));
		expect(fetchMock.mock.calls.filter(([u, i]) =>
			u === '/api/settings/signatures-list' && ((i as RequestInit | undefined)?.method ?? 'GET') === 'GET')).toHaveLength(1);
		expect(toasts.find((item) => item.message === t('settings.signatures.deleteError'))).toBeUndefined();
	});

	it('does not emit the saved toast when the post-save list reload fails', async () => {
		let listReads = 0;
		vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET') {
				listReads += 1;
				if (listReads === 1)
					return Promise.resolve({ ok: true, status: 200, json: async () => SIGS, text: async () => '' });
				return Promise.resolve({ ok: false, status: 503, json: async () => ({}), text: async () => '' });
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		}));
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-new-btn'));
		await fireEvent.click(screen.getByTestId('sig-new-btn'));
		await fireEvent.input(screen.getByLabelText('Alias'), { target: { value: 'new@corp.test' } });
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Cheers' } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() =>
			expect(toasts.find((item) => item.message === t('settings.signatures.loadError'))).toBeDefined()
		);
		expect(toasts.find((item) => item.message === t('settings.signatures.saved'))).toBeUndefined();
		expect(await screen.findByTestId('sig-retry-btn')).toBeInTheDocument();
	});

	it('disables and guards new, edit, delete, and cancel while a save is pending', async () => {
		let resolvePut!: (value: Response) => void;
		const putPending = new Promise<Response>((resolve) => { resolvePut = resolve; });
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => SIGS, text: async () => '' });
			if (url === '/api/settings/signatures' && method === 'PUT') return putPending;
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-new-btn'));
		await fireEvent.click(screen.getByTestId('sig-new-btn'));
		await fireEvent.input(screen.getByLabelText('Alias'), { target: { value: 'slow@corp.test' } });
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Slow draft' } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() =>
			expect(fetchMock.mock.calls.some(([u, i]) =>
				u === '/api/settings/signatures' && (i as RequestInit | undefined)?.method === 'PUT')).toBe(true)
		);

		const newBtn = screen.getByTestId('sig-new-btn');
		const editBtn = screen.getAllByRole('button', { name: /edit/i })[0];
		const deleteBtn = screen.getByTestId('sig-delete-2');
		const cancelBtn = screen.getByRole('button', { name: /^cancel$/i });
		expect(newBtn).toBeDisabled();
		expect(editBtn).toBeDisabled();
		expect(deleteBtn).toBeDisabled();
		expect(cancelBtn).toBeDisabled();

		// Guard the handlers too: even a direct invocation must not switch drafts,
		// open the delete dialog, or dismiss the draft being saved.
		newBtn.removeAttribute('disabled');
		await fireEvent.click(newBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Signature')).toHaveValue('Slow draft');
		editBtn.removeAttribute('disabled');
		await fireEvent.click(editBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Signature')).toHaveValue('Slow draft');
		deleteBtn.removeAttribute('disabled');
		await fireEvent.click(deleteBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		cancelBtn.removeAttribute('disabled');
		await fireEvent.click(cancelBtn);
		expect(screen.getByLabelText('Signature')).toHaveValue('Slow draft');

		resolvePut(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
		await waitFor(() => expect(screen.queryByLabelText('Signature')).not.toBeInTheDocument());
	});

	it('does not wipe a newer draft when an in-flight save settles', async () => {
		let resolvePut!: (value: Response) => void;
		const putPending = new Promise<Response>((resolve) => { resolvePut = resolve; });
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => SIGS, text: async () => '' });
			if (url === '/api/settings/signatures' && method === 'PUT') return putPending;
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-new-btn'));
		await fireEvent.click(screen.getByTestId('sig-new-btn'));
		await fireEvent.input(screen.getByLabelText('Alias'), { target: { value: 'draft@corp.test' } });
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[1]);
		const dialog = await screen.findByRole('dialog');
		// Save the dirty draft while the discard prompt is open.
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() =>
			expect(fetchMock.mock.calls.some(([u, i]) =>
				u === '/api/settings/signatures' && (i as RequestInit | undefined)?.method === 'PUT')).toBe(true)
		);
		await fireEvent.click(within(dialog).getByRole('button', { name: /discard/i }));
		await waitFor(() =>
			expect((screen.getByLabelText('Alias') as HTMLInputElement).value).toBe('sales@corp.test')
		);

		resolvePut(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
		await new Promise((r) => setTimeout(r, 0));
		expect((screen.getByLabelText('Alias') as HTMLInputElement).value).toBe('sales@corp.test');
		expect(fetchMock.mock.calls.filter(([u, i]) =>
			u === '/api/settings/signatures-list' && ((i as RequestInit | undefined)?.method ?? 'GET') === 'GET')).toHaveLength(1);
		expect(toasts.find((item) => item.message === t('settings.signatures.saved'))).toBeUndefined();
	});

	it('blocks a confirmed delete while a save is pending', async () => {
		let resolvePut!: (value: Response) => void;
		const putPending = new Promise<Response>((resolve) => { resolvePut = resolve; });
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => SIGS, text: async () => '' });
			if (url === '/api/settings/signatures' && method === 'PUT') return putPending;
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-new-btn'));
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Pending edit' } });
		await fireEvent.click(screen.getByTestId('sig-delete-2'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() =>
			expect(fetchMock.mock.calls.some(([u, i]) =>
				u === '/api/settings/signatures' && (i as RequestInit | undefined)?.method === 'PUT')).toBe(true)
		);

		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));
		await new Promise((r) => setTimeout(r, 0));
		expect(fetchMock.mock.calls.some(([u, i]) =>
			u === '/api/settings/signatures/2' && (i as RequestInit | undefined)?.method === 'DELETE')).toBe(false);
		expect(screen.getByRole('dialog')).toBeInTheDocument();

		resolvePut(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
		await waitFor(() => expect(screen.queryByLabelText('Signature')).not.toBeInTheDocument());
	});

	it('returns focus to the triggering new or edit button after canceling the discard dialog', async () => {
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-new-btn'));
		await fireEvent.click(screen.getByTestId('sig-new-btn'));
		await fireEvent.input(screen.getByLabelText('Signature'), { target: { value: 'Dirty draft' } });
		const newBtn = screen.getByTestId('sig-new-btn');
		newBtn.focus();
		await fireEvent.click(newBtn);
		let dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(newBtn).toHaveFocus());

		const editBtn = screen.getAllByRole('button', { name: /edit/i })[1];
		editBtn.focus();
		await fireEvent.click(editBtn);
		dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(editBtn).toHaveFocus());
	});

	it('flips the new-mail default via PUT when a radio is clicked', async () => {
		render(SignaturesPage);
		await waitFor(() => screen.getByTestId('sig-default-new-2'));
		await fireEvent.click(screen.getByTestId('sig-default-new-2'));
		await waitFor(() => {
			const calls = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls;
			const put = calls.find(([u, i]) => u === '/api/settings/signatures' && i?.method === 'PUT');
			expect(put).toBeDefined();
			const body = JSON.parse((put![1] as RequestInit).body as string);
			expect(body.default_for).toBe('new');
		});
	});

	it('owns the page with a single level-1 heading', async () => {
		render(SignaturesPage);
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.getByRole('heading', { level: 1, name: 'Signatures' })).toBeInTheDocument();
		await waitFor(() => expect(screen.getByText('me@corp.test')).toBeInTheDocument());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
	});

	it('persists all four new/reply default combinations across reloads', async () => {
		type Role = 'new' | 'reply' | 'both' | 'none';
		type Row = {
			id: number;
			alias_email: string;
			signature_html: string;
			signature_text: string;
			default_for: Role;
			is_default: boolean;
		};
		let rows: Row[] = [{
			id: 1,
			alias_email: 'me@corp.test',
			signature_html: '<p>Best, Me</p>',
			signature_text: 'Best, Me',
			default_for: 'none',
			is_default: false,
		}];
		const puts: Array<Record<string, unknown>> = [];
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => rows.map((r) => ({ ...r })), text: async () => '' });
			if (url === '/api/settings/signatures' && method === 'PUT') {
				const body = JSON.parse(String((init as RequestInit).body)) as Record<string, unknown>;
				puts.push(body);
				const role = String(body.default_for) as Role;
				const isDefault = body.is_default === 'true' || body.is_default === true;
				rows = rows.map((r) => r.alias_email === body.alias_email ? {
					...r,
					signature_html: String(body.signature_html),
					signature_text: String(body.signature_text),
					default_for: role,
					is_default: isDefault,
				} : r);
				return Promise.resolve({ ok: true, status: 204, json: async () => ({}), text: async () => '' });
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		await waitFor(() => expect(screen.getByTestId('sig-default-new-1')).toBeInTheDocument());

		const state = () => {
			const row = rows.find((r) => r.id === 1)!;
			return {
				is_default_new: row.default_for === 'new' || row.default_for === 'both',
				is_default_reply: row.default_for === 'reply' || row.default_for === 'both',
				role: row.default_for,
				is_default: row.is_default,
			};
		};
		const steps: Array<{
			target: 'new' | 'reply';
			newOn: boolean;
			replyOn: boolean;
			role: Role;
			isDefault: boolean;
		}> = [
			{ target: 'new', newOn: true, replyOn: false, role: 'new', isDefault: true }, // (true, false)
			{ target: 'reply', newOn: true, replyOn: true, role: 'both', isDefault: true }, // (true, true)
			{ target: 'reply', newOn: true, replyOn: false, role: 'new', isDefault: true },
			{ target: 'reply', newOn: true, replyOn: true, role: 'both', isDefault: true },
			{ target: 'new', newOn: false, replyOn: true, role: 'reply', isDefault: false }, // (false, true)
			{ target: 'reply', newOn: false, replyOn: false, role: 'none', isDefault: false }, // (false, false)
		];
		for (const [index, step] of steps.entries()) {
			await fireEvent.click(screen.getByTestId(`sig-default-${step.target}-1`));
			await waitFor(() => expect(puts).toHaveLength(index + 1));
			expect(puts[index]).toMatchObject({
				alias_email: 'me@corp.test',
				default_for: step.role,
				is_default: step.isDefault ? 'true' : 'false',
			});
			await waitFor(() => {
				expect(state()).toEqual({
					is_default_new: step.newOn,
					is_default_reply: step.replyOn,
					role: step.role,
					is_default: step.isDefault,
				});
				expect((screen.getByTestId('sig-default-new-1') as HTMLInputElement).checked).toBe(step.newOn);
				expect((screen.getByTestId('sig-default-reply-1') as HTMLInputElement).checked).toBe(step.replyOn);
			});
		}
		expect(state()).toEqual({
			is_default_new: false,
			is_default_reply: false,
			role: 'none',
			is_default: false,
		});
		expect(screen.getByTestId('sig-default-new-1')).not.toBeChecked();
		expect(screen.getByTestId('sig-default-reply-1')).not.toBeChecked();
	});

	it('disables signature fields during PUT and preserves edits made after submission', async () => {
		let resolvePut!: (value: Response) => void;
		const putPending = new Promise<Response>((resolve) => { resolvePut = resolve; });
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => SIGS.map((s) => ({ ...s })), text: async () => '' });
			if (url === '/api/settings/signatures' && method === 'PUT') return putPending;
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		await waitFor(() => expect(screen.getByTestId('sig-default-new-1')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		const aliasInput = screen.getByLabelText('Alias') as HTMLInputElement;
		const bodyInput = screen.getByLabelText('Signature') as HTMLTextAreaElement;
		await fireEvent.input(bodyInput, { target: { value: 'Submitted text' } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() =>
			expect(fetchMock.mock.calls.some(([u, i]) =>
				u === '/api/settings/signatures' && (i as RequestInit | undefined)?.method === 'PUT')).toBe(true)
		);

		const fieldset = aliasInput.closest('fieldset');
		expect(fieldset).not.toBeNull();
		expect(fieldset).toBeDisabled();
		expect(aliasInput).toBeDisabled();
		expect(bodyInput).toBeDisabled();
		expect(screen.getByTestId('sig-save-btn')).toBeDisabled();
		expect(screen.getByRole('button', { name: /^cancel$/i })).toBeDisabled();

		// Simulate a newer edit arriving after submission while the PUT is pending.
		fieldset!.removeAttribute('disabled');
		await fireEvent.input(bodyInput, { target: { value: 'Newer edit' } });

		resolvePut(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
		await waitFor(() =>
			expect(toasts.find((item) => item.message === t('settings.signatures.saved'))).toBeDefined()
		);
		expect((screen.getByLabelText('Signature') as HTMLTextAreaElement).value).toBe('Newer edit');
		expect(screen.getByTestId('sig-save-btn')).toBeEnabled();

		// The newer draft is still dirty against the submitted snapshot.
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[1]);
		const discard = await screen.findByRole('dialog', { name: t('settings.signatures.discardTitle') });
		expect(discard).toBeInTheDocument();
	});

	it('sends the submitted HTML instead of stale legacy HTML when a mid-save edit reverts to the submitted text', async () => {
		const legacy = [{
			id: 7,
			alias_email: 'me@corp.test',
			signature_html: '<p><strong>Old rich</strong> <em>legacy</em></p>',
			signature_text: 'Old plain',
			default_for: 'new',
		}];
		let rows = legacy.map((s) => ({ ...s }));
		let resolveFirstPut!: (value: Response) => void;
		const firstPutPending = new Promise<Response>((resolve) => { resolveFirstPut = resolve; });
		let putCount = 0;
		const putBodies: Array<Record<string, unknown>> = [];
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => rows.map((r) => ({ ...r })), text: async () => '' });
			if (url === '/api/settings/signatures' && method === 'PUT') {
				const body = JSON.parse(String((init as RequestInit).body)) as Record<string, unknown>;
				putBodies.push(body);
				if (putCount++ === 0) return firstPutPending;
				rows = rows.map((r) => r.alias_email === body.alias_email ? {
					...r,
					signature_text: String(body.signature_text),
					signature_html: String(body.signature_html),
				} : r);
				return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		await waitFor(() => expect(screen.getByTestId('sig-default-new-7')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		const bodyInput = screen.getByLabelText('Signature') as HTMLTextAreaElement;
		await fireEvent.input(bodyInput, { target: { value: 'Submitted text' } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() => expect(putBodies).toHaveLength(1));
		expect(putBodies[0]).toMatchObject({
			alias_email: 'me@corp.test',
			signature_text: 'Submitted text',
			signature_html: '<p>Submitted text</p>',
		});

		// Bypass the disabled fieldset and make a newer edit while the PUT is pending.
		const fieldset = screen.getByLabelText('Alias').closest('fieldset');
		expect(fieldset).not.toBeNull();
		expect(fieldset).toBeDisabled();
		fieldset!.removeAttribute('disabled');
		await fireEvent.input(bodyInput, { target: { value: 'Newer edit' } });

		// The server has stored the submitted text/HTML by the time the PUT settles.
		rows = rows.map((r) => r.alias_email === 'me@corp.test'
			? { ...r, signature_text: 'Submitted text', signature_html: '<p>Submitted text</p>' }
			: r);
		resolveFirstPut(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
		await waitFor(() =>
			expect(toasts.find((item) => item.message === t('settings.signatures.saved'))).toBeDefined()
		);
		expect((screen.getByLabelText('Signature') as HTMLTextAreaElement).value).toBe('Newer edit');

		// Revert to the submitted text and save again: the PUT must carry the HTML
		// stored for that text, not the stale legacy rich HTML.
		await fireEvent.input(bodyInput, { target: { value: 'Submitted text' } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() => expect(putBodies).toHaveLength(2));
		expect(putBodies[1]).toMatchObject({
			alias_email: 'me@corp.test',
			signature_text: 'Submitted text',
			signature_html: '<p>Submitted text</p>',
		});
		expect(String(putBodies[1].signature_html)).not.toContain('Old rich');
		expect(String(putBodies[1].signature_html)).not.toContain('legacy');
	});

	it('updates the draft id for a new signature after post-submit edits survive the save', async () => {
		let rows = SIGS.map((s) => ({ ...s }));
		let resolvePut!: (value: Response) => void;
		const putPending = new Promise<Response>((resolve) => { resolvePut = resolve; });
		const fetchMock = vi.fn((url: string, init?: RequestInit) => {
			const method = (init?.method ?? 'GET').toUpperCase();
			if (url === '/api/settings/signatures-list' && method === 'GET')
				return Promise.resolve({ ok: true, status: 200, json: async () => rows.map((r) => ({ ...r })), text: async () => '' });
			if (url === '/api/settings/signatures' && method === 'PUT') {
				const body = JSON.parse(String((init as RequestInit).body)) as Record<string, unknown>;
				rows = [
					...rows.filter((r) => r.alias_email !== body.alias_email),
					{
						id: 3,
						alias_email: String(body.alias_email),
						signature_html: String(body.signature_html),
						signature_text: String(body.signature_text),
						default_for: 'none' as const,
					},
				];
				return putPending;
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => '' });
		});
		vi.stubGlobal('fetch', fetchMock);
		render(SignaturesPage);
		await waitFor(() => expect(screen.getByTestId('sig-new-btn')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('sig-new-btn'));
		await fireEvent.input(screen.getByLabelText('Alias'), { target: { value: 'new@corp.test' } });
		const bodyInput = screen.getByLabelText('Signature') as HTMLTextAreaElement;
		await fireEvent.input(bodyInput, { target: { value: 'Initial text' } });
		await fireEvent.click(screen.getByTestId('sig-save-btn'));
		await waitFor(() =>
			expect(fetchMock.mock.calls.some(([u, i]) =>
				u === '/api/settings/signatures' && (i as RequestInit | undefined)?.method === 'PUT')).toBe(true)
		);

		const fieldset = screen.getByLabelText('Alias').closest('fieldset');
		expect(fieldset).not.toBeNull();
		fieldset!.removeAttribute('disabled');
		await fireEvent.input(bodyInput, { target: { value: 'Newer text' } });

		resolvePut(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
		await waitFor(() =>
			expect(toasts.find((item) => item.message === t('settings.signatures.saved'))).toBeDefined()
		);
		expect((screen.getByLabelText('Signature') as HTMLTextAreaElement).value).toBe('Newer text');
		expect(screen.getByLabelText('Alias')).toHaveValue('new@corp.test');

		// The saved row's id now identifies the open dirty draft, so deleting that
		// row guards the unsaved newer edits instead of discarding them silently.
		await fireEvent.click(await screen.findByTestId('sig-delete-3'));
		const discard = await screen.findByRole('dialog', { name: t('settings.signatures.discardTitle') });
		expect(discard).toBeInTheDocument();
	});
});

// ── WP5: the page loads/saves through the settings-resource composable and
// bootstraps through authedBootstrap (probe → proven → protected loader). ──

describe('Signatures settings card — composable wiring (WP5)', () => {
	beforeEach(() => clearToasts());
	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
	});

	it('shows the loadError toast when the list endpoint fails (seam typed error)', async () => {
		vi.stubGlobal('fetch', vi.fn((url: string | URL) => {
			// The bootstrap probe succeeds (any JSON body proves a fresh session
			// document); the protected list read fails.
			if (String(url).includes('/.well-known/jmap')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ capabilities: {} }), text: async () => '' } as Response);
			}
			return Promise.resolve({ ok: false, status: 500, json: async () => ({}), text: async () => '' } as Response);
		}));
		render(SignaturesPage);
		await waitFor(() => expect(toasts.length).toBeGreaterThan(0));
		expect(screen.queryByText('me@corp.test')).not.toBeInTheDocument();
	});

	it('aborts the in-flight list load on unmount; cancellation is not a load error', async () => {
		const captured: Array<{ url: string; signal: AbortSignal }> = [];
		vi.stubGlobal('fetch', vi.fn((url: string | URL, init?: RequestInit) => {
			if (init?.signal) captured.push({ url: String(url), signal: init.signal });
			if (String(url).includes('/.well-known/jmap')) {
				// The probe resolves so the protected loader starts.
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ capabilities: {} }), text: async () => '' } as Response);
			}
			return new Promise<Response>((_resolve, reject) => {
				init?.signal?.addEventListener(
					'abort',
					() => reject(new DOMException('Aborted', 'AbortError')),
					{ once: true }
				);
			});
		}));
		const { unmount } = render(SignaturesPage);
		const listCall = await waitFor(() => {
			const found = captured.find((c) => c.url.includes('/api/settings/signatures-list'));
			expect(found).toBeTruthy();
			return found as { url: string; signal: AbortSignal };
		});
		unmount();
		// The bootstrap signal aborts the in-flight list load.
		expect(listCall.signal.aborted).toBe(true);
		// Cancellation must not surface the loadError toast.
		expect(toasts.some((t) => t.message === 'Could not load signatures.')).toBe(false);
	});

	it('an UNPROVEN probe never fires the protected list load and settles the page', async () => {
		const fetchSpy = vi.fn((_url: string | URL) =>
			Promise.resolve({ ok: false, status: 401, json: async () => ({}), text: async () => '' } as Response)
		);
		vi.stubGlobal('fetch', fetchSpy);
		const { container } = render(SignaturesPage);
		await waitFor(() => expect(fetchSpy).toHaveBeenCalled());
		// Give the probe's async tail a tick, then assert the list was never read.
		await new Promise((r) => setTimeout(r, 0));
		expect(fetchSpy.mock.calls.some(([u]) => String(u).includes('signatures-list'))).toBe(false);
		expect(container).toBeTruthy();
	});

	// ── T35-3: loading, failure and empty are three distinct, perceivable states ──

	it('shows a visible loading status while the list read is pending, then the empty state', async () => {
		let resolveList!: (value: Response) => void;
		const listPending = new Promise<Response>((resolve) => { resolveList = resolve; });
		vi.stubGlobal('fetch', vi.fn((url: string | URL) => {
			if (String(url).includes('/.well-known/jmap')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ capabilities: {} }), text: async () => '' } as Response);
			}
			return listPending;
		}));
		render(SignaturesPage);

		const status = await screen.findByRole('status');
		expect(status).toBeVisible();
		expect(status).toHaveTextContent('Loading signatures');
		expect(status).not.toHaveAttribute('aria-hidden', 'true');
		expect(status.closest('[aria-hidden="true"]')).toBeNull();
		expect(screen.queryByText(t('settings.signatures.empty'))).not.toBeInTheDocument();

		resolveList({ ok: true, status: 200, json: async () => [], text: async () => '' } as Response);
		await waitFor(() => expect(screen.getByText(t('settings.signatures.empty'))).toBeInTheDocument());
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
	});

	it('keeps a load failure visible with retry and shows the empty state only after retry succeeds', async () => {
		let listReads = 0;
		vi.stubGlobal('fetch', vi.fn((url: string | URL) => {
			if (String(url).includes('/.well-known/jmap')) {
				return Promise.resolve({ ok: true, status: 200, json: async () => ({ capabilities: {} }), text: async () => '' } as Response);
			}
			listReads += 1;
			if (listReads === 1) {
				return Promise.resolve({ ok: false, status: 503, json: async () => ({}), text: async () => '' } as Response);
			}
			return Promise.resolve({ ok: true, status: 200, json: async () => [], text: async () => '' } as Response);
		}));
		render(SignaturesPage);

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Could not load signatures.');
		expect(screen.queryByText(t('settings.signatures.empty'))).not.toBeInTheDocument();
		expect(screen.queryByRole('status')).not.toBeInTheDocument();
		expect(screen.getByTestId('sig-retry-btn')).toBeVisible();

		await fireEvent.click(screen.getByTestId('sig-retry-btn'));
		await waitFor(() => expect(screen.getByText(t('settings.signatures.empty'))).toBeInTheDocument());
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(listReads).toBe(2);
	});
});

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { beforeNavigate } from '$app/navigation';
import { formatDate } from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui';
import AutoRepliesPage from './+page.svelte';

interface AutoReplyWire {
	enabled: boolean;
	subject: string;
	body_internal: string;
	body_internal_html: string;
	body_external: string;
	body_external_html: string;
	start_date: string | null;
	end_date: string | null;
	external_audience: string;
}

// Captured request bodies for PUT assertions.
const putBodies: AutoReplyWire[] = [];

function mockFetch(initial: Partial<AutoReplyWire>) {
	const current: AutoReplyWire = {
		enabled: false,
		subject: '',
		body_internal: 'Back Monday',
		body_internal_html: '',
		body_external: '',
		body_external_html: '',
		start_date: null,
		end_date: null,
		external_audience: 'none',
		...initial,
	};
	return vi.fn((url: string, opts?: RequestInit) => {
		if (!opts || (opts.method ?? 'GET') === 'GET') {
			return Promise.resolve({
				ok: true,
				status: 200,
				json: async () => current,
				text: async () => '',
			} as Response);
		}
		// PUT
		const body = JSON.parse(opts.body as string) as AutoReplyWire;
		putBodies.push(body);
		return Promise.resolve({
			ok: true,
			status: 200,
			json: async () => ({ status: 'saved' }),
			text: async () => '',
		} as Response);
	});
}

describe('Automatic replies settings page (A5)', () => {
	beforeEach(() => {
		putBodies.length = 0;
		clearToasts();
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.clearAllMocks();
		clearToasts();
	});

	it('requires an explicit duration when enabling previously disabled undated replies', async () => {
		vi.stubGlobal('fetch', mockFetch({ enabled: false, external_audience: 'all', body_external: 'Old reply' }));
		render(AutoRepliesPage);
		const toggle = await screen.findByRole('switch');
		expect(screen.getByText(/prevent reply loops/i)).toBeVisible();
		const audience = screen.getByLabelText('Reply to people outside my organization');
		expect(audience).toBeDisabled();
		expect(audience).toHaveValue('none');
		await fireEvent.click(toggle);
		expect(audience).toHaveValue('none');
		expect(screen.queryByLabelText('Reply to external senders')).toBeNull();
		expect(screen.getByTestId('ar-save')).toBeDisabled();
		await fireEvent.change(screen.getByLabelText(/how long/i), { target: { value: 'indefinite' } });
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putBodies[0]).toMatchObject({
			enabled: true, start_date: null, end_date: null,
			external_audience: 'none', body_external: '', body_external_html: ''
		}));
	});

	it('loads existing config and renders the enable switch + subject', async () => {
		vi.stubGlobal(
			'fetch',
			mockFetch({ enabled: true, subject: 'Away', body_internal: 'Back Monday' })
		);
		render(AutoRepliesPage);
		await waitFor(() =>
			expect(screen.getByText('Send automatic replies')).toBeInTheDocument()
		);
		const subject = (await screen.findByLabelText('Subject')) as HTMLInputElement;
		expect(subject.value).toBe('Away');
		const sw = screen.getByRole('switch', { name: /Send automatic replies/i });
		expect((sw as HTMLInputElement).checked).toBe(true);
	});

	it('offers all three external audience values', async () => {
		vi.stubGlobal('fetch', mockFetch({ enabled: true }));
		render(AutoRepliesPage);
		const sel = (await screen.findByLabelText(
			'Reply to people outside my organization'
		)) as HTMLSelectElement;
		const values = Array.from(sel.options).map((o) => o.value).sort();
		expect(values).toEqual(['all', 'contacts', 'none']);
	});

	it.each(['', 'everyone', 'ALL'])('blocks an unknown saved audience %j', async external_audience => {
		vi.stubGlobal('fetch', mockFetch({ enabled: true, external_audience, body_external: 'Public' }));
		render(AutoRepliesPage);
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not load/i);
		expect(screen.queryByTestId('ar-save')).toBeNull();
		expect(putBodies).toHaveLength(0);
	});

	it('saves the chosen audience and bodies through PUT', async () => {
		vi.stubGlobal('fetch', mockFetch({ enabled: true, body_internal: '' }));
		render(AutoRepliesPage);
		const sel = (await screen.findByLabelText(
			'Reply to people outside my organization'
		)) as HTMLSelectElement;
		await fireEvent.change(sel, { target: { value: 'contacts' } });

		const internal = await screen.findByLabelText('Reply to people inside my organization');
		const external = screen.getByLabelText('Reply to external senders');
		const save = screen.getByTestId('ar-save');
		await fireEvent.click(save);
		await waitFor(() => expect(internal).toHaveFocus());
		expect(internal).toHaveAccessibleDescription('Enter a reply.');
		await fireEvent.input(internal, { target: { value: 'Internal note' } });
		expect(external).toHaveValue('');
		await fireEvent.input(external, { target: { value: '  ' } });
		await fireEvent.click(save);
		await waitFor(() => expect(external).toHaveFocus());
		expect(external).toHaveAccessibleDescription('Enter a reply.');
		await fireEvent.input(external, { target: { value: ' Internal note ' } });
		await fireEvent.click(save);
		expect(external).toHaveAccessibleDescription('Write a separate reply for external senders.');
		expect(putBodies).toHaveLength(0);
		await fireEvent.input(external, { target: { value: 'Public note' } });

		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putBodies.length).toBe(1));
		expect(putBodies[0].external_audience).toBe('contacts');
		expect(putBodies[0].body_internal).toBe('Internal note');
		expect(putBodies[0].body_external).toBe('Public note');
		expect(putBodies[0].enabled).toBe(true);
	});

	it('saves each accepted audience value (all/contacts/none)', async () => {
		vi.stubGlobal('fetch', mockFetch({ enabled: true }));
		render(AutoRepliesPage);
		const sel = (await screen.findByLabelText(
			'Reply to people outside my organization'
		)) as HTMLSelectElement;
		for (const v of ['all', 'contacts', 'none']) {
			await fireEvent.change(sel, { target: { value: v } });
			if (v !== 'none') {
				await fireEvent.input(screen.getByLabelText('Reply to external senders'), {
					target: { value: 'Public note' }
				});
			}
			await fireEvent.click(screen.getByTestId('ar-save'));
			await waitFor(() =>
				expect(putBodies[putBodies.length - 1]?.external_audience).toBe(v)
			);
			await waitFor(() => expect(screen.getByTestId('ar-save')).not.toBeDisabled());
		}
		expect(putBodies.map((b) => b.external_audience)).toEqual(['all', 'contacts', 'none']);
		expect(putBodies.map((b) => b.body_external)).toEqual(['Public note', 'Public note', '']);
		expect(screen.queryByLabelText('Reply to external senders')).toBeNull();
	});

	it('does not restore a previous opt-in after switching replies off and on', async () => {
		vi.stubGlobal('fetch', mockFetch({ enabled: true, external_audience: 'contacts', body_external: 'Public' }));
		render(AutoRepliesPage);
		const toggle = await screen.findByRole('switch');
		expect(screen.getByLabelText('Reply to external senders')).toHaveValue('Public');
		await fireEvent.click(toggle);
		await fireEvent.click(toggle);
		expect(screen.getByLabelText('Reply to people outside my organization')).toHaveValue('none');
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putBodies[0]).toMatchObject({
			enabled: true, external_audience: 'none', body_external: ''
		}));
	});

	it.each(['', ' Back Monday '])('flags unsafe saved external text %j until corrected', async body_external => {
		vi.stubGlobal('fetch', mockFetch({ enabled: true, external_audience: 'all', body_external }));
		render(AutoRepliesPage);
		const warning = await screen.findByText(/External replies are currently enabled/);
		expect(screen.getByLabelText('Reply to people outside my organization')).toHaveValue('none');
		expect(putBodies).toHaveLength(0);
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(warning).not.toBeInTheDocument());
		expect(putBodies[0]).toMatchObject({ external_audience: 'none', body_external: '' });
	});

	it.each(['2026-07-01', '2026-07-10'])('rejects an earlier or equal end date %s', async endDate => {
		vi.stubGlobal('fetch', mockFetch({ enabled: true }));
		render(AutoRepliesPage);
		// Explicitly choose the scheduled range (indefinite is the loaded default).
		const duration = (await screen.findByLabelText(
			'How long should replies stay on?'
		)) as HTMLSelectElement;
		await fireEvent.change(duration, { target: { value: 'range' } });

		const start = (await screen.findByLabelText('Start date')) as HTMLInputElement;
		const end = (await screen.findByLabelText('End date')) as HTMLInputElement;
		await fireEvent.input(start, { target: { value: '2026-07-10' } });
		await fireEvent.input(end, { target: { value: endDate } });
		expect(screen.getByTestId('ar-summary')).toBeEmptyDOMElement();

		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() =>
			expect(
				screen.getByText('Choose an end date after the start date.')
			).toBeInTheDocument()
		);
		expect(end).toHaveAttribute('aria-invalid', 'true');
		expect(end).toHaveAccessibleDescription(
			'Choose an end date after the start date.'
		);
		expect(putBodies.length).toBe(0);
	});

	it('sends null dates when the scheduled window is off', async () => {
		vi.stubGlobal(
			'fetch',
			mockFetch({ enabled: true, start_date: '2026-07-01', end_date: '2026-07-09' })
		);
		render(AutoRepliesPage);
		// Wait for load (dates present means the range choice is initially selected).
		await screen.findByTestId('ar-save');
		const duration = screen.getByLabelText(
			'How long should replies stay on?'
		) as HTMLSelectElement;
		expect(duration.value).toBe('range');
		// Explicitly switch to the indefinite choice.
		await fireEvent.change(duration, { target: { value: 'indefinite' } });
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putBodies.length).toBe(1));
		expect(putBodies[0].start_date).toBeNull();
		expect(putBodies[0].end_date).toBeNull();
	});

	it('guards dirty edits with useUnsavedGuard and clears dirty state on save', async () => {
		vi.clearAllMocks();
		vi.stubGlobal('fetch', mockFetch({ enabled: false, subject: 'Initial' }));
		render(AutoRepliesPage);
		const subject = (await screen.findByLabelText('Subject')) as HTMLInputElement;
		const navCb = vi.mocked(beforeNavigate).mock.calls.at(-1)?.[0] as
			| ((nav: { cancel: () => void; to: { url: URL } | null; type: string }) => void)
			| undefined;
		expect(navCb).toBeTypeOf('function');

		// Dirty after edit -> cancels navigation and shows Dialog
		await fireEvent.input(subject, { target: { value: 'Edited subject' } });
		const cancel1 = vi.fn();
		navCb!({ cancel: cancel1, to: { url: new URL('/settings', window.location.origin) }, type: 'link' });
		expect(cancel1).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Stay on page' }));

		// Saving clears dirty state -> subsequent navigation is not cancelled
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putBodies.length).toBe(1));
		const cancel2 = vi.fn();
		navCb!({ cancel: cancel2, to: { url: new URL('/settings', window.location.origin) }, type: 'link' });
		expect(cancel2).not.toHaveBeenCalled();
	});

	it('keeps edits made during an in-flight save marked as unsaved', async () => {
		vi.clearAllMocks();
		let resolvePut!: (value: Response) => void;
		const pendingPut = new Promise<Response>((resolve) => {
			resolvePut = resolve;
		});
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, opts?: RequestInit) => {
				if (!opts || (opts.method ?? 'GET') === 'GET') {
					return Promise.resolve({
						ok: true,
						status: 200,
						json: async () => ({
								enabled: true,
								subject: 'Initial',
								body_internal: 'Initial body',
								body_internal_html: '',
								body_external: '',
								body_external_html: '',
								start_date: '2026-07-01',
								end_date: '2026-07-05',
								external_audience: 'all',
							}),
						text: async () => '',
					} as Response);
				}
				putBodies.push(JSON.parse(opts.body as string) as AutoReplyWire);
				return pendingPut;
			})
		);
		render(AutoRepliesPage);
		const subject = (await screen.findByLabelText('Subject')) as HTMLInputElement;
		const navCb = vi.mocked(beforeNavigate).mock.calls.at(-1)?.[0] as
			| ((nav: { cancel: () => void; to: { url: URL } | null; type: string }) => void)
			| undefined;
		expect(navCb).toBeTypeOf('function');

		await fireEvent.input(subject, { target: { value: 'First version' } });
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putBodies.length).toBe(1));
		expect(putBodies[0].subject).toBe('First version');
		expect(putBodies[0].start_date).toBe('2026-07-01');
		expect(putBodies[0].end_date).toBe('2026-07-05');

		await fireEvent.input(subject, { target: { value: 'Edited while saving' } });
		await fireEvent.input(
			screen.getByLabelText('Reply to people inside my organization'),
			{ target: { value: 'Edited body while saving' } }
		);
		await fireEvent.input(screen.getByLabelText('End date'), {
			target: { value: '2026-07-09' },
		});
		resolvePut({
			ok: true,
			status: 200,
			json: async () => ({ status: 'saved' }),
			text: async () => '',
		} as Response);
		await waitFor(() => expect(screen.getByTestId('ar-save')).not.toBeDisabled());
		// The success only covers the submitted version; later edits stay visibly unsaved.
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
		expect(subject.value).toBe('Edited while saving');
		expect(
			(screen.getByLabelText('Reply to people inside my organization') as HTMLTextAreaElement)
				.value
		).toBe('Edited body while saving');
		expect((screen.getByLabelText('End date') as HTMLInputElement).value).toBe('2026-07-09');

		const cancel = vi.fn();
		navCb!({
			cancel,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cancel).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Stay on page' }));
	});

	it('hides the form while the current settings are still loading', async () => {
		let resolveGet!: (value: Response) => void;
		const pendingGet = new Promise<Response>((resolve) => {
			resolveGet = resolve;
		});
		vi.stubGlobal('fetch', vi.fn(() => pendingGet));
		render(AutoRepliesPage);

		expect(screen.queryByLabelText('Subject')).toBeNull();
		expect(screen.queryByTestId('ar-save')).toBeNull();
		expect(screen.getByRole('status')).toHaveAccessibleName('Loading...');

		resolveGet({
			ok: true,
			status: 200,
			json: async () => ({
				enabled: false,
				subject: 'Loaded subject',
				body_internal: '',
				body_internal_html: '',
				body_external: '',
				body_external_html: '',
				start_date: null,
				end_date: null,
				external_audience: 'all',
			}),
			text: async () => '',
		} as Response);

		const subject = (await screen.findByLabelText('Subject')) as HTMLInputElement;
		await waitFor(() => expect(subject.value).toBe('Loaded subject'));
	});

	it('blocks the form after a failed load and restores the saved settings through retry', async () => {
		let loadAttempts = 0;
		const localPuts: AutoReplyWire[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if ((opts?.method ?? 'GET') === 'GET') {
					loadAttempts += 1;
					if (loadAttempts === 1) {
						return {
							ok: false,
							status: 500,
							json: async () => ({ detail: 'load failed' }),
						} as Response;
					}
					return {
						ok: true,
						status: 200,
						json: async () => ({
							enabled: true,
							subject: 'OOO',
							body_internal: 'Internal body',
							body_internal_html: '',
							body_external: 'External body',
							body_external_html: '',
							start_date: '2026-07-01',
							end_date: '2026-07-05',
							external_audience: 'contacts',
						}),
						text: async () => '',
					} as Response;
				}
				localPuts.push(JSON.parse(String(opts?.body)) as AutoReplyWire);
				return {
					ok: true,
					status: 200,
					json: async () => ({ status: 'saved' }),
					text: async () => '',
				} as Response;
			})
		);
		render(AutoRepliesPage);

		// No form, no save action, and never a default-value PUT while unloaded.
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not load/i);
		expect(screen.queryByLabelText('Subject')).toBeNull();
		expect(screen.queryByTestId('ar-save')).toBeNull();
		expect(localPuts).toHaveLength(0);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		const subject = (await screen.findByLabelText('Subject')) as HTMLInputElement;
		await waitFor(() => expect(subject.value).toBe('OOO'));
		expect(loadAttempts).toBe(2);
		expect(
			(screen.getByLabelText('How long should replies stay on?') as HTMLSelectElement).value
		).toBe('range');
		expect((screen.getByLabelText('Start date') as HTMLInputElement).value).toBe('2026-07-01');
		expect((screen.getByLabelText('End date') as HTMLInputElement).value).toBe('2026-07-05');
		expect(localPuts).toHaveLength(0);

		// Editing and saving after the retry persists the restored values, not defaults.
		await fireEvent.input(subject, { target: { value: 'OOO updated' } });
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(localPuts).toHaveLength(1));
		expect(localPuts[0]).toMatchObject({
			enabled: true,
			subject: 'OOO updated',
			body_internal: 'Internal body',
			body_external: 'External body',
			start_date: '2026-07-01',
			end_date: '2026-07-05',
			external_audience: 'contacts',
		});
	});

	it('keeps the form blocked when a retry also fails', async () => {
		let loadAttempts = 0;
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => {
				loadAttempts += 1;
				return {
					ok: false,
					status: 500,
					json: async () => ({ detail: 'still down' }),
				} as Response;
			})
		);
		render(AutoRepliesPage);
		expect(await screen.findByRole('alert')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(loadAttempts).toBe(2));
		await waitFor(() =>
			expect(screen.getByRole('button', { name: 'Retry' })).not.toBeDisabled()
		);
		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(screen.queryByLabelText('Subject')).toBeNull();
		expect(screen.queryByTestId('ar-save')).toBeNull();
	});

	it('requires both dates for a scheduled range and points at the missing fields', async () => {
		vi.stubGlobal('fetch', mockFetch({ enabled: true }));
		render(AutoRepliesPage);
		const duration = (await screen.findByLabelText(
			'How long should replies stay on?'
		)) as HTMLSelectElement;
		await fireEvent.change(duration, { target: { value: 'range' } });
		await fireEvent.click(screen.getByTestId('ar-save'));

		const start = (await screen.findByLabelText('Start date')) as HTMLInputElement;
		const end = (await screen.findByLabelText('End date')) as HTMLInputElement;
		await waitFor(() => expect(start).toHaveAccessibleDescription('Choose a start date.'));
		expect(start).toHaveAttribute('aria-invalid', 'true');
		expect(end).toHaveAccessibleDescription('Choose an end date.');
		expect(end).toHaveAttribute('aria-invalid', 'true');
		expect(start).toHaveFocus();
		expect(putBodies).toHaveLength(0);

		// Filling the start date clears only that field's error; the end date is still required.
		await fireEvent.input(start, { target: { value: '2026-07-01' } });
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(end).toHaveAccessibleDescription('Choose an end date.'));
		expect(start).not.toHaveAttribute('aria-invalid', 'true');
		expect(putBodies).toHaveLength(0);

		await fireEvent.input(end, { target: { value: '2026-07-05' } });
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putBodies).toHaveLength(1));
		expect(putBodies[0]).toMatchObject({
			start_date: '2026-07-01',
			end_date: '2026-07-05',
		});
	});

	it('shows the full effective period before submitting and updates it with the chosen dates', async () => {
		vi.stubGlobal(
			'fetch',
			mockFetch({ enabled: true, start_date: '2026-07-01', end_date: '2026-07-05' })
		);
		render(AutoRepliesPage);
		await screen.findByLabelText('Start date');
		const summary = screen.getByTestId('ar-summary');
		expect(summary).toHaveAttribute('role', 'status');
		expect(summary).toHaveAttribute('aria-live', 'polite');
		await waitFor(() => expect(summary).toHaveTextContent(formatDate('2026-07-01')));
		expect(summary).toHaveTextContent(formatDate('2026-07-05'));
		expect(summary).toHaveTextContent(/end date is included/i);
		expect(summary).toHaveTextContent(/time zone/i);

		await fireEvent.input(screen.getByLabelText('End date'), {
			target: { value: '2026-07-09' },
		});
		await waitFor(() => expect(summary).toHaveTextContent(formatDate('2026-07-09')));

		// Choosing the explicit indefinite option replaces the range with the long-term summary.
		await fireEvent.change(screen.getByLabelText('How long should replies stay on?'), {
			target: { value: 'indefinite' },
		});
		await waitFor(() =>
			expect(summary).toHaveTextContent('Replies stay on until you turn them off.')
		);
	});

	it('keeps the edited values after a failed save and lets the user retry', async () => {
		let putAttempts = 0;
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if ((opts?.method ?? 'GET') === 'GET') {
					return {
						ok: true,
						status: 200,
						json: async () => ({
							enabled: true,
							subject: 'Initial',
							body_internal: 'Back Monday',
							body_internal_html: '',
							body_external: '',
							body_external_html: '',
							start_date: null,
							end_date: null,
							external_audience: 'all',
						}),
						text: async () => '',
					} as Response;
				}
				putAttempts += 1;
				if (putAttempts === 1) {
					return {
						ok: false,
						status: 500,
						json: async () => ({ detail: 'save failed temporarily' }),
					} as Response;
				}
				putBodies.push(JSON.parse(String(opts?.body)) as AutoReplyWire);
				return {
					ok: true,
					status: 200,
					json: async () => ({ status: 'saved' }),
					text: async () => '',
				} as Response;
			})
		);
		render(AutoRepliesPage);
		const subject = (await screen.findByLabelText('Subject')) as HTMLInputElement;
		await fireEvent.input(subject, { target: { value: 'Draft subject' } });

		await fireEvent.click(screen.getByTestId('ar-save'));
		expect(await screen.findByRole('alert')).toHaveTextContent('save failed temporarily');
		expect(subject.value).toBe('Draft subject');
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
		expect(putBodies).toHaveLength(0);

		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putBodies).toHaveLength(1));
		expect(putBodies[0].subject).toBe('Draft subject');
		await waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
	});

	it.each([
		{ label: 'empty object', data: {} },
		{ label: 'wrongly typed fields', data: { enabled: 'yes', subject: 42 } },
		{
			label: 'missing html body fields',
			data: {
				enabled: false,
				subject: '',
				body_internal: '',
				body_external: '',
				start_date: null,
				end_date: null,
				external_audience: 'all'
			}
		},
		{
			label: 'wrongly typed html body fields',
			data: {
				enabled: false,
				subject: '',
				body_internal: '',
				body_internal_html: 42,
				body_external: '',
				body_external_html: null,
				start_date: null,
				end_date: null,
				external_audience: 'all'
			}
		},
	])('blocks the form after a malformed $label load response without writing defaults', async ({ data }) => {
		let gets = 0;
		const puts: AutoReplyWire[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if ((opts?.method ?? 'GET') === 'GET') {
					gets += 1;
					if (gets === 1) {
						return {
							ok: true,
							status: 200,
							json: async () => data,
							text: async () => ''
						} as Response;
					}
					return {
						ok: true,
						status: 200,
						json: async () => ({
							enabled: true,
							subject: 'OOO',
							body_internal: 'Body',
							body_internal_html: '',
							body_external: '',
							body_external_html: '',
							start_date: null,
							end_date: null,
							external_audience: 'all'
						}),
						text: async () => ''
					} as Response;
				}
				puts.push(JSON.parse(String(opts?.body)) as AutoReplyWire);
				return {
					ok: true,
					status: 200,
					json: async () => ({ status: 'saved' }),
					text: async () => ''
				} as Response;
			})
		);
		render(AutoRepliesPage);

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Could not load your automatic replies. Try again.'
		);
		expect(screen.queryByLabelText('Subject')).toBeNull();
		expect(screen.queryByTestId('ar-save')).toBeNull();
		expect(puts).toHaveLength(0);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() =>
			expect((screen.getByLabelText('Subject') as HTMLInputElement).value).toBe('OOO')
		);
		expect(gets).toBe(2);
		expect(puts).toHaveLength(0);
	});

	it.each([
		{ label: 'impossible month', date: '2026-13-01' },
		{ label: 'rolled-over day', date: '2026-02-30' },
		{ label: 'unpadded date', date: '2026-7-1' }
	])('blocks the form after a malformed $label load response without formatting it', async ({ date }) => {
		let gets = 0;
		const puts: AutoReplyWire[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if ((opts?.method ?? 'GET') === 'GET') {
					gets += 1;
					const payload =
						gets === 1
							? {
									enabled: true,
									subject: '',
									body_internal: '',
									body_internal_html: '',
									body_external: '',
									body_external_html: '',
									start_date: date,
									end_date: '2026-07-05',
									external_audience: 'all'
								}
							: {
									enabled: true,
									subject: 'OOO',
									body_internal: '',
									body_internal_html: '',
									body_external: '',
									body_external_html: '',
									start_date: '2026-07-01',
									end_date: '2026-07-05',
									external_audience: 'all'
								};
					return {
						ok: true,
						status: 200,
						json: async () => payload,
						text: async () => ''
					} as Response;
				}
				puts.push(JSON.parse(String(opts?.body)) as AutoReplyWire);
				return {
					ok: true,
					status: 200,
					json: async () => ({ status: 'saved' }),
					text: async () => ''
				} as Response;
			})
		);
		render(AutoRepliesPage);

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Could not load your automatic replies. Try again.'
		);
		expect(screen.queryByLabelText('Subject')).toBeNull();
		expect(puts).toHaveLength(0);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		const subject = (await screen.findByLabelText('Subject')) as HTMLInputElement;
		expect(subject.value).toBe('OOO');
		expect(gets).toBe(2);
	});

	it('submits only one PUT for repeated save clicks while in flight', async () => {
		const pending = Promise.withResolvers<Response>();
		const puts: AutoReplyWire[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, opts?: RequestInit) => {
				if ((opts?.method ?? 'GET') === 'GET') {
					return Promise.resolve({
						ok: true,
						status: 200,
						json: async () => ({
							enabled: true,
							subject: 'Initial',
							body_internal: 'Back Monday',
							body_internal_html: '',
							body_external: '',
							body_external_html: '',
							start_date: null,
							end_date: null,
							external_audience: 'all'
						}),
						text: async () => ''
					} as Response);
				}
				puts.push(JSON.parse(String(opts?.body)) as AutoReplyWire);
				return pending.promise;
			})
		);
		render(AutoRepliesPage);
		await screen.findByLabelText('Subject');
		const save = screen.getByTestId('ar-save') as HTMLButtonElement;
		save.click();
		save.click();
		save.click();
		await waitFor(() => expect(puts).toHaveLength(1));
		expect(save).toBeDisabled();
		pending.resolve({
			ok: true,
			status: 200,
			json: async () => ({ status: 'saved' }),
			text: async () => ''
		} as Response);
		await waitFor(() => expect(save).not.toBeDisabled());
		expect(puts).toHaveLength(1);
	});

	it('aborts an in-flight save on unmount and does not toast after leaving', async () => {
		const pending = Promise.withResolvers<Response>();
		let putSignal: AbortSignal | null | undefined;
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, opts?: RequestInit) => {
				if ((opts?.method ?? 'GET') === 'GET') {
					return Promise.resolve({
						ok: true,
						status: 200,
						json: async () => ({
							enabled: true,
							subject: 'Initial',
							body_internal: 'Back Monday',
							body_internal_html: '',
							body_external: '',
							body_external_html: '',
							start_date: null,
							end_date: null,
							external_audience: 'all'
						}),
						text: async () => ''
					} as Response);
				}
				putSignal = opts?.signal;
				return pending.promise;
			})
		);
		const { unmount } = render(AutoRepliesPage);
		await screen.findByLabelText('Subject');
		await fireEvent.input(screen.getByLabelText('Subject'), {
			target: { value: 'Away' }
		});
		await fireEvent.click(screen.getByTestId('ar-save'));
		await waitFor(() => expect(putSignal).toBeTruthy());
		unmount();
		expect(putSignal?.aborted).toBe(true);
		pending.resolve({
			ok: true,
			status: 200,
			json: async () => ({ status: 'saved' }),
			text: async () => ''
		} as Response);
		await Promise.resolve();
		expect(toasts.some((toast) => toast.message === 'Automatic replies saved')).toBe(false);
	});
});

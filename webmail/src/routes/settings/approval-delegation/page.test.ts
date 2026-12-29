import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { readFileSync } from 'node:fs';
import { beforeNavigate, goto } from '$app/navigation';
import { clearToasts, toasts } from '$lib/components/ui';

vi.mock('$lib/jmap/client', () => ({ loadSession: vi.fn(async () => ({})) }));
vi.mock('$lib/stores/directory', () => ({
	directorySearch: vi.fn(async () => []),
	setDirectoryAccountId: vi.fn(),
}));

import ApprovalDelegationPage from './+page.svelte';
import { loadSession } from '$lib/jmap/client';
import { directorySearch, setDirectoryAccountId } from '$lib/stores/directory';
import type { DirectoryMember } from '$lib/stores/directory';

const searchMock = vi.mocked(directorySearch);

function jsonResponse(data: unknown, ok = true): Response {
	return {
		ok,
		status: ok ? 200 : 500,
		json: async () => data,
		text: async () => '',
	} as Response;
}

function member(id: string, displayName: string, email: string): DirectoryMember {
	return {
		id,
		email,
		displayName,
		firstName: null,
		lastName: null,
		phone: null,
		jobTitle: null,
		department: null,
		isManager: false,
		avatar: null,
	};
}

describe('/settings/approval-delegation', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		clearToasts();
		searchMock.mockReset().mockResolvedValue([]);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		clearToasts();
	});

	it('guards dirty edits with useUnsavedGuard and clears dirty state on save', async () => {
		const putBodies: unknown[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') {
					putBodies.push(JSON.parse(String(opts.body)));
					return { ok: true, status: 200, json: async () => ({ status: 'saved' }) } as Response;
				}
				return {
					ok: true,
					status: 200,
					json: async () => ({
						enabled: true,
						delegate_user_id: 42,
						delegate_name: 'Alice',
						delegate_email: 'alice@example.test',
						starts_at: '2026-07-01T09:00',
						ends_at: '2026-07-05T17:00',
					}),
				} as Response;
			})
		);

		render(ApprovalDelegationPage);
		await screen.findByText(/Alice/);

		const navCb = vi.mocked(beforeNavigate).mock.calls.at(-1)?.[0] as
			| ((nav: { cancel: () => void; to: { url: URL } | null; type: string }) => void)
			| undefined;
		expect(navCb).toBeTypeOf('function');

		// Toggle enabled off -> dirty -> navigation cancelled and Dialog shown
		const sw = screen.getByRole('switch');
		await fireEvent.click(sw);
		const cancel1 = vi.fn();
		navCb!({ cancel: cancel1, to: { url: new URL('/settings', window.location.origin) }, type: 'link' });
		expect(cancel1).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Stay on page' }));

		// Save clears dirty -> navigation proceeds
		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() => expect(putBodies).toHaveLength(1));
		const cancel2 = vi.fn();
		navCb!({ cancel: cancel2, to: { url: new URL('/settings', window.location.origin) }, type: 'link' });
		expect(cancel2).not.toHaveBeenCalled();

		// Make dirty again and confirm Discard changes navigates via goto
		await fireEvent.click(sw);
		navCb!({ cancel: vi.fn(), to: { url: new URL('/inbox', window.location.origin) }, type: 'link' });
		const leaveDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(leaveDialog).getByRole('button', { name: 'Discard changes' }));
		await waitFor(() => expect(goto).toHaveBeenCalledWith('/inbox'));
	});

	it('requires a successful load before writing and retries after a load failure', async () => {
		let loadAttempts = 0;
		const putBodies: Array<Record<string, unknown>> = [];
		const fetchMock = vi.fn(async (url: string, opts?: RequestInit) => {
			if (opts?.method === 'PUT') {
				putBodies.push(JSON.parse(String(opts.body)));
				return { ok: true, status: 200, json: async () => ({ status: 'saved' }) } as Response;
			}
			if (!String(url).includes('/api/user/approval-delegation')) {
				throw new Error(`unexpected fetch: ${url}`);
			}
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
					delegate_user_id: 42,
					delegate_name: 'Alice',
					delegate_email: 'sample@example.test',
					starts_at: '2026-07-01T09:00',
					ends_at: '2026-07-05T17:00',
				}),
			} as Response;
		});
		vi.stubGlobal('fetch', fetchMock);

		render(ApprovalDelegationPage);
		await screen.findByRole('alert');

		// The unread state renders no editable form and no submit action at all.
		expect(screen.queryByTestId('ad-save')).toBeNull();
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByLabelText('Start')).toBeNull();

		const retry = screen.getByRole('button', { name: /retry|try again/i });
		await fireEvent.click(retry);
		await waitFor(() => expect(loadAttempts).toBe(2));
		expect(await screen.findByText(/Alice/)).toBeInTheDocument();
		expect(screen.getByTestId('ad-save')).toBeInTheDocument();
		expect(screen.getByRole('switch')).toBeChecked();
		expect((screen.getByLabelText('Start') as HTMLInputElement).value).toBe('2026-07-01T09:00');
		expect((screen.getByLabelText('End') as HTMLInputElement).value).toBe('2026-07-05T17:00');
		expect(putBodies).toHaveLength(0);

		// Editing and saving after the retry persists the restored configuration.
		await fireEvent.input(screen.getByLabelText('End'), {
			target: { value: '2026-07-05T18:00' }
		});
		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() => expect(putBodies).toHaveLength(1));
		expect(putBodies[0]).toMatchObject({
			enabled: true,
			delegate_user_id: 42,
			starts_at: '2026-07-01T09:00',
			ends_at: '2026-07-05T18:00'
		});
	});

	it('does not reset the directory or fetch delegation when session loading finishes after leaving', async () => {
		type Session = Awaited<ReturnType<typeof loadSession>>;
		const pending = Promise.withResolvers<Session>();
		vi.mocked(loadSession).mockReturnValueOnce(pending.promise);
		const fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		const { unmount } = render(ApprovalDelegationPage);
		expect(loadSession).toHaveBeenCalledTimes(1);
		unmount();
		pending.resolve({} as Session);
		await pending.promise;
		expect(setDirectoryAccountId).not.toHaveBeenCalled();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('hides the form while the current delegation is still loading', async () => {
		let resolveGet!: (value: Response) => void;
		const pendingGet = new Promise<Response>((resolve) => {
			resolveGet = resolve;
		});
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') throw new Error('unexpected write while loading');
				return pendingGet;
			})
		);
		render(ApprovalDelegationPage);

		expect(screen.queryByTestId('ad-save')).toBeNull();
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.getByRole('status')).toHaveAccessibleName('Loading...');

		resolveGet(jsonResponse(delegationWithAlice()));
		expect(await screen.findByText(/Alice/)).toBeInTheDocument();
		expect(screen.getByTestId('ad-save')).toBeInTheDocument();
	});

	it('keeps the form hidden and offers retry when a retry also fails', async () => {
		let loadAttempts = 0;
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => {
				loadAttempts += 1;
				return jsonResponse({ detail: 'still down' }, false);
			})
		);
		render(ApprovalDelegationPage);
		expect(await screen.findByRole('alert')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(loadAttempts).toBe(2));
		await waitFor(() =>
			expect(screen.getByRole('button', { name: 'Retry' })).not.toBeDisabled()
		);
		expect(screen.getByRole('alert')).toBeInTheDocument();
		expect(screen.queryByTestId('ad-save')).toBeNull();
		expect(screen.queryByRole('switch')).toBeNull();
	});

	it('shows a not-found message for an empty successful search and keeps the query', async () => {
		searchMock.mockResolvedValue([]);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'nobody' } });
		expect(await screen.findByText(/No one matches nobody/i)).toBeInTheDocument();
		expect(input.value).toBe('nobody');
		expect(screen.queryByRole('list')).toBeNull();
		expect(searchMock).toHaveBeenCalledWith('nobody', 8);
	});

	it('shows a search failure with retry that re-runs the current query and keeps the input', async () => {
		searchMock
			.mockRejectedValueOnce(new Error('directory offline'))
			.mockResolvedValueOnce([member('77', 'Alice', 'alice@example.test')]);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice' } });

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Could not search the directory. Try again.'
		);
		expect(input).toHaveAttribute('aria-invalid', 'true');
		expect(input).toHaveAccessibleDescription('Could not search the directory. Try again.');
		expect(input.value).toBe('alice');
		expect(screen.queryByText('Alice')).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Alice')).toBeInTheDocument();
		expect(searchMock).toHaveBeenCalledTimes(2);
		expect(searchMock).toHaveBeenLastCalledWith('alice', 8);
		expect(input.value).toBe('alice');
		expect(input).not.toHaveAttribute('aria-invalid', 'true');
	});

	it('returns focus on retry without moving it again when the directory responds', async () => {
		const retry = Promise.withResolvers<DirectoryMember[]>();
		searchMock.mockRejectedValueOnce(new Error('directory offline')).mockReturnValueOnce(retry.promise);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = await screen.findByLabelText('Delegate');
		await fireEvent.input(input, { target: { value: 'alice' } });
		await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
		expect(input).toHaveFocus();
		const start = screen.getByLabelText('Start');
		start.focus();
		retry.resolve([member('77', 'Alice', 'alice@example.test')]);
		expect(await screen.findByText('Alice')).toBeVisible();
		expect(start).toHaveFocus();
	});

	it('keeps only the latest search when the first request resolves last', async () => {
		let resolveFirst!: (members: DirectoryMember[]) => void;
		let resolveSecond!: (members: DirectoryMember[]) => void;
		const first = new Promise<DirectoryMember[]>((resolve) => {
			resolveFirst = resolve;
		});
		const second = new Promise<DirectoryMember[]>((resolve) => {
			resolveSecond = resolve;
		});
		searchMock.mockImplementationOnce(() => first).mockImplementationOnce(() => second);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;

		await fireEvent.input(input, { target: { value: 'al' } });
		await fireEvent.input(input, { target: { value: 'alice' } });
		expect(await screen.findByText('Searching…')).toBeInTheDocument();

		resolveSecond([member('77', 'Alice', 'alice@example.test')]);
		expect(await screen.findByText('Alice')).toBeInTheDocument();
		resolveFirst([member('1', 'Al', 'al@example.test')]);
		await waitFor(() => expect(screen.queryByText('Al')).toBeNull());
		expect(screen.getByText('Alice')).toBeInTheDocument();
		expect(screen.queryByText('Searching…')).toBeNull();
		expect(searchMock).toHaveBeenNthCalledWith(1, 'al', 8);
		expect(searchMock).toHaveBeenNthCalledWith(2, 'alice', 8);
	});

	it('ignores a late failure from an earlier search after a newer search succeeds', async () => {
		let rejectFirst!: (reason: Error) => void;
		let resolveSecond!: (members: DirectoryMember[]) => void;
		const first = new Promise<DirectoryMember[]>((_resolve, reject) => {
			rejectFirst = reject;
		});
		const second = new Promise<DirectoryMember[]>((resolve) => {
			resolveSecond = resolve;
		});
		searchMock.mockImplementationOnce(() => first).mockImplementationOnce(() => second);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;

		await fireEvent.input(input, { target: { value: 'al' } });
		await fireEvent.input(input, { target: { value: 'alice' } });
		resolveSecond([member('77', 'Alice', 'alice@example.test')]);
		expect(await screen.findByText('Alice')).toBeInTheDocument();
		rejectFirst(new Error('stale failure'));
		await waitFor(() => expect(searchMock).toHaveBeenCalledTimes(2));
		expect(screen.getByText('Alice')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('drops an in-flight search result when the query falls below two characters', async () => {
		let resolveSearch!: (members: DirectoryMember[]) => void;
		const pending = new Promise<DirectoryMember[]>((resolve) => {
			resolveSearch = resolve;
		});
		searchMock.mockImplementationOnce(() => pending);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;

		await fireEvent.input(input, { target: { value: 'al' } });
		await fireEvent.input(input, { target: { value: 'a' } });
		resolveSearch([member('1', 'Al', 'al@example.test')]);
		await waitFor(() => expect(input.value).toBe('a'));
		expect(screen.queryByText('Al')).toBeNull();
		expect(screen.queryByText('al@example.test')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByText('Searching…')).toBeNull();
	});

	it('selecting a result shows the delegate name and address and submits the numeric id', async () => {
		searchMock.mockResolvedValue([member('77', 'Alice', 'alice@example.test')]);
		const putBodies: Array<Record<string, unknown>> = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') {
					putBodies.push(JSON.parse(String(opts.body)));
					return jsonResponse({ status: 'saved' });
				}
				return jsonResponse(delegationWithoutDelegate());
			})
		);
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice' } });
		await screen.findByText('Alice');
		await fireEvent.click(screen.getByRole('button', { name: /Alice/ }));

		// The chip lets the user verify both the displayed name and the address.
		const chip = screen.getByText(/Alice/);
		expect(chip.textContent).toContain('alice@example.test');
		expect(screen.queryByLabelText('Delegate')).toBeNull();

		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() => expect(putBodies).toHaveLength(1));
		expect(putBodies[0]).toMatchObject({
			enabled: true,
			delegate_user_id: 77,
			delegate_name: '',
			delegate_email: '',
			starts_at: '2026-07-01T09:00',
			ends_at: '2026-07-05T17:00',
		});
	});

	it('keeps edits made during an in-flight save marked as unsaved and submits once', async () => {
		let resolvePut!: (value: Response) => void;
		const pendingPut = new Promise<Response>((resolve) => {
			resolvePut = resolve;
		});
		const putBodies: Array<Record<string, unknown>> = [];
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') {
					putBodies.push(JSON.parse(String(opts.body)));
					return pendingPut;
				}
				return Promise.resolve(jsonResponse(delegationWithAlice()));
			})
		);
		render(ApprovalDelegationPage);
		await screen.findByText(/Alice/);
		const endInput = screen.getByLabelText('End') as HTMLInputElement;
		await fireEvent.input(endInput, { target: { value: '2026-07-05T18:00' } });
		const saveButton = screen.getByTestId('ad-save') as HTMLButtonElement;
		saveButton.click();
		saveButton.click();
		saveButton.click();
		await waitFor(() => expect(putBodies).toHaveLength(1));
		await waitFor(() => expect(saveButton).toBeDisabled());
		expect(putBodies[0].ends_at).toBe('2026-07-05T18:00');

		await fireEvent.input(endInput, { target: { value: '2026-07-05T17:00' } });
		expect(window.dispatchEvent(new Event('beforeunload', { cancelable: true }))).toBe(false);
		await fireEvent.input(endInput, { target: { value: '2026-07-05T19:00' } });
		resolvePut(jsonResponse({ status: 'saved' }));
		await waitFor(() => expect(screen.getByTestId('ad-save')).not.toBeDisabled());
		expect(putBodies).toHaveLength(1);
		expect(endInput.value).toBe('2026-07-05T19:00');
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();

		const navCb = vi.mocked(beforeNavigate).mock.calls.at(-1)?.[0] as
			| ((nav: { cancel: () => void; to: { url: URL } | null; type: string }) => void)
			| undefined;
		expect(navCb).toBeTypeOf('function');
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

	it('keeps the edited form and retries after a save failure', async () => {
		let putAttempts = 0;
		const putBodies: Array<Record<string, unknown>> = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') {
					putAttempts += 1;
					if (putAttempts === 1) {
						return jsonResponse({ detail: 'temporary failure' }, false);
					}
					putBodies.push(JSON.parse(String(opts.body)));
					return jsonResponse({ status: 'saved' });
				}
				return jsonResponse(delegationWithAlice());
			})
		);
		render(ApprovalDelegationPage);
		await screen.findByText(/Alice/);
		const endInput = screen.getByLabelText('End') as HTMLInputElement;
		await fireEvent.input(endInput, { target: { value: '2026-07-05T18:00' } });

		await fireEvent.click(screen.getByTestId('ad-save'));
		expect(await screen.findByRole('alert')).toHaveTextContent('temporary failure');
		expect(endInput.value).toBe('2026-07-05T18:00');
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
		expect(putBodies).toHaveLength(0);

		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() => expect(putBodies).toHaveLength(1));
		expect(putBodies[0].ends_at).toBe('2026-07-05T18:00');
		await waitFor(() => expect(screen.queryByText('Unsaved changes')).toBeNull());
	});

	it.each([
		{ label: 'empty object', data: {} },
		{ label: 'wrongly typed fields', data: { enabled: true, delegate_user_id: '42' } },
		{ label: 'out-of-range delegate ID', data: { ...delegationWithAlice(), delegate_user_id: Number.MAX_SAFE_INTEGER + 1 } },
		{ label: 'disabled delegation retaining a delegate', data: { ...delegationWithAlice(), enabled: false, starts_at: null, ends_at: null } },
		{ label: 'disabled delegation retaining dates', data: { ...delegationWithoutDelegate(), enabled: false } },
		{ label: 'impossible start date', data: { ...delegationWithAlice(), starts_at: '2026-02-30T09:00' } },
		{ label: 'invalid end time', data: { ...delegationWithAlice(), ends_at: '2026-07-05T24:01' } },
	])('blocks the form after a malformed $label load response and recovers through retry', async ({ data }) => {
		let gets = 0;
		const puts: unknown[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') {
					puts.push(JSON.parse(String(opts.body)));
					return jsonResponse({ status: 'saved' });
				}
				gets += 1;
				if (gets === 1) return jsonResponse(data);
				return jsonResponse(delegationWithAlice());
			})
		);
		render(ApprovalDelegationPage);

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Could not load approval delegation settings.'
		);
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByTestId('ad-save')).toBeNull();
		expect(puts).toHaveLength(0);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText(/Alice/)).toBeInTheDocument();
		expect(gets).toBe(2);
		expect(puts).toHaveLength(0);
	});

	it('clears delegate and dates after a saved revocation so re-enabling requires explicit input', async () => {
		const puts: Array<Record<string, unknown>> = [];
		const pending = Promise.withResolvers<Response>();
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') {
					puts.push(JSON.parse(String(opts.body)));
					return pending.promise;
				}
				return jsonResponse(delegationWithAlice());
			})
		);
		render(ApprovalDelegationPage);
		await screen.findByText(/Alice/);
		const sw = screen.getByRole('switch');
		await fireEvent.click(sw);
		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() => expect(puts).toHaveLength(1));
		expect(puts[0]).toMatchObject({
			enabled: false,
			delegate_user_id: 0,
			delegate_name: '',
			delegate_email: '',
			starts_at: null,
			ends_at: null
		});
		expect(sw).toBeDisabled();
		(sw as HTMLInputElement).click();
		expect(sw).not.toBeChecked();
		pending.resolve(jsonResponse({ status: 'saved' }));
		await waitFor(() => expect(screen.getByTestId('ad-save')).not.toBeDisabled());
		expect(sw).toBeEnabled();
		expect(sw).not.toBeChecked();

		await fireEvent.click(sw);
		const delegate = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		expect(delegate.value).toBe('');
		expect(screen.queryByText(/Alice/)).toBeNull();
		expect((screen.getByLabelText('Start') as HTMLInputElement).value).toBe('');
		expect((screen.getByLabelText('End') as HTMLInputElement).value).toBe('');
		expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
	});

	it('drops an in-flight search when delegation is disabled and re-enabled', async () => {
		let resolveSearch!: (members: DirectoryMember[]) => void;
		const pending = new Promise<DirectoryMember[]>((resolve) => {
			resolveSearch = resolve;
		});
		searchMock.mockImplementationOnce(() => pending);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice' } });
		expect(await screen.findByText('Searching…')).toBeInTheDocument();
		const sw = screen.getByRole('switch');
		await fireEvent.click(sw);
		resolveSearch([member('77', 'Alice', 'alice@example.test')]);
		await new Promise<void>((resolve) => setTimeout(resolve, 0));
		await fireEvent.click(sw);
		await screen.findByLabelText('Delegate');
		await waitFor(() => expect(screen.queryByText('Alice')).toBeNull());
		expect(screen.queryByText('Searching…')).toBeNull();
	});

	it.each([
		{ reason: 'missing list', rows: null as unknown as DirectoryMember[] },
		{ reason: 'duplicate member ID', rows: [
			member('77', 'Alice', 'alice@example.test'),
			member('77', 'Alex', 'alex@example.test')
		] }
	])('treats a malformed directory response ($reason) as a search failure with retry', async ({ rows }) => {
		searchMock
			.mockResolvedValueOnce(rows)
			.mockResolvedValueOnce([member('77', 'Alice', 'alice@example.test')]);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice' } });

		expect(await screen.findByRole('alert')).toHaveTextContent(
			'Could not search the directory. Try again.'
		);
		expect(input).toHaveAttribute('aria-invalid', 'true');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('Alice')).toBeInTheDocument();
		expect(searchMock).toHaveBeenCalledTimes(2);
	});

	it.each(['0', '-1', 'abc', '1.5', '01', '9007199254740993'])(
		'treats directory member id %s as a malformed search response',
		async (id) => {
			searchMock
				.mockResolvedValueOnce([member(id, 'Alice', 'alice@example.test')])
				.mockResolvedValueOnce([member('77', 'Alice', 'alice@example.test')]);
			vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
			render(ApprovalDelegationPage);
			const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
			await fireEvent.input(input, { target: { value: 'alice' } });

			expect(await screen.findByRole('alert')).toHaveTextContent(
				'Could not search the directory. Try again.'
			);
			expect(screen.queryByText('Alice')).toBeNull();

			await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
			expect(await screen.findByText('Alice')).toBeInTheDocument();
			expect(searchMock).toHaveBeenCalledTimes(2);
		}
	);

	it('scopes result separators to list rows and provides a forced-colors focus outline', () => {
		const src = readFileSync(
			'src/routes/settings/approval-delegation/+page.svelte',
			'utf8'
		);
		const style = src.slice(src.indexOf('<style>'));
		expect(style).not.toMatch(/\.sj-ad-result:(?:first|last|only)-child/);
		expect(style).toMatch(/\.sj-ad-results li:first-child \.sj-ad-result\s*\{/);
		expect(style).toMatch(/\.sj-ad-results li:last-child \.sj-ad-result\s*\{/);
		expect(style).toMatch(/\.sj-ad-results li:only-child \.sj-ad-result\s*\{/);
		expect(style).toMatch(/@media\s*\(forced-colors:\s*active\)/);
		const block = style.slice(style.indexOf('@media (forced-colors: active)'));
		expect(block).toMatch(
			/\.sj-ad-result:focus-visible\s*\{[^}]*outline:\s*2px\s+solid\s+Highlight/
		);
		expect(block).toMatch(/\.sj-ad-result:focus-visible\s*\{[^}]*outline-offset:\s*2px/);
	});

	it('rejects equal local times when the saved end includes seconds', async () => {
		const request = vi.fn(async () => jsonResponse({
			...delegationWithAlice(), ends_at: '2026-07-05T17:00:00'
		}));
		vi.stubGlobal('fetch', request);
		render(ApprovalDelegationPage);
		await fireEvent.input(await screen.findByLabelText('Start'), { target: { value: '2026-07-05T17:00' } });
		await fireEvent.click(screen.getByTestId('ad-save'));
		const end = screen.getByLabelText('End');
		await waitFor(() => expect(end).toHaveAccessibleDescription('The start time must be before the end time.'));
		expect(end).toHaveFocus();
		expect(request).toHaveBeenCalledTimes(1);
	});

	it('associates delegate and date validation errors with fields and focuses the first invalid control', async () => {
		searchMock.mockResolvedValue([member('77', 'Alice', 'alice@example.test')]);
		const puts: Array<Record<string, unknown>> = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') {
					puts.push(JSON.parse(String(opts.body)));
					return jsonResponse({ status: 'saved' });
				}
				return jsonResponse({
					enabled: true,
					delegate_user_id: 0,
					delegate_name: '',
					delegate_email: '',
					starts_at: null,
					ends_at: null
				});
			})
		);
		render(ApprovalDelegationPage);
		const delegateInput = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() =>
			expect(delegateInput).toHaveAccessibleDescription(
				'Choose a delegate to receive your approvals.'
			)
		);
		expect(delegateInput).toHaveAttribute('aria-invalid', 'true');
		expect(delegateInput).toHaveFocus();
		expect(puts).toHaveLength(0);

		await fireEvent.input(delegateInput, { target: { value: 'alice' } });
		await screen.findByText('Alice');
		await fireEvent.click(screen.getByRole('button', { name: /Alice/ }));
		expect(await screen.findByRole('button', { name: 'Change delegate' })).toHaveFocus();

		await fireEvent.click(screen.getByTestId('ad-save'));
		const start = (await screen.findByLabelText('Start')) as HTMLInputElement;
		const end = (await screen.findByLabelText('End')) as HTMLInputElement;
		await waitFor(() => expect(start).toHaveAccessibleDescription('Choose a start time.'));
		expect(end).toHaveAccessibleDescription('Choose an end time.');
		expect(start).toHaveAttribute('aria-invalid', 'true');
		expect(end).toHaveAttribute('aria-invalid', 'true');
		expect(start).toHaveFocus();
		expect(puts).toHaveLength(0);

		await fireEvent.input(start, { target: { value: '2026-07-05T10:00' } });
		await fireEvent.input(end, { target: { value: '2026-07-05T09:00' } });
		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() =>
			expect(end).toHaveAccessibleDescription('The start time must be before the end time.')
		);
		expect(end).toHaveAttribute('aria-invalid', 'true');
		expect(end).toHaveFocus();
		expect(puts).toHaveLength(0);

		await fireEvent.input(end, { target: { value: '2026-07-05T11:00' } });
		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() => expect(puts).toHaveLength(1));
		expect(puts[0]).toMatchObject({
			enabled: true,
			delegate_user_id: 77,
			starts_at: '2026-07-05T10:00',
			ends_at: '2026-07-05T11:00'
		});
	});

	it('announces search result counts and keeps focus through pick and change', async () => {
		searchMock.mockResolvedValue([
			member('77', 'Alice', 'alice@example.test'),
			member('78', 'Bob', 'bob@example.test')
		]);
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse(delegationWithoutDelegate())));
		render(ApprovalDelegationPage);
		const input = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'al' } });
		await screen.findByText('Alice');
		const count = screen.getByTestId('ad-search-count');
		expect(count).toHaveAttribute('role', 'status');
		expect(count).toHaveTextContent('2 matches');

		await fireEvent.click(screen.getByRole('button', { name: /Alice/ }));
		const change = await screen.findByRole('button', { name: 'Change delegate' });
		expect(change).toHaveFocus();
		await fireEvent.click(change);
		const nextInput = (await screen.findByLabelText('Delegate')) as HTMLInputElement;
		expect(nextInput).toHaveFocus();
		expect(screen.getByTestId('ad-search-count').textContent?.trim()).toBe('');
	});

	it('aborts an in-flight save on unmount and does not toast after leaving', async () => {
		const pending = Promise.withResolvers<Response>();
		let putSignal: AbortSignal | null | undefined;
		vi.stubGlobal(
			'fetch',
			vi.fn((_url: string, opts?: RequestInit) => {
				if (opts?.method === 'PUT') {
					putSignal = opts.signal;
					return pending.promise;
				}
				return Promise.resolve(jsonResponse(delegationWithAlice()));
			})
		);
		const { unmount } = render(ApprovalDelegationPage);
		await screen.findByText(/Alice/);
		await fireEvent.input(screen.getByLabelText('End'), {
			target: { value: '2026-07-05T18:00' }
		});
		await fireEvent.click(screen.getByTestId('ad-save'));
		await waitFor(() => expect(putSignal).toBeTruthy());
		unmount();
		expect(putSignal?.aborted).toBe(true);
		pending.resolve(jsonResponse({ status: 'saved' }));
		await Promise.resolve();
		expect(toasts.some((toast) => toast.message === 'Approval delegation saved')).toBe(false);
	});
});

function delegationWithoutDelegate(): Record<string, unknown> {
	return {
		enabled: true,
		delegate_user_id: 0,
		delegate_name: '',
		delegate_email: '',
		starts_at: '2026-07-01T09:00',
		ends_at: '2026-07-05T17:00',
	};
}

function delegationWithAlice(): Record<string, unknown> {
	return {
		enabled: true,
		delegate_user_id: 42,
		delegate_name: 'Alice',
		delegate_email: 'alice@example.test',
		starts_at: '2026-07-01T09:00',
		ends_at: '2026-07-05T17:00',
	};
}

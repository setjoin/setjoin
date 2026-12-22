import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { beforeNavigate, goto } from '$app/navigation';

vi.mock('$lib/jmap/client', () => ({ loadSession: vi.fn(async () => ({})) }));
vi.mock('$lib/stores/directory', () => ({
	directorySearch: vi.fn(async () => []),
	setDirectoryAccountId: vi.fn(),
}));

import ApprovalDelegationPage from './+page.svelte';

describe('/settings/approval-delegation', () => {
	beforeEach(() => {
		vi.clearAllMocks();
	});

	afterEach(() => {
		vi.unstubAllGlobals();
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
		const fetchMock = vi.fn(async (url: string, opts?: RequestInit) => {
			if (opts?.method === 'PUT') {
				throw new Error('unexpected write before a successful load');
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

		const save = screen.queryByTestId('ad-save');
		if (save) {
			expect((save as HTMLButtonElement).disabled).toBe(true);
		}

		const retry = screen.getByRole('button', { name: /retry|try again/i });
		await fireEvent.click(retry);
		await waitFor(() => expect(loadAttempts).toBe(2));
		expect(await screen.findByText(/Alice/)).toBeInTheDocument();
	});
});

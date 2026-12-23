import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { sessionResolved } from '$lib/stores/session';
import Page from './+page.svelte';

const none = { projection: 'latest', status: 'none' };
const statusUrl = '/auth/me/migration?projection=latest';

async function mount() {
	const page = await renderAsUser(Page);
	await screen.findByLabelText('IMAP server');
	return page;
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	vi.stubGlobal('fetch', vi.fn(async () => Response.json(none)));
});
afterEach(() => { resetStores(); sessionResolved.set(false); vi.unstubAllGlobals(); });

describe('Migration Settings Page', () => {
	it('renders without crashing', async () => {
		const { container } = await mount();
		expect(container.querySelector('.migration-page')).toBeTruthy();
	});

	it('displays the page heading', async () => {
		await mount();
		expect(screen.getByText('Data migration')).toBeTruthy();
	});

	it('renders step 1 with IMAP config form inputs', async () => {
		await mount();
		expect(screen.getByLabelText('IMAP server')).toBeTruthy();
		expect(screen.getByLabelText('Username / Email')).toBeTruthy();
		expect(screen.getByLabelText('Password')).toBeTruthy();
	});

	it('offers self-service sources without requesting administrator configuration', async () => {
		await mount();
		expect(screen.getByLabelText('IMAP server')).toHaveValue('');
		await fireEvent.click(screen.getByRole('button', { name: 'Exchange EWS' }));
		expect(screen.getByLabelText('Server URL')).toHaveValue('');
		await fireEvent.click(screen.getByRole('button', { name: 'Microsoft 365' }));
		expect(vi.mocked(fetch).mock.calls.map(([url]) => url)).toEqual([statusUrl]);
		expect(screen.getByText('Contact your administrator to start a Microsoft 365 migration.')).toBeVisible();
	});

	it('disables Next button until test connection succeeds', async () => {
		await mount();
		const nextBtn = screen.getByText('Next: Upload data');
		expect((nextBtn as HTMLButtonElement).disabled).toBe(true);
	});

	it('shows port selector with expected options', async () => {
		await mount();
		const portSelect = screen.getByLabelText('Port') as HTMLSelectElement;
		const options = Array.from(portSelect.options).map(o => o.value);
		expect(options).toContain('993');
		expect(options).toContain('143');
	});

	it('shows custom port input when Other is selected', async () => {
		await mount();
		const portSelect = screen.getByLabelText('Port') as HTMLSelectElement;

		// Before selecting "other", no custom port input should exist
		expect(screen.queryByLabelText('Custom port')).toBeNull();

		// Select "other"
		portSelect.value = 'other';
		portSelect.dispatchEvent(new Event('change', { bubbles: true }));
		await vi.waitFor(() => {
			expect(screen.getByLabelText('Custom port')).toBeTruthy();
		});
	});
});

describe('Migration Page Error States', () => {
	it('shows a safe error on an interrupted cancel command', async () => {
		vi.mocked(fetch).mockImplementation(async (input, init) => {
			if (init?.method === 'POST' && String(input) === '/auth/me/migration/cancel') throw new Error('raw cancel failure');
			return Response.json({ projection: 'latest', id: '12', status: 'pending', sources: ['imap'], progress: {} });
		});
		const { container } = await renderAsUser(Page);
		await fireEvent.click(await screen.findByRole('button', { name: 'Cancel migration' }));
		expect(await screen.findByRole('dialog')).toHaveTextContent('12');
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel job' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/not confirmed/i);
		expect(screen.queryByText(/raw cancel failure/i)).toBeNull();
		expect(container.querySelector('.migration-page')).toBeVisible();
	});

	it('never displays a non-string provider error', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json(none))
			.mockResolvedValueOnce(Response.json({ success: false, error: { message: 'private detail' } }));
		await mount();
		for (const [name, value] of [['IMAP server', 'imap.example.test'], ['Username / Email', 'reader'], ['Password', 'x'.repeat(8)]]) {
			await fireEvent.input(screen.getByLabelText(name), { target: { value } });
		}
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/could not verify/i);
		expect(screen.queryByText(/private detail|object Object/i)).toBeNull();
		expect(screen.getByText('Data migration')).toBeVisible();
	});

	it('shows a retry after a malformed status without offering controls', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(Response.json({
			status: 'failed', progress: 'invalid', error_log: ['source rejected']
		}));
		const { container } = await renderAsUser(Page);
		expect(await screen.findByRole('alert')).toHaveTextContent(/unable to check/i);
		expect(screen.queryByText('source rejected')).toBeNull();
		expect(screen.queryByRole('button', { name: /(?:pause|cancel|resume) migration/i })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByLabelText('IMAP server')).toBeVisible();
		expect(container.querySelector('.migration-page')).toBeVisible();
	});
});

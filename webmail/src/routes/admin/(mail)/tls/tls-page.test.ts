import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({ fetch: vi.fn() }));
vi.mock('$lib/admin/client', () => ({ adminFetch: api.fetch }));
import Page from './+page.svelte';

function response(data: unknown) { return { ok: true, json: vi.fn().mockResolvedValue(data) }; }
const empty = { challenge: 'none', domains: null, email: '', dns_provider: '', cache_dir: '' };
function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['security.write'] } }
	} } as never);
}

describe('TLS certificate management', () => {
	beforeEach(() => { resetStores(); vi.clearAllMocks(); });
	afterEach(() => { vi.useRealTimers(); resetStores(); });

	it('renders certificate metadata, DNS fields, and persists configuration', async () => {
		api.fetch.mockImplementation(async (path: string) => path.endsWith('/status')
			? response({ challenge: 'dns-01', domains: ['mail.example.test'], email: 'ops@example.test', dns_provider: 'cloudflare', cache_dir: '/var/lib/acme', cert_info: { subject: 'mail.example.test', issuer: 'Test CA', not_after: '2026-08-01', days_left: 9 } })
			: response({}));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('Certificate: mail.example.test')).toBeInTheDocument();
		expect(screen.getByLabelText('DNS provider')).toBeInTheDocument();
		await fireEvent.change(screen.getByLabelText('ACME challenge type'), { target: { value: 'http-01' } });
		await fireEvent.input(screen.getByLabelText('Domains'), { target: { value: 'mail.example.test, imap.example.test' } });
		vi.useFakeTimers({ toFake: ['setTimeout'] });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await vi.advanceTimersByTimeAsync(10_000);
		vi.useRealTimers();
		expect(api.fetch).toHaveBeenCalledWith('/admin/tls/config', expect.objectContaining({ method: 'PUT' }));
		expect(await screen.findByRole('status')).toHaveTextContent(/Restart the gateway.*issuer and expiry/);
		expect(JSON.parse(api.fetch.mock.calls[1][1].body)).toEqual({
			tls_autocert_challenge: 'http-01', tls_autocert_domains: 'mail.example.test, imap.example.test',
			tls_autocert_email: 'ops@example.test', tls_dns_provider: 'cloudflare', tls_autocert_cache_dir: '/var/lib/acme'
		});
		await fireEvent.input(screen.getByLabelText('Domains'), { target: { value: 'next.test' } });
		expect(screen.getByRole('status')).toHaveTextContent('Restart the gateway');
	});

	it('clears Saved after a rejected update but keeps restart guidance for the earlier save', async () => {
		api.fetch.mockResolvedValueOnce(response(empty))
			.mockResolvedValueOnce(response({}))
			.mockRejectedValueOnce(new Error('save denied'));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		await fireEvent.click(await screen.findByRole('button', { name: 'Save' }));
		expect(await screen.findByRole('status')).toHaveTextContent('Saved.');
		await fireEvent.input(screen.getByLabelText('Domains'), { target: { value: 'next.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('save denied');
		expect(screen.getByRole('status')).not.toHaveTextContent('Saved.');
		expect(screen.getByRole('status')).toHaveTextContent(/Restart the gateway.*issuer and expiry/);
	});

	it('surfaces load and save failures', async () => {
		api.fetch.mockRejectedValueOnce(new Error('TLS unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('TLS unavailable');
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
		api.fetch.mockResolvedValueOnce(response(empty));
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByLabelText('Domains')).toHaveValue('');
		api.fetch.mockRejectedValueOnce(new Error('save denied'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('save denied');
		expect(screen.queryByText(/Restart the gateway/)).toBeNull();
	});

	it('rejects malformed status and keeps a successful read read-only without permission', async () => {
		api.fetch.mockResolvedValueOnce(response({})).mockResolvedValueOnce(response(empty));
		await renderAsUser(Page, {}, { isAdmin: true });
		expect(await screen.findByRole('alert')).toHaveTextContent('invalid TLS settings');
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('button', { name: 'Save' })).toBeDisabled();
		expect(api.fetch).toHaveBeenCalledTimes(2);
	});
});

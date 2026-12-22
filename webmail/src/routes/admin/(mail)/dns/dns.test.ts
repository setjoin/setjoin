import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import DNSPage from './+page.svelte';

const api = vi.hoisted(() => ({
	adminDNSGenerate: vi.fn(),
	adminDNSVerify: vi.fn(),
	adminGetTLSPolicy: vi.fn(),
	adminPutTLSPolicy: vi.fn(),
}));

vi.mock('$lib/admin/client', () => api);

describe('DNS and outbound TLS policy page', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		api.adminGetTLSPolicy.mockReset().mockResolvedValue({
			enforce_domains: ['secure.example'],
			skip_domains: ['legacy.example'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
		api.adminPutTLSPolicy.mockResolvedValue(undefined);
		api.adminDNSGenerate.mockResolvedValue({
			recommendedA: 'mail.example.test A 192.0.2.10',
			mx: '10 mail.example.test',
			spf: 'v=spf1 mx -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
			mtasts: '_mta-sts TXT v=STSv1',
			tlsa: '_25._tcp TLSA 3 1 1 abc',
			reverseDns: '10.2.0.192.in-addr.arpa PTR mail.example.test',
		});
		api.adminDNSVerify.mockResolvedValue({
			allPass: false,
			checks: [
				{ type: 'MX', name: 'example.test', status: 'pass', value: 'mail.example.test' },
				{ type: 'DMARC', name: '_dmarc.example.test', status: 'warn', expected: 'p=reject' },
			],
		});
	});

	it('generates the full DNS/DANE guide and renders a mixed verification result', async () => {
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		const domain = screen.getByPlaceholderText('example.com');
		await fireEvent.input(domain, { target: { value: 'example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		await waitFor(() => expect(api.adminDNSGenerate).toHaveBeenCalledWith('example.test'));
		expect(screen.getByText('v=spf1 mx -all')).toBeInTheDocument();
		expect(screen.getByText(/DANE-EE/)).toBeInTheDocument();
		expect(screen.getByText(/PTR mail\.example\.test/)).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		expect(await screen.findByText('DNS Health Check')).toBeInTheDocument();
		expect(screen.getByText('Issues Found')).toBeInTheDocument();
		expect(screen.getByText('p=reject')).toBeInTheDocument();
	});

	it('edits disjoint enforce/skip lists, changes mode, and saves the exact policy', async () => {
		render(DNSPage);
		await screen.findByText('secure.example');
		await fireEvent.click(screen.getByRole('radio', { name: 'Enforce' }));
		const enforce = document.querySelector('#enforce-input') as HTMLInputElement;
		await fireEvent.input(enforce, { target: { value: 'partner.example' } });
		const addButtons = screen.getAllByRole('button', { name: 'Add' });
		await fireEvent.click(addButtons[0]);
		const skip = document.querySelector('#skip-input') as HTMLInputElement;
		await fireEvent.input(skip, { target: { value: 'secure.example' } });
		await fireEvent.click(addButtons[1]);
		// A domain already in enforce must not be duplicated into the plaintext bypass list.
		expect(screen.getAllByText('secure.example')).toHaveLength(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
		await waitFor(() => expect(api.adminPutTLSPolicy).toHaveBeenCalledWith({
			enforce_domains: ['secure.example', 'partner.example'],
			skip_domains: ['legacy.example'],
			global_mode: 'enforce',
			pqc_enabled: true,
		}));
		expect(screen.getByText('Saved')).toBeInTheDocument();
	});

	it('toggles hybrid PQC TLS, preserves it across mode changes, and defaults omitted pqc_enabled to true', async () => {
		api.adminGetTLSPolicy.mockResolvedValueOnce({
			enforce_domains: [],
			skip_domains: [],
			global_mode: 'opportunistic',
		});
		render(DNSPage);
		const pqcCheckbox = await screen.findByRole('checkbox', {
			name: 'Post-quantum hybrid TLS (X25519MLKEM768)',
		});
		expect(pqcCheckbox).toBeChecked();

		await fireEvent.click(pqcCheckbox);
		expect(pqcCheckbox).not.toBeChecked();
		await fireEvent.click(screen.getByRole('radio', { name: 'Enforce' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));

		await waitFor(() => expect(api.adminPutTLSPolicy).toHaveBeenCalledWith({
			enforce_domains: [],
			skip_domains: [],
			global_mode: 'enforce',
			pqc_enabled: false,
		}));
	});

	it('keeps both DNS and TLS failures visible', async () => {
		api.adminGetTLSPolicy.mockRejectedValueOnce(new Error('TLS policy unavailable'));
		api.adminDNSGenerate.mockRejectedValueOnce(new Error('DNS backend unavailable'));
		render(DNSPage);
		expect(await screen.findByText('TLS policy unavailable')).toBeInTheDocument();
		const domain = screen.getByPlaceholderText('example.com');
		await fireEvent.input(domain, { target: { value: 'example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		expect(await screen.findByText('DNS backend unavailable')).toBeInTheDocument();
	});
	it('clears generated records after the domain input changes', async () => {
		api.adminDNSGenerate.mockResolvedValueOnce({
			recommendedA: '198.51.100.21 A',
			mx: '10 mx-result.test',
			spf: 'v=spf1 mx include:old-result.test -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
			mtasts: '_mta-sts TXT v=STSv1',
			tlsa: '_25._tcp TLSA 3 1 1 old',
			reverseDns: '21.100.51.198.in-addr.arpa PTR mx-result.test',
		});
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		const domain = screen.getByPlaceholderText('example.com');
		await fireEvent.input(domain, { target: { value: 'alpha.example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		expect(await screen.findByText('v=spf1 mx include:old-result.test -all')).toBeInTheDocument();

		await fireEvent.input(domain, { target: { value: 'beta.example.test' } });

		const staleRecord = screen.queryByText('v=spf1 mx include:old-result.test -all');
		expect(staleRecord).not.toBeInTheDocument();
	});

	it('does not present an older pending generated guide as the current domain result', async () => {
		let releaseGenerate!: (records: Awaited<ReturnType<typeof api.adminDNSGenerate>>) => void;
		api.adminDNSGenerate.mockImplementationOnce(
			() =>
				new Promise<Awaited<ReturnType<typeof api.adminDNSGenerate>>>((resolve) => {
					releaseGenerate = resolve;
				}),
		);
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		const domain = screen.getByPlaceholderText('example.com');
		await fireEvent.input(domain, { target: { value: 'alpha.example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		await waitFor(() => expect(api.adminDNSGenerate).toHaveBeenCalledWith('alpha.example.test'));
		await fireEvent.input(domain, { target: { value: 'beta.example.test' } });

		releaseGenerate({
			recommendedA: '198.51.100.22 A',
			mx: '10 mx-result.test',
			spf: 'v=spf1 mx include:pending-result.test -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
			mtasts: '_mta-sts TXT v=STSv1',
			tlsa: '_25._tcp TLSA 3 1 1 old',
			reverseDns: '22.100.51.198.in-addr.arpa PTR mx-result.test',
		});
		await waitFor(() => expect(screen.getByRole('button', { name: 'Generate Records' })).toBeEnabled());

		const staleRecord = screen.queryByText('v=spf1 mx include:pending-result.test -all');
		expect(staleRecord).not.toBeInTheDocument();
	});

	it('does not present an older pending verification as the current domain result', async () => {
		let releaseVerify!: (health: Awaited<ReturnType<typeof api.adminDNSVerify>>) => void;
		api.adminDNSVerify.mockImplementationOnce(
			() =>
				new Promise<Awaited<ReturnType<typeof api.adminDNSVerify>>>((resolve) => {
					releaseVerify = resolve;
				}),
		);
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		const domain = screen.getByPlaceholderText('example.com');
		await fireEvent.input(domain, { target: { value: 'alpha.example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		await waitFor(() => expect(api.adminDNSVerify).toHaveBeenCalledWith('alpha.example.test'));
		await fireEvent.input(domain, { target: { value: 'beta.example.test' } });

		releaseVerify({
			allPass: false,
			checks: [
				{ type: 'MX', name: 'legacy-check.test', status: 'pass', value: 'mx-result.test' },
			],
		});
		await waitFor(() => expect(screen.getByRole('button', { name: 'Verify DNS' })).toBeEnabled());

		const staleVerification = screen.queryByText('mx-result.test');
		expect(staleVerification).not.toBeInTheDocument();
	});
	it('retries the outbound TLS policy locally after the initial GET fails', async () => {
		api.adminGetTLSPolicy
			.mockRejectedValueOnce(new Error('TLS policy service unavailable for retry'))
			.mockResolvedValueOnce({
				enforce_domains: ['cobalt-policy.example.test'],
				skip_domains: ['cobalt-skip.example.test'],
				global_mode: 'opportunistic',
				pqc_enabled: true,
			});
		render(DNSPage);
		expect(await screen.findByText('TLS policy service unavailable for retry')).toBeInTheDocument();
		const retry = await screen.findByRole('button', { name: /retry/i });
		await fireEvent.click(retry);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledTimes(2));
		expect(await screen.findByText('cobalt-policy.example.test')).toBeInTheDocument();
		expect(await screen.findByRole('button', { name: 'Save Policy' })).toBeEnabled();
		expect(screen.queryByText('TLS policy service unavailable for retry')).not.toBeInTheDocument();
	});

	it('keeps a conflicting enforce/skip entry available for correction and names the conflicting list', async () => {
		api.adminGetTLSPolicy.mockResolvedValueOnce({
			enforce_domains: ['harbor-policy.example.test'],
			skip_domains: ['meadow-policy.example.test'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
		render(DNSPage);
		await screen.findByText('harbor-policy.example.test');
		const skipInput = screen.getByLabelText('Skip Domains') as HTMLInputElement;
		await fireEvent.input(skipInput, { target: { value: 'harbor-policy.example.test' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Add' })[1]);

		expect(skipInput).toHaveValue('harbor-policy.example.test');
		expect(await screen.findByRole('alert')).toHaveTextContent(/enforce/i);
		expect(api.adminPutTLSPolicy).not.toHaveBeenCalled();
		expect(screen.getByText('meadow-policy.example.test')).toBeInTheDocument();
	});

	it('rejects re-adding an existing enforce domain with an accessible status and no policy write', async () => {
		api.adminGetTLSPolicy.mockResolvedValueOnce({
			enforce_domains: ['station-policy.example.test'],
			skip_domains: ['valley-policy.example.test'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
		render(DNSPage);
		await screen.findByText('station-policy.example.test');
		const enforceInput = screen.getByLabelText('Enforce Domains') as HTMLInputElement;
		await fireEvent.input(enforceInput, { target: { value: 'station-policy.example.test' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Add' })[0]);

		expect(enforceInput).toHaveValue('station-policy.example.test');
		expect(await screen.findByRole('alert')).toHaveTextContent(/already|duplicate|exist|present|in enforce/i);
		expect(api.adminPutTLSPolicy).not.toHaveBeenCalled();
	});
});

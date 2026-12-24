import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { jmapSession } from '$lib/stores/session';
import DNSPage from './+page.svelte';

const api = vi.hoisted(() => ({
	adminDNSGenerate: vi.fn(),
	adminDNSVerify: vi.fn(),
	adminGetTLSPolicy: vi.fn(),
	adminPutTLSPolicy: vi.fn(),
}));

vi.mock('$lib/admin/client', () => api);

function setPermissions(permissions: string[]) {
	jmapSession.set({
		accounts: { a1: { name: 'admin@example.test', isPrimary: true } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': 'a1' },
		capabilities: {
			'urn:ietf:params:jmap:core': {},
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } },
		},
	} as never);
}

function allowWrite() {
	setPermissions(['mail.console', 'security.write']);
}

function typedError(message: string, status: number) {
	return Object.assign(new Error(message), { status });
}

describe('DNS and outbound TLS policy page', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		allowWrite();
		api.adminGetTLSPolicy.mockReset().mockResolvedValue({
			enforce_domains: ['secure.example'],
			skip_domains: ['legacy.example'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
		api.adminPutTLSPolicy.mockReset().mockResolvedValue(undefined);
		api.adminDNSGenerate.mockReset().mockResolvedValue({
			domain: 'example.test',
			recommendedA: 'mail.example.test A 192.0.2.10',
			mx: '10 mail.example.test',
			spf: 'v=spf1 mx -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
			mtasts: '_mta-sts TXT v=STSv1',
			tlsa: '_25._tcp TLSA 3 1 1 abc',
			reverseDns: '10.2.0.192.in-addr.arpa PTR mail.example.test',
		});
		api.adminDNSVerify.mockReset().mockResolvedValue({
			domain: 'example.test',
			allPass: false,
			checks: [
				{ type: 'MX', name: 'example.test', status: 'pass', value: 'mail.example.test' },
				{ type: 'DMARC', name: '_dmarc.example.test', status: 'warn', expected: 'p=reject' },
			],
		});
	});
	afterEach(() => { jmapSession.set(null); });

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

	it.each([
		['10 mail.example.test', 'mail.example.test'],
		['10 mail.example.test.', 'mail.example.test'],
		['mail.example.test', 'mail.example.test'],
		['10 MX.Example.Test.', 'mx.example.test'],
		['example.test IN MX 10 mail.example.test.', 'mail.example.test'],
		['example.test 3600 IN MX 10 mail.example.test.', 'mail.example.test'],
		['EXAMPLE.TEST in mx 10 Mail.Example.Test.', 'mail.example.test'],
		['', 'mail.example.test'],
		['10', 'mail.example.test'],
		['10 invalid', 'mail.example.test'],
	])('renders the DANE owner from MX %j as %s', async (mx, expectedHost) => {
		api.adminDNSGenerate.mockResolvedValueOnce({
			domain: 'example.test',
			recommendedA: 'mail.example.test A 192.0.2.10',
			mx,
			spf: 'v=spf1 mx -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
			mtasts: '_mta-sts TXT v=STSv1',
			tlsa: '_25._tcp TLSA 3 1 1 abc',
		});
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		await fireEvent.input(screen.getByPlaceholderText('example.com'), { target: { value: 'example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		expect(await screen.findByText(`dig +dnssec _25._tcp.${expectedHost} TLSA`)).toBeInTheDocument();
		for (const wrong of ['10', 'IN', 'MX', 'example.test']) {
			expect(screen.queryByText(`dig +dnssec _25._tcp.${wrong} TLSA`)).not.toBeInTheDocument();
		}
	});

	it('lowercases the fallback DANE host from the records domain', async () => {
		api.adminDNSGenerate.mockResolvedValueOnce({
			domain: 'EXAMPLE.TEST.',
			recommendedA: 'mail.example.test A 192.0.2.10',
			mx: '',
			spf: 'v=spf1 mx -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
			mtasts: '_mta-sts TXT v=STSv1',
			tlsa: '_25._tcp TLSA 3 1 1 abc',
		});
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		await fireEvent.input(screen.getByPlaceholderText('example.com'), { target: { value: 'EXAMPLE.TEST.' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		expect(await screen.findByText('dig +dnssec _25._tcp.mail.example.test TLSA')).toBeInTheDocument();
		expect(screen.queryByText(/dig \+dnssec _25\._tcp\.mail\.EXAMPLE\.TEST TLSA/)).not.toBeInTheDocument();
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

	it('labels generated records and verification results with the server canonical domain', async () => {
		api.adminDNSGenerate.mockResolvedValueOnce({
			domain: 'example.test',
			recommendedA: 'mail.example.test A 192.0.2.10',
			mx: '10 mail.example.test',
			spf: 'v=spf1 mx -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
			mtasts: '_mta-sts TXT v=STSv1',
			tlsa: '_25._tcp TLSA 3 1 1 abc',
		});
		api.adminDNSVerify.mockResolvedValueOnce({
			domain: 'example.test',
			allPass: true,
			checks: [{ type: 'MX', name: 'example.test', status: 'pass', value: 'mail.example.test' }],
		});
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		await fireEvent.input(screen.getByPlaceholderText('example.com'), { target: { value: 'Example.TEST' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		const generated = await screen.findByText(/Generated records for/);
		expect(generated.closest('[role="status"]')).toHaveTextContent('example.test');
		expect(screen.getByText(/dig \+dnssec example\.test SOA/)).toBeInTheDocument();
		expect(screen.queryByText(/Example\.TEST/)).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		const verified = await screen.findByText(/Verification results for/);
		expect(verified.closest('[role="status"]')).toHaveTextContent('example.test');
		expect(screen.queryByText(/Example\.TEST/)).not.toBeInTheDocument();
	});

	it('locks both DNS actions while a request is pending and ignores same-tick double submits', async () => {
		let releaseGenerate!: (records: Awaited<ReturnType<typeof api.adminDNSGenerate>>) => void;
		api.adminDNSGenerate.mockImplementationOnce(
			() =>
				new Promise<Awaited<ReturnType<typeof api.adminDNSGenerate>>>((resolve) => {
					releaseGenerate = resolve;
				}),
		);
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		await fireEvent.input(screen.getByPlaceholderText('example.com'), { target: { value: 'alpha.example.test' } });
		const generateButton = screen.getByRole('button', { name: 'Generate Records' });
		await fireEvent.click(generateButton);
		await fireEvent.click(generateButton);
		expect(screen.getByRole('button', { name: 'Generating...' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Verify DNS' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		expect(api.adminDNSGenerate).toHaveBeenCalledTimes(1);
		expect(api.adminDNSVerify).not.toHaveBeenCalled();

		releaseGenerate({
			domain: 'alpha.example.test',
			recommendedA: 'mail.alpha.example.test A 192.0.2.10',
			mx: '10 mail.alpha.example.test',
			spf: 'v=spf1 mx -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
		});
		await waitFor(() => expect(screen.getByRole('button', { name: 'Generate Records' })).toBeEnabled());
		expect(screen.getByRole('button', { name: 'Verify DNS' })).toBeEnabled();
	});

	it('reports generate and verify failures separately and restores both actions', async () => {
		api.adminDNSGenerate.mockRejectedValueOnce(new Error('Generate failed: resolver unavailable'));
		api.adminDNSVerify.mockRejectedValueOnce(new Error('Verify failed: timeout'));
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		await fireEvent.input(screen.getByPlaceholderText('example.com'), { target: { value: 'example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		expect(await screen.findByText('Generate failed: resolver unavailable')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Generate Records' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Verify DNS' })).toBeEnabled();

		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		expect(await screen.findByText('Verify failed: timeout')).toBeInTheDocument();
		expect(screen.getByText('Generate failed: resolver unavailable')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Verify DNS' })).toBeEnabled();
	});

	it('clears a stale generate error when verify succeeds and vice versa', async () => {
		api.adminDNSGenerate
			.mockRejectedValueOnce(new Error('Generate failed: resolver unavailable'))
			.mockResolvedValueOnce({
				domain: 'example.test',
				recommendedA: 'mail.example.test A 192.0.2.10',
				mx: '10 mail.example.test',
				spf: 'v=spf1 mx -all',
				dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
				dmarc: 'v=DMARC1; p=reject',
			});
		api.adminDNSVerify
			.mockResolvedValueOnce({
				domain: 'example.test',
				allPass: true,
				checks: [{ type: 'MX', name: 'mx', status: 'pass', value: 'mail.example.test' }],
			})
			.mockRejectedValueOnce(new Error('Verify failed: timeout'));
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		await fireEvent.input(screen.getByPlaceholderText('example.com'), { target: { value: 'example.test' } });

		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		expect(await screen.findByText('Generate failed: resolver unavailable')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		expect(await screen.findByText('DNS Health Check')).toBeInTheDocument();
		expect(screen.queryByText('Generate failed: resolver unavailable')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		expect(await screen.findByText('Verify failed: timeout')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		expect(await screen.findByText(/Generated records for/)).toBeInTheDocument();
		expect(screen.queryByText('Verify failed: timeout')).not.toBeInTheDocument();
	});

	it('clears generated records after the domain input changes', async () => {
		api.adminDNSGenerate.mockResolvedValueOnce({
			domain: 'alpha.example.test',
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
			domain: 'alpha.example.test',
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

	it('keeps the newer domain result when an earlier pending response arrives last', async () => {
		let releaseAlpha!: (records: Awaited<ReturnType<typeof api.adminDNSGenerate>>) => void;
		let releaseBeta!: (records: Awaited<ReturnType<typeof api.adminDNSGenerate>>) => void;
		api.adminDNSGenerate
			.mockImplementationOnce(() => new Promise((resolve) => { releaseAlpha = resolve; }))
			.mockImplementationOnce(() => new Promise((resolve) => { releaseBeta = resolve; }));
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		const domain = screen.getByPlaceholderText('example.com');
		await fireEvent.input(domain, { target: { value: 'alpha.example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		await fireEvent.input(domain, { target: { value: 'beta.example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Generate Records' }));
		await waitFor(() => expect(api.adminDNSGenerate).toHaveBeenCalledTimes(2));

		releaseBeta({
			domain: 'beta.example.test',
			recommendedA: '198.51.100.31 A',
			mx: '10 mx.beta.example.test',
			spf: 'v=spf1 mx include:beta-result.example.test -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
		});
		expect(await screen.findByText('v=spf1 mx include:beta-result.example.test -all')).toBeInTheDocument();
		expect((await screen.findByText(/Generated records for/)).closest('[role="status"]')).toHaveTextContent('beta.example.test');

		releaseAlpha({
			domain: 'alpha.example.test',
			recommendedA: '198.51.100.30 A',
			mx: '10 mx.alpha.example.test',
			spf: 'v=spf1 mx include:alpha-result.example.test -all',
			dkim: [{ selector: 'sj', record: 'sj._domainkey TXT key' }],
			dmarc: 'v=DMARC1; p=reject',
		});
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(screen.getByText('v=spf1 mx include:beta-result.example.test -all')).toBeInTheDocument();
		expect(screen.queryByText('v=spf1 mx include:alpha-result.example.test -all')).not.toBeInTheDocument();
		expect(screen.getByText(/Generated records for/).closest('[role="status"]')).toHaveTextContent('beta.example.test');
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
			domain: 'alpha.example.test',
			allPass: false,
			checks: [
				{ type: 'MX', name: 'legacy-check.test', status: 'pass', value: 'mx-result.test' },
			],
		});
		await waitFor(() => expect(screen.getByRole('button', { name: 'Verify DNS' })).toBeEnabled());

		const staleVerification = screen.queryByText('mx-result.test');
		expect(staleVerification).not.toBeInTheDocument();
	});

	it('keeps the newer verification when an earlier pending response arrives last', async () => {
		let releaseAlpha!: (health: Awaited<ReturnType<typeof api.adminDNSVerify>>) => void;
		let releaseBeta!: (health: Awaited<ReturnType<typeof api.adminDNSVerify>>) => void;
		api.adminDNSVerify
			.mockImplementationOnce(() => new Promise((resolve) => { releaseAlpha = resolve; }))
			.mockImplementationOnce(() => new Promise((resolve) => { releaseBeta = resolve; }));
		render(DNSPage);
		await waitFor(() => expect(api.adminGetTLSPolicy).toHaveBeenCalledOnce());
		const domain = screen.getByPlaceholderText('example.com');
		await fireEvent.input(domain, { target: { value: 'alpha.example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		await fireEvent.input(domain, { target: { value: 'beta.example.test' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Verify DNS' }));
		await waitFor(() => expect(api.adminDNSVerify).toHaveBeenCalledTimes(2));

		releaseBeta({
			domain: 'beta.example.test',
			allPass: true,
			checks: [{ type: 'MX', name: 'beta.example.test', status: 'pass', value: 'mx-beta.example.test' }],
		});
		expect(await screen.findByText('mx-beta.example.test')).toBeInTheDocument();
		expect((await screen.findByText(/Verification results for/)).closest('[role="status"]')).toHaveTextContent('beta.example.test');

		releaseAlpha({
			domain: 'alpha.example.test',
			allPass: false,
			checks: [{ type: 'MX', name: 'alpha.example.test', status: 'fail', value: 'mx-alpha.example.test' }],
		});
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(screen.getByText('mx-beta.example.test')).toBeInTheDocument();
		expect(screen.queryByText('mx-alpha.example.test')).not.toBeInTheDocument();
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

	it('treats case and trailing-dot variants as the same policy entry and saves normalized additions', async () => {
		api.adminGetTLSPolicy.mockResolvedValueOnce({
			enforce_domains: ['secure.example'],
			skip_domains: ['legacy.example'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
		render(DNSPage);
		await screen.findByText('secure.example');
		const enforceInput = screen.getByLabelText('Enforce Domains') as HTMLInputElement;
		const skipInput = screen.getByLabelText('Skip Domains') as HTMLInputElement;
		const addButtons = screen.getAllByRole('button', { name: 'Add' });
		const removeButtonsFor = (domain: string) =>
			screen.queryAllByRole('button', { name: `Remove tag ${domain}` });

		await fireEvent.input(enforceInput, { target: { value: 'Secure.Example.' } });
		await fireEvent.click(addButtons[0]);
		expect(await screen.findByText('Domain is already listed in Enforce Domains.')).toBeInTheDocument();
		expect(enforceInput).toHaveValue('Secure.Example.');
		expect(removeButtonsFor('secure.example')).toHaveLength(1);
		expect(removeButtonsFor('Secure.Example.')).toHaveLength(0);

		await fireEvent.input(enforceInput, { target: { value: 'Partner.Example.' } });
		await fireEvent.click(addButtons[0]);
		expect(enforceInput).toHaveValue('');
		expect(removeButtonsFor('partner.example')).toHaveLength(1);

		await fireEvent.input(skipInput, { target: { value: 'Legacy.EXAMPLE.' } });
		await fireEvent.click(addButtons[1]);
		expect(await screen.findByText('Domain is already listed in Skip Domains.')).toBeInTheDocument();
		expect(skipInput).toHaveValue('Legacy.EXAMPLE.');
		expect(removeButtonsFor('legacy.example')).toHaveLength(1);

		await fireEvent.input(skipInput, { target: { value: 'Secure.Example.' } });
		await fireEvent.click(addButtons[1]);
		expect(await screen.findByText(/Domain is already listed in Enforce Domains\. Remove it there before adding it to Skip Domains\./)).toBeInTheDocument();
		expect(skipInput).toHaveValue('Secure.Example.');
		expect(removeButtonsFor('legacy.example')).toHaveLength(1);
		expect(api.adminPutTLSPolicy).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
		await waitFor(() => expect(api.adminPutTLSPolicy).toHaveBeenCalledWith({
			enforce_domains: ['secure.example', 'partner.example'],
			skip_domains: ['legacy.example'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		}));
	});

	it('normalizes whitespace around trailing root dots before duplicate, cross-list, and submission checks', async () => {
		api.adminGetTLSPolicy.mockResolvedValueOnce({
			enforce_domains: ['secure.example'],
			skip_domains: ['legacy.example'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
		render(DNSPage);
		await screen.findByText('secure.example');
		const enforceInput = screen.getByLabelText('Enforce Domains') as HTMLInputElement;
		const skipInput = screen.getByLabelText('Skip Domains') as HTMLInputElement;
		const addButtons = screen.getAllByRole('button', { name: 'Add' });
		const removeButtonsFor = (domain: string) =>
			screen.queryAllByRole('button', { name: `Remove tag ${domain}` });

		await fireEvent.input(enforceInput, { target: { value: 'Secure.Example .' } });
		await fireEvent.click(addButtons[0]);
		expect(await screen.findByText('Domain is already listed in Enforce Domains.')).toBeInTheDocument();
		expect(enforceInput).toHaveValue('Secure.Example .');
		expect(removeButtonsFor('secure.example')).toHaveLength(1);
		expect(removeButtonsFor('secure.example ')).toHaveLength(0);

		await fireEvent.input(skipInput, { target: { value: 'secure.example. ' } });
		await fireEvent.click(addButtons[1]);
		expect(
			await screen.findByText(/Domain is already listed in Enforce Domains\. Remove it there before adding it to Skip Domains\./),
		).toBeInTheDocument();
		expect(skipInput).toHaveValue('secure.example. ');
		expect(removeButtonsFor('secure.example')).toHaveLength(1);
		expect(api.adminPutTLSPolicy).not.toHaveBeenCalled();

		await fireEvent.input(enforceInput, { target: { value: 'Partner.Example .' } });
		await fireEvent.click(addButtons[0]);
		expect(enforceInput).toHaveValue('');
		expect(removeButtonsFor('partner.example')).toHaveLength(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
		await waitFor(() => expect(api.adminPutTLSPolicy).toHaveBeenCalledWith({
			enforce_domains: ['secure.example', 'partner.example'],
			skip_domains: ['legacy.example'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		}));
	});

	it('locates and focuses the conflicting record from the alert link', async () => {
		api.adminGetTLSPolicy.mockResolvedValueOnce({
			enforce_domains: ['harbor-policy.example.test'],
			skip_domains: ['meadow-policy.example.test'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
		render(DNSPage);
		await screen.findByText('harbor-policy.example.test');
		const skipInput = screen.getByLabelText('Skip Domains') as HTMLInputElement;
		await fireEvent.input(skipInput, { target: { value: 'Harbor-Policy.Example.Test.' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Add' })[1]);
		const link = await screen.findByRole('link', { name: 'Locate record' });
		const href = link.getAttribute('href')!;
		expect(href).toMatch(/^#tls-enforce-\d+$/);
		const target = document.getElementById(href.slice(1))!;
		expect(target).toHaveTextContent('harbor-policy.example.test');
		expect(target).toHaveClass('sj-tls-tag--conflict');
		await fireEvent.click(link);
		await waitFor(() => expect(target).toHaveFocus());
	});

	it('reports a malformed policy domain instead of adding it', async () => {
		render(DNSPage);
		await screen.findByText('secure.example');
		const enforceInput = screen.getByLabelText('Enforce Domains') as HTMLInputElement;
		await fireEvent.input(enforceInput, { target: { value: 'not a domain' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Add' })[0]);
		expect(await screen.findByText('Enter a valid domain name, for example example.com.')).toBeInTheDocument();
		expect(enforceInput).toHaveValue('not a domain');
		expect(screen.queryByRole('button', { name: 'Remove tag not a domain' })).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
		await waitFor(() => expect(api.adminPutTLSPolicy).toHaveBeenCalledOnce());
		expect(api.adminPutTLSPolicy).toHaveBeenCalledWith({
			enforce_domains: ['secure.example'],
			skip_domains: ['legacy.example'],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
	});

	it('retains duplicate policy entries from the server and removes only the chosen entry', async () => {
		api.adminGetTLSPolicy.mockResolvedValueOnce({
			enforce_domains: ['dup.example', 'dup.example'],
			skip_domains: [],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		});
		render(DNSPage);
		await waitFor(() => expect(screen.getAllByRole('button', { name: 'Remove tag dup.example' })).toHaveLength(2));
		await fireEvent.click(screen.getAllByRole('button', { name: 'Remove tag dup.example' })[0]);
		expect(screen.getAllByRole('button', { name: 'Remove tag dup.example' })).toHaveLength(1);
		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
		await waitFor(() => expect(api.adminPutTLSPolicy).toHaveBeenCalledWith({
			enforce_domains: ['dup.example'],
			skip_domains: [],
			global_mode: 'opportunistic',
			pqc_enabled: true,
		}));
	});

	it('lets read-only console users inspect the policy without editing, removing, or saving it', async () => {
		setPermissions(['mail.console']);
		render(DNSPage);
		await screen.findByText('secure.example');
		expect(screen.getByText(/Read-only access: changing the outbound TLS policy requires the security\.write permission\./)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Save Policy' })).toBeDisabled();
		expect(screen.getAllByRole('button', { name: 'Add' })).toHaveLength(2);
		for (const add of screen.getAllByRole('button', { name: 'Add' })) expect(add).toBeDisabled();
		expect(screen.getByLabelText('Enforce Domains')).toBeDisabled();
		expect(screen.getByLabelText('Skip Domains')).toBeDisabled();
		expect(screen.getByRole('radio', { name: 'Enforce' })).toBeDisabled();
		expect(screen.getByRole('checkbox', { name: 'Post-quantum hybrid TLS (X25519MLKEM768)' })).toBeDisabled();
		expect(screen.queryAllByRole('button', { name: /^Remove tag / })).toHaveLength(0);
		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
		expect(api.adminPutTLSPolicy).not.toHaveBeenCalled();
	});

	it('maps a denied policy save to a write-permission message and keeps the edit available for retry', async () => {
		api.adminPutTLSPolicy
			.mockRejectedValueOnce(typedError('Admin access required', 403))
			.mockResolvedValueOnce(undefined);
		render(DNSPage);
		await screen.findByText('secure.example');
		const enforceInput = screen.getByLabelText('Enforce Domains') as HTMLInputElement;
		await fireEvent.input(enforceInput, { target: { value: 'partner.example' } });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Add' })[0]);
		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
		expect(await screen.findByRole('alert')).toHaveTextContent(/security\.write|permission/i);
		expect(screen.getByText('partner.example')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
		await waitFor(() => expect(api.adminPutTLSPolicy).toHaveBeenCalledTimes(2));
		expect(screen.getByText('Saved')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});
});

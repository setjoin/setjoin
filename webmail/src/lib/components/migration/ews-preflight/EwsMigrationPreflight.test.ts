import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import EwsMigrationPreflight from './EwsMigrationPreflight.svelte';
import { snapshot } from './preflight.fixture';

const network = vi.fn();
const { estate, persistedFence } = snapshot;

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('EWS migration preflight', () => {
	it('shows retained counts and incomplete checks without disclosing identity or version data', () => {
		const { container } = render(EwsMigrationPreflight, {
			props: { snapshot: {
				...snapshot, estate: { ...estate, acceptedDomains: { status: 'partial', count: 2 } }
			} }
		});
		expect(screen.getByRole('heading', { name: 'EWS migration preflight' })).toBeInTheDocument();
		expect(screen.getByText('Mailboxes').parentElement).toHaveTextContent('1,240');
		expect(screen.getByText('Accepted domains').parentElement).toHaveTextContent(/2\s*Partial/);
		expect(screen.getByText('Address book policies').parentElement).toHaveTextContent(/0\s*Confirmed empty/);
		expect(screen.getByRole('status')).toHaveTextContent('Review blocked');
		expect(screen.queryByRole('button')).toBeNull();
		for (const value of [
			snapshot.delegates[0].trusteeHash, persistedFence.propertiesSha256, persistedFence.checkpointSha256
		]) {
			expect(container.innerHTML).not.toContain(value);
		}
	});

	it('updates one polite live region as persisted evidence arrives and becomes stale', async () => {
		const { rerender } = render(EwsMigrationPreflight, {
			props: { snapshot: { ...snapshot, persistedFence: null } }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('No saved checkpoint');
		expect(status).not.toHaveTextContent('Ready for review');

		await rerender({ snapshot });
		expect(status).toHaveTextContent('Ready for review');
		expect(status).toHaveTextContent('Source writes are frozen.');
		expect(status).toHaveTextContent(/Fence epoch\s*12/);
		expect(status).toHaveTextContent(/Authority epoch\s*4/);

		await rerender({ snapshot: {
			...snapshot, persistedFence: { ...persistedFence, checkpointSha256: 'e'.repeat(64) }
		} });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Review blocked');
		expect(status).toHaveTextContent('The saved version differs');
		expect(status).not.toHaveTextContent('Fence epoch');
		expect(status).not.toHaveTextContent('Source writes are frozen.');
	});

	it('replaces a permission mismatch with the shared mailbox guard on a scope change', async () => {
		const [reader, sender] = snapshot.delegates;
		const { rerender } = render(EwsMigrationPreflight, {
			props: { snapshot: {
				...snapshot, delegates: [{ ...reader, proposed: ['read', 'send_as'] }, sender]
			} }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('permissions differ from the source');
		await rerender({ snapshot: {
			...snapshot, estate: { ...estate, mailbox: { ...estate.mailbox, recipientTypeDetails: 'SharedMailbox' } }
		} });
		expect(status).toHaveTextContent('Shared mailboxes');
		expect(status).not.toHaveTextContent('permissions differ from the source');
		expect(status).not.toHaveTextContent('Ready for review');
	});

	it('switches the live result, labels and numbers between English, Chinese and German in place', async () => {
		render(EwsMigrationPreflight, { props: { snapshot: { ...snapshot, persistedFence: null } } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Persisted write fence');

		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { name: 'EWS 迁移预检' })).toBeInTheDocument();
		expect(status).toHaveTextContent('请您先恢复记录');
		expect(screen.getByText('邮箱').parentElement).toHaveTextContent('1,240');

		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { name: 'Vorprüfung der EWS-Migration' })).toBeInTheDocument();
		expect(status).toHaveTextContent('Bitte stellen Sie ihn');
		expect(screen.getByText('Postfächer').parentElement).toHaveTextContent('1.240');

		setLocale('en');
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No saved checkpoint');
		expect(status).not.toHaveTextContent('Prüfpunkt');
	});
});

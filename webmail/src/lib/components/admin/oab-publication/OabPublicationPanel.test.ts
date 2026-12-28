import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import OabPublicationPanel from './OabPublicationPanel.svelte';
import type { PublicationSnapshot } from './publication';

const scope = { tenantId: '3124', abpId: '758', bookId: 'directory' };
const snapshot = {
	nspi: { ...scope, status: 'active' },
	publication: { ...scope, generation: 43, diffGenerations: [42, 43] },
	cached: { ...scope, generation: 41 }
} satisfies PublicationSnapshot;
const fallback = { ...snapshot, cached: { ...scope, generation: 39 } };
const fetchSpy = vi.fn();

beforeEach(() => {
	fetchSpy.mockClear();
	vi.stubGlobal('fetch', fetchSpy);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

describe('OabPublicationPanel', () => {
	it('updates one live region as the cache moves through full, incremental and current states', async () => {
		const view = render(OabPublicationPanel, { props: { snapshot: { ...snapshot, cached: null } } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('NSPI active');
		expect(status).toHaveTextContent('Full update');
		expect(status).toHaveTextContent('No cache');
		expect(status).toHaveTextContent(scope.tenantId);
		expect(status).toHaveTextContent(scope.abpId);
		expect(status).not.toHaveTextContent('Full update required');

		await view.rerender({ snapshot });
		expect(status).toContainElement(screen.getByText('Incremental update'));
		expect(status).toHaveTextContent('43');
		expect(status).toHaveTextContent('41');
		expect(status).not.toHaveTextContent('No cache');

		await view.rerender({ snapshot: { ...snapshot, cached: { ...scope, generation: 43 } } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Cache up to date');
		expect(screen.queryByText('Incremental update')).toBeNull();
	});

	it('distinguishes an active directory without a publication from a full-only publication', async () => {
		const view = render(OabPublicationPanel, { props: { snapshot: { ...snapshot, publication: null } } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('NSPI active');
		expect(status).toHaveTextContent('No OAB publication available.');
		expect(status).not.toHaveTextContent(/3124|758|41/);
		await view.rerender({ snapshot: {
			...snapshot, publication: { ...snapshot.publication, diffGenerations: [] }
		} });
		expect(status).toHaveTextContent('Full publication only');
		expect(status).toHaveTextContent('Full update required');
		await view.rerender({ snapshot: {
			...snapshot, nspi: { status: 'disabled', purge: 'pending' }
		} });
		expect(status).toHaveTextContent('NSPI disabled');
		expect(status).not.toHaveTextContent(/NSPI active|Full update|3124|758/);
	});

	it('announces generation fallback and switches languages without replacing the panel', async () => {
		const view = render(OabPublicationPanel, { props: { snapshot } });
		const status = screen.getByRole('status');
		await view.rerender({ snapshot: fallback });
		expect(status).toHaveTextContent('Full update required');
		expect(status).toHaveTextContent('Please use the full address book.');
		expect(status).toHaveTextContent('39');

		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '脱机地址簿 (OAB) 发布状态' })).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('需要全量更新');
		expect(status).toHaveTextContent('请您使用完整的脱机地址簿。');
		expect(status).not.toHaveTextContent('Full update required');

		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Veröffentlichung des Offlineadressbuchs (OAB)' }))
			.toHaveAttribute('lang', 'de');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Bitte verwenden Sie das vollständige Adressbuch.');
		expect(status).toHaveTextContent('39');
		await view.rerender({ snapshot });
		expect(status).toHaveTextContent('Inkrementelle Aktualisierung');
		expect(status).not.toHaveTextContent('Bitte verwenden Sie');
	});

	it('removes scoped data on revocation and reports only the supplied purge result', async () => {
		const view = render(OabPublicationPanel, { props: { snapshot: fallback } });
		const status = screen.getByRole('status');
		const revoked = (purge: 'pending' | 'failed' | 'complete'): PublicationSnapshot => ({
			...fallback, nspi: { status: 'revoked', purge }
		});
		await view.rerender({ snapshot: revoked('pending') });
		expect(status).toHaveTextContent('NSPI access revoked');
		expect(status).toHaveTextContent('OAB cache purge pending.');
		expect(status).not.toHaveTextContent(/3124|758|43|39|Full update|NSPI active/);
		await view.rerender({ snapshot: revoked('failed') });
		expect(status).toHaveTextContent('OAB cache purge failed.');
		await view.rerender({ snapshot: revoked('complete') });
		expect(status).toHaveTextContent('OAB cache purge complete.');
		expect(status).not.toHaveTextContent(/pending|failed/);
	});

	it('hides all details on a scope change, rollback or unavailable snapshot', async () => {
		const view = render(OabPublicationPanel, { props: { snapshot } });
		const status = screen.getByRole('status');
		await view.rerender({ snapshot: {
			...snapshot, publication: { ...snapshot.publication, abpId: '901' }
		} });
		expect(status).toHaveTextContent('Address book scopes differ.');
		expect(status).not.toHaveTextContent(/3124|758|901|43|41|Full update/);
		await view.rerender({ snapshot: { ...snapshot, cached: { ...scope, generation: 44 } } });
		expect(status).toHaveTextContent('The published generation is older than the cache.');
		expect(status).not.toHaveTextContent(/43|44|Full update/);
		await view.rerender({ snapshot: null });
		expect(status).toHaveTextContent('Publication status unavailable.');
	});
});

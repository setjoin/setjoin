import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import type { SystemVersion } from '$lib/admin/client';
import { adminFetch } from '$lib/admin/transport';
import { setLocale } from '$lib/i18n';
import { authGeneration } from '$lib/stores/auth';
import { copy } from './copy';
import Page from './+page.svelte';

vi.mock('$lib/admin/transport', () => ({ adminFetch: vi.fn() }));
const read = vi.mocked(adminFetch);
const snapshot = {
	version: '2027.9.1',
	stagedVersion: '2027.10.1',
	advisory: {
		status: 'stale',
		latestVersion: '2027.10.2',
		publishedAt: '2027-10-01T00:00:00Z',
		expiresAt: '2027-11-01T00:00:00Z'
	}
} satisfies SystemVersion;

afterEach(() => {
	cleanup();
	read.mockReset();
	setLocale('en');
	authGeneration.set(0);
});

describe('release lineage panel', () => {
	it('only reads status, including on refresh, and distinguishes a missing digest from a reported digest', async () => {
		const digest = 'ab'.repeat(32);
		read.mockResolvedValueOnce(Response.json(snapshot))
			.mockResolvedValueOnce(Response.json({ ...snapshot, stagedManifestSha256: digest }));
		render(Page);

		expect(await screen.findByText(copy.en.unreported)).toBeInTheDocument();
		expect(screen.getByText(snapshot.version)).toBeInTheDocument();
		expect(screen.getByText(snapshot.stagedVersion)).toBeInTheDocument();
		expect(screen.getByText(copy.en.status.stale)).toBeInTheDocument();
		expect(screen.getByText(copy.en.stale)).toBeInTheDocument();
		expect(screen.queryByText(copy.en.status.update_available)).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.getAllByRole('button')).toHaveLength(1);
		await fireEvent.click(screen.getByRole('button', { name: copy.en.refresh }));
		expect(await screen.findByText(digest)).toBeInTheDocument();
		expect(read.mock.calls).toStrictEqual([
			['/admin/system/version', { method: 'GET' }],
			['/admin/system/version', { method: 'GET' }]
		]);
	});

	it('keeps policy visible on failure, hides raw errors and retries only the same read', async () => {
		read.mockRejectedValueOnce(new Error('Unexpected response body'))
			.mockResolvedValueOnce(Response.json(snapshot));
		render(Page);
		expect(await screen.findByRole('alert')).toHaveTextContent(copy.en.unavailable);
		expect(screen.queryByText('Unexpected response body')).toBeNull();
		expect(screen.getByText(copy.en.afterGrace)).toBeInTheDocument();
		expect(screen.getByText(copy.en.continuity)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: copy.en.retry }));
		expect(await screen.findByText(snapshot.version)).toBeInTheDocument();
		expect(read).toHaveBeenCalledTimes(2);
		expect(read).toHaveBeenLastCalledWith('/admin/system/version', { method: 'GET' });
	});

	it('separates an unknown advisory from Enterprise expiry and preserves recovery rights', async () => {
		read.mockResolvedValueOnce(Response.json({
			version: snapshot.version,
			stagedVersion: null,
			advisory: { status: 'unknown', latestVersion: null, publishedAt: null, expiresAt: null }
		}));
		render(Page);
		expect(await screen.findByText(copy.en.status.unknown)).toBeInTheDocument();
		expect(screen.getByText(copy.en.none)).toBeInTheDocument();
		expect(screen.getByText(copy.en.notApplicable)).toBeInTheDocument();
		expect(screen.queryByText(copy.en.expires)).toBeNull();
		const policy = screen.getByRole('region', { name: copy.en.expiry });
		expect(policy).toHaveTextContent(/after the grace period.*support pauses/i);
		expect(policy).toHaveTextContent(/installed release keeps running/i);
		expect(policy).toHaveTextContent(/mail delivery, sign-in, data access, export and restore continue/i);
		expect(policy).toHaveTextContent(/expiry never deletes your data/i);
	});

	it('switches languages in place without reloading the advisory', async () => {
		read.mockResolvedValueOnce(Response.json(snapshot));
		render(Page);
		await screen.findByText(snapshot.version);
		for (const language of ['en', 'zh', 'de'] as const) {
			setLocale(language);
			await tick();
			const labels = copy[language];
			expect(screen.getByRole('article', { name: labels.title })).toHaveAttribute('lang', language);
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(labels.title);
			expect(screen.getByText(labels.status.stale)).toBeInTheDocument();
			expect(screen.getByText(labels.communityPolicy)).toBeInTheDocument();
			expect(screen.getByText(labels.enterprisePolicy)).toBeInTheDocument();
			expect(screen.getByText(labels.afterGrace)).toBeInTheDocument();
			expect(screen.getByText(labels.continuity)).toBeInTheDocument();
		}
		expect(copy.zh.communityPolicy).toContain('您');
		expect(copy.de.communityPolicy).toContain('Sie');
		expect(read).toHaveBeenCalledTimes(1);
	});

	it('discards the previous session’s pending read when authentication changes', async () => {
		let resolveFirst!: (response: Response) => void;
		const first = new Promise<Response>((resolve) => { resolveFirst = resolve; });
		read.mockReturnValueOnce(first).mockResolvedValueOnce(Response.json({ ...snapshot, version: '2027.8.0' }));
		render(Page);
		expect(await screen.findByRole('status', { name: copy.en.loading })).toBeInTheDocument();
		authGeneration.update((value) => value + 1);
		expect(await screen.findByText('2027.8.0')).toBeInTheDocument();
		resolveFirst(Response.json(snapshot));
		await first;
		await tick();
		expect(screen.queryByText(snapshot.version)).toBeNull();
		expect(screen.getByText('2027.8.0')).toBeInTheDocument();
	});
});

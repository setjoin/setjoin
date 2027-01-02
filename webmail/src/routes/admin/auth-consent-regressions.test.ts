import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { goto } from '$app/navigation';
import { page } from '$app/state';
import * as http from '$lib/http';
import type { SharingDelegate, SharingOverview } from '$lib/api/sharing';
import { authenticated, authInitializing, authResolution, user } from '$lib/stores/auth';
import { clearToasts } from '$lib/components/ui';
import ShareMailboxDialog from '$lib/components/ShareMailboxDialog.svelte';
import Layout from '../+layout.svelte';
import Authorize from '../agent/oauth/authorize/+page.svelte';

const origin = 'https://mail.example.com';
const owner = { userId: 1, email: 'owner@example.com', isAdmin: false, hasMailbox: true };
const originalUrl = page.url;

function signIn() {
	user.set(owner);
	authenticated.set(true);
	authResolution.set({ state: 'authenticated', attempt: 1, user: owner });
}

beforeEach(() => {
	vi.mocked(goto).mockClear();
	authInitializing.set(false);
});

afterEach(() => {
	cleanup();
	clearToasts();
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	Object.assign(page, { url: originalUrl });
	user.set(null);
	authenticated.set(false);
	authInitializing.set(true);
	authResolution.set({ state: 'probing', attempt: 0 });
});

describe('Admin entry, OAuth consent and mailbox delegation', () => {
	it.each(['https://outside.example.org/', '//outside.example.org/', '/\\outside.example.org/'])(
		'drops the return target %s when entering admin signed out',
		(target) => {
			const url = new URL('/admin/users', origin);
			url.searchParams.set('returnTo', target);
			Object.assign(page, { url });
			authResolution.set({ state: 'anonymous', attempt: 1, status: 401 });
			render(Layout);
			expect(vi.mocked(goto).mock.calls).toEqual([['/']]);
		}
	);

	it('denies consent without submitting a grant even with delegated mailboxes selected', async () => {
		signIn();
		const preview = {
			clientId: 'mail-reader',
			clientName: 'Mail Reader',
			redirectUri: 'https://client.example.org/callback',
			resource: origin + '/mcp',
			scopes: ['mail:read'],
			state: 'consent-1',
			codeChallengeMethod: 'S256'
		};
		const url = new URL('/agent/oauth/authorize', origin);
		url.search = new URLSearchParams({
			client_id: preview.clientId,
			redirect_uri: preview.redirectUri,
			resource: preview.resource,
			response_type: 'code',
			scope: preview.scopes.join(' '),
			state: preview.state,
			code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
			code_challenge_method: preview.codeChallengeMethod
		}).toString();
		Object.assign(page, { url });
		const assign = vi.fn();
		vi.stubGlobal('location', { ...window.location, assign });
		const request = vi.spyOn(http, 'httpRequest').mockImplementation(async (path) => {
			if (path === '/auth/webauthn/credentials') return Response.json({ credentials: [] });
			if (path.startsWith('/api/v1/agent/oauth/authorize?')) return Response.json(preview);
			throw new Error('Unexpected request ' + path);
		});

		render(Authorize);
		const delegated = await screen.findByRole('checkbox');
		await fireEvent.click(delegated);
		expect(delegated).toBeChecked();
		await fireEvent.click(screen.getByTestId('agent-oauth-deny-btn'));
		expect(assign.mock.calls).toEqual([[preview.redirectUri + '?error=access_denied&state=consent-1']]);
		expect(request.mock.calls.map(([, options]) => options?.method)).toEqual(['GET', 'GET']);
	});

	it('refreshes access after grant and revoke and shows no delegate on reload', async () => {
		signIn();
		const delegate: SharingDelegate = {
			userId: 42, email: 'reader@example.org', name: 'Reader',
			permission: 'read', grantedAt: '2026-07-01T00:00:00Z'
		};
		function overview(delegates: SharingDelegate[]) {
			return Response.json({
				delegates, calendarGrants: [], myDefaults: [], inheritedDefaults: [], defaultsEnabled: false
			} satisfies SharingOverview);
		}
		// Supply wire responses only. The dialog and sharing client own writes and refreshes.
		const request = vi.spyOn(http, 'httpRequest')
			.mockResolvedValueOnce(overview([]))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(overview([delegate]))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(overview([]))
			.mockResolvedValueOnce(overview([]));
		const props = { open: true, onClose: vi.fn(), onChanged: vi.fn() };
		const dialog = render(ShareMailboxDialog, props);
		const empty = 'No one else has access';
		await screen.findByText(empty);
		await fireEvent.input(screen.getByLabelText('Person (email)'), { target: { value: delegate.email } });
		await fireEvent.click(screen.getByRole('button', { name: 'Grant access' }));
		expect((await screen.findByText(delegate.email)).closest('li')).toHaveTextContent('read');
		expect(JSON.parse(String(request.mock.calls[1][1]?.body))).toEqual({
			granteeEmail: delegate.email, permission: 'read'
		});
		await fireEvent.click(screen.getByRole('button', {
			name: `Remove access — ${delegate.email} — Read — mailbox ${owner.email}`
		}));
		const confirmation = await screen.findByRole('dialog', { name: 'Remove access' });
		expect(confirmation).toHaveTextContent(
			`This removes all delegate permissions for ${delegate.email} on your primary mailbox (${owner.email}).`
		);
		expect(within(confirmation).getByText('read')).toBeVisible();
		expect(request.mock.calls.map(([, options]) => options?.method)).toEqual(['GET', 'POST', 'GET']);
		expect(props.onChanged).toHaveBeenCalledOnce();
		await fireEvent.click(within(confirmation).getByRole('button', { name: 'Remove access' }));
		await screen.findByText(empty);
		expect(screen.queryByText(delegate.email)).toBeNull();
		expect(props.onChanged).toHaveBeenCalledTimes(2);

		dialog.unmount();
		render(ShareMailboxDialog, props);
		await screen.findByText(empty);
		expect(screen.queryByText(delegate.email)).toBeNull();
		expect(screen.queryByRole('button', { name: /Remove access/i })).toBeNull();
		expect(request.mock.calls.map(([path, options]) => [options?.method, path])).toEqual([
			['GET', '/api/me/sharing'],
			['POST', '/api/me/sharing/delegates'],
			['GET', '/api/me/sharing'],
			['DELETE', '/api/me/sharing/delegates/42'],
			['GET', '/api/me/sharing'],
			['GET', '/api/me/sharing']
		]);
	});
});

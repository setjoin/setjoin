import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { adminListAgentGrants, adminRevokeAgentGrant, type AdminAgentGrantItem } from '$lib/admin/client';
import { setLocale } from '$lib/i18n';
import { authGeneration, authenticated } from '$lib/stores/auth';
import { sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import { copy } from './copy';

vi.mock('$lib/admin/client', () => ({
	adminListAgentGrants: vi.fn(),
	adminRevokeAgentGrant: vi.fn()
}));

const list = vi.mocked(adminListAgentGrants);
const revoke = vi.mocked(adminRevokeAgentGrant);
const row: AdminAgentGrantItem = {
	id: '00000000-0000-4000-8000-000000000002',
	userId: 2,
	userEmail: 'owner@example.invalid',
	userDisplayName: 'Owner',
	name: 'Mail assistant',
	clientId: 'mail-assistant',
	tokenKind: 'oauth',
	tokenPrefix: null,
	scopes: ['mail:read', 'mail:write_local', 'mail:act'],
	allowDelegatedMailboxes: false,
	pendingActionCount: 1,
	createdAt: '2026-01-01T00:00:00Z',
	lastUsedAt: '2026-01-02T00:00:00Z',
	expiresAt: '2099-01-01T00:00:00Z',
	revokedAt: null,
	revokedReason: null
};
const receipt = { grantId: row.id, userId: row.userId, revoked: true, cancelledPendingActions: 1 };
const actor = { email: 'admin@example.invalid', accountType: 'member', userId: 1, isAdmin: true } as const;

function openPage(permissions = ['roles.manage']) {
	return renderAsUser(Page, {}, actor, {
		username: actor.email,
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: ['access'], permissions } } }
	});
}

async function openDialog() {
	const trigger = await screen.findByRole('button', { name: /Revoke .*Mail assistant/ });
	await fireEvent.click(trigger);
	return within(screen.getByRole('dialog', { name: copy.en.question }));
}

beforeEach(() => {
	resetStores();
	setLocale('en');
	sessionResolved.set(true);
	list.mockReset().mockResolvedValue({ grants: [row], total: 1, hasMore: false });
	revoke.mockReset();
});

afterEach(() => {
	cleanup();
	resetStores();
	authGeneration.set(0);
	sessionResolved.set(false);
});

describe('connected agent administration', () => {
	it('does not request grants with write-only permissions', async () => {
		await openPage(['access.policy_write']);
		expect(screen.getByRole('alert')).toHaveTextContent(copy.en.denied);
		expect(list).not.toHaveBeenCalled();
	});

	it('separates every category and hides revocation for viewers', async () => {
		await openPage(['users.read']);
		const entry = within(await screen.findByRole('listitem'));
		for (const [label, value] of [
			[copy.en.read, 'mail:read'], [copy.en.mutate, 'mail:write_local'],
			[copy.en.act, 'mail:act'], [copy.en.egress, copy.en.noEgress]
		]) {
			expect(entry.getByText(label).nextElementSibling).toHaveTextContent(value);
		}
		expect(entry.queryByRole('button')).toBeNull();
		expect(revoke).not.toHaveBeenCalled();
	});

	it('requires confirmation of one identified grant and refreshes after a matching receipt', async () => {
		await openPage();
		const dialog = await openDialog();
		for (const value of [row.id, row.userEmail, row.clientId, copy.en.consequence]) {
			expect(dialog.getByText(value)).toBeVisible();
		}
		await fireEvent.click(dialog.getByRole('button', { name: copy.en.cancel }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(revoke).not.toHaveBeenCalled();

		const review = await openDialog();
		list.mockResolvedValueOnce({ grants: [], total: 0, hasMore: false });
		revoke.mockResolvedValueOnce(receipt);
		await fireEvent.click(review.getByRole('button', { name: copy.en.confirmRevoke }));
		expect(await screen.findByText(copy.en.empty)).toBeVisible();
		expect(screen.getByText(copy.en.success, { exact: false })).toHaveTextContent(row.id);
		expect(revoke).toHaveBeenCalledTimes(1);
		expect(revoke).toHaveBeenCalledWith(row.id, undefined);
		expect(list).toHaveBeenCalledTimes(2);
	});

	it('locks uncertain outcomes until an explicit read and never retries the write', async () => {
		await openPage();
		const dialog = await openDialog();
		revoke.mockResolvedValueOnce({ ...receipt, userId: 3 });
		await fireEvent.click(dialog.getByRole('button', { name: copy.en.confirmRevoke }));
		expect(await screen.findByRole('alert')).toHaveTextContent(copy.en.uncertain);
		expect(screen.queryByRole('listitem')).toBeNull();
		expect(list).toHaveBeenCalledTimes(1);
		await fireEvent.click(screen.getByRole('button', { name: copy.en.refresh }));
		expect(await screen.findByRole('listitem')).toBeVisible();
		expect(revoke).toHaveBeenCalledTimes(1);
	});

	it('drops a confirmation when the session ends', async () => {
		await openPage();
		await openDialog();
		authenticated.set(false);
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText(row.userEmail)).toBeNull();
		expect(revoke).not.toHaveBeenCalled();
	});
});

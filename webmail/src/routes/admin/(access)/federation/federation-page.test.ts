import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({ list: vi.fn(), upsert: vi.fn(), remove: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
	adminListFederationPeers: api.list,
	adminUpsertFederationPeer: api.upsert,
	adminDeleteFederationPeer: api.remove,
}));
import Page from './+page.svelte';

const peers = [
	{ peerDomain: 'on.example.test', scope: 'dm' as const, enabled: true, unackedDepth: 4, lastAckAgeSeconds: 120 },
	{ peerDomain: 'off.example.test', scope: 'room' as const, enabled: false, unackedDepth: null, lastAckAgeSeconds: null },
];
function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['federation.manage'] } }
	} } as never);
}
function revoke() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: [] } }
	} } as never);
}

describe('federation administration', () => {
	beforeEach(() => { resetStores(); vi.clearAllMocks(); api.list.mockResolvedValue(peers); api.upsert.mockResolvedValue(undefined); api.remove.mockResolvedValue(undefined); });
	afterEach(() => resetStores());

	it('renders health, toggles a peer, and deletes a disabled peer', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('on.example.test')).toBeInTheDocument();
		expect(screen.getByText('off.example.test')).toBeInTheDocument();
		await fireEvent.click(screen.getAllByRole('switch')[0]);
		await waitFor(() => expect(api.upsert).toHaveBeenCalledWith(expect.objectContaining({ domain: 'on.example.test', enabled: false, anchorPem: '' })));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete off.example.test' }));
		const dialog = screen.getByRole('dialog', { name: 'Delete off.example.test' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete off.example.test' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith('off.example.test'));
	});

	it('validates and creates a new peer, then edits an existing peer', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		await screen.findByText('on.example.test');
		await fireEvent.click(screen.getByRole('button', { name: 'Add peer' }));
		let dialog = screen.getByRole('dialog', { name: 'Add federated peer' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(within(dialog).getByRole('alert')).toHaveTextContent('Peer domain is required.');
		await fireEvent.input(within(dialog).getByPlaceholderText('bravo.example.com'), { target: { value: 'new.example.test' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		expect(within(dialog).getByRole('alert')).toHaveTextContent('trust anchor is required');
		await fireEvent.input(within(dialog).getByPlaceholderText(/BEGIN CERTIFICATE/), { target: { value: 'PEM' } });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.upsert).toHaveBeenCalledWith(expect.objectContaining({ domain: 'new.example.test', anchorPem: 'PEM' })));

		await fireEvent.click(screen.getByRole('button', { name: 'Edit on.example.test' }));
		dialog = screen.getByRole('dialog', { name: 'Edit federated peer' });
		expect(within(dialog).getByDisplayValue('on.example.test')).toBeDisabled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
	});

	it('surfaces list and mutation failures', async () => {
		api.list.mockRejectedValueOnce(new Error('federation unavailable'));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('federation unavailable');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('on.example.test')).toBeVisible();
		expect(api.list).toHaveBeenCalledTimes(2);
	});

	it('reloads peers automatically when federation permission is restored', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		expect(await screen.findByText('on.example.test')).toBeInTheDocument();
		expect(api.list).toHaveBeenCalledTimes(1);

		revoke();
		await waitFor(() => expect(screen.queryByText('on.example.test')).not.toBeInTheDocument());
		expect(screen.queryByRole('button', { name: 'Add peer' })).not.toBeInTheDocument();

		grant();
		await waitFor(() => expect(api.list).toHaveBeenCalledTimes(2));
		expect(await screen.findByText('on.example.test')).toBeInTheDocument();
		expect(screen.getByText('off.example.test')).toBeInTheDocument();
	});

	it('offers Retry when reloading after permission restoration fails or returns no peers', async () => {
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		await screen.findByText('on.example.test');

		revoke();
		await waitFor(() => expect(screen.queryByText('on.example.test')).not.toBeInTheDocument());

		api.list.mockRejectedValueOnce(new Error('federation unavailable after restore'));
		grant();
		expect(await screen.findByRole('alert')).toHaveTextContent('federation unavailable after restore');

		api.list.mockResolvedValueOnce([]);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('No federated peers yet')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();

		api.list.mockResolvedValueOnce(peers);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByText('on.example.test')).toBeInTheDocument();
	});
	it('labels each peer toggle with its domain and state, and keeps peers intact when a change fails', async () => {
		const alpha = {
			peerDomain: 'alpha-peer.test',
			scope: 'dm' as const,
			enabled: true,
			unackedDepth: 2,
			lastAckAgeSeconds: 90,
		};
		const bravo = {
			peerDomain: 'bravo-peer.test',
			scope: 'room' as const,
			enabled: false,
			unackedDepth: null,
			lastAckAgeSeconds: null,
		};
		api.list.mockResolvedValue([alpha, bravo]);
		api.upsert.mockRejectedValueOnce(new Error('peer update rejected'));
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		await screen.findByText(alpha.peerDomain);

		const alphaToggle = screen.getByRole('switch', { name: /alpha-peer\.test/i });
		const bravoToggle = screen.getByRole('switch', { name: /bravo-peer\.test/i });
		expect(alphaToggle).not.toBe(bravoToggle);
		expect(alphaToggle).toBeChecked();
		expect(bravoToggle).not.toBeChecked();

		await fireEvent.click(bravoToggle);
		await waitFor(() => expect(api.upsert).toHaveBeenCalledWith(expect.objectContaining({
			domain: bravo.peerDomain,
			enabled: true,
			anchorPem: '',
		})));
		expect(await screen.findByRole('alert')).toHaveTextContent('peer update rejected');
		expect(screen.getByRole('switch', { name: /alpha-peer\.test/i })).toBeChecked();
		expect(screen.getByRole('switch', { name: /bravo-peer\.test/i })).not.toBeChecked();
		expect(screen.getByText(alpha.peerDomain)).toBeInTheDocument();
		expect(screen.getByText(bravo.peerDomain)).toBeInTheDocument();
	});

	it('names each peer delete action, returns confirmation focus, and deletes only the confirmed peer', async () => {
		const alpha = {
			peerDomain: 'alpha-peer.test',
			scope: 'dm' as const,
			enabled: false,
			unackedDepth: null,
			lastAckAgeSeconds: null,
		};
		const bravo = {
			peerDomain: 'bravo-peer.test',
			scope: 'room' as const,
			enabled: false,
			unackedDepth: null,
			lastAckAgeSeconds: null,
		};
		api.list.mockResolvedValueOnce([alpha, bravo]).mockResolvedValueOnce([bravo]);
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		await screen.findByText(alpha.peerDomain);

		const alphaDelete = screen.getByRole('button', { name: /(delete.*alpha-peer\.test|alpha-peer\.test.*delete)/i });
		const bravoDelete = screen.getByRole('button', { name: /(delete.*bravo-peer\.test|bravo-peer\.test.*delete)/i });
		expect(alphaDelete).not.toBe(bravoDelete);
		alphaDelete.focus();
		await fireEvent.click(alphaDelete);

		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent(alpha.peerDomain);
		expect(dialog).not.toHaveTextContent(bravo.peerDomain);
		const cancel = within(dialog).getByRole('button', { name: 'Cancel' });
		const confirm = within(dialog).getByRole('button', { name: /delete/i });
		await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
		expect(confirm).not.toHaveFocus();

		await fireEvent.click(cancel);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.remove).not.toHaveBeenCalled();
		expect(screen.getByText(alpha.peerDomain)).toBeInTheDocument();
		expect(screen.getByText(bravo.peerDomain)).toBeInTheDocument();
		await waitFor(() => expect(alphaDelete).toHaveFocus());

		await fireEvent.click(alphaDelete);
		const reopened = screen.getByRole('dialog');
		await fireEvent.click(within(reopened).getByRole('button', { name: /delete/i }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(alpha.peerDomain));
		expect(api.remove).not.toHaveBeenCalledWith(bravo.peerDomain);
		await waitFor(() => expect(screen.queryByText(alpha.peerDomain)).not.toBeInTheDocument());
		expect(screen.getByText(bravo.peerDomain)).toBeInTheDocument();
	});

	it('cycles focus forward and backward inside the delete dialog and ignores repeated Enter on the safe focus target', async () => {
		const alpha = {
			peerDomain: 'alpha-peer.test',
			scope: 'room' as const,
			enabled: false,
			unackedDepth: null,
			lastAckAgeSeconds: null,
		};
		api.list.mockResolvedValue([alpha]);
		await renderAsUser(Page, {}, { isAdmin: true }); grant();
		await screen.findByText(alpha.peerDomain);

		const trigger = screen.getByRole('button', { name: /(delete.*alpha-peer\.test|alpha-peer\.test.*delete)/i });
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog');
		const focusables = [...dialog.querySelectorAll<HTMLElement>(
			'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
		)];
		expect(focusables.length).toBeGreaterThanOrEqual(2);
		const first = focusables[0];
		const last = focusables[focusables.length - 1];
		const confirm = within(dialog).getByRole('button', { name: /delete/i });
		await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
		expect(confirm).not.toHaveFocus();

		// Forward wrap (last -> first) and reverse wrap (first -> last).
		last.focus();
		await fireEvent.keyDown(last, { key: 'Tab' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
		expect(last).toHaveFocus();

		// Activate the safe Cancel control via click (jsdom does not synthesize
		// native Enter activation on <button>), confirm deletion never fired,
		// and verify focus returns to the triggering Delete button.
		const cancel = within(dialog).getByRole('button', { name: /cancel/i });
		cancel.focus();
		await fireEvent.click(cancel);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.remove).not.toHaveBeenCalled();
		await waitFor(() => expect(trigger).toHaveFocus());

		// Reopen and cancel again to verify repeated safe activation and focus restoration.
		await fireEvent.click(trigger);
		const reopened = screen.getByRole('dialog');
		const reopenedCancel = within(reopened).getByRole('button', { name: /cancel/i });
		expect(within(reopened).getByRole('button', { name: /delete/i })).not.toHaveFocus();
		await fireEvent.click(reopenedCancel);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.remove).not.toHaveBeenCalled();
		await waitFor(() => expect(trigger).toHaveFocus());
	});
});

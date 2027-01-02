import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';

const api = vi.hoisted(() => ({
	list: vi.fn(), remove: vi.fn(), catalog: vi.fn(), domains: vi.fn(), audit: vi.fn(),
}));
vi.mock('$lib/admin/roles', () => ({
	adminListRoles: api.list,
	adminDeleteRole: api.remove,
	adminPermissionCatalog: api.catalog,
}));
vi.mock('$lib/admin/client', () => ({ adminDomainList: api.domains, getAuditPolicy: api.audit }));
const links = vi.hoisted(() => ({ search: '', preview: vi.fn(), review: vi.fn() }));
vi.mock('$app/stores', () => ({
	page: {
		subscribe(run: (value: unknown) => void) {
			run({ url: new URL(`https://setjoin.test/admin/roles${links.search}`) });
			return () => {};
		},
	},
}));
vi.mock('$lib/components/admin/AccessPreview.svelte', () => ({
	default: (_anchor: unknown, props: { userId: number | null }) => links.preview(props.userId),
}));
vi.mock('$lib/components/admin/AccessReviewsPanel.svelte', () => ({
	default: (_anchor: unknown, props: { campaignId: number | null }) => links.review(props.campaignId),
}));

import Page from './+page.svelte';

const roles = [
	{ id: 1, name: 'Global admin', description: 'Built in', permissions: ['users.read'], isBuiltin: true, memberCount: 3, sodClass: 'privileged', createdAt: '2026-01-01', updatedAt: '2026-07-01' },
	{ id: 2, name: 'Mail operator', description: 'Custom role', permissions: ['mail.read', 'mail.write', 'audit.read', 'queue.read', 'rules.write', 'extra.read'], isBuiltin: false, memberCount: 2, sodClass: null, createdAt: '2026-01-01', updatedAt: '2026-07-02' },
];

function grant() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions: ['roles.manage'] } }
	} } as never);
}

async function renderPage() {
	await renderAsUser(Page, {}, { isAdmin: true });
	grant();
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
}

describe('admin roles page workflows', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		links.search = '';
		api.list.mockResolvedValue(roles);
		api.remove.mockResolvedValue(undefined);
		api.catalog.mockResolvedValue([
			{ key: 'users.read', category: 'Users' }, { key: 'mail.read', category: 'Mail' },
			{ key: 'mail.write', category: 'Delivery' }, { key: 'audit.read', category: 'Audit' },
			{ key: 'queue.read', category: 'Queue' }, { key: 'rules.write', category: 'Rules' },
			{ key: 'extra.read', category: 'Other' },
		]);
		api.domains.mockResolvedValue([{ id: 9, name: 'example.test' }]);
		api.audit.mockResolvedValue({ reasonRequiredAreas: [] });
	});
	afterEach(() => resetStores());

	it.each([
		['?tab=effective&user=9007199254740991', 'preview', Number.MAX_SAFE_INTEGER],
		['?tab=effective&user=9007199254740993', 'preview', null],
		['?tab=reviews&campaign=42', 'review', 42],
		['?tab=reviews&campaign=4.2', 'review', null],
	] as const)('passes only exact IDs from %s', async (search, panel, expected) => {
		links.search = search;
		await renderPage();
		expect(links[panel]).toHaveBeenCalledWith(expected);
	});

	it('keeps a pending deletion single and shows a rejection inside the same dialog', async () => {
		let reject!: (reason: Error) => void;
		api.remove.mockImplementationOnce(() => new Promise((_, fail) => { reject = fail; }));
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		const dialog = screen.getByRole('dialog', { name: 'Delete role' });
		const confirm = within(dialog).getByRole('button', { name: 'Delete' });
		confirm.click();
		confirm.click();
		await waitFor(() => expect(confirm).toBeDisabled());
		expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
		expect(api.remove).toHaveBeenCalledTimes(1);
		reject(new Error('Role is assigned'));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('Role is assigned');
		expect(confirm).toBeEnabled();
		expect(api.list).toHaveBeenCalledTimes(1);
	});

	it('retires the deletion confirmation when management access is lost', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		const dialog = screen.getByRole('dialog');
		jmapSession.set(null);
		within(dialog).getByRole('button', { name: 'Delete' }).click();
		await waitFor(() => expect(dialog).not.toBeInTheDocument());
		expect(api.remove).not.toHaveBeenCalled();
	});

	it('shows the unmatched keyword and clears the search without another request', async () => {
		await renderPage();
		await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'missing-role' } });
		expect(screen.getByRole('status')).toHaveTextContent('missing-role');
		expect(screen.queryByText('No roles')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear search' }));
		expect(screen.getByText('Mail operator')).toBeInTheDocument();
		expect(api.list).toHaveBeenCalledTimes(1);
	});

	it('loads, categorizes, filters, and compares roles', async () => {
		await renderPage();
		expect(screen.getByText('Global admin')).toBeInTheDocument();
		expect(screen.getByText('+1')).toBeInTheDocument();
		expect(screen.getByText('(6)')).toBeInTheDocument();

		await fireEvent.input(screen.getByPlaceholderText('Search roles or permissions'), { target: { value: 'mail.write' } });
		expect(screen.queryByText('Global admin')).not.toBeInTheDocument();
		expect(screen.getByText('Mail operator')).toBeInTheDocument();
		await fireEvent.input(screen.getByPlaceholderText('Search roles or permissions'), { target: { value: '' } });

		await fireEvent.click(screen.getByRole('button', { name: 'Pin Global admin to comparison slot A' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Pin Mail operator to comparison slot B' }));
		expect(screen.getByText(/Compare: Global admin/)).toBeInTheDocument();
		expect(screen.getByText(/mail\.read/)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Pin Global admin to comparison slot A' }));
		expect(screen.queryByText(/Compare: Global admin/)).not.toBeInTheDocument();
	});

	it('opens create/edit/clone surfaces and deletes a custom role', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('button', { name: 'New role' }));
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));

		await fireEvent.click(screen.getAllByRole('button', { name: 'Clone' })[1]);
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));

		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));

		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		const dialog = screen.getByRole('dialog', { name: 'Delete role' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(api.remove).toHaveBeenCalledWith(2, undefined));
	});

	it('surfaces a list failure while optional metadata failures degrade safely', async () => {
		api.list.mockRejectedValueOnce(new Error('roles unavailable'));
		api.catalog.mockRejectedValueOnce(new Error('catalog unavailable'));
		api.domains.mockRejectedValueOnce(new Error('domains unavailable'));
		api.audit.mockRejectedValueOnce(new Error('policy unavailable'));
		await renderPage();
		expect(screen.getByRole('alert')).toHaveTextContent('roles unavailable');
	});
});

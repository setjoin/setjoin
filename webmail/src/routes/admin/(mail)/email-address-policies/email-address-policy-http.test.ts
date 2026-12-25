import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import type { EmailAddressPolicy } from '$lib/admin/client';
import { jmapSession } from '$lib/stores/session';
import { resetStores } from '$lib/test-utils';
import Page from './+page.svelte';

afterEach(() => {
	vi.unstubAllGlobals();
	resetStores();
});

it('creates and edits an unfiltered policy and previews the same conditions through the admin client', async () => {
	resetStores();
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions: ['identity.write'] } }
	} } as never);
	const base = '/api/admin/email-address-policies';
	const fields = {
		priority: 100, enabled: true, overwriteDirectoryAddress: false,
		primaryTemplate: '{first_initial}{surname}@{domain}', duplicateResolution: 'numeric_suffix',
	};
	// The API omits empty filters in its list and mutation responses.
	const created: EmailAddressPolicy = {
		...fields, id: 12, name: 'All staff',
		createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z',
	};
	const edited = { ...created, name: 'All mailboxes' };
	let rows: EmailAddressPolicy[] = [];
	const requests: unknown[] = [];
	vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
		if (path === base + '-list') return Response.json(rows);
		if (path === '/api/admin/domains' || path === '/api/admin/departments/tree') return Response.json([]);
		requests.push([path, init?.method, JSON.parse(String(init?.body))]);
		if (path === base + '/match-count') return Response.json({ count: 7 });
		if (path === base) {
			rows = [created];
			return Response.json(created, { status: 201 });
		}
		if (path === base + '/12') {
			rows = [edited];
			return Response.json(edited);
		}
		throw new Error('Unexpected policy request');
	}));
	render(Page);
	await fireEvent.click((await screen.findAllByRole('button', { name: 'New Policy' }))[0]);
	const create = within(screen.getByRole('dialog', { name: 'New Policy' }));
	await fireEvent.input(create.getByLabelText('Name'), { target: { value: 'All staff' } });
	await fireEvent.click(create.getByRole('button', { name: 'Save' }));
	await screen.findByText('All staff');
	await fireEvent.click(screen.getByRole('button', { name: 'Edit All staff' }));
	const edit = within(screen.getByRole('dialog', { name: 'Edit Policy' }));
	expect(await edit.findByText('Matches 7 recipients')).toBeInTheDocument();
	await fireEvent.input(edit.getByLabelText('Name'), { target: { value: 'All mailboxes' } });
	await fireEvent.click(edit.getByRole('button', { name: 'Save' }));
	expect(await screen.findByText('All mailboxes')).toBeInTheDocument();
	const conditions = { condDepartment: [], condDomainIds: [], condMailboxType: [], condAdOu: [] };
	const policy = { ...fields, ...conditions, additionalTemplates: [] };
	expect(requests).toEqual([
		[base, 'POST', { ...policy, name: 'All staff' }],
		[base + '/match-count', 'POST', conditions],
		[base + '/12', 'PUT', { ...policy, name: 'All mailboxes' }],
	]);
});

import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores, stubFetchRoutes } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { user as actor } from '$lib/stores/auth';
import Page from './+page.svelte';

const user = {
	id: 5, email: 'alice@example.test', displayName: 'Alice', enabled: true,
	isLocalAdmin: false, manageable: true, isSelf: false, departmentId: 2
};

afterEach(() => {
	vi.unstubAllGlobals();
	resetStores();
});

async function editUser(
	departmentId: number | null = 2, responses: Array<Response | Promise<Response>> = [],
	permissions = ['users.create', 'users.suspend']
) {
	const writes: unknown[] = [];
	const save = (path: string, init: RequestInit) => {
		writes.push([init.method, path, JSON.parse(String(init.body))]);
		return responses.shift() ?? new Response(null, { status: 204 });
	};
	stubFetchRoutes([
		['/api/admin/users?', [{ ...user, departmentId }]],
		['/api/admin/mailboxes/retained', []],
		['/api/admin/departments/tree', [
			{ id: 1, name: 'Sales', path: 'Sales' },
			{ id: 2, name: 'Engineering', path: 'Engineering' }
		]],
		['/api/admin/users/5', save],
		['/api/admin/departments/assign-user', save]
	]);
	await renderAsUser(Page, {}, { isAdmin: true });
	jmapSession.set({
		accounts: {}, primaryAccounts: {}, capabilities: {
			'urn:setjoin:params:jmap:mail': {
				admin: { consoles: ['mail'], permissions }
			}
		}
	} as never);
	await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
	return { dialog: within(screen.getByRole('dialog')), writes };
}

it('renames an assigned user without submitting a department change', async () => {
	const { dialog, writes } = await editUser();
	await fireEvent.input(dialog.getByLabelText('Display name'), { target: { value: 'Alicia' } });
	await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
	await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	expect(writes).toEqual([['PUT', '/api/admin/users/5', { displayName: 'Alicia' }]]);
});

it.each([
	{ from: null, to: 1, option: 'Sales' },
	{ from: 2, to: 1, option: 'Sales' },
	{ from: 2, to: null, option: 'No department' }
])('changes just the assignment from $from to $to', async ({ from, to, option }) => {
	const { dialog, writes } = await editUser(from);
	const value = (dialog.getByRole('option', { name: option }) as HTMLOptionElement).value;
	await fireEvent.change(dialog.getByLabelText('Department'), { target: { value } });
	await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
	await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	expect(writes).toEqual([['POST', '/api/admin/departments/assign-user', { userId: 5, departmentId: to }]]);
});

it('reports a saved name and retries only the rejected department change', async () => {
	const { dialog, writes } = await editUser(2, [
		new Response(null, { status: 204 }),
		Response.json({
			type: 'about:blank', status: 400, title: 'Bad Request',
			detail: 'department not found', instance: '/admin/departments/assign-user'
		}, { status: 400, headers: { 'Content-Type': 'application/problem+json' } })
	]);
	await fireEvent.input(dialog.getByLabelText('Display name'), { target: { value: 'Alicia' } });
	await fireEvent.change(dialog.getByLabelText('Department'), { target: { value: '1' } });
	await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
	const error = await dialog.findByRole('alert');
	expect(error).toHaveTextContent('Display name saved');
	expect(error).toHaveTextContent('department not found');
	expect(dialog.getByLabelText('Department')).toHaveDisplayValue('Sales');
	await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
	await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	expect(writes).toEqual([
		['PUT', '/api/admin/users/5', { displayName: 'Alicia' }],
		['POST', '/api/admin/departments/assign-user', { userId: 5, departmentId: 1 }],
		['POST', '/api/admin/departments/assign-user', { userId: 5, departmentId: 1 }]
	]);
});

it('freezes the draft during a save and stops before assignment if the name was rejected', async () => {
	const pending = Promise.withResolvers<Response>();
	const { dialog, writes } = await editUser(2, [pending.promise]);
	await fireEvent.input(dialog.getByLabelText('Display name'), { target: { value: 'Alicia' } });
	await fireEvent.change(dialog.getByLabelText('Department'), { target: { value: '1' } });
	const save = dialog.getByRole('button', { name: 'Save' });
	await fireEvent.click(save);
	expect(save).toBeDisabled();
	expect(dialog.getByLabelText('Department')).toBeDisabled();
	expect(dialog.getByLabelText('Display name')).toBeDisabled();
	pending.resolve(Response.json({
		type: 'about:blank', title: 'Bad Request', status: 400,
		detail: 'no fields to update', instance: '/admin/users/5'
	}, { status: 400, headers: { 'Content-Type': 'application/problem+json' } }));
	expect(await dialog.findByRole('alert')).toHaveTextContent('no fields to update');
	expect(save).toBeEnabled();
	expect(writes).toEqual([['PUT', '/api/admin/users/5', { displayName: 'Alicia' }]]);
});

it.each([
	['users.create', 'Display name', 'Department'],
	['users.suspend', 'Department', 'Display name']
])('limits the editor to fields allowed by %s', async (permission, locked, editable) => {
	const { dialog } = await editUser(2, [], [permission]);
	expect(dialog.getByLabelText(locked)).toBeDisabled();
	expect(dialog.getByLabelText(editable)).toBeEnabled();
});

it('does not continue a pending profile save as a different admin', async () => {
	const pending = Promise.withResolvers<Response>();
	const { dialog, writes } = await editUser(2, [pending.promise]);
	await fireEvent.input(dialog.getByLabelText('Display name'), { target: { value: 'Alicia' } });
	await fireEvent.change(dialog.getByLabelText('Department'), { target: { value: '1' } });
	await fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
	await waitFor(() => expect(writes).toHaveLength(1));
	actor.set({ userId: 17, email: 'new-admin@example.test', isAdmin: true, hasMailbox: true });
	pending.resolve(new Response(null, { status: 204 }));
	await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	expect(writes).toEqual([['PUT', '/api/admin/users/5', { displayName: 'Alicia' }]]);
});

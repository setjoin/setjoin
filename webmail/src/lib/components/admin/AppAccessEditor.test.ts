import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { jmapSession } from '$lib/stores/session';
import { tick } from 'svelte';
import AppAccessEditor from './AppAccessEditor.svelte';

const adminUserAppAccess = vi.fn();
const adminUserSetAppAccess = vi.fn();
const adminFeatureList = vi.fn();

vi.mock('$lib/admin/client', async () => {
	const actual = await vi.importActual<typeof import('$lib/admin/client')>('$lib/admin/client');
	return {
		...actual,
		adminUserAppAccess: (...args: unknown[]) => adminUserAppAccess(...args),
		adminUserSetAppAccess: (...args: unknown[]) => adminUserSetAppAccess(...args),
		adminFeatureList: (...args: unknown[]) => adminFeatureList(...args),
	};
});

describe('AppAccessEditor', () => {
	beforeEach(() => {
		jmapSession.set({ capabilities: { 'urn:setjoin:params:jmap:mail': {
			admin: { consoles: ['auth'], permissions: ['users.create'] },
		} } } as any);
		adminUserAppAccess.mockReset().mockResolvedValue([
			{ app: 'mail', enabled: true }, { app: 'calendar', enabled: true },
			{ app: 'contacts', enabled: true }, { app: 'tasks', enabled: true },
			{ app: 'chat', enabled: true }, { app: 'drive', enabled: false },
			{ app: 'meet', enabled: true },
		]);
		adminUserSetAppAccess.mockReset().mockResolvedValue(undefined);
		adminFeatureList.mockReset().mockResolvedValue([]);
	});

	afterEach(() => vi.restoreAllMocks());

	it('shows seven editable app switches for members', async () => {
		render(AppAccessEditor, { open: true, userId: 8, userEmail: 'member@example.com' });
		await waitFor(() => expect(screen.getByRole('switch', { name: 'Chat' })).toBeInTheDocument());
		expect(screen.getAllByRole('switch')).toHaveLength(7);
		await fireEvent.click(screen.getByRole('switch', { name: 'Drive' }));
		expect(adminUserSetAppAccess).toHaveBeenCalledWith(8, 'drive', true);
	});

	it('ignores a previous member’s late access list when editing another member', async () => {
		const first = Promise.withResolvers<{ app: string; enabled: boolean }[]>();
		adminUserAppAccess.mockReturnValueOnce(first.promise);
		const view = render(AppAccessEditor, { embedded: true, userId: 8 });
		await waitFor(() => expect(adminUserAppAccess).toHaveBeenCalledWith(8));
		await view.rerender({ embedded: true, userId: 9 });
		await screen.findByRole('switch', { name: 'Drive' });
		first.resolve([{ app: 'drive', enabled: true }]);
		await tick();
		await fireEvent.click(screen.getByRole('switch', { name: 'Drive' }));
		expect(adminUserSetAppAccess).toHaveBeenCalledWith(9, 'drive', true);
	});

	it('keeps a pending toggle locked when only the member email changes', async () => {
		const drive = Promise.withResolvers<void>();
		adminUserSetAppAccess.mockReturnValueOnce(drive.promise);
		const view = render(AppAccessEditor, { embedded: true, userId: 8 });
		await fireEvent.click(await screen.findByRole('switch', { name: 'Drive' }));
		await view.rerender({ userEmail: 'renamed@example.com' });
		const control = screen.getByRole('switch', { name: 'Drive' });
		expect(control).toBeDisabled();
		expect(adminFeatureList).toHaveBeenCalledOnce();
		expect(adminUserAppAccess).toHaveBeenCalledOnce();
		drive.resolve();
		await waitFor(() => expect(control).toBeEnabled());
		expect(control).toBeChecked();
		expect(adminUserSetAppAccess).toHaveBeenCalledExactlyOnceWith(8, 'drive', true);
	});

	it('keeps each app locked until its own save finishes and drops stale save errors', async () => {
		const drive = Promise.withResolvers<void>();
		adminUserSetAppAccess.mockReturnValueOnce(drive.promise);
		const view = render(AppAccessEditor, { embedded: true, userId: 8 });
		await fireEvent.click(await screen.findByRole('switch', { name: 'Drive' }));
		await fireEvent.click(screen.getByRole('switch', { name: 'Chat' }));
		expect(screen.getByRole('switch', { name: 'Drive' })).toBeDisabled();
		await view.rerender({ embedded: true, userId: 9 });
		await screen.findByRole('switch', { name: 'Drive' });
		drive.reject(new Error('previous save failed'));
		await tick();
		expect(screen.getByRole('switch', { name: 'Drive' })).toBeEnabled();
		expect(screen.queryByText('previous save failed')).toBeNull();
	});

	it('shows seven profile-derived read-only rows for guests and never PUTs app access', async () => {
		render(AppAccessEditor, {
			open: true,
			userId: 9,
			userEmail: 'guest@example.net',
			guestEntitlements: {
				mail: false, calendar: false, contacts: false, tasks: false,
				chat: true, drive: true, meet: false,
			},
			guestProfileName: 'Partner',
		});
		await waitFor(() => expect(screen.getByText('Profile-derived from Partner')).toBeInTheDocument());
		const switches = screen.getAllByRole('switch');
		expect(switches).toHaveLength(7);
		expect(switches.every((control) => control.hasAttribute('disabled'))).toBe(true);
		await fireEvent.click(switches[4]);
		expect(adminUserSetAppAccess).not.toHaveBeenCalled();
		expect(adminUserAppAccess).not.toHaveBeenCalled();
	});
});

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { t } from '$lib/i18n';
import SharingPage from './+page.svelte';

const getSharingOverview = vi.fn();
const revokeDelegate = vi.fn(async () => {});
const clearMyDefault = vi.fn(async () => {});
const grantDelegate = vi.fn(async () => {});

vi.mock('$lib/api/sharing', () => ({
	getSharingOverview: (...a: unknown[]) => getSharingOverview(...(a as [])),
	revokeDelegate: (...a: unknown[]) => revokeDelegate(...(a as [])),
	clearMyDefault: (...a: unknown[]) => clearMyDefault(...(a as [])),
	grantDelegate: (...a: unknown[]) => grantDelegate(...(a as []))
}));

const revokeShare = vi.fn(async () => {});
vi.mock('$lib/stores/calendar', () => ({
	revokeShare: (...a: unknown[]) => revokeShare(...(a as []))
}));

const EMPTY = {
	delegates: [],
	calendarGrants: [],
	myDefaults: [],
	inheritedDefaults: [],
	defaultsEnabled: false
};

const POPULATED = {
	delegates: [
		{ userId: 2, email: 'bob@test.local', name: 'Bob', permission: 'send_on_behalf', grantedAt: '2026-07-01' }
	],
	calendarGrants: [
		{ calendarId: 9, calendarName: 'Work', userEmail: 'carol@test.local', userName: 'Carol', level: 'freebusy' }
	],
	myDefaults: [],
	inheritedDefaults: [{ id: 1, ownerScope: 'org', audience: 'everyone', audienceRef: 1, level: 'freebusy' }],
	defaultsEnabled: true
};

const WITH_DEFAULT = {
	delegates: [
		{ userId: 2, email: 'bob@test.local', name: 'Bob', permission: 'send_on_behalf', grantedAt: '2026-07-01' },
		{ userId: 3, email: 'dave@test.local', name: 'Dave', permission: 'read', grantedAt: '2026-07-02' }
	],
	calendarGrants: [
		{ calendarId: 9, calendarName: 'Work', userEmail: 'carol@test.local', userName: 'Carol', level: 'freebusy' }
	],
	myDefaults: [
		{ id: 77, ownerScope: 'user', audience: 'everyone', audienceRef: 0, level: 'freebusy' }
	],
	inheritedDefaults: [{ id: 1, ownerScope: 'org', audience: 'everyone', audienceRef: 1, level: 'freebusy' }],
	defaultsEnabled: true
};

describe('/settings/sharing (§6-C who-can-see panel)', () => {
	beforeEach(() => vi.clearAllMocks());

	it('shows skeleton lists while loading', async () => {
		getSharingOverview.mockReturnValue(new Promise(() => {})); // never resolves
		render(SharingPage);
		expect(screen.getByTestId('sharing-skeleton')).toBeTruthy();
	});

	it('shows "Only you can see this" for both sections when nothing is shared', async () => {
		getSharingOverview.mockResolvedValue(EMPTY);
		render(SharingPage);
		await waitFor(() => {
			expect(screen.getAllByText('Only you can see this').length).toBe(2);
		});
	});

	it('lists calendar grants + mailbox delegates and the default-active banner', async () => {
		getSharingOverview.mockResolvedValue(POPULATED);
		render(SharingPage);
		await waitFor(() => expect(screen.getByText('bob@test.local')).toBeTruthy());
		expect(screen.getByText('carol@test.local')).toBeTruthy();
		// active-default banner names audience + level
		expect(screen.getByText(/Everyone in my org can see your calendar \(Free-busy\) by default/)).toBeTruthy();
	});

	it('revoking a delegate calls the API and announces "Access removed" via aria-live', async () => {
		getSharingOverview.mockResolvedValue(POPULATED);
		const { container } = render(SharingPage);
		await waitFor(() => expect(screen.getByText('bob@test.local')).toBeTruthy());

		const mailRow = screen.getByText('bob@test.local').closest('li')!;
		await fireEvent.click(mailRow.querySelector('button')!);
		const dialog = await screen.findByRole('dialog', { name: 'Remove access' });
		expect(revokeDelegate).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove access' }));
		await waitFor(() => expect(revokeDelegate).toHaveBeenCalledExactlyOnceWith(2));
		const live = container.querySelector('[aria-live="polite"]')!;
		expect(live.textContent).toContain('Access removed');
	});

	it('confirms every permission removed by one delegate DELETE and reloads the other delegate', async () => {
		const [bob, dave] = WITH_DEFAULT.delegates;
		getSharingOverview
			.mockResolvedValueOnce({ ...WITH_DEFAULT, delegates: [bob, dave, { ...bob, permission: 'read' }] })
			.mockResolvedValueOnce({ ...WITH_DEFAULT, delegates: [dave] });
		render(SharingPage);
		const button = await screen.findByRole('button', { name: /bob.*send on behalf.*read/i });
		await fireEvent.click(button);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(/all delegate permissions for bob.*primary mailbox/i);
		expect(dialog).toHaveTextContent('send_on_behalf');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(revokeDelegate).not.toHaveBeenCalled();
		await fireEvent.click(button);
		await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove access' }));
		await screen.findByText(dave.email);
		expect(screen.queryByText(bob.email)).toBeNull();
		expect(revokeDelegate).toHaveBeenCalledExactlyOnceWith(bob.userId);
	});

	it('revoking a calendar grant routes through the calendar share reducer path', async () => {
		getSharingOverview.mockResolvedValue(POPULATED);
		render(SharingPage);
		await waitFor(() => expect(screen.getByText('carol@test.local')).toBeTruthy());

		const calRow = screen.getByText('carol@test.local').closest('li')!;
		await fireEvent.click(calRow.querySelector('button')!);

		await waitFor(() => expect(revokeShare).toHaveBeenCalledWith('9', 'carol@test.local'));
	});

	it('blocks delegation during revocation and clears the prior success on failure', async () => {
		const pending = Promise.withResolvers<void>();
		revokeShare.mockResolvedValueOnce(undefined).mockReturnValueOnce(pending.promise);
		getSharingOverview.mockResolvedValueOnce({
			...POPULATED,
			calendarGrants: [...POPULATED.calendarGrants, { ...POPULATED.calendarGrants[0], calendarId: 10 }]
		}).mockResolvedValueOnce(POPULATED);
		const { container } = render(SharingPage);
		await fireEvent.click(await screen.findByRole('button', { name: /carol.*Work.*#10/ }));
		const live = container.querySelector('.sj-sharing-announce')!;
		await waitFor(() => expect(live).toHaveTextContent('Access removed'));
		const remove = await screen.findByRole('button', { name: /carol.*Work.*#9/ });
		await waitFor(() => expect(remove).toBeEnabled());
		await fireEvent.click(remove);
		expect(screen.getByRole('button', { name: t('sharing.delegate_access') })).toBeDisabled();
		expect(live.textContent).toBe('');
		pending.reject(new Error('Removal failed'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Removal failed');
		expect(live.textContent).toBe('');
		expect(getSharingOverview).toHaveBeenCalledTimes(2);
	});

	it('keeps raw delegate permission and calendar scope identifiers visible for verification', async () => {
		getSharingOverview.mockResolvedValue(POPULATED);
		render(SharingPage);
		await waitFor(() => expect(screen.getByText(/Work/)).toBeVisible());
		expect(screen.getByText(/(^|[^.\w])send_on_behalf($|[^.\w])/)).toBeVisible();
		expect(screen.getAllByText(/(^|[^.\w])freebusy($|[^.\w])/)).toHaveLength(2);
		expect(revokeDelegate).not.toHaveBeenCalled();
		expect(revokeShare).not.toHaveBeenCalled();
	});

	it('load failure renders an alert with a working Retry', async () => {
		getSharingOverview.mockRejectedValueOnce(new Error('boom'));
		getSharingOverview.mockResolvedValueOnce(EMPTY);
		render(SharingPage);

		await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('boom'));
		await fireEvent.click(screen.getByText('Retry').closest('button')!);
		await waitFor(() => {
			expect(screen.getAllByText('Only you can see this').length).toBe(2);
		});
	});

	it('keeps unknown permission and level identifiers raw instead of inventing localized types', async () => {
		getSharingOverview.mockResolvedValue({
			...POPULATED,
			delegates: [
				{ userId: 2, email: 'bob@test.local', name: 'Bob', permission: 'custom_perm', grantedAt: '2026-07-01' }
			],
			calendarGrants: [
				{ calendarId: 9, calendarName: 'Work', userEmail: 'carol@test.local', userName: 'Carol', level: 'custom_level' }
			]
		});
		render(SharingPage);
		await waitFor(() => expect(screen.getByText('bob@test.local')).toBeTruthy());

		const mailRow = screen.getByText('bob@test.local').closest('li')!;
		expect(mailRow.textContent).toContain('custom_perm');
		expect(mailRow.textContent).not.toContain('sharing.perm.custom_perm');
		const calRow = screen.getByText('carol@test.local').closest('li')!;
		expect(calRow.textContent).toContain('custom_level');
		expect(calRow.textContent).not.toContain('calendar.share.level.custom_level');
	});

	it('names each revoke control for its share recipient and calendar', async () => {
		getSharingOverview.mockResolvedValue(POPULATED);
		render(SharingPage);
		expect(await screen.findByText('bob@test.local')).toBeVisible();
		expect(screen.getByText('carol@test.local')).toBeVisible();
		expect(screen.getByRole('button', { name: /remove access.*bob@test[.]local/i })).toBeVisible();
		expect(screen.getByRole('button', { name: /remove access.*(Work.*carol@test[.]local|carol@test[.]local.*Work)/i })).toBeVisible();
		expect(revokeShare).not.toHaveBeenCalled();
		expect(revokeDelegate).not.toHaveBeenCalled();
	});

	it('distinguishes same-name calendars and group defaults before removal', async () => {
		getSharingOverview.mockResolvedValue({
			...WITH_DEFAULT,
			calendarGrants: [9, 10].map(calendarId => ({ ...WITH_DEFAULT.calendarGrants[0], calendarId })),
			myDefaults: [41, 42].map(audienceRef => ({
				...WITH_DEFAULT.myDefaults[0], id: audienceRef + 5, audience: 'group', audienceRef,
			})),
		});
		render(SharingPage);
		await screen.findByRole('button', { name: /carol.*Work.*#9/ });
		expect(screen.getByRole('button', { name: /carol.*Work.*#10/ })).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: /group #42/ }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('group #42');
		expect(dialog).not.toHaveTextContent('group #41');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(clearMyDefault).not.toHaveBeenCalled();
	});

	it('names the default revoke control, confirms the default object, and cancels without a request', async () => {
		getSharingOverview.mockResolvedValue(WITH_DEFAULT);
		render(SharingPage);
		await screen.findByText('bob@test.local');

		const defaultButton = screen.getByTestId('sharing-default-revoke-77');
		expect(defaultButton.getAttribute('aria-label')).toMatch(
			/remove access.*who can see my calendar.*my default.*everyone in my org.*free-busy/i,
		);
		expect(clearMyDefault).not.toHaveBeenCalled();

		await fireEvent.click(defaultButton);
		const dialog = await screen.findByRole('dialog');
		const summary = within(dialog).getByTestId('sharing-default-revoke-dialog');
		expect(summary.textContent).toMatch(/removes your default calendar sharing rule/i);
		expect(summary.textContent).toContain('Everyone in my org');
		expect(summary.textContent).toContain('freebusy');
		expect(clearMyDefault).not.toHaveBeenCalled();
		expect(screen.getByTestId('sharing-default-row-77')).toBeTruthy();

		await fireEvent.click(within(dialog).getByTestId('sharing-default-revoke-cancel'));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(clearMyDefault).not.toHaveBeenCalled();
		expect(screen.getByTestId('sharing-default-row-77')).toBeTruthy();
		expect(revokeDelegate).not.toHaveBeenCalled();
		expect(revokeShare).not.toHaveBeenCalled();

		// Escape is another cancel path and must not submit the revocation.
		await fireEvent.click(screen.getByTestId('sharing-default-revoke-77'));
		const reopened = await screen.findByRole('dialog');
		await fireEvent.keyDown(reopened, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(clearMyDefault).not.toHaveBeenCalled();
		expect(screen.getByTestId('sharing-default-row-77')).toBeTruthy();
	});

	it('revokes a default share only after confirmation and shows the remaining authorizations', async () => {
		const afterRemoval = { ...WITH_DEFAULT, myDefaults: [] };
		getSharingOverview.mockResolvedValueOnce(WITH_DEFAULT).mockResolvedValueOnce(afterRemoval);
		const { container } = render(SharingPage);
		await screen.findByText('bob@test.local');

		await fireEvent.click(screen.getByTestId('sharing-default-revoke-77'));
		const dialog = await screen.findByRole('dialog');
		expect(clearMyDefault).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByTestId('sharing-default-revoke-confirm'));
		await waitFor(() => expect(clearMyDefault).toHaveBeenCalledWith(77));
		await waitFor(() => {
			expect(screen.queryByTestId('sharing-default-row-77')).toBeNull();
			expect(screen.getByText('bob@test.local')).toBeTruthy();
			expect(screen.getByText('carol@test.local')).toBeTruthy();
		});
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(getSharingOverview).toHaveBeenCalledTimes(2);
		const live = container.querySelector('[aria-live="polite"]')!;
		expect(live.textContent).toContain('Access removed');
	});
});

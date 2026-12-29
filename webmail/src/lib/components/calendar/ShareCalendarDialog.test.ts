import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import ShareCalendarDialog from './ShareCalendarDialog.svelte';

const loadShares = vi.fn(async () => [{ userEmail: 'bob@x.test', name: 'Bob', level: 'read' }]);
const shareCalendar = vi.fn(async () => {});
const revokeShare = vi.fn(async () => {});

vi.mock('$lib/stores/calendar', () => ({
	loadShares: (...a: unknown[]) => loadShares(...(a as [])),
	shareCalendar: (...a: unknown[]) => shareCalendar(...(a as [])),
	revokeShare: (...a: unknown[]) => revokeShare(...(a as []))
}));

const getSharingOverview = vi.fn();
const setMyDefault = vi.fn(async () => 7);

vi.mock('$lib/api/sharing', () => ({
	getSharingOverview: (...a: unknown[]) => getSharingOverview(...(a as [])),
	setMyDefault: (...a: unknown[]) => setMyDefault(...(a as []))
}));

const directoryTree = vi.fn(async () => [
	{ id: '5', name: 'Engineering', parentId: null, path: '/eng', depth: 0, memberCount: 3, hasManagers: false }
]);
vi.mock('$lib/stores/directory', () => ({
	setDirectoryAccountId: () => {},
	directoryTree: () => directoryTree()
}));

const OVERVIEW_OFF = {
	delegates: [],
	calendarGrants: [],
	myDefaults: [],
	inheritedDefaults: [],
	defaultsEnabled: false
};

describe('ShareCalendarDialog', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		getSharingOverview.mockResolvedValue(OVERVIEW_OFF);
		setMyDefault.mockResolvedValue(7);
	});

	it('lists an existing grant with an email and a level control', async () => {
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', calendarName: 'Work', onClose: () => {} });
		await waitFor(() => {
			expect(screen.getByText('bob@x.test')).toBeTruthy();
		});
	});

	it('ignores prior grants and visibility settings after switching calendars', async () => {
		const grants = Promise.withResolvers<Awaited<ReturnType<typeof loadShares>>>();
		const overview = Promise.withResolvers<typeof OVERVIEW_OFF>();
		loadShares.mockReturnValueOnce(grants.promise);
		getSharingOverview.mockReturnValueOnce(overview.promise);
		const { rerender } = render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		await waitFor(() => expect(loadShares).toHaveBeenCalledWith('a'));
		await rerender({ calendarId: 'b' });
		await screen.findByText('bob@x.test');
		grants.resolve([{ userEmail: 'old@x.test', name: 'Old', level: 'admin' }]);
		overview.resolve({ ...OVERVIEW_OFF, defaultsEnabled: true });
		await tick();
		expect(screen.queryByText('old@x.test')).toBeNull();
		expect(screen.queryByRole('radiogroup')).toBeNull();
		await fireEvent.click(screen.getByText('Remove'));
		expect(revokeShare).toHaveBeenCalledWith('b', 'bob@x.test');
	});

	it('clears the draft and withholds grant actions when the new calendar fails to load', async () => {
		const { rerender } = render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		await screen.findByText('bob@x.test');
		await fireEvent.input(screen.getByLabelText('Add person (email)'), { target: { value: 'old@x.test' } });
		await fireEvent.change(screen.getByLabelText('access level'), { target: { value: 'admin' } });
		loadShares.mockRejectedValueOnce(new Error('read failed'));
		await rerender({ calendarId: 'b' });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load calendar access.');
		expect(screen.queryByText('bob@x.test')).toBeNull();
		expect(screen.queryByText('Remove')).toBeNull();
		expect(screen.getByLabelText('Add person (email)')).toHaveValue('');
		expect(screen.getByLabelText('access level')).toHaveValue('read');
		expect(screen.getByText('Add').closest('button')).toBeDisabled();
	});

	it('withholds grant actions for conflicting rows for the same recipient', async () => {
		loadShares.mockResolvedValueOnce([
			{ userEmail: 'bob@x.test', name: 'Bob', level: 'read' },
			{ userEmail: 'BOB@x.test', name: 'Bob', level: 'admin' }
		]);
		render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load calendar access.');
		expect(screen.queryByText('Remove')).toBeNull();
		expect(screen.getByRole('button', { name: 'Add' })).toBeDisabled();
	});

	it('keeps the draft and pending grant when the same calendar is republished', async () => {
		const calendar = fromStore(writable({ id: 'a' }));
		const pending = Promise.withResolvers<void>();
		shareCalendar.mockReturnValueOnce(pending.promise);
		render(ShareCalendarDialog, { props: {
			open: true, get calendarId() { return calendar.current.id; }, onClose: vi.fn()
		} });
		await screen.findByText('bob@x.test');
		const input = screen.getByLabelText('Add person (email)');
		await fireEvent.input(input, { target: { value: 'new@x.test' } });
		await fireEvent.click(screen.getByText('Add'));
		calendar.current = { id: 'a' };
		await tick();
		expect(input).toHaveValue('new@x.test');
		expect(input).toBeDisabled();
		expect(loadShares).toHaveBeenCalledOnce();
		pending.resolve();
		await waitFor(() => expect(input).toBeEnabled());
		expect(input).toHaveValue('');
		expect(loadShares).toHaveBeenCalledTimes(2);
	});

	it('does not refresh or erase a new draft when an earlier add finishes after reopening', async () => {
		const pending = Promise.withResolvers<void>();
		shareCalendar.mockReturnValueOnce(pending.promise);
		const { rerender } = render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		await screen.findByText('bob@x.test');
		await fireEvent.input(screen.getByLabelText('Add person (email)'), { target: { value: 'old@x.test' } });
		await fireEvent.click(screen.getByText('Add'));
		expect(shareCalendar).toHaveBeenCalledOnce();
		await rerender({ open: false });
		await rerender({ open: true });
		await screen.findByText('bob@x.test');
		await fireEvent.input(screen.getByLabelText('Add person (email)'), { target: { value: 'new@x.test' } });
		pending.resolve();
		await tick();
		expect(screen.getByLabelText('Add person (email)')).toHaveValue('new@x.test');
		expect(loadShares).toHaveBeenCalledTimes(2);
	});

	it('rejects invalid addresses and preserves grants and input on failed writes', async () => {
		render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		await screen.findByText('bob@x.test');
		const input = screen.getByLabelText('Add person (email)');
		await fireEvent.input(input, { target: { value: 'invalid' } });
		await fireEvent.click(screen.getByText('Add'));
		expect(input).toHaveAccessibleDescription('Enter a valid email address.');
		expect(shareCalendar).not.toHaveBeenCalled();
		shareCalendar.mockRejectedValueOnce(new Error('denied'));
		await fireEvent.input(input, { target: { value: 'new@x.test' } });
		await fireEvent.click(screen.getByText('Add'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save the change.');
		expect(input).toHaveValue('new@x.test');
		revokeShare.mockRejectedValueOnce(new Error('denied'));
		await fireEvent.click(screen.getByText('Remove'));
		expect(revokeShare).toHaveBeenCalledOnce();
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save the change.');
		expect(screen.getByText('bob@x.test')).toBeVisible();
		expect(loadShares).toHaveBeenCalledOnce();
	});

	it('adds a new grant at the picked level (Full details → write)', async () => {
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', calendarName: 'Work', onClose: () => {} });
		await waitFor(() => expect(loadShares).toHaveBeenCalledWith('cal1'));

		const emailInput = screen.getByLabelText('Add person (email)') as HTMLInputElement;
		await fireEvent.input(emailInput, { target: { value: 'carol@x.test' } });

		// Pick the "Full details (Editor)" level via the add-level select.
		const addLevel = screen.getByLabelText('access level') as HTMLSelectElement;
		await fireEvent.change(addLevel, { target: { value: 'write' } });

		const addBtn = screen.getByText('Add').closest('button')!;
		await fireEvent.click(addBtn);

		await waitFor(() => {
			expect(shareCalendar).toHaveBeenCalledWith('cal1', 'carol@x.test', 'write');
		});
	});

	it('revokes an existing grant', async () => {
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', calendarName: 'Work', onClose: () => {} });
		await waitFor(() => expect(screen.getByText('bob@x.test')).toBeTruthy());

		const revokeBtn = screen.getByText('Remove').closest('button')!;
		await fireEvent.click(revokeBtn);

		await waitFor(() => {
			expect(revokeShare).toHaveBeenCalledWith('cal1', 'bob@x.test');
		});
	});

	it('names each revoke control for its recipient and calendar', async () => {
		loadShares.mockResolvedValueOnce([
			{ userEmail: 'bob@x.test', name: 'Bob', level: 'read' },
			{ userEmail: 'carol@x.test', name: 'Carol', level: 'freebusy' }
		]);
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', calendarName: 'Work', onClose: () => {} });
		await waitFor(() => expect(screen.getByText('carol@x.test')).toBeTruthy());

		expect(screen.getByRole('button', { name: /remove — bob@x[.]test — work/i })).toBeTruthy();
		expect(screen.getByRole('button', { name: /remove — carol@x[.]test — work/i })).toBeTruthy();
		expect(revokeShare).not.toHaveBeenCalled();
	});

	it('shows raw level identifiers beside localized labels and does not invent unknown levels', async () => {
		loadShares.mockResolvedValueOnce([
			{ userEmail: 'bob@x.test', name: 'Bob', level: 'read' },
			{ userEmail: 'eve@x.test', name: 'Eve', level: 'custom_level' }
		]);
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', calendarName: 'Work', onClose: () => {} });
		await waitFor(() => expect(screen.getByText('eve@x.test')).toBeTruthy());

		const bobRow = screen.getByText('bob@x.test').closest('li')!;
		expect(bobRow.textContent).toContain('Can view details');
		expect(bobRow.textContent).toContain('read');
		const eveRow = screen.getByText('eve@x.test').closest('li')!;
		expect(eveRow.querySelector('.sd-level')?.textContent?.trim()).toBe('custom_level');
		expect(eveRow.textContent).not.toContain('calendar.share.level.custom_level');
	});

	// ── Default visibility section (§6-A) ──

	it('hides the default-visibility section when sharing.defaults is OFF', async () => {
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', onClose: () => {} });
		await waitFor(() => expect(getSharingOverview).toHaveBeenCalled());
		expect(screen.queryByRole('radiogroup')).toBeNull();
	});

	it('withholds default visibility controls for a truthy non-boolean flag', async () => {
		getSharingOverview.mockResolvedValueOnce({ ...OVERVIEW_OFF, defaultsEnabled: 'false' });
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', onClose: vi.fn() });
		await screen.findByText('bob@x.test');
		await tick();
		expect(getSharingOverview).toHaveBeenCalledOnce();
		expect(screen.queryByRole('radiogroup')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
	});

	it.each([
		null, { ownerScope: 'org', level: ['read'] }, { ownerScope: 'user', level: 'read' }
	])('withholds defaults for a missing or malformed inherited grant %#', async grant => {
		getSharingOverview.mockResolvedValueOnce({ ...OVERVIEW_OFF, defaultsEnabled: true, inheritedDefaults: [grant] });
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', onClose: vi.fn() });
		await screen.findByText('bob@x.test');
		await tick();
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
	});

	it.each([
		{ audience: null }, { audience: 'other' }, { level: null }, { ownerScope: 'org' },
		{ audienceRef: [5] }, { audienceRef: '5' }, { audienceRef: 0 }, { audienceRef: 9_007_199_254_740_992 }
	])('withholds malformed saved visibility rules instead of defaulting to everyone %#', async invalid => {
		getSharingOverview.mockResolvedValueOnce({
			...OVERVIEW_OFF, defaultsEnabled: true,
			myDefaults: [{ id: 3, ownerScope: 'user', audience: 'ou', audienceRef: 5, level: 'read', ...invalid }]
		});
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', onClose: vi.fn() });
		await screen.findByText('bob@x.test');
		await tick();
		expect(screen.queryByRole('radiogroup')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
		expect(setMyDefault).not.toHaveBeenCalled();
	});

	it('renders the section when enabled and saves the picked audience + level', async () => {
		getSharingOverview.mockResolvedValue({ ...OVERVIEW_OFF, defaultsEnabled: true });
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', onClose: () => {} });

		await waitFor(() => expect(screen.getByRole('radiogroup', { name: 'Visibility level' })).toBeTruthy());

		// segmented control: pick 闲忙 (free-busy)
		await fireEvent.click(screen.getByRole('radio', { name: 'Free-busy' }));
		await fireEvent.click(screen.getByText('Save').closest('button')!);

		await waitFor(() => {
			expect(setMyDefault).toHaveBeenCalledWith('everyone', 0, 'freebusy');
		});
	});

	it('prefills from the existing user default and shows the inherited baseline line', async () => {
		getSharingOverview.mockResolvedValue({
			...OVERVIEW_OFF,
			defaultsEnabled: true,
			myDefaults: [{ id: 3, ownerScope: 'user', audience: 'everyone', audienceRef: 1, level: 'read' }],
			inheritedDefaults: [{ id: 1, ownerScope: 'org', audience: 'everyone', audienceRef: 1, level: 'freebusy' }]
		});
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', onClose: () => {} });

		await waitFor(() => {
			expect(screen.getByRole('radio', { name: 'Full detail' }).getAttribute('aria-checked')).toBe('true');
		});
		// inherited status line names the org baseline and the override semantics
		expect(screen.getByText(/Org default: Free-busy — your setting overrides it/)).toBeTruthy();
	});

	it('treats an empty department list as a finished lookup', async () => {
		directoryTree.mockResolvedValueOnce([]);
		getSharingOverview.mockResolvedValue({
			...OVERVIEW_OFF, defaultsEnabled: true,
			myDefaults: [{ id: 3, ownerScope: 'user', audience: 'ou', audienceRef: 5, level: 'none' }]
		});
		render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		await screen.findByRole('radiogroup');
		await tick();
		expect(directoryTree).toHaveBeenCalledOnce();
		await fireEvent.click(screen.getByText('Save'));
		expect(setMyDefault).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toBeVisible();
	});

	it.each([
		{ id: '5', depth: 0 }, { id: '6', depth: -1 }, { id: '6', depth: 2 }
	])('withholds a department tree with duplicate IDs or invalid depth %#', async invalid => {
		const department = { id: '5', name: 'Engineering', parentId: null, path: '/eng', depth: 0, memberCount: 3, hasManagers: false };
		directoryTree.mockResolvedValueOnce([
			department,
			{ ...department, name: 'Research', ...invalid }
		]);
		getSharingOverview.mockResolvedValueOnce({
			...OVERVIEW_OFF, defaultsEnabled: true,
			myDefaults: [{ id: 3, ownerScope: 'user', audience: 'ou', audienceRef: 5, level: 'read' }]
		});
		render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByRole('option', { name: 'Engineering' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		expect(setMyDefault).not.toHaveBeenCalled();
	});

	it('saves only a listed department whose numeric ID preserves the selection', async () => {
		const department = { name: 'Engineering', parentId: null, path: '/eng', depth: 0, memberCount: 3, hasManagers: false };
		directoryTree.mockResolvedValueOnce([
			{ ...department, id: '5' },
			{ ...department, name: 'Research', id: '9007199254740993' }
		]);
		getSharingOverview.mockResolvedValue({
			...OVERVIEW_OFF, defaultsEnabled: true,
			myDefaults: [{ id: 3, ownerScope: 'user', audience: 'ou', audienceRef: 5, level: 'read' }]
		});
		render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		const select = (await screen.findByRole('option', { name: 'Research' })).closest('select')!;
		await fireEvent.change(select, { target: { value: '9007199254740993' } });
		await fireEvent.click(screen.getByText('Save'));
		expect(setMyDefault).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toBeVisible();
		await fireEvent.change(select, { target: { value: '5' } });
		await fireEvent.click(screen.getByText('Save'));
		expect(setMyDefault).toHaveBeenCalledExactlyOnceWith('ou', 5, 'read');
	});

	it('never reuses a saved department ID for a group selected during the save', async () => {
		const pending = Promise.withResolvers<number>();
		setMyDefault.mockReturnValueOnce(pending.promise);
		getSharingOverview.mockResolvedValue({
			...OVERVIEW_OFF, defaultsEnabled: true,
			myDefaults: [{ id: 3, ownerScope: 'user', audience: 'group', audienceRef: 9, level: 'read' }]
		});
		render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		await screen.findByRole('radiogroup');
		const audience = screen.getAllByRole('combobox')[0];
		expect(audience).toHaveValue('group');
		await fireEvent.change(audience, { target: { value: 'ou' } });
		const department = (await screen.findByRole('option', { name: 'Engineering' })).closest('select')!;
		await fireEvent.change(department, { target: { value: '5' } });
		const save = screen.getByRole('button', { name: 'Save' });
		await fireEvent.click(save);
		await fireEvent.change(audience, { target: { value: 'group' } });
		pending.resolve(7);
		await waitFor(() => expect(save).toBeEnabled());
		await fireEvent.click(save);
		expect(setMyDefault).toHaveBeenCalledExactlyOnceWith('ou', 5, 'read');
		expect(screen.getByRole('alert')).toBeVisible();
		expect(audience).toHaveValue('ou');
	});

	it.each([0, 1.5, 9_007_199_254_740_992, 9])('only keeps an exact positive group ID (%s)', async audienceRef => {
		getSharingOverview.mockResolvedValue({
			...OVERVIEW_OFF, defaultsEnabled: true,
			myDefaults: [{ id: 3, ownerScope: 'user', audience: 'group', audienceRef, level: 'read' }]
		});
		render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('button', { name: 'Save' }));
		if (audienceRef === 9) expect(setMyDefault).toHaveBeenCalledExactlyOnceWith('group', 9, 'read');
		else expect(setMyDefault).not.toHaveBeenCalled();
	});

	it('rolls back to the submitted level even if the selection changed during the first save', async () => {
		const pending = Promise.withResolvers<number>();
		setMyDefault.mockReturnValueOnce(pending.promise).mockRejectedValueOnce(new Error('save failed'));
		getSharingOverview.mockResolvedValue({ ...OVERVIEW_OFF, defaultsEnabled: true });
		render(ShareCalendarDialog, { open: true, calendarId: 'a', onClose: vi.fn() });
		await fireEvent.click(await screen.findByRole('radio', { name: 'Free-busy' }));
		const save = screen.getByText('Save').closest('button')!;
		await fireEvent.click(save);
		expect(save).toBeDisabled();
		await fireEvent.click(screen.getByRole('radio', { name: 'Full detail' }));
		pending.resolve(7);
		await waitFor(() => expect(save).toBeEnabled());
		await fireEvent.click(save);
		expect(setMyDefault).toHaveBeenLastCalledWith('everyone', 0, 'read');
		await screen.findByRole('alert');
		expect(screen.getByRole('radio', { name: 'Free-busy' })).toHaveAttribute('aria-checked', 'true');
	});

	it('keeps the prior value selected when the save fails (§6-D)', async () => {
		getSharingOverview.mockResolvedValue({
			...OVERVIEW_OFF,
			defaultsEnabled: true,
			myDefaults: [{ id: 3, ownerScope: 'user', audience: 'everyone', audienceRef: 1, level: 'none' }]
		});
		setMyDefault.mockRejectedValueOnce(new Error('save failed'));
		render(ShareCalendarDialog, { open: true, calendarId: 'cal1', onClose: () => {} });
		await waitFor(() => expect(screen.getByRole('radiogroup', { name: 'Visibility level' })).toBeTruthy());

		await fireEvent.click(screen.getByRole('radio', { name: 'Full detail' }));
		await fireEvent.click(screen.getByText('Save').closest('button')!);

		await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('save failed'));
		// reverted to the persisted 'none'
		expect(screen.getByRole('radio', { name: 'None' }).getAttribute('aria-checked')).toBe('true');
	});
});

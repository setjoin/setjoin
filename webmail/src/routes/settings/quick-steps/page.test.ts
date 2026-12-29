import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { authenticated, authGeneration, authInitializing, authResolution, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import * as login from '$lib/offline/mailLogin';
import { messages } from './copy';
import { limits } from './quickSteps';
import { setLocale, t } from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui';
import type { QuickStep } from '$lib/types/jmap';

const listQuickSteps = vi.fn();
const saveQuickStep = vi.fn();
const deleteQuickStep = vi.fn();

const nav = vi.hoisted(() => ({
	callbacks: [] as Array<(arg: { cancel: () => void; to: { url: URL } | null; type: string }) => void>,
	beforeNavigate: vi.fn((cb: (arg: { cancel: () => void; to: { url: URL } | null; type: string }) => void) => {
		nav.callbacks.push(cb);
	}),
	goto: vi.fn(async () => {}),
}));

vi.mock('$lib/jmap/quicksteps', () => ({
	listQuickSteps: (...a: unknown[]) => listQuickSteps(...a),
	saveQuickStep: (...a: unknown[]) => saveQuickStep(...a),
	deleteQuickStep: (...a: unknown[]) => deleteQuickStep(...a),
}));
vi.mock('$app/navigation', () => ({ beforeNavigate: nav.beforeNavigate, goto: nav.goto }));

import QuickStepsPage from './+page.svelte';

const STEPS: QuickStep[] = [
	{ id: '1', name: 'File receipt', icon: 'FileText', position: 0,
	  actions: [{ type: 'mark_read' }, { type: 'categorize', params: { category: 'Receipts' } }] },
	{ id: '2', name: 'To team', icon: 'Forward', position: 1,
	  actions: [{ type: 'forward_to', params: { address: 'team@corp.test' } }] },
];

const actor = { userId: 51, email: 'member@example.test', isAdmin: false, hasMailbox: true };
const pinKey = 'sj-quick-commands:v1:51:42';
const mail = 'urn:ietf:params:jmap:mail';

function dispatchBeforeUnload(): Event {
	const event = new Event('beforeunload', { cancelable: true });
	window.dispatchEvent(event);
	return event;
}

describe('Quick Steps settings page (A2)', () => {
	beforeEach(() => {
		authenticated.set(true);
		authInitializing.set(false);
		user.set(actor);
		authResolution.set({ state: 'authenticated', attempt: 1, user: actor });
		jmapSession.set({
			apiUrl: '/jmap', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '1',
			username: actor.email, capabilities: {}, primaryAccounts: { [mail]: '42' },
			accounts: { '42': { name: actor.email, isPersonal: true, accountCapabilities: { [mail]: {} } } },
			effectiveCapabilities: { apps: { mail: true, calendar: true, contacts: true }, features: {} }
		});
		sessionResolved.set(true);
		clearToasts();
		nav.callbacks.length = 0;
		nav.beforeNavigate.mockClear();
		nav.goto.mockClear();
		nav.goto.mockResolvedValue(undefined);
		listQuickSteps.mockResolvedValue(STEPS.map((s) => ({ ...s })));
		saveQuickStep.mockResolvedValue('99');
		deleteQuickStep.mockResolvedValue(undefined);
	});
	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		setLocale('en');
		localStorage.removeItem(pinKey);
		authenticated.set(false);
		user.set(null);
		authInitializing.set(true);
		authResolution.set({ state: 'probing', attempt: 0 });
		authGeneration.set(0);
		jmapSession.set(null);
		sessionResolved.set(false);
		clearToasts();
		vi.clearAllMocks();
	});

	it('lists existing quick steps by name', async () => {
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		expect(screen.getByText('To team')).toBeInTheDocument();
	});

	it('saves a new quick step with an added action', async () => {
		render(QuickStepsPage);
		await waitFor(() => screen.getByTestId('qs-new-btn'));
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Archive it' } });
		const icons = within(screen.getByRole('group', { name: 'Icon' }));
		for (const name of ['Zap', 'File text', 'Archive', 'Flag', 'Forward', 'Folder', 'Checklist']) {
			const option = icons.getByRole('radio', { name });
			expect(option.closest('label')?.querySelector('svg')).toBeVisible();
		}
		await fireEvent.click(icons.getByRole('radio', { name: 'Archive' }));
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'flag' } });
		await fireEvent.click(screen.getByTestId('qs-add-action'));
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => {
			expect(saveQuickStep).toHaveBeenCalled();
			const arg = saveQuickStep.mock.calls[0][0];
			expect(arg.name).toBe('Archive it');
			expect(arg.icon).toBe('Archive');
			expect(arg.actions).toHaveLength(2);
			expect(arg.actions).toStrictEqual([
				{ type: 'flag', params: {} },
				{ type: 'mark_read', params: {} },
			]);
		});
	});

	it('confirms a saved quick step with its name and action (T34-6)', async () => {
		render(QuickStepsPage);
		await waitFor(() => screen.getByTestId('qs-new-btn'));
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Archive it' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));

		await waitFor(() =>
			expect(toasts.find((item) => item.message === t('quickSteps.saved', { name: 'Archive it' }))).toBeDefined()
		);
		const saved = t('quickSteps.saved', { name: 'Archive it' });
		expect(saved).toContain('Archive it');
		expect(saved).toMatch(/saved/i);
		expect(toasts.find((item) => item.message === t('quickSteps.title'))).toBeUndefined();
	});

	it('keeps the draft and names the quick step when saving fails (T34-6)', async () => {
		saveQuickStep.mockRejectedValueOnce(new Error('upstream detail'));
		render(QuickStepsPage);
		await waitFor(() => screen.getByTestId('qs-new-btn'));
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Broken save' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(t('quickSteps.save_failed', { name: 'Broken save' }));
		expect(alert).toHaveTextContent('Broken save');
		expect(alert).not.toHaveTextContent('upstream detail');
		expect(screen.getByLabelText('Name')).toHaveValue('Broken save');
		expect(screen.getByTestId('qs-save-btn')).toBeEnabled();
		expect(screen.queryByText('Broken save', { selector: '.sj-qs-name' })).not.toBeInTheDocument();
	});

	it('blocks save when the name is empty', async () => {
		render(QuickStepsPage);
		await waitFor(() => screen.getByTestId('qs-new-btn'));
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		// New form starts with an empty name + one default action.
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(screen.getByText('Give the quick step a name.')).toBeInTheDocument());
		expect(saveQuickStep).not.toHaveBeenCalled();
	});

	it('deletes a quick step after confirming the dialog', async () => {
		render(QuickStepsPage);
		const trigger = await screen.findByTestId('qs-delete-2');
		await fireEvent.click(trigger);
		const dialog = await screen.findByRole('dialog');
		expect(deleteQuickStep).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));
		await waitFor(() => expect(deleteQuickStep).toHaveBeenCalledWith('2'));
	});

	it('owns the page with a single level-1 heading while loading, empty and populated', async () => {
		const view = render(QuickStepsPage);
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.getByRole('heading', { level: 1, name: 'Quick Steps' })).toBeInTheDocument();
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		view.unmount();

		listQuickSteps.mockResolvedValueOnce([]);
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText(/No quick steps yet/)).toBeInTheDocument());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
	});

	it('confirms a deleted quick step with its name and action (T34-6)', async () => {
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockResolvedValueOnce([{ ...STEPS[0] }]);
		render(QuickStepsPage);
		const trigger = await screen.findByTestId('qs-delete-2');
		await fireEvent.click(trigger);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));

		await waitFor(() =>
			expect(toasts.find((item) => item.message === t('quickSteps.deleted', { name: 'To team' }))).toBeDefined()
		);
		const deleted = t('quickSteps.deleted', { name: 'To team' });
		expect(deleted).toContain('To team');
		expect(deleted).toMatch(/deleted/i);
		expect(screen.queryByText('To team')).not.toBeInTheDocument();
		expect(screen.getByText('File receipt')).toBeInTheDocument();
	});

	it('closes the editor and focuses the new button when deleting the open quick step', async () => {
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockResolvedValueOnce([{ ...STEPS[0] }]);
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('To team')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[1]);
		expect(screen.getByLabelText('Name')).toHaveValue('To team');

		await fireEvent.click(screen.getByTestId('qs-delete-2'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));

		await waitFor(() => expect(deleteQuickStep).toHaveBeenCalledWith('2'));
		await waitFor(() => expect(screen.queryByLabelText('Name')).not.toBeInTheDocument());
		await waitFor(() => expect(screen.getByTestId('qs-new-btn')).toHaveFocus());
	});

	it('warns before deleting the edited quick step with unsaved changes (T34)', async () => {
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockResolvedValueOnce([{ ...STEPS[0] }]);
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipt draft' } });

		await fireEvent.click(screen.getByTestId('qs-delete-1'));
		const discard = await screen.findByRole('dialog', { name: t('quickSteps.discard_title') });
		expect(discard).toHaveTextContent(t('quickSteps.discard_delete_body'));
		expect(deleteQuickStep).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog', { name: t('quickSteps.delete_title') })).not.toBeInTheDocument();
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');

		await fireEvent.click(within(discard).getByRole('button', { name: t('quickSteps.stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');
		expect(deleteQuickStep).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByTestId('qs-delete-1'));
		const confirmDiscard = await screen.findByRole('dialog', { name: t('quickSteps.discard_title') });
		await fireEvent.click(within(confirmDiscard).getByRole('button', { name: t('quickSteps.discard_changes') }));
		const deleteDialog = await screen.findByRole('dialog', { name: t('quickSteps.delete_title') });
		expect(deleteDialog).toHaveTextContent('File receipt');
		expect(deleteQuickStep).not.toHaveBeenCalled();
		expect(screen.queryByLabelText('Name')).not.toBeInTheDocument();

		await fireEvent.click(within(deleteDialog).getByRole('button', { name: /delete|remove/i }));
		await waitFor(() => expect(deleteQuickStep).toHaveBeenCalledWith('1'));
	});

	it('keeps a dirty quick step draft when deleting a different quick step (T34)', async () => {
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockResolvedValueOnce([{ ...STEPS[0] }]);
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipt draft' } });

		await fireEvent.click(screen.getByTestId('qs-delete-2'));
		const deleteDialog = await screen.findByRole('dialog', { name: t('quickSteps.delete_title') });
		expect(deleteQuickStep).not.toHaveBeenCalled();
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: /delete|remove/i }));

		await waitFor(() => expect(deleteQuickStep).toHaveBeenCalledWith('2'));
		await waitFor(() => expect(screen.queryByText('To team')).not.toBeInTheDocument());
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
	});

	it('ignores a stale initial load that resolves after a post-save refresh', async () => {
		let resolveInitial!: (steps: QuickStep[]) => void;
		const initialPending = new Promise<QuickStep[]>((resolve) => { resolveInitial = resolve; });
		listQuickSteps
			.mockReturnValueOnce(initialPending)
			.mockResolvedValueOnce([
				...STEPS.map((s) => ({ ...s })),
				{ id: '99', name: 'Archive it', icon: 'Zap', position: 2, actions: [{ type: 'mark_read' }] },
			]);
		render(QuickStepsPage);
		await waitFor(() => expect(listQuickSteps).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Archive it' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(screen.getByText('Archive it')).toBeInTheDocument());

		resolveInitial(STEPS.map((s) => ({ ...s })));
		await new Promise((r) => setTimeout(r, 0));
		expect(screen.getByText('Archive it')).toBeInTheDocument();
		expect(screen.getByText('File receipt')).toBeInTheDocument();
	});

	it('does not announce a save after unmount while the post-save refresh is pending', async () => {
		let resolveRefresh!: (steps: QuickStep[]) => void;
		const refreshPending = new Promise<QuickStep[]>((resolve) => { resolveRefresh = resolve; });
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockReturnValueOnce(refreshPending);
		const { unmount } = render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Archive it' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(listQuickSteps).toHaveBeenCalledTimes(2));

		unmount();
		resolveRefresh(STEPS.map((s) => ({ ...s })));
		await new Promise((r) => setTimeout(r, 0));
		expect(toasts.find((item) => item.message === t('quickSteps.saved', { name: 'Archive it' }))).toBeUndefined();
	});

	it('keeps the row and names the quick step when deletion fails (T34-6)', async () => {
		deleteQuickStep.mockRejectedValueOnce(new Error('upstream detail'));
		render(QuickStepsPage);
		const trigger = await screen.findByTestId('qs-delete-2');
		await fireEvent.click(trigger);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));

		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent(t('quickSteps.delete_failed', { name: 'To team' }));
		expect(alert).toHaveTextContent('To team');
		expect(alert).not.toHaveTextContent('upstream detail');
		expect(screen.getByRole('dialog')).toContainElement(alert);
		expect(screen.getByText('To team')).toBeInTheDocument();
		expect(screen.getByText('File receipt')).toBeInTheDocument();
		expect(screen.queryByText(t('quickSteps.empty'))).not.toBeInTheDocument();
		expect(listQuickSteps).toHaveBeenCalledTimes(1);
		expect(screen.getByTestId('qs-delete-2')).toBeEnabled();
	});

	it('does not delete on cancel or focus movement and returns focus', async () => {
		render(QuickStepsPage);
		const trigger = await screen.findByTestId('qs-delete-2');
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = await screen.findByRole('dialog');
		const cancel = within(dialog).getByRole('button', { name: /^cancel/i });
		cancel.focus();
		expect(deleteQuickStep).not.toHaveBeenCalled();
		await fireEvent.click(cancel);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(deleteQuickStep).not.toHaveBeenCalled();
		await waitFor(() => expect(trigger).toHaveFocus());
	});

	it('shows only a retry path and no empty state when the initial load fails', async () => {
		listQuickSteps.mockRejectedValueOnce(new Error('offline'));
		render(QuickStepsPage);
		const retry = await screen.findByRole('button', { name: /retry|try again|reload|refresh/i });
		expect(screen.queryByText(t('quickSteps.empty'))).not.toBeInTheDocument();
		expect(screen.queryByText('File receipt')).not.toBeInTheDocument();
		await fireEvent.click(retry);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		expect(screen.queryByRole('button', { name: /retry|try again|reload|refresh/i })).not.toBeInTheDocument();
	});

	it('keeps the existing quick steps visible when the post-save refresh fails and retries', async () => {
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockRejectedValueOnce(new Error('refresh offline'));
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());

		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Archive it' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(saveQuickStep).toHaveBeenCalledTimes(1));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(t('quickSteps.refresh_failed'));
		expect(alert).toHaveTextContent(t('quickSteps.saved', { name: 'Archive it' }));
		expect(alert).toHaveTextContent('Archive it');
		expect(within(alert).getByRole('button', { name: /retry|try again|reload|refresh/i })).toBeInTheDocument();
		expect(screen.getByText('File receipt')).toBeInTheDocument();
		expect(screen.getByText('To team')).toBeInTheDocument();
		expect(screen.queryByText(t('quickSteps.empty'))).not.toBeInTheDocument();
		expect(toasts.find((item) => item.message === t('quickSteps.saved', { name: 'Archive it' }))).toBeUndefined();

		listQuickSteps.mockResolvedValueOnce([
			...STEPS.map((s) => ({ ...s })),
			{ id: '99', name: 'Archive it', icon: 'Zap', position: 2, actions: [{ type: 'mark_read' }] },
		]);
		await fireEvent.click(within(alert).getByRole('button', { name: /retry|try again|reload|refresh/i }));
		await waitFor(() => expect(screen.getByText('Archive it')).toBeInTheDocument());
		expect(screen.getByText('File receipt')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(listQuickSteps).toHaveBeenCalledTimes(3);
	});

	it.each([
		{ name: null }, { id: 1 }, { actions: {} }, { actions: [null] }
	])('keeps the last good list read-only after a malformed refresh %#', async fields => {
		listQuickSteps.mockResolvedValueOnce([STEPS[0]])
			.mockResolvedValueOnce([{ ...STEPS[0], ...fields }]);
		render(QuickStepsPage);
		await fireEvent.click(await screen.findByRole('button', { name: t('quickSteps.edit') }));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'File invoice' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(messages.en.invalidList);
		expect(screen.getByText('File receipt')).toBeVisible();
		expect(screen.getByTestId('qs-delete-1')).toBeDisabled();
		await fireEvent.click(within(alert).getByRole('button', { name: t('quickSteps.retry') }));
		expect(await screen.findByTestId('qs-delete-2')).toBeEnabled();
		expect(saveQuickStep).toHaveBeenCalledOnce();
	});

	it('keeps a stale row read-only until retry returns the confirmed edit', async () => {
		const retry = Promise.withResolvers<QuickStep[]>();
		listQuickSteps.mockResolvedValueOnce([{ ...STEPS[0] }])
			.mockRejectedValueOnce(new Error('offline'))
			.mockReturnValueOnce(retry.promise);
		render(QuickStepsPage);
		const edit = await screen.findByRole('button', { name: t('quickSteps.edit') });
		await fireEvent.click(edit);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'File invoice' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(t('quickSteps.refresh_failed'));
		expect(edit).toBeDisabled();
		await fireEvent.click(within(alert).getByRole('button', { name: t('quickSteps.retry') }));
		expect(edit).toBeDisabled();
		expect(screen.getByTestId('qs-delete-1')).toBeDisabled();
		retry.resolve([{ ...STEPS[0], name: 'File invoice' }]);
		await screen.findByText('File invoice');
		await fireEvent.click(screen.getByRole('button', { name: t('quickSteps.edit') }));
		expect(screen.getByLabelText('Name')).toHaveValue('File invoice');
		expect(saveQuickStep).toHaveBeenCalledTimes(1);
	});

	it('keeps the list visible when deletion reconciliation fails and removes the row after retry', async () => {
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockRejectedValueOnce(new Error('refresh offline'));
		render(QuickStepsPage);
		const trigger = await screen.findByTestId('qs-delete-2');
		await fireEvent.click(trigger);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));

		await waitFor(() => expect(deleteQuickStep).toHaveBeenCalledWith('2'));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(t('quickSteps.reconcile_failed'));
		expect(screen.getByTestId('qs-delete-2')).toBeDisabled();
		expect(alert).toHaveTextContent(t('quickSteps.deleted', { name: 'To team' }));
		expect(alert).toHaveTextContent('To team');
		expect(within(alert).getByRole('button', { name: /retry|try again|reload|refresh/i })).toBeInTheDocument();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByText('File receipt')).toBeInTheDocument();
		expect(screen.getByText('To team')).toBeInTheDocument();
		expect(screen.queryByText(t('quickSteps.empty'))).not.toBeInTheDocument();

		listQuickSteps.mockResolvedValueOnce([{ ...STEPS[0] }]);
		await fireEvent.click(within(alert).getByRole('button', { name: /retry|try again|reload|refresh/i }));
		await waitFor(() => expect(screen.queryByText('To team')).not.toBeInTheDocument());
		expect(screen.getByText('File receipt')).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(listQuickSteps).toHaveBeenCalledTimes(3);
	});

	it('hides the first-use empty state when a refresh fails after an empty list loaded', async () => {
		listQuickSteps
			.mockResolvedValueOnce([])
			.mockRejectedValueOnce(new Error('refresh offline'));
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText(t('quickSteps.empty'))).toBeInTheDocument());

		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'First step' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(saveQuickStep).toHaveBeenCalledTimes(1));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(t('quickSteps.refresh_failed'));
		expect(alert).toHaveTextContent(t('quickSteps.saved', { name: 'First step' }));
		expect(screen.queryByText(t('quickSteps.empty'))).not.toBeInTheDocument();

		listQuickSteps.mockResolvedValueOnce([
			{ id: '99', name: 'First step', icon: 'Zap', position: 0, actions: [{ type: 'mark_read' }] },
		]);
		await fireEvent.click(within(alert).getByRole('button', { name: /retry|try again|reload|refresh/i }));
		await waitFor(() => expect(screen.getByText('First step')).toBeInTheDocument());
		expect(screen.queryByText(t('quickSteps.empty'))).not.toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});

	it('hides the empty state while reloading after an initially empty load', async () => {
		let resolveReload!: (steps: QuickStep[]) => void;
		const reloadPending = new Promise<QuickStep[]>((resolve) => { resolveReload = resolve; });
		listQuickSteps.mockResolvedValueOnce([]).mockReturnValueOnce(reloadPending);
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText(t('quickSteps.empty'))).toBeInTheDocument());

		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'First step' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(saveQuickStep).toHaveBeenCalledTimes(1));
		await waitFor(() => expect(listQuickSteps).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByText(t('quickSteps.empty'))).not.toBeInTheDocument());

		resolveReload([
			{ id: '99', name: 'First step', icon: 'Zap', position: 0, actions: [{ type: 'mark_read' }] },
		]);
		await waitFor(() => expect(screen.getByText('First step')).toBeInTheDocument());
		expect(screen.queryByText(t('quickSteps.empty'))).not.toBeInTheDocument();
	});

	it('keeps an unsaved draft when opening another quick step and returning', async () => {
		render(QuickStepsPage);
		await waitFor(() => screen.getByText('File receipt'));
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipt draft' } });
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[1]);
		const confirm = await screen.findByRole('dialog');
		await fireEvent.click(within(confirm).getByRole('button', { name: /stay|keep editing/i }));
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');
		expect(saveQuickStep).not.toHaveBeenCalled();
	});

	it('guards a dirty draft on New and keeps it until explicit discard', async () => {
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		// A clean switch replaces the editor immediately without a dirty prompt.
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[1]);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Name')).toHaveValue('To team');
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Name')).toHaveValue('File receipt');
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipt draft' } });

		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(t('quickSteps.discard_title'));
		await fireEvent.click(within(dialog).getByRole('button', { name: t('quickSteps.stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');

		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		const confirm = await screen.findByRole('dialog');
		await fireEvent.click(within(confirm).getByRole('button', { name: t('quickSteps.discard_changes') }));
		await waitFor(() => expect(screen.getByLabelText('Name')).toHaveValue(''));
		// The new draft baseline is clean, so Cancel exits without another prompt.
		await fireEvent.click(screen.getByRole('button', { name: t('quickSteps.cancel') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByLabelText('Name')).not.toBeInTheDocument();
	});

	it('guards Cancel on a dirty draft and exits immediately when clean', async () => {
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.click(screen.getByRole('button', { name: t('quickSteps.cancel') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByLabelText('Name')).not.toBeInTheDocument();

		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipt draft' } });
		await fireEvent.click(screen.getByRole('button', { name: t('quickSteps.cancel') }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(t('quickSteps.discard_title'));
		await fireEvent.click(within(dialog).getByRole('button', { name: t('quickSteps.stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');

		await fireEvent.click(screen.getByRole('button', { name: t('quickSteps.cancel') }));
		const confirm = await screen.findByRole('dialog');
		await fireEvent.click(within(confirm).getByRole('button', { name: t('quickSteps.discard_changes') }));
		await waitFor(() => expect(screen.queryByLabelText('Name')).not.toBeInTheDocument());
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);
	});

	it('guards dirty route navigation via beforeNavigate and resumes goto on explicit discard', async () => {
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		expect(nav.callbacks).toHaveLength(1);

		const cleanCancel = vi.fn();
		nav.callbacks[0]({
			cancel: cleanCancel,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cleanCancel).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipt draft' } });

		const cancel = vi.fn();
		nav.callbacks[0]({
			cancel,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cancel).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(t('common.unsaved_title'));
		await fireEvent.click(within(dialog).getByRole('button', { name: t('common.unsaved_stay') }));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(nav.goto).not.toHaveBeenCalled();
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');

		const cancelAgain = vi.fn();
		nav.callbacks[0]({
			cancel: cancelAgain,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cancelAgain).toHaveBeenCalledTimes(1);
		const confirm = await screen.findByRole('dialog');
		await fireEvent.click(within(confirm).getByRole('button', { name: t('common.unsaved_leave') }));
		await waitFor(() => expect(nav.goto).toHaveBeenCalledWith('/settings'));
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});

	it('prevents beforeunload while dirty and clears the guard after save or discard', async () => {
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);

		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipt draft' } });
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);

		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(screen.queryByLabelText('Name')).not.toBeInTheDocument());
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);

		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Second draft' } });
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
		await fireEvent.click(screen.getByRole('button', { name: t('quickSteps.cancel') }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: t('quickSteps.discard_changes') }));
		await waitFor(() => expect(screen.queryByLabelText('Name')).not.toBeInTheDocument());
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);
	});

	it('disables and guards new, save, and cancel while a post-delete refresh is pending', async () => {
		let resolveRefresh!: (steps: QuickStep[]) => void;
		const refreshPending = new Promise<QuickStep[]>((resolve) => { resolveRefresh = resolve; });
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockReturnValueOnce(refreshPending);
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipt draft' } });

		await fireEvent.click(screen.getByTestId('qs-delete-2'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: /delete|remove/i }));
		await waitFor(() => expect(deleteQuickStep).toHaveBeenCalledWith('2'));
		await waitFor(() => expect(listQuickSteps).toHaveBeenCalledTimes(2));

		const newBtn = screen.getByTestId('qs-new-btn');
		const saveBtn = screen.getByTestId('qs-save-btn');
		const cancelBtn = screen.getByRole('button', { name: t('quickSteps.cancel') });
		expect(newBtn).toBeDisabled();
		expect(saveBtn).toBeDisabled();
		expect(cancelBtn).toBeDisabled();

		// Guard the handlers too: even a direct invocation must do nothing.
		newBtn.removeAttribute('disabled');
		await fireEvent.click(newBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');
		saveBtn.removeAttribute('disabled');
		await fireEvent.click(saveBtn);
		expect(saveQuickStep).not.toHaveBeenCalled();
		cancelBtn.removeAttribute('disabled');
		await fireEvent.click(cancelBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Name')).toHaveValue('Receipt draft');

		resolveRefresh([{ ...STEPS[0] }]);
		await waitFor(() => expect(screen.queryByText('To team')).not.toBeInTheDocument());
		await waitFor(() => expect(newBtn).toBeEnabled());
		expect(saveBtn).toBeEnabled();
		expect(cancelBtn).toBeEnabled();
	});

	it('gives icon-only remove buttons accessible names', async () => {
		render(QuickStepsPage);
		await waitFor(() => screen.getByTestId('qs-delete-2'));
		expect(screen.getByTestId('qs-delete-2')).toHaveAccessibleName(/(delete|remove).*To team/i);
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[0]);
		const removeButtons = await screen.findAllByTestId(/^qs-remove-action-/);
		expect(removeButtons).toHaveLength(2);
		expect(removeButtons[0]).toHaveAccessibleName('Remove 1: Mark read');
		expect(removeButtons[1]).toHaveAccessibleName('Remove 2: Add category');
		expect(screen.getByLabelText('Action 2 Category (Add category)')).toHaveValue('Receipts');
		await fireEvent.click(removeButtons[0]);
		expect(screen.getByRole('button', { name: 'Remove 1: Add category' })).toBeVisible();
		expect(screen.getByLabelText('Action 1 Category (Add category)')).toHaveValue('Receipts');
	});

	it('does not submit twice while a save is pending', async () => {
		let resolveSave!: (id: string) => void;
		saveQuickStep.mockReturnValueOnce(new Promise<string>((resolve) => {
			resolveSave = resolve;
		}));
		render(QuickStepsPage);
		await waitFor(() => screen.getByTestId('qs-new-btn'));
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Slow save' } });
		const saveButton = screen.getByTestId('qs-save-btn');
		await fireEvent.click(saveButton);
		await fireEvent.click(saveButton);
		await waitFor(() => expect(saveQuickStep).toHaveBeenCalledTimes(1));
		resolveSave('99');
		await waitFor(() => expect(screen.queryByTestId('qs-save-btn')).not.toBeInTheDocument());
	});

	it('disables the editor while saving and preserves edits made during an in-flight save', async () => {
		let resolveSave!: (id: string) => void;
		saveQuickStep.mockReturnValueOnce(new Promise<string>((resolve) => {
			resolveSave = resolve;
		}));
		listQuickSteps
			.mockResolvedValueOnce(STEPS.map((s) => ({ ...s })))
			.mockResolvedValueOnce([
				...STEPS.map((s) => ({ ...s })),
				{ id: '99', name: 'First name', icon: 'Zap', position: 2, actions: [{ type: 'mark_read' }] },
			]);
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		const nameInput = screen.getByLabelText('Name') as HTMLInputElement;
		await fireEvent.input(nameInput, { target: { value: 'First name' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(saveQuickStep).toHaveBeenCalledTimes(1));

		const editorFieldset = nameInput.closest('fieldset');
		expect(editorFieldset).not.toBeNull();
		expect(editorFieldset).toBeDisabled();
		expect(nameInput).toBeDisabled();
		expect(screen.getByTestId('qs-save-btn')).toBeDisabled();
		expect(screen.getByTestId('qs-add-action')).toBeDisabled();

		// Simulate an edit arriving after submission while the save is in flight.
		// The newer draft must survive a successful save instead of being cleared.
		editorFieldset!.removeAttribute('disabled');
		await fireEvent.input(nameInput, { target: { value: 'Newer name' } });

		resolveSave('99');
		await waitFor(() => expect(listQuickSteps).toHaveBeenCalledTimes(2));
		await waitFor(() =>
			expect(toasts.find((item) => item.message === t('quickSteps.saved', { name: 'First name' }))).toBeDefined()
		);
		expect(screen.getByLabelText('Name')).toHaveValue('Newer name');
		expect(screen.getByTestId('qs-save-btn')).toBeEnabled();
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
	});

	it('disables and guards new, edit, and delete actions while a save is pending', async () => {
		let resolveSave!: (id: string) => void;
		saveQuickStep.mockReturnValueOnce(new Promise<string>((resolve) => {
			resolveSave = resolve;
		}));
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Slow save' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(saveQuickStep).toHaveBeenCalledTimes(1));

		const newBtn = screen.getByTestId('qs-new-btn');
		const editBtn = screen.getAllByRole('button', { name: /edit/i })[0];
		const deleteBtn = screen.getByTestId('qs-delete-2');
		expect(newBtn).toBeDisabled();
		expect(editBtn).toBeDisabled();
		expect(deleteBtn).toBeDisabled();

		// Guard the handlers too: even a direct invocation must not replace the draft.
		newBtn.removeAttribute('disabled');
		await fireEvent.click(newBtn);
		expect(screen.getByLabelText('Name')).toHaveValue('Slow save');
		editBtn.removeAttribute('disabled');
		await fireEvent.click(editBtn);
		expect(screen.getByLabelText('Name')).toHaveValue('Slow save');
		deleteBtn.removeAttribute('disabled');
		await fireEvent.click(deleteBtn);
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

		resolveSave('99');
		await waitFor(() => expect(screen.queryByTestId('qs-save-btn')).not.toBeInTheDocument());
	});

	it('does not wipe a newly opened draft when an in-flight save completes', async () => {
		let resolveSave!: (id: string) => void;
		saveQuickStep.mockReturnValueOnce(new Promise<string>((resolve) => {
			resolveSave = resolve;
		}));
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Save me' } });
		await fireEvent.click(screen.getAllByRole('button', { name: /edit/i })[1]);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(saveQuickStep).toHaveBeenCalledTimes(1));
		await fireEvent.click(within(dialog).getByRole('button', { name: t('quickSteps.discard_changes') }));
		await waitFor(() => expect(screen.getByLabelText('Name')).toHaveValue('To team'));

		resolveSave('99');
		await new Promise((r) => setTimeout(r, 0));
		expect(screen.getByLabelText('Name')).toHaveValue('To team');
		expect(listQuickSteps).toHaveBeenCalledTimes(1);
		expect(toasts.find((item) => item.message === t('quickSteps.saved', { name: 'Save me' }))).toBeUndefined();
	});

	it('does not refresh the list after unmount while saveQuickStep is pending', async () => {
		let resolveSave!: (id: string) => void;
		saveQuickStep.mockReturnValueOnce(new Promise<string>((resolve) => {
			resolveSave = resolve;
		}));
		const { unmount } = render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Archive it' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		await waitFor(() => expect(saveQuickStep).toHaveBeenCalledTimes(1));
		expect(listQuickSteps).toHaveBeenCalledTimes(1);

		unmount();
		resolveSave('99');
		await new Promise((r) => setTimeout(r, 0));
		expect(listQuickSteps).toHaveBeenCalledTimes(1);
		expect(toasts.find((item) => item.message === t('quickSteps.saved', { name: 'Archive it' }))).toBeUndefined();
	});

	it('shows each quick step action target in its row', async () => {
		render(QuickStepsPage);
		await waitFor(() => expect(screen.getByText('File receipt')).toBeInTheDocument());
		const receiptRow = screen.getByText('File receipt').closest('li');
		expect(receiptRow).toHaveTextContent('Receipts');
		const teamRow = screen.getByText('To team').closest('li');
		expect(teamRow).toHaveTextContent('team@corp.test');
		await fireEvent.click(within(teamRow!).getByRole('button', { name: 'Edit' }));
		expect(screen.getByLabelText('Action 1 Recipient address (Forward to)')).toHaveValue('team@corp.test');
	});

	it('moves actions with their targets and saves in the displayed order', async () => {
		render(QuickStepsPage);
		await fireEvent.click((await screen.findAllByRole('button', { name: 'Edit' }))[0]);
		await fireEvent.click(screen.getByRole('button', { name: 'Move Action 2: Add category up' }));
		expect(screen.getByLabelText('Action 1 Category (Add category)')).toHaveValue('Receipts');
		expect(screen.getByRole('button', { name: 'Move Action 1: Add category down' })).toHaveFocus();
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		expect(saveQuickStep).toHaveBeenCalledExactlyOnceWith({
			id: '1', name: 'File receipt', icon: 'FileText',
			actions: [{ type: 'categorize', params: { category: 'Receipts' } }, { type: 'mark_read', params: {} }]
		});
	});

	it('rejects duplicate drafts, duplicate actions and additions past the action limit', async () => {
		render(QuickStepsPage);
		await screen.findByText('File receipt');
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: ' FILE  receipt ' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		expect(screen.getByRole('alert')).toHaveTextContent(messages.en.duplicateName);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Triage' } });
		const add = screen.getByTestId('qs-add-action');
		await fireEvent.click(add);
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		expect(screen.getByRole('alert')).toHaveTextContent(messages.en.duplicateAction);
		for (let i = 2; i <= limits.actions; i++) await fireEvent.click(add);
		expect(add).toBeDisabled();
		expect(screen.getAllByRole('combobox')).toHaveLength(limits.actions);
		expect(saveQuickStep).not.toHaveBeenCalled();
	});

	it('requires a new forwarding decision after cancel, recipient edits and failed saves', async () => {
		saveQuickStep.mockRejectedValueOnce(new Error('unavailable'));
		render(QuickStepsPage);
		await fireEvent.click((await screen.findAllByRole('button', { name: 'Edit' }))[1]);
		const save = screen.getByTestId('qs-save-btn');
		const dialog = () => screen.getByRole('dialog', { name: messages.en.review });
		const approve = () => within(dialog()).getByRole('button', { name: messages.en.approve });
		await fireEvent.click(save);
		expect(dialog()).toHaveTextContent('team@corp.test');
		const previous = approve();
		await fireEvent.click(within(dialog()).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(save);
		previous.click();
		expect(saveQuickStep).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog()).getByRole('button', { name: 'Cancel' }));
		const address = screen.getByLabelText('Action 1 Recipient address (Forward to)');
		await fireEvent.input(address, { target: { value: 'desk@example.test' } });
		await fireEvent.click(save);
		expect(dialog()).toHaveTextContent('desk@example.test');
		expect(saveQuickStep).not.toHaveBeenCalled();
		await fireEvent.click(approve());
		expect(await screen.findByRole('alert')).toHaveTextContent(messages.en.saveFailed('To team'));
		await fireEvent.click(save);
		expect(saveQuickStep).toHaveBeenCalledTimes(1);
		await fireEvent.click(approve());
		expect(saveQuickStep).toHaveBeenCalledTimes(2);
		expect(saveQuickStep).toHaveBeenLastCalledWith({
			id: '2', icon: 'Forward', name: 'To team',
			actions: [{ type: 'forward_to', params: { address: 'desk@example.test' } }]
		});
	});

	it('refuses to save if the recipient changes while the review is open', async () => {
		render(QuickStepsPage);
		await fireEvent.click((await screen.findAllByRole('button', { name: 'Edit' }))[1]);
		const address = screen.getByLabelText('Action 1 Recipient address (Forward to)');
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		address.closest('fieldset')?.removeAttribute('disabled');
		await fireEvent.input(address, { target: { value: 'changed@example.test' } });
		expect(screen.getByRole('dialog')).toHaveTextContent('team@corp.test');
		await fireEvent.click(screen.getByRole('button', { name: messages.en.approve }));
		expect(saveQuickStep).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		expect(screen.getByRole('dialog')).toHaveTextContent('changed@example.test');
	});

	it('saves only capability-approved pins in order and resets to the account defaults', async () => {
		render(QuickStepsPage);
		const button = (name: string) => screen.getByRole('button', { name });
		expect(screen.queryByRole('button', { name: 'Pin Tasks' })).toBeNull();
		await fireEvent.click(button('Pin Contacts'));
		expect(button('Unpin Contacts')).toHaveFocus();
		await fireEvent.click(button('Move Contacts up'));
		await fireEvent.click(button('Move Contacts up'));
		expect(button('Move Contacts up')).toBeDisabled();
		expect(button('Move Contacts down')).toHaveFocus();
		expect(localStorage.getItem(pinKey)).toBe('["contacts","compose","calendar"]');
		await fireEvent.click(button('Unpin Contacts'));
		expect(localStorage.getItem(pinKey)).toBe('["compose","calendar"]');
		await fireEvent.click(button('Unpin Calendar'));
		await fireEvent.click(button(messages.en.reset));
		expect(localStorage.getItem(pinKey)).toBe('["compose","calendar"]');
		expect(saveQuickStep).not.toHaveBeenCalled();
	});

	it('previews signature markup as inert text and clears it without a write', async () => {
		const { container } = render(QuickStepsPage);
		const input = screen.getByLabelText(messages.en.sample);
		const sample = '<img src="http://example.test/image">';
		await fireEvent.input(input, { target: { value: sample } });
		expect(screen.getByText(sample)).toBeVisible();
		expect(container.querySelector('img')).toBeNull();
		expect(screen.getByText(messages.en.unsafeLink)).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: messages.en.clear }));
		expect(input).toHaveValue('');
		expect(screen.queryByText(sample)).toBeNull();
		expect(saveQuickStep).not.toHaveBeenCalled();
	});

	it('preserves the draft when authentication refreshes for the same owner', async () => {
		render(QuickStepsPage);
		await screen.findByText('File receipt');
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipts' } });
		authResolution.set({ state: 'authenticated', attempt: 2, user: { ...actor } });
		await tick();
		expect(screen.getByLabelText('Name')).toHaveValue('Receipts');
		expect(dispatchBeforeUnload().defaultPrevented).toBe(true);
		expect(listQuickSteps).toHaveBeenCalledTimes(1);
	});

	it('keeps the draft through a language switch and withdraws it when authentication ends', async () => {
		render(QuickStepsPage);
		await screen.findByText('File receipt');
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Receipts' } });
		for (const language of ['zh', 'de'] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByDisplayValue('Receipts')).toBeVisible();
			expect(screen.getByText(messages[language].sampleHint)).toBeVisible();
		}
		authenticated.set(false);
		await tick();
		expect(screen.queryByDisplayValue('Receipts')).toBeNull();
		expect(screen.queryByText('File receipt')).toBeNull();
		expect(screen.queryByTestId('qs-new-btn')).toBeNull();
		expect(listQuickSteps).toHaveBeenCalledTimes(1);
	});

	it.each(['auth', 'session', 'abort'] as const)('retires the entire editor and review on %s rotation', async change => {
		const controller = new AbortController();
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(controller.signal);
		render(QuickStepsPage);
		await fireEvent.input(screen.getByLabelText(messages.en.sample), { target: { value: 'Private signature' } });
		await fireEvent.click((await screen.findAllByRole('button', { name: 'Edit' }))[1]);
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Private draft' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		const approve = screen.getByRole('button', { name: messages.en.approve });
		listQuickSteps.mockResolvedValue([]);
		if (change === 'auth') authGeneration.update(n => n + 1);
		else if (change === 'session') jmapSession.update(value => value && { ...value });
		else controller.abort();
		approve.click();
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('To team')).toBeNull();
		expect(screen.queryByDisplayValue('Private draft')).toBeNull();
		expect(screen.queryByDisplayValue('Private signature')).toBeNull();
		expect(dispatchBeforeUnload().defaultPrevented).toBe(false);
		expect(saveQuickStep).not.toHaveBeenCalled();
		if (change === 'abort') expect(screen.queryByTestId('qs-new-btn')).toBeNull();
		else expect(await screen.findByText(t('quickSteps.empty'))).toBeVisible();
	});

	it('ignores a save completion after a new auth generation has loaded', async () => {
		let finish!: (id: string) => void;
		saveQuickStep.mockReturnValueOnce(new Promise<string>(resolve => { finish = resolve; }));
		render(QuickStepsPage);
		await screen.findByText('File receipt');
		await fireEvent.click(screen.getByTestId('qs-new-btn'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Old draft' } });
		await fireEvent.click(screen.getByTestId('qs-save-btn'));
		expect(saveQuickStep).toHaveBeenCalledTimes(1);
		listQuickSteps.mockResolvedValue([]);
		authGeneration.update(n => n + 1);
		await screen.findByText(t('quickSteps.empty'));
		finish('99');
		await tick();
		expect(listQuickSteps).toHaveBeenCalledTimes(2);
		expect(toasts).toHaveLength(0);
	});
});

import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { createRawSnippet, tick, type ComponentProps } from 'svelte';
import OfficeWorkspaceShell from './OfficeWorkspaceShell.svelte';

type Props = ComponentProps<typeof OfficeWorkspaceShell>;
const mine = { ownedByMe: true, holderName: 'Sam' };
const children = createRawSnippet(() => ({
	render: () => '<textarea aria-label="Document text">Private draft</textarea>',
}));

function openWorkspace(overrides: Partial<Props> = {}) {
	const handlers = {
		onSave: vi.fn(), onVersionHistory: vi.fn(), onExport: vi.fn(),
		onOpenDesktop: vi.fn(), onRelease: vi.fn(), onReconnect: vi.fn(),
	};
	const props: Props = {
		title: 'Quarterly review', family: 'word', baseVersionId: 21, revoked: false,
		coAuthors: [{ id: 1, name: 'Alex Kim' }, { id: 2, name: 'Jo Chen' }],
		children, ...handlers, ...overrides,
	};
	return { ...render(OfficeWorkspaceShell, { props }), ...handlers };
}

const button = (name: string) => screen.getByRole('button', { name });
const editor = () => screen.getByRole('textbox', { name: 'Document text' });

// jsdom does not synthesize the native button click after keyboard activation.
async function activate(target: HTMLElement, key: 'Enter' | ' ') {
	expect(target).toBeInstanceOf(HTMLButtonElement);
	target.focus();
	expect(target).toHaveFocus();
	if (!await fireEvent.keyDown(target, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(target, { key })) return;
	await fireEvent.click(target);
}

describe('OfficeWorkspaceShell', () => {
	it.each([
		['word', 'DOCX'], ['sheet', 'XLSX'], ['presentation', 'PPTX'],
	] as const)('wraps the %s editor with its Drive pin and co-authors', (family, badge) => {
		openWorkspace({ family });
		expect(screen.getByRole('heading', { name: 'Quarterly review' })).toBeVisible();
		expect(screen.getByText(badge)).toBeVisible();
		expect(screen.getByText(/Pinned Drive version/)).toHaveTextContent('Pinned Drive version 21');
		expect(screen.getByText('No checkout')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Release checkout' })).toBeNull();
		const authors = within(screen.getByRole('list', { name: 'Co-authors' }));
		expect(authors.getByRole('listitem', { name: 'Alex Kim' })).toHaveTextContent('AK');
		expect(authors.getByRole('listitem', { name: 'Jo Chen' })).toHaveTextContent('JC');
		expect(editor()).toHaveValue('Private draft');
		expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite');
	});

	it.each([0, -1, 2.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1])(
		'refuses to mount or dispatch against invalid version %s', (baseVersionId) => {
			openWorkspace({ baseVersionId });
			expect(screen.getByRole('alert')).toHaveTextContent('invalid Drive version');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByRole('textbox')).toBeNull();
		},
	);

	it.each(['unknown', 'constructor'])('blocks an unsupported editor family %s at a valid pin', async family => {
		const { rerender, onSave } = openWorkspace();
		const pending = Promise.withResolvers<void>();
		onSave.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Save new version'));
		await rerender({ family: family as Props['family'] });
		expect(screen.getByRole('alert')).toHaveTextContent('Unsupported document format');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ family: 'word' });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(button('Save new version')).toBeEnabled();
	});

	it('requires explicit ownership to write or release a checkout', async () => {
		const { rerender, onRelease, onSave } = openWorkspace({ checkout: mine });
		await fireEvent.click(button('Release checkout'));
		await rerender({ checkout: { ownedByMe: 'false' as unknown as boolean, holderName: 'Jo' } });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Release checkout' })).toBeNull();
		expect(button('Save new version')).toBeDisabled();
		expect(button('Open in desktop app')).toBeDisabled();
		await fireEvent.click(button('Save new version'));
		expect(onSave).not.toHaveBeenCalled();
		expect(onRelease).not.toHaveBeenCalled();
	});

	it('roves through the toolbar and dispatches every action against the same pin', async () => {
		const { onSave, onVersionHistory, onExport, onOpenDesktop } = openWorkspace();
		const bar = screen.getByRole('toolbar', { name: 'Document actions' });
		const save = within(bar).getByRole('button', { name: 'Save new version' });
		expect(save).toHaveAttribute('tabindex', '0');
		expect(button('Version history')).toHaveAttribute('tabindex', '-1');
		await activate(save, 'Enter');
		expect(screen.getByRole('status')).toHaveTextContent('New version saved.');
		await fireEvent.keyDown(save, { key: 'ArrowRight' });
		expect(button('Version history')).toHaveFocus();
		await activate(button('Version history'), ' ');
		await fireEvent.keyDown(button('Version history'), { key: 'End' });
		expect(button('Open in desktop app')).toHaveFocus();
		await activate(button('Open in desktop app'), 'Enter');
		await fireEvent.keyDown(button('Open in desktop app'), { key: 'ArrowLeft' });
		expect(button('Export')).toHaveFocus();
		await activate(button('Export'), ' ');
		for (const callback of [onSave, onVersionHistory, onExport, onOpenDesktop]) {
			expect(callback).toHaveBeenCalledExactlyOnceWith(21);
		}
		expect(screen.getByText(/Pinned Drive version/)).toHaveTextContent('21');
	});

	it('blocks duplicate saves, keeps failure details private and permits retry', async () => {
		const { onSave } = openWorkspace();
		const save = button('Save new version');
		const pending = Promise.withResolvers<void>();
		onSave.mockReturnValueOnce(pending.promise);
		await fireEvent.click(save);
		expect(save).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('Saving new version');
		await fireEvent.click(save);
		expect(onSave).toHaveBeenCalledOnce();
		pending.reject(new Error('Private server detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Check version history');
		expect(screen.queryByText(/Private server detail/)).toBeNull();
		await fireEvent.click(save);
		expect(onSave).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('New version saved.');
	});

	it('traps focus, cancels with Escape and releases only on confirmation', async () => {
		const { onRelease, rerender } = openWorkspace({ checkout: mine });
		const trigger = button('Release checkout');
		expect(trigger).toHaveAttribute('aria-haspopup', 'dialog');
		await activate(trigger, ' ');
		const dialog = screen.getByRole('dialog', { name: 'Release checkout?' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(dialog).toHaveFocus();
		await fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
		const confirm = within(dialog).getByRole('button', { name: 'Release checkout' });
		expect(confirm).toHaveFocus();
		await fireEvent.keyDown(confirm, { key: 'Escape' });
		expect(trigger).toHaveFocus();
		expect(onRelease).not.toHaveBeenCalled();
		await activate(trigger, 'Enter');
		await activate(within(screen.getByRole('dialog')).getByRole('button', { name: 'Release checkout' }), ' ');
		expect(onRelease).toHaveBeenCalledExactlyOnceWith(21);
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({ checkout: null });
		expect(screen.getByText('No checkout')).toBeVisible();
		expect(trigger).not.toBeInTheDocument();
	});

	it('requires a fresh release confirmation when the editor family changes at the same pin', async () => {
		const { rerender, onRelease } = openWorkspace({ checkout: mine });
		await fireEvent.click(button('Release checkout'));
		expect(screen.getByRole('dialog')).toBeVisible();
		const releaseSheet = vi.fn();
		await rerender({ family: 'sheet', onRelease: releaseSheet });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onRelease).not.toHaveBeenCalled();
		expect(releaseSheet).not.toHaveBeenCalled();
		await fireEvent.click(button('Release checkout'));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Release checkout' }));
		expect(releaseSheet).toHaveBeenCalledExactlyOnceWith(21);
	});

	it('closes a stale release prompt and gates edits after checkout ownership changes', async () => {
		const { rerender, onSave, onOpenDesktop, onRelease } = openWorkspace({ checkout: mine });
		await fireEvent.click(button('Release checkout'));
		await rerender({ checkout: { ownedByMe: false, holderName: 'Alex Kim' } });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByText('Alex Kim')).toBeVisible();
		expect(screen.getByText('Read only')).toBeVisible();
		// jsdom stores the inert property without reflecting it to an attribute.
		expect(editor().parentElement?.inert).toBe(true);
		for (const name of ['Save new version', 'Open in desktop app']) {
			expect(button(name)).toBeDisabled();
			await fireEvent.click(button(name));
		}
		expect(button('Version history')).toHaveAttribute('tabindex', '0');
		expect(onSave).not.toHaveBeenCalled();
		expect(onOpenDesktop).not.toHaveBeenCalled();
		expect(onRelease).not.toHaveBeenCalled();
	});

	it('uses the accessible preview in read-only mode and requires an export grant', async () => {
		const preview = createRawSnippet(() => ({ render: () => '<p>Review copy</p>' }));
		const { onVersionHistory } = openWorkspace({ readOnly: true, checkout: mine, preview, onExport: undefined });
		expect(screen.getByText('Review copy')).toBeVisible();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(button('Save new version')).toBeDisabled();
		expect(button('Release checkout')).toBeDisabled();
		expect(button('Export')).toBeDisabled();
		await activate(button('Version history'), 'Enter');
		expect(onVersionHistory).toHaveBeenCalledExactlyOnceWith(21);
	});

	it('retains the draft offline and waits for the host to confirm connectivity', async () => {
		const { rerender, onReconnect } = openWorkspace({ checkout: mine });
		await fireEvent.input(editor(), { target: { value: 'Local edits' } });
		await rerender({ offline: true });
		expect(screen.getByText(/Offline/)).toHaveAttribute('aria-live', 'polite');
		for (const name of ['Save new version', 'Version history', 'Export', 'Open in desktop app', 'Release checkout']) {
			expect(button(name)).toBeDisabled();
		}
		await activate(button('Reconnect'), 'Enter');
		expect(onReconnect).toHaveBeenCalledExactlyOnceWith();
		expect(button('Save new version')).toBeDisabled();
		await rerender({ offline: false });
		expect(button('Save new version')).toBeEnabled();
		expect(screen.queryByText(/Offline/)).toBeNull();
		expect(editor()).toHaveValue('Local edits');
	});

	it('keeps desktop handoff unavailable through reconnect retries until the host confirms it is online', async () => {
		const { rerender, onReconnect, onOpenDesktop, onSave } = openWorkspace({ offline: true });
		const retry = button('Reconnect');
		const desktop = button('Open in desktop app');
		onReconnect.mockRejectedValueOnce(new Error('No connection')).mockResolvedValueOnce(undefined);
		await activate(retry, 'Enter');
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not reconnect. Try again.');
		expect(retry).toBeEnabled();
		expect(desktop).toBeDisabled();

		await activate(retry, ' ');
		expect(await screen.findByText('Reconnect requested.')).toHaveAttribute('role', 'status');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(onReconnect.mock.calls).toEqual([[], []]);
		expect(desktop).toBeDisabled();
		await fireEvent.click(desktop);
		expect(onOpenDesktop).not.toHaveBeenCalled();

		await rerender({ offline: false });
		expect(retry).not.toBeInTheDocument();
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		await activate(desktop, 'Enter');
		expect(onOpenDesktop).toHaveBeenCalledExactlyOnceWith(21);
		expect(screen.getByRole('status')).toHaveTextContent('Sent to the desktop app.');
		expect(onSave).not.toHaveBeenCalled();
	});

	it('unmounts the editor, metadata and pending confirmation on revocation', async () => {
		const { rerender, container, onRelease } = openWorkspace({ checkout: mine });
		const draft = editor();
		await activate(button('Release checkout'), 'Enter');
		await rerender({ revoked: true });
		expect(screen.getByRole('alert')).toHaveTextContent('Access revoked');
		expect(draft).not.toBeInTheDocument();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/Quarterly review|Alex Kim|Private draft|Pinned Drive version/);
		expect(onRelease).not.toHaveBeenCalled();
	});

	it('never constructs the editor when access is already revoked', () => {
		const mount = vi.fn(() => ({ render: () => '<p>Private content</p>' }));
		openWorkspace({ revoked: true, offline: true, children: createRawSnippet(mount) });
		expect(mount).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toHaveTextContent('Access revoked');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('clears the old editor and ignores its pending save when Drive changes the pin', async () => {
		const { rerender, onSave } = openWorkspace();
		const prior = Promise.withResolvers<void>();
		onSave.mockReturnValueOnce(prior.promise);
		const draft = editor();
		await fireEvent.click(button('Save new version'));
		await rerender({ baseVersionId: 22 });
		expect(draft).not.toBeInTheDocument();
		prior.resolve();
		await tick();
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		await fireEvent.click(button('Save new version'));
		expect(onSave).toHaveBeenNthCalledWith(1, 21);
		expect(onSave).toHaveBeenNthCalledWith(2, 22);
	});

	it('ignores a late rejection after reauthorization, even for the same version', async () => {
		const { rerender, onSave } = openWorkspace();
		const prior = Promise.withResolvers<void>();
		onSave.mockReturnValueOnce(prior.promise);
		await fireEvent.click(button('Save new version'));
		await rerender({ revoked: true });
		await rerender({ revoked: false });
		await fireEvent.click(button('Save new version'));
		prior.reject(new Error('Expired session'));
		await prior.promise.catch(() => undefined);
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('New version saved.');
	});
});

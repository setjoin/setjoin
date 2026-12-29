import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale, switchLocale, t } from '$lib/i18n';
import DriveApp from './DriveApp.svelte';
import { uploadOrchestrator } from '$lib/drive/uploadOrchestrator.svelte';
import { DriveError, type PutVersionResult } from '$lib/drive/api';

const api = vi.hoisted(() => ({
	listSpaces: vi.fn(), tree: vi.fn(), listVersions: vi.fn(), officeChoices: vi.fn(),
	history: vi.fn().mockRejectedValue({ status: 404 }),
	officeLaunch: vi.fn(), uploadFile: vi.fn(), setLabel: vi.fn(), removeLabel: vi.fn(), createBranch: vi.fn(),
	lockFile: vi.fn().mockResolvedValue({ status: 'acquired' }), unlockFile: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('$lib/drive/api', async (original) => ({
	...await original<typeof import('$lib/drive/api')>(), ...api,
	listBranches: async () => [], listWatches: async () => [],
	changes: async () => ({ changed: [], newState: 2 }),
}));
vi.mock('$lib/drive/upload', async (original) => ({
	...await original<typeof import('$lib/drive/upload')>(), uploadFile: api.uploadFile,
}));
vi.mock('$lib/jmap/websocket', () => ({ subscribeEvent: () => () => {} }));

afterEach(() => {
	vi.unstubAllGlobals();
	setLocale('en');
	vi.clearAllMocks();
	uploadOrchestrator.uploads = [];
});

// jsdom dispatches key events but omits native button activation.
async function activate(button: HTMLElement, key: 'Enter' | ' ' = 'Enter') {
	expect(button).toBeInstanceOf(HTMLButtonElement);
	button.focus();
	expect(button).toHaveFocus();
	if (!await fireEvent.keyDown(button, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(button, { key })) return;
	await fireEvent.click(button);
}

const receipt = { versionId: 22, headVersionId: 22, branchId: null, conflict: false, wormPending: false };

async function openFile(name: string, fileFamily: string, overlay: boolean, gxp = false, localOpenAllowed = false) {
	vi.stubGlobal('matchMedia', (query: string) => ({ matches: overlay && query.includes('1279'), addEventListener: vi.fn(), removeEventListener: vi.fn() }));
	const capabilities = ['traverse', 'list_children', 'read_metadata', 'modify_content', 'download', 'preview'];
	api.listSpaces.mockResolvedValue([{ id: 7, name: 'Product', classification: gxp ? 'gxp' : 'regular', role: 'manager', usedBytes: 0, quotaBytes: 4096, changeSeq: 2, rootCapabilities: capabilities }]);
	api.tree.mockResolvedValue([{ id: 12, spaceId: 7, parentId: null, kind: 'file', name, headVersionId: 21, branchCount: 0, lock: null, capabilities }]);
	api.listVersions.mockResolvedValue([{ id: 21, labels: [], branchId: null, size: 12, createdAt: '2024-06-15T10:00:00Z' }]);
	api.officeChoices.mockResolvedValue({ fileFamily, localOpenAllowed, choices: [{ fileFamily, mode: 'edit_online', providerId: fileFamily, available: true }] });
	render(DriveApp);
	const trigger = await screen.findByRole('button', { name });
	await activate(trigger, overlay ? ' ' : 'Enter');
	return trigger;
}

async function open(name: string, fileFamily: string, family: string, overlay: boolean, gxp = false, localOpenAllowed = false) {
	const trigger = await openFile(name, fileFamily, overlay, gxp, localOpenAllowed);
	const pane = await screen.findByRole(overlay ? 'dialog' : 'complementary', { name: 'Version history · ' + family + ' · ' + name });
	const controls = within(pane);
	if (overlay) {
		expect(pane).toHaveFocus();
		await fireEvent.keyDown(pane, { key: 'Tab' });
		const first = controls.getByRole('button', { name: 'Check out' });
		expect(first).toHaveFocus();
		await fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
		const last = Array.from(pane.querySelectorAll('a,button')).at(-1)!;
		expect(last).toHaveFocus();
		await fireEvent.keyDown(last, { key: 'Tab' });
		expect(first).toHaveFocus();
	}
	if (!overlay) expect(controls.getByRole('heading', { name: family + ' · ' + name })).toHaveFocus();
	const launch = await controls.findByRole('button', { name: 'Edit in ' + fileFamily });
	expect(launch).toHaveAccessibleDescription(family + ' · ' + name + ' Opens the editor in a new tab.');
	const save = controls.getByRole('button', { name: 'Save a new version from a file' });
	const row = await controls.findByRole('listitem', { name: 'Version 21' });
	expect(row).toHaveAttribute('aria-current', 'true');
	expect(launch.compareDocumentPosition(save) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
	expect(save.compareDocumentPosition(row) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
	expect(controls.queryByRole('alert')).toBeNull();
	const polite = controls.getByRole('status');
	expect(polite).toHaveAttribute('aria-live', 'polite');
	expect(polite).toHaveAttribute('aria-atomic', 'true');
	expect(polite.textContent).toBe('');
	async function pick() {
		const input = pane.querySelector<HTMLInputElement>('input[type=file]')!;
		const click = vi.spyOn(input, 'click');
		await activate(save, ' ');
		expect(click).toHaveBeenCalledOnce();
		click.mockRestore();
		await fireEvent.change(input, { target: { files: [new File(['data'], name)] } });
	}
	async function exit() {
		await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
		expect(pane).not.toBeInTheDocument();
		expect(trigger).toHaveFocus();
		expect(screen.getByText('Editing options closed for ' + name + '.')).toHaveAttribute('aria-live', 'polite');
	}
	return { launch, save, pick, exit, polite, controls, trigger };
}

describe('Office entry in Drive', () => {
	it.each([true, false])('settles history when a save supersedes the initial version list (refresh succeeds: %s)', async success => {
		const initial = Promise.withResolvers<unknown[]>();
		api.listVersions.mockReturnValueOnce(initial.promise);
		await openFile('Draft.docx', 'word', false);
		expect(api.listVersions).toHaveBeenCalledOnce();
		const updated = { id: 22, labels: [], branchId: null, size: 12, createdAt: '2024-06-15T10:00:00Z' };
		if (!success) api.listVersions.mockRejectedValueOnce(new Error('offline'));
		api.listVersions.mockResolvedValueOnce([updated]);
		api.uploadFile.mockResolvedValueOnce(receipt);
		const input = document.querySelector<HTMLInputElement>('.vd__file-input')!;
		await fireEvent.change(input, { target: { files: [new File(['data'], 'Draft.docx')] } });
		if (!success) await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
		await screen.findByRole('listitem', { name: 'Version 22' });
		initial.resolve([]);
		await initial.promise;
		await tick();
		expect(screen.getByRole('listitem', { name: 'Version 22' })).toBeInTheDocument();
		expect(api.uploadFile).toHaveBeenCalledOnce();
	});

	it.each([401, 403])('closes the protected viewer when history returns %s', async status => {
		const pending = Promise.withResolvers<never>();
		api.history.mockReturnValueOnce(pending.promise);
		const { controls } = await open('Private.docx', 'word', 'Word document (DOCX)', false, true);
		await fireEvent.click(controls.getByRole('button', { name: t('drive.version.view') }));
		const viewer = await screen.findByRole('dialog', { name: 'Private.docx' });
		pending.reject({ status });
		await vi.waitFor(() => expect(viewer).not.toBeInTheDocument());
		expect(screen.queryByText('Private.docx')).toBeNull();
	});

	it.each([
		['en', 'Word document (DOCX)', 'Edit in word', 'Opens the editor in a new tab.', 'Open in Writer', 'Opens the desktop editor.', 'Tab and Shift+Tab', 'Editing options closed for Draft.docx.'],
		['zh', 'Word 文档 (DOCX)', '使用 word 编辑', '在新标签页中打开编辑器。', '使用 Writer 打开', '打开桌面编辑器。', '按 Tab 或 Shift+Tab', '已关闭 Draft.docx 的编辑选项。'],
		['de', 'Word-Dokument (DOCX)', 'In word bearbeiten', 'Öffnet den Editor in einem neuen Tab.', 'In Writer öffnen', 'Öffnet den Desktop-Editor.', 'Mit Tab und Umschalt+Tab', 'Bearbeitungsoptionen für Draft.docx geschlossen.'],
	] as const)('names the web and authorized Electron handoffs in %s', async (locale, family, web, webHint, local, localHint, keys, closed) => {
		await switchLocale(locale);
		const openOffice = vi.fn().mockResolvedValue(undefined);
		vi.stubGlobal('setjoinNative', {
			capabilities: ['driveMirror'],
			driveMirror: { version: 3, officeChoices: async () => [{ id: 'libreoffice', label: 'Writer' }], openOffice },
		});
		const trigger = await openFile('Draft.docx', 'word', false, false, true);
		const context = family + ' · Draft.docx';
		expect(screen.getByRole('heading', { name: context, level: 2 })).toHaveAccessibleDescription(expect.stringContaining(keys));
		expect(await screen.findByRole('button', { name: web })).toHaveAccessibleDescription(context + ' ' + webHint);
		const desktop = await screen.findByRole('button', { name: local });
		expect(desktop).toHaveAccessibleDescription(context + ' ' + localHint);
		expect(api.officeChoices).toHaveBeenCalledWith(12, 'electron');
		await activate(desktop, ' ');
		expect(openOffice).toHaveBeenCalledWith(7, 12, 'libreoffice');
		expect(desktop).toHaveFocus();
		await fireEvent.keyDown(desktop, { key: 'Escape' });
		expect(trigger).toHaveFocus();
		expect(screen.getByText(closed)).toHaveAttribute('aria-live', 'polite');
	});

	it('keeps a save conflict visible through a failed desktop launch and a successful retry', async () => {
		const openOffice = vi.fn().mockRejectedValueOnce(new Error('Offline')).mockResolvedValueOnce(undefined);
		vi.stubGlobal('setjoinNative', {
			capabilities: ['driveMirror'],
			driveMirror: { version: 3, officeChoices: async () => [{ id: 'libreoffice', label: 'Writer' }], openOffice },
		});
		const { launch, save, pick, controls, polite } = await open('Draft.docx', 'word', 'Word document (DOCX)', false, false, true);
		const desktop = await controls.findByRole('button', { name: 'Open in Writer' });
		api.uploadFile.mockRejectedValueOnce({ status: 409 });
		await pick();
		await vi.waitFor(() => expect(polite).toHaveTextContent('Version conflict'));
		expect(uploadOrchestrator.uploads).toHaveLength(0);

		api.officeLaunch.mockRejectedValueOnce({ status: 403 });
		await activate(launch);
		expect(launch).toHaveAccessibleDescription(/You do not have permission/);
		expect(save).toHaveAccessibleDescription(/Version conflict/);

		await activate(desktop, 'Enter');
		expect(await controls.findByRole('alert')).toHaveTextContent('The desktop editor could not be opened.');
		expect(desktop).toHaveAccessibleDescription(/desktop editor could not be opened/);
		expect(launch).toHaveAccessibleDescription('Word document (DOCX) · Draft.docx Opens the editor in a new tab.');
		expect(save).toHaveAccessibleDescription(/Version conflict/);
		expect(polite).toHaveTextContent('Review the versions before saving again.');

		await activate(desktop, ' ');
		await vi.waitFor(() => expect(controls.queryByRole('alert')).toBeNull());
		expect(desktop).toHaveFocus();
		expect(desktop).not.toHaveAccessibleDescription(/could not be opened/);
		expect(polite).toHaveTextContent('Version conflict');
		expect(save).toHaveAccessibleDescription(/Review the versions before saving again/);
		expect(openOffice.mock.calls).toEqual([[7, 12, 'libreoffice'], [7, 12, 'libreoffice']]);
		expect(api.uploadFile).toHaveBeenCalledOnce();
	});

	it('DOCX · Word inline entry, denied launch, label keyboard handling, save and return', async () => {
		const { launch, save, pick, controls, polite, exit } = await open('Draft.docx', 'word', 'Word document (DOCX)', false);
		api.officeLaunch.mockRejectedValue({ status: 403 });
		await activate(launch);
		const urgent = controls.getByRole('alert');
		expect(urgent).toHaveTextContent('You do not have permission');
		expect(launch).toHaveFocus();
		expect(launch).toHaveAccessibleDescription(/You do not have permission/);
		expect(save).not.toHaveAccessibleDescription(/permission/);
		const changed = vi.fn();
		const observer = new MutationObserver(changed);
		observer.observe(urgent, { subtree: true, childList: true, characterData: true });
		await activate(launch);
		expect(controls.getByRole('alert')).toBe(urgent);
		expect(changed).not.toHaveBeenCalled();
		expect(observer.takeRecords()).toHaveLength(0);
		observer.disconnect();
		expect(api.officeLaunch).toHaveBeenCalledTimes(2);
		await activate(controls.getByRole('button', { name: 'Add label' }));
		const field = controls.getByRole('textbox', { name: 'Add label · Version 21' });
		expect(field).toHaveFocus();
		expect(field).toHaveAccessibleDescription(/Enter saves the label. Escape cancels./);
		await fireEvent.input(field, { target: { value: 'Review' } });
		await fireEvent.keyDown(field, { key: 'Enter', isComposing: true });
		expect(api.setLabel).not.toHaveBeenCalled();
		expect(polite.textContent).toBe('');
		await fireEvent.keyDown(field, { key: 'Escape' });
		expect(controls.getByRole('button', { name: 'Add label' })).toHaveFocus();
		const pending = Promise.withResolvers<PutVersionResult>();
		api.uploadFile.mockReturnValueOnce(pending.promise);
		await pick();
		expect(save).toHaveAccessibleDescription(/Saving version/);
		expect(save).toHaveAttribute('aria-disabled', 'true');
		expect(polite.textContent).toBe('');
		expect(controls.queryByRole('alert')).toBeNull();
		pending.resolve(receipt);
		await vi.waitFor(() => expect(polite).toHaveTextContent('Version saved.'));
		expect(save).toHaveFocus();
		expect(save).toHaveAccessibleDescription(/Version saved/);
		expect(uploadOrchestrator.uploads).toHaveLength(0);
		changed.mockClear();
		observer.observe(polite, { subtree: true, childList: true, characterData: true });
		await activate(controls.getByRole('button', { name: 'Add label' }));
		const draft = controls.getByRole('textbox', { name: 'Add label · Version 21' });
		await fireEvent.input(draft, { target: { value: 'Test' } });
		await fireEvent.keyDown(draft, { key: 'Escape' });
		expect(changed).not.toHaveBeenCalled();
		expect(observer.takeRecords()).toHaveLength(0);
		observer.disconnect();
		await exit();
	});

	it('XLSX · Excel overlay, expired session, conflict and return', async () => {
		const { launch, save, pick, polite, exit, controls } = await open('Budget.XLSX', 'sheet', 'Excel workbook (XLSX)', true);
		api.officeLaunch.mockRejectedValue({ status: 401 });
		await activate(launch);
		expect(controls.getByRole('alert')).toHaveTextContent('Your session has expired');
		expect(launch).toHaveFocus();
		api.uploadFile.mockRejectedValueOnce({ status: 409 });
		await pick();
		await vi.waitFor(() => expect(polite).toHaveTextContent('Version conflict'));
		expect(save).toHaveAccessibleDescription(/Review the versions before saving again/);
		expect(save).toHaveFocus();
		expect(screen.queryByRole('alert')).toBeNull();
		await exit();
	});

	it('PPTX · PowerPoint entry, rejected launch, failed save, quiet change note and return', async () => {
		const { launch, save, pick, controls, polite, exit } = await open('Talk.pptx', 'presentation', 'PowerPoint presentation (PPTX)', true, true);
		api.officeLaunch.mockRejectedValue({ status: 403 });
		await activate(launch);
		expect(controls.getByRole('alert')).toHaveTextContent('You do not have permission');
		expect(save).toHaveAccessibleDescription(/Change note \(required in this space\)/);
		await pick();
		const prompt = screen.getByRole('dialog', { name: 'Change note' });
		await fireEvent.keyDown(prompt, { key: 'Tab', shiftKey: true });
		expect(within(prompt).getByRole('button', { name: 'Cancel' })).toHaveFocus();
		await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
		expect(save).toHaveFocus();
		expect(api.uploadFile).not.toHaveBeenCalled();
		api.uploadFile.mockRejectedValueOnce({ status: 500 }).mockResolvedValueOnce(receipt);
		for (const attempt of [1, 2]) {
			await pick();
			const field = screen.getByRole('textbox', { name: /Change note/ });
			expect(field).toHaveAccessibleDescription('Recorded in the tamper-evident audit trail');
			const urgent = controls.getByRole('alert');
			const previous = urgent.textContent;
			await fireEvent.input(field, { target: { value: 'Review' } });
			expect(urgent.textContent).toBe(previous);
			expect(polite.textContent).toBe('');
			await activate(screen.getByRole('button', { name: 'Save with change note' }));
			if (attempt === 1) {
				await vi.waitFor(() => expect(controls.getByRole('alert')).toHaveTextContent('Upload failed'));
				expect(save).toHaveAccessibleDescription(/Upload failed/);
			}
			expect(save).toHaveFocus();
		}
		await vi.waitFor(() => expect(polite).toHaveTextContent('Version saved with change note.'));
		expect(screen.queryByRole('alert')).toBeNull();
		await exit();
	});

	it('announces label changes politely without adding them to the Save description', async () => {
		const { controls, save, polite } = await open('Draft.docx', 'word', 'Word document (DOCX)', false);
		const context = 'Word document (DOCX) · Draft.docx';
		api.listVersions.mockResolvedValueOnce([{ id: 21, labels: ['Review'], branchId: null, size: 12, createdAt: '2024-06-15T10:00:00Z' }]);
		await activate(controls.getByRole('button', { name: 'Add label' }));
		const field = controls.getByRole('textbox', { name: 'Add label · Version 21' });
		await fireEvent.input(field, { target: { value: 'Review' } });
		expect(polite.textContent).toBe('');
		await fireEvent.keyDown(field, { key: 'Enter' });
		await vi.waitFor(() => expect(polite).toHaveTextContent('Label added.'));
		expect(save).toHaveAccessibleDescription(context);
		await activate(await controls.findByRole('button', { name: 'Remove label Review' }));
		await vi.waitFor(() => expect(polite).toHaveTextContent('Label removed.'));
		expect(save).toHaveAccessibleDescription(context);
		expect(controls.queryByRole('alert')).toBeNull();
	});

	it('keeps focus on the same button while changing checkout mode, then closes to the file', async () => {
		const { controls, trigger, polite } = await open('Mode.docx', 'word', 'Word document (DOCX)', false);
		const mode = controls.getByRole('button', { name: 'Check out' });
		for (const label of ['Check in', 'Check out', 'Check in']) {
			await activate(mode, ' ');
			expect(mode).toHaveAccessibleName(label);
			expect(mode).toHaveFocus();
			expect(polite.textContent).toBe('');
		}
		await activate(controls.getByRole('button', { name: 'Close' }));
		expect(trigger).toHaveFocus();
	});

	it('keeps a late refusal from interrupting the return to the file list', async () => {
		const { launch, exit, trigger } = await open('Pending.docx', 'word', 'Word document (DOCX)', false);
		const pending = Promise.withResolvers<never>();
		api.officeLaunch.mockReturnValueOnce(pending.promise);
		await activate(launch);
		expect(launch).toHaveAttribute('aria-disabled', 'true');
		await exit();
		pending.reject({ status: 403 });
		await pending.promise.catch(() => undefined);
		expect(trigger).toHaveFocus();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('describes a hard lock, returns on cancellation and confirms a branch save', async () => {
		const { save, pick, polite, exit } = await open('Locked.docx', 'word', 'Word document (DOCX)', true);
		const locked = new DriveError({ status: 423, code: 'BZ149', detail: 'internal', extensions: {} });
		api.uploadFile.mockRejectedValueOnce(locked).mockRejectedValueOnce(locked).mockResolvedValueOnce(receipt);
		api.createBranch.mockResolvedValueOnce({ branchId: 55 });
		await pick();
		const label = 'Save as a branch instead';
		const dialog = await screen.findByRole('dialog', { name: label });
		await activate(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(save).toHaveFocus();
		expect(api.createBranch).not.toHaveBeenCalled();
		await pick();
		const confirm = await screen.findByRole('button', { name: label });
		expect(confirm).toHaveAccessibleDescription(/Another user has this checked out/);
		await activate(confirm);
		await vi.waitFor(() => expect(polite).toHaveTextContent('Saved to a new branch.'));
		expect(save).toHaveFocus();
		expect(screen.queryByRole('alert')).toBeNull();
		await exit();
	});

	it.each([
		[401, 'Change note'],
		[403, 'Save as a branch instead'],
	] as const)('dismisses the active save prompt on a background history %s', async (status, name) => {
		const history = Promise.withResolvers<never>();
		api.history.mockReturnValueOnce(history.promise);
		const { pick } = await open('Private.docx', 'word', 'Word document (DOCX)', true, status === 401);
		if (status === 403) {
			api.uploadFile.mockRejectedValueOnce(new DriveError({ status: 423, code: 'BZ149', detail: 'locked', extensions: {} }));
		}
		await pick();
		expect(await screen.findByRole('dialog', { name })).toHaveFocus();
		history.reject({ status });
		await vi.waitFor(() => expect(screen.queryAllByRole('dialog')).toHaveLength(0));
		expect(document.activeElement).toHaveAccessibleName('Close');
		expect(document.activeElement).toHaveAccessibleDescription(screen.getByRole('alert').textContent!);
		expect(api.createBranch).not.toHaveBeenCalled();
	});

	it('focuses the described error control when revoked access removes the trigger', async () => {
		const { trigger, pick } = await open('Private.docx', 'word', 'Word document (DOCX)', true);
		api.uploadFile.mockRejectedValueOnce({ status: 403 });
		await pick();
		expect(await screen.findByRole('alert')).toHaveTextContent('You do not have permission');
		expect(trigger).not.toBeInTheDocument();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(document.activeElement).toHaveAccessibleName('Close');
		expect(document.activeElement).toHaveAccessibleDescription(/You do not have permission/);
	});
});

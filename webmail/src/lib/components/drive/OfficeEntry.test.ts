import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { setLocale, switchLocale } from '$lib/i18n';
import DriveApp from './DriveApp.svelte';
import { uploadOrchestrator } from '$lib/drive/uploadOrchestrator.svelte';
import type { PutVersionResult } from '$lib/drive/api';

const api = vi.hoisted(() => ({
	listSpaces: vi.fn(), tree: vi.fn(), listVersions: vi.fn(), officeChoices: vi.fn(),
	officeLaunch: vi.fn(), uploadFile: vi.fn(), setLabel: vi.fn(),
}));
vi.mock('$lib/drive/api', async (original) => ({
	...await original<typeof import('$lib/drive/api')>(), ...api,
	listBranches: async () => [], listWatches: async () => [],
	history: vi.fn().mockRejectedValue({ status: 404 }),
	changes: async () => ({ changed: [], newState: 2 }),
}));
vi.mock('$lib/drive/upload', async (original) => ({
	...await original<typeof import('$lib/drive/upload')>(), uploadFile: api.uploadFile,
}));
vi.mock('$lib/drive/locks.svelte', () => ({
	driveLocks: { openForEdit: vi.fn(), close: vi.fn(), mode: null },
}));
vi.mock('$lib/jmap/websocket', () => ({ subscribeEvent: () => () => {} }));

afterEach(() => {
	vi.unstubAllGlobals();
	setLocale('en');
	vi.clearAllMocks();
	uploadOrchestrator.uploads = [];
});

// jsdom dispatches key events but omits native button activation.
async function enter(button: HTMLElement) {
	button.focus();
	expect(button).toHaveFocus();
	if (await fireEvent.keyDown(button, { key: 'Enter' })) await fireEvent.click(button);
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
	await enter(trigger);
	return trigger;
}

async function open(name: string, fileFamily: string, family: string, overlay: boolean, gxp = false) {
	const trigger = await openFile(name, fileFamily, overlay, gxp);
	const pane = await screen.findByRole(overlay ? 'dialog' : 'complementary', { name: 'Version history · ' + family + ' · ' + name });
	const controls = within(pane);
	if (overlay) {
		expect(pane).toHaveFocus();
		await fireEvent.keyDown(pane, { key: 'Tab' });
		expect(pane.querySelector('button')).toHaveFocus();
	}
	if (!overlay) expect(controls.getByRole('heading', { name: family + ' · ' + name })).toHaveFocus();
	const launch = await controls.findByRole('button', { name: 'Edit in ' + fileFamily });
	expect(launch).toHaveAccessibleDescription(family + ' · ' + name + ' Opens the editor in a new tab.');
	const save = controls.getByRole('button', { name: 'Save a new version from a file' });
	const row = await controls.findByRole('listitem', { name: 'Version 21' });
	expect(row).toHaveAttribute('aria-current', 'true');
	expect(launch.compareDocumentPosition(save) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
	expect(save.compareDocumentPosition(row) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
	const urgent = pane.querySelector('[aria-live="assertive"]')!;
	const polite = pane.querySelector('[aria-live="polite"]')!;
	async function pick() {
		const input = pane.querySelector<HTMLInputElement>('input[type=file]')!;
		const click = vi.spyOn(input, 'click');
		await enter(save);
		expect(click).toHaveBeenCalledOnce();
		click.mockRestore();
		await fireEvent.change(input, { target: { files: [new File(['data'], name)] } });
	}
	async function exit() {
		await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
		expect(pane).not.toBeInTheDocument();
		expect(trigger).toHaveFocus();
	}
	return { launch, save, pick, exit, urgent, polite, controls };
}

describe('Office entry in Drive', () => {
	it.each([
		['zh', 'Word 文档 (DOCX)', '使用 word 编辑', '在新标签页中打开编辑器。', '使用 Writer 打开', '打开桌面编辑器。'],
		['de', 'Word-Dokument (DOCX)', 'In word bearbeiten', 'Öffnet den Editor in einem neuen Tab.', 'In Writer öffnen', 'Öffnet den Desktop-Editor.'],
	] as const)('names the web and authorized Electron handoffs in %s', async (locale, family, web, webHint, local, localHint) => {
		await switchLocale(locale);
		const openOffice = vi.fn().mockResolvedValue(undefined);
		vi.stubGlobal('setjoinNative', {
			capabilities: ['driveMirror'],
			driveMirror: { version: 3, officeChoices: async () => [{ id: 'libreoffice', label: 'Writer' }], openOffice },
		});
		const trigger = await openFile('Draft.docx', 'word', false, false, true);
		const context = family + ' · Draft.docx';
		expect(await screen.findByRole('button', { name: web })).toHaveAccessibleDescription(context + ' ' + webHint);
		const desktop = await screen.findByRole('button', { name: local });
		expect(desktop).toHaveAccessibleDescription(context + ' ' + localHint);
		expect(api.officeChoices).toHaveBeenCalledWith(12, 'electron');
		await enter(desktop);
		expect(openOffice).toHaveBeenCalledWith(7, 12, 'libreoffice');
		await fireEvent.keyDown(desktop, { key: 'Escape' });
		expect(trigger).toHaveFocus();
	});

	it('DOCX · Word inline entry, denied launch, label keyboard handling, save and return', async () => {
		const { launch, pick, controls, urgent, polite, exit } = await open('Draft.docx', 'word', 'Word document (DOCX)', false);
		api.officeLaunch.mockRejectedValue({ status: 403 });
		await enter(launch);
		expect(urgent).toHaveTextContent('You do not have permission');
		const changed = vi.fn();
		const observer = new MutationObserver(changed);
		observer.observe(urgent, { subtree: true, childList: true, characterData: true });
		await enter(launch);
		expect(changed).not.toHaveBeenCalled();
		expect(observer.takeRecords()).toHaveLength(0);
		observer.disconnect();
		expect(api.officeLaunch).toHaveBeenCalledTimes(2);
		await enter(controls.getByRole('button', { name: 'Add label' }));
		const field = controls.getByRole('textbox', { name: 'Add label · Version 21' });
		expect(field).toHaveFocus();
		await fireEvent.input(field, { target: { value: 'Review' } });
		expect(polite.textContent).toBe('');
		await fireEvent.keyDown(field, { key: 'Escape' });
		expect(controls.getByRole('button', { name: 'Add label' })).toHaveFocus();
		const pending = Promise.withResolvers<PutVersionResult>();
		api.uploadFile.mockReturnValueOnce(pending.promise);
		await pick();
		expect(polite).toHaveTextContent('Saving version');
		expect(urgent.textContent).toBe('');
		pending.resolve(receipt);
		await vi.waitFor(() => expect(polite).toHaveTextContent('Version saved.'));
		expect(uploadOrchestrator.uploads).toHaveLength(0);
		await exit();
	});

	it('XLSX · Excel overlay, expired session, conflict and return', async () => {
		const { launch, pick, urgent, exit } = await open('Budget.XLSX', 'sheet', 'Excel workbook (XLSX)', true);
		api.officeLaunch.mockRejectedValue({ status: 401 });
		await enter(launch);
		expect(urgent).toHaveTextContent('Your session has expired');
		api.uploadFile.mockRejectedValueOnce({ status: 409 });
		await pick();
		await vi.waitFor(() => expect(urgent).toHaveTextContent('Version conflict'));
		expect(screen.queryByRole('alert')).toBeNull();
		await exit();
	});

	it('PPTX · PowerPoint entry, rejected launch, failed save, quiet change note and return', async () => {
		const { launch, save, pick, urgent, polite, exit } = await open('Talk.pptx', 'presentation', 'PowerPoint presentation (PPTX)', true, true);
		api.officeLaunch.mockRejectedValue({ status: 403 });
		await enter(launch);
		expect(urgent).toHaveTextContent('You do not have permission');
		api.uploadFile.mockRejectedValueOnce({ status: 500 }).mockResolvedValueOnce(receipt);
		for (const attempt of [1, 2]) {
			await pick();
			const field = screen.getByRole('textbox', { name: /Change note/ });
			const previous = urgent.textContent;
			await fireEvent.input(field, { target: { value: 'Review' } });
			expect(urgent.textContent).toBe(previous);
			expect(polite.textContent).toBe('');
			await enter(screen.getByRole('button', { name: 'Save with change note' }));
			if (attempt === 1) await vi.waitFor(() => expect(urgent).toHaveTextContent('Upload failed'));
			expect(save).toHaveFocus();
		}
		await vi.waitFor(() => expect(polite).toHaveTextContent('Version saved with change note.'));
		await exit();
	});
});

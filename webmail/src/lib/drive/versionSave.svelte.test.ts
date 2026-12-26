import { describe, it, expect, vi, beforeEach } from 'vitest';
import { VersionSaveFlow, type VersionSaveDeps } from './versionSave.svelte';
import { DriveError, type DriveNode, type PutVersionResult } from './api';

const createBranch = vi.fn();
const uploadFile = vi.fn();
const uploadOrchestratorStart = vi.fn();
const uploadOrchestratorRemove = vi.fn();

vi.mock('./api', async () => {
	const actual = await vi.importActual<typeof import('./api')>('./api');
	return {
		...actual,
		createBranch: (...a: unknown[]) => createBranch(...a),
	};
});

vi.mock('./upload', async () => {
	const actual = await vi.importActual<typeof import('./upload')>('./upload');
	return {
		...actual,
		uploadFile: (...a: unknown[]) => uploadFile(...a),
	};
});

vi.mock('./uploadOrchestrator.svelte', async () => {
	const actual = await vi.importActual<typeof import('./uploadOrchestrator.svelte')>('./uploadOrchestrator.svelte');
	return {
		...actual,
		uploadOrchestrator: {
			start: (...a: unknown[]) => uploadOrchestratorStart(...a),
			remove: (...a: unknown[]) => uploadOrchestratorRemove(...a),
		},
	};
});

const RESULT: PutVersionResult = { versionId: 1, conflict: false, branchId: null, headVersionId: 1, wormPending: false };

function file(name: string): File {
	return new File([new Uint8Array(10)], name);
}

function node(overrides: Partial<DriveNode> = {}): DriveNode {
	return { id: 42, name: 'a.txt', kind: 'file', headVersionId: 5, ...overrides } as DriveNode;
}

function makeDeps(overrides: Partial<VersionSaveDeps> = {}) {
	return {
		getSpaceId: () => 1,
		getSelectedFile: () => node(),
		isGxpSpace: () => false,
		startNewUpload: vi.fn(),
		onHeadChanged: vi.fn(),
		onAccessLost: vi.fn(),
		onSessionExpired: vi.fn(),
		refreshSelectedFile: vi.fn(),
		onWormPending: vi.fn(),
		onError: vi.fn(),
		onStatus: vi.fn(),
		...overrides,
	};
}

describe('VersionSaveFlow', () => {
	beforeEach(() => {
		createBranch.mockReset().mockResolvedValue({ branchId: 7 });
		uploadFile.mockReset().mockResolvedValue(RESULT);
		uploadOrchestratorStart.mockReset().mockResolvedValue({ ok: true, id: 'u1', result: RESULT });
		uploadOrchestratorRemove.mockReset();
	});

	it('handleFilePicked: non-gxp space starts the upload directly, no note prompt', () => {
		const deps = makeDeps({ isGxpSpace: () => false });
		const flow = new VersionSaveFlow(deps);

		flow.handleFilePicked([file('a.txt'), file('b.txt')]);

		expect(deps.startNewUpload).toHaveBeenCalledTimes(2);
		expect(flow.showChangeNote).toBe(false);
		expect(flow.pendingGxpUpload).toBeNull();
	});

	it('handleFilePicked: gxp space holds the files and opens the note prompt', () => {
		const deps = makeDeps({ isGxpSpace: () => true });
		const flow = new VersionSaveFlow(deps);
		const files = [file('a.txt')];

		flow.handleFilePicked(files);

		expect(deps.startNewUpload).not.toHaveBeenCalled();
		expect(flow.showChangeNote).toBe(true);
		expect(flow.pendingGxpUpload).toEqual({ kind: 'new', files });
	});

	it('requestUploadNewVersion: gxp space holds the file and opens the note prompt instead of saving', () => {
		const deps = makeDeps({ isGxpSpace: () => true });
		const flow = new VersionSaveFlow(deps);
		const f = file('v2.txt');

		flow.requestUploadNewVersion(f);

		expect(uploadOrchestratorStart).not.toHaveBeenCalled();
		expect(flow.showChangeNote).toBe(true);
		expect(flow.pendingGxpUpload).toEqual({ kind: 'version', file: f });
	});

	it('submitChangeNote: "new" kind starts every held file with the note, then clears the prompt', async () => {
		const deps = makeDeps({ isGxpSpace: () => true });
		const flow = new VersionSaveFlow(deps);
		const files = [file('a.txt'), file('b.txt')];
		flow.handleFilePicked(files);

		await flow.submitChangeNote('QA-1234 sign-off');

		expect(deps.startNewUpload).toHaveBeenCalledWith(files[0], 'QA-1234 sign-off');
		expect(deps.startNewUpload).toHaveBeenCalledWith(files[1], 'QA-1234 sign-off');
		expect(flow.pendingGxpUpload).toBeNull();
		expect(flow.showChangeNote).toBe(false);
	});

	it('submitChangeNote: "version" kind runs the held save-new-version with the note', async () => {
		const deps = makeDeps({ isGxpSpace: () => true });
		const flow = new VersionSaveFlow(deps);
		const f = file('v2.txt');
		flow.requestUploadNewVersion(f);

		await flow.submitChangeNote('change note');

		expect(uploadOrchestratorStart).toHaveBeenCalledWith(1, 42, f, expect.objectContaining({ note: 'change note' }), expect.any(Function));
		expect(deps.onHeadChanged).toHaveBeenCalledWith(RESULT.headVersionId);
		expect(deps.refreshSelectedFile).toHaveBeenCalled();
	});

	it('cancelChangeNote: drops the held upload without starting anything', () => {
		const deps = makeDeps({ isGxpSpace: () => true });
		const flow = new VersionSaveFlow(deps);
		flow.handleFilePicked([file('a.txt')]);

		flow.cancelChangeNote();

		expect(deps.startNewUpload).not.toHaveBeenCalled();
		expect(flow.showChangeNote).toBe(false);
		expect(flow.pendingGxpUpload).toBeNull();
	});

	it('handleUploadNewVersion: BZ149 hard lock drops the tray entry and offers save-as-branch instead of erroring', async () => {
		const lockErr = new DriveError({ status: 423, code: 'BZ149', detail: 'locked', extensions: { holderId: 9 } });
		uploadOrchestratorStart.mockResolvedValueOnce({ ok: false, id: 'u1', error: lockErr });
		const deps = makeDeps();
		const flow = new VersionSaveFlow(deps);
		const f = file('v2.txt');

		await flow.handleUploadNewVersion(f);

		expect(uploadOrchestratorRemove).toHaveBeenCalledWith('u1');
		expect(flow.saveAsBranchPrompt).toEqual({ file: f, nodeId: 42, holderLabel: '#9' });
		expect(deps.onError).not.toHaveBeenCalled();
		expect(deps.onStatus).toHaveBeenLastCalledWith({ message: 'drive.office.conflict', urgent: true });
	});

	it('handleUploadNewVersion: a non-BZ149 failure surfaces the mapped error banner, no branch offer', async () => {
		const err = new DriveError({ status: 500, code: 'BZ999', detail: 'boom' });
		uploadOrchestratorStart.mockResolvedValueOnce({ ok: false, id: 'u1', error: err });
		const deps = makeDeps();
		const flow = new VersionSaveFlow(deps);

		await flow.handleUploadNewVersion(file('v2.txt'));

		expect(flow.saveAsBranchPrompt).toBeNull();
		expect(deps.onError).toHaveBeenCalled();
	});

	it('handleUploadNewVersion: success reloads versions + listing and surfaces worm-pending', async () => {
		const deps = makeDeps();
		const flow = new VersionSaveFlow(deps);

		await flow.handleUploadNewVersion(file('v2.txt'));

		expect(deps.onWormPending).toHaveBeenCalledWith(RESULT);
		expect(deps.onHeadChanged).toHaveBeenCalledWith(RESULT.headVersionId);
		expect(deps.refreshSelectedFile).toHaveBeenCalled();
	});

	it('announces a saved conflict separately from success before refreshing', async () => {
		const deps = makeDeps();
		uploadOrchestratorStart.mockResolvedValueOnce({ ok: true, id: 'u1', result: { ...RESULT, conflict: true } });
		await new VersionSaveFlow(deps).handleUploadNewVersion(file('Budget.xlsx'));
		expect(deps.onStatus).toHaveBeenCalledTimes(2);
		expect(deps.onStatus).toHaveBeenNthCalledWith(1, { message: 'drive.office.saving', saving: true });
		expect(deps.onStatus).toHaveBeenNthCalledWith(2, { message: 'drive.office.fork', urgent: true });
	});

	it.each([false, true])('uses the main head for a replay (conflict %s)', async (conflict) => {
		const current = node();
		const deps = makeDeps({
			getSelectedFile: () => current,
			onHeadChanged: head => { current.headVersionId = head ?? undefined; },
		});
		const flow = new VersionSaveFlow(deps);
		uploadOrchestratorStart.mockResolvedValueOnce({ ok: true, id: 'u1', result: {
			...RESULT, versionId: 7, headVersionId: 9, replayed: true, conflict,
		} });
		await flow.handleUploadNewVersion(file('Draft.docx'));
		expect(deps.onStatus).toHaveBeenLastCalledWith(conflict
			? { message: 'drive.version.conflictReplay', urgent: true }
			: { message: 'drive.version.replayed' });
		await flow.handleUploadNewVersion(file('Draft.docx'));
		expect(uploadOrchestratorStart.mock.calls[1][3].baseVersionId).toBe(9);
	});

	it.each([401, 403, 404, 504])('handles upload failure %s without announcing success', async (status) => {
		const deps = makeDeps();
		const error = { status };
		uploadOrchestratorStart.mockResolvedValueOnce({ ok: false, id: 'u1', error });
		await new VersionSaveFlow(deps).handleUploadNewVersion(file('Draft.docx'));
		if (status === 401) expect(deps.onSessionExpired).toHaveBeenCalledOnce();
		else if (status === 504) {
			expect(deps.onError).toHaveBeenCalledWith('drive.errors.unknownOutcome');
			expect(deps.refreshSelectedFile).toHaveBeenCalledOnce();
		} else expect(deps.onAccessLost).toHaveBeenCalledWith(error);
		expect(deps.onHeadChanged).not.toHaveBeenCalled();
		expect(deps.onStatus).toHaveBeenCalledTimes(1);
	});

	it('ignores a late rejection after the author selects another file', async () => {
		let current = node();
		const deps = makeDeps({ getSelectedFile: () => current });
		uploadOrchestratorStart.mockResolvedValueOnce({ ok: false, id: 'u1', error: { status: 403 } });
		const saving = new VersionSaveFlow(deps).handleUploadNewVersion(file('Draft.docx'));
		current = node({ id: 43 });
		await saving;
		expect(deps.onError).not.toHaveBeenCalled();
		expect(deps.onStatus).toHaveBeenCalledTimes(1);
	});

	it('confirmSaveAsBranch: creates a branch, re-saves onto it, and refreshes versions + listing', async () => {
		const deps = makeDeps();
		const flow = new VersionSaveFlow(deps);
		const lockErr = new DriveError({ status: 423, code: 'BZ149', detail: 'locked', extensions: { holderId: 9 } });
		uploadOrchestratorStart.mockResolvedValueOnce({ ok: false, id: 'u1', error: lockErr });
		const f = file('v2.txt');
		await flow.handleUploadNewVersion(f, 'Review');
		expect(flow.saveAsBranchPrompt).not.toBeNull();

		await flow.confirmSaveAsBranch();

		expect(createBranch).toHaveBeenCalledWith(42, expect.any(String), 5);
		expect(uploadFile).toHaveBeenCalledWith(1, 42, f, expect.objectContaining({ branchId: 7, note: 'Review' }));
		expect(deps.onStatus).toHaveBeenLastCalledWith({ message: 'drive.office.branch' });
		expect(flow.saveAsBranchPrompt).toBeNull();
		expect(deps.onHeadChanged).toHaveBeenCalledWith(RESULT.headVersionId);
		expect(deps.refreshSelectedFile).toHaveBeenCalled();
	});

	it('confirmSaveAsBranch: a stale prompt (selection moved to a different file) is dropped silently', async () => {
		const deps = makeDeps({ getSelectedFile: () => node({ id: 999 }) });
		const flow = new VersionSaveFlow(deps);
		flow.saveAsBranchPrompt = { file: file('v2.txt'), nodeId: 42, holderLabel: '#9' };

		await flow.confirmSaveAsBranch();

		expect(createBranch).not.toHaveBeenCalled();
		expect(flow.saveAsBranchPrompt).toBeNull();
	});

	it('dismissSaveAsBranch: clears the prompt', () => {
		const deps = makeDeps();
		const flow = new VersionSaveFlow(deps);
		flow.saveAsBranchPrompt = { file: file('v2.txt'), nodeId: 42, holderLabel: '' };

		flow.dismissSaveAsBranch();

		expect(flow.saveAsBranchPrompt).toBeNull();
	});
});

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import VersionDrawer from './VersionDrawer.svelte';
import type { DriveNode, DriveVersion, DriveBranch } from '$lib/drive/api';
import { driveWatches } from '$lib/drive/watches.svelte';

const listBranches = vi.fn();
const history = vi.fn();
const officeChoices = vi.fn();
const officeLaunch = vi.fn();
const setLabel = vi.fn();
const setVersionDeleteProtection = vi.fn();
const removeLabel = vi.fn();
const setWatch = vi.fn();
const removeWatch = vi.fn();
const listWatches = vi.fn();

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		listBranches: (...a: unknown[]) => listBranches(...a),
		history: (...a: unknown[]) => history(...a),
		officeChoices: (...a: unknown[]) => officeChoices(...a),
		officeLaunch: (...a: unknown[]) => officeLaunch(...a),
		setLabel: (...a: unknown[]) => setLabel(...a),
		setVersionDeleteProtection: (...a: unknown[]) => setVersionDeleteProtection(...a),
		removeLabel: (...a: unknown[]) => removeLabel(...a),
		setWatch: (...a: unknown[]) => setWatch(...a),
		removeWatch: (...a: unknown[]) => removeWatch(...a),
		listWatches: (...a: unknown[]) => listWatches(...a),
	};
});

const openForEdit = vi.fn();
const checkOut = vi.fn();
const closeLock = vi.fn();
let mockMode: 'soft' | 'hard' | null = null;

vi.mock('$lib/drive/locks.svelte', () => ({
	driveLocks: {
		get mode() {
			return mockMode;
		},
		openForEdit: (...a: unknown[]) => {
			// Mirrors the real store's escalation-only rule: an existing 'hard'
			// hold is never silently downgraded by a routine soft (re-)open.
			if (mockMode === null) mockMode = 'soft';
			return openForEdit(...a);
		},
		checkOut: (...a: unknown[]) => {
			mockMode = 'hard';
			return checkOut(...a);
		},
		close: (...a: unknown[]) => {
			mockMode = null;
			return closeLock(...a);
		},
	},
}));

const nativeOffice = vi.hoisted(() => ({
	enabled: false,
	choices: vi.fn(),
	open: vi.fn(),
}));

vi.mock('$lib/native', () => ({
	hasCapability: () => nativeOffice.enabled,
	getNative: () => ({
		driveMirror: {
			version: 3,
			officeChoices: (...a: unknown[]) => nativeOffice.choices(...a),
			openOffice: (...a: unknown[]) => nativeOffice.open(...a),
		},
	}),
}));

function node(overrides: Partial<DriveNode> = {}): DriveNode {
	return { id: 5, parentId: null, kind: 'file', name: 'report.xlsx', branchCount: 1, lock: null, headVersionId: 20, ...overrides };
}

function version(overrides: Partial<DriveVersion> = {}): DriveVersion {
	return {
		id: 20,
		parentVersionId: 19,
		conflictOf: null,
		sha256: 'x',
		size: 1024,
		author: 1,
		previewStatus: 'none',
		createdAt: '2026-07-10T00:00:00Z',
		branchId: null,
		labels: [],
		...overrides,
	};
}

function branch(overrides: Partial<DriveBranch> = {}): DriveBranch {
	return {
		id: 3,
		name: 'budget-redo',
		status: 'open',
		autoCreated: false,
		headVersionId: 21,
		forkedFromVersionId: 19,
		createdBy: 1,
		createdAt: '2026-07-09T00:00:00Z',
		resolvedBy: null,
		resolvedAt: null,
		ffEligible: true,
		...overrides,
	};
}

const noop = vi.fn();

describe('VersionDrawer — P4 lanes + labels', () => {
	beforeEach(() => {
		listBranches.mockReset();
		history.mockReset();
		setLabel.mockReset();
		setVersionDeleteProtection.mockReset();
		removeLabel.mockReset();
		setWatch.mockReset();
		removeWatch.mockReset();
		listWatches.mockReset();
		listWatches.mockResolvedValue([]); // driveWatches store's mount-time load()
		history.mockRejectedValue(new Error('history unavailable'));
		officeChoices.mockReset();
		officeLaunch.mockReset();
		officeChoices.mockRejectedValue({ status: 404 });
		nativeOffice.enabled = false;
		nativeOffice.choices.mockReset();
		nativeOffice.open.mockReset();
		driveWatches.rows = []; // the shared store singleton — reset between tests
		openForEdit.mockReset();
		checkOut.mockReset();
		closeLock.mockReset();
		mockMode = null;
	});

	const clear = {
		deleteProtected: false, legalHoldActive: false, wormActive: false, effectiveDeleteProtected: false,
	};

	function protectionDrawer(overrides: Partial<DriveVersion>, canWrite = true) {
		listBranches.mockResolvedValue([]);
		const refresh = vi.fn();
		const expired = vi.fn();
		const lost = vi.fn();
		const { container, rerender } = render(VersionDrawer, {
			node: node({ name: 'file.txt' }),
			versions: [version({ ...clear, ...overrides })],
			loading: false, classification: 'regular', canWrite,
			onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
			onLabelsChanged: refresh, onSessionExpired: expired, onAccessLost: lost,
		});
		const row = container.querySelector('[data-version-protection="20"]');
		const toggle = container.querySelector<HTMLButtonElement>('[data-toggle-protection="20"]');
		return { row, toggle, refresh, container, rerender, expired, lost };
	}

	it('does not let an old protection request finish a newer file’s request', async () => {
		let finishFirst: () => void = noop;
		let finishSecond: () => void = noop;
		const receipt = { deleteProtected: true, legalHoldActive: false, wormActive: false, effectiveDeleteProtected: true };
		setVersionDeleteProtection
			.mockReturnValueOnce(new Promise((resolve) => {
				finishFirst = () => resolve({ ...receipt, versionId: 20 });
			}))
			.mockReturnValueOnce(new Promise((resolve) => {
				finishSecond = () => resolve({ ...receipt, versionId: 21 });
			}));
		const { toggle, container, rerender, refresh } = protectionDrawer({ canSetDeleteProtection: true });
		if (!toggle) throw new Error('Missing protection button');
		await fireEvent.click(toggle);
		expect(toggle.disabled).toBe(true);
		await rerender({
			node: node({ id: 6, name: 'other.txt', headVersionId: 21 }),
			versions: [version({ ...clear, id: 21, canSetDeleteProtection: true })],
		});
		const next = container.querySelector<HTMLButtonElement>('[data-toggle-protection="21"]');
		if (!next) throw new Error('Missing second protection button');
		expect(next.disabled).toBe(false);
		await fireEvent.click(next);
		finishFirst();
		await Promise.resolve();
		await fireEvent.click(next);
		expect(next.disabled).toBe(true);
		expect(setVersionDeleteProtection).toHaveBeenCalledTimes(2);
		expect(refresh).not.toHaveBeenCalled();
		finishSecond();
		await vi.waitFor(() => expect(next.disabled).toBe(false));
		expect(refresh).toHaveBeenCalledOnce();
	});

	it.each([true, false])('never infers tag authority from content access (canWrite=%s)', canWrite => {
		const { row, toggle } = protectionDrawer({
			deleteProtected: true, effectiveDeleteProtected: true, canSetDeleteProtection: false,
		}, canWrite);
		expect(row).toHaveTextContent('Delete-Protected Version');
		expect(toggle).toBeNull();
		expect(setVersionDeleteProtection).not.toHaveBeenCalled();
	});

	it.each([
		'deleteProtected', 'legalHoldActive', 'wormActive', 'effectiveDeleteProtected', 'canSetDeleteProtection',
	] as const)('withholds the action when %s is missing', field => {
		const { row, toggle } = protectionDrawer({ canSetDeleteProtection: true, [field]: undefined });
		expect(row).toHaveTextContent('Protection unconfirmed');
		expect(row).toHaveTextContent('Deletion and overwriting are blocked');
		expect(row).not.toHaveTextContent('No protection tag');
		expect(toggle).toBeNull();
		expect(setVersionDeleteProtection).not.toHaveBeenCalled();
	});

	it('sets and clears only the chosen version tag using committed receipts', async () => {
		const { row, toggle, refresh } = protectionDrawer({ canSetDeleteProtection: true });
		if (!toggle) throw new Error('Missing protection button');
		const receipt = { versionId: 20, legalHoldActive: false, wormActive: false };
		setVersionDeleteProtection
			.mockResolvedValueOnce({ ...receipt, deleteProtected: true, effectiveDeleteProtected: true })
			.mockResolvedValueOnce({ ...receipt, deleteProtected: false, effectiveDeleteProtected: false });
		await fireEvent.click(toggle);
		expect(setVersionDeleteProtection).toHaveBeenCalledWith(20, true);
		await vi.waitFor(() => expect(row).toHaveTextContent('Delete-Protected Version'));
		expect(row).toHaveTextContent('cannot be deleted or overwritten');
		await fireEvent.click(toggle);
		expect(setVersionDeleteProtection).toHaveBeenLastCalledWith(20, false);
		await vi.waitFor(() => expect(row).toHaveTextContent('No protection tag'));
		expect(row).not.toHaveTextContent('cannot be deleted or overwritten');
		expect(refresh).toHaveBeenCalledTimes(2);
	});

	it('keeps an active Legal Hold visible even with a contradictory aggregate', () => {
		const { row, toggle } = protectionDrawer({
			canSetDeleteProtection: true, legalHoldActive: true, effectiveDeleteProtected: false,
		});
		expect(row).toHaveTextContent('Legal Hold');
		expect(row).toHaveTextContent('Protection unconfirmed');
		expect(toggle).toBeNull();
	});

	it('shows overlapping tag and hold badges without offering a bound-space edit', () => {
		const { row, toggle } = protectionDrawer({
			deleteProtected: true, legalHoldActive: true, effectiveDeleteProtected: true, canSetDeleteProtection: false,
		});
		expect(row).toHaveTextContent('Delete-Protected Version');
		expect(row).toHaveTextContent('Legal Hold');
		expect(row).toHaveTextContent('channel hold or case hold');
		expect(row).toHaveTextContent('even without the tag');
		expect(toggle).toBeNull();
	});

	it.each([
		[true, false], [false, true], [true, true],
	] as const)('clears only the tag under Legal Hold=%s and WORM=%s', async (legalHoldActive, wormActive) => {
		const retained = { legalHoldActive, wormActive, effectiveDeleteProtected: true };
		const { row, toggle, refresh } = protectionDrawer({
			...retained, canSetDeleteProtection: true, deleteProtected: true,
		});
		if (!toggle) throw new Error('Missing protection button');
		expect(row).toHaveTextContent('Delete-Protected Version');
		expect(row).toHaveTextContent('even without the tag');
		setVersionDeleteProtection.mockResolvedValueOnce({ ...retained, versionId: 20, deleteProtected: false });
		await fireEvent.click(toggle);
		expect(setVersionDeleteProtection).toHaveBeenCalledWith(20, false);
		await vi.waitFor(() => expect(row).toHaveTextContent('No protection tag'));
		expect(row).not.toHaveTextContent('Delete-Protected Version');
		expect(row?.textContent?.includes('Legal Hold')).toBe(legalHoldActive);
		expect(row?.textContent?.includes('WORM')).toBe(wormActive);
		expect(row).toHaveTextContent('cannot be deleted or overwritten even without the tag');
		expect(toggle).toHaveAccessibleName('Add protection tag · Version 20');
		expect(refresh).toHaveBeenCalledOnce();
	});

	it('uses the holds reported at commit and keeps other versions independent', async () => {
		const { container, rerender } = protectionDrawer({});
		await rerender({ versions: [
			version({ ...clear, id: 20, canSetDeleteProtection: false }),
			version({
				...clear, id: 19, parentVersionId: null, canSetDeleteProtection: true,
				deleteProtected: true, effectiveDeleteProtected: true,
			}),
		] });
		setVersionDeleteProtection.mockResolvedValueOnce({
			...clear, versionId: 19, legalHoldActive: true, effectiveDeleteProtected: true,
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Remove protection tag · Version 19' }));
		expect(setVersionDeleteProtection).toHaveBeenCalledWith(19, false);
		const changed = container.querySelector('[data-version-protection="19"]');
		await vi.waitFor(() => expect(changed).toHaveTextContent('Legal Hold'));
		expect(changed).toHaveTextContent('No protection tag');
		expect(changed).toHaveTextContent('cannot be deleted or overwritten');
		const other = container.querySelector('[data-version-protection="20"]');
		expect(other).toHaveTextContent('No protection tag');
		expect(other).not.toHaveTextContent('Legal Hold');
		expect(other?.querySelector('button')).toBeNull();
	});

	it('does not overwrite a newer list or revive revoked authority from a late receipt', async () => {
		const { row, toggle, rerender, refresh } = protectionDrawer({ canSetDeleteProtection: true });
		if (!toggle) throw new Error('Missing protection button');
		let finish: () => void = noop;
		setVersionDeleteProtection.mockReturnValueOnce(new Promise(resolve => {
			finish = () => resolve({ ...clear, versionId: 20, deleteProtected: true, effectiveDeleteProtected: true });
		}));
		await fireEvent.click(toggle);
		const latest = version({ ...clear, canSetDeleteProtection: false, wormActive: true, effectiveDeleteProtected: true });
		await rerender({ versions: [latest] });
		finish();
		await vi.waitFor(() => expect(refresh).toHaveBeenCalledOnce());
		expect(row).toHaveTextContent('WORM');
		expect(row).toHaveTextContent('Protection unconfirmed');
		expect(row).not.toHaveTextContent('Delete-Protected Version');
		expect(row?.querySelector('button')).toBeNull();
		await rerender({ versions: [latest] });
		expect(row).toHaveTextContent('even without the tag');
		expect(row?.querySelector('button')).toBeNull();
	});

	it.each([
		null,
		{ ...clear, versionId: 21 },
		{ ...clear, versionId: 20, deleteProtected: true, effectiveDeleteProtected: true },
		{ ...clear, versionId: 20, legalHoldActive: true },
		{ ...clear, versionId: 20, wormActive: undefined },
		{ ...clear, versionId: 20, effectiveDeleteProtected: null },
	])('does not accept an unconfirmed removal receipt %j', async receipt => {
		const { row, toggle, refresh } = protectionDrawer({
			canSetDeleteProtection: true, deleteProtected: true, effectiveDeleteProtected: true,
		});
		if (!toggle) throw new Error('Missing protection button');
		setVersionDeleteProtection.mockResolvedValueOnce(receipt);
		await fireEvent.click(toggle);
		await vi.waitFor(() => expect(row).toHaveTextContent('Protection unconfirmed'));
		expect(row).not.toHaveTextContent('No protection tag');
		expect(row?.querySelector('button')).toBeNull();
		expect(screen.queryByText('Protection tag updated.')).toBeNull();
		expect(refresh).toHaveBeenCalledOnce();
	});

	it.each([401, 403])('retires the toggle after HTTP %s and prevents duplicate submits', async status => {
		const { row, toggle, refresh, expired, lost } = protectionDrawer({
			canSetDeleteProtection: true, deleteProtected: true, effectiveDeleteProtected: true,
		});
		if (!toggle) throw new Error('Missing protection button');
		let fail: (reason: unknown) => void = noop;
		setVersionDeleteProtection.mockReturnValueOnce(new Promise((_, reject) => { fail = reject; }));
		await fireEvent.click(toggle);
		expect(toggle.disabled).toBe(true);
		await fireEvent.click(toggle);
		expect(setVersionDeleteProtection).toHaveBeenCalledOnce();
		fail({ status });
		await vi.waitFor(() => expect(row).toHaveTextContent('Protection unconfirmed'));
		expect(row).toHaveTextContent('Delete-Protected Version');
		expect(row?.querySelector('button')).toBeNull();
		expect(expired).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
		expect(lost).toHaveBeenCalledTimes(status === 403 ? 1 : 0);
		expect(refresh).not.toHaveBeenCalled();
	});

	it('discovers an available web editor and submits the WOPI launch form without exposing the token in the URL', async () => {
		listBranches.mockResolvedValue([]);
		officeChoices.mockResolvedValue({
			choices: [{ providerId: 'collabora', kind: 'web', available: true, reason: null }],
			localOpenAllowed: false,
		});
		officeLaunch.mockResolvedValue({
			launchId: 'launch-1', editorUrl: 'https://office.test/browser/editor.html',
			accessToken: 'opaque-token', expiresAt: '2026-08-25T00:00:00Z',
		});
		const submit = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => undefined);
		render(VersionDrawer, {
			node: node(), spaceId: 8, versions: [version()], loading: false, classification: 'regular', canWrite: true,
			onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		const edit = await screen.findByRole('button', { name: /collabora/i });
		await fireEvent.click(edit);
		await vi.waitFor(() => expect(officeLaunch).toHaveBeenCalledWith(5, expect.objectContaining({
			baseVersionId: 20, providerId: 'collabora', cohortKey: 'file-5',
		})));
		expect(submit).toHaveBeenCalledOnce();
		expect(document.querySelector('form[action="https://office.test/browser/editor.html"]')).toBeNull();
	});

	it('retires an Office launch when write access lapses without unlocking a newer launch', async () => {
		listBranches.mockResolvedValue([]);
		officeChoices.mockResolvedValue({ choices: [{ providerId: 'Writer', available: true }] });
		const launch = { editorUrl: 'https://office.test/editor', accessToken: 'fixture', expiresAt: '2030-01-01T00:00:00Z' };
		const old = Promise.withResolvers<typeof launch>();
		const current = Promise.withResolvers<typeof launch>();
		officeLaunch.mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		const submit = vi.spyOn(HTMLFormElement.prototype, 'submit').mockClear().mockImplementation(() => undefined);
		try {
			const { rerender } = render(VersionDrawer, {
				node: node(), spaceId: 8, versions: [version()], loading: false, classification: 'regular', canWrite: true,
				onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
			});
			const edit = () => screen.findByRole('button', { name: 'Edit in Writer' });
			await fireEvent.click(await edit());
			await rerender({ node: node() });
			expect(await edit()).toHaveAttribute('aria-disabled', 'true');
			await rerender({ canWrite: false });
			await rerender({ canWrite: true });
			await fireEvent.click(await edit());
			expect(officeLaunch).toHaveBeenCalledTimes(2);
			old.resolve(launch);
			await old.promise;
			expect(submit).not.toHaveBeenCalled();
			expect(await edit()).toHaveAttribute('aria-disabled', 'true');
			current.resolve(launch);
			await vi.waitFor(() => expect(submit).toHaveBeenCalledOnce());
		} finally { submit.mockRestore(); }
	});

	it('discards an online launch for a superseded head and retries with the refreshed head', async () => {
		listBranches.mockResolvedValue([]);
		officeChoices.mockResolvedValue({ choices: [{ providerId: 'Writer', available: true }] });
		const launch = { editorUrl: 'https://office.test/editor', accessToken: 'fixture', expiresAt: '2030-01-01T00:00:00Z' };
		const pending = Promise.withResolvers<typeof launch>();
		officeLaunch.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(launch);
		const submit = vi.spyOn(HTMLFormElement.prototype, 'submit').mockClear().mockImplementation(() => undefined);
		try {
			const { rerender } = render(VersionDrawer, {
				node: node(), spaceId: 8, versions: [version()], loading: false, classification: 'regular', canWrite: true,
				onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
			});
			const edit = await screen.findByRole('button', { name: 'Edit in Writer' });
			await fireEvent.click(edit);
			expect(officeLaunch).toHaveBeenCalledWith(5, expect.objectContaining({ baseVersionId: 20 }));
			await rerender({ node: node({ headVersionId: 21 }), versions: [version({ id: 21 })] });
			pending.resolve(launch);
			await vi.waitFor(() => expect(edit).not.toHaveAttribute('aria-disabled', 'true'));
			expect(submit).not.toHaveBeenCalled();
			await fireEvent.click(edit);
			expect(officeLaunch).toHaveBeenLastCalledWith(5, expect.objectContaining({ baseVersionId: 21 }));
			await vi.waitFor(() => expect(submit).toHaveBeenCalledOnce());
		} finally { submit.mockRestore(); }
	});

	it('explains why editing is unavailable without a head or a write grant', async () => {
		listBranches.mockResolvedValue([]);
		history.mockRejectedValue({ status: 404 });
		officeChoices.mockResolvedValue({ choices: [{ providerId: 'Writer', available: true }] });
		const { rerender } = render(VersionDrawer, {
			node: node({ headVersionId: undefined }), versions: [], loading: false, classification: 'regular',
			canWrite: true, onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		const launch = await screen.findByRole('button', { name: 'Edit in Writer' });
		expect(launch).toHaveAttribute('aria-disabled', 'true');
		expect(launch).toHaveAccessibleDescription(/Online editing requires a saved version/);
		await fireEvent.click(launch);
		expect(officeLaunch).not.toHaveBeenCalled();
		await rerender({ canWrite: false });
		expect(launch).not.toBeInTheDocument();
		expect(screen.getByRole('heading', { level: 2 })).toHaveAccessibleDescription(/View only/);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('surfaces web launch errors and keeps the existing version actions available', async () => {
		listBranches.mockResolvedValue([]);
		officeChoices.mockResolvedValue({
			choices: [{ providerId: 'collabora', kind: 'web', available: true, reason: null }],
			localOpenAllowed: false,
		});
		officeLaunch.mockRejectedValue(new Error('provider unavailable'));
		render(VersionDrawer, {
			node: node(), versions: [version()], loading: false, classification: 'regular', canWrite: true,
			onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		await fireEvent.click(await screen.findByRole('button', { name: /collabora/i }));
		await vi.waitFor(() => expect(screen.getByText('An error occurred')).toBeTruthy());
		expect(screen.getByText('Download')).toBeTruthy();
	});

	it('uses the native Drive mirror for desktop Office choices and local open', async () => {
		listBranches.mockResolvedValue([]);
		nativeOffice.enabled = true;
		officeChoices.mockResolvedValue({ choices: [], localOpenAllowed: true });
		nativeOffice.choices.mockResolvedValue([{ id: 'wps-office', label: 'WPS Office' }]);
		nativeOffice.open.mockResolvedValue({ status: 'opened' });
		render(VersionDrawer, {
			node: node(), spaceId: 8, versions: [version()], loading: false, classification: 'regular', canWrite: true,
			onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		await fireEvent.click(await screen.findByRole('button', { name: /WPS Office/i }));
		await vi.waitFor(() => expect(nativeOffice.open).toHaveBeenCalledWith(8, 5, 'wps-office'));
		expect(officeChoices).toHaveBeenCalledWith(5, 'electron');
	});

	it('rejects local open when the Drive space identity is unavailable', async () => {
		listBranches.mockResolvedValue([]);
		nativeOffice.enabled = true;
		officeChoices.mockResolvedValue({ choices: [], localOpenAllowed: true });
		nativeOffice.choices.mockResolvedValue([{ id: 'libreoffice', label: 'LibreOffice' }]);
		render(VersionDrawer, {
			node: node(), versions: [version()], loading: false, classification: 'regular', canWrite: true,
			onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		await fireEvent.click(await screen.findByRole('button', { name: /LibreOffice/i }));
		await vi.waitFor(() => expect(screen.getByText('The desktop editor could not be opened.')).toBeTruthy());
		expect(nativeOffice.open).not.toHaveBeenCalled();
	});

	it('groups the head version into a Main lane and a branch version into its own named lane', async () => {
		listBranches.mockResolvedValue([branch()]);
		render(VersionDrawer, {
			node: node(),
			versions: [version({ id: 21, branchId: 3, createdAt: '2026-07-10T01:00:00Z' }), version({ id: 20 })],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		expect(screen.getByText('Main')).toBeTruthy();
		await vi.waitFor(() => expect(screen.getByText('budget-redo')).toBeTruthy());
	});

	it('marks the version whose id matches node.headVersionId as Current, not merely the newest row', async () => {
		listBranches.mockResolvedValue([]);
		render(VersionDrawer, {
			node: node({ headVersionId: 20 }),
			versions: [version({ id: 21, branchId: 3, createdAt: '2026-07-10T01:00:00Z' }), version({ id: 20 })],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		expect(screen.getAllByText('Current')).toHaveLength(1);
	});

	it('renders label chips and removes one via the remove button', async () => {
		listBranches.mockResolvedValue([]);
		removeLabel.mockResolvedValue(undefined);
		const onLabelsChanged = vi.fn();
		render(VersionDrawer, {
			node: node(),
			versions: [version({ labels: ['Approved v2'] })],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
			onLabelsChanged,
		});
		await vi.waitFor(() => expect(screen.getByText('Approved v2')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Remove label Approved v2' }));
		await vi.waitFor(() => expect(removeLabel).toHaveBeenCalledWith(20, 'Approved v2'));
		await vi.waitFor(() => expect(onLabelsChanged).toHaveBeenCalled());
	});

	it('keeps a label removal single-flight across a same-file refresh and unlocks on failure', async () => {
		const pending = Promise.withResolvers<never>();
		removeLabel.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		history.mockRejectedValue({ status: 404 });
		const { rerender, refresh } = protectionDrawer({ labels: ['Approved'] });
		const remove = screen.getByRole('button', { name: 'Remove label Approved' });
		await fireEvent.click(remove);
		await rerender({ node: node({ name: 'renamed.txt' }), versions: [version({ labels: ['Approved'] })] });
		expect(remove).toHaveAttribute('aria-disabled', 'true');
		await fireEvent.click(remove);
		expect(removeLabel).toHaveBeenCalledOnce();
		pending.reject(new Error('offline'));
		await screen.findByRole('alert');
		expect(remove).toHaveAttribute('aria-disabled', 'false');
		expect(refresh).not.toHaveBeenCalled();
		await fireEvent.click(remove);
		expect(removeLabel).toHaveBeenCalledTimes(2);
		await vi.waitFor(() => expect(refresh).toHaveBeenCalledOnce());
	});

	it('adds a label via the inline add-label input', async () => {
		listBranches.mockResolvedValue([]);
		setLabel.mockResolvedValue(undefined);
		render(VersionDrawer, {
			node: node(),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		await fireEvent.click(screen.getByRole('button', { name: 'Add label' }));
		const input = screen.getByPlaceholderText('e.g. Approved v2');
		await fireEvent.input(input, { target: { value: 'Final' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await vi.waitFor(() => expect(setLabel).toHaveBeenCalledWith(20, 'Final'));
	});

	it('isolates pending label saves across file switches and reopening the same file', async () => {
		listBranches.mockResolvedValue([]);
		history.mockRejectedValue({ status: 404 });
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		setLabel.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const refresh = vi.fn();
		const { rerender } = render(VersionDrawer, {
			node: node(), versions: [version()], loading: false, classification: 'regular',
			canWrite: true, onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop,
			onView: noop, onLabelsChanged: refresh,
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Add label' }));
		const input = screen.getByPlaceholderText('e.g. Approved v2');
		await fireEvent.input(input, { target: { value: 'First' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(setLabel).toHaveBeenCalledWith(20, 'First');

		await rerender({ node: node({ id: 6, headVersionId: 30 }), versions: [version({ id: 30 })] });
		await fireEvent.click(screen.getByRole('button', { name: 'Add label' }));
		expect(screen.getByPlaceholderText('e.g. Approved v2')).not.toHaveAttribute('readonly');
		await rerender({ node: node(), versions: [version()] });
		await fireEvent.click(screen.getByRole('button', { name: 'Add label' }));
		const current = screen.getByPlaceholderText('e.g. Approved v2');
		await fireEvent.input(current, { target: { value: 'Second' } });
		await fireEvent.keyDown(current, { key: 'Enter' });
		expect(setLabel).toHaveBeenLastCalledWith(20, 'Second');
		first.resolve();
		await first.promise;
		await fireEvent.keyDown(current, { key: 'Enter' });
		expect(current).toBeInTheDocument();
		expect(current).toHaveAttribute('readonly');
		expect(setLabel).toHaveBeenCalledTimes(2);
		expect(refresh).not.toHaveBeenCalled();
		second.resolve();
		await vi.waitFor(() => expect(refresh).toHaveBeenCalledOnce());
	});

	it('offers a Compare button on a non-current row (never on the current one) that opens CompareView against the current version', async () => {
		listBranches.mockResolvedValue([]);
		render(VersionDrawer, {
			node: node({ headVersionId: 20 }),
			versions: [
				version({ id: 21, size: 2048, sha256: 'y', createdAt: '2026-07-10T01:00:00Z' }),
				version({ id: 20, size: 1024, sha256: 'x' }),
			],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		const compareButtons = screen.getAllByRole('button', { name: 'Compare' });
		expect(compareButtons).toHaveLength(1);
		await fireEvent.click(compareButtons[0]);
		expect(screen.getByText('Compare versions')).toBeTruthy();
		expect(screen.getByText('Content differs')).toBeTruthy();
	});

	it('uses refreshed comparison metadata and retires the dialog on removal or drawer close', async () => {
		listBranches.mockResolvedValue([]);
		history.mockRejectedValue({ status: 404 });
		const versions = [version(), version({ id: 19, note: 'First note' })];
		const { rerender } = render(VersionDrawer, {
			node: node(), versions, loading: false, classification: 'regular', canWrite: false,
			onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		const dialog = () => screen.queryByRole('dialog', { name: 'Compare versions' });
		await fireEvent.click(screen.getByRole('button', { name: 'Compare' }));
		expect(dialog()).toHaveTextContent('First note');
		await rerender({ versions: [version(), version({ id: 19, note: 'Updated note' })] });
		expect(dialog()).toHaveTextContent('Updated note');
		await rerender({ versions: [version()] });
		expect(dialog()).toBeNull();
		await rerender({ versions });
		expect(dialog()).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Compare' }));
		expect(dialog()).toBeInTheDocument();
		await rerender({ open: false });
		expect(dialog()).toBeNull();
		await rerender({ open: true });
		expect(dialog()).toBeNull();
	});

	it('soft auto-opens the lock store for an office file type on mount when canWrite', async () => {
		listBranches.mockResolvedValue([]);
		render(VersionDrawer, {
			node: node({ name: 'report.xlsx' }),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(openForEdit).toHaveBeenCalledWith(5, { name: 'report.xlsx', versionId: 20, branchId: null }));
	});

	it('does not open the lock store when the caller cannot write', async () => {
		listBranches.mockResolvedValue([]);
		render(VersionDrawer, {
			node: node({ name: 'report.xlsx' }),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: false,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		expect(openForEdit).not.toHaveBeenCalled();
	});

	it('shows "Check out" when not holding a lock; clicking it escalates to hard', async () => {
		listBranches.mockResolvedValue([]);
		mockMode = null;
		render(VersionDrawer, {
			node: node({ name: 'report.xlsx' }),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(openForEdit).toHaveBeenCalled());
		const checkout = screen.getByRole('button', { name: 'Check out' });
		await vi.waitFor(() => expect(checkout).toHaveAttribute('aria-disabled', 'false'));
		await fireEvent.click(checkout);
		expect(checkOut).toHaveBeenCalled();
	});

	it('ignores an old checkout rejection after write access returns on the same file', async () => {
		const old = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		openForEdit.mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		listBranches.mockResolvedValue([]);
		history.mockRejectedValue({ status: 404 });
		const { rerender } = render(VersionDrawer, {
			node: node(), versions: [version()], loading: false, classification: 'regular',
			canWrite: true, onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		await rerender({ canWrite: false });
		await rerender({ canWrite: true });
		expect(openForEdit).toHaveBeenCalledTimes(2);
		const checkout = screen.getByRole('button', { name: 'Check out' });
		old.reject({ status: 403 });
		// Let the stale catch/finally and Svelte's DOM update both settle.
		await new Promise<void>((resolve) => setTimeout(resolve, 0));
		expect(checkout).toHaveAttribute('aria-disabled', 'true');
		expect(screen.queryByRole('alert')).toBeNull();
		current.resolve();
		await vi.waitFor(() => expect(checkout).toHaveAttribute('aria-disabled', 'false'));
	});

	it('acquires a checkout only while the writable drawer is open', async () => {
		listBranches.mockResolvedValue([]);
		const { rerender } = render(VersionDrawer, {
			open: false, node: node(), versions: [version()], loading: false, classification: 'regular',
			canWrite: true, onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		expect(openForEdit).not.toHaveBeenCalled();
		await rerender({ open: true });
		expect(openForEdit).toHaveBeenCalledOnce();
		await rerender({ open: false });
		expect(closeLock).toHaveBeenCalledOnce();
	});

	it('keeps a hard checkout through a head refresh', async () => {
		listBranches.mockResolvedValue([]);
		mockMode = 'hard';
		const { rerender } = render(VersionDrawer, {
			node: node(), versions: [version()], loading: false, classification: 'regular',
			canWrite: true, onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		closeLock.mockClear();
		await rerender({ node: node({ headVersionId: 24 }), versions: [version({ id: 24 })] });
		expect(closeLock).not.toHaveBeenCalled();
		expect(screen.getByRole('button', { name: 'Check in' })).toBeTruthy();
	});

	it('shows "Check in" when holding a lock; clicking it releases', async () => {
		listBranches.mockResolvedValue([]);
		mockMode = 'hard';
		render(VersionDrawer, {
			node: node({ name: 'report.xlsx' }),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		const checkin = screen.getByRole('button', { name: 'Check in' });
		await vi.waitFor(() => expect(checkin).toHaveAttribute('aria-disabled', 'false'));
		await fireEvent.click(checkin);
		expect(closeLock).toHaveBeenCalled();
	});

	it('keeps the next file’s conflict notice when an earlier watch fails', async () => {
		listBranches.mockResolvedValue([]);
		history.mockRejectedValue({ status: 404 });
		const pending = Promise.withResolvers<never>();
		const toggle = vi.spyOn(driveWatches, 'toggle').mockReturnValueOnce(pending.promise);
		try {
			const { rerender } = render(VersionDrawer, {
				node: node(), versions: [version()], loading: false, classification: 'regular',
				canWrite: true, onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
			});
			await fireEvent.click(screen.getByRole('button', { name: 'Watch' }));
			expect(toggle).toHaveBeenCalledWith(5);
			await rerender({
				node: node({ id: 6, name: 'other.xlsx', headVersionId: 21 }), versions: [version({ id: 21 })],
				versionStatus: { message: 'drive.office.conflict' },
			});
			pending.reject(new Error('offline'));
			await tick();
			expect(screen.getByText(/Version conflict/)).toBeInTheDocument();
			expect(screen.queryByRole('alert')).toBeNull();
		} finally { toggle.mockRestore(); }
	});

	it('watch toggle: calls setWatch then removeWatch, flipping aria-pressed (via the shared driveWatches store)', async () => {
		listBranches.mockResolvedValue([]);
		setWatch.mockResolvedValue(undefined);
		removeWatch.mockResolvedValue(undefined);
		// mount load() -> [], post-setWatch refresh -> [watched], post-removeWatch refresh -> []
		listWatches
			.mockResolvedValueOnce([])
			.mockResolvedValueOnce([{ nodeId: 5, nodeName: 'notes.txt', kind: 'file', ops: null }])
			.mockResolvedValueOnce([]);
		render(VersionDrawer, {
			node: node({ name: 'notes.txt' }),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		const watchBtn = screen.getByRole('button', { name: 'Watch' });
		expect(watchBtn.getAttribute('aria-pressed')).toBe('false');
		await fireEvent.click(watchBtn);
		await vi.waitFor(() => expect(setWatch).toHaveBeenCalledWith(5, undefined));
		await vi.waitFor(() => expect(watchBtn.getAttribute('aria-pressed')).toBe('true'));
		await fireEvent.click(watchBtn);
		await vi.waitFor(() => expect(removeWatch).toHaveBeenCalledWith(5));
		await vi.waitFor(() => expect(watchBtn.getAttribute('aria-pressed')).toBe('false'));
	});

	it('watch toggle propagates to a second independent reader of the same store (Task 13 behavior fix)', async () => {
		listBranches.mockResolvedValue([]);
		setWatch.mockResolvedValue(undefined);
		listWatches
			.mockResolvedValueOnce([])
			.mockResolvedValueOnce([{ nodeId: 5, nodeName: 'notes.txt', kind: 'file', ops: null }]);
		render(VersionDrawer, {
			node: node({ name: 'notes.txt' }),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		expect(driveWatches.isWatched(5)).toBe(false);
		await fireEvent.click(screen.getByRole('button', { name: 'Watch' }));
		// A second, independent reader of the SAME store (no fetch of its own) sees the change.
		await vi.waitFor(() => expect(driveWatches.isWatched(5)).toBe(true));
	});

	it('P5: a gxp version row offers export/print requests instead of a plain download link', async () => {
		listBranches.mockResolvedValue([]);
		render(VersionDrawer, {
			node: node(),
			versions: [version()],
			loading: false,
			classification: 'gxp',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		expect(screen.getByRole('button', { name: 'Request download' })).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Request print' })).toBeTruthy();
		expect(screen.queryByRole('link', { name: /download/i })).toBeNull();
	});

	it('renders H0 Current/Timeline/Details tabs, coverage, and cursor pagination', async () => {
		listBranches.mockResolvedValue([]);
		const firstPage = {
			items: [{
				occurredAt: '2026-07-10T02:00:00Z',
				sourceRank: 1,
				sourceId: 'v-20',
				source: 'version',
				kind: 'version.accepted',
				details: { authorName: 'Rowan', summary: 'Saved from the desktop client' },
			}],
			hasMore: true,
			nextCursor: 'next/1',
			coverage: { mode: 'partial', freshnessSeconds: 45, coveredSources: ['versions'], omissions: ['audit'] },
			generatedAt: '2026-07-10T02:00:01Z',
		};
		history.mockResolvedValueOnce(firstPage).mockResolvedValueOnce({
			...firstPage,
			items: [{
				occurredAt: '2026-07-09T02:00:00Z',
				sourceRank: 2,
				sourceId: 'a-19',
				source: 'audit',
				kind: 'rename',
				details: { name: 'report.xlsx' },
			}],
			hasMore: false,
			nextCursor: null,
		});
		render(VersionDrawer, {
			node: node(),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});

		await vi.waitFor(() => expect(screen.getByRole('tab', { name: 'Timeline' })).toBeTruthy());
		expect(screen.getByRole('tab', { name: 'Current' })).toBeTruthy();
		expect(screen.getByRole('tab', { name: 'Details' })).toBeTruthy();
		await fireEvent.click(screen.getByRole('tab', { name: 'Timeline' }));
		expect(screen.getByText('Version accepted')).toBeTruthy();
		expect(screen.getByText('Rowan')).toBeTruthy();
		expect(screen.getByText('History is 45 seconds behind.')).toBeTruthy();
		expect(screen.getByText('Unavailable sources: audit.')).toBeTruthy();
		expect(screen.getByText('Saved from the desktop client')).toBeTruthy();

		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		await vi.waitFor(() => expect(history).toHaveBeenLastCalledWith(5, { limit: 50, cursor: 'next/1' }));
		await vi.waitFor(() => expect(screen.getByText('Renamed')).toBeTruthy());
		await fireEvent.click(screen.getByRole('tab', { name: 'Details' }));
		expect(screen.getAllByText('Source ID').length).toBeGreaterThan(0);
		expect(screen.getByText('a-19')).toBeTruthy();
	});

	it('keeps Details and retries the same history cursor after a transient page failure', async () => {
		const event = {
			occurredAt: '2026-07-10T02:00:00Z', sourceRank: 1, sourceId: 'v-20',
			source: 'version', kind: 'version.accepted', details: {},
		};
		const page = {
			items: [event], hasMore: true, nextCursor: 'older',
			coverage: { mode: 'direct', freshnessSeconds: 0, coveredSources: ['versions'], omissions: [] },
			generatedAt: event.occurredAt,
		};
		history.mockResolvedValueOnce(page).mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce({
			...page, items: [{ ...event, sourceId: 'v-19' }], hasMore: false, nextCursor: null,
		});
		protectionDrawer({});
		await fireEvent.click(await screen.findByRole('tab', { name: 'Details' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not load file history.');
		expect(screen.getByText('v-20')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
		await screen.findByText('v-19');
		expect(screen.getByText('v-20')).toBeInTheDocument();
		expect(history.mock.calls.map(call => call[1].cursor)).toEqual([null, 'older', 'older']);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull();
	});

	it('retires history and branch reads when the same file is closed and reopened', async () => {
		const old = Promise.withResolvers<never>();
		const onAccessLost = vi.fn();
		history.mockReturnValueOnce(old.promise).mockResolvedValueOnce({
			items: [], hasMore: false, nextCursor: null, generatedAt: '2026-07-10T02:00:01Z',
			coverage: { mode: 'complete', freshnessSeconds: 0, coveredSources: [], omissions: [] },
		});
		listBranches.mockResolvedValue([]);
		const { rerender } = render(VersionDrawer, {
			open: false, node: node(), versions: [version()], loading: false, classification: 'regular',
			canWrite: false, onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop, onAccessLost,
		});
		expect(history).not.toHaveBeenCalled();
		expect(listBranches).not.toHaveBeenCalled();
		await rerender({ open: true });
		await rerender({ open: false });
		await rerender({ open: true });
		expect(history).toHaveBeenCalledTimes(2);
		expect(listBranches).toHaveBeenCalledTimes(2);
		const tab = await screen.findByRole('tab', { name: 'Timeline' });
		old.reject({ status: 404, code: 'BZ139' });
		await tick();
		expect(onAccessLost).not.toHaveBeenCalled();
		expect(tab).toBeInTheDocument();
	});

	it('hides history tabs when the endpoint is not available', async () => {
		listBranches.mockResolvedValue([]);
		history.mockRejectedValue({ status: 404 });
		render(VersionDrawer, {
			node: node(),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(history).toHaveBeenCalled());
		expect(screen.queryByRole('tab', { name: 'Timeline' })).toBeNull();
		expect(screen.queryByRole('tab', { name: 'Details' })).toBeNull();
		expect(screen.getByText('Current')).toBeTruthy();
	});

	it.each([{ status: 401, code: '' }, { status: 404, code: 'BZ139' }, { status: 404, code: '', detail: 'file not found' }])('surfaces history denial $status/$code', async (error) => {
		listBranches.mockResolvedValue([]);
		history.mockRejectedValue(error);
		const onSessionExpired = vi.fn();
		const onAccessLost = vi.fn();
		render(VersionDrawer, {
			node: node(), versions: [version()], loading: false, classification: 'regular',
			canWrite: false, onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop,
			onView: noop, onSessionExpired, onAccessLost,
		});
		expect(await screen.findByRole('alert')).toHaveTextContent(error.status === 401 ? /session has expired/ : /Not found/);
		if (error.status === 401) expect(onSessionExpired).toHaveBeenCalledOnce();
		else expect(onAccessLost).toHaveBeenCalledWith(error);
	});

	it('shows version provenance and attributes dotted events without inferring a change actor', async () => {
		const occurredAt = '2024-06-15T12:00:00Z';
		listBranches.mockResolvedValue([]);
		history.mockResolvedValue({
			items: [
				{ source: 'branch', kind: 'branch.created', details: { createdByName: 'Lee' } },
				{ source: 'branch', kind: 'branch.resolved', details: { resolvedByName: 'Kim' } },
				{ source: 'office', kind: 'office.save', details: { authorName: 'Ali', resultVersionId: 20 } },
				{ source: 'office', kind: 'office.save.branch', details: { authorName: 'Bo' } },
				{ source: 'office', kind: 'office.save.reject', details: { authorName: null } },
				{ source: 'audit', kind: 'node.rename', details: { actorName: 'Kai' } },
				{ source: 'change', kind: 'update', details: {} },
			].map((item, index) => ({ ...item, occurredAt, sourceRank: index, sourceId: index })),
			hasMore: false, nextCursor: null, generatedAt: occurredAt,
			coverage: { mode: 'direct', coveredSources: ['office'], omissions: [], freshnessSeconds: 0 },
		});
		render(VersionDrawer, {
			node: node(), versions: [version({ createdAt: occurredAt, deviceLabel: 'Laptop', authorName: 'Sam' })],
			loading: false, classification: 'regular', canWrite: false,
			onClose: noop, onRestoreAsNew: noop, onUploadNewVersion: noop, onView: noop,
		});
		expect(screen.getByText('Sam')).toBeTruthy();
		expect(screen.getByText('Laptop')).toBeTruthy();
		expect(screen.getByText('Based on version 19')).toBeTruthy();
		await fireEvent.click(await screen.findByRole('tab', { name: 'Timeline' }));
		for (const label of ['Branch created', 'Branch resolved', 'Office save accepted', 'Office save branched',
			'Office save rejected', 'Renamed', 'Updated', 'Lee', 'Kim', 'Ali', 'Bo', 'Kai', 'Unknown author']) {
			expect(screen.getByText(label)).toBeTruthy();
		}
		expect(screen.getAllByText('Office')).toHaveLength(3);
	});

	it('shows a retryable history error without removing version actions', async () => {
		listBranches.mockResolvedValue([]);
		const result = {
			items: [],
			hasMore: false,
			nextCursor: null,
			coverage: { mode: 'complete', freshnessSeconds: 0, coveredSources: [], omissions: [] },
			generatedAt: '2026-07-10T02:00:01Z',
		};
		history.mockRejectedValueOnce(new Error('history down')).mockResolvedValueOnce(result);
		render(VersionDrawer, {
			node: node(),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Could not load file history.'));
		expect(screen.getByText('Download')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
		await vi.waitFor(() => expect(screen.getByRole('tab', { name: 'Timeline' })).toBeTruthy());
	});

	it('renders inside shared Drawer primitive and stacks CompareView Dialog on Escape in overlay mode', async () => {
		listBranches.mockResolvedValue([]);
		const onClose = vi.fn();
		const { container } = render(VersionDrawer, {
			node: node({ headVersionId: 20 }),
			versions: [
				version({ id: 21, size: 2048, sha256: 'y', createdAt: '2026-07-10T01:00:00Z' }),
				version({ id: 20, size: 1024, sha256: 'x' }),
			],
			loading: false,
			classification: 'regular',
			canWrite: true,
			mode: 'overlay',
			onClose,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());

		const drawer = container.querySelector('.sj-drawer[data-drawer-mode="overlay"]') as HTMLElement;
		expect(drawer).toBeTruthy();
		expect(drawer.getAttribute('role')).toBe('dialog');

		const compareBtn = screen.getByRole('button', { name: 'Compare' });
		compareBtn.focus();
		await fireEvent.click(compareBtn);
		expect(screen.getByRole('dialog', { name: 'Compare versions' })).toBeTruthy();

		// First Escape closes only CompareView Dialog and restores focus to Compare button inside Drawer
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.queryByRole('dialog', { name: 'Compare versions' })).toBeNull();
		expect(onClose).not.toHaveBeenCalled();
		expect(document.activeElement).toBe(compareBtn);

		// Second Escape closes VersionDrawer
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);
	});

	it('renders Branches header action when onOpenBranches is provided', async () => {
		listBranches.mockResolvedValue([]);
		const onOpenBranches = vi.fn();
		render(VersionDrawer, {
			node: node(),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			onClose: noop,
			onOpenBranches,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());
		await fireEvent.click(screen.getByRole('button', { name: 'Branches' }));
		expect(onOpenBranches).toHaveBeenCalledTimes(1);
	});

	it('consumes Escape inside inline version label input without closing overlay Drawer', async () => {
		listBranches.mockResolvedValue([]);
		const onClose = vi.fn();
		const { container } = render(VersionDrawer, {
			node: node(),
			versions: [version()],
			loading: false,
			classification: 'regular',
			canWrite: true,
			mode: 'overlay',
			onClose,
			onRestoreAsNew: noop,
			onUploadNewVersion: noop,
			onView: noop,
		});
		await vi.waitFor(() => expect(listBranches).toHaveBeenCalled());

		await fireEvent.click(screen.getByRole('button', { name: 'Add label' }));
		const input = container.querySelector('.vd__label-input') as HTMLInputElement;
		expect(input).not.toBeNull();

		await fireEvent.keyDown(input, { key: 'Escape' });
		expect(container.querySelector('.vd__label-input')).toBeNull();
		expect(onClose).not.toHaveBeenCalled();

		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);
	});
});

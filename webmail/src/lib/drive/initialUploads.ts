import * as api from './api';
import { editorErrorKey, isAccessLostError, isUnauthorizedError, isUnknownOutcomeError } from './errors';
import { uploadErrorMessage, uploadOrchestrator as tray } from './uploadOrchestrator.svelte';
import { versionReceipt } from './versionSave.svelte';
import { t } from '$lib/i18n';

export interface UploadLocation {
	spaceId: number;
	parentId: number | null;
	classification: api.DriveSpace['classification'];
	aclMode: api.DriveSpace['aclMode'];
	aclEpoch?: number;
	revocationEpoch: number;
}

interface InitialUpload {
	id: string;
	location: UploadLocation;
	file: File;
	note?: string;
	nodeId?: number;
	controller: AbortController;
	busy: boolean;
	paused?: boolean;
}

interface UploadView {
	active: (location: UploadLocation) => boolean;
	error: (message: string) => void;
	expired: () => void;
	refresh: (permissionsChanged: boolean) => void;
	saved: (result: api.PutVersionResult) => void;
}

class ReservationChanged extends Error {}

function validId(id: number) {
	return Number.isSafeInteger(id) && id > 0;
}

function validEpoch(epoch: number | undefined): epoch is number {
	return epoch !== undefined && Number.isSafeInteger(epoch) && epoch >= 0;
}

function checkSpace(spaces: api.DriveSpace[], location: UploadLocation) {
	if (!Array.isArray(spaces)) throw new Error('Missing Drive space metadata');
	const matches = spaces.filter(row => row.id === location.spaceId);
	const space = matches[0];
	if (matches.length !== 1) throw new ReservationChanged('drive.errors.BZ139');
	if (space.classification !== location.classification || space.aclMode !== location.aclMode ||
		(location.aclMode === 'acl' && (!validEpoch(space.aclEpoch) || space.aclEpoch !== location.aclEpoch))) {
		throw new ReservationChanged('drive.access.changedWhileEditing');
	}
	if (location.parentId === null && (!Array.isArray(space.rootCapabilities) || !space.rootCapabilities.includes('create_child'))) {
		throw new ReservationChanged('drive.errors.BZ140');
	}
}

// A name, a zero-byte listing row or even a matching digest is not a creation
// receipt. Only the ID returned by this operation's createNode can be resumed.
async function checkReservation(job: InitialUpload, nodeId: number) {
	const { location, file, controller: { signal } } = job;
	const { spaceId, parentId } = location;
	const ids = parentId === null ? [nodeId] : [nodeId, parentId];
	const [spaces, nodes] = await Promise.all([api.listSpaces(signal), api.getNodesMeta(ids, signal)]);
	checkSpace(spaces, location);
	if (!Array.isArray(nodes)) throw new Error('Missing Drive node metadata');
	const row = nodes.find(node => node.nodeId === nodeId);
	const parent = nodes.find(node => node.nodeId === parentId);
	if (nodes.length !== ids.length || !row || row.spaceId !== spaceId ||
		row.parentId !== parentId || row.kind !== 'file' || row.deletedAt !== null || row.name !== file.name ||
		(parentId !== null && (!parent || parent.spaceId !== spaceId || parent.kind !== 'folder' || parent.deletedAt !== null))) {
		throw new ReservationChanged('drive.errors.BZ139');
	}
	if ((parent && (parent.traverseOnly !== false || !Array.isArray(parent.capabilities) ||
		!parent.capabilities.includes('read_metadata') || !parent.capabilities.includes('create_child'))) ||
		row.traverseOnly !== false || !Array.isArray(row.capabilities) ||
		!row.capabilities.includes('read_metadata') || !row.capabilities.includes('modify_content')) {
		throw new ReservationChanged('drive.errors.BZ140');
	}
	if (row.headVersionId !== null || row.contentSha256 !== null || row.branchCount !== 0 ||
		row.sizeBytes !== 0 || row.contentType !== (file.type || null)) {
		throw new ReservationChanged('drive.office.conflict');
	}
}

/** One mounted Drive view owns these handles. Authentication teardown and
 * revocation synchronously abort outstanding work and remove its tray rows. */
export class InitialUploads {
	private readonly pending = new Map<string, InitialUpload>();

	constructor(private readonly view: UploadView) {}

	start(location: UploadLocation, file: File, note?: string) {
		if (!this.view.active(location) || !validId(location.spaceId) ||
			(location.parentId !== null && !validId(location.parentId)) ||
			(location.classification === 'gxp' && (!note?.trim() || note.trim().length > 2000))) return;
		if (location.aclMode !== undefined && location.aclMode !== 'legacy' && location.aclMode !== 'shadow' &&
			(location.aclMode !== 'acl' || !validEpoch(location.aclEpoch))) {
			this.view.error(t('drive.access.changedWhileEditing'));
			return;
		}
		for (const existing of this.pending.values()) {
			if (existing.location.spaceId === location.spaceId && existing.location.parentId === location.parentId &&
				existing.file.name === file.name) {
				this.view.error(t('drive.errors.BZ147'));
				return;
			}
		}
		const id = tray.reserve(file, { spaceId: location.spaceId, parentId: location.parentId });
		const job = { id, location: { ...location }, file, note, controller: new AbortController(), busy: true };
		this.pending.set(id, job);
		void this.attempt(job);
	}

	retry(id: string) {
		const job = this.pending.get(id);
		if (!job?.nodeId || job.busy || !this.view.active(job.location)) return;
		job.controller.abort();
		job.controller = new AbortController();
		job.paused = false;
		job.busy = true;
		tray.update(id, { sent: 0, status: 'uploading', retryable: false, errorMessage: undefined });
		this.view.error('');
		void this.attempt(job);
	}

	/** Leave a confirmed reservation available when returning to its folder.
	 * If create is still pending, collect its receipt but never start a transfer. */
	pause(spaceId: number, parentId: number | null) {
		for (const job of this.pending.values()) {
			if (!job.busy || job.location.spaceId !== spaceId || job.location.parentId !== parentId) continue;
			job.paused = true;
			if (job.nodeId) {
				job.controller.abort();
				job.busy = false;
				tray.update(job.id, { status: 'error', retryable: true, errorMessage: t('drive.errors.unknownOutcome') });
			}
		}
	}

	dismiss(id: string) {
		this.pending.get(id)?.controller.abort();
		this.pending.delete(id);
		tray.remove(id);
	}

	clear(spaceId?: number) {
		for (const row of tray.uploads) {
			if (row.location && (spaceId === undefined || row.location.spaceId === spaceId)) this.dismiss(row.id);
		}
	}

	private async attempt(job: InitialUpload) {
		const { id, file, note, location, controller: { signal } } = job;
		const { spaceId, parentId } = location;
		const checkView = () => {
			if (signal.aborted || job.paused || !this.view.active(location)) throw new Error('Inactive Drive upload');
		};
		try {
			if (job.nodeId === undefined) {
				// Do not reserve a name under a known-stale ACL projection.
				if (location.aclMode === 'acl') {
					checkSpace(await api.listSpaces(signal), location);
					checkView();
				}
				const node = await api.createNode({ spaceId, parentId, kind: 'file', name: file.name, contentType: file.type || null }, signal);
				if (!validId(node?.id)) throw new Error('Missing Drive node receipt');
				job.nodeId = node.id;
			}
			const nodeId = job.nodeId;
			checkView();
			await checkReservation(job, nodeId);
			checkView();
			const result = await tray.transfer(id, spaceId, nodeId, file, {
				baseVersionId: null, contentType: file.type || null, note, signal,
				aclEpoch: location.aclMode === 'acl' ? location.aclEpoch : undefined,
				beforeCommit: async () => {
					checkView();
					await checkReservation(job, nodeId);
					checkView();
				},
			});
			if (signal.aborted) return;
			if (!validId(result?.versionId) || typeof result.conflict !== 'boolean' || typeof result.wormPending !== 'boolean' ||
				(result.replayed !== undefined && typeof result.replayed !== 'boolean') ||
				(result.headVersionId !== null && !validId(result.headVersionId)) ||
				(result.conflict ? !result.branchId || !validId(result.branchId) : result.branchId !== null) ||
				(!result.replayed && !result.conflict && result.headVersionId !== result.versionId)) {
				throw new Error('Missing Drive version receipt');
			}
			this.pending.delete(id);
			tray.update(id, { status: 'done', receipt: versionReceipt(result, 'drive.upload.complete').message });
			if (this.view.active(location)) this.view.saved(result);
		} catch (cause) {
			if (signal.aborted) return;
			let error = cause;
			const status = (error as { status?: number } | null)?.status;
			const uncertain = isUnknownOutcomeError(error) || status === undefined || status >= 500;
			if (uncertain && job.nodeId && this.view.active(location) && !(error instanceof ReservationChanged)) {
				// A response can vanish after commit. Reconcile now, and check again
				// on explicit retry in case the first request is still committing.
				try {
					await checkReservation(job, job.nodeId);
				} catch (readError) {
					if (readError instanceof ReservationChanged || isUnauthorizedError(readError) || isAccessLostError(readError)) {
						error = readError;
					}
				}
			}
			if (signal.aborted) return;
			if (isUnauthorizedError(error)) return this.view.expired();
			const stale = (error instanceof api.DriveError && error.code === 'BZ254') ||
				(error instanceof ReservationChanged && error.message === 'drive.access.changedWhileEditing');
			const changed = error instanceof ReservationChanged || isAccessLostError(error) || stale;
			const message = error instanceof ReservationChanged ? t(error.message)
				: stale ? t('drive.access.changedWhileEditing')
				: error instanceof api.DriveError && error.code === 'BZ260' ? t('drive.errors.BZ147')
				: isAccessLostError(error) || status === 423 ? t(editorErrorKey(error))
				: uncertain ? t('drive.errors.unknownOutcome') : uploadErrorMessage(error);
			if (changed || !job.nodeId) this.dismiss(id);
			else {
				job.busy = false;
				tray.update(id, { status: 'error', retryable: true, errorMessage: message });
			}
			if (this.view.active(location)) {
				this.view.error(message);
				if (changed || uncertain) this.view.refresh(stale);
			}
		}
	}
}

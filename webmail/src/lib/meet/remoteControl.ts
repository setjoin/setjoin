import type { PresentationCheckpoint } from './presentationCheckpoint';
import { canMutateAsPresenter, clampPageIndex } from './presentationClient';

export interface RemotePresentationCapabilities {
	controlledBrowse: boolean;
	captions: boolean;
	cloudServices: boolean;
	externalProtocolCompat: false;
}

// Read only own data fields. Inherited flags and accessors cannot opt in.
function field(input: unknown, key: string): unknown {
	if (!input || typeof input !== 'object') return undefined;
	return Object.getOwnPropertyDescriptor(input, key)?.value;
}

export function remotePresentationCapabilities(flags?: unknown): RemotePresentationCapabilities {
	return {
		controlledBrowse: field(flags, 'controlledBrowse') === true,
		captions: field(flags, 'captions') === true,
		cloudServices: field(flags, 'cloudServices') === true,
		externalProtocolCompat: false,
	};
}

export type RemoteRole = 'presenter' | 'remote_controller' | 'audience' | 'revoked';
export type ControlState = 'following' | 'browsing' | 'presenting' | 'controlling'
	| 'lease_expired' | 'disconnected' | 'revoked';

export interface ControlLease {
	presentationId: number;
	presenterGeneration: number;
	holderParticipantId: number;
	active: boolean;
	revoked: boolean;
	expiresAtMs: number;
}

type Checkpoint = Pick<PresentationCheckpoint, 'presentationId' | 'presenterGeneration'
	| 'myParticipantId' | 'amPresenter' | 'status' | 'pageIndex' | 'checkpointSeq'>;

function positiveId(value: number | null): boolean {
	return Number.isSafeInteger(value) && Number(value) > 0;
}

function count(value: number): number {
	return positiveId(value) ? value : 0;
}

/**
 * One local view per authorized checkpoint and grant. Only feed committed
 * updates to pageChange. Reauthorization creates a fresh view, so delayed
 * commands cannot revive a retired one. The server still authorizes writes.
 */
export function createRemoteControl(
	checkpoint: Checkpoint,
	pageCount: number,
	lease?: ControlLease,
	now: () => number = Date.now,
) {
	const { presentationId, myParticipantId } = checkpoint;
	let generation = checkpoint.presenterGeneration;
	let sequence = checkpoint.checkpointSeq;
	let pages = count(pageCount);
	let presenterPageIndex = clampPageIndex(checkpoint.pageIndex, pages);
	let localPageIndex = presenterPageIndex;
	let followPresenter = true;
	let disconnected = false;
	let speakerNotes: string | null = null;
	let role: RemoteRole = 'audience';
	let expiresAt: number | null = null;

	if (checkpoint.status !== 'ACTIVE' || !positiveId(presentationId) || !positiveId(generation)
		|| !Number.isSafeInteger(sequence) || sequence < 0) {
		role = 'revoked';
	} else if (canMutateAsPresenter(checkpoint)) {
		role = 'presenter';
	} else if (checkpoint.amPresenter === false && lease?.active === true && lease.revoked === false
		&& lease.presentationId === presentationId && lease.presenterGeneration === generation
		&& positiveId(myParticipantId) && lease.holderParticipantId === myParticipantId
		&& positiveId(lease.expiresAtMs)) {
		role = 'remote_controller';
		expiresAt = lease.expiresAtMs;
	}

	function controlState(): ControlState {
		if (role === 'revoked') return 'revoked';
		if (disconnected) return 'disconnected';
		if (role === 'presenter') return 'presenting';
		if (role === 'remote_controller') {
			const time = now();
			if (expiresAt !== null && Number.isFinite(time) && time >= 0 && time < expiresAt) return 'controlling';
			expiresAt = null;
			return 'lease_expired';
		}
		return followPresenter ? 'following' : 'browsing';
	}

	function revoke() {
		if (role === 'revoked') return;
		generation++;
		role = 'revoked';
		expiresAt = null;
		speakerNotes = null;
	}

	return {
		get role() { return role; },
		get controlState() { return controlState(); },
		get presenterGeneration() { return generation; },
		get followPresenter() { return followPresenter; },
		get presenterPageIndex() { return presenterPageIndex; },
		get localPageIndex() { return localPageIndex; },
		readNotes() { return speakerNotes; },

		can(action: 'request' | 'advance' | 'grant' | 'revoke' | 'readNotes', commandGeneration: number) {
			if (commandGeneration !== generation) return false;
			const state = controlState();
			if (action === 'request' || action === 'advance') {
				return pages > 0 && (state === 'controlling' || state === 'presenting');
			}
			return state === 'presenting' && (action === 'grant' || action === 'revoke' || action === 'readNotes');
		},

		bufferNotes(text: string, checkpointSeq: number) {
			if (controlState() === 'presenting' && checkpointSeq === sequence) speakerNotes = text;
		},

		jumpLocal(index: number) {
			if (role !== 'audience' || disconnected || !pages) return;
			followPresenter = false;
			localPageIndex = clampPageIndex(index, pages);
		},

		refollow() {
			if (role !== 'audience' || disconnected) return;
			followPresenter = true;
			localPageIndex = presenterPageIndex;
		},

		pageChange(next: Checkpoint, pageCount: number) {
			if (disconnected || role === 'revoked' || next.presentationId !== presentationId
				|| !Number.isSafeInteger(next.checkpointSeq) || next.checkpointSeq < sequence) return;
			if (next.status !== 'ACTIVE' || next.presenterGeneration !== generation
				|| next.myParticipantId !== myParticipantId || next.amPresenter !== (role === 'presenter')) {
				revoke();
				return;
			}
			sequence = next.checkpointSeq;
			speakerNotes = null;
			pages = count(pageCount);
			presenterPageIndex = clampPageIndex(next.pageIndex, pages);
			localPageIndex = followPresenter ? presenterPageIndex : clampPageIndex(localPageIndex, pages);
		},

		disconnect() {
			disconnected = true;
			expiresAt = null;
			speakerNotes = null;
		},
		// Inbound invalidation only. Requesting revocation requires can('revoke', ...).
		revoke,
	};
}

/** Defense in depth after server text isolation. Rebuild dense playback
 * order from explicitly visible slides, never forwarding source objects. */
export function projectForAudience(payload: unknown) {
	const slides: { index: number; lines: string[] }[] = [];
	const source = field(payload, 'slides');
	if (Array.isArray(source)) {
		for (let i = 0; i < source.length; i++) {
			const slide = field(source, String(i));
			if (field(slide, 'hidden') !== false) continue;
			const lines = field(slide, 'lines');
			if (!Array.isArray(lines)) continue;
			const visible: string[] = [];
			for (let j = 0; j < lines.length; j++) {
				const line = field(lines, String(j));
				if (typeof line === 'string') visible.push(line);
			}
			slides.push({ index: slides.length, lines: visible });
		}
	}
	return { slides };
}

// Synthetic, per-item journal. Each endpoint has one writer and contiguous
// revisions. A vector includes the change itself and the peer revision it saw.
type Endpoint = 'classic' | 'setjoin';
type Vector = Readonly<Record<Endpoint, number>>;

export type NoteSource = Readonly<{
	mailboxId: string;
	itemId: string;
	surface: 'private' | 'shared' | 'mail-reference';
}>;

export type NoteChange = Readonly<{
	source: NoteSource;
	origin: Endpoint;
	vector: Vector;
} & (
	| { kind: 'create' | 'edit'; body: string }
	| { kind: 'delete'; body?: never }
)>;

export type NoteEvent = NoteChange
	| Readonly<{ kind: 'unreachable' }>
	| Readonly<{ kind: 'reconnected' }>
	| Readonly<{ kind: 'revoked' }>;

type Protocol = 'unverified' | 'unreachable' | 'import-only';

type Outcome =
	| 'accepted' | 'duplicate' | 'wrong-source' | 'invalid-vector' | 'missing-revision'
	| 'revision-collision' | 'invalid-operation' | 'tombstoned' | 'resolution-required'
	| 'unreachable' | 'reconnected' | 'deferred';

export type NoteResult =
	| Readonly<{ state: 'revoked' }>
	| Readonly<{
		state: 'empty' | 'present' | 'deleted' | 'conflict';
		versions: readonly NoteChange[];
		/** One result per input event. Keep the journal for review and explicit retries. */
		outcomes: readonly Outcome[];
		protocol: Protocol;
		lastImported: Vector | null;
	}>;

function sameSource(a: NoteSource, b: NoteSource): boolean {
	if (!a || !b) return false;
	return a.mailboxId === b.mailboxId && a.itemId === b.itemId && a.surface === b.surface;
}

type History = Record<Endpoint, NoteChange[]>;

// Only the latest revision from each writer can still be concurrent.
function versions(history: History): NoteChange[] {
	const classic = history.classic.at(-1);
	const setjoin = history.setjoin.at(-1);
	if (!classic) return setjoin ? [setjoin] : [];
	if (!setjoin || classic.vector.setjoin === setjoin.vector.setjoin) return [classic];
	if (setjoin.vector.classic === classic.vector.classic) return [setjoin];
	return [classic, setjoin];
}

function record(history: History, change: NoteChange): Outcome {
	const { origin, vector, kind } = change;
	const peer = origin === 'classic' ? 'setjoin' : 'classic';
	const own = history[origin];
	const other = history[peer];
	const revision = vector[origin];
	const seen = vector[peer];
	if (!Number.isSafeInteger(revision) || revision < 1 || !Number.isSafeInteger(seen) || seen < 0) {
		return 'invalid-vector';
	}

	// The source, writer and revision form the replay key. Check the original
	// payload even for an old import that is no longer a visible version.
	const previous = own[revision - 1];
	if (previous) {
		return previous.vector[peer] === seen && previous.kind === kind && previous.body === change.body
			? 'duplicate' : 'revision-collision';
	}
	if (revision !== own.length + 1 || seen > other.length) return 'missing-revision';
	const last = own.at(-1);
	if (last && seen < last.vector[peer]) return 'invalid-vector';
	if ((kind === 'create') !== (revision === 1 && seen === 0)) return 'invalid-operation';
	const observed = other[seen - 1];
	if (last?.kind === 'delete' || observed?.kind === 'delete') return 'tombstoned';

	// Compare the two parents at the writer's base, even if the peer has
	// since advanced. An ordinary edit or delete cannot resolve a fork.
	if (last && observed && seen > last.vector[peer] && observed.vector[origin] < last.vector[origin]) {
		return 'resolution-required';
	}
	own.push(change);
	return 'accepted';
}

function snapshot(source: NoteSource, change: NoteChange): NoteChange {
	const { origin, kind, vector: { classic, setjoin } } = change;
	const vector = Object.freeze({ classic, setjoin });
	return kind === 'delete'
		? Object.freeze({ source, origin, vector, kind })
		: Object.freeze({ source, origin, vector, kind, body: change.body });
}

/**
 * Fold one synthetic session in delivery order. An unavailable Classic input
 * needs explicit redelivery. Reconnection alone proves no successful import.
 * Access is an input for each exact source, never inferred from another copy.
 */
export function reconcileNote(
	source: NoteSource,
	authorizedSources: readonly NoteSource[],
	journal: readonly NoteEvent[]
): NoteResult {
	const revoked = Object.freeze({ state: 'revoked' } as const);
	if (typeof source?.mailboxId !== 'string' || !source.mailboxId.trim()
		|| typeof source.itemId !== 'string' || !source.itemId.trim()
		|| !['private', 'shared', 'mail-reference'].includes(source.surface)
		|| !Array.isArray(authorizedSources) || !authorizedSources.some(grant => sameSource(grant, source))) return revoked;

	const { mailboxId, itemId, surface } = source;
	const identity = Object.freeze({ mailboxId, itemId, surface });
	const history: History = { classic: [], setjoin: [] };
	const outcomes: Outcome[] = [];
	let protocol: Protocol = 'unverified';
	let lastImported: Vector | null = null;
	for (const event of journal) {
		switch (event?.kind) {
			case 'revoked':
				return revoked;
			case 'unreachable':
			case 'reconnected':
				protocol = event.kind === 'unreachable' ? 'unreachable' : 'unverified';
				outcomes.push(event.kind);
				continue;
			case 'create':
			case 'edit':
			case 'delete':
				break;
			default:
				outcomes.push('invalid-operation');
				continue;
		}
		if (!sameSource(identity, event.source)) {
			outcomes.push('wrong-source');
			continue;
		}
		if (event.origin === 'classic' && protocol === 'unreachable') {
			outcomes.push('deferred');
			continue;
		}
		// Validate before snapshotting, which would discard a malformed delete payload.
		if ((event.origin !== 'classic' && event.origin !== 'setjoin')
			|| (event.kind === 'delete' ? event.body !== undefined : typeof event.body !== 'string')) {
			outcomes.push('invalid-operation');
			continue;
		}
		if (!event.vector) {
			outcomes.push('invalid-vector');
			continue;
		}
		const change = snapshot(identity, event);
		const outcome = record(history, change);
		outcomes.push(outcome);
		if (change.origin === 'classic' && outcome === 'accepted') {
			protocol = 'import-only';
			lastImported = change.vector;
		}
	}

	const heads = versions(history);
	return Object.freeze({
		state: heads.length === 0 ? 'empty' : heads.length === 2 ? 'conflict'
			: heads[0].kind === 'delete' ? 'deleted' : 'present',
		versions: Object.freeze(heads),
		outcomes: Object.freeze(outcomes),
		protocol,
		lastImported
	});
}

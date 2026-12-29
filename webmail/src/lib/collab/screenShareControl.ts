// G11 synthetic transitions only. Scope, participant identities and grant facts
// would have to come from the server. This module has no media or input access.
export interface ScreenShareScope {
	readonly kind: 'call' | 'channel-meeting';
	readonly meetingId: number;
}

interface WindowGrant {
	readonly presenterId: number;
	readonly windowId: string;
	readonly eligibleControllers: readonly number[];
}

export interface ScreenShareState extends ScreenShareScope {
	readonly phase: 'idle' | 'ready' | 'sharing' | 'paused' | 'disconnected';
	/** Highest grant generation seen, retained after teardown. */
	readonly generation: number;
	readonly revision: number;
	readonly grant: WindowGrant | null;
	readonly requestedBy: number | null;
	/** Remote control only. Null leaves input with the presenter. */
	readonly controllerId: number | null;
}

interface ParticipantAction {
	readonly generation: number;
	readonly actorId: number;
}

type ConsentAction = ParticipantAction & { readonly revision: number } & (
	| {
			readonly type: 'start' | 'resume';
			readonly surface: 'window' | 'monitor' | 'browser';
			readonly windowId: string;
	  }
	| { readonly type: 'request-control' }
	| { readonly type: 'grant-control'; readonly targetId: number }
);

export type ScreenShareEvent = ScreenShareScope & (
	// Trusted observations, separate from participant actions.
	| (WindowGrant & { readonly type: 'authorize'; readonly generation: number; readonly revision: number })
	| { readonly type: 'revoke'; readonly generation: number }
	| { readonly type: 'window-lost'; readonly generation: number }
	| { readonly type: 'disconnect' }
	| { readonly type: 'reconnect' }
	| (ParticipantAction & { readonly type: 'pause' })
	| (ParticipantAction & { readonly type: 'reclaim' })
	| (ParticipantAction & { readonly type: 'stop' })
	| ConsentAction
);

type Outcome =
	| 'authorized' | 'started' | 'paused' | 'resumed' | 'stopped' | 'window-lost'
	| 'control-requested' | 'control-granted' | 'reclaimed' | 'revoked'
	| 'disconnected' | 'reconnected'
	| 'wrong-meeting' | 'invalid-grant' | 'stale' | 'wrong-phase' | 'not-presenter'
	| 'window-mismatch' | 'ineligible' | 'control-busy' | 'no-matching-request';

export interface ScreenShareResult {
	readonly outcome: Outcome;
	readonly state: ScreenShareState;
	/** The only surface the model permits exposing, including during teardown. */
	readonly visibleWindowId: string | null;
}

function positiveId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

const noControl = Object.freeze({ requestedBy: null, controllerId: null });

export function initialScreenShare({ kind, meetingId }: ScreenShareScope): ScreenShareState {
	if ((kind !== 'call' && kind !== 'channel-meeting') || !positiveId(meetingId)) {
		throw new RangeError('Invalid screen share scope');
	}
	return Object.freeze({
		kind, meetingId, phase: 'idle', generation: 0, revision: 0, grant: null, ...noControl,
	});
}

function copyGrant({ presenterId, windowId, eligibleControllers }: WindowGrant): WindowGrant | null {
	// Opaque synthetic window handles only. Never copy titles or a list of open windows.
	if (!positiveId(presenterId) || typeof windowId !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(windowId)
		|| !Array.isArray(eligibleControllers)) return null;
	const controllers: readonly number[] = Object.freeze([...eligibleControllers]);
	if (controllers.some(id => !positiveId(id) || id === presenterId)) return null;
	return Object.freeze({ presenterId, windowId, eligibleControllers: controllers });
}

/** Feed back the last returned state for this meeting. Refusals preserve it exactly. */
export function stepScreenShare(state: ScreenShareState, event: ScreenShareEvent): ScreenShareResult {
	function result(outcome: Outcome, next = state): ScreenShareResult {
		const visibleWindowId = next.phase === 'sharing' ? next.grant?.windowId ?? null : null;
		return Object.freeze({ outcome, state: next, visibleWindowId });
	}

	function change(outcome: Outcome, patch: Partial<ScreenShareState>): ScreenShareResult {
		return result(outcome, Object.freeze({ ...state, ...patch, revision: state.revision + 1 }));
	}

	function clear(outcome: Outcome, phase: 'idle' | 'disconnected', generation = state.generation) {
		return change(outcome, { phase, generation, grant: null, ...noControl });
	}

	if (event.kind !== state.kind || event.meetingId !== state.meetingId) return result('wrong-meeting');
	const { phase, generation, grant } = state;
	switch (event.type) {
		case 'disconnect':
			return clear('disconnected', 'disconnected');
		case 'reconnect':
			return phase === 'disconnected' ? clear('reconnected', 'idle') : result('wrong-phase');
		case 'revoke':
		case 'window-lost':
			// A teardown can arrive before authorization for the same generation.
			if (!positiveId(event.generation) || event.generation < generation) return result('stale');
			if (!grant && event.generation === generation) return result('stale');
			return clear(event.type === 'revoke' ? 'revoked' : 'window-lost',
				phase === 'disconnected' ? phase : 'idle', event.generation);
		case 'authorize': {
			if (phase !== 'idle') return result('wrong-phase');
			if (event.revision !== state.revision || !positiveId(event.generation)
				|| event.generation <= generation) return result('stale');
			const nextGrant = copyGrant(event);
			if (!nextGrant) return result('invalid-grant');
			return change('authorized', { phase: 'ready', generation: event.generation, grant: nextGrant });
		}
	}

	if (!grant || event.generation !== generation) return result('stale');
	const { actorId } = event;
	if (event.type !== 'request-control' && actorId !== grant.presenterId) return result('not-presenter');
	// Safety actions must still work when a concurrent request or approval changed the revision.
	switch (event.type) {
		case 'stop':
			return clear('stopped', 'idle');
		case 'pause':
			if (phase !== 'sharing') return result('wrong-phase');
			return change('paused', { phase: 'paused', ...noControl });
		case 'reclaim':
			if (phase !== 'sharing') return result('wrong-phase');
			return change('reclaimed', noControl);
	}

	if (event.revision !== state.revision) return result('stale');
	switch (event.type) {
		case 'start':
		case 'resume':
			if (phase !== (event.type === 'start' ? 'ready' : 'paused')) return result('wrong-phase');
			if (event.surface !== 'window' || event.windowId !== grant.windowId) return result('window-mismatch');
			return change(event.type === 'start' ? 'started' : 'resumed', { phase: 'sharing' });
		case 'request-control':
			if (phase !== 'sharing') return result('wrong-phase');
			if (!grant.eligibleControllers.includes(actorId)) return result('ineligible');
			if (state.controllerId !== null || state.requestedBy !== null) return result('control-busy');
			return change('control-requested', { requestedBy: actorId });
		case 'grant-control':
			if (phase !== 'sharing') return result('wrong-phase');
			if (state.controllerId !== null) return result('control-busy');
			if (state.requestedBy === null || event.targetId !== state.requestedBy) {
				return result('no-matching-request');
			}
			return change('control-granted', { requestedBy: null, controllerId: event.targetId });
	}
}

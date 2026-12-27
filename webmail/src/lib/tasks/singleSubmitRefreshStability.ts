/** One synthetic creation. The token is local to the check, never a JMAP creation key. */
export interface SingleSubmitCheck {
	readonly accountId: string;
	readonly token: string;
	readonly phase: 'ready' | 'submitting' | 'refreshing' | 'passed' | 'failed';
	readonly postCount: number;
	readonly duplicateWhileInFlight: boolean;
	readonly createdTaskId: string | null;
	readonly refresh: number;
	readonly matchingCards: number;
}

export type SingleSubmitEvent =
	// Count every routed Task/set independently of the submit guard.
	| { readonly type: 'post' }
	| { readonly type: 'finish' }
	| ({ readonly accountId: string; readonly token: string } & (
		| { readonly type: 'submit' }
		// The verified Task/set created.k1.id, or null for an unconfirmed write.
		| { readonly type: 'receipt'; readonly createdId: string | null }
		| { readonly type: 'refresh-started' }
		| { readonly type: 'rendered'; readonly refresh: number; readonly taskIds: readonly string[] }
	));

export function createSingleSubmitCheck(accountId: string, token: string): SingleSubmitCheck {
	if (!accountId.trim() || !token.trim()) throw new RangeError('Missing account or submission token');
	return Object.freeze({
		accountId, token, phase: 'ready', postCount: 0, duplicateWhileInFlight: false,
		createdTaskId: null, refresh: 0, matchingCards: 0,
	});
}

export function isObservingSingleSubmit(state: SingleSubmitCheck): boolean {
	return state.phase === 'submitting' || state.phase === 'refreshing';
}

/** Only ready → submitting admits a write. Finish represents removing the route. */
export function updateSingleSubmitCheck(
	state: SingleSubmitCheck,
	event: SingleSubmitEvent,
): SingleSubmitCheck {
	if (state.phase === 'passed' || state.phase === 'failed') return state;
	if (event.type === 'finish') {
		const passed = state.phase === 'refreshing' && state.duplicateWhileInFlight &&
			state.postCount === 1 && state.matchingCards === 1;
		return Object.freeze({ ...state, phase: passed ? 'passed' : 'failed' });
	}
	if (event.type === 'post') {
		if (!isObservingSingleSubmit(state)) return state;
		return Object.freeze({ ...state, postCount: state.postCount + 1 });
	}
	if (event.accountId !== state.accountId || event.token !== state.token) return state;

	switch (event.type) {
		case 'submit':
			if (state.phase === 'ready') return Object.freeze({ ...state, phase: 'submitting' });
			if (state.phase !== 'submitting' || state.postCount !== 1 || state.duplicateWhileInFlight) {
				return state;
			}
			return Object.freeze({ ...state, duplicateWhileInFlight: true });
		case 'receipt': {
			if (state.phase !== 'submitting' || state.postCount === 0) return state;
			const id = event.createdId;
			if (!id || !/^[1-9]\d{0,18}$/.test(id) || (id.length === 19 && id > '9223372036854775807')) {
				return Object.freeze({ ...state, phase: 'failed' });
			}
			// Keep the cleanup target even if the board never renders or a second POST escapes.
			return Object.freeze({ ...state, phase: 'refreshing', createdTaskId: id });
		}
		case 'refresh-started':
			if (state.phase !== 'refreshing') return state;
			return Object.freeze({ ...state, refresh: state.refresh + 1, matchingCards: 0 });
		case 'rendered': {
			if (state.refresh === 0 || event.refresh !== state.refresh) return state;
			const matchingCards = event.taskIds.filter((id) => id === state.createdTaskId).length;
			return Object.freeze({ ...state, matchingCards });
		}
	}
}

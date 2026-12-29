import {
	EDGE_DEFAULT_ALLOW_STATUSES,
	createEdgeClient,
	toEdgeProblemError,
	type components,
} from '$lib/edge/client';
import * as authModule from '$lib/stores/auth';

export type AgentPendingAction = components['schemas']['Agent.AgentPendingActionResponse'];

export interface AgentPendingRefreshOptions {
	signal?: AbortSignal;
	status?:
		| 'pending'
		| 'executing'
		| 'executed'
		| 'rejected'
		| 'expired'
		| 'cancelled'
		| 'failed'
		| 'awaiting_org_approval'
		| '';
	limit?: number;
}

/**
 * Process-wide reactive store for personal Agent pending confirmation actions.
 * Populated via idle rail-badge hydration, live SyncCoordinator `AgentPending`
 * wakeups, and `/settings/connected-agents`; torn down on auth reset/logout.
 */
class AgentPendingStore {
	actions = $state<AgentPendingAction[]>([]);
	pendingCount = $state(0);
	disabled = $state(false);
	loading = $state(false);
	error = $state<string | null>(null);

	#generation = 0;
	#request = 0;
	#inFlight: Promise<void> | null = null;

	get generation(): number {
		return this.#generation;
	}

	async refresh(options: AgentPendingRefreshOptions = {}): Promise<void> {
		if (options.signal?.aborted) return;
		const isDefaultRefresh = !options.signal && options.status === undefined && options.limit === undefined;
		if (this.#inFlight && isDefaultRefresh) return this.#inFlight;
		// A filtered refresh supersedes any earlier badge read in the same login.
		const request = ++this.#request;
		this.#inFlight = null;
		this.loading = true;
		const run = (async () => {
			try {
				const client = createEdgeClient({
					loginRedirect: null,
					allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 403],
				});
				const { data, error, response } = await client.GET('/api/v1/agent/actions', {
					params: {
						query: {
							status: options.status ?? 'pending',
							limit: options.limit ?? 50,
						},
					},
					signal: options.signal,
				});
				if (request !== this.#request || options.signal?.aborted) return;

				if (response.status === 403) {
					const problem = toEdgeProblemError(error, response);
					if (problem.type === 'agent_access_disabled' || response.status === 403) {
						this.actions = [];
						this.pendingCount = 0;
						this.disabled = true;
						this.error = null;
						return;
					}
				}

				if (!response.ok || !data) {
					const problem = toEdgeProblemError(error, response);
					this.error = problem.detail || `Failed to load pending actions (${response.status})`;
					return;
				}

				const list = data.actions;
				if (!Array.isArray(list) || list.some(action => !action || typeof action !== 'object' ||
					typeof action.actionId !== 'string' || !action.actionId.trim() ||
					typeof action.status !== 'string' || !action.status.trim())) {
					throw new Error('Invalid pending actions');
				}
				const count = data.pendingCount ?? list.filter(action => action.status === 'pending').length;
				if (!Number.isSafeInteger(count) || count < 0) throw new Error('Invalid pending count');
				this.actions = list;
				this.pendingCount = count;
				this.disabled = false;
				this.error = null;
			} catch (err) {
				if (request !== this.#request || options.signal?.aborted) return;
				if ((err as { name?: string })?.name === 'AbortError') return;
				this.error = err instanceof Error ? err.message : 'Failed to load pending actions';
			} finally {
				if (request === this.#request) {
					this.loading = false;
					this.#inFlight = null;
				}
			}
		})();

		if (isDefaultRefresh) {
			this.#inFlight = run;
		}
		return run;
	}

	reset(): void {
		this.#generation += 1;
		this.#request += 1;
		this.#inFlight = null;
		this.actions = [];
		this.pendingCount = 0;
		this.disabled = false;
		this.loading = false;
		this.error = null;
	}
}

export const agentPendingStore = new AgentPendingStore();

try {
	const register = (authModule as Record<string, unknown>)['registerAuthSessionTeardown'];
	if (typeof register === 'function') {
		(register as (cb: () => void) => void)(() => agentPendingStore.reset());
	}
} catch {
	// Partial Vitest mocks of $lib/stores/auth may omit registerAuthSessionTeardown.
}

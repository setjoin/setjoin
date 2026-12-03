import { agentPendingStore } from '$lib/stores/agentPending.svelte';
import { createJmapRefreshAdapter } from './jmapOnline';
import type { SyncScopeAdapter } from '../../core/types.js';

export const AGENT_PENDING_DEBOUNCE_MS = 150;

export interface AgentPendingSyncAdapterOptions {
	mailboxScopeId?: string;
	debounceMs?: number;
	refresh?: (signal: AbortSignal) => Promise<void> | void;
	onRevoke?: () => Promise<void> | void;
}

/**
 * SyncScopeAdapter for personal Agent pending-action wakeups (`dataTypes: ['AgentPending']`)
 * and reconnect catch-up, keeping Settings/Connected-Agents badges live without polling.
 */
export function createAgentPendingSyncAdapter(
	options: AgentPendingSyncAdapterOptions = {},
): SyncScopeAdapter {
	const refresh =
		options.refresh ??
		((signal: AbortSignal) => agentPendingStore.refresh({ signal }));

	return createJmapRefreshAdapter({
		consumerId: 'agent:pending',
		mailboxScopeId: options.mailboxScopeId ?? 'primary',
		dataTypes: ['AgentPending'],
		debounceMs: options.debounceMs ?? AGENT_PENDING_DEBOUNCE_MS,
		refresh,
		onRevoke:
			options.onRevoke ??
			(() => {
				agentPendingStore.reset();
			}),
	});
}

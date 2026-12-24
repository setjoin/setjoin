/**
 * Single source of truth for the eleven supported Agent Access scopes.
 * The order and membership mirror `ALL_SUPPORTED_SCOPES` in the server's
 * `server/crates/domains/agent/src/oauth.rs` contract.
 */
export const AGENT_SCOPES = [
	'mail:read',
	'calendar:read',
	'drive:read',
	'chat:read',
	'mail:write_local',
	'calendar:write_local',
	'drive:write_local',
	'mail:act',
	'calendar:act',
	'drive:act',
	'chat:act',
] as const;

export type AgentScope = (typeof AGENT_SCOPES)[number];
export type AgentScopeGroupId = 'read' | 'write_local' | 'act';

export const AGENT_SCOPE_LABEL_KEYS: Record<AgentScope, string> = {
	'mail:read': 'agent.consent_review.scope_mail_read',
	'calendar:read': 'agent.consent_review.scope_calendar_read',
	'drive:read': 'agent.consent_review.scope_drive_read',
	'chat:read': 'agent.consent_review.scope_chat_read',
	'mail:write_local': 'agent.consent_review.scope_mail_write_local',
	'calendar:write_local': 'agent.consent_review.scope_calendar_write_local',
	'drive:write_local': 'agent.consent_review.scope_drive_write_local',
	'mail:act': 'agent.consent_review.scope_mail_act',
	'calendar:act': 'agent.consent_review.scope_calendar_act',
	'drive:act': 'agent.consent_review.scope_drive_act',
	'chat:act': 'agent.consent_review.scope_chat_act',
};

export interface AgentScopeGroup {
	id: AgentScopeGroupId;
	titleKey: string;
	scopes: readonly AgentScope[];
}

export const AGENT_SCOPE_GROUPS: readonly AgentScopeGroup[] = [
	{
		id: 'read',
		titleKey: 'agent.consent_review.group_read',
		scopes: ['mail:read', 'calendar:read', 'drive:read', 'chat:read'],
	},
	{
		id: 'write_local',
		titleKey: 'agent.consent_review.group_write_local',
		scopes: ['mail:write_local', 'calendar:write_local', 'drive:write_local'],
	},
	{
		id: 'act',
		titleKey: 'agent.consent_review.group_act',
		scopes: ['mail:act', 'calendar:act', 'drive:act', 'chat:act'],
	},
];

export function isAgentScope(scope: string): scope is AgentScope {
	return (AGENT_SCOPES as readonly string[]).includes(scope);
}

/** Return the localized description key for a known scope, or null for an unknown raw id. */
export function agentScopeLabelKey(scope: string): string | null {
	return isAgentScope(scope) ? AGENT_SCOPE_LABEL_KEYS[scope] : null;
}

import { describe, expect, it } from 'vitest';
import {
	AGENT_SCOPES,
	AGENT_SCOPE_GROUPS,
	AGENT_SCOPE_LABEL_KEYS,
	agentScopeLabelKey,
	isAgentScope,
} from './scopes';

describe('Agent Access scope metadata', () => {
	it('mirrors the eleven server-supported scopes once across read/write_local/act groups', () => {
		expect(AGENT_SCOPES).toHaveLength(11);
		expect(new Set(AGENT_SCOPES).size).toBe(11);
		const grouped = AGENT_SCOPE_GROUPS.flatMap((group) => group.scopes);
		expect(grouped).toEqual([...AGENT_SCOPES]);
		for (const scope of AGENT_SCOPES) {
			expect(AGENT_SCOPE_LABEL_KEYS[scope]).toMatch(/^agent\.consent_review\.scope_/);
		}
	});

	it('classifies known scopes and never invents a description for unknown identifiers', () => {
		expect(isAgentScope('mail:read')).toBe(true);
		expect(agentScopeLabelKey('drive:act')).toBe('agent.consent_review.scope_drive_act');
		expect(isAgentScope('mail:delete')).toBe(false);
		expect(agentScopeLabelKey('mail:delete')).toBeNull();
	});
});

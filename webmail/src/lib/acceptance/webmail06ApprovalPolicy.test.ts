import { describe, expect, it } from 'vitest';
import { AGENT_SCOPES, AGENT_SCOPE_LABEL_KEYS } from '../agent/scopes';
import de from '../i18n/de';
import en from '../i18n/en';
import zh from '../i18n/zh';
import {
	describeAgentScope,
	evaluateWebmail06ApprovalPolicy as evaluate,
	reviewAgentReturn,
	type Webmail06ApprovalPolicy
} from './webmail06ApprovalPolicy';

const asOfMs = Date.parse('2024-06-15T12:00:00Z');
const request = {
	ref: 'share-folder-7-revision-2',
	requesterUserId: 11,
	assignedApproverUserId: 22,
	status: 'pending',
	expiresAtMs: asOfMs + 60_000,
	grantId: 'grant-1',
	clientId: 'client-1',
	scopes: ['drive:read', 'drive:act']
} as const;
const grant = {
	id: request.grantId,
	userId: request.requesterUserId,
	clientId: request.clientId,
	status: 'active',
	scopes: request.scopes
} as const;
const client = { id: request.clientId, allowedScopes: request.scopes } as const;
const fixture: Webmail06ApprovalPolicy = {
	agentAccessEnabled: true,
	asOfMs,
	reviewedRef: request.ref,
	approverUserId: request.assignedApproverUserId,
	request,
	grant,
	client,
	maxScopes: AGENT_SCOPES
};

describe('T10 agent task return', () => {
	it('resumes only the original safe task for preview', () => {
		for (const task of ['/agent/confirm/share-7', '/agent/oauth/authorize?client_id=client-1']) {
			expect(reviewAgentReturn(task, task)).toBe('preview');
		}
		expect(reviewAgentReturn('/agent/confirm/share-7', '/agent/confirm/share-8'))
			.toBe('reopen-original');
		expect(reviewAgentReturn('/agent/confirm/share-7', null)).toBe('reopen-original');
		for (const unsafe of ['//outside.invalid', 'https://outside.invalid', '/inbox',
			'/agent/confirm/a%2fb', '/agent/confirm/../confirm/share-7']) {
			expect(reviewAgentReturn(unsafe, unsafe)).toBe('reopen-original');
		}
	});
});

describe('T10/T31/T36 agent scope review', () => {
	it('pairs all eleven raw names with distinct localized descriptions and capability groups', () => {
		expect(AGENT_SCOPES).toHaveLength(11);
		for (const catalog of [en, zh, de]) {
			const rows = AGENT_SCOPES.map((scope) => describeAgentScope(scope, catalog));
			expect(rows.map(({ raw }) => raw)).toEqual(AGENT_SCOPES);
			expect(rows.map(({ group }) => group)).toEqual([
				'read', 'read', 'read', 'read', 'write_local', 'write_local', 'write_local',
				'act', 'act', 'act', 'act'
			]);
			expect(rows.every(({ label }) => Boolean(label))).toBe(true);
			expect(new Set(rows.map(({ label }) => label)).size).toBe(11);
			for (const raw of AGENT_SCOPES) {
				expect(describeAgentScope(raw, catalog).label).toBe(catalog[AGENT_SCOPE_LABEL_KEYS[raw]]);
			}
		}
		expect(describeAgentScope('mail:act', zh).label).toBe('请求发送邮件或移到垃圾箱');
	});

	it('keeps an unknown scope inspectable without inferring a capability from its suffix', () => {
		const result = evaluate({ ...fixture, request: { ...request, scopes: ['other:act'] } }, en);
		expect(result.scopes).toEqual([{ raw: 'other:act', label: null, group: null }]);
		expect(result.decision).toBe('deny');
	});

	it('denies missing or untranslated labels even when the scope is otherwise valid', () => {
		const key = AGENT_SCOPE_LABEL_KEYS['drive:act'];
		for (const label of ['', '  ', key, 'drive:act']) {
			expect(evaluate(fixture, { ...en, [key]: label })).toMatchObject({
				decision: 'deny', reason: 'missing-label'
			});
		}
		expect(evaluate(fixture).decision).toBe('deny');
	});
});

describe('W06 independent approval policy', () => {
	it('only admits synthetic review and freezes a detached snapshot at every level', () => {
		const scopes = [...request.scopes];
		const result = evaluate({ ...fixture, request: { ...request, scopes } }, en);
		expect(result).toMatchObject({
			decision: 'eligible-for-review', reason: null, rolloutEnabled: false
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.scopes)).toBe(true);
		expect(result.scopes.every((row) => Object.isFrozen(row))).toBe(true);
		scopes.pop();
		expect(result.scopes.map(({ raw }) => raw)).toEqual(request.scopes);
	});

	it('rejects self-approval even if the requester was assigned as approver', () => {
		const result = evaluate({
			...fixture,
			approverUserId: request.requesterUserId,
			request: { ...request, assignedApproverUserId: request.requesterUserId }
		}, en);
		expect(result).toMatchObject({ decision: 'deny', reason: 'self-approval' });
	});

	it('denies absent, stale, mismatched or inactive evidence', () => {
		const changes: readonly Partial<Webmail06ApprovalPolicy>[] = [
			{ agentAccessEnabled: undefined }, { agentAccessEnabled: false },
			{ request: undefined }, { grant: undefined }, { client: undefined }, { maxScopes: undefined },
			{ reviewedRef: 'share-folder-7-revision-1' },
			{ reviewedRef: '', request: { ...request, ref: '' } },
			{ asOfMs: request.expiresAtMs }, { asOfMs: Number.NaN },
			{ request: { ...request, expiresAtMs: Infinity } },
			{ request: { ...request, status: 'denied' } },
			{ request: { ...request, status: 'applied' } },
			{ approverUserId: 33 }, { approverUserId: 0 },
			{ request: { ...request, requesterUserId: 0 }, grant: { ...grant, userId: 0 } },
			{ grant: { ...grant, status: 'revoked' } }, { grant: { ...grant, status: 'expired' } },
			{ grant: { ...grant, id: 'grant-2' } }, { grant: { ...grant, userId: 33 } },
			{ grant: { ...grant, clientId: 'client-2' } }, { client: { ...client, id: 'client-2' } }
		];
		for (const change of changes) {
			const result = evaluate({ ...fixture, ...change }, en);
			expect(result, JSON.stringify(change)).toMatchObject({ decision: 'deny', rolloutEnabled: false });
		}
	});

	it('requires every requested scope in the grant, client and policy without implicit upgrades', () => {
		const readOnly = ['drive:read'];
		const changes: readonly Partial<Webmail06ApprovalPolicy>[] = [
			{ grant: { ...grant, scopes: readOnly } },
			{ client: { ...client, allowedScopes: readOnly } },
			{ maxScopes: readOnly },
			{ maxScopes: [...request.scopes, '*'] },
			{ request: { ...request, scopes: [] } },
			{ request: { ...request, scopes: ['drive:read', 'drive:read'] } },
			{ request: { ...request, scopes: ['drive:read', 'drive:act '] } }
		];
		for (const change of changes) {
			expect(evaluate({ ...fixture, ...change }, en).decision, JSON.stringify(change)).toBe('deny');
		}
	});
});

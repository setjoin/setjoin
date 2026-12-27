import { goto } from '$app/navigation';
import { tick } from 'svelte';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';
import { clearToasts, toasts } from '$lib/components/ui';

const api = vi.hoisted(() => ({
	authList: vi.fn(), authUpdate: vi.fn(), adConfig: vi.fn(), adSet: vi.fn(), adTest: vi.fn(),
	adSync: vi.fn(), adHealth: vi.fn(), conflicts: vi.fn(), resolve: vi.fn(), resolveAll: vi.fn(),
	getMappings: vi.fn(), updateMappings: vi.fn(), ldapConfig: vi.fn(), ldapSet: vi.fn(),
	ldapTest: vi.fn(), ldapPreview: vi.fn(), ldapSync: vi.fn(), ldapHealth: vi.fn(), ldapLog: vi.fn(),
	identitySources: vi.fn(), identityPeople: vi.fn(), identityConflicts: vi.fn(),
	identityTransitions: vi.fn(), identityEvents: vi.fn(), identityPreview: vi.fn(),
	identityDetail: vi.fn(), identityChallenge: vi.fn(), identityChallengeComplete: vi.fn(),
	identityRequest: vi.fn(), identityExecute: vi.fn(), identityReport: vi.fn(),
	identitySourceDetail: vi.fn(), identitySourcePlan: vi.fn(), identitySourceApply: vi.fn(),
	identitySourceDryRun: vi.fn(), identitySourceActivate: vi.fn(), identitySourcePause: vi.fn(),
	identitySourceResume: vi.fn(), identitySourceRetire: vi.fn(), identitySourceSecret: vi.fn(),
	identityPersonDetail: vi.fn(), identityConflictDetail: vi.fn(), identityConflictDecide: vi.fn(),
	identityApprove: vi.fn(), identityDeny: vi.fn(), identityCancel: vi.fn(),
	identityRetry: vi.fn(), identityRollbackPreview: vi.fn(), identityRollback: vi.fn(),
	identityUpgradeStatus: vi.fn(),
	auditPolicy: vi.fn()
}));

vi.mock('$lib/admin/client', () => ({
	adminAuthMethodList: api.authList, adminAuthMethodUpdate: api.authUpdate,
	adminADConfig: api.adConfig, adminADSetConfig: api.adSet, adminADTestConnection: api.adTest,
	adminADSync: api.adSync, adminADHealth: api.adHealth, adminADConflicts: api.conflicts,
	adminADResolveConflict: api.resolve, adminADResolveAllConflicts: api.resolveAll,
	adminGetGroupMappings: api.getMappings, adminUpdateGroupMappings: api.updateMappings,
	adminLDAPConfig: api.ldapConfig, adminLDAPSetConfig: api.ldapSet, adminLDAPTestConnection: api.ldapTest,
	adminLDAPPreview: api.ldapPreview, adminLDAPSync: api.ldapSync, adminLDAPHealth: api.ldapHealth,
	adminLDAPSyncLog: api.ldapLog,
	adminIdentitySources: api.identitySources, adminIdentityPeople: api.identityPeople,
	adminIdentityConflicts: api.identityConflicts, adminIdentityTransitions: api.identityTransitions,
	adminIdentityEvents: api.identityEvents, adminIdentityTransitionPreview: api.identityPreview,
	adminIdentitySourceDetail: api.identitySourceDetail,
	adminIdentitySourcePlan: api.identitySourcePlan,
	adminIdentitySourceApply: api.identitySourceApply,
	adminIdentitySourceDryRun: api.identitySourceDryRun,
	adminIdentitySourceActivate: api.identitySourceActivate,
	adminIdentitySourcePause: api.identitySourcePause,
	adminIdentitySourceResume: api.identitySourceResume,
	adminIdentitySourceRetire: api.identitySourceRetire,
	adminIdentitySourceSecret: api.identitySourceSecret,
	adminIdentityPersonDetail: api.identityPersonDetail,
	adminIdentityConflictDetail: api.identityConflictDetail,
	adminIdentityConflictDecide: api.identityConflictDecide,
	adminIdentityTransitionDetail: api.identityDetail,
	adminIdentityTransitionChallenge: api.identityChallenge,
	adminIdentityTransitionChallengeComplete: api.identityChallengeComplete,
	adminIdentityTransitionRequest: api.identityRequest,
	adminIdentityTransitionApprove: api.identityApprove,
	adminIdentityTransitionDeny: api.identityDeny,
	adminIdentityTransitionExecute: api.identityExecute, adminIdentityTransitionReport: api.identityReport,
	adminIdentityTransitionCancel: api.identityCancel,
	adminIdentityTransitionRetry: api.identityRetry,
	adminIdentityTransitionRollbackPreview: api.identityRollbackPreview,
	adminIdentityTransitionRollback: api.identityRollback,
	adminIdentityUpgradeStatus: api.identityUpgradeStatus,
	getAuditPolicy: api.auditPolicy
}));

import Page from './+page.svelte';
import IdentityModelConsole from '$lib/components/admin/identity/IdentityModelConsole.svelte';

const health = {
	status: 'healthy', lastSync: '2026-07-20T01:02:03Z', checked: 10, created: 2,
	updated: 3, disabled: 1, skipped: 4, errors: 1, pendingConflicts: 1
};

function grantPermissions() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['auth'], permissions: ['identity.write'] } }
	} } as never);
}

function grantReadOnlyPermissions() {
	jmapSession.set({ accounts: {}, primaryAccounts: {}, capabilities: {
		'urn:setjoin:params:jmap:mail': { admin: { consoles: ['auth'], permissions: ['users.read'] } }
	} } as never);
}

async function renderPage() {
	const rendered = await renderAsUser(Page, {}, { isAdmin: true });
	grantPermissions();
	await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
	await waitFor(() => expect(screen.queryByText(/Loading identity data/)).not.toBeInTheDocument());
	return rendered;
}

async function renderIdentityConsole(props: {
	initialSection?: 'overview' | 'sources' | 'people' | 'conflicts' | 'transitions' | 'audit';
	selectedId?: string;
	sourceSetup?: boolean;
} = {}) {
	const rendered = await renderAsUser(IdentityModelConsole, props, { isAdmin: true });
	grantPermissions();
	return rendered;
}

describe('admin identity workflows', () => {
	beforeEach(() => {
		resetStores();
		vi.clearAllMocks();
		api.authList.mockResolvedValue([{ slug: 'password', name: 'Password', priority: 10, enabled: true }]);
		api.authUpdate.mockResolvedValue({});
		api.adConfig.mockResolvedValue({ ad_sync_domain: 'corp.local', ad_sync_bind_dn: 'CN=svc', ad_sync_interval_min: '30', ad_sync_auto_create_depts: 'true', ad_sync_proxy_as_aliases: 'false' });
		api.adSet.mockResolvedValue({}); api.adTest.mockResolvedValue({}); api.adSync.mockResolvedValue({});
		api.adHealth.mockResolvedValue(health);
		api.conflicts.mockResolvedValue([{ id: 8, email: 'alice@example.test', field: 'display_name', localValue: 'Alice', remoteValue: 'Alicia' }]);
		api.resolve.mockResolvedValue({}); api.resolveAll.mockResolvedValue({});
		api.getMappings.mockResolvedValue({ saml: { corp: [{ idp_group: 'Engineering', distribution_group_id: 2, admin_role: null, department_id: 4 }] }, oidc: {} });
		api.updateMappings.mockResolvedValue({});
		api.ldapConfig.mockResolvedValue({ ldap_sync_host: 'ldap.corp.local', ldap_sync_port: '636', ldap_sync_tls: 'true', ldap_sync_bind_dn: 'cn=svc', ldap_sync_base_dn: 'dc=corp,dc=local', ldap_sync_user_filter: '(objectClass=person)', ldap_sync_interval_min: '15', ldap_sync_auto_create_depts: 'true', ldap_sync_enabled: 'false' });
		api.ldapSet.mockResolvedValue({}); api.ldapTest.mockResolvedValue({ checked: 12 });
		api.ldapPreview.mockResolvedValue({ total: 2, rows: [
			{ email: 'new@example.test', displayName: 'New User', action: 'create', reason: null },
			{ email: 'old@example.test', displayName: 'Old User', action: 'disable', reason: 'missing' }
		] });
		api.ldapSync.mockResolvedValue({}); api.ldapHealth.mockResolvedValue(health);
		api.ldapLog.mockResolvedValue([{ syncedAt: '2026-07-20T01:02:03Z', checked: 10, created: 2, updated: 3, disabled: 1, skipped: 4, errors: 0 }]);
		api.identitySources.mockResolvedValue([{ sourceKey: 'legacy:ad', displayName: 'Corporate AD', kind: 'ad', state: 'active', generation: '3', capabilities: {}, attentionCount: 0 }]);
		api.identityPeople.mockResolvedValue([{ userId: '42', email: 'alice@example.test', displayName: 'Alice', enabled: true, lifecycleAuthority: 'source', sourceKey: 'legacy:ad', activeLinks: 2, detachedLinks: 0 }]);
		api.identityConflicts.mockResolvedValue([{ id: '00000000-0000-0000-0000-000000000001', sourceKey: 'legacy:ad', evidenceClass: 'conflict', state: 'pending', generation: '1', explanation: 'Anchor collision requires proof' }]);
		api.identityTransitions.mockResolvedValue([{ id: '00000000-0000-0000-0000-000000000002', userId: '42', kind: 'directory_to_local', state: 'completed', sourceKey: 'legacy:ad', protected: false, pendingEffects: 0 }]);
		api.identityEvents.mockResolvedValue([{ id: '9', occurredAt: '2026-07-25T00:00:00Z', action: 'authority_changed', reason: 'approved migration', correlationId: '00000000-0000-0000-0000-000000000003' }]);
		const sourceDocument = {
			apiVersion: 'setjoin.io/v1',
			kind: 'IdentitySource',
			metadata: { sourceKey: 'legacy:ad', displayName: 'Corporate AD' },
			spec: { type: 'ad', capabilities: { immutableSubject: true } },
		};
		const sourceDetail = {
			sourceKey: 'legacy:ad',
			displayName: 'Corporate AD',
			kind: 'ad',
			state: 'active',
			generation: '3',
			mappingVersion: '7',
			capabilities: { immutableSubject: true },
			lastSuccessAt: '2026-07-25T00:00:00Z',
			lastFailureAt: 'not-a-date',
			lastErrorCode: 'LDAP_TIMEOUT',
			document: sourceDocument,
			secretConfigured: { bindPassword: true },
		};
		api.identitySourceDetail.mockResolvedValue(sourceDetail);
		api.identitySourcePlan.mockImplementation(async (desired) => ({
			sourceKey: 'corp-ldap',
			create: true,
			changed: true,
			desired,
			operations: ['create draft', 'validate mapping'],
		}));
		api.identitySourceApply.mockResolvedValue({ sourceKey: 'corp-ldap', generation: '1' });
		api.identitySourceDryRun.mockResolvedValue({ generation: '3', valid: true, personWrites: 12 });
		api.identitySourceActivate.mockResolvedValue({ generation: '4', state: 'active' });
		api.identitySourcePause.mockResolvedValue({ generation: '4', state: 'paused' });
		api.identitySourceResume.mockResolvedValue({ generation: '4', state: 'active' });
		api.identitySourceRetire.mockResolvedValue({ generation: '4', state: 'retired' });
		api.identitySourceSecret.mockResolvedValue({ generation: '4', secretConfigured: { bindPassword: true } });
		api.identityPersonDetail.mockResolvedValue({
			userId: '42',
			email: 'alice@example.test',
			displayName: 'Alice',
			enabled: true,
			relationship: 'member',
			protected: true,
			lifecycleAuthority: {
				kind: 'source',
				generation: '5',
				linkId: 'link-1',
				sourceKey: 'legacy:ad',
			},
			recovery: {
				hasLocalPassword: true,
				passkeyCount: 2,
				activeAuthenticationLinks: 1,
			},
			links: [{
				id: 'link-1',
				sourceKey: 'legacy:ad',
				sourceKind: 'ad',
				purposes: ['authentication', 'lifecycle'],
				state: 'active',
				generation: '5',
				linkMethod: 'immutable_subject',
				subjectFingerprint: 'sha256:subject',
				firstSeenAt: '2026-07-20T00:00:00Z',
				lastSeenAt: '2026-07-25T00:00:00Z',
			}],
			fieldAuthority: [{
				field: 'display_name',
				authorityKind: 'source',
				sourceKey: 'legacy:ad',
				linkId: 'link-1',
				generation: '5',
				localOverrideState: 'none',
			}],
			entitlementProvenance: [{
				id: 'grant-1',
				targetKind: 'person',
				targetId: '42',
				entitlementKind: 'group',
				entitlementId: 'engineering',
				provenanceKind: 'source',
				sourceKey: 'legacy:ad',
				linkId: 'link-1',
				sourceGeneration: '5',
			}],
			transitionHistory: [{
				id: 'transition-old',
				kind: 'directory_to_local',
				state: 'completed',
				protected: false,
				generation: '2',
				createdAt: '2026-07-20T00:00:00Z',
				updatedAt: '2026-07-21T00:00:00Z',
				completedAt: '2026-07-21T00:00:00Z',
			}],
			linkHistory: [{
				id: 'event-link',
				occurredAt: '2026-07-25T00:00:00Z',
				action: 'linked',
				sourceKey: 'legacy:ad',
				linkId: 'link-1',
				reason: 'immutable subject verified',
				correlationId: 'corr-link',
			}],
		});
		api.identityConflictDetail.mockReset();
		api.identityConflictDetail.mockResolvedValue({
			id: '00000000-0000-0000-0000-000000000001',
			source: {
				sourceKey: 'legacy:ad',
				displayName: 'Corporate AD',
				kind: 'ad',
				state: 'active',
				generation: '3',
			},
			subjectFingerprint: 'sha256:subject',
			evidenceClass: 'soft',
			evidenceDigest: 'sha256:evidence',
			explanation: 'Email is review evidence, not durable linking proof',
			state: 'pending',
			generation: '1',
			createdAt: '2026-07-25T00:00:00Z',
			expiresAt: '2026-07-26T00:00:00Z',
			candidatePerson: {
				userId: '42',
				email: 'alice@example.test',
				displayName: 'Alice',
				enabled: true,
				protected: true,
			},
			allowedDecisions: ['link', 'create', 'reject', 'defer'],
			decisionHistory: [{
				id: 'decision-1',
				decision: 'defer',
				reason: 'await immutable evidence',
				decidedBy: '7',
				occurredAt: '2026-07-25T00:00:00Z',
			}],
		});
		api.identityConflictDecide.mockReset();
		api.identityConflictDecide.mockResolvedValue({
			decision: 'defer',
			status: 'decided',
			generation: '2',
		});
		const preview = {
			transitionId: '00000000-0000-0000-0000-000000000004',
			state: 'previewed', transitionGeneration: '2', previewDigest: 'a'.repeat(64),
			previewExpiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(), protected: false,
			recoveryReady: true, sourceGeneration: '3', linkGeneration: '2',
			lifecycleGeneration: '1', replayed: false,
		};
		const detail = {
			transitionId: preview.transitionId, correlationId: 'corr', personId: '42',
			type: 'directory_to_local', state: 'authorized', transitionGeneration: '3',
			previewVersion: '1', previewDigest: preview.previewDigest,
			previewExpiresAt: preview.previewExpiresAt, protected: false,
			requestedBy: '7', requestedAt: '2026-07-25T00:00:00Z',
			approvalRequestId: '17', approvedBy: '8',
			rollback: { boundary: 'not_committed' },
			steps: [{
				ordinal: 1, stage: 'commit_authority', state: 'completed',
				attemptCount: 1, errorCode: null,
			}],
			effects: [{
				effectId: 'effect-1', kind: 'revoke_sessions', state: 'failed',
				attemptCount: 2, nextAttemptAt: '2026-07-25T12:10:00Z',
				lastErrorCode: 'LIVEKIT_UNAVAILABLE',
			}, {
				effectId: 'effect-2', kind: 'refresh_entitlements', state: 'completed',
				attemptCount: 1, nextAttemptAt: '2026-07-25T12:10:00Z',
			}],
		};
		api.identityPreview.mockImplementation(async (personId: string, _reason: string, _key: string, targetLinkId?: string) => ({
			...preview,
			preview: { personId, type: targetLinkId ? 'source_to_source' : 'directory_to_local', targetLinkId },
		}));
		api.identityDetail.mockResolvedValue(detail);
		api.identityChallenge.mockImplementation((
			target: { transitionId: string; previewDigest: string; transitionGeneration?: string },
		) => Promise.resolve({
			challengeId: 'challenge-id', transitionId: target.transitionId,
			transitionGeneration: target.transitionGeneration ?? '2', previewDigest: target.previewDigest,
			expiresAt: preview.previewExpiresAt, handoffMethod: 'browser',
			displayCode: 'ABC12345', completed: false, invalidated: false,
		}));
		api.identityChallengeComplete.mockImplementation((
			target: { transitionId: string; previewDigest: string; transitionGeneration?: string },
		) => Promise.resolve({
			challengeId: 'challenge-id', elevationId: 'elevation-id',
			transitionId: target.transitionId, transitionGeneration: target.transitionGeneration ?? '2',
			expiresAt: preview.previewExpiresAt, consumed: false,
			invalidated: false, replayed: false,
		}));
		api.identityRequest.mockResolvedValue(detail);
		api.identityApprove.mockResolvedValue({ ...detail, state: 'authorized' });
		api.identityDeny.mockResolvedValue({ ...detail, state: 'cancelled' });
		api.identityExecute.mockResolvedValue({ ...detail, state: 'effects_pending' });
		api.identityCancel.mockResolvedValue({ ...detail, state: 'cancelled' });
		api.identityRetry.mockResolvedValue({ ...detail, state: 'effects_pending' });
		api.identityRollbackPreview.mockResolvedValue({
			...detail,
			state: 'rollback_previewed',
			rollback: {
				boundary: 'effects_pending',
				previewDigest: 'b'.repeat(64),
				approvalRequestId: '23',
			},
		});
		api.identityRollback.mockResolvedValue({ ...detail, state: 'rolled_back' });
		api.identityReport.mockResolvedValue(new Blob(['{}'], { type: 'application/json' }));
		api.identityUpgradeStatus.mockResolvedValue({
			schemaVersion: 164,
			requiredSchemaVersion: 164,
			schemaReady: true,
			masterEnabled: false,
			normalizedReadsEnabled: false,
			transitionsEnabled: false,
			sources: { shadow: 1, canary: 0, normalized: 0 },
			blockers: {
				pendingConflicts: 1,
				criticalDivergences: 0,
				unresolvedTransitions: 0,
				pendingEffects: 0,
				failedEffects: 0,
			},
		});
		api.auditPolicy.mockResolvedValue({ reasonRequiredAreas: [] });
	});

	afterEach(() => {
		setLocale('en');
		resetStores();
	});

	it('loads and toggles an authentication method', async () => {
		await renderPage();
		expect(screen.getByText('Password')).toBeInTheDocument();
		const toggle = screen.getByRole('switch', { name: 'Password enabled' });
		await waitFor(() => expect(toggle).toBeEnabled());
		await fireEvent.click(toggle);
		await waitFor(() => expect(api.authUpdate).toHaveBeenCalledWith('password', { enabled: false, priority: 10 }));
	});

	it('gives each authentication method switch a method-specific accessible name', async () => {
		api.authList.mockResolvedValue([
			{ slug: 'password', name: 'Password', priority: 10, enabled: true },
			{ slug: 'passkey', name: 'Passkey', priority: 20, enabled: false },
		]);
		await renderPage();
		const password = screen.getByRole('switch', { name: 'Password enabled' });
		const passkey = screen.getByRole('switch', { name: 'Passkey enabled' });
		expect(password).toBeChecked();
		expect(password.closest('li')).toHaveTextContent('ON');
		expect(passkey.closest('li')).toHaveTextContent('OFF');
		expect(passkey).not.toBeChecked();
		expect(screen.getAllByRole('switch')).toHaveLength(2);
	});

	it('opens model tasks directly from compact navigation and links back to the overview', async () => {
		await renderPage();
		const tasks = screen.getByLabelText('Identity sections');
		await fireEvent.change(tasks, { target: { value: 'people' } });
		expect(goto).toHaveBeenCalledWith('/admin/identity/people');
		await fireEvent.change(tasks, { target: { value: 'overview' } });
		expect(await screen.findByRole('tab', { name: 'Overview' })).toHaveAttribute('href', '/admin/identity?section=overview');
	});

	it('saves, tests, syncs, and resolves AD configuration conflicts', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		expect(screen.getByDisplayValue('corp.local')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Save config' }));
		await waitFor(() => expect(api.adSet).toHaveBeenCalledWith(expect.objectContaining({ ad_sync_domain: 'corp.local', ad_sync_interval_min: '30' })));
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		await waitFor(() => expect(screen.getByText('Connected successfully')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Sync now' }));
		await waitFor(() => expect(api.adSync).toHaveBeenCalled());
		await fireEvent.click(screen.getByRole('button', { name: /pending conflicts/ }));
		expect(screen.getByText('alice@example.test')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Accept AD' }));
		await waitFor(() => expect(api.resolve).toHaveBeenCalledWith(8, 'accept_remote'));
		const keepAllLocalBtn = screen.getByRole('button', { name: 'Keep all local' });
		await waitFor(() => expect(keepAllLocalBtn).toBeEnabled());
		await fireEvent.click(keepAllLocalBtn);
		const bulkDialog = await screen.findByRole('dialog');
		expect(api.resolveAll).not.toHaveBeenCalled();
		await fireEvent.click(within(bulkDialog).getByRole('button', { name: 'Keep all local' }));
		await waitFor(() => expect(api.resolveAll).toHaveBeenCalledWith('keep_local'));
		await fireEvent.click(screen.getByRole('button', { name: /Attribute mapping/ }));
		expect(screen.getByText('userPrincipalName')).toBeInTheDocument();
	});

	it('confirms direction, affected range, and full values before applying all AD conflicts', async () => {
		api.conflicts.mockResolvedValue([
			{ id: 8, email: 'alice@example.test', field: 'display_name', localValue: 'Alice Local Full Value', remoteValue: 'Alicia Remote Full Value' },
			{ id: 9, email: 'bob@example.test', field: 'department', localValue: 'Finance', remoteValue: 'Engineering' },
		]);
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		await fireEvent.click(await screen.findByRole('button', { name: /pending conflicts/ }));
		expect(await screen.findByText('Alicia Remote Full Value')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Keep all local' }));
		let dialog = await screen.findByRole('dialog');
		expect(api.resolveAll).not.toHaveBeenCalled();
		expect(dialog).toHaveTextContent('Currently listed: 2');
		expect(dialog).toHaveTextContent(/Local values will be kept for all unresolved AD conflicts in your reach/);
		expect(dialog).toHaveTextContent(/capped at 200 rows/i);
		expect(dialog).toHaveTextContent('Alice Local Full Value');
		expect(dialog).toHaveTextContent('Alicia Remote Full Value');
		expect(dialog).toHaveTextContent('Engineering');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.resolveAll).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Accept all remote' }));
		dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(/Remote AD values will replace local values for all unresolved AD conflicts in your reach/);
		expect(api.resolveAll).not.toHaveBeenCalled();
		api.resolveAll.mockRejectedValueOnce(new Error('Bulk resolution failed — BZ229'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Accept all remote' }));
		await waitFor(() => expect(api.resolveAll).toHaveBeenCalledWith('accept_remote'));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('Bulk resolution failed — BZ229');
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		expect(api.resolveAll).toHaveBeenCalledTimes(1);

		api.resolveAll.mockResolvedValueOnce({});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Accept all remote' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.resolveAll).toHaveBeenCalledTimes(2);
	});

	it('blocks bulk conflict confirmation while an individual resolution is in flight', async () => {
		let finishSingle!: () => void;
		api.resolve.mockImplementationOnce(() => new Promise<void>((resolve) => { finishSingle = resolve; }));
		api.conflicts.mockResolvedValue([
			{ id: 8, email: 'alice@example.test', field: 'display_name', localValue: 'Alice Local', remoteValue: 'Alicia Remote' },
			{ id: 9, email: 'bob@example.test', field: 'department', localValue: 'Finance', remoteValue: 'Engineering' },
		]);
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		await fireEvent.click(await screen.findByRole('button', { name: /pending conflicts/ }));
		const aliceRow = (await screen.findByText('alice@example.test')).closest('tr');
		expect(aliceRow).toBeTruthy();
		await fireEvent.click(within(aliceRow!).getByRole('button', { name: 'Accept AD' }));
		expect(api.resolve).toHaveBeenCalledWith(8, 'accept_remote');
		expect(screen.getByRole('button', { name: 'Accept all remote' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Keep all local' })).toBeDisabled();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

		finishSingle();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Accept all remote' })).toBeEnabled());
	});

	it('disables individual conflict actions while bulk confirmation is open and blocks bulk actions while refresh is in flight', async () => {
		const initialRows = [
			{ id: 8, email: 'alice@example.test', field: 'display_name', localValue: 'Alice Local', remoteValue: 'Alicia Remote' },
			{ id: 9, email: 'bob@example.test', field: 'department', localValue: 'Finance', remoteValue: 'Engineering' },
		];
		let finishRefresh!: (rows: typeof initialRows) => void;
		api.conflicts.mockResolvedValueOnce(initialRows);
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		await fireEvent.click(await screen.findByRole('button', { name: /pending conflicts/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Accept all remote' }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('Currently listed: 2');
		expect(dialog).toHaveTextContent('alice@example.test');
		expect(within(dialog).getByRole('button', { name: 'Accept all remote' })).toBeEnabled();

		// Individual row resolution buttons remain locked while bulk confirmation is open.
		const aliceRow = within(screen.getByRole('table')).getByText('alice@example.test').closest('tr');
		expect(aliceRow).toBeTruthy();
		expect(within(aliceRow!).getByRole('button', { name: 'Keep local' })).toBeDisabled();
		expect(within(aliceRow!).getByRole('button', { name: 'Accept AD' })).toBeDisabled();
		expect(api.resolveAll).not.toHaveBeenCalled();

		// Close dialog, resolve one row, and hold its post-mutation conflict refresh open.
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		api.conflicts.mockImplementationOnce(() => new Promise((resolve) => { finishRefresh = resolve; }));
		await fireEvent.click(within(aliceRow!).getByRole('button', { name: 'Accept AD' }));
		await waitFor(() => expect(api.conflicts).toHaveBeenCalledTimes(2));
		expect(screen.getByRole('button', { name: 'Accept all remote' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Keep all local' })).toBeDisabled();

		finishRefresh([initialRows[1]]);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Accept all remote' })).toBeEnabled());
	});

	it('edits and persists SAML group mappings', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Groups' }));
		await fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'corp' } });
		expect(screen.getByDisplayValue('Engineering')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Add mapping' }));
		expect(screen.getAllByPlaceholderText('e.g. Engineering')).toHaveLength(2);
		await fireEvent.click(screen.getAllByRole('button', { name: 'Remove' }).at(-1)!);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(api.updateMappings).toHaveBeenCalledWith('saml', 'corp', expect.arrayContaining([expect.objectContaining({ idp_group: 'Engineering' })]), undefined));
	});

	it('previews, tests, syncs, and explicitly confirms LDAP enablement', async () => {
		const { container } = await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		expect(screen.getByDisplayValue('ldap.corp.local')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
		await waitFor(() => expect(screen.getByText('12 found')).toBeInTheDocument());
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await waitFor(() => expect(screen.getByText('new@example.test')).toBeInTheDocument());
		expect(screen.getByText('old@example.test')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Sync now' }));
		await waitFor(() => expect(api.ldapSync).toHaveBeenCalled());
		const enable = [...container.querySelectorAll('input[type="checkbox"]')].at(-1) as HTMLInputElement;
		await fireEvent.click(enable);
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Enable sync' }));
		await waitFor(() => expect(api.ldapSet).toHaveBeenCalledWith(expect.objectContaining({ ldap_sync_enabled: 'true', ldap_sync_host: 'ldap.corp.local' })));
	});

	it('shows normalized identity evidence and requires two one-use step-ups', async () => {
		const baseDetail = await api.identityDetail('fixture');
		await renderIdentityConsole();
		expect(await screen.findByText(/alice@example\.test/)).toBeInTheDocument();
		expect(document.body).toHaveTextContent('1 / 1');
		expect(document.body).toHaveTextContent('Anchor collision requires proof');
		expect(document.body).toHaveTextContent('approved migration');

		expect(screen.getByRole('button', { name: 'Preview' })).toBeDisabled();
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Approved directory retirement' } });
		expect(screen.getByRole('button', { name: 'Preview' })).toBeEnabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await waitFor(() => expect(api.identityPreview).toHaveBeenCalledWith(
			'42', 'Approved directory retirement', expect.any(String), undefined
		));
		expect(screen.getByRole('region', { name: /Exact preview for Alice/i })).toHaveTextContent(/Recovery ready/);
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		await waitFor(() => expect(api.identityChallenge).toHaveBeenCalledWith(
			expect.objectContaining({ previewDigest: 'a'.repeat(64) }),
			expect.any(String),
		));
		expect(screen.getByText('ABC12345')).toBeInTheDocument();
		api.identityDetail.mockResolvedValueOnce({
			...baseDetail,
			state: 'previewed',
			transitionGeneration: '2',
		});
		await fireEvent.click(screen.getByRole('button', { name: 'I completed MFA' }));
		await waitFor(() => expect(api.identityRequest).toHaveBeenCalledWith(
			expect.objectContaining({ previewDigest: 'a'.repeat(64) }),
			'elevation-id',
			'Approved directory retirement',
			expect.any(String),
		));
		await fireEvent.click(screen.getByRole('button', {
			name: 'Complete final step-up and execute',
		}));
		await waitFor(() => expect(api.identityChallenge).toHaveBeenCalledTimes(2));
		await fireEvent.click(screen.getByRole('button', { name: 'I completed MFA' }));
		await waitFor(() => expect(api.identityExecute).toHaveBeenCalledWith(
			expect.objectContaining({ previewDigest: 'a'.repeat(64) }),
			'elevation-id',
			'Approved directory retirement',
			expect.any(String),
			'17'
		));
	});

	it('binds a source-to-source preview to the exact target provisioning link', async () => {
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Target provisioning link ID (optional)'), {
			target: { value: 'link-target-9' },
		});
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Move lifecycle authority to the verified SCIM source' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await waitFor(() => expect(api.identityPreview).toHaveBeenCalledWith(
			'42',
			'Move lifecycle authority to the verified SCIM source',
			expect.any(String),
			'link-target-9',
		));
	});

	it('surfaces a primary load failure and keeps optional integrations non-fatal', async () => {
		api.authList.mockRejectedValueOnce(new Error('identity unavailable'));
		api.adConfig.mockRejectedValueOnce(new Error('not configured'));
		api.ldapConfig.mockRejectedValueOnce(new Error('not configured'));
		await renderPage();
		expect(screen.getByText('identity unavailable')).toBeInTheDocument();
	});

	it('preserves successful overview sections when one inventory fails and retries only that section', async () => {
		api.identityPeople.mockRejectedValue(new Error(
			'identity transition preflight failed — BZ234 · enroll recovery and re-preview'
		));
		await renderIdentityConsole();
		expect(await screen.findByRole('alert')).toHaveTextContent('BZ234');
		expect(document.body).toHaveTextContent('1 / 1');
		expect(document.body).toHaveTextContent('Anchor collision requires proof');
		expect(document.body).toHaveTextContent('approved migration');
		expect(screen.queryByText(/alice@example\.test/)).not.toBeInTheDocument();
		api.identityPeople.mockResolvedValue([{ userId: '42', email: 'alice@example.test', displayName: 'Alice', enabled: true, lifecycleAuthority: 'source', sourceKey: 'legacy:ad', activeLinks: 2, detachedLinks: 0 }]);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry people' }));
		await waitFor(() => expect(api.identityPeople).toHaveBeenCalledTimes(2));
		expect(screen.queryByRole('button', { name: 'Retry people' })).not.toBeInTheDocument();
		expect(screen.getByText(/alice@example\.test/)).toBeInTheDocument();
	});

	it('plans and applies a source document without activating it', async () => {
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const plan = await screen.findByRole('button', { name: 'Plan source' });
		await waitFor(() => expect(plan).toBeEnabled());
		await fireEvent.click(plan);
		await waitFor(() => expect(api.identitySourcePlan).toHaveBeenCalledWith(
			expect.objectContaining({
				apiVersion: 'setjoin.io/v1',
				kind: 'IdentitySource',
				spec: expect.objectContaining({
					capabilities: { provisionLifecycle: true, immutableSubject: true },
				}),
			})
		));
		expect(screen.getByText('Create draft')).toBeInTheDocument();
		expect(screen.getByText(/create draft, validate mapping/)).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Add the approved corporate directory' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
		await waitFor(() => expect(api.identitySourceApply).toHaveBeenCalledWith(
			expect.objectContaining({ kind: 'IdentitySource' }),
			'Add the approved corporate directory',
			expect.any(String),
			undefined,
		));
		expect(api.identitySourceActivate).not.toHaveBeenCalled();
	});

	it('operates an active source with generation-fenced dry run, secret rotation, and pause before retiring', async () => {
		await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		expect(await screen.findByText('LDAP_TIMEOUT')).toBeInTheDocument();
		expect(screen.getByText('configured')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Retire permanently' })).not.toBeInTheDocument();
		expect(screen.getByText(/active source must be paused before it can be retired permanently/i)).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Operator-approved source maintenance' },
		});
		await fireEvent.input(screen.getByLabelText('bindPassword value'), {
			target: { value: 'replacement-secret' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Rotate secret' }));
		await waitFor(() => expect(api.identitySourceSecret).toHaveBeenCalledWith(
			'legacy:ad',
			'bindPassword',
			'replacement-secret',
			'3',
			'Operator-approved source maintenance',
			expect.any(String),
			true,
		));
		await fireEvent.click(screen.getByRole('button', { name: 'Run dry run' }));
		await waitFor(() => expect(api.identitySourceDryRun).toHaveBeenCalledWith(
			'legacy:ad', '3', 'Operator-approved source maintenance', expect.any(String)
		));
		const pausedDetail = { ...(await api.identitySourceDetail('fixture')), state: 'paused', generation: '4' };
		api.identitySourceDetail.mockResolvedValue(pausedDetail);
		await fireEvent.click(screen.getByRole('button', { name: 'Pause' }));
		await waitFor(() => expect(api.identitySourcePause).toHaveBeenCalledWith(
			'legacy:ad', '3', 'Operator-approved source maintenance', expect.any(String)
		));
		const retire = await screen.findByRole('button', { name: 'Retire permanently' });
		await waitFor(() => expect(retire).toBeEnabled());
		await fireEvent.click(retire);
		const retireDialog = await screen.findByRole('dialog');
		expect(api.identitySourceRetire).not.toHaveBeenCalled();
		await fireEvent.click(within(retireDialog).getByRole('button', { name: 'Retire source' }));
		await waitFor(() => expect(api.identitySourceRetire).toHaveBeenCalledWith(
			'legacy:ad', '4', 'Operator-approved source maintenance', expect.any(String)
		));
		expect(api.identitySourceRetire).toHaveBeenCalledTimes(1);
	});

	it('offers retire permanently only for the source states the server permits', async () => {
		const source = await api.identitySourceDetail('fixture');
		api.identitySourceDetail.mockClear();
		for (const [state, retirable] of [
			['active', false],
			['draft', true],
			['validated', true],
			['paused', true],
			['retired', false],
		] as const) {
			api.identitySourceDetail.mockResolvedValueOnce({ ...source, state, secretConfigured: {} });
			const rendered = await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
			expect(await screen.findByText('Safe source operations')).toBeInTheDocument();
			await waitFor(() => expect(screen.getByText(state)).toBeInTheDocument());
			if (retirable) {
				expect(screen.getByRole('button', { name: 'Retire permanently' })).toBeInTheDocument();
			} else {
				expect(screen.queryByRole('button', { name: 'Retire permanently' })).not.toBeInTheDocument();
			}
			if (state === 'active') {
				expect(screen.getByRole('button', { name: 'Pause' })).toBeInTheDocument();
				expect(screen.getByText(/must be paused before it can be retired permanently/i)).toBeInTheDocument();
			} else if (state === 'validated') {
				expect(screen.getByRole('button', { name: 'Activate' })).toBeInTheDocument();
			} else if (state === 'draft') {
				expect(screen.queryByRole('button', { name: 'Activate' })).not.toBeInTheDocument();
				expect(screen.queryByRole('button', { name: 'Pause' })).not.toBeInTheDocument();
				expect(screen.queryByRole('button', { name: 'Resume' })).not.toBeInTheDocument();
			} else if (state === 'paused') {
				expect(screen.getByRole('button', { name: 'Resume' })).toBeInTheDocument();
			} else {
				expect(screen.queryByRole('button', { name: 'Activate' })).not.toBeInTheDocument();
				expect(screen.queryByRole('button', { name: 'Pause' })).not.toBeInTheDocument();
				expect(screen.queryByRole('button', { name: 'Resume' })).not.toBeInTheDocument();
			}
			rendered.unmount();
		}
	});

	it('exposes only the source lifecycle action valid for validated and paused states', async () => {
		const source = await api.identitySourceDetail('fixture');
		api.identitySourceDetail.mockClear();
		api.identitySourceDetail.mockResolvedValue({ ...source, state: 'draft', secretConfigured: {} });
		const draft = await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		expect(await screen.findByText('Safe source operations')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Activate' })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retire permanently' })).toBeInTheDocument();
		draft.unmount();

		api.identitySourceDetail.mockResolvedValue({ ...source, state: 'validated', secretConfigured: {} });
		const validated = await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		expect(await screen.findByRole('button', { name: 'Activate' })).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Validated source activation' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
		await waitFor(() => expect(api.identitySourceActivate).toHaveBeenCalled());
		validated.unmount();

		api.identitySourceDetail.mockResolvedValue({ ...source, state: 'paused' });
		await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		expect(await screen.findByRole('button', { name: 'Resume' })).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Resume after successful repair' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Resume' }));
		await waitFor(() => expect(api.identitySourceResume).toHaveBeenCalled());
	});

	it('keeps an empty filtered source search clearable instead of showing the initialization guide', async () => {
		const searchSource = {
			sourceKey: 'synthetic-910:directory',
			displayName: 'Synthetic Identity Directory',
			kind: 'ldap',
			state: 'active',
			generation: '1',
			capabilities: {},
			attentionCount: 0,
		};
		api.identitySources.mockImplementation((query?: string) =>
			Promise.resolve(query ? [] : [searchSource])
		);
		await renderIdentityConsole({ initialSection: 'sources' });
		expect(await screen.findByText('Synthetic Identity Directory')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Search sources'), {
			target: { value: 'identity-910-no-match' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(api.identitySources).toHaveBeenCalledWith('identity-910-no-match'));
		await waitFor(() => expect(screen.queryByText(/Loading identity data/)).not.toBeInTheDocument());
		expect(screen.getByDisplayValue('identity-910-no-match')).toBeInTheDocument();
		expect(screen.getByText(/No sources match:/)).toBeInTheDocument();
		expect(screen.getByText('identity-910-no-match')).toBeInTheDocument();
		expect(screen.queryByText(/No normalized sources/)).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear filter' }));
		await waitFor(() => expect(api.identitySources).toHaveBeenLastCalledWith(''));
		expect(await screen.findByText('Synthetic Identity Directory')).toBeInTheDocument();
		expect(screen.getByLabelText('Search sources')).toHaveValue('');
	});

	it('shows the source initialization guide only when the unfiltered inventory is empty', async () => {
		api.identitySources.mockResolvedValue([]);
		await renderIdentityConsole({ initialSection: 'sources' });
		expect(await screen.findByText(/No normalized sources/)).toBeInTheDocument();
		expect(screen.queryByText(/No sources match/)).not.toBeInTheDocument();
	});

	it('renders person authority, recovery, link, grant, and history evidence', async () => {
		await renderIdentityConsole({ initialSection: 'people', selectedId: '42' });
		expect(await screen.findByText('Lifecycle and recovery')).toBeInTheDocument();
		expect(screen.getByText('protected')).toBeInTheDocument();
		expect(screen.getByText('sha256:subject')).toBeInTheDocument();
		expect(screen.getByText('display_name')).toBeInTheDocument();
		expect(screen.getByText('group engineering')).toBeInTheDocument();
		expect(screen.getByText('Directory → Local')).toBeInTheDocument();
		expect(screen.getByText('immutable subject verified')).toBeInTheDocument();
	});

	it('renders transition kinds as a start and end path without treating the connector as a stage', async () => {
		const transitionList = [
			{
				id: 'transition-dir',
				userId: '42',
				kind: 'directory_to_local',
				state: 'completed',
				sourceKey: 'legacy:ad',
				protected: false,
				pendingEffects: 0,
				updatedAt: '2026-07-25T00:00:00Z',
			},
			{
				id: 'transition-src',
				userId: '42',
				kind: 'source_to_source',
				state: 'awaiting_approval',
				sourceKey: 'legacy:ad',
				protected: true,
				pendingEffects: 1,
				updatedAt: '2026-07-25T00:00:00Z',
			},
		];
		api.identityTransitions.mockResolvedValue(transitionList);
		const list = await renderIdentityConsole({ initialSection: 'transitions' });
		expect(await screen.findByRole('link', { name: /Directory → Local/ })).toBeInTheDocument();
		expect(screen.getByRole('link', { name: /Source → Source/ })).toBeInTheDocument();
		expect(screen.queryByText(/directory → to → local/i)).not.toBeInTheDocument();
		expect(screen.queryByText(/source → to → source/i)).not.toBeInTheDocument();
		list.unmount();

		const detail = await api.identityDetail('fixture');
		api.identityDetail.mockResolvedValueOnce({
			...detail,
			transitionId: 'transition-dir',
			type: 'directory_to_local',
		});
		await renderIdentityConsole({ initialSection: 'transitions', selectedId: 'transition-dir' });
		expect(await screen.findByRole('heading', { name: 'Directory → Local' })).toBeInTheDocument();
		expect(screen.queryByText(/directory → to → local/i)).not.toBeInTheDocument();
		expect(screen.queryByText('directory_to_local')).not.toBeInTheDocument();
	});

	it('records each conflict disposition with exact evidence and candidate fencing', async () => {
		await renderIdentityConsole({
			initialSection: 'conflicts',
			selectedId: '00000000-0000-0000-0000-000000000001',
		});
		expect(await screen.findByText(/Direct linking is prohibited/)).toBeInTheDocument();
		expect(screen.getByText(/never linking proof/)).toBeInTheDocument();
		expect(screen.getByText('await immutable evidence')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Evidence reviewed by directory operator' },
		});
		for (const name of [
			'Link evidenced person',
			'Create new person',
			'Reject candidate',
			'Defer review',
		]) {
			await fireEvent.click(screen.getByRole('button', { name }));
		}
		await waitFor(() => expect(api.identityConflictDecide).toHaveBeenCalledTimes(4));
		expect(api.identityConflictDecide).toHaveBeenNthCalledWith(
			1,
			expect.objectContaining({ evidenceDigest: 'sha256:evidence' }),
			'link',
			'Evidence reviewed by directory operator',
			expect.any(String),
			'42',
		);
		expect(api.identityConflictDecide).toHaveBeenNthCalledWith(
			4,
			expect.any(Object),
			'defer',
			'Evidence reviewed by directory operator',
			expect.any(String),
			undefined,
		);
	});

	it('keeps conflict evidence and reason after a rejected decision until the object is rechecked', async () => {
		const base = await api.identityConflictDetail('fixture');
		api.identityConflictDetail.mockClear();
		const original = { ...base, generation: '1' };
		const rechecked = {
			...base,
			generation: '2',
			evidenceDigest: 'sha256:evidence-rechecked',
			explanation: 'Refreshed evidence after recheck',
		};
		api.identityConflictDetail
			.mockResolvedValueOnce(original)
			.mockRejectedValueOnce(new Error('Recheck temporarily unavailable — BZ503'));
		api.identityConflictDetail.mockResolvedValue(rechecked);
		api.identityConflictDecide
			.mockRejectedValueOnce(new Error('Decision rejected: evidence generation is stale — BZ229'))
			.mockResolvedValue({ decision: 'defer', status: 'decided', generation: '3' });
		await renderIdentityConsole({ initialSection: 'conflicts', selectedId: original.id });
		expect(await screen.findByText('sha256:evidence')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reviewed evidence but the server rejected the first attempt' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Defer review' }));

		expect(await screen.findByText(/Decision rejected: evidence generation is stale — BZ229/)).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
		expect(screen.getByText('sha256:evidence')).toBeInTheDocument();
		expect(screen.getByText('Email is review evidence, not durable linking proof')).toBeInTheDocument();
		expect(screen.getByText('await immutable evidence')).toBeInTheDocument();
		expect(screen.getByLabelText('Audited reason')).toHaveValue(
			'Reviewed evidence but the server rejected the first attempt'
		);
		expect(screen.getByRole('button', { name: 'Defer review' })).toBeDisabled();
		expect(api.identityConflictDecide).toHaveBeenCalledTimes(1);
		const firstCall = api.identityConflictDecide.mock.calls[0]!;
		expect(firstCall[0]).toMatchObject({ id: original.id, generation: '1', evidenceDigest: 'sha256:evidence' });

		await fireEvent.click(screen.getByRole('button', { name: 'Recheck conflict' }));
		expect(await screen.findByText(/Recheck temporarily unavailable — BZ503/)).toBeInTheDocument();
		expect(screen.getByText('sha256:evidence')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Defer review' })).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
		expect(api.identityConflictDecide).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Recheck conflict' }));
		expect(await screen.findByText('sha256:evidence-rechecked')).toBeInTheDocument();
		expect(screen.getByText('Refreshed evidence after recheck')).toBeInTheDocument();
		expect(screen.getByText(/generation 2/)).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Recheck conflict' })).not.toBeInTheDocument();
		const retry = screen.getByRole('button', { name: 'Defer review' });
		expect(retry).toBeEnabled();
		expect(screen.getByLabelText('Audited reason')).toHaveValue(
			'Reviewed evidence but the server rejected the first attempt'
		);
		await fireEvent.click(retry);
		await waitFor(() => expect(api.identityConflictDecide).toHaveBeenCalledTimes(2));
		const secondCall = api.identityConflictDecide.mock.calls[1]!;
		expect(secondCall[0]).toMatchObject({
			id: original.id,
			generation: '2',
			evidenceDigest: 'sha256:evidence-rechecked',
		});
		expect(secondCall[2]).toBe('Reviewed evidence but the server rejected the first attempt');
		expect(secondCall[3]).not.toBe(firstCall[3]);
		expect(secondCall[4]).toBeUndefined();
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
	});

	it('does not surface a rejected decision from the previous conflict on the newly selected one', async () => {
		const base = await api.identityConflictDetail('fixture');
		api.identityConflictDetail.mockClear();
		const firstId = '00000000-0000-4000-8000-000000009201';
		const secondId = '00000000-0000-4000-8000-000000009202';
		const first = {
			...base,
			id: firstId,
			evidenceDigest: 'sha256:identity-910-conflict-a',
			explanation: 'Synthetic first conflict evidence',
		};
		const second = {
			...base,
			id: secondId,
			evidenceDigest: 'sha256:identity-910-conflict-b',
			explanation: 'Synthetic second conflict evidence',
			decisionHistory: [],
		};
		api.identityConflicts.mockResolvedValue([{
			id: firstId,
			sourceKey: 'synthetic-910:directory',
			evidenceClass: 'soft',
			state: 'pending',
			generation: '1',
			explanation: 'Synthetic first conflict evidence',
		}, {
			id: secondId,
			sourceKey: 'synthetic-910:directory',
			evidenceClass: 'soft',
			state: 'pending',
			generation: '1',
			explanation: 'Synthetic second conflict evidence',
		}]);
		api.identityConflictDetail.mockImplementation((id: string) =>
			Promise.resolve(id === firstId ? first : second)
		);
		let rejectFirst!: (error: Error) => void;
		const firstDecision = new Promise<never>((_, reject) => { rejectFirst = reject; });
		api.identityConflictDecide.mockReturnValueOnce(firstDecision);
		const rendered = await renderIdentityConsole({ initialSection: 'conflicts', selectedId: firstId });
		expect(await screen.findByText('sha256:identity-910-conflict-a')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reason for the first conflict' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Defer review' }));
		await waitFor(() => expect(api.identityConflictDecide).toHaveBeenCalledTimes(1));

		await rendered.rerender({ initialSection: 'conflicts', selectedId: secondId });
		expect(await screen.findByText('sha256:identity-910-conflict-b')).toBeInTheDocument();
		expect(screen.getByLabelText('Audited reason')).toHaveValue('');
		rejectFirst(new Error('First conflict decision rejected — BZ229'));
		await firstDecision.catch(() => undefined);
		await tick();
		expect(screen.queryByText(/First conflict decision rejected/)).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Recheck conflict' })).not.toBeInTheDocument();
		expect(screen.getByText('sha256:identity-910-conflict-b')).toBeInTheDocument();
		expect(screen.queryByText('sha256:identity-910-conflict-a')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();

		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reason for the second conflict' },
		});
		const secondDecision = screen.getByRole('button', { name: 'Defer review' });
		await waitFor(() => expect(secondDecision).toBeEnabled());
		await fireEvent.click(secondDecision);
		await waitFor(() => expect(api.identityConflictDecide).toHaveBeenCalledTimes(2));
		expect(api.identityConflictDecide.mock.calls[1]![0]).toMatchObject({
			id: secondId,
			evidenceDigest: 'sha256:identity-910-conflict-b',
		});
		expect(api.identityConflictDecide.mock.calls[1]![2]).toBe('Reason for the second conflict');
	});

	it('does not report a recorded decision as failed when refreshing the conflict evidence fails', async () => {
		const base = await api.identityConflictDetail('fixture');
		api.identityConflictDetail.mockClear();
		const recorded = {
			...base,
			generation: '2',
			evidenceDigest: 'sha256:evidence-after-recording',
			explanation: 'Evidence refreshed after a recorded decision',
		};
		api.identityConflictDetail
			.mockResolvedValueOnce(base)
			.mockRejectedValueOnce(new Error('Refreshed evidence unavailable — BZ503'));
		api.identityConflictDetail.mockResolvedValue(recorded);
		await renderIdentityConsole({ initialSection: 'conflicts', selectedId: base.id });
		expect(await screen.findByText('sha256:evidence')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Recorded once, then refresh failed' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Defer review' }));
		expect(await screen.findByText(
			/decision was recorded, but the refreshed conflict evidence could not be loaded/i
		)).toBeInTheDocument();
		expect(screen.queryByText(/The decision was not recorded/i)).not.toBeInTheDocument();
		expect(screen.getByText('sha256:evidence')).toBeInTheDocument();
		expect(screen.getByText('Email is review evidence, not durable linking proof')).toBeInTheDocument();
		expect(screen.getByLabelText('Audited reason')).toHaveValue('Recorded once, then refresh failed');
		expect(screen.getByRole('button', { name: 'Defer review' })).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
		expect(api.identityConflictDecide).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Recheck conflict' }));
		expect(await screen.findByText('sha256:evidence-after-recording')).toBeInTheDocument();
		expect(screen.getByText('Evidence refreshed after a recorded decision')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Defer review' })).toBeEnabled();
		expect(api.identityConflictDecide).toHaveBeenCalledTimes(1);
		expect(screen.getByLabelText('Audited reason')).toHaveValue('Recorded once, then refresh failed');
	});

	it('drops a late successful decision for the previous conflict without touching the new selection', async () => {
		const base = await api.identityConflictDetail('fixture');
		api.identityConflictDetail.mockClear();
		const firstId = '00000000-0000-4000-8000-000000009211';
		const secondId = '00000000-0000-4000-8000-000000009212';
		const first = {
			...base,
			id: firstId,
			evidenceDigest: 'sha256:identity-910-late-a',
			explanation: 'Synthetic late decision conflict A',
		};
		const second = {
			...base,
			id: secondId,
			evidenceDigest: 'sha256:identity-910-late-b',
			explanation: 'Synthetic late decision conflict B',
			decisionHistory: [],
		};
		api.identityConflicts.mockResolvedValue([{
			id: firstId,
			sourceKey: 'synthetic-910:directory',
			evidenceClass: 'soft',
			state: 'pending',
			generation: '1',
			explanation: 'Synthetic late decision conflict A',
		}, {
			id: secondId,
			sourceKey: 'synthetic-910:directory',
			evidenceClass: 'soft',
			state: 'pending',
			generation: '1',
			explanation: 'Synthetic late decision conflict B',
		}]);
		api.identityConflictDetail.mockImplementation((id: string) =>
			Promise.resolve(id === firstId ? first : second)
		);
		let resolveFirst!: (value: { decision: string; status: string; generation: string }) => void;
		const firstDecision = new Promise<{ decision: string; status: string; generation: string }>((resolve) => {
			resolveFirst = resolve;
		});
		api.identityConflictDecide.mockReturnValueOnce(firstDecision);
		const rendered = await renderIdentityConsole({ initialSection: 'conflicts', selectedId: firstId });
		expect(await screen.findByText('sha256:identity-910-late-a')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Decision for the first conflict' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Defer review' }));
		await waitFor(() => expect(api.identityConflictDecide).toHaveBeenCalledTimes(1));
		await rendered.rerender({ initialSection: 'conflicts', selectedId: secondId });
		expect(await screen.findByText('sha256:identity-910-late-b')).toBeInTheDocument();
		const detailCallsAfterSwitch = api.identityConflictDetail.mock.calls.length;

		resolveFirst({ decision: 'defer', status: 'decided', generation: '2' });
		await firstDecision;
		await tick();
		expect(screen.getByText('sha256:identity-910-late-b')).toBeInTheDocument();
		expect(screen.queryByText('sha256:identity-910-late-a')).not.toBeInTheDocument();
		expect(screen.getByLabelText('Audited reason')).toHaveValue('');
		expect(screen.queryByRole('button', { name: 'Recheck conflict' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
		expect(api.identityConflictDetail.mock.calls.length).toBe(detailCallsAfterSwitch);

		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Decision for the second conflict' },
		});
		const secondDecision = screen.getByRole('button', { name: 'Defer review' });
		await waitFor(() => expect(secondDecision).toBeEnabled());
		await fireEvent.click(secondDecision);
		await waitFor(() => expect(api.identityConflictDecide).toHaveBeenCalledTimes(2));
		expect(api.identityConflictDecide.mock.calls[1]![0]).toMatchObject({
			id: secondId,
			evidenceDigest: 'sha256:identity-910-late-b',
		});
		expect(api.identityConflictDecide.mock.calls[1]![2]).toBe('Decision for the second conflict');
	});

	it('recovers exact failed transition effects and downloads a sanitized report', async () => {
		const createObjectURL = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:transition');
		const revokeObjectURL = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
		await renderIdentityConsole({
			initialSection: 'transitions',
			selectedId: '00000000-0000-0000-0000-000000000004',
		});
		expect(await screen.findByText('LIVEKIT_UNAVAILABLE')).toBeInTheDocument();
		expect(screen.getByText('Worker-owned')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Recover the exact durable side effect' },
		});
		const retry = screen.getByRole('button', { name: 'Retry this effect' });
		await waitFor(() => expect(retry).toBeEnabled());
		await fireEvent.click(retry);
		await waitFor(() => expect(api.identityRetry).toHaveBeenCalledWith(
			expect.objectContaining({ transitionId: expect.any(String) }),
			'effect-1',
			'Recover the exact durable side effect',
			expect.any(String),
		));
		await fireEvent.click(screen.getByRole('button', { name: 'Download sanitized report' }));
		await waitFor(() => expect(api.identityReport).toHaveBeenCalled());
		expect(createObjectURL).toHaveBeenCalled();
		expect(revokeObjectURL).toHaveBeenCalledWith('blob:transition');
	});

	it('cancels an authorized transition before its durable commit boundary', async () => {
		await renderIdentityConsole({
			initialSection: 'transitions',
			selectedId: '00000000-0000-0000-0000-000000000004',
		});
		await fireEvent.input(await screen.findByLabelText('Audited reason'), {
			target: { value: 'Stop before any authority commit' },
		});
		const cancel = screen.getByRole('button', { name: 'Cancel pre-commit transition' });
		await waitFor(() => expect(cancel).toBeEnabled());
		await fireEvent.click(cancel);
		await waitFor(() => expect(api.identityCancel).toHaveBeenCalledWith(
			expect.objectContaining({ state: 'authorized' }),
			'Stop before any authority commit',
			expect.any(String),
		));
	});

	it('previews rollback and rejects a rollback step-up without an independent approval ID', async () => {
		const detail = await api.identityDetail('fixture');
		api.identityDetail.mockClear();
		api.identityDetail.mockResolvedValue({
			...detail,
			state: 'failed_recoverable',
			rollback: { boundary: 'effects_pending' },
		});
		await renderIdentityConsole({ initialSection: 'transitions', selectedId: detail.transitionId });
		await fireEvent.input(await screen.findByLabelText('Audited reason'), {
			target: { value: 'Return to the last durable authority boundary' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview rollback boundary' }));
		await waitFor(() => expect(api.identityRollbackPreview).toHaveBeenCalled());
		expect(await screen.findByLabelText('Rollback approval request ID')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Step up for approved rollback' }));
		api.identityDetail.mockResolvedValueOnce({
			...detail,
			state: 'rollback_previewed',
			rollback: {
				boundary: 'effects_pending',
				previewDigest: 'b'.repeat(64),
				approvalRequestId: '23',
			},
		});
		await fireEvent.click(await screen.findByRole('button', { name: 'I completed MFA' }));
		await waitFor(() => expect(api.identityRollback).toHaveBeenCalledWith(
			expect.any(Object),
			'elevation-id',
			'Return to the last durable authority boundary',
			expect.any(String),
			'23',
		));
	});

	it('approves and denies awaiting transitions only after fresh digest-bound step-up', async () => {
		const detail = await api.identityDetail('fixture');
		api.identityDetail.mockClear();
		api.identityDetail.mockResolvedValue({ ...detail, state: 'awaiting_approval' });
		await renderIdentityConsole({ initialSection: 'transitions', selectedId: detail.transitionId });
		await fireEvent.input(await screen.findByLabelText('Audited reason'), {
			target: { value: 'Independent protected-account review' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Step up and approve' }));
		expect(await screen.findByText(/requester cannot review/)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'I completed MFA' }));
		await waitFor(() => expect(api.identityApprove).toHaveBeenCalled());

		api.identityDetail.mockResolvedValue({ ...detail, state: 'awaiting_approval' });
		await fireEvent.click(screen.getByRole('button', { name: 'Step up and deny' }));
		await fireEvent.click(await screen.findByRole('button', { name: 'I completed MFA' }));
		await waitFor(() => expect(api.identityDeny).toHaveBeenCalled());
	});

	it('filters and exports redacted audit events with spreadsheet-formula neutralization', async () => {
		api.identityEvents.mockResolvedValue([{
			id: '9',
			occurredAt: '2026-07-25T00:00:00Z',
			userId: '42',
			sourceKey: 'legacy:ad',
			transitionId: 'transition-1',
			action: '=authority_changed',
			reason: '+approved migration',
			correlationId: 'correlation-1',
			metadata: { actorUserId: 7 },
		}, {
			id: '10',
			occurredAt: '2026-07-20T00:00:00Z',
			action: 'linked',
			reason: 'immutable proof',
			correlationId: 'correlation-2',
		}]);
		let exportedBlob: Blob | null = null;
		const createObjectURL = vi.spyOn(URL, 'createObjectURL').mockImplementation((value: Blob | MediaSource) => {
			exportedBlob = value as Blob;
			return 'blob:audit';
		});
		const revokeObjectURL = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
		const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
		await renderIdentityConsole({ initialSection: 'audit' });
		expect(await screen.findByText('2 of 2 loaded events match the current filters.')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Person ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Source key'), { target: { value: 'legacy' } });
		await fireEvent.input(screen.getByLabelText('Transition ID'), { target: { value: 'transition' } });
		await fireEvent.input(screen.getByLabelText('Actor ID'), { target: { value: '7' } });
		await fireEvent.input(screen.getByLabelText('Action'), { target: { value: 'authority' } });
		await fireEvent.input(screen.getByLabelText('From date'), { target: { value: '2026-07-24' } });
		await fireEvent.input(screen.getByLabelText('To date'), { target: { value: '2026-07-26' } });
		expect(await screen.findByText('1 of 2 loaded events match the current filters.')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Export redacted CSV' }));
		expect(createObjectURL).toHaveBeenCalled();
		expect(click).toHaveBeenCalled();
		expect(revokeObjectURL).toHaveBeenCalledWith('blob:audit');
		expect(exportedBlob).not.toBeNull();
		const csv = await (exportedBlob as unknown as Blob).text();
		const [headerLine, eventLine] = csv.split('\n');
		expect(headerLine).toBe(
			'"when","action","person_id","source_key","transition_id","actor_id","reason","correlation_id"'
		);
		expect(headerLine).not.toContain('"outcome"');
		expect(eventLine).toBe(
			'"2026-07-25T00:00:00Z","\'=authority_changed","42","legacy:ad","transition-1","7","\'+approved migration","correlation-1"'
		);
		expect(csv.split('\n')).toHaveLength(2);
	});

	it('supports keyboard navigation across identity section tabs', async () => {
		await renderIdentityConsole({ initialSection: 'sources' });
		const tabs = await screen.findAllByRole('tab');
		await fireEvent.keyDown(tabs[1], { key: 'ArrowRight' });
		expect(tabs[2]).toHaveFocus();
		await fireEvent.keyDown(tabs[2], { key: 'ArrowLeft' });
		expect(tabs[1]).toHaveFocus();
		await fireEvent.keyDown(tabs[1], { key: 'End' });
		expect(tabs.at(-1)).toHaveFocus();
		await fireEvent.keyDown(tabs.at(-1)!, { key: 'Home' });
		expect(tabs[0]).toHaveFocus();
	});

	it('labels audit event actions as actions when no result is supplied', async () => {
		await renderIdentityConsole({ initialSection: 'audit' });
		expect(await screen.findByText('1 of 1 loaded events match the current filters.')).toBeInTheDocument();
		expect(screen.getByRole('columnheader', { name: 'Action' })).toBeInTheDocument();
		expect(screen.queryByRole('columnheader', { name: 'Outcome' })).not.toBeInTheDocument();
	});

	it('keeps the selected conflict and its detail aligned when an earlier response arrives late', async () => {
		const base = await api.identityConflictDetail('fixture');
		const firstId = base.id;
		const secondId = '00000000-0000-0000-0000-000000000005';
		let resolveFirst!: (value: typeof base) => void;
		const firstDetail = new Promise<typeof base>((resolve) => { resolveFirst = resolve; });
		const secondDetail = {
			...base,
			id: secondId,
			evidenceDigest: 'sha256:second-evidence',
			explanation: 'Second conflict needs proof',
		};
		api.identityConflicts.mockResolvedValue([{
			id: firstId, sourceKey: 'legacy:ad', evidenceClass: 'soft', state: 'pending',
			generation: '1', explanation: 'First conflict needs proof',
		}, {
			id: secondId, sourceKey: 'legacy:ad', evidenceClass: 'soft', state: 'pending',
			generation: '1', explanation: 'Second conflict needs proof',
		}]);
		api.identityConflictDetail.mockReset();
		api.identityConflictDetail.mockImplementation((id: string) =>
			id === firstId ? firstDetail : Promise.resolve(secondDetail)
		);
		const rendered = await renderIdentityConsole({ initialSection: 'conflicts', selectedId: firstId });
		await waitFor(() => expect(api.identityConflictDetail).toHaveBeenCalledWith(firstId));
		await rendered.rerender({ initialSection: 'conflicts', selectedId: secondId });
		await waitFor(() => expect(api.identityConflictDetail).toHaveBeenCalledWith(secondId));
		expect(await screen.findByText('sha256:second-evidence')).toBeInTheDocument();
		const secondLink = screen.getByRole('link', { name: /Second conflict needs proof/ });
		expect(secondLink).toHaveAttribute('aria-current', 'page');
		resolveFirst({
			...base,
			id: firstId,
			evidenceDigest: 'sha256:first-evidence',
			explanation: 'First conflict needs proof',
		});
		await firstDetail;
		await tick();
		expect(screen.queryByText('sha256:first-evidence')).not.toBeInTheDocument();
		expect(screen.getByText('sha256:second-evidence')).toBeInTheDocument();
		expect(secondLink).toHaveAttribute('aria-current', 'page');
		expect(screen.getByRole('link', { name: /First conflict needs proof/ })).not.toHaveAttribute('aria-current', 'page');
	});

	it.each(['people', 'conflicts'] as const)('ignores the first %s response after switching and returning to the same ID', async (initialSection) => {
		const read = initialSection === 'people' ? api.identityPersonDetail : api.identityConflictDetail;
		const base = await read('fixture');
		const detail = (id: string, proof: string) => initialSection === 'people'
			? { ...base, userId: id, displayName: id, links: [{ ...base.links[0], subjectFingerprint: proof }] }
			: { ...base, id, evidenceDigest: proof };
		let finish!: (value: typeof base) => void;
		const late = new Promise<typeof base>((resolve) => { finish = resolve; });
		read.mockClear().mockReturnValueOnce(late)
			.mockResolvedValueOnce(detail('B', 'proof-B')).mockResolvedValueOnce(detail('A', 'fresh-A'));
		const view = await renderIdentityConsole({ initialSection, selectedId: 'A' });
		await waitFor(() => expect(read).toHaveBeenCalledWith('A'));
		expect(screen.queryByRole('button', { name: 'Defer review' })).toBeNull();
		await view.rerender({ initialSection, selectedId: 'B' });
		expect(await screen.findByText('proof-B')).toBeInTheDocument();
		if (initialSection === 'conflicts') {
			await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Only B' } });
		}
		await view.rerender({ initialSection, selectedId: 'A' });
		expect(await screen.findByText('fresh-A')).toBeInTheDocument();
		finish(detail('A', 'outdated-A'));
		await late;
		await tick();
		expect(screen.getByText('fresh-A')).toBeInTheDocument();
		expect(screen.queryByText('outdated-A')).toBeNull();
		expect(screen.queryByText('proof-B')).toBeNull();
		if (initialSection === 'conflicts') {
			expect(screen.getByLabelText('Audited reason')).toHaveValue('');
			expect(screen.getByRole('button', { name: 'Defer review' })).toBeDisabled();
		}
	});

	it('clears the previous person and returns to the people list when the selected detail is missing', async () => {
		const basePerson = await api.identityPersonDetail('fixture');
		api.identityPersonDetail.mockClear();
		const firstPerson = {
			...basePerson,
			userId: 'identity-910-person-a',
			email: 'identity-910-person-a@identity-910.test',
			displayName: 'Synthetic Identity Person A',
			links: [{
				...basePerson.links[0]!,
				sourceKey: 'synthetic-910:directory',
				subjectFingerprint: 'sha256:identity-910-person-a',
			}],
		};
		const firstSummary = {
			userId: firstPerson.userId,
			email: firstPerson.email,
			displayName: firstPerson.displayName,
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'synthetic-910:directory',
			activeLinks: 1,
			detachedLinks: 0,
		};
		const secondSummary = {
			userId: 'identity-910-person-b',
			email: 'identity-910-person-b@identity-910.test',
			displayName: 'Synthetic Identity Person B',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'synthetic-910:directory',
			activeLinks: 1,
			detachedLinks: 0,
		};
		api.identityPeople.mockResolvedValue([firstSummary, secondSummary]);
		api.identityPersonDetail.mockImplementation((id: string) =>
			id === firstPerson.userId
				? Promise.resolve(firstPerson)
				: Promise.reject(Object.assign(new Error('Synthetic person detail not found'), { status: 404 }))
		);
		const rendered = await renderIdentityConsole({
			initialSection: 'people',
			selectedId: firstPerson.userId,
		});
		expect(await screen.findByText('sha256:identity-910-person-a')).toBeInTheDocument();
		await rendered.rerender({ initialSection: 'people', selectedId: secondSummary.userId });
		await waitFor(() => expect(api.identityPersonDetail).toHaveBeenCalledWith(secondSummary.userId));
		await waitFor(() => expect(screen.queryByText('sha256:identity-910-person-a')).not.toBeInTheDocument());
		expect(screen.queryByRole('heading', { name: 'Synthetic Identity Person A' })).not.toBeInTheDocument();
		const back = await screen.findByRole('link', { name: /back to people/i });
		expect(back).toHaveAttribute('href', '/admin/identity/people');
	});

	it('clears prior conflict evidence and retries a temporary detail failure without any decision action', async () => {
		const baseConflict = await api.identityConflictDetail('fixture');
		api.identityConflictDetail.mockClear();
		const firstId = '00000000-0000-4000-8000-000000009101';
		const secondId = '00000000-0000-4000-8000-000000009102';
		const firstConflict = {
			...baseConflict,
			id: firstId,
			evidenceDigest: 'sha256:identity-910-conflict-a',
			explanation: 'Synthetic conflict evidence A',
			candidatePerson: {
				userId: 'identity-910-person-a',
				email: 'identity-910-person-a@identity-910.test',
				displayName: 'Synthetic Identity Person A',
				enabled: true,
				protected: true,
			},
			decisionHistory: [{
				id: 'decision-910-a',
				decision: 'defer',
				reason: 'Synthetic prior conflict decision',
				decidedBy: '910',
				occurredAt: '2026-08-01T00:00:00Z',
			}],
		};
		const secondConflict = {
			...baseConflict,
			id: secondId,
			evidenceDigest: 'sha256:identity-910-conflict-b',
			explanation: 'Synthetic conflict evidence B',
			candidatePerson: {
				userId: 'identity-910-person-b',
				email: 'identity-910-person-b@identity-910.test',
				displayName: 'Synthetic Identity Person B',
				enabled: true,
				protected: false,
			},
			decisionHistory: [],
		};
		api.identityConflicts.mockResolvedValue([{
			id: firstId,
			sourceKey: 'synthetic-910:directory',
			evidenceClass: 'soft',
			state: 'pending',
			generation: '1',
			explanation: 'Synthetic conflict evidence A',
		}, {
			id: secondId,
			sourceKey: 'synthetic-910:directory',
			evidenceClass: 'soft',
			state: 'pending',
			generation: '1',
			explanation: 'Synthetic conflict evidence B',
		}]);
		let secondAttempts = 0;
		api.identityConflictDetail.mockImplementation((id: string) => {
			if (id === firstId) return Promise.resolve(firstConflict);
			secondAttempts += 1;
			if (secondAttempts === 1) {
				return Promise.reject(Object.assign(
					new Error('Synthetic conflict detail temporarily unavailable'),
					{ status: 503 },
				));
			}
			return Promise.resolve(secondConflict);
		});
		const rendered = await renderIdentityConsole({ initialSection: 'conflicts', selectedId: firstId });
		expect(await screen.findByText('sha256:identity-910-conflict-a')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Defer review' })).toBeInTheDocument();
		await rendered.rerender({ initialSection: 'conflicts', selectedId: secondId });
		await waitFor(() => expect(api.identityConflictDetail).toHaveBeenCalledWith(secondId));
		await waitFor(() => expect(screen.queryByText('sha256:identity-910-conflict-a')).not.toBeInTheDocument());
		expect(screen.queryByRole('button', { name: 'Defer review' })).not.toBeInTheDocument();
		expect(await screen.findByText(/temporarily unavailable/i)).toBeInTheDocument();
		const retry = await screen.findByRole('button', { name: /^retry(?! section)/i });
		expect(api.identityConflictDecide).not.toHaveBeenCalled();
		await fireEvent.click(retry);
		expect(await screen.findByText('sha256:identity-910-conflict-b')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Defer review' })).toBeInTheDocument();
		expect(api.identityConflictDecide).not.toHaveBeenCalled();
		expect(secondAttempts).toBe(2);
	});

	it('rejects a person detail that belongs to the previous selection before showing its evidence', async () => {
		const basePerson = await api.identityPersonDetail('fixture');
		api.identityPersonDetail.mockClear();
		const personA = {
			...basePerson,
			userId: 'identity-910-person-a',
			email: 'identity-910-person-a@identity-910.test',
			displayName: 'Synthetic Identity Person A',
			links: [{
				...basePerson.links[0]!,
				sourceKey: 'synthetic-910:directory',
				subjectFingerprint: 'sha256:identity-910-person-a',
			}],
			entitlementProvenance: [{
				...basePerson.entitlementProvenance[0]!,
				entitlementId: 'synthetic-grant-910-a',
			}],
		};
		const personBId = 'identity-910-person-b';
		api.identityPeople.mockResolvedValue([{
			userId: personA.userId,
			email: personA.email,
			displayName: personA.displayName,
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'synthetic-910:directory',
			activeLinks: 1,
			detachedLinks: 0,
		}, {
			userId: personBId,
			email: 'identity-910-person-b@identity-910.test',
			displayName: 'Synthetic Identity Person B',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'synthetic-910:directory',
			activeLinks: 1,
			detachedLinks: 0,
		}]);
		api.identityPersonDetail.mockResolvedValue(personA);
		const rendered = await renderIdentityConsole({
			initialSection: 'people',
			selectedId: personA.userId,
		});
		expect(await screen.findByText('sha256:identity-910-person-a')).toBeInTheDocument();
		await rendered.rerender({ initialSection: 'people', selectedId: personBId });
		await waitFor(() => expect(api.identityPersonDetail).toHaveBeenCalledWith(personBId));
		await waitFor(() => expect(screen.queryByText(/Loading identity data/)).not.toBeInTheDocument());
		expect(screen.queryByText('sha256:identity-910-person-a')).not.toBeInTheDocument();
		expect(screen.queryByRole('heading', { name: 'Synthetic Identity Person A' })).not.toBeInTheDocument();
		expect(api.identityPersonDetail).toHaveBeenCalledTimes(2);
	});

	it('keeps an empty filtered people search clearable instead of reporting an empty inventory', async () => {
		const searchPerson = {
			userId: 'identity-910-person-search',
			email: 'identity-910-person-search@identity-910.test',
			displayName: 'Synthetic Identity Search Person',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'synthetic-910:directory',
			activeLinks: 1,
			detachedLinks: 0,
		};
		api.identityPeople.mockImplementation((query?: string) =>
			Promise.resolve(query ? [] : [searchPerson])
		);
		await renderIdentityConsole({ initialSection: 'people' });
		expect(await screen.findByText('Synthetic Identity Search Person')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Search people'), {
			target: { value: 'identity-910-no-match' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(api.identityPeople).toHaveBeenCalledWith('identity-910-no-match'));
		await waitFor(() => expect(screen.queryByText(/Loading identity data/)).not.toBeInTheDocument());
		expect(screen.getByDisplayValue('identity-910-no-match')).toBeInTheDocument();
		expect(screen.queryByText('No normalized people are available')).not.toBeInTheDocument();
		const clear = await screen.findByRole('button', { name: /clear/i });
		await fireEvent.click(clear);
		await waitFor(() => expect(api.identityPeople).toHaveBeenLastCalledWith(''));
		expect(await screen.findByText('Synthetic Identity Search Person')).toBeInTheDocument();
		expect(screen.getByLabelText('Search people')).toHaveValue('');
	});

	it('invalidates a source plan when the document changes and applies only the planned snapshot', async () => {
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const plan = await screen.findByRole('button', { name: 'Plan source' });
		await waitFor(() => expect(plan).toBeEnabled());
		await fireEvent.click(plan);
		await waitFor(() => expect(api.identitySourcePlan).toHaveBeenCalledTimes(1));
		expect(await screen.findByText('Create draft')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Save draft' })).toBeInTheDocument();
		const firstPlanInput = api.identitySourcePlan.mock.calls[0]![0] as { metadata: { sourceKey: string } };
		expect(firstPlanInput.metadata.sourceKey).toBe('corp-ldap');

		const changedDocument = {
			apiVersion: 'setjoin.io/v1',
			kind: 'IdentitySource',
			metadata: { sourceKey: 'corp-ldap', displayName: 'Corporate LDAP (reviewed)' },
			spec: { type: 'ldap', capabilities: { provisionLifecycle: true } },
		};
		await fireEvent.input(screen.getByLabelText('Source document'), {
			target: { value: JSON.stringify(changedDocument, null, 2) },
		});
		expect(screen.queryByText('Create draft')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Save draft' })).not.toBeInTheDocument();

		api.identitySourcePlan.mockResolvedValueOnce({
			sourceKey: 'corp-ldap',
			create: false,
			changed: true,
			currentGeneration: '7',
			desired: { ...changedDocument, spec: { capabilities: { provisionLifecycle: true }, type: 'ldap' } },
			operations: ['update mapping'],
		});
		await fireEvent.click(plan);
		await waitFor(() => expect(api.identitySourcePlan).toHaveBeenCalledTimes(2));
		expect(api.identitySourcePlan.mock.calls[1]![0]).toMatchObject({
			metadata: { displayName: 'Corporate LDAP (reviewed)' },
			spec: { type: 'ldap' },
		});
		expect(await screen.findByText('Update draft')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Apply the reviewed source plan' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Save draft' }));
		await waitFor(() => expect(api.identitySourceApply).toHaveBeenCalledTimes(1));
		const [appliedDocument, appliedReason, , expectedGeneration] = api.identitySourceApply.mock.calls[0]!;
		expect(appliedDocument).toMatchObject({
			metadata: { sourceKey: 'corp-ldap', displayName: 'Corporate LDAP (reviewed)' },
		});
		expect(appliedReason).toBe('Apply the reviewed source plan');
		expect(expectedGeneration).toBe('7');
	});

	it('drops a late source plan response after the document has been edited', async () => {
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const textarea = await screen.findByLabelText('Source document') as HTMLTextAreaElement;
		const latePlan = await api.identitySourcePlan(JSON.parse(textarea.value));
		api.identitySourcePlan.mockReset();
		let resolvePlan!: (value: typeof latePlan) => void;
		const pendingPlan = new Promise<typeof latePlan>((resolve) => { resolvePlan = resolve; });
		api.identitySourcePlan.mockReturnValueOnce(pendingPlan);
		const plan = await screen.findByRole('button', { name: 'Plan source' });
		await waitFor(() => expect(plan).toBeEnabled());
		await fireEvent.click(plan);
		await waitFor(() => expect(api.identitySourcePlan).toHaveBeenCalledTimes(1));

		await fireEvent.input(textarea, { target: { value: `${textarea.value}\n` } });
		resolvePlan(latePlan);
		await pendingPlan;
		await tick();
		expect(screen.queryByText('Create draft')).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Save draft' })).not.toBeInTheDocument();
		expect(api.identitySourceApply).not.toHaveBeenCalled();

		api.identitySourcePlan.mockResolvedValueOnce(latePlan);
		await waitFor(() => expect(plan).toBeEnabled());
		await fireEvent.click(plan);
		await waitFor(() => expect(api.identitySourcePlan).toHaveBeenCalledTimes(2));
		expect(await screen.findByText('Create draft')).toBeInTheDocument();
	});

	it.each([
		{ changed: 'false', currentGeneration: '7' },
		{ changed: undefined, currentGeneration: '7' },
		{ changed: true, currentGeneration: 'invalid' },
		{ changed: true, currentGeneration: '0' },
		{ changed: true, currentGeneration: 7 },
	])('rejects malformed source update plan %j', async (fields) => {
		api.identitySourcePlan.mockImplementationOnce(async (desired) => ({
			sourceKey: desired.metadata.sourceKey, create: false, desired, operations: [], ...fields,
		}));
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const plan = await screen.findByRole('button', { name: 'Plan source' });
		await waitFor(() => expect(plan).toBeEnabled());
		await fireEvent.click(plan);
		expect(await screen.findByRole('alert')).toHaveTextContent('source or generation');
		expect(screen.queryByRole('button', { name: 'Save draft' })).toBeNull();
	});

	it('rejects a plan with a different endpoint under the same source key', async () => {
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const textarea = await screen.findByLabelText('Source document') as HTMLTextAreaElement;
		const desired = JSON.parse(textarea.value);
		desired.spec.endpoint.host = 'other.example.test';
		api.identitySourcePlan.mockResolvedValueOnce({
			sourceKey: desired.metadata.sourceKey, create: true, changed: true, desired, operations: [],
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Plan source' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('source or generation');
		expect(screen.queryByRole('button', { name: 'Save draft' })).toBeNull();
	});

	it('keeps the editor but never offers a plan returned for another source', async () => {
		api.identitySourcePlan.mockResolvedValueOnce({ sourceKey: 'other', changed: true, operations: [] });
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		await fireEvent.click(await screen.findByRole('button', { name: 'Plan source' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('source or generation');
		expect(screen.getByLabelText('Source document')).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Save draft' })).toBeNull();
	});

	it('keeps the source editor and reports an invalid JSON position inline', async () => {
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const invalid = '{\n  "apiVersion": "setjoin.io/v1",\n  "kind": "IdentitySource",\n  "metadata": {"sourceKey": "corp-ldap", "displayName": "Corporate LDAP"},\n  "spec": {"type": "ldap",},\n}';
		await fireEvent.input(await screen.findByLabelText('Source document'), { target: { value: invalid } });
		await fireEvent.click(screen.getByRole('button', { name: 'Plan source' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/Source document JSON is invalid at line 5, column 27/i);
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
		expect(screen.getByLabelText('Source document')).toHaveValue(invalid);
		expect(screen.getByLabelText('Audited reason')).toBeInTheDocument();
		expect(api.identitySourcePlan).not.toHaveBeenCalled();

		const repairedDocument = {
			apiVersion: 'setjoin.io/v1',
			kind: 'IdentitySource',
			metadata: { sourceKey: 'corp-ldap', displayName: 'Corporate LDAP' },
			spec: { type: 'ldap', capabilities: { immutableSubject: true } },
		};
		await fireEvent.input(screen.getByLabelText('Source document'), {
			target: { value: JSON.stringify(repairedDocument, null, 2) },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Plan source' }));
		await waitFor(() => expect(api.identitySourcePlan).toHaveBeenCalledTimes(1));
		expect(await screen.findByText('Create draft')).toBeInTheDocument();
	});

	it('names missing source fields inline without replacing the editor', async () => {
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const incomplete = JSON.stringify({
			apiVersion: 'setjoin.io/v1',
			kind: 'IdentitySource',
			metadata: { sourceKey: 'corp-ldap' },
			spec: {},
		}, null, 2);
		await fireEvent.input(await screen.findByLabelText('Source document'), { target: { value: incomplete } });
		await fireEvent.click(screen.getByRole('button', { name: 'Plan source' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent(/metadata\.displayName/);
		expect(alert).toHaveTextContent(/spec\.type/);
		expect(screen.getByLabelText('Source document')).toHaveValue(incomplete);
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
		expect(api.identitySourcePlan).not.toHaveBeenCalled();
	});

	it('identifies the read-only source boundary and does not offer source creation', async () => {
		const list = await renderIdentityConsole({ initialSection: 'sources' });
		grantReadOnlyPermissions();
		expect(await screen.findByText('Corporate AD')).toBeInTheDocument();
		expect(screen.queryByRole('link', { name: 'Add source' })).not.toBeInTheDocument();
		expect(screen.getByText(/Read-only access/i)).toHaveTextContent(/identity\.write/);
		list.unmount();

		const setup = await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		grantReadOnlyPermissions();
		expect(await screen.findByText(/Read-only access/i)).toHaveTextContent(/identity\.write/);
		const plan = screen.getByRole('button', { name: 'Plan source' });
		expect(plan).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Save draft' })).not.toBeInTheDocument();
		await fireEvent.click(plan);
		expect(api.identitySourcePlan).not.toHaveBeenCalled();
		setup.unmount();
	});

	it('requires an explicit confirmation of the reviewed source before permanent retirement', async () => {
		const source = await api.identitySourceDetail('fixture');
		api.identitySourceDetail.mockReset();
		const paused = { ...source, state: 'paused', generation: '4', secretConfigured: {} };
		const retired = { ...paused, state: 'retired', generation: '5' };
		api.identitySourceDetail.mockResolvedValueOnce(paused).mockResolvedValue(retired);
		await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		expect(await screen.findByText('Safe source operations')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Decommission the reviewed directory source' },
		});
		const retire = await screen.findByRole('button', { name: 'Retire permanently' });
		await waitFor(() => expect(retire).toBeEnabled());
		await fireEvent.click(retire);
		let dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('Corporate AD');
		expect(dialog).toHaveTextContent('legacy:ad');
		expect(dialog).toHaveTextContent(/paused/i);
		expect(dialog).toHaveTextContent(/generation 4/i);
		expect(dialog).toHaveTextContent(/cannot be undone/i);
		expect(dialog).toHaveTextContent(/cannot be resumed/i);
		expect(dialog).toHaveTextContent(/pause keeps the source resumable/i);
		expect(api.identitySourceRetire).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.identitySourceRetire).not.toHaveBeenCalled();
		expect(screen.getByRole('button', { name: 'Retire permanently' })).toBeInTheDocument();
		expect(api.identitySourceRetire).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Retire permanently' }));
		dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retire source' }));
		await waitFor(() => expect(api.identitySourceRetire).toHaveBeenCalledWith(
			'legacy:ad', '4', 'Decommission the reviewed directory source', expect.any(String)
		));
		expect(api.identitySourceRetire).toHaveBeenCalledTimes(1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('drops a late source lifecycle response after selecting another source', async () => {
		const source = await api.identitySourceDetail('fixture');
		api.identitySourceDetail.mockReset();
		const firstId = 'synthetic-910:source-a';
		const secondId = 'synthetic-910:source-b';
		const first = {
			...source, sourceKey: firstId, displayName: 'Synthetic Source A',
			state: 'active', generation: '3', secretConfigured: {},
		};
		const second = {
			...source, sourceKey: secondId, displayName: 'Synthetic Source B',
			state: 'paused', generation: '8', secretConfigured: {},
		};
		api.identitySources.mockResolvedValue([{
			sourceKey: firstId, displayName: first.displayName, kind: 'ad', state: 'active',
			generation: '3', capabilities: {}, attentionCount: 0,
		}, {
			sourceKey: secondId, displayName: second.displayName, kind: 'ad', state: 'paused',
			generation: '8', capabilities: {}, attentionCount: 0,
		}]);
		api.identitySourceDetail.mockImplementation((id: string) =>
			Promise.resolve(id === firstId ? first : second)
		);
		let resolvePause!: (value: { generation: string; state: string }) => void;
		const pendingPause = new Promise<{ generation: string; state: string }>((resolve) => { resolvePause = resolve; });
		api.identitySourcePause.mockReturnValueOnce(pendingPause);
		const rendered = await renderIdentityConsole({ initialSection: 'sources', selectedId: firstId });
		expect(await screen.findByText('Synthetic Source A')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Pause the first reviewed source' },
		});
		const pause = screen.getByRole('button', { name: 'Pause' });
		await waitFor(() => expect(pause).toBeEnabled());
		await fireEvent.click(pause);
		await waitFor(() => expect(api.identitySourcePause).toHaveBeenCalledTimes(1));

		await rendered.rerender({ initialSection: 'sources', selectedId: secondId });
		expect(await screen.findByText('Synthetic Source B')).toBeInTheDocument();
		expect(screen.getByLabelText('Audited reason')).toHaveValue('');
		const detailCallsAfterSwitch = api.identitySourceDetail.mock.calls.length;
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Resume the second reviewed source' },
		});
		await waitFor(() => expect(screen.getByRole('button', { name: 'Resume' })).toBeEnabled());

		resolvePause({ generation: '4', state: 'paused' });
		await pendingPause;
		await tick();
		expect(screen.getByText('Synthetic Source B')).toBeInTheDocument();
		expect(screen.queryByText('Synthetic Source A')).not.toBeInTheDocument();
		expect(api.identitySourceDetail.mock.calls.length).toBe(detailCallsAfterSwitch);
		expect(screen.getByLabelText('Audited reason')).toHaveValue('Resume the second reviewed source');

		await fireEvent.click(screen.getByRole('button', { name: 'Resume' }));
		await waitFor(() => expect(api.identitySourceResume).toHaveBeenCalledWith(
			secondId, '8', 'Resume the second reviewed source', expect.any(String)
		));
	});

	it('rejects a source detail response that belongs to another selected source', async () => {
		const source = await api.identitySourceDetail('fixture');
		api.identitySourceDetail.mockReset();
		const firstId = 'synthetic-910:source-a';
		const secondId = 'synthetic-910:source-b';
		const first = { ...source, sourceKey: firstId, displayName: 'Synthetic Source A', secretConfigured: {} };
		api.identitySources.mockResolvedValue([{
			sourceKey: firstId, displayName: first.displayName, kind: 'ad', state: 'active',
			generation: '3', capabilities: {}, attentionCount: 0,
		}, {
			sourceKey: secondId, displayName: 'Synthetic Source B', kind: 'ad', state: 'active',
			generation: '3', capabilities: {}, attentionCount: 0,
		}]);
		api.identitySourceDetail.mockResolvedValue(first);
		const rendered = await renderIdentityConsole({ initialSection: 'sources', selectedId: firstId });
		expect(await screen.findByText('Synthetic Source A')).toBeInTheDocument();
		await rendered.rerender({ initialSection: 'sources', selectedId: secondId });
		expect(await screen.findByRole('alert')).toHaveTextContent(/does not match the selected source/i);
		expect(screen.queryByText('Synthetic Source A')).not.toBeInTheDocument();
	});

	it('binds a transition preview to the looked-up person, reason, and impact', async () => {
		const basePreview = await api.identityPreview('fixture');
		api.identityPreview.mockClear();
		const bob = {
			userId: 'identity-910-person-bob',
			email: 'bob@identity-910.test',
			displayName: 'Synthetic Bob',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'legacy:ad',
			activeLinks: 1,
			detachedLinks: 0,
		};
		const alice = {
			userId: '42',
			email: 'alice@example.test',
			displayName: 'Alice',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'legacy:ad',
			activeLinks: 2,
			detachedLinks: 0,
		};
		api.identityPeople.mockImplementation((query?: string) =>
			Promise.resolve(query ? [bob] : [alice])
		);
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);

		await fireEvent.input(screen.getByLabelText('Find transition person'), { target: { value: 'bob' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Find people' }));
		await waitFor(() => expect(api.identityPeople).toHaveBeenCalledWith('bob'));
		expect(await screen.findByText('Synthetic Bob')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Select Synthetic Bob' }));
		expect(screen.getByLabelText('User ID')).toHaveValue('identity-910-person-bob');

		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Retire the synthetic directory account' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await waitFor(() => expect(api.identityPreview).toHaveBeenCalledWith(
			'identity-910-person-bob',
			'Retire the synthetic directory account',
			expect.any(String),
			undefined,
		));
		const panel = await screen.findByRole('region', { name: /Exact preview for Synthetic Bob/i });
		expect(panel).toHaveTextContent('Synthetic Bob');
		expect(panel).toHaveTextContent('bob@identity-910.test');
		expect(panel).toHaveTextContent('identity-910-person-bob');
		expect(panel).toHaveTextContent('legacy:ad');
		expect(panel).toHaveTextContent('Retire the synthetic directory account');
		expect(panel).toHaveTextContent('Directory → Local');
		expect(panel).toHaveTextContent(/Recovery ready/);
		expect(panel).toHaveTextContent(/Protected: no/);

		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Changed reason after the preview' },
		});
		expect(screen.queryByRole('region', { name: /Exact preview/ })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Authorize exact preview' })).not.toBeInTheDocument();

		const secondPreview = {
			...basePreview,
			preview: { ...basePreview.preview, personId: 'identity-910-person-bob' },
			transitionId: '00000000-0000-4000-8000-000000009702',
			previewDigest: 'c'.repeat(64),
		};
		api.identityPreview.mockResolvedValueOnce(secondPreview);
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await waitFor(() => expect(api.identityPreview).toHaveBeenCalledTimes(2));
		expect(api.identityPreview.mock.calls[1]!.slice(0, 2)).toEqual([
			'identity-910-person-bob',
			'Changed reason after the preview',
		]);
		const refreshedPanel = await screen.findByRole('region', { name: /Exact preview for Synthetic Bob/i });
		expect(refreshedPanel).toHaveTextContent('Changed reason after the preview');
		expect(screen.getByRole('button', { name: 'Authorize exact preview' })).toBeEnabled();

		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('Synthetic Bob');
		expect(dialog).toHaveTextContent('identity-910-person-bob');
		expect(dialog).toHaveTextContent('legacy:ad');
		expect(dialog).toHaveTextContent('Changed reason after the preview');
		expect(dialog).toHaveTextContent('Directory → Local');
		expect(dialog).toHaveTextContent(/Recovery ready/);
		expect(dialog).toHaveTextContent('c'.repeat(64));
	});

	it('drops a late transition preview after the reason or person changes', async () => {
		const basePreview = await api.identityPreview('fixture');
		api.identityPreview.mockReset();
		let resolveFirst!: (value: typeof basePreview) => void;
		const pendingPreview = new Promise<typeof basePreview>((resolve) => { resolveFirst = resolve; });
		api.identityPreview.mockReturnValueOnce(pendingPreview);
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'First reviewed reason' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await waitFor(() => expect(api.identityPreview).toHaveBeenCalledTimes(1));

		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '43' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Second reviewed reason' } });
		resolveFirst(basePreview);
		await pendingPreview;
		await tick();
		expect(screen.queryByRole('region', { name: /Exact preview/ })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Authorize exact preview' })).not.toBeInTheDocument();

		const secondPreview = {
			...basePreview,
			preview: { ...basePreview.preview, personId: '43' },
			transitionId: '00000000-0000-4000-8000-000000009702',
			previewDigest: 'c'.repeat(64),
		};
		api.identityPreview.mockResolvedValueOnce(secondPreview);
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await waitFor(() => expect(api.identityPreview).toHaveBeenCalledTimes(2));
		expect(api.identityPreview.mock.calls[1]!.slice(0, 2)).toEqual(['43', 'Second reviewed reason']);
		expect(await screen.findByRole('region', { name: /Exact preview/ })).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		await waitFor(() => expect(api.identityChallenge).toHaveBeenCalledWith(
			expect.objectContaining({
				transitionId: secondPreview.transitionId,
				previewDigest: 'c'.repeat(64),
			}),
			expect.any(String),
		));
	});

	it('keeps transition inputs and shows a preview failure inline', async () => {
		api.identityPreview.mockRejectedValueOnce(new Error('Preview denied — BZ234 · recover first'));
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Reviewed but blocked' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Preview denied — BZ234');
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
		expect(screen.getByLabelText('User ID')).toHaveValue('42');
		expect(screen.getByLabelText('Audited reason')).toHaveValue('Reviewed but blocked');
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		expect(await screen.findByRole('region', { name: /Exact preview/ })).toBeInTheDocument();
	});

	it('offers person lookup within the read permission and keeps preview write-gated', async () => {
		const bob = {
			userId: 'identity-910-person-bob',
			email: 'bob@identity-910.test',
			displayName: 'Synthetic Bob',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'legacy:ad',
			activeLinks: 1,
			detachedLinks: 0,
		};
		const alice = {
			userId: '42',
			email: 'alice@example.test',
			displayName: 'Alice',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'legacy:ad',
			activeLinks: 2,
			detachedLinks: 0,
		};
		api.identityPeople.mockImplementation((query?: string) =>
			Promise.resolve(query ? [bob] : [alice])
		);
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		grantReadOnlyPermissions();
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Read-only lookup cannot preview' },
		});
		await waitFor(() => expect(screen.getByRole('button', { name: 'Preview' })).toBeDisabled());

		const find = screen.getByRole('button', { name: 'Find people' });
		expect(find).toBeEnabled();
		await fireEvent.input(screen.getByLabelText('Find transition person'), { target: { value: 'bob' } });
		await fireEvent.click(find);
		await waitFor(() => expect(api.identityPeople).toHaveBeenCalledWith('bob'));
		expect(await screen.findByText('Synthetic Bob')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Select Synthetic Bob' }));
		expect(screen.getByLabelText('User ID')).toHaveValue('identity-910-person-bob');
		expect(screen.getByRole('button', { name: 'Preview' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		expect(api.identityPreview).not.toHaveBeenCalled();
	});

	it('rejects a different person, wrong destination, impossible timestamp and expired preview before authorization', async () => {
		const base = await api.identityPreview('42', 'review', 'key', '9');
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Target provisioning link ID (optional)'), { target: { value: '9' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'review' } });
		for (const reply of [
			{ ...base, preview: { ...base.preview, personId: '43' } },
			{ ...base, preview: { ...base.preview, targetLinkId: '8' } },
			{ ...base, previewExpiresAt: '2099-02-30T11:00:00Z' },
			{ ...base, previewExpiresAt: '2099-02-28T24:00:00+00:00' },
			{ ...base, previewExpiresAt: '2000-01-01T00:00:00Z' },
		]) {
			api.identityPreview.mockResolvedValueOnce(reply);
			await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
			expect(await screen.findByRole('alert')).toHaveTextContent('preview expired or does not match');
			expect(screen.queryByRole('button', { name: 'Authorize exact preview' })).toBeNull();
		}
		expect(api.identityChallenge).not.toHaveBeenCalled();
	});

	it('shows a direct verification handoff and a blocked-popup fallback before MFA', async () => {
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reviewed directory retirement' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview/ });
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		const dialog = await screen.findByRole('dialog');
		const link = within(dialog).getByRole('link', { name: 'Open verification in a new tab' });
		expect(dialog).toHaveTextContent('switch back to this tab');
		expect(link).toHaveAttribute('href', '/');
		expect(link).toHaveAttribute('target', '_blank');
		expect(link).toHaveAttribute('rel', 'noopener noreferrer');
		expect(dialog).toHaveTextContent(/allow pop-ups/i);

		const open = vi.spyOn(window, 'open').mockReturnValue(null);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Open verification' }));
		expect(open).toHaveBeenCalledWith('/', '_blank');
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/blocked/i);
		expect(api.identityChallengeComplete).not.toHaveBeenCalled();
		expect(api.identityRequest).not.toHaveBeenCalled();
		open.mockRestore();
	});

	it('blocks MFA completion for invalidated, expired, or already completed challenges', async () => {
		const previewFixture = await api.identityPreview('fixture');
		const baseChallenge = {
			challengeId: 'challenge-id',
			transitionId: previewFixture.transitionId,
			transitionGeneration: previewFixture.transitionGeneration,
			previewDigest: previewFixture.previewDigest,
			expiresAt: previewFixture.previewExpiresAt,
			handoffMethod: 'browser',
			displayCode: 'ABC12345',
			completed: false,
			invalidated: false,
		};
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reviewed directory retirement' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview/ });
		const cases = [
			[{ invalidated: true }, /invalidated/i],
			[{ expiresAt: new Date(Date.now() - 60_000).toISOString() }, /expired/i],
			[{ expiresAt: 'not-a-date' }, /expired/i],
			[{ expiresAt: undefined as unknown as string }, /expired/i],
			[{ completed: true }, /already completed/i],
		] as const;
		for (const [patch, pattern] of cases) {
			api.identityChallenge.mockResolvedValueOnce({ ...baseChallenge, ...patch });
			await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
			const dialog = await screen.findByRole('dialog');
			expect(dialog).toHaveTextContent(/Challenge state:/);
			expect(await within(dialog).findByRole('alert')).toHaveTextContent(pattern);
			expect(within(dialog).getByRole('button', { name: 'I completed MFA' })).toBeDisabled();
			expect(api.identityChallengeComplete).not.toHaveBeenCalled();
			await fireEvent.click(within(dialog).getByRole('button', { name: /close/i }));
			await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		}
		expect(api.identityChallengeComplete).not.toHaveBeenCalled();
		expect(api.identityRequest).not.toHaveBeenCalled();
	});

	it('rejects a verification elevation bound to another transition before any command', async () => {
		const previewFixture = await api.identityPreview('fixture');
		api.identityChallengeComplete.mockResolvedValueOnce({
			challengeId: 'challenge-id',
			elevationId: 'elevation-id',
			transitionId: '00000000-0000-4000-8000-000000009999',
			transitionGeneration: previewFixture.transitionGeneration,
			expiresAt: previewFixture.previewExpiresAt,
			consumed: false,
			invalidated: false,
			replayed: false,
		});
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reviewed directory retirement' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview/ });
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'I completed MFA' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/different transition/i);
		expect(api.identityRequest).not.toHaveBeenCalled();
		expect(api.identityDetail).not.toHaveBeenCalled();
	});

	it('requires a usable elevation id, explicit false flags and valid expiry before any command', async () => {
		const previewFixture = await api.identityPreview('fixture');
		const validElevation = {
			challengeId: 'challenge-id',
			elevationId: 'elevation-id',
			transitionId: previewFixture.transitionId,
			transitionGeneration: previewFixture.transitionGeneration,
			expiresAt: previewFixture.previewExpiresAt,
			consumed: false,
			invalidated: false,
			replayed: false,
		};
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reviewed directory retirement' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview/ });
		const cases = [
			[{ elevationId: '   ' }, /no longer usable/i],
			[{ elevationId: '' }, /no longer usable/i],
			[{ invalidated: undefined }, /no longer usable/i],
			[{ consumed: undefined }, /no longer usable/i],
			[{ replayed: undefined }, /no longer usable/i],
			[{ expiresAt: 'not-a-date' }, /expired/i],
			[{ expiresAt: undefined as unknown as string }, /expired/i],
		] as const;
		for (const [patch, pattern] of cases) {
			api.identityChallengeComplete.mockResolvedValueOnce({ ...validElevation, ...patch });
			await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
			const dialog = await screen.findByRole('dialog');
			await fireEvent.click(within(dialog).getByRole('button', { name: 'I completed MFA' }));
			expect(await within(dialog).findByRole('alert')).toHaveTextContent(pattern);
			expect(api.identityRequest).not.toHaveBeenCalled();
			expect(api.identityDetail).not.toHaveBeenCalled();
			await fireEvent.click(within(dialog).getByRole('button', { name: /close/i }));
			await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		}
		expect(api.identityChallengeComplete).toHaveBeenCalledTimes(cases.length);
		expect(api.identityRequest).not.toHaveBeenCalled();
	});

	it('rejects a rollback with no approval id before consuming the one-use MFA elevation', async () => {
		const detail = await api.identityDetail('fixture');
		const baseDetail = {
			...detail,
			state: 'failed_recoverable',
			rollback: { boundary: 'effects_pending' },
		};
		api.identityDetail.mockResolvedValue(baseDetail);
		api.identityRollbackPreview.mockResolvedValueOnce({
			...baseDetail,
			state: 'rollback_previewed',
			rollback: {
				boundary: 'effects_pending',
				previewDigest: 'b'.repeat(64),
			},
		});
		await renderIdentityConsole({ initialSection: 'transitions', selectedId: detail.transitionId });
		await fireEvent.input(await screen.findByLabelText('Audited reason'), {
			target: { value: 'Return to the last durable authority boundary' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview rollback boundary' }));
		const stepUp = await screen.findByRole('button', { name: 'Step up for approved rollback' });
		await fireEvent.click(stepUp);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'I completed MFA' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/requires the independent approval request ID/i);
		expect(api.identityChallengeComplete).not.toHaveBeenCalled();
		expect(api.identityRollback).not.toHaveBeenCalled();
	});

	it.each([
		{ change: 'digest changed', patch: { previewDigest: 'f'.repeat(64) }, message: /transition changed after verification/i },
		{ change: 'mode changed', patch: { type: 'directory_to_local' }, message: /transition changed after verification/i },
		{ change: 'destination changed', patch: { targetLinkId: '10' }, message: /transition changed after verification/i },
		{ change: 'destination disappeared', patch: { targetLinkId: null }, message: /transition changed after verification/i },
		{ change: 'live preview expired', patch: { previewExpiresAt: '2000-01-01T00:00:00Z' }, message: /reviewed preview changed/i },
	])('stops after MFA when the $change', async ({ patch, message }) => {
		const previewFixture = await api.identityPreview('fixture');
		const baseDetail = await api.identityDetail('fixture');
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Target provisioning link ID (optional)'), {
			target: { value: '9' },
		});
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reviewed source migration' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview/ });
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		const dialog = await screen.findByRole('dialog');
		api.identityDetail.mockResolvedValueOnce({
			...baseDetail,
			type: 'source_to_source',
			targetLinkId: '9',
			state: 'previewed',
			transitionGeneration: previewFixture.transitionGeneration,
			...patch,
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'I completed MFA' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(message);
		expect(api.identityDetail).toHaveBeenCalledWith(previewFixture.transitionId);
		expect(api.identityRequest).not.toHaveBeenCalled();
		expect(within(dialog).getByRole('button', { name: 'I completed MFA' })).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
	});

	it('stops an execution when the transition is no longer authorized at recheck', async () => {
		const detail = await api.identityDetail('fixture');
		api.identityTransitions.mockResolvedValue([{
			id: detail.transitionId,
			userId: '42',
			kind: 'directory_to_local',
			state: 'authorized',
			sourceKey: 'legacy:ad',
			protected: false,
			pendingEffects: 0,
			updatedAt: detail.requestedAt,
		}]);
		await renderIdentityConsole({ initialSection: 'transitions', selectedId: detail.transitionId });
		await fireEvent.input(await screen.findByLabelText('Audited reason'), {
			target: { value: 'Execute after independent approval' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Step up and execute' }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('legacy:ad');
		api.identityDetail.mockResolvedValueOnce({ ...detail, state: 'awaiting_approval' });
		await fireEvent.click(within(dialog).getByRole('button', { name: 'I completed MFA' }));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent(/no longer authorized|current state: awaiting_approval/i);
		expect(api.identityExecute).not.toHaveBeenCalled();
		expect(within(dialog).getByRole('button', { name: 'I completed MFA' })).toBeDisabled();
	});

	it('drops a late transition refresh after selecting another transition', async () => {
		const baseDetail = await api.identityDetail('fixture');
		api.identityDetail.mockReset();
		const firstId = '00000000-0000-4000-8000-000000009801';
		const secondId = '00000000-0000-4000-8000-000000009802';
		const first = {
			...baseDetail,
			transitionId: firstId,
			personId: 'synthetic-person-a',
			correlationId: 'corr-a',
		};
		const second = {
			...baseDetail,
			transitionId: secondId,
			personId: 'synthetic-person-b',
			correlationId: 'corr-b',
			type: 'source_to_source',
		};
		api.identityTransitions.mockResolvedValue([{
			id: firstId, userId: 'synthetic-person-a', kind: 'directory_to_local',
			state: 'authorized', sourceKey: 'legacy:ad', protected: false,
			pendingEffects: 0, updatedAt: baseDetail.requestedAt,
		}, {
			id: secondId, userId: 'synthetic-person-b', kind: 'source_to_source',
			state: 'authorized', sourceKey: 'legacy:ad', protected: false,
			pendingEffects: 0, updatedAt: baseDetail.requestedAt,
		}]);
		api.identityDetail.mockImplementation((id: string) =>
			Promise.resolve(id === firstId ? first : second)
		);
		const rendered = await renderIdentityConsole({ initialSection: 'transitions', selectedId: firstId });
		expect(await screen.findByText('synthetic-person-a')).toBeInTheDocument();
		let resolveRefresh!: (value: typeof first) => void;
		const pendingRefresh = new Promise<typeof first>((resolve) => { resolveRefresh = resolve; });
		api.identityDetail.mockImplementationOnce(() => pendingRefresh);
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(api.identityDetail).toHaveBeenCalledTimes(2));
		await rendered.rerender({ initialSection: 'transitions', selectedId: secondId });
		expect(await screen.findByText('synthetic-person-b')).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Source → Source' })).toBeInTheDocument();
		const detailCallsAfterSwitch = api.identityDetail.mock.calls.length;
		resolveRefresh({ ...first, personId: 'synthetic-person-a-refreshed' });
		await pendingRefresh;
		await tick();
		expect(screen.getByText('synthetic-person-b')).toBeInTheDocument();
		expect(screen.queryByText('synthetic-person-a')).not.toBeInTheDocument();
		expect(screen.queryByText('synthetic-person-a-refreshed')).not.toBeInTheDocument();
		expect(api.identityDetail.mock.calls.length).toBe(detailCallsAfterSwitch);
	});

	it('rejects a transition detail response that belongs to another selected transition', async () => {
		const base = await api.identityDetail('fixture');
		const firstId = '00000000-0000-4000-8000-000000009811';
		const secondId = '00000000-0000-4000-8000-000000009812';
		const first = { ...base, transitionId: firstId, personId: 'synthetic-person-a' };
		api.identityTransitions.mockResolvedValue([{
			id: firstId, userId: 'synthetic-person-a', kind: 'directory_to_local',
			state: 'authorized', sourceKey: 'legacy:ad', protected: false,
			pendingEffects: 0, updatedAt: base.requestedAt,
		}, {
			id: secondId, userId: 'synthetic-person-b', kind: 'directory_to_local',
			state: 'authorized', sourceKey: 'legacy:ad', protected: false,
			pendingEffects: 0, updatedAt: base.requestedAt,
		}]);
		api.identityDetail.mockResolvedValue(first);
		const rendered = await renderIdentityConsole({ initialSection: 'transitions', selectedId: firstId });
		expect(await screen.findByText('synthetic-person-a')).toBeInTheDocument();
		await rendered.rerender({ initialSection: 'transitions', selectedId: secondId });
		expect(await screen.findByRole('alert')).toHaveTextContent(/does not match the selected transition/i);
		expect(screen.queryByText('synthetic-person-a')).not.toBeInTheDocument();
	});

	it('prioritizes person, current stage, next responsible party, and available actions in transition detail', async () => {
		const detail = await api.identityDetail('fixture');
		api.identityTransitions.mockResolvedValue([{
			id: detail.transitionId,
			userId: '42',
			kind: 'directory_to_local',
			state: 'authorized',
			sourceKey: 'legacy:ad',
			protected: false,
			pendingEffects: 0,
			updatedAt: detail.requestedAt,
		}]);
		await renderIdentityConsole({ initialSection: 'transitions', selectedId: detail.transitionId });
		expect(await screen.findByText('Next responsible')).toBeInTheDocument();
		expect(screen.getByText('Current stage')).toBeInTheDocument();
		expect(screen.getByText(/Current administrator — fresh step-up required to execute under approval request 17/)).toBeInTheDocument();
		expect(screen.getByText(/latest step 1 commit_authority \(completed\)/)).toBeInTheDocument();
		expect(screen.getByText(/Step up and execute · Cancel pre-commit transition/)).toBeInTheDocument();
		expect(screen.getByText('Preview digest')).toBeInTheDocument();
		expect(screen.getByText(detail.previewDigest)).toBeInTheDocument();
	});

	it('distinguishes loaded-row filters from an unapplied server filter and clears the audit scope', async () => {
		const firstEvent = {
			id: '9',
			occurredAt: '2026-07-25T00:00:00Z',
			userId: '42',
			sourceKey: 'legacy:ad',
			transitionId: 'transition-1',
			action: 'authority_changed',
			reason: 'approved migration',
			correlationId: 'correlation-1',
		};
		const secondEvent = {
			id: '10',
			occurredAt: '2026-07-20T00:00:00Z',
			action: 'linked',
			reason: 'immutable proof',
			correlationId: 'correlation-2',
		};
		api.identityEvents.mockResolvedValue([firstEvent, secondEvent]);
		await renderIdentityConsole({ initialSection: 'audit' });
		expect(await screen.findByText('2 of 2 loaded events match the current filters.')).toBeInTheDocument();
		expect(screen.getByText(/Server filter: "none" is applied to these rows/)).toBeInTheDocument();
		expect(screen.getByText(/The loaded page may be incomplete; the CSV export covers these loaded rows only/)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Clear audit filters' })).toBeDisabled();

		await fireEvent.input(screen.getByLabelText('Server filter'), { target: { value: 'authority' } });
		expect(await screen.findByText(/Server filter "authority" is not applied yet; choose Refresh inventory to re-query/)).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Action'), { target: { value: 'authority' } });
		expect(await screen.findByText('1 of 2 loaded events match the current filters.')).toBeInTheDocument();
		expect(screen.getByText(/Server filter "authority" is not applied yet/)).toBeInTheDocument();
		expect(screen.getByText(/Local filters: 1 active/)).toBeInTheDocument();
		expect(api.identityEvents).toHaveBeenCalledTimes(1);

		api.identityEvents.mockImplementation((query?: string) =>
			Promise.resolve(query ? [firstEvent] : [firstEvent, secondEvent])
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Refresh inventory' }));
		await waitFor(() => expect(api.identityEvents).toHaveBeenLastCalledWith('authority'));
		await waitFor(() => expect(screen.queryByText(/is not applied yet/)).not.toBeInTheDocument());
		expect(await screen.findByText(/Server filter: "authority" is applied to these rows/)).toBeInTheDocument();
		expect(screen.getByText('1 of 1 loaded events match the current filters.')).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Clear audit filters' })).toBeEnabled();

		await fireEvent.click(screen.getByRole('button', { name: 'Clear audit filters' }));
		await waitFor(() => expect(api.identityEvents).toHaveBeenLastCalledWith(''));
		expect(screen.getByLabelText('Server filter')).toHaveValue('');
		expect(screen.getByLabelText('Action')).toHaveValue('');
		expect(await screen.findByText('2 of 2 loaded events match the current filters.')).toBeInTheDocument();
		expect(screen.getByText(/Server filter: "none" is applied to these rows/)).toBeInTheDocument();
		expect(screen.getByText(/Local filters: 0 active/)).toBeInTheDocument();
	});

	it('expands source capabilities while keeping source and health context visible', async () => {
		api.identitySources.mockResolvedValue([{
			sourceKey: 'synthetic-910:directory',
			displayName: 'Synthetic Directory',
			kind: 'ldap',
			state: 'active',
			generation: '2',
			capabilities: { immutableSubject: true, provisionLifecycle: 'required' },
			attentionCount: 3,
			lastSuccessAt: '2026-07-25T00:00:00Z',
		}]);
		await renderIdentityConsole({ initialSection: 'sources' });
		expect(await screen.findByText('Synthetic Directory')).toBeInTheDocument();
		expect(screen.getByText(/3 attention/)).toBeInTheDocument();
		await fireEvent.click(screen.getByText('2 capabilities'));
		expect(await screen.findByText('immutableSubject')).toBeInTheDocument();
		expect(screen.getByText('provisionLifecycle')).toBeInTheDocument();
		expect(screen.getByText('required')).toBeInTheDocument();
		expect(screen.getByText(/3 attention/)).toBeInTheDocument();
	});

	it('shows a loading status while retrying a failed person detail read', async () => {
		const basePerson = await api.identityPersonDetail('fixture');
		api.identityPersonDetail.mockReset();
		let resolveRetry!: (value: typeof basePerson) => void;
		api.identityPersonDetail
			.mockRejectedValueOnce(Object.assign(new Error('Synthetic person detail temporarily unavailable'), { status: 503 }))
			.mockReturnValueOnce(new Promise<typeof basePerson>((resolve) => { resolveRetry = resolve; }));
		await renderIdentityConsole({ initialSection: 'people', selectedId: '42' });
		expect(await screen.findByRole('alert')).toHaveTextContent('temporarily unavailable');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry person detail' }));
		const loading = await screen.findByText(/Loading person detail/i);
		expect(loading.closest('[role="status"]')).not.toBeNull();
		expect(screen.queryByLabelText('Search people')).not.toBeInTheDocument();
		resolveRetry(basePerson);
		await waitFor(() => expect(screen.queryByText(/Loading person detail/i)).not.toBeInTheDocument());
		expect(await screen.findByText('Lifecycle and recovery')).toBeInTheDocument();
	});

	it('shows transition person lookup loading and empty-result states without a false empty message', async () => {
		let resolveSlow!: (value: unknown[]) => void;
		const alice = {
			userId: '42',
			email: 'alice@example.test',
			displayName: 'Alice',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'legacy:ad',
			activeLinks: 2,
			detachedLinks: 0,
		};
		api.identityPeople.mockImplementation((query?: string) => {
			if (query === 'slow') return new Promise<unknown[]>((resolve) => { resolveSlow = resolve; });
			if (query === 'missing') return Promise.resolve([]);
			return Promise.resolve([alice]);
		});
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		expect(screen.queryByText(/No people match:/)).not.toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Find transition person'), { target: { value: 'slow' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Find people' }));
		await waitFor(() => expect(api.identityPeople).toHaveBeenCalledWith('slow'));
		expect(screen.getByRole('button', { name: /Finding people/ })).toBeDisabled();
		expect(await screen.findByText(/Loading transition people/i)).toBeInTheDocument();
		expect(screen.queryByText(/No people match:/)).not.toBeInTheDocument();
		resolveSlow([]);
		await waitFor(() => expect(screen.queryByText(/Loading transition people/i)).not.toBeInTheDocument());
		expect(await screen.findByText(/No people match:/)).toBeInTheDocument();
		expect(screen.getByText('slow')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Find transition person'), { target: { value: 'missing' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Find people' }));
		await waitFor(() => expect(api.identityPeople).toHaveBeenCalledWith('missing'));
		expect(await screen.findByText(/No people match:/)).toBeInTheDocument();
		expect(screen.getByText('missing')).toBeInTheDocument();
	});

	it('keeps an empty filtered conflict search clearable without mutating any conflict', async () => {
		const summary = {
			id: '00000000-0000-0000-0000-000000000001',
			sourceKey: 'legacy:ad',
			evidenceClass: 'conflict',
			state: 'pending',
			generation: '1',
			explanation: 'Anchor collision requires proof',
		};
		api.identityConflicts.mockImplementation((query?: string) =>
			Promise.resolve(query ? [] : [summary])
		);
		await renderIdentityConsole({ initialSection: 'conflicts' });
		expect(await screen.findByText('Anchor collision requires proof')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Search conflicts'), { target: { value: 'identity-910-none' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		await waitFor(() => expect(api.identityConflicts).toHaveBeenCalledWith('identity-910-none'));
		expect(await screen.findByText(/No conflicts match:/)).toBeInTheDocument();
		expect(screen.queryByText('No unresolved identity conflicts')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Clear filter' }));
		await waitFor(() => expect(api.identityConflicts).toHaveBeenLastCalledWith(''));
		expect(await screen.findByText('Anchor collision requires proof')).toBeInTheDocument();
		expect(api.identityConflictDecide).not.toHaveBeenCalled();
	});

	it('shows an explicit empty state when a person has no transition or link history', async () => {
		const basePerson = await api.identityPersonDetail('fixture');
		api.identityPersonDetail.mockResolvedValue({
			...basePerson,
			transitionHistory: [],
			linkHistory: [],
		});
		await renderIdentityConsole({ initialSection: 'people', selectedId: '42' });
		expect(await screen.findByText('No transition or link history')).toBeInTheDocument();
	});

	it('keeps table rows out of the tab order while retaining interactive controls', async () => {
		await renderIdentityConsole({ initialSection: 'sources' });
		const sourceRow = (await screen.findByText('Corporate AD')).closest('tr');
		expect(sourceRow).not.toBeNull();
		expect(sourceRow).not.toHaveAttribute('tabindex');
		expect(within(sourceRow!).getByRole('link', { name: /Corporate AD/ })).toBeInTheDocument();
	});

	it('moves the roving tab stop with arrow-key focus in the identity tabs', async () => {
		await renderIdentityConsole({ initialSection: 'sources' });
		const tabs = await screen.findAllByRole('tab');
		expect(tabs[1]).toHaveAttribute('tabindex', '0');
		await fireEvent.keyDown(tabs[1], { key: 'ArrowRight' });
		expect(tabs[2]).toHaveFocus();
		expect(tabs[2]).toHaveAttribute('tabindex', '0');
		expect(tabs[1]).toHaveAttribute('tabindex', '-1');
	});

	it('clears an entered conflict reason when the selected conflict changes', async () => {
		const base = await api.identityConflictDetail('fixture');
		const secondId = '00000000-0000-4000-8000-000000009910';
		api.identityConflictDetail.mockImplementation((id: string) =>
			Promise.resolve(id === base.id ? base : { ...base, id: secondId })
		);
		const rendered = await renderIdentityConsole({ initialSection: 'conflicts', selectedId: base.id });
		await screen.findByText('Record one decision');
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Reason for the first conflict' } });
		await rendered.rerender({ initialSection: 'conflicts', selectedId: secondId });
		await waitFor(() => expect(api.identityConflictDetail).toHaveBeenLastCalledWith(secondId));
		await waitFor(() => expect(screen.getByLabelText('Audited reason')).toHaveValue(''));
		expect(api.identityConflictDecide).not.toHaveBeenCalled();
	});

	it('shows a status refresh failure instead of presenting stale flags as current', async () => {
		await renderIdentityConsole({ initialSection: 'sources' });
		expect(await screen.findByText('Corporate AD')).toBeInTheDocument();
		api.identityUpgradeStatus.mockRejectedValueOnce(new Error('status unavailable'));
		await fireEvent.click(screen.getByRole('button', { name: 'Search' }));
		expect(await screen.findByText(/status unavailable/)).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry status' }));
		await waitFor(() => expect(screen.queryByText(/status unavailable/)).not.toBeInTheDocument());
	});

	it('drops a stale exact preview after the request is accepted and clears durable state on input edits', async () => {
		const baseDetail = await api.identityDetail('fixture');
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Approved directory retirement' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview/ });
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		await screen.findByRole('dialog');
		api.identityDetail.mockResolvedValueOnce({
			...baseDetail,
			state: 'previewed',
			transitionGeneration: '2',
		});
		await fireEvent.click(screen.getByRole('button', { name: 'I completed MFA' }));
		await waitFor(() => expect(api.identityRequest).toHaveBeenCalled());
		expect(await screen.findByText('Durable transition state')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Authorize exact preview' })).not.toBeInTheDocument();
		expect(screen.queryByRole('region', { name: /Exact preview/ })).not.toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'A different reviewed input' } });
		expect(screen.queryByText('Durable transition state')).not.toBeInTheDocument();
		expect(api.identityChallenge).toHaveBeenCalledTimes(1);
	});

	it('discards an in-flight step-up challenge after the reviewed input changes', async () => {
		const basePreview = await api.identityPreview('fixture');
		let resolveChallenge!: (value: {
			challengeId: string;
			transitionId: string;
			transitionGeneration: string;
			previewDigest: string;
			expiresAt: string;
			handoffMethod: string;
			displayCode: string;
			completed: boolean;
			invalidated: boolean;
		}) => void;
		const pendingChallenge = new Promise<Parameters<typeof resolveChallenge>[0]>((resolve) => {
			resolveChallenge = resolve;
		});
		api.identityChallenge.mockReturnValueOnce(pendingChallenge);
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Reviewed directory retirement' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview/ });
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		await waitFor(() => expect(api.identityChallenge).toHaveBeenCalledTimes(1));
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Changed while the challenge was pending' } });
		resolveChallenge({
			challengeId: 'late-challenge',
			transitionId: basePreview.transitionId,
			transitionGeneration: basePreview.transitionGeneration,
			previewDigest: basePreview.previewDigest,
			expiresAt: basePreview.previewExpiresAt,
			handoffMethod: 'browser',
			displayCode: 'LATE1234',
			completed: false,
			invalidated: false,
		});
		await pendingChallenge;
		await tick();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByText('LATE1234')).not.toBeInTheDocument();
		expect(api.identityChallengeComplete).not.toHaveBeenCalled();
	});

	it('keeps accepted source mutations non-repeatable when the post-mutation detail refresh fails', async () => {
		const source = await api.identitySourceDetail('fixture');
		const paused = { ...source, state: 'paused', generation: '4', secretConfigured: {} };
		const retired = { ...paused, state: 'retired', generation: '5' };
		api.identitySourceDetail.mockResolvedValue(paused);
		api.identitySourceRetire.mockResolvedValueOnce({ generation: '5', state: 'retired' });
		await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		await screen.findByText('Safe source operations');
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Retire the paused source' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Retire permanently' }));
		const dialog = await screen.findByRole('dialog');
		api.identitySourceDetail.mockRejectedValueOnce(new Error('source detail refresh unavailable'));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retire source' }));
		expect(await screen.findByText(/Retirement was accepted, but the source detail could not be refreshed/)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Retire permanently' })).toBeDisabled();
		api.identitySourceDetail.mockResolvedValueOnce(retired);
		await fireEvent.click(screen.getByRole('button', { name: 'Recheck source' }));
		await waitFor(() => expect(screen.queryByText(/Retirement was accepted/)).not.toBeInTheDocument());
		expect(await screen.findByText('retired')).toBeInTheDocument();
		expect(api.identitySourceRetire).toHaveBeenCalledTimes(1);
	});

	it('disables overview authorization when write permission is revoked after preview', async () => {
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Reviewed before revocation' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview/ });
		grantReadOnlyPermissions();
		await waitFor(() => expect(screen.getByRole('button', { name: 'Authorize exact preview' })).toBeDisabled());
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		expect(api.identityChallenge).not.toHaveBeenCalled();
	});

	it('disables editable source detail inputs for read-only operators', async () => {
		const rendered = await renderAsUser(IdentityModelConsole, {
			initialSection: 'sources',
			selectedId: 'legacy:ad',
		}, { isAdmin: true });
		grantReadOnlyPermissions();
		await screen.findByText('Safe source operations');
		expect(screen.getByLabelText('Audited reason')).toBeDisabled();
		expect(screen.getByLabelText('bindPassword value')).toBeDisabled();
		expect(rendered.container).toHaveTextContent(/Read-only access/);
	});

	it('returns focus to the source detail heading after a retire dialog closes', async () => {
		const source = await api.identitySourceDetail('fixture');
		const paused = { ...source, state: 'paused', generation: '4', secretConfigured: {} };
		const retired = { ...paused, state: 'retired', generation: '5' };
		api.identitySourceDetail.mockResolvedValue(paused);
		api.identitySourceRetire.mockResolvedValueOnce({ generation: '5', state: 'retired' });
		await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		await screen.findByText('Safe source operations');
		await fireEvent.input(screen.getByLabelText('Audited reason'), { target: { value: 'Retire the paused source' } });
		const retire = screen.getByRole('button', { name: 'Retire permanently' });
		retire.focus();
		await fireEvent.click(retire);
		const dialog = await screen.findByRole('dialog');
		api.identitySourceDetail.mockResolvedValueOnce(retired);
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retire source' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		await waitFor(() => expect(document.activeElement?.id).toBe('source-detail-heading'));
	});

	it('announces page loading, shows an auth-methods empty state, and retries a failed primary load', async () => {
		let resolveList!: (value: unknown[]) => void;
		api.authList.mockReturnValueOnce(new Promise<unknown[]>((resolve) => { resolveList = resolve; }));
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grantPermissions();
		expect(screen.getByText('Loading…').closest('[role="status"]')).not.toBeNull();
		resolveList([]);
		await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
		expect(await screen.findByText('No authentication methods configured')).toBeInTheDocument();
		rendered.unmount();

		api.authList.mockRejectedValueOnce(new Error('identity unavailable'));
		await renderPage();
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('identity unavailable');
		api.authList.mockResolvedValueOnce([{ slug: 'password', name: 'Password', priority: 10, enabled: true }]);
		await fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
		expect(await screen.findByText('Password')).toBeInTheDocument();
	});

	it('clears a stale page error when switching tabs or starting a later action', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		api.adSet.mockRejectedValueOnce(new Error('ad rejected'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save config' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('ad rejected');
		await fireEvent.click(screen.getByRole('tab', { name: 'Groups' }));
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		api.adSet.mockRejectedValueOnce(new Error('ad rejected again'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save config' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('ad rejected again');
		api.adSet.mockResolvedValueOnce({});
		await fireEvent.click(screen.getByRole('button', { name: 'Save config' }));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
	});

	it('rolls back the auth switch and blocks duplicate writes when the update fails', async () => {
		let rejectUpdate!: (error: Error) => void;
		api.authUpdate.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectUpdate = reject; }));
		await renderPage();
		const toggle = screen.getByRole('switch', { name: 'Password enabled' });
		expect(toggle).toBeChecked();
		await fireEvent.click(toggle);
		await waitFor(() => expect(api.authUpdate).toHaveBeenCalledTimes(1));
		expect(toggle).toBeDisabled();
		await fireEvent.click(toggle);
		expect(api.authUpdate).toHaveBeenCalledTimes(1);
		rejectUpdate(new Error('auth update rejected'));
		expect(await screen.findByRole('alert')).toHaveTextContent('auth update rejected');
		await waitFor(() => expect(toggle).toBeChecked());
		expect(toggle).toBeEnabled();
	});

	it('keeps LDAP enable off and blocks duplicate confirmation when the save fails', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		let rejectEnable!: (error: Error) => void;
		api.ldapSet.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectEnable = reject; }));
		const enableSwitch = screen.getByRole('switch', { name: 'Enable sync' });
		expect(enableSwitch).not.toBeChecked();
		await fireEvent.click(enableSwitch);
		const dialog = await screen.findByRole('dialog');
		const confirm = within(dialog).getByRole('button', { name: 'Enable sync' });
		await fireEvent.click(confirm);
		await waitFor(() => expect(api.ldapSet).toHaveBeenCalledTimes(1));
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		expect(api.ldapSet).toHaveBeenCalledTimes(1);
		rejectEnable(new Error('ldap enable rejected'));
		expect(await within(dialog).findByRole('alert')).toHaveTextContent('ldap enable rejected');
		expect(enableSwitch).not.toBeChecked();
		expect(screen.getByRole('dialog')).toBeInTheDocument();
	});

	it('keeps the LDAP enable switch checked and blocks duplicate writes when disabling fails', async () => {
		api.ldapConfig.mockResolvedValue({
			ldap_sync_host: 'ldap.corp.local',
			ldap_sync_port: '636',
			ldap_sync_tls: 'true',
			ldap_sync_bind_dn: 'cn=svc',
			ldap_sync_base_dn: 'dc=corp,dc=local',
			ldap_sync_user_filter: '(objectClass=person)',
			ldap_sync_interval_min: '15',
			ldap_sync_auto_create_depts: 'true',
			ldap_sync_enabled: 'true',
		});
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		const enableSwitch = screen.getByRole('switch', { name: 'Enable sync' });
		await waitFor(() => expect(enableSwitch).toBeChecked());
		let rejectDisable!: (error: Error) => void;
		api.ldapSet.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectDisable = reject; }));
		await fireEvent.click(enableSwitch);
		await waitFor(() => expect(api.ldapSet).toHaveBeenCalledTimes(1));
		await fireEvent.click(enableSwitch);
		expect(api.ldapSet).toHaveBeenCalledTimes(1);
		rejectDisable(new Error('ldap disable rejected'));
		expect(await screen.findByRole('alert')).toHaveTextContent('ldap disable rejected');
		await waitFor(() => expect(enableSwitch).toBeChecked());
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
	});

	it('submits at most one LDAP disable write for two change events in the same tick', async () => {
		api.ldapConfig.mockResolvedValue({
			ldap_sync_host: 'ldap.corp.local',
			ldap_sync_port: '636',
			ldap_sync_tls: 'true',
			ldap_sync_bind_dn: 'cn=svc',
			ldap_sync_base_dn: 'dc=corp,dc=local',
			ldap_sync_user_filter: '(objectClass=person)',
			ldap_sync_interval_min: '15',
			ldap_sync_auto_create_depts: 'true',
			ldap_sync_enabled: 'true',
		});
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		const enableSwitch = screen.getByRole('switch', { name: 'Enable sync' }) as HTMLInputElement;
		await waitFor(() => expect(enableSwitch).toBeChecked());
		let resolveSet!: (value: unknown) => void;
		api.ldapSet.mockReturnValueOnce(new Promise((resolve) => { resolveSet = resolve; }));
		const fireDisableChange = () => {
			enableSwitch.checked = false;
			enableSwitch.dispatchEvent(new Event('change', { bubbles: true }));
		};
		fireDisableChange();
		fireDisableChange();
		await tick();
		await waitFor(() => expect(api.ldapSet).toHaveBeenCalledTimes(1));
		resolveSet({});
		await waitFor(() => expect(enableSwitch).not.toBeChecked());
		expect(api.ldapSet).toHaveBeenCalledTimes(1);
	});

	it('keeps LDAP dialog failures out of the page alert and preserves unsaved edits on mutation errors', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		const domain = screen.getByLabelText('Domain');
		await fireEvent.input(domain, { target: { value: 'unsaved.corp.local' } });
		api.adSet.mockRejectedValueOnce(new Error('ad save rejected'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save config' }));
		const pageAlert = await screen.findByRole('alert');
		expect(pageAlert).toHaveTextContent('ad save rejected');
		expect(within(pageAlert).queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument();
		expect(domain).toHaveValue('unsaved.corp.local');
		expect(api.authList).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		api.ldapSet.mockRejectedValueOnce(new Error('ldap enable rejected'));
		await fireEvent.click(screen.getByRole('switch', { name: 'Enable sync' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Enable sync' }));
		const dialogAlert = await within(dialog).findByRole('alert');
		expect(dialogAlert).toHaveTextContent('ldap enable rejected');
		expect(screen.getAllByRole('alert')).toEqual([dialogAlert]);
		expect(screen.queryByText('ldap enable rejected')).toBe(dialogAlert);
	});

	it('disables LDAP log and conflict retry buttons while a retry is in flight', async () => {
		api.ldapLog.mockRejectedValueOnce(new Error('ldap sync log unavailable'));
		api.conflicts.mockRejectedValueOnce(new Error('conflicts unavailable'));
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		const retryLog = await screen.findByRole('button', { name: 'Retry sync log' });
		let rejectLog!: (error: Error) => void;
		api.ldapLog.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectLog = reject; }));
		await fireEvent.click(retryLog);
		await waitFor(() => expect(api.ldapLog).toHaveBeenCalledTimes(2));
		expect(retryLog).toBeDisabled();
		rejectLog(new Error('ldap log still unavailable'));
		await waitFor(() => expect(screen.getByText(/ldap log still unavailable/)).toBeInTheDocument());
		await waitFor(() => expect(retryLog).toBeEnabled());

		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		await fireEvent.click(screen.getByRole('button', { name: /pending conflicts/ }));
		const retryConflicts = await screen.findByRole('button', { name: 'Retry conflicts' });
		let rejectConflicts!: (error: Error) => void;
		api.conflicts.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectConflicts = reject; }));
		await fireEvent.click(retryConflicts);
		await waitFor(() => expect(api.conflicts).toHaveBeenCalledTimes(2));
		expect(retryConflicts).toBeDisabled();
		rejectConflicts(new Error('conflicts still unavailable'));
		await waitFor(() => expect(screen.getByText(/conflicts still unavailable/)).toBeInTheDocument());
		await waitFor(() => expect(retryConflicts).toBeEnabled());
	});

	it('invalidates a stale LDAP preview when configuration changes or a later preview fails', async () => {
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		expect(await screen.findByText('new@example.test')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Host'), { target: { value: 'ldap2.corp.local' } });
		expect(screen.queryByText('new@example.test')).not.toBeInTheDocument();
		api.ldapPreview.mockRejectedValueOnce(new Error('ldap preview failed'));
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('ldap preview failed');
		expect(screen.queryByText('new@example.test')).not.toBeInTheDocument();
	});

	it('shows explicit error states instead of false empty LDAP log and AD conflict lists', async () => {
		api.ldapLog.mockRejectedValueOnce(new Error('ldap sync log unavailable'));
		api.conflicts.mockRejectedValueOnce(new Error('conflicts unavailable'));
		await renderPage();
		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		expect(await screen.findByText(/ldap sync log unavailable/)).toBeInTheDocument();
		expect(screen.queryByText('No sync runs yet')).not.toBeInTheDocument();
		const retryLog = screen.getByRole('button', { name: 'Retry sync log' });
		api.ldapLog.mockResolvedValueOnce([{
			syncedAt: '2026-07-20T01:02:03Z', checked: 10, created: 2,
			updated: 3, disabled: 1, skipped: 4, errors: 0,
		}]);
		await fireEvent.click(retryLog);
		await waitFor(() => expect(api.ldapLog).toHaveBeenCalledTimes(2));
		expect(await screen.findByRole('table')).toBeInTheDocument();
		expect(screen.queryByText('No sync runs yet')).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		await fireEvent.click(screen.getByRole('button', { name: /pending conflicts/ }));
		expect(await screen.findByText(/conflicts unavailable/)).toBeInTheDocument();
		const retryConflicts = screen.getByRole('button', { name: 'Retry conflicts' });
		api.conflicts.mockResolvedValueOnce([{
			id: 8, email: 'alice@example.test', field: 'display_name', localValue: 'Alice', remoteValue: 'Alicia',
		}]);
		await fireEvent.click(retryConflicts);
		await waitFor(() => expect(api.conflicts).toHaveBeenCalledTimes(2));
		expect(await screen.findByText('alice@example.test')).toBeInTheDocument();
	});

	it('shows a read-only boundary and disables identity page write controls', async () => {
		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grantReadOnlyPermissions();
		await waitFor(() => expect(screen.queryByText('Loading…')).not.toBeInTheDocument());
		expect(rendered.container).toHaveTextContent(/Read-only access/);
		expect(screen.getByRole('switch', { name: 'Password enabled' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('tab', { name: 'Active directory' }));
		expect(screen.getByLabelText('Domain')).toBeDisabled();
		expect(screen.getByLabelText('Bind DN')).toBeDisabled();
		await fireEvent.click(screen.getByRole('tab', { name: 'Custom LDAP' }));
		expect(screen.getByLabelText('Host')).toBeDisabled();
		expect(screen.getByRole('switch', { name: 'Enable sync' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('tab', { name: 'Groups' }));
		await fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'corp' } });
		expect(screen.getByDisplayValue('Engineering')).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Remove' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Add mapping' })).toBeDisabled();
	});

	it('blocks duplicate sanitized report downloads while one is pending', async () => {
		const detail = await api.identityDetail('fixture');
		api.identityDetail.mockResolvedValue({ ...detail, state: 'completed' });
		let rejectReport!: (error: Error) => void;
		api.identityReport.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectReport = reject; }));
		await renderIdentityConsole({ initialSection: 'transitions', selectedId: detail.transitionId });
		const button = await screen.findByRole('button', { name: 'Download sanitized report' });
		await fireEvent.click(button);
		await waitFor(() => expect(api.identityReport).toHaveBeenCalledTimes(1));
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(api.identityReport).toHaveBeenCalledTimes(1);
		rejectReport(new Error('report unavailable'));
		expect(await screen.findByRole('alert')).toHaveTextContent('report unavailable');
		await waitFor(() => expect(button).toBeEnabled());
	});

	it('fences reportBusy across transition selection changes', async () => {
		const baseDetail = await api.identityDetail('fixture');
		api.identityDetail.mockReset();
		const firstId = '00000000-0000-4000-8000-000000009801';
		const secondId = '00000000-0000-4000-8000-000000009802';
		const first = { ...baseDetail, transitionId: firstId, personId: 'synthetic-person-a', state: 'completed' };
		const second = { ...baseDetail, transitionId: secondId, personId: 'synthetic-person-b', state: 'completed' };
		api.identityTransitions.mockResolvedValue([
			{ id: firstId, userId: '42', kind: 'directory_to_local', state: 'completed', sourceKey: 'legacy:ad', protected: false, pendingEffects: 0, updatedAt: baseDetail.requestedAt },
			{ id: secondId, userId: '42', kind: 'directory_to_local', state: 'completed', sourceKey: 'legacy:ad', protected: false, pendingEffects: 0, updatedAt: baseDetail.requestedAt },
		]);
		api.identityDetail.mockImplementation((id: string) => Promise.resolve(id === firstId ? first : second));
		let rejectFirst!: (error: Error) => void;
		api.identityReport.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectFirst = reject; }));
		const rendered = await renderIdentityConsole({ initialSection: 'transitions', selectedId: firstId });
		const firstDownload = await screen.findByRole('button', { name: 'Download sanitized report' });
		await fireEvent.click(firstDownload);
		await waitFor(() => expect(api.identityReport).toHaveBeenCalledTimes(1));
		expect(firstDownload).toBeDisabled();

		await rendered.rerender({ initialSection: 'transitions', selectedId: secondId });
		expect(await screen.findByText('synthetic-person-b')).toBeInTheDocument();
		const secondDownload = screen.getByRole('button', { name: 'Download sanitized report' });
		expect(secondDownload).toBeEnabled();
		let rejectSecond!: (error: Error) => void;
		api.identityReport.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectSecond = reject; }));
		await fireEvent.click(secondDownload);
		await waitFor(() => expect(api.identityReport).toHaveBeenCalledTimes(2));
		expect(secondDownload).toBeDisabled();
		rejectFirst(new Error('stale report failed'));
		await tick();
		expect(secondDownload).toBeDisabled();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		rejectSecond(new Error('second report failed'));
		expect(await screen.findByRole('alert')).toHaveTextContent('second report failed');
		await waitFor(() => expect(secondDownload).toBeEnabled());
	});

	it('keeps write busy and result when source plan invalidation fires during an in-flight apply', async () => {
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const planButton = await screen.findByRole('button', { name: 'Plan source' });
		await waitFor(() => expect(planButton).toBeEnabled());
		await fireEvent.click(planButton);
		const saveButton = await screen.findByRole('button', { name: 'Save draft' });
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Apply the reviewed source plan' },
		});
		let resolveApply!: (value: { sourceKey: string; generation: string }) => void;
		api.identitySourceApply.mockReturnValueOnce(new Promise((resolve) => { resolveApply = resolve; }));
		await fireEvent.click(saveButton);
		await waitFor(() => expect(api.identitySourceApply).toHaveBeenCalledTimes(1));
		const editor = screen.getByLabelText('Source document') as HTMLTextAreaElement;
		expect(saveButton).toBeDisabled();
		expect(editor).toBeDisabled();
		expect(planButton).toBeDisabled();
		await fireEvent.input(editor, { target: { value: `${editor.value}\n` } });
		expect(planButton).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Save draft' })).toBeDisabled();
		const sourceLoads = api.identitySources.mock.calls.length;
		resolveApply({ sourceKey: 'corp-ldap', generation: '1' });
		await waitFor(() => expect(api.identitySources.mock.calls.length).toBeGreaterThan(sourceLoads));
		await waitFor(() => expect(screen.getByRole('button', { name: 'Plan source' })).toBeEnabled());
	});

	it('keeps write busy and error when transition preview invalidation fires during an in-flight retry', async () => {
		const detail = await api.identityDetail('fixture');
		api.identityDetail.mockResolvedValue({
			...detail,
			state: 'failed_recoverable',
			rollback: { boundary: 'effects_pending' },
		});
		let rejectRetry!: (error: Error) => void;
		api.identityRetry.mockReturnValueOnce(new Promise<never>((_, reject) => { rejectRetry = reject; }));
		await renderIdentityConsole({ initialSection: 'transitions', selectedId: detail.transitionId });
		const reason = await screen.findByLabelText('Audited reason');
		await fireEvent.input(reason, { target: { value: 'Retry the failed effect after repair' } });
		const retryButton = await screen.findByRole('button', { name: 'Retry this effect' });
		await fireEvent.click(retryButton);
		await waitFor(() => expect(api.identityRetry).toHaveBeenCalledTimes(1));
		expect(retryButton).toBeDisabled();
		expect(reason).toBeDisabled();
		await fireEvent.input(reason, { target: { value: 'Changed while retry is pending' } });
		expect(retryButton).toBeDisabled();
		rejectRetry(new Error('retry refused'));
		expect(await screen.findByRole('alert')).toHaveTextContent('retry refused');
		await waitFor(() => expect(retryButton).toBeEnabled());
	});

	it('localizes source action and conflict decision labels in mutation feedback', async () => {
		clearToasts();
		const source = await api.identitySourceDetail('fixture');
		api.identitySourceDetail.mockResolvedValue({ ...source, state: 'validated', secretConfigured: {} });
		setLocale('de');
		await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		await screen.findByRole('button', { name: 'Aktivieren' });
		await fireEvent.input(screen.getByLabelText('Geprüfter Grund'), { target: { value: 'Freigabe zur Aktivierung' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Aktivieren' }));
		await waitFor(() => expect(api.identitySourceActivate).toHaveBeenCalled());
		await waitFor(() => expect(toasts.some((toast) =>
			toast.message.includes('Quellenaktion Aktivieren akzeptiert in Generation 4')
		)).toBe(true));
		setLocale('en');
		clearToasts();
	});

	it('fences an in-flight step-up challenge when a replacement preview starts', async () => {
		const fixture = await api.identityPreview('fixture');
		api.identityPreview.mockClear();
		const replacement = {
			...fixture,
			preview: { ...fixture.preview, personId: '42' },
			transitionId: '00000000-0000-4000-8000-000000009701',
			previewDigest: 'd'.repeat(64),
		};
		type Challenge = {
			challengeId: string;
			transitionId: string;
			transitionGeneration: string;
			previewDigest: string;
			expiresAt: string;
			handoffMethod: string;
			displayCode: string;
			completed: boolean;
			invalidated: boolean;
		};
		let resolveChallenge!: (value: Challenge) => void;
		const pendingChallenge = new Promise<Challenge>((resolve) => {
			resolveChallenge = resolve;
		});
		api.identityChallenge.mockReturnValueOnce(pendingChallenge);
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('User ID'), { target: { value: '42' } });
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'First reviewed retirement' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await screen.findByRole('region', { name: /Exact preview for Alice/i });
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		await waitFor(() => expect(api.identityChallenge).toHaveBeenCalledTimes(1));

		api.identityPreview.mockResolvedValueOnce(replacement);
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		await waitFor(() => expect(api.identityPreview).toHaveBeenCalledTimes(2));
		const replacementPanel = await screen.findByRole('region', { name: /Exact preview for Alice/i });
		expect(replacementPanel).toHaveTextContent(replacement.previewDigest);

		resolveChallenge({
			challengeId: 'late-challenge',
			transitionId: fixture.transitionId,
			transitionGeneration: fixture.transitionGeneration,
			previewDigest: fixture.previewDigest,
			expiresAt: fixture.previewExpiresAt,
			handoffMethod: 'browser',
			displayCode: 'LATE1234',
			completed: false,
			invalidated: false,
		});
		await pendingChallenge;
		await tick();
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(screen.queryByText('LATE1234')).not.toBeInTheDocument();
		expect(api.identityChallengeComplete).not.toHaveBeenCalled();

		api.identityChallenge.mockResolvedValueOnce({
			challengeId: 'fresh-challenge',
			transitionId: replacement.transitionId,
			transitionGeneration: replacement.transitionGeneration,
			previewDigest: replacement.previewDigest,
			expiresAt: replacement.previewExpiresAt,
			handoffMethod: 'browser',
			displayCode: 'NEW12345',
			completed: false,
			invalidated: false,
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		await waitFor(() => expect(api.identityChallenge).toHaveBeenCalledTimes(2));
		expect(api.identityChallenge.mock.calls[1]![0]).toMatchObject({
			transitionId: replacement.transitionId,
			previewDigest: replacement.previewDigest,
		});
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('NEW12345');
	});

	it('keeps the original conflict decision failure visible alongside a failed recheck', async () => {
		const base = await api.identityConflictDetail('fixture');
		api.identityConflictDetail.mockClear();
		const original = { ...base, generation: '1' };
		api.identityConflictDetail
			.mockResolvedValueOnce(original)
			.mockRejectedValueOnce(new Error('Recheck temporarily unavailable — BZ503'));
		api.identityConflictDecide.mockRejectedValueOnce(
			new Error('Decision rejected: evidence generation is stale — BZ229')
		);
		await renderIdentityConsole({ initialSection: 'conflicts', selectedId: original.id });
		expect(await screen.findByText('sha256:evidence')).toBeInTheDocument();
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Reviewed evidence before a failed recheck' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Defer review' }));
		expect(await screen.findByText(
			/Decision rejected: evidence generation is stale — BZ229/
		)).toBeInTheDocument();
		expect(screen.queryByText(/Recheck temporarily unavailable — BZ503/)).not.toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Recheck conflict' }));
		expect(await screen.findByText(/Recheck temporarily unavailable — BZ503/)).toBeInTheDocument();
		expect(screen.getByText(/Decision rejected: evidence generation is stale — BZ229/)).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Defer review' })).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Retry section' })).not.toBeInTheDocument();
	});

	it('keeps the selected transition person snapshot after editing the lookup', async () => {
		const bob = {
			userId: 'identity-910-person-bob',
			email: 'bob@identity-910.test',
			displayName: 'Synthetic Bob',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'legacy:ad',
			activeLinks: 1,
			detachedLinks: 0,
		};
		const alice = {
			userId: '42',
			email: 'alice@example.test',
			displayName: 'Alice',
			enabled: true,
			lifecycleAuthority: 'source',
			sourceKey: 'legacy:ad',
			activeLinks: 2,
			detachedLinks: 0,
		};
		api.identityPeople.mockImplementation((query?: string) =>
			Promise.resolve(query ? [bob] : [alice])
		);
		await renderIdentityConsole();
		await screen.findByText(/alice@example\.test/);
		await fireEvent.input(screen.getByLabelText('Find transition person'), { target: { value: 'bob' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Find people' }));
		expect(await screen.findByText('Synthetic Bob')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Select Synthetic Bob' }));
		await fireEvent.input(screen.getByLabelText('Audited reason'), {
			target: { value: 'Retire the synthetic directory account' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
		expect(await screen.findByRole('region', { name: /Exact preview for Synthetic Bob/i }))
			.toHaveTextContent('legacy:ad');

		await fireEvent.input(screen.getByLabelText('Find transition person'), {
			target: { value: 'lookup edited after preview' },
		});
		const panel = screen.getByRole('region', { name: /Exact preview for Synthetic Bob/i });
		expect(panel).toHaveTextContent('Synthetic Bob');
		expect(panel).toHaveTextContent('bob@identity-910.test');
		expect(panel).toHaveTextContent('identity-910-person-bob');
		expect(panel).toHaveTextContent('legacy:ad');

		await fireEvent.click(screen.getByRole('button', { name: 'Authorize exact preview' }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent('Synthetic Bob');
		expect(dialog).toHaveTextContent('bob@identity-910.test');
		expect(dialog).toHaveTextContent('identity-910-person-bob');
		expect(dialog).toHaveTextContent('legacy:ad');
		expect(dialog).toHaveTextContent('Retire the synthetic directory account');
	});

	it('re-renders an active source validation error when the locale changes', async () => {
		setLocale('en');
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		await fireEvent.input(await screen.findByLabelText('Source document'), {
			target: { value: '{ invalid json' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Plan source' }));
		let alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Source document JSON is invalid');

		setLocale('de');
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(
			'Das JSON des Quellendokuments ist ungültig'
		));
		alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('in Zeile 1, Spalte');

		setLocale('zh');
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('来源文档 JSON 无效'));

		setLocale('en');
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(
			'Source document JSON is invalid'
		));
		const incomplete = JSON.stringify({
			apiVersion: 'setjoin.io/v1',
			kind: 'IdentitySource',
			metadata: { sourceKey: 'corp-ldap' },
			spec: {},
		}, null, 2);
		await fireEvent.input(screen.getByLabelText('Source document'), { target: { value: incomplete } });
		await fireEvent.click(screen.getByRole('button', { name: 'Plan source' }));
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(
			/Source document is missing or has invalid fields: metadata\.displayName, spec\.type/
		));
		setLocale('de');
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(
			/Im Quellendokument fehlen Felder oder sie sind ungültig: metadata\.displayName, spec\.type/
		));
	});

	it('hides write actions from read-only administrators in transition available actions', async () => {
		const base = await api.identityDetail('fixture');
		api.identityDetail.mockResolvedValue({
			...base,
			state: 'authorized',
			rollback: {
				boundary: 'effects_pending',
				previewDigest: 'b'.repeat(64),
				approvalRequestId: '23',
			},
			effects: [{
				effectId: 'effect-1',
				kind: 'revoke_sessions',
				state: 'failed',
				attemptCount: 2,
				nextAttemptAt: '2026-07-25T12:10:00Z',
				lastErrorCode: 'LIVEKIT_UNAVAILABLE',
			}],
		});
		const rendered = await renderAsUser(IdentityModelConsole, {
			initialSection: 'transitions',
			selectedId: base.transitionId,
		}, { isAdmin: true });
		grantReadOnlyPermissions();
		const term = await screen.findByText('Available actions');
		const actions = term.nextElementSibling as HTMLElement;
		await waitFor(() => expect(actions).toHaveTextContent('Refresh · Download sanitized report'));
		expect(actions).not.toHaveTextContent('Step up and execute');
		expect(actions).not.toHaveTextContent('Cancel pre-commit transition');
		expect(actions).not.toHaveTextContent('Step up for approved rollback');
		expect(actions).not.toHaveTextContent('Retry this effect');
		rendered.unmount();
	});

	it('routes identity copy through lazy i18n catalogs instead of a component-local catalog', () => {
		const componentPath = resolve(process.cwd(), 'src/lib/components/admin/identity/IdentityModelConsole.svelte');
		const pagePath = resolve(process.cwd(), 'src/routes/admin/(identity)/identity/+page.svelte');
		const copyPath = resolve(process.cwd(), 'src/lib/components/admin/identity/identity-copy.ts');
		expect(existsSync(copyPath)).toBe(false);
		for (const [label, source] of [
			['console', readFileSync(componentPath, 'utf8')],
			['page', readFileSync(pagePath, 'utf8')],
		] as const) {
			expect(source, label).not.toContain('identity-copy');
			expect(source, label).not.toMatch(/from ['"]\$lib\/i18n\/(en|zh|de)['"]/);
			expect(source, label).toMatch(/t\('identity\.(console|page)\./);
		}
		const consoleSource = readFileSync(componentPath, 'utf8');
		expect(consoleSource).toContain('decision: decisionLabel(decision)');
		expect(consoleSource).toContain('action: sourceActionLabel(action)');
	});

	it('keeps identity console and page copy aligned across en, zh, and de', async () => {
		const [enMod, zhMod, deMod] = await Promise.all([
			import('$lib/i18n/en'),
			import('$lib/i18n/zh'),
			import('$lib/i18n/de'),
		]);
		const en = enMod.default as Record<string, string>;
		const zh = zhMod.default as Record<string, string>;
		const de = deMod.default as Record<string, string>;
		const identityKeys = (bundle: Record<string, string>) =>
			Object.keys(bundle).filter((key) => key.startsWith('identity.')).sort();
		const enKeys = identityKeys(en);
		expect(enKeys.length).toBeGreaterThan(500);
		expect(enKeys.filter((key) => key.startsWith('identity.console.')).length).toBe(459);
		expect(enKeys.filter((key) => key.startsWith('identity.page.')).length).toBe(95);
		expect(identityKeys(zh)).toEqual(enKeys);
		expect(identityKeys(de)).toEqual(enKeys);
		for (const key of enKeys) {
			expect(en[key], `missing en ${key}`).toBeTruthy();
			expect(zh[key], `missing zh ${key}`).toBeTruthy();
			expect(de[key], `missing de ${key}`).toBeTruthy();
		}
		expect(de['identity.console.conflictDecisionRecorded']).toContain('Konfliktentscheidung');
		expect(de['identity.console.conflictDecisionRecorded']).not.toContain('Konfliktenentscheidung');
	});

	it('switches identity console navigation, fields, states, and errors to Chinese', async () => {
		setLocale('zh');
		await renderIdentityConsole({ initialSection: 'sources', selectedId: 'legacy:ad' });
		expect(await screen.findByRole('heading', { name: '来源权限' })).toBeInTheDocument();
		expect(screen.getByRole('tab', { name: '概览' })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: '暂停' })).toBeInTheDocument();
		expect(screen.getByText('启用')).toBeInTheDocument();
		expect(screen.getByText('活跃来源必须先暂停才能永久退役。')).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Pause' })).not.toBeInTheDocument();
	});

	it('switches identity console source parsing errors and page navigation to German', async () => {
		setLocale('de');
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const editor = await screen.findByLabelText('Quellendokument');
		await fireEvent.input(editor, { target: { value: '{ invalid json' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Quelle planen' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Das JSON des Quellendokuments ist ungültig');
		expect(alert).toHaveTextContent('in Zeile 1, Spalte');
		expect(screen.getByLabelText('Geprüfter Grund')).toBeInTheDocument();

		const rendered = await renderAsUser(Page, {}, { isAdmin: true });
		grantPermissions();
		await waitFor(() => expect(screen.queryByText('Wird geladen…')).not.toBeInTheDocument());
		expect(rendered.container).toHaveTextContent('Identität');
		expect(screen.getByRole('tab', { name: 'Identitätsmodell' })).toBeInTheDocument();
		expect(screen.getByRole('tab', { name: 'Auth-Methoden' })).toBeInTheDocument();
		expect(screen.getByRole('tab', { name: 'Gruppen' })).toBeInTheDocument();
	});

	it('omits literal {location} when a JSON syntax error carries no line/column/position', async () => {
		await renderIdentityConsole({ initialSection: 'sources', sourceSetup: true });
		const editor = await screen.findByLabelText('Source document');
		await fireEvent.input(editor, { target: { value: '   ' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Plan source' }));
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('Unexpected end of JSON input');
		expect(alert.textContent).not.toContain('{location}');
	});

	it('fences stale step-up challenges across transition switches so challengeBusy is preserved', async () => {
		const detail = await api.identityDetail('fixture');
		api.identityDetail.mockClear();
		api.identityDetail.mockResolvedValue({ ...detail, state: 'awaiting_approval' });
		const staleChallenge = Promise.withResolvers<Record<string, unknown>>();
		const freshChallenge = Promise.withResolvers<Record<string, unknown>>();
		api.identityChallenge
			.mockReturnValueOnce(staleChallenge.promise)
			.mockReturnValueOnce(freshChallenge.promise);

		const rendered = await renderIdentityConsole({ initialSection: 'transitions', selectedId: detail.transitionId });
		await fireEvent.input(await screen.findByLabelText('Audited reason'), {
			target: { value: 'First review' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Step up and approve' }));
		await waitFor(() => expect(api.identityChallenge).toHaveBeenCalledTimes(1));

		// Switch section via rerender to invalidate the in-flight challenge, then return and start a new challenge.
		await rendered.rerender({ initialSection: 'overview', selectedId: '' });
		await rendered.rerender({ initialSection: 'transitions', selectedId: detail.transitionId });
		await fireEvent.input(await screen.findByLabelText('Audited reason'), {
			target: { value: 'Second review' },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Step up and deny' }));
		await waitFor(() => expect(api.identityChallenge).toHaveBeenCalledTimes(2));

		// Resolving the stale challenge must NOT clear challengeBusy or open the modal for the wrong action.
		staleChallenge.resolve({
			challengeId: 'stale-challenge',
			transitionId: detail.transitionId,
			previewDigest: detail.previewDigest,
			transitionGeneration: detail.transitionGeneration,
			expiresAt: new Date(Date.now() + 300_000).toISOString(),
			invalidated: false,
			completed: false,
		});
		await new Promise((r) => setTimeout(r, 0));
		expect(screen.queryByRole('button', { name: 'I completed MFA' })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Step up and deny' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Step up and approve' })).toBeDisabled();

		freshChallenge.resolve({
			challengeId: 'challenge-id',
			transitionId: detail.transitionId,
			previewDigest: detail.previewDigest,
			transitionGeneration: detail.transitionGeneration,
			expiresAt: new Date(Date.now() + 300_000).toISOString(),
			invalidated: false,
			completed: false,
		});
		await fireEvent.click(await screen.findByRole('button', { name: 'I completed MFA' }));
		await waitFor(() => expect(api.identityDeny).toHaveBeenCalled());
		expect(api.identityApprove).not.toHaveBeenCalled();
	});

	it('re-renders unconfirmed person and conflict detail mismatch errors when the locale changes', async () => {
		setLocale('en');
		const basePerson = await api.identityPersonDetail('person-1');
		api.identityPersonDetail.mockResolvedValue({ ...basePerson, userId: 'other-person' });
		const rendered = await renderIdentityConsole({ initialSection: 'people', selectedId: 'person-1' });
		await waitFor(() =>
			expect(screen.getByRole('alert')).toHaveTextContent('The selected person could not be verified.')
		);
		setLocale('de');
		await waitFor(() =>
			expect(screen.getByRole('alert')).toHaveTextContent(
				'Die ausgewählte Person konnte nicht bestätigt werden.'
			)
		);
		setLocale('zh');
		await waitFor(() =>
			expect(screen.getByRole('alert')).toHaveTextContent('无法核实所选人员。')
		);
		rendered.unmount();

		setLocale('en');
		const baseConflict = await api.identityConflictDetail('conflict-1');
		api.identityConflictDetail.mockResolvedValue({ ...baseConflict, id: 'other-conflict' });
		await renderIdentityConsole({ initialSection: 'conflicts', selectedId: 'conflict-1' });
		await waitFor(() =>
			expect(screen.getByRole('alert')).toHaveTextContent('The selected conflict could not be verified.')
		);
		setLocale('de');
		await waitFor(() =>
			expect(screen.getByRole('alert')).toHaveTextContent(
				'Der ausgewählte Konflikt konnte nicht bestätigt werden.'
			)
		);
		setLocale('zh');
		await waitFor(() =>
			expect(screen.getByRole('alert')).toHaveTextContent('无法核实所选冲突。')
		);
	});

	it.each(['overview', 'sources', 'people', 'conflicts', 'transitions', 'audit'] as const)(
		'gives the %s identity section one level-1 heading without skipping heading levels',
		async (section) => {
			const { container } = await renderIdentityConsole({ initialSection: section });
			await waitFor(() => expect(screen.queryByText(/Loading identity data/)).not.toBeInTheDocument());
			const headings = [...container.querySelectorAll<HTMLElement>('h1,h2,h3,h4,h5,h6,[role="heading"]')];
			const levels = headings.map((el) => {
				const tagLevel = /^H([1-6])$/.exec(el.tagName)?.[1];
				return tagLevel ? Number(tagLevel) : Number(el.getAttribute('aria-level') ?? 0);
			});
			expect(container.querySelectorAll('h1')).toHaveLength(1);
			expect(container.querySelector('h1')).toHaveTextContent('Identity continuity');
			expect(container.querySelectorAll('h3,h4,h5,h6')).toHaveLength(0);
			expect(levels[0]).toBe(1);
			expect(Math.max(...levels)).toBe(2);
			for (let i = 1; i < levels.length; i++) {
				expect(levels[i] - levels[i - 1], `heading jump before index ${i}`).toBeLessThanOrEqual(1);
			}
		}
	);

	it('keeps one level-1 heading on the identity root page when its overview tab mounts the console', async () => {
		await renderPage();
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.getByRole('heading', { level: 1, name: 'Identity' })).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('tab', { name: 'Identity model' }));
		await waitFor(() => expect(screen.queryByText(/Loading identity data/)).not.toBeInTheDocument());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.getByRole('heading', { level: 2, name: 'Identity continuity' })).toBeInTheDocument();
	});
});

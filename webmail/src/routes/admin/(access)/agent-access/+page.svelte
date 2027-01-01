<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { adminPermissions, authGeneration, hasPermission, scopedAgentAudit, user } from '$lib/stores/auth';
	import { discoveryRevision, jmapSession } from '$lib/stores/session';
	import {
		Badge,
		Button,
		Card,
		Checkbox,
		ConfirmDestructive,
		Dialog,
		Input,
		Select,
		Spinner,
		Switch,
		Tabs,
		Textarea,
		showToast,
		type TabItem,
	} from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { getUnavailableStatus, isUnavailableError } from '$lib/admin/unavailable';
	import { parseError } from '$lib/errors';
	import { t, formatDateTime } from '$lib/i18n';
	import { validate, required, maxLength, isNumber, isURL, normalize } from '$lib/validation';
	import { AGENT_SCOPES, AGENT_SCOPE_LABEL_KEYS } from '$lib/agent/scopes';
	import {
		adminExportAgentAuditText,
		adminGetAgentOverview,
		adminListAgentGrants,
		adminQueryAgentAudit,
		adminRevokeAgentGrant,
		adminRevokeAgentOAuthClient,
		adminSetAgentFeature,
		adminSetAgentPolicy,
		adminUpsertAgentOAuthClient,
		type AdminAgentAuditEntry,
		type AdminAgentAuditPolicy,
		type AdminAgentGrantItem,
		type AdminAgentOAuthClient,
		type AdminAgentOverviewResponse,
	} from '$lib/admin/client';

	type TabId = 'overview' | 'clients' | 'grants' | 'audit';
	type GrantsStatus = 'active' | 'revoked' | 'expired' | 'all';

	const GRANTS_PAGE_SIZE = 50;
	const AUDIT_PAGE_SIZE = 100;
	const FEATURE_DESCRIPTION_ID = 'aa-feature-description';
	const UI_STATE_KEY = 'setjoin.admin.agent_access.ui_state.v1';
	const GRANTS_STATUSES: readonly GrantsStatus[] = ['active', 'revoked', 'expired', 'all'];
	const AUDIT_OUTCOMES = ['', 'ok', 'denied', 'confirmation_required', 'error'] as const;

	interface PersistedUiState {
		tab: TabId;
		appliedGrantsQuery: string;
		appliedGrantsStatus: GrantsStatus;
		grantsOffset: number;
		appliedAuditQuery: string;
		appliedAuditOutcome: string;
		auditOffset: number;
	}

	const DEFAULT_UI_STATE: PersistedUiState = {
		tab: 'overview',
		appliedGrantsQuery: '',
		appliedGrantsStatus: 'active',
		grantsOffset: 0,
		appliedAuditQuery: '',
		appliedAuditOutcome: '',
		auditOffset: 0,
	};

	// Recoverable per-tab UI state survives navigating away and back within the
	// same browser tab. Nothing here is authority data; invalid or incomplete
	// storage falls back to safe defaults (overview tab, no filters, offset 0).
	// Keyed by the normalized authenticated account so another administrator
	// using the same tab never inherits the previous account's search or page.
	function currentUiStateOwnerKey(): string | null {
		const raw = $user?.email || $jmapSession?.username || '';
		const owner = raw.trim().toLowerCase();
		return owner || null;
	}

	function uiStateStorageKey(ownerKey: string): string {
		return `${UI_STATE_KEY}:${ownerKey}`;
	}

	function loadPersistedUiState(ownerKey: string | null): PersistedUiState {
		if (!ownerKey) return { ...DEFAULT_UI_STATE };
		try {
			if (typeof sessionStorage === 'undefined') return { ...DEFAULT_UI_STATE };
			const raw = sessionStorage.getItem(uiStateStorageKey(ownerKey));
			if (!raw) return { ...DEFAULT_UI_STATE };
			const parsed: unknown = JSON.parse(raw);
			if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
				return { ...DEFAULT_UI_STATE };
			}
			const obj = parsed as Record<string, unknown>;
			if (
				obj.tab !== 'overview' &&
				obj.tab !== 'clients' &&
				obj.tab !== 'grants' &&
				obj.tab !== 'audit'
			) {
				return { ...DEFAULT_UI_STATE };
			}
			if (
				typeof obj.appliedGrantsQuery !== 'string' ||
				typeof obj.appliedAuditQuery !== 'string' ||
				typeof obj.appliedAuditOutcome !== 'string'
			) {
				return { ...DEFAULT_UI_STATE };
			}
			if (
				typeof obj.appliedGrantsStatus !== 'string' ||
				!GRANTS_STATUSES.includes(obj.appliedGrantsStatus as GrantsStatus)
			) {
				return { ...DEFAULT_UI_STATE };
			}
			if (!(AUDIT_OUTCOMES as readonly string[]).includes(obj.appliedAuditOutcome)) {
				return { ...DEFAULT_UI_STATE };
			}
			if (
				typeof obj.grantsOffset !== 'number' ||
				!Number.isInteger(obj.grantsOffset) ||
				obj.grantsOffset < 0
			) {
				return { ...DEFAULT_UI_STATE };
			}
			if (
				typeof obj.auditOffset !== 'number' ||
				!Number.isInteger(obj.auditOffset) ||
				obj.auditOffset < 0
			) {
				return { ...DEFAULT_UI_STATE };
			}
			return {
				tab: obj.tab,
				appliedGrantsQuery: obj.appliedGrantsQuery,
				appliedGrantsStatus: obj.appliedGrantsStatus as GrantsStatus,
				grantsOffset: obj.grantsOffset,
				appliedAuditQuery: obj.appliedAuditQuery,
				appliedAuditOutcome: obj.appliedAuditOutcome,
				auditOffset: obj.auditOffset,
			};
		} catch {
			return { ...DEFAULT_UI_STATE };
		}
	}

	function savePersistedUiState(ownerKey: string, state: PersistedUiState) {
		try {
			sessionStorage.setItem(uiStateStorageKey(ownerKey), JSON.stringify(state));
		} catch {
			// Storage may be unavailable or full; UI state persistence is best-effort.
		}
	}

	const pageScope = $derived({
		owner: currentUiStateOwnerKey(),
		userId: $user?.userId,
		generation: $authGeneration,
		revision: $discoveryRevision,
		permissions: $adminPermissions,
		agentAudit: $scopedAgentAudit,
	});
	let overviewDenied = $state(false);
	let canViewOverview = $derived(
		!overviewDenied &&
			(hasPermission($adminPermissions, 'roles.manage') ||
				hasPermission($adminPermissions, 'system.config') ||
				hasPermission($adminPermissions, 'access.policy_read') ||
				hasPermission($adminPermissions, 'access.policy_write') ||
				hasPermission($adminPermissions, 'audit.read') ||
				hasPermission($adminPermissions, 'audit.export') ||
				(hasPermission($adminPermissions, 'users.read') && !$scopedAgentAudit?.query))
	);
	let canToggleFeature = $derived(hasPermission($adminPermissions, 'system.config'));
	let canEditPolicy = $derived(
		hasPermission($adminPermissions, 'roles.manage') ||
			hasPermission($adminPermissions, 'access.policy_write') ||
			hasPermission($adminPermissions, 'system.config')
	);
	let canViewGrants = $derived(
		hasPermission($adminPermissions, 'roles.manage') ||
			hasPermission($adminPermissions, 'access.policy_read') ||
			hasPermission($adminPermissions, 'users.read')
	);
	let canRevokeGrant = $derived(
		hasPermission($adminPermissions, 'roles.manage') ||
			hasPermission($adminPermissions, 'access.policy_write') ||
			hasPermission($adminPermissions, 'users.suspend')
	);
	let canViewAudit = $derived(
		$scopedAgentAudit?.query === true ||
			hasPermission($adminPermissions, 'audit.read') ||
			hasPermission($adminPermissions, 'audit.export')
	);
	let canExportAudit = $derived(
		hasPermission($adminPermissions, 'audit.export') ||
			$scopedAgentAudit?.export === true
	);

	let tabs = $derived<TabItem[]>([
		...(canViewOverview ? [
			{ id: 'overview', label: t('admin.agent_access.tab.overview') },
			{ id: 'clients', label: t('admin.agent_access.tab.clients') },
		] : []),
		...(canViewGrants ? [{ id: 'grants', label: t('admin.agent_access.tab.grants') }] : []),
		...(canViewAudit ? [{ id: 'audit', label: t('admin.agent_access.tab.audit') }] : []),
	]);

	let activeTab = $state<TabId>('overview');
	const overviewActive = $derived(activeTab === 'overview' || activeTab === 'clients');
	let loading = $state(false);
	let overviewRequestGeneration = 0;
	let unavailableError = $state<unknown>(null);
	let error = $state('');

	let overview = $state<AdminAgentOverviewResponse | null>(null);

	// Feature toggle state
	let featureEnabled = $state(false);
	let lastCommittedFeatureEnabled = false;
	let featureReason = $state('');
	let featureReasonError = $state('');
	let featureBusy = $state(false);

	// Policy editor state
	let selectedScopes = $state<string[]>([]);
	let cimdEnabled = $state(false);
	let cimdDomainsText = $state('');
	let grantDefaultTtl = $state('2592000');
	let grantMaxTtl = $state('7776000');
	let grantIdleTtl = $state('1209600');
	let paDefaultTtl = $state('900');
	let paMaxTtl = $state('3600');
	let auditRetentionDays = $state('365');
	let policyErrors = $state<Record<string, string>>({});
	let policyBusy = $state(false);

	// OAuth clients state
	let clientDialogOpen = $state(false);
	let clientFormId = $state('');
	let clientFormName = $state('');
	let clientFormRedirects = $state('http://127.0.0.1:43210/callback');
	let clientFormScopes = $state<string[]>(['mail:read']);
	let clientFormReason = $state('');
	let clientFormBusy = $state(false);
	let clientFormError = $state('');
	let clientFormFieldErrors = $state<Record<string, string>>({});
	let revokeClientTarget = $state<AdminAgentOAuthClient | null>(null);
	let revokeClientBusy = $state(false);
	let revokeClientError = $state('');

	// Grants state
	let grants = $state<AdminAgentGrantItem[]>([]);
	let grantsTotal = $state(0);
	let grantsLoading = $state(false);
	let grantsQuery = $state('');
	let grantsStatus = $state<GrantsStatus>('active');
	let grantsOffset = $state(0);
	// Applied filters produce the currently displayed page; live draft inputs
	// only take effect on Refresh/Apply so Prev/Next never mix filters with an
	// offset from the previous query.
	let appliedGrantsQuery = $state('');
	let appliedGrantsStatus = $state<GrantsStatus>('active');
	let grantsRequestGeneration = 0;
	let revokeGrantTarget = $state<AdminAgentGrantItem | null>(null);
	let revokeGrantBusy = $state(false);
	let revokeGrantError = $state('');

	// Audit state
	let auditEntries = $state<AdminAgentAuditEntry[]>([]);
	let auditTotal = $state(0);
	let auditPolicyState = $state<AdminAgentAuditPolicy | null>(null);
	let auditLoading = $state(false);
	let auditQueryText = $state('');
	let auditOutcome = $state('');
	let auditOffset = $state(0);
	let appliedAuditQuery = $state('');
	let appliedAuditOutcome = $state('');
	let auditRequestGeneration = 0;
	let auditExportReason = $state('');
	let auditExportError = $state('');
	let auditExportBusy = $state(false);
	let exportGeneration = 0;
	let uiStateReady = $state(false);
	let persistedUiStateOwner = $state<string | null>(null);
	const panelLoading = $derived(
		activeTab === 'audit' ? auditLoading : activeTab === 'grants' ? grantsLoading : loading
	);

	let grantsRangeStart = $derived(
		grantsTotal > 0 ? Math.min(grantsOffset + 1, grantsTotal) : 0,
	);
	let grantsRangeEnd = $derived(
		grantsTotal > 0 ? Math.min(grantsOffset + grants.length, grantsTotal) : 0,
	);
	let auditRangeStart = $derived(
		auditTotal > 0 ? Math.min(auditOffset + 1, auditTotal) : 0,
	);
	let auditRangeEnd = $derived(
		auditTotal > 0 ? Math.min(auditOffset + auditEntries.length, auditTotal) : 0,
	);

	function hydrateOverview(data: AdminAgentOverviewResponse) {
		overview = data;
		featureEnabled = data.featureEnabled;
		lastCommittedFeatureEnabled = data.featureEnabled;
		selectedScopes = [...data.policy.maxScopes];
		cimdEnabled = data.policy.cimdEnabled;
		cimdDomainsText = data.policy.cimdAllowedDomains.join('\n');
		grantDefaultTtl = String(data.policy.grantDefaultTtlSeconds);
		grantMaxTtl = String(data.policy.grantMaxTtlSeconds);
		grantIdleTtl = String(data.policy.grantIdleTtlSeconds);
		paDefaultTtl = String(data.policy.pendingActionDefaultTtlSeconds);
		paMaxTtl = String(data.policy.pendingActionMaxTtlSeconds);
		auditRetentionDays = String(data.policy.auditRetentionDays);
	}

	async function loadOverview() {
		if (!canViewOverview) return;
		const generation = ++overviewRequestGeneration;
		loading = true;
		error = '';
		unavailableError = null;
		try {
			const data = await adminGetAgentOverview();
			if (generation !== overviewRequestGeneration || !canViewOverview) return;
			hydrateOverview(data);
		} catch (e) {
			if (generation !== overviewRequestGeneration || !canViewOverview) return;
			if (getUnavailableStatus(e) === 403) {
				overview = null;
				overviewDenied = true;
				clientDialogOpen = false;
				revokeClientTarget = null;
				if (overviewActive) {
					changeTab(canViewAudit ? 'audit' : 'grants');
				}
			} else if (!overviewActive) {
				return;
			} else if (isUnavailableError(e)) {
				unavailableError = e;
			} else {
				error = parseError(e).message;
			}
		} finally {
			if (generation === overviewRequestGeneration) loading = false;
		}
	}

	async function handleToggleFeature(
		e?: Event & { currentTarget: EventTarget & HTMLInputElement }
	) {
		if (!canToggleFeature || featureBusy) {
			featureEnabled = lastCommittedFeatureEnabled;
			return;
		}
		const next = e?.currentTarget ? e.currentTarget.checked : !lastCommittedFeatureEnabled;
		featureReasonError = '';
		const cleanReason = normalize(featureReason);
		const reasonCheck = validate(
			{ featureReason: [maxLength(512)] },
			{ featureReason: cleanReason }
		);
		if (!reasonCheck.valid) {
			featureReasonError = reasonCheck.errors.featureReason ?? '';
			featureEnabled = lastCommittedFeatureEnabled;
			return;
		}
		featureBusy = true;
		error = '';
		try {
			const res = await adminSetAgentFeature({
				enabled: next,
				reason: cleanReason || undefined,
			});
			featureEnabled = res.featureEnabled;
			lastCommittedFeatureEnabled = res.featureEnabled;
			if (overview) {
				overview = { ...overview, featureEnabled: res.featureEnabled };
			}
			const baseMsg = t('admin.agent_access.feature.saved');
			const extra =
				res.cancelledPendingActions > 0
					? ' ' +
						t('admin.agent_access.feature.cancelled_notice').replace(
							'{count}',
							String(res.cancelledPendingActions)
						)
					: '';
			showToast(`${baseMsg}${extra}`, { variant: 'success' });
		} catch (err) {
			featureEnabled = lastCommittedFeatureEnabled;
			error = parseError(err).message;
		} finally {
			featureBusy = false;
		}
	}

	function togglePolicyScope(scope: string) {
		if (selectedScopes.includes(scope)) {
			selectedScopes = selectedScopes.filter((s) => s !== scope);
		} else {
			selectedScopes = [...selectedScopes, scope];
		}
	}

	async function handleSavePolicy(ev: SubmitEvent) {
		ev.preventDefault();
		if (!canEditPolicy || policyBusy) return;
		policyErrors = {};
		const cleanDomains = normalize(cimdDomainsText);
		const cleanReason = normalize(featureReason);
		const check = validate(
			{
				grantDefaultTtl: [required(), isNumber(), maxLength(10)],
				grantMaxTtl: [required(), isNumber(), maxLength(10)],
				grantIdleTtl: [required(), isNumber(), maxLength(10)],
				paDefaultTtl: [required(), isNumber(), maxLength(10)],
				paMaxTtl: [required(), isNumber(), maxLength(10)],
				auditRetentionDays: [required(), isNumber(), maxLength(10)],
				cimdDomainsText: [maxLength(4096)],
				featureReason: [maxLength(512)],
			},
			{
				grantDefaultTtl: normalize(grantDefaultTtl),
				grantMaxTtl: normalize(grantMaxTtl),
				grantIdleTtl: normalize(grantIdleTtl),
				paDefaultTtl: normalize(paDefaultTtl),
				paMaxTtl: normalize(paMaxTtl),
				auditRetentionDays: normalize(auditRetentionDays),
				cimdDomainsText: cleanDomains,
				featureReason: cleanReason,
			}
		);
		if (!check.valid) {
			policyErrors = check.errors;
			if (check.errors.featureReason) {
				featureReasonError = check.errors.featureReason;
			}
			return;
		}
		policyBusy = true;
		error = '';
		try {
			const cimdAllowedDomains = cleanDomains
				.split(/[\n,]+/)
				.map((s) => s.trim())
				.filter(Boolean);
			const res = await adminSetAgentPolicy({
				maxScopes: selectedScopes,
				cimdEnabled,
				cimdAllowedDomains,
				grantDefaultTtlSeconds: Number(normalize(grantDefaultTtl)),
				grantMaxTtlSeconds: Number(normalize(grantMaxTtl)),
				grantIdleTtlSeconds: Number(normalize(grantIdleTtl)),
				pendingActionDefaultTtlSeconds: Number(normalize(paDefaultTtl)),
				pendingActionMaxTtlSeconds: Number(normalize(paMaxTtl)),
				auditRetentionDays: Number(normalize(auditRetentionDays)),
				reason: cleanReason || undefined,
			});
			if (overview) {
				hydrateOverview({ ...overview, policy: res.policy });
			}
			const msg = t('admin.agent_access.policy.saved');
			const extra =
				res.cancelledPendingActions > 0
					? ' ' +
						t('admin.agent_access.feature.cancelled_notice').replace(
							'{count}',
							String(res.cancelledPendingActions)
						)
					: '';
			showToast(`${msg}${extra}`, { variant: 'success' });
		} catch (e) {
			error = parseError(e).message;
		} finally {
			policyBusy = false;
		}
	}

	function openAddClient() {
		clientFormId = '';
		clientFormName = '';
		clientFormRedirects = 'http://127.0.0.1:43210/callback';
		clientFormScopes = ['mail:read'];
		clientFormReason = '';
		clientFormError = '';
		clientFormFieldErrors = {};
		clientDialogOpen = true;
	}

	function toggleClientScope(scope: string) {
		if (clientFormScopes.includes(scope)) {
			clientFormScopes = clientFormScopes.filter((s) => s !== scope);
		} else {
			clientFormScopes = [...clientFormScopes, scope];
		}
	}

	async function handleSaveClient(ev?: Event) {
		ev?.preventDefault();
		if (clientFormBusy) return;
		clientFormError = '';
		clientFormFieldErrors = {};
		const cleanId = normalize(clientFormId);
		const cleanName = normalize(clientFormName);
		const cleanRedirects = normalize(clientFormRedirects);
		const cleanReason = normalize(clientFormReason);
		const check = validate(
			{
				clientId: [
					required(),
					maxLength(512),
					...(cleanId.includes('://') ? [isURL()] : []),
				],
				clientName: [required(), maxLength(128)],
				redirectUris: [required(), maxLength(4096)],
				reason: [maxLength(512)],
			},
			{
				clientId: cleanId,
				clientName: cleanName,
				redirectUris: cleanRedirects,
				reason: cleanReason,
			}
		);
		if (!check.valid) {
			clientFormFieldErrors = check.errors;
			return;
		}
		const redirectUris = cleanRedirects
			.split(/\r?\n/)
			.map((s) => normalize(s))
			.filter(Boolean);
		const urlCheck = isURL();
		for (const uri of redirectUris) {
			const urlErr = urlCheck(uri);
			if (urlErr) {
				clientFormFieldErrors = { redirectUris: urlErr };
				return;
			}
		}
		clientFormBusy = true;
		try {
			await adminUpsertAgentOAuthClient({
				clientId: cleanId,
				clientName: cleanName,
				redirectUris,
				allowedScopes: clientFormScopes,
				reason: cleanReason || undefined,
			});
			clientDialogOpen = false;
			showToast(t('admin.agent_access.clients.saved_toast'), { variant: 'success' });
			await loadOverview();
		} catch (e) {
			clientFormError = parseError(e).message;
		} finally {
			clientFormBusy = false;
		}
	}

	async function handleConfirmRevokeClient() {
		const target = revokeClientTarget;
		if (!target || revokeClientBusy) return;
		revokeClientBusy = true;
		revokeClientError = '';
		try {
			await adminRevokeAgentOAuthClient({
				clientId: target.clientId,
				revokeActiveGrants: true,
			});
			revokeClientTarget = null;
			showToast(t('admin.agent_access.clients.revoked_toast'), { variant: 'success' });
			await loadOverview();
		} catch (e) {
			revokeClientError = parseError(e).message;
		} finally {
			revokeClientBusy = false;
		}
	}

	function clampedPageOffset(offset: number, total: number, pageSize: number): number {
		const maxOffset = Math.max(0, Math.floor((total - 1) / pageSize) * pageSize);
		return Math.min(offset, maxOffset);
	}

	async function loadGrants(
		nextOffset: number = grantsOffset,
		allowClampRetry = true,
		query: string = appliedGrantsQuery,
		status: GrantsStatus = appliedGrantsStatus,
	) {
		if (!canViewGrants) return;
		const generation = ++grantsRequestGeneration;
		unavailableError = null;
		const requestOffset = Math.max(0, Math.floor(nextOffset));
		grantsLoading = true;
		error = '';
		const cleanQuery = query.trim();
		try {
			const res = await adminListAgentGrants({
				q: cleanQuery || undefined,
				status,
				limit: GRANTS_PAGE_SIZE,
				offset: requestOffset,
			});
			if (generation !== grantsRequestGeneration) return;
			if (res.grants.length === 0 && res.total > 0 && requestOffset > 0) {
				const clampedOffset = clampedPageOffset(requestOffset, res.total, GRANTS_PAGE_SIZE);
				if (allowClampRetry && clampedOffset !== requestOffset) {
					await loadGrants(clampedOffset, false, query, status);
					return;
				}
			}
			grants = res.grants;
			grantsTotal = res.total;
			grantsOffset = requestOffset;
			appliedGrantsQuery = cleanQuery;
			appliedGrantsStatus = status;
		} catch (e) {
			if (generation !== grantsRequestGeneration || activeTab !== 'grants') return;
			if (isUnavailableError(e)) {
				unavailableError = e;
			} else {
				error = parseError(e).message;
			}
		} finally {
			if (generation === grantsRequestGeneration) grantsLoading = false;
		}
	}

	function handleRefreshGrants() {
		const cleanQuery = grantsQuery.trim();
		const nextOffset =
			cleanQuery !== appliedGrantsQuery || grantsStatus !== appliedGrantsStatus
				? 0
				: grantsOffset;
		void loadGrants(nextOffset, true, cleanQuery, grantsStatus);
	}

	function handleGrantsPrev() {
		if (grantsLoading || grantsOffset <= 0) return;
		const nextOffset = Math.max(0, grantsOffset - GRANTS_PAGE_SIZE);
		if (nextOffset !== grantsOffset) void loadGrants(nextOffset);
	}

	function handleGrantsNext() {
		if (grantsLoading || grantsOffset + GRANTS_PAGE_SIZE >= grantsTotal) return;
		void loadGrants(grantsOffset + GRANTS_PAGE_SIZE);
	}

	async function handleConfirmRevokeGrant() {
		const target = revokeGrantTarget;
		if (!target || revokeGrantBusy) return;
		revokeGrantBusy = true;
		revokeGrantError = '';
		try {
			await adminRevokeAgentGrant(target.id);
			revokeGrantTarget = null;
			showToast(t('admin.agent_access.grants.revoked_toast'), { variant: 'success' });
			await loadGrants(grantsOffset);
		} catch (e) {
			revokeGrantError = parseError(e).message;
		} finally {
			revokeGrantBusy = false;
		}
	}

	function clearAudit() {
		++auditRequestGeneration;
		++exportGeneration;
		auditEntries = [];
		auditTotal = 0;
		auditPolicyState = null;
		auditLoading = false;
		auditExportReason = '';
		auditExportError = '';
		auditExportBusy = false;
	}

	async function loadAudit(
		nextOffset: number = auditOffset,
		allowClampRetry = true,
		query: string = appliedAuditQuery,
		outcome: string = appliedAuditOutcome,
	) {
		if (!canViewAudit) return;
		const generation = ++auditRequestGeneration;
		unavailableError = null;
		const requestOffset = Math.max(0, Math.floor(nextOffset));
		auditLoading = true;
		error = '';
		const cleanQuery = query.trim();
		try {
			const res = await adminQueryAgentAudit({
				q: cleanQuery || undefined,
				outcome: outcome || undefined,
				limit: AUDIT_PAGE_SIZE,
				offset: requestOffset,
			});
			if (generation !== auditRequestGeneration) return;
			if (res.entries.length === 0 && res.total > 0 && requestOffset > 0) {
				const clampedOffset = clampedPageOffset(requestOffset, res.total, AUDIT_PAGE_SIZE);
				if (allowClampRetry && clampedOffset !== requestOffset) {
					await loadAudit(clampedOffset, false, query, outcome);
					return;
				}
			}
			auditEntries = res.entries;
			auditTotal = res.total;
			auditPolicyState = res.auditPolicy;
			auditOffset = requestOffset;
			appliedAuditQuery = cleanQuery;
			appliedAuditOutcome = outcome;
		} catch (e) {
			if (generation !== auditRequestGeneration) return;
			const status = getUnavailableStatus(e);
			if (status === 401 || status === 403) clearAudit();
			if (activeTab !== 'audit') return;
			if (isUnavailableError(e)) {
				unavailableError = e;
			} else {
				error = parseError(e).message;
			}
		} finally {
			if (generation === auditRequestGeneration) auditLoading = false;
		}
	}

	function handleRefreshAudit() {
		const cleanQuery = auditQueryText.trim();
		const nextOffset =
			cleanQuery !== appliedAuditQuery || auditOutcome !== appliedAuditOutcome
				? 0
				: auditOffset;
		void loadAudit(nextOffset, true, cleanQuery, auditOutcome);
	}

	function handleAuditPrev() {
		if (auditLoading || auditOffset <= 0) return;
		const nextOffset = Math.max(0, auditOffset - AUDIT_PAGE_SIZE);
		if (nextOffset !== auditOffset) void loadAudit(nextOffset);
	}

	function handleAuditNext() {
		if (auditLoading || auditOffset + AUDIT_PAGE_SIZE >= auditTotal) return;
		void loadAudit(auditOffset + AUDIT_PAGE_SIZE);
	}

	async function handleExport(format: 'json' | 'csv') {
		if (!canViewAudit || !canExportAudit || !auditPolicyState || auditExportBusy) return;
		auditExportError = '';
		const areas = auditPolicyState.reasonRequiredAreas ?? [];
		const needsReason = areas.some((a: string) =>
			['agent', 'audit', 'audit.export', 'audit_export'].includes(a.trim().toLowerCase())
		);
		const cleanExportReason = normalize(auditExportReason);
		const check = validate(
			{
				reason: [
					...(needsReason ? [required(t('admin.agent_access.audit.reason_required_error'))] : []),
					maxLength(512),
				],
			},
			{ reason: cleanExportReason }
		);
		if (!check.valid) {
			auditExportError = check.errors.reason ?? '';
			return;
		}
		const current = pageScope;
		const generation = ++exportGeneration;
		auditExportBusy = true;
		try {
			const text = await adminExportAgentAuditText({
				q: normalize(auditQueryText) || undefined,
				outcome: auditOutcome || undefined,
				format,
				reason: cleanExportReason || undefined,
			});
			if (generation !== exportGeneration || current !== pageScope || !canExportAudit) return;
			const mime = format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8';
			const blob = new Blob([text], { type: mime });
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = format === 'csv' ? 'agent-audit-export.csv' : 'agent-audit-export.json';
			document.body.appendChild(a);
			a.click();
			a.remove();
			URL.revokeObjectURL(url);
		} catch (e) {
			if (generation === exportGeneration && current === pageScope) {
				auditExportError = parseError(e).message;
			}
		} finally {
			if (generation === exportGeneration) auditExportBusy = false;
		}
	}

	function changeTab(id: string) {
		if (!tabs.some((tab) => tab.id === id)) return;
		error = '';
		activeTab = id as TabId;
		if (id === 'grants' && grants.length === 0) {
			void loadGrants(grantsOffset);
		} else if (id === 'audit' && auditEntries.length === 0) {
			void loadAudit(auditOffset);
		} else if (overviewActive && !overview && !loading) {
			void loadOverview();
		}
	}

	function refreshPanel() {
		if (activeTab === 'audit') handleRefreshAudit();
		else if (activeTab === 'grants') handleRefreshGrants();
		else void loadOverview();
	}

	$effect(() => {
		if (!uiStateReady) return;
		const ownerKey = persistedUiStateOwner;
		if (!ownerKey || currentUiStateOwnerKey() !== ownerKey) return;
		savePersistedUiState(ownerKey, {
			tab: activeTab,
			appliedGrantsQuery,
			appliedGrantsStatus,
			grantsOffset,
			appliedAuditQuery,
			appliedAuditOutcome,
			auditOffset,
		});
	});

	function restorePage(ownerKey: string | null) {
		overviewDenied = false;
		overview = null;
		loading = false;
		error = '';
		unavailableError = null;
		featureReason = '';
		featureReasonError = '';
		policyErrors = {};
		clientDialogOpen = false;
		revokeClientTarget = null;
		revokeGrantTarget = null;
		grants = [];
		grantsTotal = 0;
		grantsLoading = false;
		clearAudit();
		persistedUiStateOwner = ownerKey;
		const restored = loadPersistedUiState(ownerKey);
		grantsQuery = restored.appliedGrantsQuery;
		grantsStatus = restored.appliedGrantsStatus;
		grantsOffset = restored.grantsOffset;
		auditQueryText = restored.appliedAuditQuery;
		auditOutcome = restored.appliedAuditOutcome;
		auditOffset = restored.auditOffset;
		appliedGrantsQuery = restored.appliedGrantsQuery;
		appliedGrantsStatus = restored.appliedGrantsStatus;
		appliedAuditQuery = restored.appliedAuditQuery;
		appliedAuditOutcome = restored.appliedAuditOutcome;
		uiStateReady = true;
		const fallback = canViewOverview ? 'overview' : canViewAudit ? 'audit' : 'grants';
		changeTab(tabs.some((tab) => tab.id === restored.tab) ? restored.tab : fallback);
	}

	$effect.pre(() => {
		const owner = pageScope.owner;
		untrack(() => restorePage(owner));
		return () => {
			++overviewRequestGeneration;
			++grantsRequestGeneration;
			++auditRequestGeneration;
			++exportGeneration;
		};
	});
</script>


<div class="aa-page" data-agent-admin-page>
	<div class="aa-header">
		<div>
			<h1 class="aa-title">{t('admin.agent_access.title')}</h1>
			<p class="aa-subtitle">{t('admin.agent_access.subtitle')}</p>
		</div>
		<Button variant="secondary" onclick={refreshPanel} disabled={!tabs.length || panelLoading}>
			<Icon name="RefreshCw" size={16} />
			{t('admin.agent_access.common.refresh')}
		</Button>
	</div>

	{#if !tabs.length}
		<Card>
			<p class="aa-muted">{t('admin.agent_access.no_permission')}</p>
		</Card>
	{:else if unavailableError}
		<AdminUnavailableState error={unavailableError} onRetry={refreshPanel} />
	{:else}
		<Tabs items={tabs} active={activeTab} onChange={changeTab} />

		{#if error}
			<p class="aa-error" role="alert" data-agent-error>{error}</p>
		{/if}

		{#if loading && !overview && overviewActive}
			<div class="aa-loading">
				<Spinner />
				<span>{t('admin.agent_access.common.loading')}</span>
			</div>
		{:else if activeTab === 'overview' && canViewOverview && overview}
			<div class="aa-stack">
				<Card>
					<div class="aa-card-head">
						<div>
							<h2 class="aa-card-title">{t('admin.agent_access.feature.title')}</h2>
							<p class="aa-muted" id={FEATURE_DESCRIPTION_ID}>
								{t('admin.agent_access.feature.description')}
							</p>
						</div>
						<Badge
							variant={featureEnabled ? 'success' : 'neutral'}
							label={featureEnabled
								? t('admin.agent_access.feature.enabled')
								: t('admin.agent_access.feature.disabled')}
						/>
					</div>
					<div class="aa-feature-controls">
						<div data-agent-feature-toggle>
							<Switch
								bind:checked={featureEnabled}
								disabled={!canToggleFeature || featureBusy}
								label={t('admin.agent_access.feature.toggle_label')}
								aria-describedby={FEATURE_DESCRIPTION_ID}
								onchange={handleToggleFeature}
							/>
						</div>
						<Input
							label={t('admin.agent_access.feature.reason_label')}
							placeholder={t('admin.agent_access.feature.reason_placeholder')}
							bind:value={featureReason}
							error={featureReasonError}
							maxlength={512}
						/>
					</div>
				</Card>

				<Card>
					<form class="aa-form" onsubmit={handleSavePolicy}>
						<h2 class="aa-card-title">{t('admin.agent_access.policy.title')}</h2>
						<p class="aa-muted">{t('admin.agent_access.policy.subtitle')}</p>

						<div class="aa-field-group">
							<span class="aa-label">{t('admin.agent_access.policy.scopes_label')}</span>
							<p class="aa-hint">{t('admin.agent_access.policy.scopes_hint')}</p>
							<div class="aa-scopes-grid">
								{#each AGENT_SCOPES as scope (scope)}
									<div class="aa-scope-item" data-agent-scope={scope}>
										<Checkbox
											id={`aa-policy-scope-${scope}`}
											checked={selectedScopes.includes(scope)}
											disabled={!canEditPolicy || policyBusy}
											ariaLabel={`${t(AGENT_SCOPE_LABEL_KEYS[scope])} (${scope})`}
											onchange={() => togglePolicyScope(scope)}
										/>
										<label
											class="aa-scope-text"
											class:aa-scope-text--disabled={!canEditPolicy || policyBusy}
											for={`aa-policy-scope-${scope}`}
										>
											<span class="aa-scope-desc">{t(AGENT_SCOPE_LABEL_KEYS[scope])}</span>
											<code class="aa-scope-id">{scope}</code>
										</label>
									</div>
								{/each}
							</div>
						</div>

						<div class="aa-grid-3">
							<Input
								type="number"
								mono
								required
								maxlength={10}
								label={t('admin.agent_access.policy.grant_default_ttl')}
								bind:value={grantDefaultTtl}
								error={policyErrors.grantDefaultTtl}
								disabled={!canEditPolicy || policyBusy}
							/>
							<Input
								type="number"
								mono
								required
								maxlength={10}
								label={t('admin.agent_access.policy.grant_max_ttl')}
								bind:value={grantMaxTtl}
								error={policyErrors.grantMaxTtl}
								disabled={!canEditPolicy || policyBusy}
							/>
							<Input
								type="number"
								mono
								required
								maxlength={10}
								label={t('admin.agent_access.policy.grant_idle_ttl')}
								bind:value={grantIdleTtl}
								error={policyErrors.grantIdleTtl}
								disabled={!canEditPolicy || policyBusy}
							/>
							<Input
								type="number"
								mono
								required
								maxlength={10}
								label={t('admin.agent_access.policy.pa_default_ttl')}
								bind:value={paDefaultTtl}
								error={policyErrors.paDefaultTtl}
								disabled={!canEditPolicy || policyBusy}
							/>
							<Input
								type="number"
								mono
								required
								maxlength={10}
								label={t('admin.agent_access.policy.pa_max_ttl')}
								bind:value={paMaxTtl}
								error={policyErrors.paMaxTtl}
								disabled={!canEditPolicy || policyBusy}
							/>
							<Input
								type="number"
								mono
								required
								maxlength={10}
								label={t('admin.agent_access.policy.audit_retention_days')}
								bind:value={auditRetentionDays}
								error={policyErrors.auditRetentionDays}
								disabled={!canEditPolicy || policyBusy}
							/>
						</div>

						<div class="aa-field-group">
							<Switch
								bind:checked={cimdEnabled}
								disabled={!canEditPolicy || policyBusy}
								label={t('admin.agent_access.policy.cimd_enabled')}
							/>
							<Textarea
								label={t('admin.agent_access.policy.cimd_domains_label')}
								placeholder={t('admin.agent_access.policy.cimd_domains_hint')}
								bind:value={cimdDomainsText}
								error={policyErrors.cimdDomainsText}
								maxlength={4096}
								disabled={!canEditPolicy || policyBusy}
								rows={3}
							/>
							<p class="aa-hint">{t('admin.agent_access.policy.dcr_notice')}</p>
						</div>

						{#if canEditPolicy}
							<div class="aa-actions">
								<Button type="submit" variant="primary" disabled={policyBusy} data-agent-policy-save>
									{t('admin.agent_access.policy.save')}
								</Button>
							</div>
						{/if}
					</form>
				</Card>
			</div>
		{:else if activeTab === 'clients' && canViewOverview && overview}
			<Card>
				<div class="aa-card-head">
					<div>
						<h2 class="aa-card-title">{t('admin.agent_access.clients.title')}</h2>
						<p class="aa-muted">{t('admin.agent_access.clients.subtitle')}</p>
					</div>
					{#if canEditPolicy}
						<Button variant="primary" onclick={openAddClient} data-agent-client-add>
							<Icon name="Plus" size={16} />
							{t('admin.agent_access.clients.add')}
						</Button>
					{/if}
				</div>
				{#if overview.clients.length === 0}
					<p class="aa-muted">{t('admin.agent_access.clients.empty')}</p>
				{:else}
					<!-- Allow keyboard scrolling when the full table exceeds the viewport. -->
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="aa-table-wrap"
						role="region"
						tabindex="0"
						aria-label={t('admin.agent_access.clients.title')}
					>
						<table class="aa-table">
							<thead>
								<tr>
									<th>{t('admin.agent_access.clients.col_id')}</th>
									<th>{t('admin.agent_access.clients.col_name')}</th>
									<th>{t('admin.agent_access.clients.col_source')}</th>
									<th>{t('admin.agent_access.clients.col_scopes')}</th>
									<th>{t('admin.agent_access.clients.col_status')}</th>
									<th>{t('admin.agent_access.clients.col_actions')}</th>
								</tr>
							</thead>
							<tbody>
								{#each overview.clients as c (c.clientId)}
									<tr data-agent-client-row={c.clientId}>
										<td class="aa-mono">{c.clientId}</td>
										<td>{c.clientName}</td>
										<td><Badge variant="neutral" label={c.sourceKind} /></td>
										<td class="aa-mono">{c.allowedScopes.join(', ')}</td>
										<td>
											<Badge
												variant={c.revokedAt ? 'danger' : 'success'}
												label={c.revokedAt
													? t('admin.agent_access.clients.status_revoked')
													: t('admin.agent_access.clients.status_active')}
											/>
										</td>
										<td>
											{#if canEditPolicy && !c.revokedAt}
												<Button
													size="sm"
													variant="danger"
													aria-label={`${t('admin.agent_access.clients.revoke')} — ${c.clientName} — ${c.clientId}`}
													onclick={() => {
														revokeClientError = '';
														revokeClientTarget = c;
													}}
													data-agent-client-revoke={c.clientId}
												>
													{t('admin.agent_access.clients.revoke')}
												</Button>
											{/if}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			</Card>
		{:else if activeTab === 'grants' && canViewGrants}
			<Card>
				<div class="aa-card-head">
					<div>
						<h2 class="aa-card-title">{t('admin.agent_access.grants.title')} ({grantsTotal})</h2>
						<p class="aa-muted">{t('admin.agent_access.grants.subtitle')}</p>
					</div>
				</div>
				<div class="aa-filters">
					<Input
						placeholder={t('admin.agent_access.grants.search_placeholder')}
						bind:value={grantsQuery}
						maxlength={254}
						data-agent-grants-query
					/>
					<Select
						bind:value={grantsStatus}
						data-agent-grants-status
						options={[
							{ value: 'active', label: t('admin.agent_access.grants.status_active') },
							{ value: 'revoked', label: t('admin.agent_access.grants.status_revoked') },
							{ value: 'expired', label: t('admin.agent_access.grants.status_expired') },
							{ value: 'all', label: t('admin.agent_access.grants.status_all') },
						]}
					/>
					<Button
						variant="secondary"
						onclick={handleRefreshGrants}
						disabled={grantsLoading}
						data-agent-grants-refresh
					>
						{t('admin.agent_access.common.refresh')}
					</Button>
				</div>

				{#if grantsLoading}
					<div class="aa-loading"><Spinner /></div>
				{:else if grants.length === 0}
					<p class="aa-muted">{t('admin.agent_access.grants.empty')}</p>
				{:else}
					<!-- Allow keyboard scrolling when the full table exceeds the viewport. -->
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="aa-table-wrap"
						role="region"
						tabindex="0"
						aria-label={t('admin.agent_access.grants.title')}
					>
						<table class="aa-table">
							<thead>
								<tr>
									<th>{t('admin.agent_access.grants.col_user')}</th>
									<th>{t('admin.agent_access.grants.col_name')}</th>
									<th>{t('admin.agent_access.grants.col_client')}</th>
									<th>{t('admin.agent_access.grants.col_scopes')}</th>
									<th>{t('admin.agent_access.grants.col_pending')}</th>
									<th>{t('admin.agent_access.grants.col_expires')}</th>
									<th>{t('admin.agent_access.grants.col_status')}</th>
									<th>{t('admin.agent_access.grants.col_actions')}</th>
								</tr>
							</thead>
							<tbody>
								{#each grants as grant (grant.id)}
									<tr data-agent-grant-row={grant.id}>
										<td>{grant.userEmail}</td>
										<td>{grant.name}</td>
										<td class="aa-mono">{grant.clientId}</td>
										<td class="aa-mono">{grant.scopes.join(', ')}</td>
										<td>{grant.pendingActionCount}</td>
										<td>{formatDateTime(grant.expiresAt)}</td>
										<td>
											<Badge
												variant={grant.revokedAt ? 'danger' : 'success'}
												label={grant.revokedAt
													? t('admin.agent_access.grants.status_revoked')
													: t('admin.agent_access.grants.status_active')}
											/>
										</td>
										<td>
											{#if canRevokeGrant && !grant.revokedAt}
												<Button
													size="sm"
													variant="danger"
													aria-label={`${t('admin.agent_access.grants.revoke')} — ${grant.name} — ${grant.userEmail}`}
													onclick={() => {
														revokeGrantError = '';
														revokeGrantTarget = grant;
													}}
													data-agent-grant-revoke={grant.id}
												>
													{t('admin.agent_access.grants.revoke')}
												</Button>
											{/if}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
				{#if !grantsLoading && grantsTotal > 0}
					<div class="aa-pagination" data-agent-grants-pagination>
						<span class="aa-page-summary" data-agent-grants-range>
							{t('admin.agent_access.common.showing_range', {
								start: String(grantsRangeStart),
								end: String(grantsRangeEnd),
								total: String(grantsTotal),
							})}
						</span>
						<div class="aa-page-actions">
							<Button
								size="sm"
								variant="secondary"
								onclick={handleGrantsPrev}
								disabled={grantsLoading || grantsOffset <= 0}
								data-agent-grants-prev
							>
								{t('admin.agent_access.common.previous')}
							</Button>
							<Button
								size="sm"
								variant="secondary"
								onclick={handleGrantsNext}
								disabled={grantsLoading || grantsOffset + GRANTS_PAGE_SIZE >= grantsTotal}
								data-agent-grants-next
							>
								{t('admin.agent_access.common.next')}
							</Button>
						</div>
					</div>
				{/if}
			</Card>
		{:else if activeTab === 'audit' && canViewAudit}
			<Card>
				<div class="aa-card-head">
					<div>
						<h2 class="aa-card-title">{t('admin.agent_access.audit.title')} ({auditTotal})</h2>
						<p class="aa-muted">{t('admin.agent_access.audit.subtitle')}</p>
						{#if auditPolicyState}
							<p class="aa-hint" data-agent-audit-policy>
								{t('admin.agent_access.audit.retention_banner')
									.replace('{level}', auditPolicyState.level)
									.replace('{days}', String(auditPolicyState.agentAuditRetentionDays))}
							</p>
						{/if}
					</div>
				</div>

				<div class="aa-filters">
					<Input
						placeholder={t('admin.agent_access.audit.search_placeholder')}
						bind:value={auditQueryText}
						maxlength={254}
						data-agent-audit-query
					/>
					<Select
						bind:value={auditOutcome}
						data-agent-audit-outcome
						options={[
							{ value: '', label: t('admin.agent_access.audit.outcome_all') },
							{ value: 'ok', label: t('admin.agent_access.audit.outcome_ok') },
							{ value: 'denied', label: t('admin.agent_access.audit.outcome_denied') },
							{
								value: 'confirmation_required',
								label: t('admin.agent_access.audit.outcome_confirmation_required'),
							},
							{ value: 'error', label: t('admin.agent_access.audit.outcome_error') },
						]}
					/>
					<Button
						variant="secondary"
						onclick={handleRefreshAudit}
						disabled={auditLoading}
						data-agent-audit-refresh
					>
						{t('admin.agent_access.common.refresh')}
					</Button>
				</div>

				{#if canExportAudit && auditPolicyState}
					<div class="aa-export-bar">
						<Input
							label={t('admin.agent_access.audit.reason_label')}
							placeholder={t('admin.agent_access.audit.reason_placeholder')}
							bind:value={auditExportReason}
							error={auditExportError}
							maxlength={512}
							data-agent-export-reason
						/>
						<div class="aa-export-btns">
							<Button
								variant="secondary"
								onclick={() => handleExport('json')}
								disabled={auditExportBusy}
								data-agent-export-json
							>
								<Icon name="Download" size={16} />
								{t('admin.agent_access.audit.export_json')}
							</Button>
							<Button
								variant="secondary"
								onclick={() => handleExport('csv')}
								disabled={auditExportBusy}
								data-agent-export-csv
							>
								<Icon name="Download" size={16} />
								{t('admin.agent_access.audit.export_csv')}
							</Button>
						</div>
					</div>
				{/if}

				{#if auditLoading}
					<div class="aa-loading"><Spinner /></div>
				{:else if auditEntries.length === 0}
					{#if !error}
						<p class="aa-muted">{t('admin.agent_access.audit.empty')}</p>
					{/if}
				{:else}
					<!-- Allow keyboard scrolling when the full table exceeds the viewport. -->
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="aa-table-wrap"
						role="region"
						tabindex="0"
						aria-label={t('admin.agent_access.audit.title')}
					>
						<table class="aa-table">
							<thead>
								<tr>
									<th>{t('admin.agent_access.audit.col_time')}</th>
									<th>{t('admin.agent_access.audit.col_user')}</th>
									<th>{t('admin.agent_access.audit.col_client')}</th>
									<th>{t('admin.agent_access.audit.col_action')}</th>
									<th>{t('admin.agent_access.audit.col_surface')}</th>
									<th>{t('admin.agent_access.audit.col_outcome')}</th>
									<th>{t('admin.agent_access.audit.col_targets')}</th>
								</tr>
							</thead>
							<tbody>
								{#each auditEntries as entry (entry.id)}
									<tr data-agent-audit-row={entry.id}>
										<td>{formatDateTime(entry.occurredAt)}</td>
										<td>{entry.userEmail || '—'}</td>
										<td class="aa-mono">{entry.clientId}</td>
										<td class="aa-mono">{entry.toolOrAction}</td>
										<td>{entry.surface}</td>
										<td>
											<Badge
												variant={entry.outcome === 'ok'
													? 'success'
													: entry.outcome === 'denied' || entry.outcome === 'error'
														? 'danger'
														: 'warning'}
												label={entry.outcome}
											/>
										</td>
										<td class="aa-mono">
											{entry.targetType ?? ''} {entry.targetIds.join(', ')}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
				{#if !auditLoading && auditTotal > 0}
					<div class="aa-pagination" data-agent-audit-pagination>
						<span class="aa-page-summary" data-agent-audit-range>
							{t('admin.agent_access.common.showing_range', {
								start: String(auditRangeStart),
								end: String(auditRangeEnd),
								total: String(auditTotal),
							})}
						</span>
						<div class="aa-page-actions">
							<Button
								size="sm"
								variant="secondary"
								onclick={handleAuditPrev}
								disabled={auditLoading || auditOffset <= 0}
								data-agent-audit-prev
							>
								{t('admin.agent_access.common.previous')}
							</Button>
							<Button
								size="sm"
								variant="secondary"
								onclick={handleAuditNext}
								disabled={auditLoading || auditOffset + AUDIT_PAGE_SIZE >= auditTotal}
								data-agent-audit-next
							>
								{t('admin.agent_access.common.next')}
							</Button>
						</div>
					</div>
				{/if}
			</Card>
		{/if}
	{/if}
</div>

<Dialog
	open={clientDialogOpen}
	title={t('admin.agent_access.clients.editor_title')}
	onClose={() => (clientDialogOpen = false)}
>
	<form id="aa-client-form" class="aa-form" onsubmit={handleSaveClient}>
		{#if clientFormError}
			<p class="aa-error" role="alert">{clientFormError}</p>
		{/if}
		<Input
			required
			mono
			maxlength={512}
			label={t('admin.agent_access.clients.client_id')}
			bind:value={clientFormId}
			error={clientFormFieldErrors.clientId}
		/>
		<Input
			required
			maxlength={128}
			label={t('admin.agent_access.clients.client_name')}
			bind:value={clientFormName}
			error={clientFormFieldErrors.clientName}
		/>
		<Textarea
			required
			maxlength={4096}
			label={t('admin.agent_access.clients.redirect_uris')}
			hint={t('admin.agent_access.clients.redirect_uris_hint')}
			bind:value={clientFormRedirects}
			error={clientFormFieldErrors.redirectUris}
			rows={3}
		/>
		<div class="aa-field-group">
			<span class="aa-label">{t('admin.agent_access.clients.allowed_scopes')}</span>
			<div class="aa-scopes-grid">
				{#each AGENT_SCOPES as scope (scope)}
					<div class="aa-scope-item" data-agent-client-scope={scope}>
						<Checkbox
							id={`aa-client-scope-${scope}`}
							checked={clientFormScopes.includes(scope)}
							disabled={clientFormBusy}
							ariaLabel={`${t(AGENT_SCOPE_LABEL_KEYS[scope])} (${scope})`}
							onchange={() => toggleClientScope(scope)}
						/>
						<label
							class="aa-scope-text"
							class:aa-scope-text--disabled={clientFormBusy}
							for={`aa-client-scope-${scope}`}
						>
							<span class="aa-scope-desc">{t(AGENT_SCOPE_LABEL_KEYS[scope])}</span>
							<code class="aa-scope-id">{scope}</code>
						</label>
					</div>
				{/each}
			</div>
		</div>
		<Input
			label={t('admin.agent_access.clients.reason')}
			bind:value={clientFormReason}
			error={clientFormFieldErrors.reason}
			maxlength={512}
		/>
	</form>
	{#snippet footer()}
		<Button variant="secondary" onclick={() => (clientDialogOpen = false)}>
			{t('admin.agent_access.clients.cancel')}
		</Button>
		<Button type="button" variant="primary" disabled={clientFormBusy} onclick={() => void handleSaveClient()}>
			{t('admin.agent_access.clients.save')}
		</Button>
	{/snippet}
</Dialog>

<ConfirmDestructive
	open={revokeClientTarget !== null}
	title={t('admin.agent_access.clients.revoke_confirm_title')}
	message={t('admin.agent_access.clients.revoke_confirm_msg').replace(
		'{clientId}',
		revokeClientTarget?.clientId ?? ''
	)}
	confirmWord="REVOKE"
	confirmLabel={t('admin.agent_access.clients.revoke')}
	busy={revokeClientBusy}
	error={revokeClientError}
	onConfirm={handleConfirmRevokeClient}
	onCancel={() => (revokeClientTarget = null)}
/>

<ConfirmDestructive
	open={revokeGrantTarget !== null}
	title={t('admin.agent_access.grants.revoke_title')}
	message={t('admin.agent_access.grants.revoke_msg')
		.replace('{name}', revokeGrantTarget?.name ?? '')
		.replace('{email}', revokeGrantTarget?.userEmail ?? '')}
	confirmWord="REVOKE"
	confirmLabel={t('admin.agent_access.grants.revoke')}
	busy={revokeGrantBusy}
	error={revokeGrantError}
	onConfirm={handleConfirmRevokeGrant}
	onCancel={() => (revokeGrantTarget = null)}
/>

<style>
	.aa-page {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	.aa-header {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-4);
	}
	.aa-title {
		margin: 0;
		font-size: var(--text-xl);
		font-weight: 600;
	}
	.aa-subtitle,
	.aa-muted {
		margin: var(--space-1) 0 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.aa-stack {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	.aa-card-head {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-3);
		margin-bottom: var(--space-3);
	}
	.aa-card-title {
		margin: 0;
		font-size: var(--text-lg);
		font-weight: 600;
	}
	.aa-feature-controls,
	.aa-form,
	.aa-field-group {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.aa-label {
		font-size: var(--text-sm);
		font-weight: 500;
	}
	.aa-hint {
		margin: 0;
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.aa-scopes-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(16rem, 1fr));
		gap: var(--space-2);
	}
	.aa-scope-item {
		display: flex;
		align-items: flex-start;
		gap: var(--space-2);
		font-size: var(--text-xs);
	}
	.aa-scope-text {
		display: flex;
		flex-direction: column;
		gap: var(--space-0-5);
		min-width: 0;
		cursor: pointer;
	}
	.aa-scope-text--disabled {
		cursor: default;
	}
	.aa-scope-desc {
		color: var(--text-primary);
	}
	.aa-scope-id {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.aa-grid-3 {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(14rem, 1fr));
		gap: var(--space-3);
	}
	.aa-actions {
		display: flex;
		justify-content: flex-end;
	}
	.aa-filters {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		align-items: flex-end;
		margin-bottom: var(--space-3);
	}
	.aa-export-bar {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3);
		align-items: flex-end;
		margin-bottom: var(--space-3);
	}
	.aa-export-btns {
		display: flex;
		gap: var(--space-2);
	}
	.aa-table-wrap {
		overflow-x: auto;
	}
	.aa-table-wrap:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.aa-pagination {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		margin-top: var(--space-3);
	}
	.aa-page-summary {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.aa-page-actions {
		display: flex;
		gap: var(--space-2);
	}
	.aa-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
	}
	.aa-table th,
	.aa-table td {
		text-align: left;
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
		vertical-align: middle;
	}
	.aa-mono {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
	}
	.aa-error {
		color: var(--danger-fg);
		font-size: var(--text-sm);
		margin: 0;
	}
	.aa-loading {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-4) 0;
	}

	@media (forced-colors: active) {
		.aa-table-wrap:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>

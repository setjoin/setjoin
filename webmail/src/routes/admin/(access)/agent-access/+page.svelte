<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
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
	import { isUnavailableError } from '$lib/admin/unavailable';
	import { parseError } from '$lib/errors';
	import { t, formatDateTime } from '$lib/i18n';
	import { validate, required, maxLength, isNumber, isURL, normalize } from '$lib/validation';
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

	const ALL_SCOPES = [
		'mail:read',
		'mail:write_local',
		'mail:act',
		'calendar:read',
		'calendar:write_local',
		'calendar:act',
		'drive:read',
		'drive:write_local',
		'drive:act',
		'chat:read',
		'chat:act',
	] as const;

	type TabId = 'overview' | 'clients' | 'grants' | 'audit';

	let canViewOverview = $derived(
		hasPermission($adminPermissions, 'roles.manage') ||
			hasPermission($adminPermissions, 'system.config') ||
			hasPermission($adminPermissions, 'access.policy_read') ||
			hasPermission($adminPermissions, 'access.policy_write') ||
			hasPermission($adminPermissions, 'users.read') ||
			hasPermission($adminPermissions, 'audit.read') ||
			hasPermission($adminPermissions, 'audit.export')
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
		hasPermission($adminPermissions, 'audit.read') ||
			hasPermission($adminPermissions, 'audit.export')
	);
	let canExportAudit = $derived(hasPermission($adminPermissions, 'audit.export'));

	let tabs = $derived<TabItem[]>([
		{ id: 'overview', label: t('admin.agent_access.tab.overview') },
		{ id: 'clients', label: t('admin.agent_access.tab.clients') },
		...(canViewGrants ? [{ id: 'grants', label: t('admin.agent_access.tab.grants') }] : []),
		...(canViewAudit ? [{ id: 'audit', label: t('admin.agent_access.tab.audit') }] : []),
	]);

	let activeTab = $state<TabId>('overview');
	let loading = $state(true);
	let unavailableError = $state<unknown>(null);
	let error = $state('');

	let overview = $state<AdminAgentOverviewResponse | null>(null);

	// Feature toggle state
	let featureEnabled = $state(false);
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
	let grantsStatus = $state<'active' | 'revoked' | 'expired' | 'all'>('active');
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
	let auditExportReason = $state('');
	let auditExportError = $state('');
	let auditExportBusy = $state(false);

	function hydrateOverview(data: AdminAgentOverviewResponse) {
		overview = data;
		featureEnabled = data.featureEnabled;
		selectedScopes = [...data.policy.maxScopes];
		cimdEnabled = data.policy.cimdEnabled;
		cimdDomainsText = data.policy.cimdAllowedDomains.join('\n');
		grantDefaultTtl = String(data.policy.grantDefaultTtlSeconds);
		grantMaxTtl = String(data.policy.grantMaxTtlSeconds);
		grantIdleTtl = String(data.policy.grantIdleTtlSeconds);
		paDefaultTtl = String(data.policy.pendingActionDefaultTtlSeconds);
		paMaxTtl = String(data.policy.pendingActionMaxTtlSeconds);
		auditRetentionDays = String(data.policy.auditRetentionDays);
		auditPolicyState = data.auditPolicy;
	}

	async function loadOverview() {
		loading = true;
		error = '';
		unavailableError = null;
		try {
			const data = await adminGetAgentOverview();
			hydrateOverview(data);
		} catch (e) {
			if (isUnavailableError(e)) {
				unavailableError = e;
			} else {
				error = parseError(e).message;
			}
		} finally {
			loading = false;
		}
	}

	async function handleToggleFeature() {
		if (!canToggleFeature || featureBusy) return;
		featureReasonError = '';
		const cleanReason = normalize(featureReason);
		const reasonCheck = validate(
			{ featureReason: [maxLength(512)] },
			{ featureReason: cleanReason }
		);
		if (!reasonCheck.valid) {
			featureReasonError = reasonCheck.errors.featureReason ?? '';
			return;
		}
		featureBusy = true;
		error = '';
		try {
			const next = !featureEnabled;
			const res = await adminSetAgentFeature({
				enabled: next,
				reason: cleanReason || undefined,
			});
			featureEnabled = res.featureEnabled;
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
		} catch (e) {
			error = parseError(e).message;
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
					maxLength(255),
					...(cleanId.includes('://') ? [isURL()] : []),
				],
				clientName: [required(), maxLength(255)],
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

	async function loadGrants() {
		if (!canViewGrants) return;
		grantsLoading = true;
		error = '';
		try {
			const res = await adminListAgentGrants({
				q: grantsQuery.trim() || undefined,
				status: grantsStatus,
				limit: 50,
				offset: 0,
			});
			grants = res.grants;
			grantsTotal = res.total;
		} catch (e) {
			if (isUnavailableError(e)) {
				unavailableError = e;
			} else {
				error = parseError(e).message;
			}
		} finally {
			grantsLoading = false;
		}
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
			await loadGrants();
		} catch (e) {
			revokeGrantError = parseError(e).message;
		} finally {
			revokeGrantBusy = false;
		}
	}

	async function loadAudit() {
		if (!canViewAudit) return;
		auditLoading = true;
		error = '';
		try {
			const res = await adminQueryAgentAudit({
				q: auditQueryText.trim() || undefined,
				outcome: auditOutcome || undefined,
				limit: 100,
				offset: 0,
			});
			auditEntries = res.entries;
			auditTotal = res.total;
			auditPolicyState = res.auditPolicy;
		} catch (e) {
			if (isUnavailableError(e)) {
				unavailableError = e;
			} else {
				error = parseError(e).message;
			}
		} finally {
			auditLoading = false;
		}
	}

	async function handleExport(format: 'json' | 'csv') {
		if (!canExportAudit || auditExportBusy) return;
		auditExportError = '';
		const areas = auditPolicyState?.reasonRequiredAreas ?? [];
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
		auditExportBusy = true;
		try {
			const text = await adminExportAgentAuditText({
				q: normalize(auditQueryText) || undefined,
				outcome: auditOutcome || undefined,
				format,
				reason: cleanExportReason || undefined,
			});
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
			auditExportError = parseError(e).message;
		} finally {
			auditExportBusy = false;
		}
	}

	function changeTab(id: string) {
		activeTab = id as TabId;
		if (id === 'grants' && grants.length === 0) {
			void loadGrants();
		} else if (id === 'audit' && auditEntries.length === 0) {
			void loadAudit();
		}
	}

	onMount(() => {
		if (canViewOverview) {
			void loadOverview();
		} else {
			loading = false;
		}
	});
</script>

<svelte:head><title>{t('admin.agent_access.title')} · setjoin</title></svelte:head>

<div class="aa-page" data-agent-admin-page>
	<div class="aa-header">
		<div>
			<h1 class="aa-title">{t('admin.agent_access.title')}</h1>
			<p class="aa-subtitle">{t('admin.agent_access.subtitle')}</p>
		</div>
		<Button variant="secondary" onclick={loadOverview} disabled={loading}>
			<Icon name="RefreshCw" size={16} />
			{t('admin.agent_access.common.refresh')}
		</Button>
	</div>

	{#if !canViewOverview}
		<Card>
			<p class="aa-muted">{t('admin.agent_access.no_permission')}</p>
		</Card>
	{:else if unavailableError}
		<AdminUnavailableState error={unavailableError} onRetry={loadOverview} />
	{:else}
		<Tabs items={tabs} active={activeTab} onChange={changeTab} />

		{#if error}
			<p class="aa-error" role="alert" data-agent-error>{error}</p>
		{/if}

		{#if loading && !overview}
			<div class="aa-loading">
				<Spinner />
				<span>{t('admin.agent_access.common.loading')}</span>
			</div>
		{:else if activeTab === 'overview' && overview}
			<div class="aa-stack">
				<Card>
					<div class="aa-card-head">
						<div>
							<h2 class="aa-card-title">{t('admin.agent_access.feature.title')}</h2>
							<p class="aa-muted">{t('admin.agent_access.feature.description')}</p>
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
								checked={featureEnabled}
								disabled={!canToggleFeature || featureBusy}
								label={featureEnabled
									? t('admin.agent_access.feature.toggle_off')
									: t('admin.agent_access.feature.toggle_on')}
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
								{#each ALL_SCOPES as scope (scope)}
									<label class="aa-scope-item" data-agent-scope={scope}>
										<Checkbox
											checked={selectedScopes.includes(scope)}
											disabled={!canEditPolicy || policyBusy}
											onchange={() => togglePolicyScope(scope)}
										/>
										<code>{scope}</code>
									</label>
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
		{:else if activeTab === 'clients' && overview}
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
					<div class="aa-table-wrap">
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
		{:else if activeTab === 'grants'}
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
					/>
					<Select
						bind:value={grantsStatus}
						options={[
							{ value: 'active', label: t('admin.agent_access.grants.status_active') },
							{ value: 'revoked', label: t('admin.agent_access.grants.status_revoked') },
							{ value: 'expired', label: t('admin.agent_access.grants.status_expired') },
							{ value: 'all', label: t('admin.agent_access.grants.status_all') },
						]}
					/>
					<Button variant="secondary" onclick={loadGrants} disabled={grantsLoading}>
						{t('admin.agent_access.common.refresh')}
					</Button>
				</div>

				{#if grantsLoading}
					<div class="aa-loading"><Spinner /></div>
				{:else if grants.length === 0}
					<p class="aa-muted">{t('admin.agent_access.grants.empty')}</p>
				{:else}
					<div class="aa-table-wrap">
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
			</Card>
		{:else if activeTab === 'audit'}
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
					/>
					<Select
						bind:value={auditOutcome}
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
					<Button variant="secondary" onclick={loadAudit} disabled={auditLoading}>
						{t('admin.agent_access.common.refresh')}
					</Button>
				</div>

				{#if canExportAudit}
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
					<p class="aa-muted">{t('admin.agent_access.audit.empty')}</p>
				{:else}
					<div class="aa-table-wrap">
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
			maxlength={255}
			label={t('admin.agent_access.clients.client_id')}
			bind:value={clientFormId}
			error={clientFormFieldErrors.clientId}
		/>
		<Input
			required
			maxlength={255}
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
				{#each ALL_SCOPES as scope (scope)}
					<label class="aa-scope-item">
						<Checkbox
							checked={clientFormScopes.includes(scope)}
							onchange={() => toggleClientScope(scope)}
						/>
						<code>{scope}</code>
					</label>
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
		grid-template-columns: repeat(auto-fill, minmax(11rem, 1fr));
		gap: var(--space-2);
	}
	.aa-scope-item {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		font-size: var(--text-xs);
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
</style>

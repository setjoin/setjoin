<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { goto } from '$app/navigation';
	import { identitySections } from '$lib/components/admin/identity/sections';
	import { page } from '$app/state';
	import {
		adminAuthMethodList, adminAuthMethodUpdate,
		adminADConfig, adminADSetConfig, adminADTestConnection,
		adminADSync, adminADHealth, adminADConflicts,
		adminADResolveConflict, adminADResolveAllConflicts,
		adminGetGroupMappings, adminUpdateGroupMappings,
		adminLDAPConfig, adminLDAPSetConfig, adminLDAPTestConnection,
		adminLDAPPreview, adminLDAPSync, adminLDAPHealth, adminLDAPSyncLog,
		getAuditPolicy,
		type AuthMethod, type ADHealth, type SyncConflict, type GroupMapping,
		type LDAPHealth, type LDAPPreview, type LDAPPreviewRow, type SyncLogEntry,
	} from '$lib/admin/client';
	import { parseError } from '$lib/errors';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import IdentityModelConsole from '$lib/components/admin/identity/IdentityModelConsole.svelte';
	import { localeCode, t } from '$lib/i18n';
	import { Card, Badge, Button, Input, Select, Checkbox, Switch, Table, Tabs, Dialog, EmptyState, showToast } from '$lib/components/ui';
	import type { TableColumn, TabItem } from '$lib/components/ui';
	import AdminSignInActivity from '$lib/components/admin/AdminSignInActivity.svelte';
	import ReasonPrompt from '$lib/components/admin/ReasonPrompt.svelte';

	// Per-user drill-down: ?user=123 shows sign-in activity for that user below the identity config.
	// ponytail: query-param approach — no new route needed, piggybacks the identity console URL.
	// $app/state (non-store rune) is used — it's already mocked in vitest.setup.ts.
	const selectedUserId = $derived.by((): number | null => {
		const raw = page.url?.searchParams?.get('user');
		if (!raw) return null;
		const n = parseInt(raw, 10);
		return Number.isFinite(n) && n > 0 ? n : null;
	});

	let authMethods = $state<AuthMethod[]>([]);
	let adHealth = $state<ADHealth | null>(null);
	let conflicts = $state<SyncConflict[]>([]);
	let loading = $state(true);
	let error = $state('');
	let loadError = $state('');
	let saving = $state(false);
	let testingConn = $state(false);
	let testResult = $state<{ ok: boolean; msg: string } | null>(null);

	let activeTab = $derived(page.url?.searchParams?.get('section') === 'overview' ? 'overview' : 'auth');
	let showAdvanced = $state(false);
	let showConflicts = $state(false);
	let bulkConflictDecision = $state<'accept_remote' | 'keep_local' | null>(null);
	let bulkConflictSnapshot = $state<SyncConflict[]>([]);
	let bulkConflictBusy = $state(false);
	let bulkConflictError = $state('');
	let conflictsError = $state('');
	let conflictsBusy = $state(false);
	let resolvingConflictIds = $state<number[]>([]);
	let syncingAD = $state(false);
	let authBusy = $state<Record<string, boolean>>({});

	let groupMappings = $state<Record<string, Record<string, GroupMapping[]>>>({ saml: {}, oidc: {} });
	let gmProvider = $state('');
	let gmType = $state<'saml' | 'oidc'>('saml');
	let gmSaving = $state(false);

	// ── Audit policy: reason-required gate ──
	// ponytail: fetched once on mount; false = no prompt (default policy)
	let identityReasonRequired = $state(false);
	let gmReasonPromptOpen = $state(false);

	let adDomain = $state(''); let adBindDn = $state(''); let adPassword = $state('');
	let adInterval = $state('15'); let adAutoDepts = $state(false); let adProxyAliases = $state(false);

	// ── Custom LDAP sync (#15) ──
	let ldapHealth = $state<LDAPHealth | null>(null);
	let ldapSyncLog = $state<SyncLogEntry[]>([]);
	let ldapPreview = $state<LDAPPreview | null>(null);
	let ldapHost = $state(''); let ldapPort = $state('636'); let ldapTLS = $state(true);
	let ldapBindDn = $state(''); let ldapPassword = $state(''); let ldapBaseDn = $state('');
	let ldapFilter = $state('');
	let ldapInterval = $state('15'); let ldapAutoDepts = $state(false); let ldapEnabled = $state(false);
	let ldapSaving = $state(false);
	let ldapTesting = $state(false);
	let ldapTestResult = $state<{ ok: boolean; msg: string } | null>(null);
	let ldapPreviewing = $state(false);
	let ldapEnableConfirmOpen = $state(false);
	let ldapEnableError = $state('');
	let ldapLogError = $state('');
	let ldapLogBusy = $state(false);
	let ldapToggleBusy = $state(false);
	let syncingLDAP = $state(false);
	let loadGeneration = 0;
	let conflictsGeneration = 0;
	let ldapLogGeneration = 0;

	const canWrite = $derived(hasPermission($adminPermissions, 'identity.write'));

	onMount(() => {
		// ponytail: audit policy failure is non-fatal
		void getAuditPolicy().then((p) => {
			identityReasonRequired = p.reasonRequiredAreas.includes('identity');
		}).catch(() => { /* non-fatal: default = no prompt */ });
		loadAll();
	});

	async function loadAll() {
		const generation = ++loadGeneration;
		loading = true;
		loadError = '';
		error = '';
		try {
			const methods = await adminAuthMethodList();
			if (generation !== loadGeneration) return;
			authMethods = methods;
			await loadADConfig(); if (generation !== loadGeneration) return;
			await loadADHealth(); if (generation !== loadGeneration) return;
			await loadConflicts(); if (generation !== loadGeneration) return;
			await loadGroupMappings(); if (generation !== loadGeneration) return;
			await loadLDAPConfig(); if (generation !== loadGeneration) return;
			await loadLDAPHealth(); if (generation !== loadGeneration) return;
			await loadLDAPSyncLog();
		} catch (e) {
			if (generation === loadGeneration) loadError = parseError(e).message;
		} finally {
			if (generation === loadGeneration) loading = false;
		}
	}
	async function loadADConfig() { try { const cfg = await adminADConfig(); adDomain = cfg['ad_sync_domain'] ?? ''; adBindDn = cfg['ad_sync_bind_dn'] ?? ''; adInterval = cfg['ad_sync_interval_min'] ?? '15'; adAutoDepts = cfg['ad_sync_auto_create_depts'] === 'true'; adProxyAliases = cfg['ad_sync_proxy_as_aliases'] === 'true'; } catch { /* AD may not be configured */ } }
	async function loadADHealth() { try { adHealth = await adminADHealth(); } catch { /* AD may not be configured */ } }
	async function loadConflicts() {
		const generation = ++conflictsGeneration;
		conflictsBusy = true;
		try {
			const rows = await adminADConflicts();
			if (generation !== conflictsGeneration) return;
			conflicts = rows;
			conflictsError = '';
		} catch (e) {
			if (generation !== conflictsGeneration) return;
			conflicts = [];
			conflictsError = parseError(e).message;
		} finally {
			if (generation === conflictsGeneration) conflictsBusy = false;
		}
	}
	async function loadGroupMappings() { try { groupMappings = await adminGetGroupMappings(); } catch { /* empty */ } }

	async function testConnection() { if (testingConn) return; error = ''; testingConn = true; try { await adminADTestConnection(); testResult = { ok: true, msg: t('identity.page.connectedSuccessfully') }; } catch (e) { testResult = { ok: false, msg: parseError(e).message }; } finally { testingConn = false; } }
	async function saveADConfig() {
		saving = true; error = '';
		const cfg: Record<string, string> = {};
		if (adDomain) cfg['ad_sync_domain'] = adDomain;
		if (adBindDn) cfg['ad_sync_bind_dn'] = adBindDn;
		if (adPassword) cfg['ad_sync_password_enc'] = adPassword; // blank = keep current (server-side; mirrors the LDAP form)
		cfg['ad_sync_interval_min'] = adInterval;
		cfg['ad_sync_auto_create_depts'] = adAutoDepts ? 'true' : 'false';
		cfg['ad_sync_proxy_as_aliases'] = adProxyAliases ? 'true' : 'false';
		try {
			await adminADSetConfig(cfg);
			adPassword = ''; // never keep the raw secret in the form after it's sent
			showToast(t('identity.page.adConfigSaved'));
		} catch (e) {
			error = parseError(e).message;
		} finally {
			saving = false;
		}
	}
	async function syncNow() { if (syncingAD) return; syncingAD = true; error = ''; try { await adminADSync(); await loadADHealth(); showToast(t('identity.page.syncStarted')); } catch (e) { error = parseError(e).message; } finally { syncingAD = false; } }

	// ── Custom LDAP sync (#15) ──
	async function loadLDAPConfig() {
		try {
			const cfg = await adminLDAPConfig();
			ldapHost = cfg['ldap_sync_host'] ?? '';
			ldapPort = cfg['ldap_sync_port'] ?? '636';
			ldapTLS = cfg['ldap_sync_tls'] !== 'false';
			ldapBindDn = cfg['ldap_sync_bind_dn'] ?? '';
			ldapBaseDn = cfg['ldap_sync_base_dn'] ?? '';
			ldapFilter = cfg['ldap_sync_user_filter'] ?? '';
			ldapInterval = cfg['ldap_sync_interval_min'] ?? '15';
			ldapAutoDepts = cfg['ldap_sync_auto_create_depts'] === 'true';
			ldapEnabled = cfg['ldap_sync_enabled'] === 'true';
		} catch { /* LDAP may not be configured yet */ }
	}
	async function loadLDAPHealth() { try { ldapHealth = await adminLDAPHealth(); } catch { /* LDAP may not be configured yet */ } }
	async function loadLDAPSyncLog() {
		const generation = ++ldapLogGeneration;
		ldapLogBusy = true;
		try {
			const rows = await adminLDAPSyncLog();
			if (generation !== ldapLogGeneration) return;
			ldapSyncLog = rows;
			ldapLogError = '';
		} catch (e) {
			if (generation !== ldapLogGeneration) return;
			ldapSyncLog = [];
			ldapLogError = parseError(e).message;
		} finally {
			if (generation === ldapLogGeneration) ldapLogBusy = false;
		}
	}

	async function saveLDAPConfig(
		extra?: Record<string, string>,
		options: { surface?: 'page' | 'dialog' } = {},
	): Promise<{ ok: boolean; message?: string }> {
		const surface = options.surface ?? 'page';
		ldapSaving = true;
		if (surface === 'page') error = '';
		const cfg: Record<string, string> = { ...(extra ?? {}) };
		if (ldapHost) cfg['ldap_sync_host'] = ldapHost;
		cfg['ldap_sync_port'] = ldapPort;
		cfg['ldap_sync_tls'] = ldapTLS ? 'true' : 'false';
		if (ldapBindDn) cfg['ldap_sync_bind_dn'] = ldapBindDn;
		if (ldapPassword) cfg['ldap_sync_password_enc'] = ldapPassword; // blank = keep current (server-side)
		if (ldapBaseDn) cfg['ldap_sync_base_dn'] = ldapBaseDn;
		cfg['ldap_sync_user_filter'] = ldapFilter;
		cfg['ldap_sync_interval_min'] = ldapInterval;
		cfg['ldap_sync_auto_create_depts'] = ldapAutoDepts ? 'true' : 'false';
		try {
			await adminLDAPSetConfig(cfg);
			ldapPassword = ''; // never keep the raw secret in the form after it's sent
			showToast(t('admin.ldap.saved_toast'));
			await loadLDAPHealth();
			return { ok: true };
		} catch (e) {
			const message = parseError(e).message;
			if (surface === 'page') error = message;
			return { ok: false, message };
		} finally {
			ldapSaving = false;
		}
	}

	async function testLDAPConnection() {
		if (ldapTesting) return;
		error = '';
		ldapTesting = true; ldapTestResult = null;
		try {
			const r = await adminLDAPTestConnection();
			ldapTestResult = { ok: true, msg: t('identity.page.ldapFound', { count: r.checked }) };
		} catch (e) {
			ldapTestResult = { ok: false, msg: parseError(e).message };
		} finally {
			ldapTesting = false;
		}
	}

	async function previewLDAP() {
		if (ldapPreviewing) return;
		ldapPreviewing = true; error = ''; ldapPreview = null;
		try { ldapPreview = await adminLDAPPreview(25); } catch (e) { error = parseError(e).message; } finally { ldapPreviewing = false; }
	}

	async function syncLDAPNow() {
		if (syncingLDAP) return;
		syncingLDAP = true;
		error = '';
		try { await adminLDAPSync(); await loadLDAPHealth(); await loadLDAPSyncLog(); showToast(t('identity.page.syncStarted')); } catch (e) { error = parseError(e).message; } finally { syncingLDAP = false; }
	}

	function invalidateLDAPPreview() { ldapPreview = null; }

	// Enabling is the one irreversible-consequence step (DESIGN.md §6): once
	// on, a directory-disabled/removed user gets disabled locally + logged out
	// on the next sync. Disabling is a plain, reversible toggle — no dialog.
	async function onLDAPEnableChange(next: boolean) {
		if (!canWrite || ldapSaving || ldapToggleBusy) return;
		if (next) {
			if (ldapEnableConfirmOpen) return;
			ldapEnableError = '';
			ldapEnableConfirmOpen = true;
			ldapToggleBusy = true;
			try {
				// Let the bound switch update flush, then keep the persisted (off) state
				// until the confirmation write succeeds.
				await tick();
				ldapEnabled = false;
			} finally {
				ldapToggleBusy = false;
			}
		} else {
			// Guard synchronously before the tick await so two change events in the
			// same tick cannot both submit the disable write.
			ldapToggleBusy = true;
			try {
				await tick();
				ldapEnabled = true; // keep the persisted state until the disable write succeeds
				const result = await saveLDAPConfig({ ldap_sync_enabled: 'false' });
				if (result.ok) ldapEnabled = false;
			} finally {
				ldapToggleBusy = false;
			}
		}
	}
	async function confirmLDAPEnable() {
		if (ldapSaving || ldapToggleBusy) return;
		ldapEnableError = '';
		ldapToggleBusy = true;
		try {
			const result = await saveLDAPConfig({ ldap_sync_enabled: 'true' }, { surface: 'dialog' });
			if (result.ok) {
				ldapEnabled = true;
				ldapEnableConfirmOpen = false;
			} else {
				ldapEnabled = false;
				ldapEnableError = result.message ?? '';
			}
		} finally {
			ldapToggleBusy = false;
		}
	}
	function cancelLDAPEnable() { if (ldapSaving || ldapToggleBusy) return; ldapEnableError = ''; ldapEnableConfirmOpen = false; }

	function ldapActionVariant(a: string): 'neutral' | 'success' | 'info' | 'danger' | 'warning' {
		switch (a) {
			case 'create': return 'success';
			case 'update': return 'info';
			case 'disable': return 'danger';
			default: return 'neutral';
		}
	}
	function ldapActionLabel(a: string): string {
		switch (a) {
			case 'create': return t('admin.ldap.action_create');
			case 'update': return t('admin.ldap.action_update');
			case 'disable': return t('admin.ldap.action_disable');
			default: return t('admin.ldap.action_skip');
		}
	}
	async function toggleAuthMethod(m: AuthMethod, desired = !m.enabled) {
		if (!canWrite || authBusy[m.slug]) return;
		authBusy = { ...authBusy, [m.slug]: true };
		error = '';
		try {
			await adminAuthMethodUpdate(m.slug, { enabled: desired, priority: m.priority });
		} catch (e) {
			m.enabled = !desired;
			error = parseError(e).message;
		} finally {
			const next = { ...authBusy };
			delete next[m.slug];
			authBusy = next;
		}
	}
	function conflictSnapshotSignature(rows: SyncConflict[]): string {
		return JSON.stringify(rows.map((r) => [r.id, r.email, r.field, r.localValue, r.remoteValue]));
	}
	const bulkConflictStale = $derived(
		bulkConflictDecision !== null && (
			conflictsBusy
			|| resolvingConflictIds.length > 0
			|| Boolean(conflictsError)
			|| conflictSnapshotSignature(conflicts) !== conflictSnapshotSignature(bulkConflictSnapshot)
		)
	);
	async function resolveConflict(id: number, resolution: 'keep_local' | 'accept_remote') {
		if (!canWrite || bulkConflictBusy || bulkConflictDecision !== null || conflictsBusy || resolvingConflictIds.includes(id)) return;
		resolvingConflictIds = [...resolvingConflictIds, id];
		error = '';
		try {
			await adminADResolveConflict(id, resolution);
			await loadConflicts();
			await loadADHealth();
		} catch (e) {
			error = parseError(e).message;
		} finally {
			resolvingConflictIds = resolvingConflictIds.filter((value) => value !== id);
		}
	}
	function openBulkConflictConfirmation(direction: 'accept_remote' | 'keep_local') {
		if (!hasPermission($adminPermissions, 'identity.write') || conflicts.length === 0 || conflictsBusy || resolvingConflictIds.length > 0 || bulkConflictBusy || Boolean(conflictsError)) return;
		bulkConflictError = '';
		bulkConflictSnapshot = [...conflicts];
		bulkConflictDecision = direction;
	}
	function closeBulkConflictConfirmation() {
		if (bulkConflictBusy) return;
		bulkConflictError = '';
		bulkConflictSnapshot = [];
		bulkConflictDecision = null;
	}
	async function confirmBulkConflictDecision() {
		const direction = bulkConflictDecision;
		if (!direction || bulkConflictBusy || conflictsBusy || resolvingConflictIds.length > 0 || bulkConflictStale || bulkConflictSnapshot.length === 0 || !hasPermission($adminPermissions, 'identity.write')) return;
		bulkConflictBusy = true;
		bulkConflictError = '';
		try {
			await adminADResolveAllConflicts(direction);
			await loadConflicts();
			await loadADHealth();
			bulkConflictSnapshot = [];
			bulkConflictDecision = null;
		} catch (e) {
			bulkConflictError = parseError(e).message;
		} finally {
			bulkConflictBusy = false;
		}
	}

	async function doSaveGroupMappings(reason?: string) {
		gmSaving = true;
		error = '';
		try {
			await adminUpdateGroupMappings(gmType, gmProvider, groupMappings[gmType][gmProvider], reason);
			showToast(t('identity.page.groupMappingsSaved'));
		} catch (e) {
			error = parseError(e).message;
		} finally {
			gmSaving = false;
		}
	}

	function saveGroupMappings() {
		if (identityReasonRequired) {
			gmReasonPromptOpen = true;
		} else {
			void doSaveGroupMappings();
		}
	}

	function onGmReasonSubmit(reason: string) {
		gmReasonPromptOpen = false;
		void doSaveGroupMappings(reason);
	}

	function onGmReasonCancel() {
		gmReasonPromptOpen = false;
	}

	function onTabChange(id: string) {
		activeTab = id;
		error = '';
	}

	function healthColor(s: string) { return s === 'healthy' ? 'var(--success-fg)' : s === 'error' ? 'var(--danger-fg)' : 'var(--text-tertiary)'; }
	function fmtStatus(s: string): string { return s === 'healthy' ? t('identity.page.healthHealthy') : s === 'error' ? t('identity.page.healthError') : t('identity.page.healthUnknown'); }
	function fmtDate(iso?: string | null): string { return iso ? new Date(iso).toLocaleString(localeCode()) : t('identity.page.reasonFallback'); }

	const tabItems = $derived<TabItem[]>([
		{ id: 'overview', label: t('identity.page.tabModel') },
		{ id: 'auth', label: t('identity.page.tabAuth') },
		{ id: 'ad', label: t('identity.page.tabAD') },
		{ id: 'ldap', label: t('admin.ldap.tab') },
		{ id: 'groups', label: t('identity.page.tabGroups') },
	]);

	function selectTask(event: Event & { currentTarget: HTMLSelectElement }) {
		const select = event.currentTarget;
		const section = identitySections().find((item) => item.id === select.value);
		if (section && section.id !== 'overview') {
			select.value = activeTab;
			void goto(section.href);
			return;
		}
		onTabChange(select.value);
	}

	const CONFLICT_COLUMNS = $derived<TableColumn[]>([
		{ key: 'email', label: t('identity.page.colUser'), sortable: false },
		{ key: 'field', label: t('identity.page.colField'), sortable: false },
		{ key: 'local', label: t('identity.page.colLocal'), sortable: false },
		{ key: 'remote', label: t('identity.page.colAD'), sortable: false },
		{ key: 'actions', label: '', sortable: false },
	]);

	const LDAP_PREVIEW_COLUMNS = $derived<TableColumn[]>([
		{ key: 'email', label: t('admin.ldap.preview_col_email'), sortable: false },
		{ key: 'displayName', label: t('admin.ldap.preview_col_name'), sortable: false },
		{ key: 'action', label: t('admin.ldap.preview_col_action'), sortable: false },
		{ key: 'reason', label: t('admin.ldap.preview_col_reason'), sortable: false },
	]);

	const LDAP_LOG_COLUMNS = $derived<TableColumn[]>([
		{ key: 'when', label: t('admin.ldap.log_col_when'), sortable: false },
		{ key: 'checked', label: t('admin.ldap.log_col_checked'), sortable: false },
		{ key: 'created', label: t('admin.ldap.log_col_created'), sortable: false },
		{ key: 'updated', label: t('admin.ldap.log_col_updated'), sortable: false },
		{ key: 'disabled', label: t('admin.ldap.log_col_disabled'), sortable: false },
		{ key: 'skipped', label: t('admin.ldap.log_col_skipped'), sortable: false },
		{ key: 'errors', label: t('admin.ldap.log_col_errors'), sortable: false },
	]);
</script>

<div class="sj-page">
	<header class="sj-page-head"><div class="sj-page-head-left"><h1>{t('identity.page.title')}</h1></div></header>

	{#if loadError}
		<div class="alert alert-danger" role="alert">
			<span>{loadError}</span>
			<Button variant="secondary" size="sm" onclick={loadAll} disabled={loading}>{t('identity.page.retry')}</Button>
		</div>
	{/if}
	{#if error}
		<div class="alert alert-danger" role="alert">
			<span>{error}</span>
		</div>
	{/if}

	<div class="desktop-tasks"><Tabs items={tabItems} active={activeTab} onChange={onTabChange} /></div>
	<div class="mobile-tasks">
		<Select label={t('identity.console.sections')} value={activeTab} onchange={selectTask}>
			{#each tabItems as item (item.id)}<option value={item.id}>{item.label}</option>{/each}
			{#each identitySections() as section (section.id)}
				{#if section.id !== 'overview'}<option value={section.id}>{section.label}</option>{/if}
			{/each}
		</Select>
	</div>

	{#if !canWrite}
		<div class="alert alert-info" role="status">{t('identity.page.readOnlyPage')}</div>
	{/if}

	<div style="margin-top:12px">
	{#if loading}
		<div role="status"><EmptyState title={t('identity.page.loading')} /></div>
	{:else if activeTab === 'overview'}
		<IdentityModelConsole headingLevel={2} />
	{:else if activeTab === 'auth'}
		<Card title={t('identity.page.authMethodsTitle')} flush={true}>
			{#if authMethods.length === 0}
				<EmptyState title={t('identity.page.noAuthMethods')} />
			{:else}
				<ul class="auth-methods">
					{#each authMethods as m (m.slug)}
						<li>
							<div><strong>{m.name}</strong><small>{t('identity.page.colPriority')} {m.priority}</small></div>
							<Switch bind:checked={m.enabled} label={m.enabled ? t('identity.console.on') : t('identity.console.off')} aria-label={t('identity.page.authSwitchLabel', { name: m.name })} onchange={(e) => toggleAuthMethod(m, e.currentTarget.checked)} disabled={!canWrite || !!authBusy[m.slug]} />
						</li>
					{/each}
				</ul>
			{/if}
		</Card>

	{:else if activeTab === 'ad'}
		<Card title={t('identity.page.adConfigTitle')}>
			{#snippet children()}
				<div class="sj-ad-grid">
					<Input label={t('identity.page.domain')} id="ad-domain" bind:value={adDomain} placeholder={t('identity.page.domainPlaceholder')} maxlength={253} disabled={!canWrite} />
					<Select label={t('identity.page.syncIntervalMin')} id="ad-interval" bind:value={adInterval} disabled={!canWrite}>
							<option value="5">5</option>
							<option value="15">15</option>
							<option value="30">30</option>
							<option value="60">60</option>
						</Select>
					<Input label={t('identity.page.bindDn')} id="ad-bind" bind:value={adBindDn} placeholder={t('identity.page.bindDnPlaceholder')} maxlength={255} disabled={!canWrite} />
					<Input label={t('identity.page.passwordEncrypted')} id="ad-pwd" type="password" autocomplete="new-password" bind:value={adPassword} placeholder={t('identity.page.passwordPlaceholder')} disabled={!canWrite} />
				</div>
				<div class="sj-check-row">
					<Checkbox bind:checked={adAutoDepts} label={t('identity.page.autoCreateDepts')} disabled={!canWrite} />
					<Checkbox bind:checked={adProxyAliases} label={t('identity.page.syncProxyAliases')} disabled={!canWrite} />
				</div>
				<div class="sj-btn-row">
					<Button variant="primary" size="sm" onclick={saveADConfig} disabled={saving || !canWrite}>{saving ? t('identity.page.saving') : t('identity.page.saveConfig')}</Button>
					<Button variant="secondary" size="sm" onclick={testConnection} disabled={testingConn || !canWrite}>{testingConn ? t('identity.page.testing') : t('identity.page.testConnection')}</Button>
					<Button variant="secondary" size="sm" onclick={syncNow} disabled={syncingAD || !canWrite}>{t('identity.page.syncNow')}</Button>
					{#if testResult}<span role="status"><Badge variant={testResult.ok ? 'success' : 'danger'} label={testResult.msg} /></span>{/if}
				</div>
			{/snippet}
		</Card>

		{#if adHealth}
			{@const h = adHealth}
			<div style="margin-top:12px">
			<Card title={t('identity.page.adHealthTitle')}>
				{#snippet children()}
					<div class="sj-health-row">
						<span class="sj-health-dot" style="background:{healthColor(h.status)}"></span>
						{fmtStatus(h.status)}
						{#if h.lastSync}<span class="sj-muted">{t('identity.page.lastSync', { date: fmtDate(h.lastSync) })}</span>{/if}
					</div>
					<div class="sj-badge-row">
						<Badge variant="neutral" label={t('identity.page.checkedBadge', { count: h.checked })} />
						<Badge variant="success" label={t('identity.page.createdBadge', { count: h.created })} />
						<Badge variant="info" label={t('identity.page.updatedBadge', { count: h.updated })} />
						<Badge variant="danger" label={t('identity.page.disabledBadge', { count: h.disabled })} />
						<Badge variant="warning" label={t('identity.page.skippedBadge', { count: h.skipped })} />
						{#if h.errors > 0}<Badge variant="danger" label={t('identity.page.errorsBadge', { count: h.errors })} />{/if}
					</div>
					{#if h.pendingConflicts > 0}
						<button class="sj-link-btn" onclick={() => showConflicts = !showConflicts}>
							{t('identity.page.pendingConflicts', { count: h.pendingConflicts })} {showConflicts ? '▾' : '▸'}
						</button>
						{#if showConflicts}
							{#if conflictsError}
								<div class="alert alert-danger" role="alert">
									<span>{conflictsError}</span>
									<Button variant="secondary" size="sm" onclick={loadConflicts} disabled={conflictsBusy}>{t('identity.page.retryConflicts')}</Button>
								</div>
							{:else if conflicts.length > 0}
								<div class="sj-conflicts">
									<div class="sj-btn-row"><Button variant="secondary" size="sm" onclick={() => openBulkConflictConfirmation('accept_remote')} disabled={!canWrite || conflicts.length === 0 || conflictsBusy || resolvingConflictIds.length > 0 || bulkConflictBusy || bulkConflictDecision !== null}>{t('identity.page.acceptAllRemote')}</Button><Button variant="secondary" size="sm" onclick={() => openBulkConflictConfirmation('keep_local')} disabled={!canWrite || conflicts.length === 0 || conflictsBusy || resolvingConflictIds.length > 0 || bulkConflictBusy || bulkConflictDecision !== null}>{t('identity.page.keepAllLocal')}</Button></div>
									<Table columns={CONFLICT_COLUMNS} rows={conflicts as unknown as Record<string, unknown>[]}>
										{#snippet cell(row2, col)}
											{@const c = row2 as unknown as SyncConflict}
											{#if col.key === 'email'}{c.email}
											{:else if col.key === 'field'}<code>{c.field}</code>
											{:else if col.key === 'local'}<span class="sj-ellipsis">{c.localValue}</span>
											{:else if col.key === 'remote'}<span class="sj-ellipsis">{c.remoteValue}</span>
											{:else if col.key === 'actions'}<div class="sj-actions"><Button variant="ghost" size="sm" onclick={() => resolveConflict(c.id, 'keep_local')} disabled={!canWrite || conflictsBusy || bulkConflictBusy || bulkConflictDecision !== null || resolvingConflictIds.includes(c.id)}>{t('identity.page.keepLocal')}</Button><Button variant="ghost" size="sm" onclick={() => resolveConflict(c.id, 'accept_remote')} disabled={!canWrite || conflictsBusy || bulkConflictBusy || bulkConflictDecision !== null || resolvingConflictIds.includes(c.id)}>{t('identity.page.acceptAd')}</Button></div>
											{/if}
										{/snippet}
									</Table>
								</div>
							{/if}
						{/if}
					{/if}
				{/snippet}
			</Card>
			</div>
		{/if}

		<div style="margin-top:12px">
		<Card>
			<button class="sj-expand-btn" onclick={() => showAdvanced = !showAdvanced}>{t('identity.page.attributeMapping')} {showAdvanced ? '▾' : '▸'}</button>
			{#if showAdvanced}
				<table class="sj-table">
					<thead><tr><th>{t('identity.page.adAttribute')}</th><th>{t('identity.page.localField')}</th></tr></thead>
					<tbody>
						<tr><td>mail</td><td>email</td></tr><tr><td>displayName</td><td>display_name</td></tr><tr><td>givenName</td><td>first_name</td></tr><tr><td>sn</td><td>last_name</td></tr><tr><td>department</td><td>department_id</td></tr><tr><td>title</td><td>job_title</td></tr><tr><td>telephoneNumber</td><td>phone</td></tr><tr><td>userPrincipalName</td><td>krb5_principal</td></tr>
					</tbody>
				</table>
			{/if}
		</Card>
		</div>

	{:else if activeTab === 'groups'}
		<Card title={t('identity.page.groupMappingsTitle')}>
			{#snippet children()}
				<p class="sj-hint">{t('identity.page.groupMappingsHint')}</p>
				<div class="sj-gm-selects">
					<div class="form-group" style="flex:1"><label for="gm-type">{t('identity.page.providerType')}</label><select class="sj-input" id="gm-type" bind:value={gmType} onchange={() => gmProvider = ''}><option value="saml">SAML</option><option value="oidc">OIDC</option></select></div>
					<div class="form-group" style="flex:1"><label for="gm-provider">{t('identity.page.provider')}</label><select class="sj-input" id="gm-provider" bind:value={gmProvider}><option value="">{t('identity.page.selectPlaceholder')}</option>{#each Object.keys(groupMappings[gmType] || {}) as id}<option value={id}>{id}</option>{/each}</select></div>
				</div>
				{#if gmProvider}
					{@const mappings = groupMappings[gmType]?.[gmProvider] || []}
					<table class="sj-table">
						<thead><tr><th>{t('identity.page.idpGroup')}</th><th>{t('identity.page.distGroupId')}</th><th>{t('identity.page.adminRole')}</th><th>{t('identity.page.deptId')}</th><th></th></tr></thead>
						<tbody>
							{#each mappings as gm, i}
								<tr>
									<td><input class="sj-input sj-input-sm" type="text" bind:value={gm.idp_group} placeholder={t('identity.page.idpGroupPlaceholder')} disabled={!canWrite} /></td>
									<td><input class="sj-input sj-input-sm" type="number" bind:value={gm.distribution_group_id} placeholder={t('identity.page.groupIdPlaceholder')} style="width:100px" disabled={!canWrite} /></td>
									<td><select class="sj-input sj-input-sm" bind:value={gm.admin_role} disabled={!canWrite}><option value={null}>{t('identity.page.roleNone')}</option><option value="super_admin">{t('identity.page.roleSuperAdmin')}</option><option value="user_admin">{t('identity.page.roleUserAdmin')}</option><option value="read_only">{t('identity.page.roleReadOnly')}</option><option value="auditor">{t('identity.page.roleAuditor')}</option></select></td>
									<td><input class="sj-input sj-input-sm" type="number" bind:value={gm.department_id} placeholder={t('identity.page.deptIdPlaceholder')} style="width:100px" disabled={!canWrite} /></td>
									<td><Button variant="ghost" size="sm" onclick={() => { const arr = [...groupMappings[gmType][gmProvider]]; arr.splice(i, 1); groupMappings[gmType][gmProvider] = arr; groupMappings = groupMappings; }} disabled={!canWrite}>{t('identity.page.remove')}</Button></td>
								</tr>
							{/each}
						</tbody>
					</table>
					<div class="sj-btn-row">
						<Button variant="secondary" size="sm" onclick={() => { const arr = [...(groupMappings[gmType]?.[gmProvider] || [])]; arr.push({ idp_group: '', distribution_group_id: null, admin_role: null, department_id: null }); if (!groupMappings[gmType]) groupMappings[gmType] = {}; groupMappings[gmType][gmProvider] = arr; groupMappings = groupMappings; }} disabled={!canWrite}>{t('identity.page.addMapping')}</Button>
						<Button variant="primary" size="sm" onclick={saveGroupMappings} disabled={gmSaving || !canWrite}>{gmSaving ? t('identity.page.saving') : t('identity.page.save')}</Button>
					</div>
				{/if}
			{/snippet}
		</Card>
	{:else if activeTab === 'ldap'}
		<Card title={t('admin.ldap.tab')}>
			{#snippet children()}
				<div class="sj-ad-grid">
					<Input label={t('admin.ldap.host')} id="ldap-host" bind:value={ldapHost} placeholder="ldap.corp.local" maxlength={253} oninput={invalidateLDAPPreview} disabled={!canWrite} />
					<Input label={t('admin.ldap.port')} id="ldap-port" bind:value={ldapPort} placeholder="636" maxlength={5} oninput={invalidateLDAPPreview} disabled={!canWrite} />
					<Input label={t('admin.ldap.bind_dn')} id="ldap-bind" bind:value={ldapBindDn} placeholder="cn=svc,dc=corp,dc=local" maxlength={255} oninput={invalidateLDAPPreview} disabled={!canWrite} />
					<Input label={t('admin.ldap.password')} id="ldap-pwd" type="password" autocomplete="new-password" bind:value={ldapPassword} placeholder={t('admin.ldap.password_placeholder')} oninput={invalidateLDAPPreview} disabled={!canWrite} />
					<Input label={t('admin.ldap.base_dn')} id="ldap-basedn" bind:value={ldapBaseDn} placeholder="dc=corp,dc=local" maxlength={255} oninput={invalidateLDAPPreview} disabled={!canWrite} />
					<Input label={t('admin.ldap.filter')} id="ldap-filter" bind:value={ldapFilter} placeholder="(objectClass=person)" maxlength={500} oninput={invalidateLDAPPreview} disabled={!canWrite} />
					<Select label={t('admin.ldap.interval')} id="ldap-interval" bind:value={ldapInterval} onchange={invalidateLDAPPreview} disabled={!canWrite}>
						<option value="5">5</option>
						<option value="15">15</option>
						<option value="30">30</option>
						<option value="60">60</option>
					</Select>
				</div>
				<div class="sj-check-row">
					<Checkbox bind:checked={ldapTLS} label={t('admin.ldap.tls')} onchange={invalidateLDAPPreview} disabled={!canWrite} />
					<Checkbox bind:checked={ldapAutoDepts} label={t('admin.ldap.auto_depts')} onchange={invalidateLDAPPreview} disabled={!canWrite} />
				</div>
				<div class="sj-btn-row">
					<Button variant="primary" size="sm" onclick={() => saveLDAPConfig()} disabled={ldapSaving || !canWrite}>{ldapSaving ? t('common.loading') : t('admin.ldap.save')}</Button>
					<Button variant="secondary" size="sm" onclick={testLDAPConnection} disabled={ldapTesting || !canWrite}>{ldapTesting ? t('admin.ldap.testing') : t('admin.ldap.test')}</Button>
					<Button variant="secondary" size="sm" onclick={previewLDAP} disabled={ldapPreviewing || !canWrite}>{ldapPreviewing ? t('admin.ldap.previewing') : t('admin.ldap.preview_cta')}</Button>
					<Button variant="secondary" size="sm" onclick={syncLDAPNow} disabled={syncingLDAP || !canWrite}>{t('admin.ldap.sync_now')}</Button>
					{#if ldapTestResult}<span role="status"><Badge variant={ldapTestResult.ok ? 'success' : 'danger'} label={ldapTestResult.msg} /></span>{/if}
				</div>
				<div class="sj-btn-row">
					<Switch bind:checked={ldapEnabled} label={t('admin.ldap.enable')} onchange={(e) => onLDAPEnableChange(e.currentTarget.checked)} disabled={!canWrite || ldapSaving || ldapToggleBusy || ldapEnableConfirmOpen} />
				</div>
			{/snippet}
		</Card>

		{#if ldapPreview}
			{@const lp = ldapPreview}
			<div style="margin-top:12px">
			<Card title={t('admin.ldap.preview_title')}>
				{#snippet children()}
					<p class="sj-hint">{t('admin.ldap.preview_total', { count: String(lp.total) })}</p>
					{#if lp.rows.length === 0}
						<EmptyState title={t('admin.ldap.empty_preview')} />
					{:else}
						<Table columns={LDAP_PREVIEW_COLUMNS} rows={lp.rows as unknown as Record<string, unknown>[]}>
							{#snippet cell(row, col)}
								{@const p = row as unknown as LDAPPreviewRow}
								{#if col.key === 'email'}{p.email}
								{:else if col.key === 'displayName'}{p.displayName}
								{:else if col.key === 'action'}<Badge variant={ldapActionVariant(p.action)} label={ldapActionLabel(p.action)} />
								{:else if col.key === 'reason'}<span class="sj-muted">{p.reason ?? t('identity.page.reasonFallback')}</span>
								{/if}
							{/snippet}
						</Table>
					{/if}
				{/snippet}
			</Card>
			</div>
		{/if}

		{#if ldapHealth}
			{@const lh = ldapHealth}
			<div style="margin-top:12px">
			<Card title={t('admin.ldap.health_title')}>
				{#snippet children()}
					<div class="sj-health-row">
						<span class="sj-health-dot" style="background:{healthColor(lh.status)}"></span>
						{fmtStatus(lh.status)}
						{#if lh.lastSync}<span class="sj-muted">{t('identity.page.lastSync', { date: fmtDate(lh.lastSync) })}</span>{/if}
					</div>
					<div class="sj-badge-row">
						<Badge variant="neutral" label={t('identity.page.checkedBadge', { count: lh.checked })} />
						<Badge variant="success" label={t('identity.page.createdBadge', { count: lh.created })} />
						<Badge variant="info" label={t('identity.page.updatedBadge', { count: lh.updated })} />
						<Badge variant="danger" label={t('identity.page.disabledBadge', { count: lh.disabled })} />
						<Badge variant="warning" label={t('identity.page.skippedBadge', { count: lh.skipped })} />
						{#if lh.errors > 0}<Badge variant="danger" label={t('identity.page.errorsBadge', { count: lh.errors })} />{/if}
					</div>
				{/snippet}
			</Card>
			</div>
		{/if}

		<div style="margin-top:12px">
		<Card title={t('admin.ldap.sync_log_title')} flush={true}>
			{#snippet children()}
				{#if ldapLogError}
					<div class="alert alert-danger" role="alert">
						<span>{ldapLogError}</span>
						<Button variant="secondary" size="sm" onclick={loadLDAPSyncLog} disabled={ldapLogBusy}>{t('identity.page.retrySyncLog')}</Button>
					</div>
				{:else if ldapSyncLog.length === 0}
					<EmptyState title={t('admin.ldap.empty_log')} />
				{:else}
					<Table columns={LDAP_LOG_COLUMNS} rows={ldapSyncLog as unknown as Record<string, unknown>[]}>
						{#snippet cell(row, col)}
							{@const l = row as unknown as SyncLogEntry}
							{#if col.key === 'when'}{fmtDate(l.syncedAt)}
							{:else if col.key === 'checked'}{l.checked}
							{:else if col.key === 'created'}{l.created}
							{:else if col.key === 'updated'}{l.updated}
							{:else if col.key === 'disabled'}{l.disabled}
							{:else if col.key === 'skipped'}{l.skipped}
							{:else if col.key === 'errors'}{l.errors}
							{/if}
						{/snippet}
					</Table>
				{/if}
			{/snippet}
		</Card>
		</div>
	{/if}
	</div>

	<!-- Per-user sign-in activity drill-down (D-C surface 4 / Task 13) -->
	{#if selectedUserId !== null}
		<AdminSignInActivity userId={selectedUserId} />
	{/if}
</div>

{#if gmReasonPromptOpen}
	<!-- ponytail: reason prompt only when policy requires it for 'identity' area -->
	<Dialog open={gmReasonPromptOpen} title={t('identity.page.reasonForChange')} onClose={onGmReasonCancel}>
		{#snippet children()}
			<ReasonPrompt
				area="identity"
				onSubmit={onGmReasonSubmit}
				onCancel={onGmReasonCancel}
				submitLabel={t('identity.page.save')}
			/>
		{/snippet}
	</Dialog>
{/if}

{#if ldapEnableConfirmOpen}
	<!-- DESIGN.md §6: dialogs are reserved for irreversible admin actions with
	     concrete consequence copy — this is the one gated by a confirm here. -->
	<Dialog open={ldapEnableConfirmOpen} title={t('admin.ldap.enable_confirm_title')} onClose={cancelLDAPEnable}>
		{#snippet children()}
			<p>{t('admin.ldap.enable_confirm_body')}</p>
			{#if ldapEnableError}<div class="alert alert-danger" role="alert">{ldapEnableError}</div>{/if}
			<div class="sj-btn-row">
				<Button variant="secondary" size="sm" onclick={cancelLDAPEnable} disabled={ldapSaving}>{t('common.cancel')}</Button>
				<Button variant="primary" size="sm" onclick={confirmLDAPEnable} disabled={ldapSaving}>{t('admin.ldap.enable')}</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}

{#if bulkConflictDecision}
	{@const direction = bulkConflictDecision}
	<Dialog
		open={true}
		title={direction === 'accept_remote' ? t('identity.page.bulkAcceptTitle') : t('identity.page.bulkKeepTitle')}
		onClose={bulkConflictBusy ? undefined : closeBulkConflictConfirmation}
	>
		{#snippet children()}
			<div class="sj-bulk-conflict">
				<p>
					<strong>{t('identity.page.directionLabel')}</strong>
					{#if direction === 'accept_remote'}
						{t('identity.page.bulkAcceptDirection')}
					{:else}
						{t('identity.page.bulkKeepDirection')}
					{/if}
				</p>
				<p>
					<strong>{t('identity.page.bulkAffectedRange')}</strong> {t('identity.page.bulkRangeDetails', { count: bulkConflictSnapshot.length })}
				</p>
				<ul class="sj-bulk-list">
					{#each bulkConflictSnapshot as conflict (conflict.id)}
						<li>
							<strong>{conflict.email}</strong> · <code>{conflict.field}</code>
							<dl>
								<div><dt>{t('identity.page.localCurrent')}</dt><dd>{conflict.localValue}</dd></div>
								<div><dt>{t('identity.page.remoteAD')}</dt><dd>{conflict.remoteValue}</dd></div>
							</dl>
						</li>
					{/each}
				</ul>
				{#if bulkConflictStale}<div class="alert alert-danger" role="alert">{t('identity.page.bulkConflictsStale')}</div>{/if}
				{#if bulkConflictError}<div class="alert alert-danger" role="alert">{bulkConflictError}</div>{/if}
				<div class="sj-btn-row">
					<Button variant="secondary" size="sm" onclick={closeBulkConflictConfirmation} disabled={bulkConflictBusy}>{t('identity.page.cancel')}</Button>
					<Button variant="primary" size="sm" onclick={confirmBulkConflictDecision} disabled={bulkConflictBusy || conflictsBusy || resolvingConflictIds.length > 0 || bulkConflictStale || bulkConflictSnapshot.length === 0}>
						{bulkConflictBusy ? t('identity.page.applying') : direction === 'accept_remote' ? t('identity.page.bulkAcceptButton') : t('identity.page.bulkKeepButton')}
					</Button>
				</div>
			</div>
		{/snippet}
	</Dialog>
{/if}

<style>
	.sj-page { max-width: 980px; min-width: 0; }
	.auth-methods { list-style: none; padding: 0; margin: 0; }
	.auth-methods li { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: var(--space-2); padding: var(--space-3); overflow-wrap: anywhere; }
	.auth-methods li + li { border-top: 1px solid var(--border-subtle); }
	.auth-methods small { display: block; color: var(--text-caption); }
	.mobile-tasks { display: none; }

	@media (max-width: 680px) {
		.desktop-tasks { display: none; }
		.mobile-tasks { display: block; }
	}
	.sj-page-head { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 16px; }
	.sj-page-head-left { flex: 1 1 260px; min-width: 0; }
	.sj-page-head-left h1 { margin: 0; font-size: clamp(20px, 16px + 1.2vw, 24px); font-weight: 600; letter-spacing: var(--tracking-display); color: var(--text-primary); }
	.sj-muted { font-size: var(--text-sm); color: var(--text-tertiary); margin-left: 12px; }
	.sj-ad-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 12px; }
	.sj-check-row { display: flex; gap: 16px; margin-bottom: 12px; flex-wrap: wrap; }
	.sj-check-row label { display: flex; align-items: center; gap: 6px; font-size: var(--text-sm); }
	.sj-btn-row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: 8px; }
	.sj-health-row { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; font-size: var(--text-md); }
	.sj-health-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }
	.sj-badge-row { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px; }
	.sj-link-btn { margin-top: 8px; font-size: var(--text-sm); color: var(--warning-fg); cursor: pointer; border: none; background: none; padding: 0; }
	.sj-conflicts { margin-top: 8px; }
	.sj-ellipsis { display: block; max-width: 150px; overflow: hidden; text-overflow: ellipsis; }
	.sj-actions { display: flex; gap: 4px; }
	.sj-expand-btn { cursor: pointer; width: 100%; text-align: left; border: none; background: none; font: inherit; font-size: var(--text-sm); font-weight: 600; color: var(--text-primary); padding: 0; }
	.sj-table { width: 100%; border-collapse: collapse; }
	.sj-table th { text-align: left; padding: 8px 12px; font-size: var(--text-2xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-tertiary); font-weight: 600; border-bottom: 1px solid var(--border-default); }
	.sj-table td { padding: 8px 12px; font-size: var(--text-sm); border-bottom: 1px solid var(--border-subtle); }
	.sj-hint { font-size: var(--text-sm); color: var(--text-secondary); margin-bottom: 12px; }
	.sj-gm-selects { display: flex; gap: 16px; margin-bottom: 12px; }
	.sj-input { width: 100%; height: var(--control-height); padding: 0 10px; border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); font: var(--font-sans); font-size: var(--text-sm); box-sizing: border-box; }
	.sj-input:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.sj-input-sm { height: var(--control-height-sm); font-size: var(--text-xs); }
	.form-group label { display: block; font-size: var(--text-sm); font-weight: 500; margin-bottom: 4px; color: var(--text-primary); }
	.form-group select.sj-input { appearance: auto; }
	.alert { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); padding: 8px 12px; border-radius: var(--radius-sm); margin-bottom: 12px; font-size: var(--text-sm); }
	.alert-danger { background: var(--danger-bg); color: var(--danger-fg); border: 1px solid var(--danger-fg); }
	.alert-info { background: var(--info-bg); color: var(--info-fg); border: 1px solid var(--info-solid); }
	.sj-bulk-conflict p { margin: 0 0 var(--space-2); }
	.sj-bulk-list { list-style: none; padding: 0; margin: 0 0 var(--space-3); display: grid; gap: var(--space-2); max-height: 46vh; overflow: auto; }
	.sj-bulk-list li { padding: var(--space-2); border: 1px solid var(--border-default); border-radius: var(--radius-sm); }
	.sj-bulk-list dl { margin: var(--space-1) 0 0; display: grid; gap: var(--space-1); }
	.sj-bulk-list dl > div { display: grid; grid-template-columns: minmax(90px, 120px) 1fr; gap: var(--space-2); }
	.sj-bulk-list dt { color: var(--text-caption); }
	.sj-bulk-list dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
</style>

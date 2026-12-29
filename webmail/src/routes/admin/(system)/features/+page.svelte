<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import type { FeatureToggle } from '$lib/admin/client';
	import {
		adminFeatureDeleteUnknown,
		adminFeatureList,
		adminFeatureRegistryModeSet
	} from '$lib/admin/client';
	import { adminSwitchList, adminSwitchSet, type AdminSwitch } from '$lib/admin/switches';
	import { loadSessionStore } from '$lib/stores/session';
	import { adminGetSodMode, adminSetSodMode } from '$lib/admin/roles';
	import { featureOperatorWarnings, groupLabel, sortFeatureToggles } from '$lib/admin/featureHelpers';
	import { locale, t } from '$lib/i18n';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import {
		Badge,
		Button,
		Card,
		Dialog,
		EmptyState,
		Input,
		ListSkeleton,
		Spinner,
		Switch,
		showToast
	} from '$lib/components/ui';

	type RegistryMode = 'observe' | 'enforce';
	type ReconcilePhase = 'idle' | 'submitting' | 'reconciling' | 'still-present' | 'reconcile-failed';
	type StateRelation = 'match' | 'different' | 'unknown';
	type SwitchRow = AdminSwitch | (FeatureToggle & { category: 'unknown' });
	type PresetChange = { row: AdminSwitch; enabled: boolean };
	type PresetPlan = {
		changes: PresetChange[];
		enable: AdminSwitch[];
		disable: AdminSwitch[];
		unchanged: AdminSwitch[];
	};

	type Registry = { rows: SwitchRow[]; mode: RegistryMode };
	const categories = ['unknown', 'protocol', 'workload', 'security_policy'] as const;
	let registry = $state<Registry>({ rows: [], mode: 'observe' });
	let toggles = $derived(registry.rows);
	let groups = $derived(categories.map(category => ({
		category,
		rows: toggles.filter(row => row.category === category)
	})));
	let featureSearch = $state('');
	let onlyDifferences = $state(false);
	let loading = $state(true);
	let error = $state('');
	let verified = $state(false);
	let switchRevision = $state(0);
	let registryMode = $derived(registry.mode);
	let unknownCount = $derived(groups[0].rows.length);
	let canConfigure = $derived(hasPermission($adminPermissions, 'system.config'));
	let canEdit = $derived(verified && !loading && !error && canConfigure);
	let filteredGroups = $derived(groups.map(group => ({
		category: group.category,
		rows: group.rows.filter(row => matchesReviewFilters(row))
	})));

	let toggleTarget = $state<AdminSwitch | null>(null);
	let toggleDesired = $state(false);
	let toggleReason = $state('');
	let toggleReasonError = $state('');
	let toggleError = $state('');
	let toggleBusy = $state(false);

	let presetTarget = $state('');
	let presetReason = $state('');
	let presetReasonError = $state('');
	let presetError = $state('');
	let presetBusy = $state(false);
	let presetPreview = $state<PresetPlan | null>(null);

	let removeTarget = $state<FeatureToggle | null>(null);
	let removeExactKey = $state('');
	let removeReason = $state('');
	let removeKeyError = $state('');
	let removeReasonError = $state('');
	let removeError = $state('');
	let removePhase = $state<ReconcilePhase>('idle');

	let modeTarget = $state<RegistryMode | null>(null);
	let modeReason = $state('');
	let modeReasonError = $state('');
	let modeError = $state('');
	let modePhase = $state<ReconcilePhase>('idle');

	let lastFocusedElement: HTMLElement | null = null;
	let lastFocusedToggleKey: string | null = null;
	let loadGeneration = 0;
	let operationBusy = $derived(
		toggleBusy ||
		presetBusy ||
		removePhase === 'submitting' ||
		removePhase === 'reconciling' ||
		modePhase === 'submitting' ||
		modePhase === 'reconciling'
	);

	const PRESETS: Record<string, Record<string, boolean>> = {
		Minimal: {
			'feature.imap': false,
			'feature.ldap_gal': false,
			'feature.caldav': false,
			'feature.carddav': false,
			'feature.spf': false,
			'feature.dkim': false,
			'feature.dmarc': false,
			'feature.arc': false,
			'feature.dane': false,
			'feature.mta_sts': false,
			'feature.tls_rpt': false,
			'feature.greylisting': false,
			'feature.rbl': false,
			'feature.spam_scoring': false,
			'feature.clamav': false
		},
		Enterprise: {
			'feature.imap': true,
			'feature.smtp_inbound': true,
			'feature.smtp_submission': true,
			'feature.ldap_gal': true,
			'feature.caldav': true,
			'feature.carddav': true,
			'feature.spf': true,
			'feature.dkim': true,
			'feature.dmarc': true,
			'feature.arc': true,
			'feature.dane': true,
			'feature.mta_sts': true,
			'feature.tls_rpt': true,
			'feature.greylisting': true,
			'feature.rbl': true,
			'feature.spam_scoring': true,
			'feature.clamav': true,
			'feature.dlp': true,
			'feature.journaling': true,
			'feature.retention': true,
			'feature.dmarc_reporting': true
		},
		FullSecurity: {
			'feature.spf': true,
			'feature.dkim': true,
			'feature.dmarc': true,
			'feature.arc': true,
			'feature.dane': true,
			'feature.mta_sts': true,
			'feature.tls_rpt': true,
			'feature.greylisting': true,
			'feature.rbl': true,
			'feature.spam_scoring': true,
			'feature.clamav': true
		}
	};
	const SOD_MODE_KEY = 'dengbao.sod_mode';

	const FEATURE_ACRONYMS: Record<string, string> = {
		ad: 'AD',
		imap: 'IMAP',
		smtp: 'SMTP',
		ldap: 'LDAP',
		gal: 'GAL',
		caldav: 'CalDAV',
		carddav: 'CardDAV',
		spf: 'SPF',
		dkim: 'DKIM',
		dmarc: 'DMARC',
		arc: 'ARC',
		dane: 'DANE',
		mta: 'MTA',
		sts: 'STS',
		tls: 'TLS',
		rpt: 'RPT',
		rbl: 'RBL',
		dlp: 'DLP',
		clamav: 'ClamAV',
		sod: 'SoD',
		dnssec: 'DNSSEC',
		saml: 'SAML',
		oidc: 'OIDC',
		mdm: 'MDM',
		mfa: 'MFA',
		sso: 'SSO',
		smime: 'S/MIME',
		ml: 'ML',
		rbac: 'RBAC',
		jit: 'JIT',
		captcha: 'CAPTCHA',
		op: 'OP'
	};

	function message(e: unknown, fallback: string): string {
		return e instanceof Error ? e.message : fallback;
	}

	function storedStateMatches(row: SwitchRow | undefined, enabled: boolean): boolean {
		return !!row && typeof row.storedEnabled === 'boolean' && row.storedEnabled === enabled;
	}

	function hasConfigPermission(): boolean {
		return hasPermission($adminPermissions, 'system.config');
	}

	function featureDisplayName(key: string): string {
		const label = groupLabel(key).replace(/\./g, ' ').replace(/[A-Za-z0-9]+/g, (token) => {
			const acronym = FEATURE_ACRONYMS[token.toLowerCase()];
			if (acronym) return acronym;
			return token.charAt(0).toUpperCase() + token.slice(1).toLowerCase();
		});
		return label.replace(/\bMTA\s+STS\b/g, 'MTA-STS').replace(/\bTLS\s+RPT\b/g, 'TLS-RPT');
	}

	function featureDescription(row: SwitchRow): string {
		const translationKey = `admin.features.desc.${row.key}`;
		const translated = t(translationKey);
		return translated === translationKey ? (row.description ?? '') : translated;
	}

	// First-release targets from docs/design/release-maturity-and-first-ga-boundary.md.
	function workloadMaturity(row: SwitchRow): string {
		if (row.category !== 'workload') return '';
		if (row.key === 'feature.office_editing') {
			return {
				en: 'Optional · Targeting Beta',
				de: 'Optional · Ziel ist die Betaphase',
				zh: '可选 · 目标为 Beta 版'
			}[$locale];
		}
		if (row.key === 'feature.meet') {
			return {
				en: 'Optional · Targeting Beta or Experimental',
				de: 'Optional · Ziel ist die Beta- oder Experimentalphase',
				zh: '可选 · 目标为 Beta 版或实验版'
			}[$locale];
		}
		return '';
	}

	function stateRelation(row: SwitchRow): StateRelation {
		if (typeof row.storedEnabled !== 'boolean') return 'unknown';
		return row.storedEnabled === row.gatewayEffective ? 'match' : 'different';
	}

	function gatewaySourceLabel(source: SwitchRow['gatewaySource']): string {
		switch (source) {
			case 'environment':
				return t('admin.features_review.source_environment');
			case 'database':
				return t('admin.features_review.source_database');
			case 'default':
				return t('admin.features_review.source_default');
			default:
				return t('admin.features_review.source_unknown');
		}
	}

	function matchesReviewFilters(row: SwitchRow): boolean {
		if (onlyDifferences && stateRelation(row) !== 'different') return false;
		const query = featureSearch.trim().toLowerCase();
		if (!query) return true;
		const label = featureDisplayName(row.key).toLowerCase();
		const baseLabel = groupLabel(row.key).toLowerCase();
		return row.key.toLowerCase().includes(query) ||
			label.includes(query) ||
			baseLabel.includes(query) ||
			featureDescription(row).toLowerCase().includes(query);
	}

	function presetPlan(name: string, source: SwitchRow[] = toggles): PresetPlan {
		const plan: PresetPlan = { changes: [], enable: [], disable: [], unchanged: [] };
		for (const [key, enabled] of Object.entries(PRESETS[name] ?? {})) {
			const row = source.find(candidate => candidate.key === key);
			if (!row || row.category === 'unknown') continue;
			const known = row as AdminSwitch;
			const current = known.storedEnabled ?? known.defaultEnabled;
			if (current === enabled) {
				plan.unchanged.push(known);
				continue;
			}
			plan.changes.push({ row: known, enabled });
			if (enabled) plan.enable.push(known);
			else plan.disable.push(known);
		}
		return plan;
	}

	function presetProjectedRows(plan: PresetPlan): SwitchRow[] {
		const targets = new Map(plan.changes.map((change) => [change.row.key, change.enabled]));
		return toggles.map((row) => {
			const enabled = targets.get(row.key);
			return enabled === undefined ? row : { ...row, storedEnabled: enabled };
		});
	}

	function remainingPresetPlan(
		base: PresetPlan,
		remaining: PresetChange[],
		rows: SwitchRow[]
	): PresetPlan {
		const remainingKeys = new Set(remaining.map((change) => change.row.key));
		const confirmed = base.changes
			.filter((change) => !remainingKeys.has(change.row.key))
			.map((change) => {
				const row = rows.find((candidate) => candidate.key === change.row.key);
				return row && row.category !== 'unknown' ? row : change.row;
			});
		return {
			changes: remaining,
			enable: remaining.filter((change) => change.enabled).map((change) => change.row),
			disable: remaining.filter((change) => !change.enabled).map((change) => change.row),
			unchanged: [...base.unchanged, ...confirmed]
		};
	}

	function presetActionSummary(plan: PresetPlan): string {
		const actions = plan.changes.map((change) =>
			t(change.enabled ? 'admin.features_review.action_enable' : 'admin.features_review.action_disable', {
				name: featureDisplayName(change.row.key)
			})
		);
		if (actions.length === 0) return t('admin.features_review.preset_no_changes');
		return t('admin.features_review.preset_actions', { actions: actions.join('; ') });
	}

	function presetCurrentPlan(): PresetPlan {
		return presetPreview ?? presetPlan(presetTarget);
	}

	function presetDirectionLabel(plan: PresetPlan): string {
		return t('admin.features_review.preset_confirm_direction', {
			enable: String(plan.enable.length),
			disable: String(plan.disable.length)
		});
	}

	function toggleActionLabel(): string {
		if (!toggleTarget) return '';
		return t(toggleDesired ? 'admin.features_review.action_enable' : 'admin.features_review.action_disable', {
			name: featureDisplayName(toggleTarget.key)
		});
	}

	function captureFocus() {
		lastFocusedElement = document.activeElement instanceof HTMLElement ? document.activeElement : null;
	}

	function isUsableFocusTarget(element: HTMLElement | null): element is HTMLElement {
		return (
			!!element &&
			element.isConnected &&
			element !== document.body &&
			element !== document.documentElement
		);
	}

	function isDisabledFocusTarget(element: HTMLElement): boolean {
		return (
			element.matches(':disabled') ||
			element.getAttribute('aria-disabled') === 'true'
		);
	}

	function focusTarget(element: HTMLElement | null): boolean {
		if (!isUsableFocusTarget(element) || isDisabledFocusTarget(element)) return false;
		element.focus();
		return document.activeElement === element;
	}

	async function restoreFocus(toggleKey = '') {
		await tick();
		if (toggleTarget || presetTarget || removeTarget || modeTarget) return;
		if (toggleKey) {
			const container = document.getElementById(`feature-actions-${toggleKey}`);
			const control = container?.querySelector<HTMLElement>('[role="switch"]');
			if (focusTarget(control ?? null)) {
				lastFocusedElement = null;
				lastFocusedToggleKey = null;
				return;
			}
		}
		if (focusTarget(lastFocusedElement)) {
			lastFocusedElement = null;
			lastFocusedToggleKey = null;
			return;
		}
		focusLiveFallback();
		lastFocusedElement = null;
		lastFocusedToggleKey = null;
	}

	function focusLiveFallback() {
		const candidates = document.querySelectorAll<HTMLElement>(
			[
				'.sj-feature-actions button:not([disabled])',
				'.sj-feature-actions [role="switch"]:not([disabled])',
				'.sj-review-toolbar input:not([disabled])',
				'.sj-presets button:not([disabled])',
				'.sj-registry-mode button:not([disabled])'
			].join(', ')
		);
		for (const candidate of candidates) {
			if (focusTarget(candidate)) return;
		}
		const heading = document.querySelector<HTMLElement>('.sj-page-head h1');
		if (heading) {
			heading.tabIndex = -1;
			heading.focus();
		}
	}

	async function fetchRegistry(): Promise<Registry> {
		const [switches, legacy] = await Promise.all([adminSwitchList(), adminFeatureList()]);
		const unregistered = legacy.filter(row => row.classification === 'unknown')
			.map(row => ({ ...row, category: 'unknown' as const }));
		return {
			mode: legacy[0]?.registryMode ?? 'observe',
			rows: [...unregistered, ...sortFeatureToggles(switches)]
		};
	}

	export async function loadToggles() {
		const generation = ++loadGeneration;
		const startedWithAccess = untrack(() => hasConfigPermission());
		loading = true;
		error = '';
		try {
			const next = await fetchRegistry();
			if (generation !== loadGeneration) return;
			if (startedWithAccess && !hasConfigPermission()) {
				error = t('admin.features_review.access_lost');
				toggleTarget = null;
				presetTarget = '';
				presetPreview = null;
				removeTarget = null;
				modeTarget = null;
				void restoreFocus();
				return;
			}
			registry = next;
			verified = true;
			switchRevision += 1;
		} catch (e) {
			if (generation !== loadGeneration) return;
			error = message(e, t('admin.features.load_failed'));
		} finally {
			if (generation === loadGeneration) loading = false;
		}
	}

	function openToggle(tg: AdminSwitch) {
		if (!canEdit) return;
		const current = tg.storedEnabled ?? tg.defaultEnabled;
		lastFocusedToggleKey = tg.key;
		captureFocus();
		toggleTarget = tg;
		toggleDesired = !current;
		toggleReason = '';
		toggleReasonError = '';
		toggleError = '';
		// Switch is an immediate-control primitive. Remount it with authoritative
		// state while this confirmation dialog owns the pending mutation.
		switchRevision += 1;
	}

	async function closeToggle() {
		if (toggleBusy) return;
		const key = toggleTarget?.key ?? lastFocusedToggleKey ?? '';
		toggleTarget = null;
		switchRevision += 1;
		await restoreFocus(key);
	}

	async function confirmToggle() {
		if (!toggleTarget || toggleBusy) return;
		if (!canEdit) {
			toggleError = t('admin.features_review.access_lost');
			return;
		}
		const reason = toggleReason.trim();
		if (!reason) {
			toggleReasonError = t('admin.features.audit_reason_required');
			return;
		}
		toggleReasonError = '';
		toggleError = '';
		toggleBusy = true;
		const target = toggleTarget;
		try {
			if (target.key === SOD_MODE_KEY) {
				// SoD owns a dedicated preflight that rejects conflicting role
				// assignments. The generic feature endpoint intentionally forbids
				// this key so the invariant cannot be bypassed.
				if (toggleDesired) {
					const status = await adminGetSodMode();
					if (status.violations.length > 0) {
						toggleError = t('admin.sod.violations_count', {
							count: String(status.violations.length)
						});
						return;
					}
				}
				await adminSetSodMode(toggleDesired, reason);
			} else {
				await adminSwitchSet(target.key, toggleDesired, reason);
			}
			const [fresh] = await Promise.all([fetchRegistry(), loadSessionStore()]);
			if (!hasConfigPermission()) {
				toggleError = t('admin.features_review.access_lost');
				return;
			}
			const applied = fresh.rows.find((row) => row.key === target.key);
			if (!storedStateMatches(applied, toggleDesired)) {
				toggleError = t('admin.features.update_verify_failed');
				return;
			}
			registry = fresh;
			switchRevision += 1;
			toggleTarget = null;
			showToast(t('admin.features.update_success', {
				key: target.key,
				state: toggleDesired ? t('admin.features.state_on') : t('admin.features.state_off')
			}));
			void restoreFocus(target.key);
		} catch (e) {
			toggleError = message(e, t('admin.features.update_failed'));
		} finally {
			toggleBusy = false;
		}
	}

	function openPreset(name: string) {
		if (!canEdit) return;
		captureFocus();
		presetTarget = name;
		presetPreview = presetPlan(name);
		presetReason = '';
		presetReasonError = '';
		presetError = '';
	}

	async function closePreset() {
		if (presetBusy) return;
		presetTarget = '';
		presetPreview = null;
		await restoreFocus();
	}

	async function confirmPreset() {
		if (!presetTarget || presetBusy) return;
		if (!canEdit) {
			presetError = t('admin.features_review.access_lost');
			return;
		}
		const reason = presetReason.trim();
		if (!reason) {
			presetReasonError = t('admin.features.audit_reason_required');
			return;
		}
		presetReasonError = '';
		presetError = '';
		presetBusy = true;
		const name = presetTarget;
		const originalPlan = presetPreview ?? presetPlan(name);
		const changed = originalPlan.changes;
		try {
			const results = await Promise.allSettled(
				changed.map((change) => adminSwitchSet(change.row.key, change.enabled, reason))
			);
			const failedKeys = changed
				.filter((_, index) => results[index].status === 'rejected')
				.map((change) => change.row.key);
			const [fresh] = await Promise.all([fetchRegistry(), loadSessionStore()]);
			if (!hasConfigPermission()) {
				presetError = t('admin.features_review.access_lost');
				return;
			}
			registry = fresh;
			switchRevision += 1;
			const remainingChanges = changed.filter((change, index) => {
				if (results[index].status === 'rejected') return true;
				const row = fresh.rows.find((candidate) => candidate.key === change.row.key);
				return !row || row.category === 'unknown' || !storedStateMatches(row, change.enabled);
			});
			if (failedKeys.length > 0 || remainingChanges.length > 0) {
				const remainingKeys = remainingChanges.map((change) => change.row.key);
				presetPreview = remainingPresetPlan(originalPlan, remainingChanges, fresh.rows);
				presetError = failedKeys.length > 0
					? t('admin.features.preset_partial', { name, keys: remainingKeys.join(', ') })
					: t('admin.features_review.preset_verify_failed', {
						name,
						keys: remainingKeys.join(', ')
					});
				return;
			}
			presetTarget = '';
			presetPreview = null;
			showToast(t('admin.features.preset_success', { name }));
			void restoreFocus();
		} catch (e) {
			presetError = message(e, t('admin.features.preset_failed'));
		} finally {
			presetBusy = false;
		}
	}

	async function openRemove(tg: FeatureToggle) {
		if (!canEdit) return;
		captureFocus();
		removeTarget = tg;
		removeExactKey = '';
		removeReason = '';
		removeKeyError = '';
		removeReasonError = '';
		removeError = '';
		removePhase = 'idle';
		await tick();
		document.getElementById('feature-remove-exact-key')?.focus();
	}

	async function closeRemove() {
		if (operationBusy) return;
		removeTarget = null;
		await restoreFocus();
	}

	async function reconcileRemoval(problem = '') {
		if (!removeTarget) return;
		const key = removeTarget.key;
		removePhase = 'reconciling';
		try {
			const fresh = await fetchRegistry();
			if (!hasConfigPermission()) {
				removePhase = 'reconcile-failed';
				removeError = t('admin.features_review.access_lost');
				return;
			}
			registry = fresh;
			switchRevision += 1;
			if (!fresh.rows.some((row) => row.key === key)) {
				removeTarget = null;
				removePhase = 'idle';
				showToast(t('admin.features.remove_success', { key }));
				void restoreFocus();
				return;
			}
			removePhase = 'still-present';
			removeError = problem || t('admin.features.remove_failed');
		} catch {
			removePhase = 'reconcile-failed';
			removeError = t('admin.features.remove_verify_failed', { key });
		}
	}

	async function confirmRemove() {
		if (!removeTarget || operationBusy) return;
		if (!canEdit) {
			removeError = t('admin.features_review.access_lost');
			return;
		}
		removeKeyError = removeExactKey === removeTarget.key ? '' : t('admin.features.exact_key_mismatch');
		removeReasonError = removeReason.trim() ? '' : t('admin.features.audit_reason_required');
		if (removeKeyError || removeReasonError) return;
		removeError = '';
		removePhase = 'submitting';
		let problem = '';
		try {
			await adminFeatureDeleteUnknown(removeTarget.key, removeReason.trim());
		} catch (e) {
			// The response can be ambiguous after the server commits. Reconcile once
			// before claiming failure so a completed deletion is never retried blindly.
			problem = message(e, t('admin.features.remove_failed'));
		}
		await reconcileRemoval(problem);
	}

	function openMode(mode: RegistryMode) {
		if (!canEdit) return;
		if (mode === registryMode || (mode === 'enforce' && unknownCount > 0)) return;
		captureFocus();
		modeTarget = mode;
		modeReason = '';
		modeReasonError = '';
		modeError = '';
		modePhase = 'idle';
	}

	async function closeMode() {
		if (operationBusy) return;
		modeTarget = null;
		await restoreFocus();
	}

	async function confirmMode() {
		if (!modeTarget || operationBusy) return;
		if (!canEdit) {
			modeError = t('admin.features_review.access_lost');
			return;
		}
		const reason = modeReason.trim();
		if (!reason) {
			modeReasonError = t('admin.features.audit_reason_required');
			return;
		}
		modeReasonError = '';
		modeError = '';
		modePhase = 'submitting';
		const requested = modeTarget;
		try {
			await adminFeatureRegistryModeSet(requested, reason);
			modePhase = 'reconciling';
			const fresh = await fetchRegistry();
			if (!hasConfigPermission()) {
				modePhase = 'idle';
				modeError = t('admin.features_review.access_lost');
				return;
			}
			if (fresh.mode !== requested) {
				modePhase = 'still-present';
				modeError = t('admin.features.mode_verify_failed');
				return;
			}
			registry = fresh;
			switchRevision += 1;
			modeTarget = null;
			modePhase = 'idle';
			showToast(t('admin.features.mode_success', {
				mode: requested === 'enforce'
					? t('admin.features.registry_enforce')
					: t('admin.features.registry_observe')
			}));
			void restoreFocus();
		} catch (e) {
			modePhase = 'idle';
			modeError = message(e, t('admin.features.mode_failed'));
		}
	}

	function guardNavigation(event: BeforeUnloadEvent) {
		if (!operationBusy) return;
		event.preventDefault();
		event.returnValue = '';
	}

	function stateLabel(value: boolean): string {
		return value ? t('admin.features.state_on') : t('admin.features.state_off');
	}

	$effect(() => {
		void loadToggles();
	});
</script>

<svelte:window onbeforeunload={guardNavigation} />

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>{t('admin.features.title')}</h1>
			<p class="sj-page-desc">{t('admin.features.runtime_scope')}</p>
		</div>
		<div class="sj-registry-mode" aria-label={t('admin.features.registry_mode')}>
			<Badge
				variant={registryMode === 'enforce' ? 'accent' : 'neutral'}
				label={registryMode === 'enforce' ? t('admin.features.registry_enforce') : t('admin.features.registry_observe')}
			/>
			<Button
				size="sm"
				variant="secondary"
				onclick={() => openMode(registryMode === 'observe' ? 'enforce' : 'observe')}
				disabled={!canEdit || (registryMode === 'observe' && unknownCount > 0)}
			>
				{registryMode === 'observe' ? t('admin.features.registry_enforce') : t('admin.features.registry_rollback')}
			</Button>
		</div>
	</header>

	{#if registryMode === 'observe' && unknownCount > 0}
		<p class="sj-mode-hint">{t('admin.features.registry_enforce_blocked')}</p>
	{/if}

	{#if error}
		<div class="alert alert-danger" role="alert">
			<span>{error}</span>
			<Button size="sm" variant="secondary" onclick={() => void loadToggles()} disabled={loading}>
				{t('admin.features_review.retry')}
			</Button>
		</div>
	{/if}

	{#if loading && verified}
		<div class="alert" role="status" aria-busy="true">{t('admin.features.loading')}</div>
	{/if}

	{#if unknownCount > 0}
		<div class="alert alert-warning" role="status">
			<Badge variant="warning" label={t('admin.features.unknown_badge')} dot={true} />
			<span>{t(registryMode === 'observe' ? 'admin.features.unknown_count_observe' : 'admin.features.unknown_count_enforce', { count: String(unknownCount) })}</span>
		</div>
	{/if}

	{#if verified}
		<div class="sj-review-toolbar">
			<div class="sj-review-search">
				<Input
					label={t('admin.features_review.search_label')}
					bind:value={featureSearch}
					autocomplete="off"
				/>
			</div>
			<div class="sj-review-diff-filter">
				<Switch
					checked={onlyDifferences}
					label={t('admin.features_review.only_differences')}
					onchange={() => { onlyDifferences = !onlyDifferences; }}
				/>
			</div>
		</div>
	{/if}

	<div class="sj-presets" aria-label={t('admin.features.presets')}>
		{#each Object.keys(PRESETS) as preset}
			<Button variant="secondary" size="sm" onclick={() => openPreset(preset)} disabled={!canEdit}>
				{preset}
			</Button>
		{/each}
	</div>

	{#if loading && !verified}
		<ListSkeleton rows={6} variant="list" label={t('admin.features.loading')} />
	{:else if !error && verified && toggles.length === 0}
		<EmptyState title={t('admin.features.no_features')} />
	{:else}
		{#if verified && toggles.length && filteredGroups.every(group => group.rows.length === 0)}
			<EmptyState title={t('admin.features_review.no_matches')} />
		{/if}
		{#if filteredGroups.some(group => group.rows.length)}
			<nav class="sj-category-links" aria-label={t('admin.features.categories')}>
				{#each filteredGroups as group (group.category)}
					{#if group.rows.length}
						<a href={`#switches-${group.category}`}>{t(`admin.features.category_${group.category}`)}</a>
					{/if}
				{/each}
			</nav>
		{/if}
		{#each filteredGroups as group (group.category)}
			{#if group.rows.length}
				<section aria-labelledby={`switches-${group.category}`}>
					<h2 id={`switches-${group.category}`}>{t(`admin.features.category_${group.category}`)}</h2>
					<Card flush={true}>
						{#each group.rows as tg (tg.key)}
							{@const description = featureDescription(tg)}
							{@const switchId = `feature-switch-${tg.key}`}
							{@const maturity = workloadMaturity(tg)}
							<div class="sj-feature-row" class:sj-feature-row--unknown={tg.category === 'unknown'}>
								<div class="sj-feature-info">
									<div class="sj-feature-heading">
										{#if tg.category === 'unknown'}
											<Badge
												variant="warning"
												label={registryMode === 'observe' ? t('admin.features.unknown_observe') : t('admin.features.unknown_enforce')}
												dot={true}
											/>
										{:else}
											<label
												class="sj-feature-label"
												class:sj-feature-label--disabled={!canEdit}
												for={switchId}
											>{featureDisplayName(tg.key)}</label>
											{#if maturity}
												<span class="sj-feature-state" id={`${switchId}-maturity`}>{maturity}</span>
											{/if}
										{/if}
									</div>
									{#if description}<span class="sj-feature-desc">{description}</span>{/if}
									{#if tg.category === 'unknown'}
										<code class="sj-feature-key">{tg.key}</code>
									{/if}
									<span class="sj-feature-state">
										{t('admin.features.stored_state', {
											state: tg.storedEnabled === null
												? t('admin.features.state_default', { state: stateLabel(tg.defaultEnabled) })
												: stateLabel(tg.storedEnabled)
										})}
									</span>
									{#if tg.storedEnabled === null}
										<span class="sj-feature-state">
											{t('admin.features_review.saved_unknown', { state: stateLabel(tg.defaultEnabled) })}
										</span>
									{/if}
									<span class="sj-feature-state">
										{t('admin.features.gateway_override', {
											state: `${stateLabel(tg.gatewayEffective)} (${tg.gatewaySource})`
										})}
									</span>
									<span class="sj-feature-state">
										{t('admin.features_review.gateway_source_label', {
											label: gatewaySourceLabel(tg.gatewaySource)
										})}
									</span>
									{#if stateRelation(tg) === 'different'}
										<div class="sj-feature-diff">
											<Badge variant="warning" label={t('admin.features_review.state_differs')} />
											<span class="sj-feature-state">
												{t('admin.features_review.difference_reason', {
													label: gatewaySourceLabel(tg.gatewaySource)
												})}
											</span>
										</div>
									{/if}
									{#if tg.category !== 'unknown'}
										<span class="sj-feature-impact">{tg.impact}</span>
										{#if tg.sidecars.length}
											<div class="sj-sidecars">
												{#each tg.sidecars as sidecar (sidecar.name)}
													<Badge
														variant={sidecar.status === 'ready' ? 'success' : sidecar.status === 'unavailable' ? 'warning' : 'neutral'}
														label={t('admin.features.sidecar_status', {
															name: sidecar.name, status: t(`admin.features.readiness_${sidecar.status}`)
														})}
													/>
												{/each}
											</div>
										{/if}
									{/if}
									<details class="sj-feature-tech">
										<summary>{t('admin.features_review.technical_details')}</summary>
										<div class="sj-feature-tech-body">
											<span>{t('admin.features_review.technical_key', { key: tg.key })}</span>
											<span>
												{t('admin.features_review.default_intent', {
													state: stateLabel(tg.defaultEnabled)
												})}
											</span>
										</div>
									</details>
								</div>
								<div class="sj-feature-actions" id={`feature-actions-${tg.key}`}>
									{#if tg.category === 'unknown'}
										<Button
											size="sm"
											variant="secondary"
											onclick={() => openRemove(tg)}
											disabled={!canEdit}
											aria-label={t('admin.features.remove_unknown_named', { key: tg.key })}
										>
											{t('admin.features.remove_unknown')}
										</Button>
									{/if}
									{#if tg.category !== 'unknown'}
										{#key `${tg.key}:${switchRevision}`}
											<Switch
												id={switchId}
												aria-describedby={maturity ? `${switchId}-maturity` : undefined}
												checked={tg.storedEnabled ?? tg.defaultEnabled}
												onchange={() => openToggle(tg)}
												disabled={!canEdit}
											/>
										{/key}
									{/if}
								</div>
							</div>
						{/each}
					</Card>
				</section>
			{/if}
		{/each}
	{/if}
</div>

<Dialog open={!!toggleTarget} title={t('admin.features.update_title')} onClose={toggleBusy ? undefined : closeToggle}>
	{#snippet children()}
		{#if toggleTarget}
			<p>{t('admin.features.update_body', {
				key: toggleTarget.key,
				state: toggleDesired ? t('admin.features.state_on') : t('admin.features.state_off')
			})}</p>
			<p class="sj-review-action" id="feature-toggle-action">{toggleActionLabel()}</p>
			{#each featureOperatorWarnings(toggleTarget, toggleDesired, toggles) as warning}
				{#if warning.kind === 'disconnect'}
					<div class="dialog-warning">{t('admin.features.listener_warning')}</div>
				{:else if warning.kind === 'drain'}
					<div class="dialog-warning">{t('admin.features.drain_warning')}</div>
				{:else if warning.kind === 'dependencies'}
					<div class="dialog-warning">{t('admin.features.dependencies_warning', { keys: warning.keys.join(', ') })}</div>
				{:else if warning.kind === 'confirmation'}
					<div class="dialog-warning">{t('admin.features.security_confirmation_warning')}</div>
				{/if}
			{/each}
			<Input
				label={t('admin.features.audit_reason')}
				bind:value={toggleReason}
				error={toggleReasonError}
				maxlength={1024}
				disabled={toggleBusy}
			/>
			{#if toggleError}<div class="dialog-error" role="alert">{toggleError}</div>{/if}
		{/if}
	{/snippet}
	{#snippet footer()}
		<Button variant="secondary" onclick={closeToggle} disabled={toggleBusy}>{t('common.cancel')}</Button>
		<Button onclick={confirmToggle} disabled={toggleBusy || !canEdit}>
			{#if toggleBusy}<Spinner size={16} label={t('admin.features.saving')} />{/if}
			{toggleActionLabel()}
		</Button>
	{/snippet}
</Dialog>

<Dialog open={!!presetTarget} title={t('admin.features.preset_title', { name: presetTarget })} onClose={presetBusy ? undefined : closePreset}>
	{#snippet children()}
		{#if presetTarget}
			{@const plan = presetPreview ?? presetPlan(presetTarget)}
			{@const projected = presetProjectedRows(plan)}
			<p>{t('admin.features.preset_body', { name: presetTarget })}</p>
			<p class="sj-review-action">{presetActionSummary(plan)}</p>
			<div class="sj-preset-preview">
				<div>
					<strong>{t('admin.features_review.preset_will_enable', { count: String(plan.enable.length) })}</strong>
					{#if plan.enable.length}
						<ul>
							{#each plan.enable as row (row.key)}
								<li>
									<span class="sj-preset-name">{featureDisplayName(row.key)}</span>
									<code class="sj-feature-key">{row.key}</code>
									{#if row.impact}<span class="sj-preset-impact">{row.impact}</span>{/if}
									{#if row.storedEnabled === null}
										<span class="sj-preset-note">{t('admin.features_review.saved_unknown', { state: stateLabel(row.defaultEnabled) })}</span>
									{/if}
									{#each featureOperatorWarnings(row, true, projected) as warning (warning.kind)}
										{#if warning.kind === 'disconnect'}
											<div class="dialog-warning">{t('admin.features.listener_warning')}</div>
										{:else if warning.kind === 'drain'}
											<div class="dialog-warning">{t('admin.features.drain_warning')}</div>
										{:else if warning.kind === 'dependencies'}
											<div class="dialog-warning">{t('admin.features.dependencies_warning', { keys: warning.keys.join(', ') })}</div>
										{:else if warning.kind === 'confirmation'}
											<div class="dialog-warning">{t('admin.features.security_confirmation_warning')}</div>
										{/if}
									{/each}
								</li>
							{/each}
						</ul>
					{:else}
						<p>{t('admin.features_review.preset_none')}</p>
					{/if}
				</div>
				<div>
					<strong>{t('admin.features_review.preset_will_disable', { count: String(plan.disable.length) })}</strong>
					{#if plan.disable.length}
						<ul>
							{#each plan.disable as row (row.key)}
								<li>
									<span class="sj-preset-name">{featureDisplayName(row.key)}</span>
									<code class="sj-feature-key">{row.key}</code>
									{#if row.impact}<span class="sj-preset-impact">{row.impact}</span>{/if}
									{#if row.storedEnabled === null}
										<span class="sj-preset-note">{t('admin.features_review.saved_unknown', { state: stateLabel(row.defaultEnabled) })}</span>
									{/if}
									{#each featureOperatorWarnings(row, false, projected) as warning (warning.kind)}
										{#if warning.kind === 'disconnect'}
											<div class="dialog-warning">{t('admin.features.listener_warning')}</div>
										{:else if warning.kind === 'drain'}
											<div class="dialog-warning">{t('admin.features.drain_warning')}</div>
										{:else if warning.kind === 'dependencies'}
											<div class="dialog-warning">{t('admin.features.dependencies_warning', { keys: warning.keys.join(', ') })}</div>
										{:else if warning.kind === 'confirmation'}
											<div class="dialog-warning">{t('admin.features.security_confirmation_warning')}</div>
										{/if}
									{/each}
								</li>
							{/each}
						</ul>
					{:else}
						<p>{t('admin.features_review.preset_none')}</p>
					{/if}
				</div>
				<div>
					<strong>{t('admin.features_review.preset_unchanged', { count: String(plan.unchanged.length) })}</strong>
					{#if plan.unchanged.length}
						<ul>
							{#each plan.unchanged as row (row.key)}
								<li>
									<span class="sj-preset-name">{featureDisplayName(row.key)}</span>
									<code class="sj-feature-key">{row.key}</code>
									{#if row.storedEnabled === null}
										<span class="sj-preset-note">{t('admin.features_review.saved_unknown', { state: stateLabel(row.defaultEnabled) })}</span>
									{/if}
								</li>
							{/each}
						</ul>
					{:else}
						<p>{t('admin.features_review.preset_none')}</p>
					{/if}
				</div>
			</div>
			<Input
				label={t('admin.features.audit_reason')}
				bind:value={presetReason}
				error={presetReasonError}
				maxlength={1024}
				disabled={presetBusy}
			/>
			{#if presetError}<div class="dialog-error" role="alert">{presetError}</div>{/if}
		{/if}
	{/snippet}
	{#snippet footer()}
		<Button variant="secondary" onclick={closePreset} disabled={presetBusy}>{t('common.cancel')}</Button>
		<Button onclick={confirmPreset} disabled={presetBusy || !canEdit}>
			{#if presetBusy}<Spinner size={16} label={t('admin.features.saving')} />{/if}
			{presetDirectionLabel(presetCurrentPlan())}
		</Button>
	{/snippet}
</Dialog>

<Dialog open={!!removeTarget} title={t('admin.features.remove_title')} onClose={operationBusy ? undefined : closeRemove}>
	{#snippet children()}
		{#if removeTarget}
			<p>{t('admin.features.remove_body', { key: removeTarget.key })}</p>
			<div class="dialog-fields">
				<Input
					id="feature-remove-exact-key"
					label={t('admin.features.exact_key_label', { key: removeTarget.key })}
					bind:value={removeExactKey}
					error={removeKeyError}
					mono={true}
					autocomplete="off"
					disabled={operationBusy}
				/>
				<Input
					label={t('admin.features.audit_reason')}
					bind:value={removeReason}
					error={removeReasonError}
					maxlength={1024}
					disabled={operationBusy}
				/>
			</div>
			{#if removeError}<div class="dialog-error" role="alert">{removeError}</div>{/if}
		{/if}
	{/snippet}
	{#snippet footer()}
		<Button variant="secondary" onclick={closeRemove} disabled={operationBusy}>{t('common.cancel')}</Button>
		{#if removePhase === 'reconcile-failed'}
			<Button variant="secondary" onclick={() => reconcileRemoval()}>{t('admin.features.retry_verify')}</Button>
		{/if}
		<Button variant="danger" onclick={confirmRemove} disabled={operationBusy || !canEdit}>
			{#if operationBusy}<Spinner size={16} label={t('admin.features.saving')} />{/if}
			{t('admin.features.remove_confirm')}
		</Button>
	{/snippet}
</Dialog>

<Dialog open={!!modeTarget} title={t('admin.features.registry_mode')} onClose={operationBusy ? undefined : closeMode}>
	{#snippet children()}
		{#if modeTarget}
			<p>{modeTarget === 'enforce' ? t('admin.features.mode_enforce_body') : t('admin.features.mode_observe_body')}</p>
			<Input
				label={t('admin.features.audit_reason')}
				bind:value={modeReason}
				error={modeReasonError}
				maxlength={1024}
				disabled={operationBusy}
			/>
			{#if modeError}<div class="dialog-error" role="alert">{modeError}</div>{/if}
		{/if}
	{/snippet}
	{#snippet footer()}
		<Button variant="secondary" onclick={closeMode} disabled={operationBusy}>{t('common.cancel')}</Button>
		<Button onclick={confirmMode} disabled={operationBusy || !canEdit}>
			{#if operationBusy}<Spinner size={16} label={t('admin.features.saving')} />{/if}
			{t('common.confirm')}
		</Button>
	{/snippet}
</Dialog>

<style>
	.sj-page {
		max-width: 980px;
	}
	.sj-page-head {
		display: flex;
		align-items: flex-start;
		gap: var(--space-3);
		margin-bottom: var(--space-4);
		flex-wrap: wrap;
	}
	.sj-page-head-left {
		flex: 1 1 260px;
		min-width: 0;
	}
	.sj-registry-mode {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}
	.sj-page-head-left h1 {
		margin: 0;
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
	}
	.sj-page-desc,
	.sj-mode-hint {
		margin: var(--space-1) 0 0;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.sj-mode-hint {
		margin-block-end: var(--space-3);
	}
	.sj-category-links,
	.sj-presets {
		display: flex;
		gap: var(--space-2);
		margin-bottom: var(--space-3);
		flex-wrap: wrap;
	}
	.sj-category-links {
		column-gap: var(--space-4);
		font-size: var(--text-sm);
	}
	.sj-review-toolbar {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		flex-wrap: wrap;
		margin-bottom: var(--space-3);
	}
	.sj-review-search {
		flex: 1 1 240px;
		min-width: 0;
	}
	.sj-review-diff-filter {
		display: flex;
		align-items: center;
		min-height: var(--touch-target-min);
	}
	.sj-review-diff-filter :global([role='switch']),
	.sj-review-diff-filter :global(label),
	.sj-feature-actions :global([role='switch']),
	.sj-feature-actions :global(label) {
		min-height: var(--touch-target-min);
		min-width: var(--touch-target-min);
	}
	.sj-feature-diff {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.sj-feature-tech {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.sj-feature-tech summary {
		display: flex;
		align-items: center;
		min-height: var(--touch-target-min);
		cursor: pointer;
	}
	.sj-feature-tech-body {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		padding-bottom: var(--space-1);
	}
	.sj-review-action {
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		overflow-wrap: break-word;
		word-break: normal;
		hyphens: auto;
	}
	.sj-preset-preview {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		margin-top: var(--space-3);
		max-height: 45vh;
		overflow-y: auto;
	}
	.sj-preset-preview ul {
		margin: var(--space-1) 0 0;
		padding-inline-start: var(--space-4);
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.sj-preset-preview li {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		min-width: 0;
		overflow-wrap: break-word;
		word-break: normal;
		hyphens: auto;
	}
	.sj-preset-preview .dialog-warning {
		margin-top: 0;
	}
	.sj-preset-name {
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.sj-preset-impact,
	.sj-preset-note {
		font-size: var(--text-sm);
		color: var(--text-caption);
		overflow-wrap: break-word;
		word-break: normal;
		hyphens: auto;
	}
	.sj-feature-desc,
	.sj-feature-impact,
	.sj-feature-state,
	.dialog-warning,
	.dialog-error {
		overflow-wrap: break-word;
		word-break: normal;
		hyphens: auto;
	}

	.sj-category-links a:focus-visible {
		outline: 2px solid var(--link);
		outline-offset: 2px;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.sj-category-links a {
			display: inline-flex;
			align-items: center;
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
			padding-inline: var(--space-2);
			max-width: 100%;
			overflow-wrap: anywhere;
		}
	}

	@media (forced-colors: active) {
		.sj-category-links a:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
	h2 {
		margin: var(--space-4) 0 var(--space-2);
		font-size: var(--text-lg);
		color: var(--text-primary);
	}
	.sj-sidecars {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1);
	}
	.sj-feature-impact {
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.sj-feature-row {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-3) var(--space-4);
		border-bottom: 1px solid var(--border-subtle);
	}
	.sj-feature-row--unknown {
		background: var(--warning-bg);
		align-items: stretch;
		flex-direction: column;
	}
	.sj-feature-row--unknown .sj-feature-actions {
		justify-content: flex-start;
		flex-wrap: wrap;
	}
	.sj-feature-row:last-child {
		border-bottom: none;
	}
	.sj-feature-info {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.sj-feature-heading {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		min-width: 0;
	}
	.sj-feature-label {
		display: inline-flex;
		align-items: center;
		min-height: var(--touch-target-min);
		min-width: var(--touch-target-min);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		text-transform: capitalize;
		overflow-wrap: anywhere;
		cursor: pointer;
	}
	.sj-feature-label--disabled {
		cursor: not-allowed;
	}
	.sj-feature-desc,
	.sj-feature-state {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.sj-feature-key {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.sj-feature-actions {
		display: flex;
		align-items: center;
		justify-content: flex-end;
		flex-wrap: wrap;
		gap: var(--space-2);
		flex: 0 0 auto;
		min-width: 0;
	}
	.alert,
	.dialog-warning,
	.dialog-error {
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
	}
	.alert {
		margin-bottom: var(--space-3);
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}
	.alert-danger,
	.dialog-error {
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-fg);
	}
	.alert-warning,
	.dialog-warning {
		background: var(--warning-bg);
		color: var(--warning-fg);
		border: 1px solid var(--warning-fg);
	}
	.dialog-fields {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		margin-top: var(--space-3);
	}
	.dialog-warning,
	.dialog-error {
		margin-top: var(--space-3);
	}

	@media (max-width: 768px) {
		.sj-feature-row {
			align-items: stretch;
			flex-direction: column;
		}
		.sj-feature-actions {
			align-items: stretch;
			flex-direction: column;
		}
		.sj-feature-actions :global(.sj-btn) {
			width: 100%;
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-feature-row {
			scroll-behavior: auto;
		}
	}
</style>

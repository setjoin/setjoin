<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { parseAdminId } from '../../adminId';
	import { parseAdminTimestamp } from '../../adminTimestamp';
	import {
		adminFeatureSet,
		adminOfficeActivateProvider,
		adminOfficeConfigureProvider,
		adminOfficeGet,
		adminOfficeQualifyProvider,
		adminOfficeRemoveProvider,
		type OfficeAdminState,
		type OfficeProviderPolicy
	} from '$lib/admin/client';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { localeCode, t } from '$lib/i18n';
	import { Badge, Button, Card, Dialog, EmptyState, Input, Spinner, showToast } from '$lib/components/ui';

	let officeState = $state<OfficeAdminState | null>(null);
	let loading = $state(true);
	let error = $state('');
	let saving = $state(false);
	let wizard = $state(false);
	let step = $state(1);
	let qualificationTarget = $state<{ providerId: string; generation: number } | null>(null);
	type OfficeQualification = OfficeAdminState['qualifications'][number];
	type ActivationTarget = { provider: OfficeProviderPolicy; qualification: OfficeQualification };
	let discoveryUrl = $state('');
	let wopiBaseUrl = $state('');
	let editorUrl = $state('');
	let buildId = $state('');
	let allowHosts = $state('');
	let allowCidrs = $state('');
	let reason = $state('');
	let receiptId = $state('');
	let mutationError = $state('');
	let activating = $state<ActivationTarget | null>(null);
	let removing = $state<OfficeProviderPolicy | null>(null);
	let featureChange = $state<{ key: string; enabled: boolean; label: string } | null>(null);
	let canManage = $derived(hasPermission($adminPermissions, 'office.manage'));
	let canConfigureFeatures = $derived(hasPermission($adminPermissions, 'system.config'));
	let prevKey = '';
	$effect(() => {
		const key = `${canManage}:${canConfigureFeatures}`;
		if (key === prevKey) return;
		prevKey = key;
		if (!canManage) {
			wizard = false;
			activating = null;
			removing = null;
		}
		if (!canConfigureFeatures) featureChange = null;
	});
	let wizardSteps = $derived([
		{ number: 1, label: t('admin.office.step_name_endpoints') },
		{ number: 2, label: t('admin.office.step_name_trust') },
		{ number: 3, label: t('admin.office.step_name_review') },
		{ number: 4, label: t('admin.office.step_name_qualification') },
		{ number: 5, label: t('admin.office.step_name_finish') }
	]);
	let featureControls = $derived([
		{ key: 'feature.office_editing', label: t('admin.office.web_editing'), on: officeState?.features.officeEditing ?? false },
		{ key: 'feature.office_local_open', label: t('admin.office.local_open'), on: officeState?.features.officeLocalOpen ?? false }
	]);
	const ACTIVATION_SCOPE = { type: 'all' } as const;
	const MAX_TIMER_DELAY_MS = 2_147_483_647;
	let nowMs = $state(Date.now());
	let nextQualificationExpiry = $derived.by(() => {
		let earliest: number | null = null;
		for (const qualification of officeState?.qualifications ?? []) {
			const expiresAt = parseAdminTimestamp(qualification.expiresAt);
			if (!Number.isFinite(expiresAt) || expiresAt <= nowMs) continue;
			if (earliest === null || expiresAt < earliest) earliest = expiresAt;
		}
		return earliest;
	});

	$effect(() => {
		const expiresAt = nextQualificationExpiry;
		if (expiresAt === null) return;
		let timer: ReturnType<typeof setTimeout> | null = null;
		let cancelled = false;
		const schedule = () => {
			if (cancelled) return;
			const remaining = expiresAt - Date.now();
			if (remaining <= 0) {
				nowMs = Date.now();
				return;
			}
			timer = setTimeout(() => {
				if (cancelled) return;
				const current = Date.now();
				nowMs = current;
				if (current < expiresAt) schedule();
			}, Math.min(remaining, MAX_TIMER_DELAY_MS));
		};
		schedule();
		return () => {
			cancelled = true;
			if (timer !== null) clearTimeout(timer);
		};
	});

	function currentTime(): number {
		return Math.max(nowMs, Date.now());
	}

	let activationAssessment = $derived(
		activating ? assessQualification(activating.provider) : null
	);

	function isAllSessionScope(scope: unknown): boolean {
		if (typeof scope !== 'object' || scope === null || Array.isArray(scope)) return false;
		const entries = Object.entries(scope as Record<string, unknown>);
		return entries.length === 1 && entries[0][0] === 'type' && entries[0][1] === ACTIVATION_SCOPE.type;
	}

	function message(value: unknown, fallback: string): string {
		return value instanceof Error ? value.message : fallback;
	}

	let loadRequest = 0;

	async function load(): Promise<boolean> {
		const request = ++loadRequest;
		loading = true;
		error = '';
		try {
			const next = await adminOfficeGet();
			if (request !== loadRequest) return false;
			officeState = next;
			return true;
		} catch (loadError) {
			if (request !== loadRequest) return false;
			error = message(loadError, t('admin.office.load_failed'));
			return false;
		} finally {
			if (request === loadRequest) loading = false;
		}
	}

	function openWizard(existing?: OfficeProviderPolicy): void {
		qualificationTarget = existing ? { providerId: existing.providerId, generation: existing.generation } : null;
		step = 1;
		wizard = true;
		mutationError = '';
		reason = '';
		receiptId = '';
		discoveryUrl = existing?.proofDiscoveryUrl ?? '';
		wopiBaseUrl = existing?.wopiPublicBaseUrl ?? '';
		editorUrl = existing?.editorUrl ?? '';
		buildId = existing?.buildId ?? '';
		allowHosts = '';
		allowCidrs = '';
	}

	async function configure(): Promise<void> {
		if (!canManage || saving) return;
		if (!reason.trim()) {
			mutationError = t('admin.office.reason_required');
			return;
		}
		saving = true;
		mutationError = '';
		try {
			const configured = await adminOfficeConfigureProvider('collabora', {
				expectedGeneration: qualificationTarget?.generation ?? 0,
				profile: 'existing-provider',
				entitlementState: 'unknown',
				buildId: buildId.trim() || null,
				proofDiscoveryUrl: discoveryUrl,
				wopiPublicBaseUrl: wopiBaseUrl,
				editorUrl,
				privateAllowHosts: allowHosts.split(',').map((value) => value.trim()).filter(Boolean),
				privateAllowCidrs: allowCidrs.split(',').map((value) => value.trim()).filter(Boolean)
			}, reason.trim());
			qualificationTarget = { providerId: configured.providerId, generation: configured.generation };
			await load();
			step = 3;
		} catch (configureError) {
			mutationError = message(configureError, t('admin.office.save_failed'));
		} finally {
			saving = false;
		}
	}

	async function qualify(): Promise<void> {
		if (!canManage || saving || !qualificationTarget) return;
		const target = qualificationTarget;
		const syntheticReceiptId = parseAdminId(receiptId);
		if (syntheticReceiptId === null || !reason.trim()) {
			mutationError = t('admin.office.receipt_required');
			return;
		}
		saving = true;
		mutationError = '';
		try {
			const qualified = await adminOfficeQualifyProvider(
				target.providerId,
				{ expectedGeneration: target.generation, syntheticReceiptId },
				reason.trim()
			);
			const loaded = await load();
			// Only present the "qualification complete" state once a fresh read
			// confirms the returned qualification is the passed one. A failed
			// reload or an unrelated record must not advance to the finish step.
			const confirmed = loaded && (officeState?.providers ?? []).some((candidate) =>
				candidate.providerId === target.providerId &&
				candidate.generation === target.generation &&
				candidate.routeState === 'connected_inactive' &&
				candidate.activeQualificationId === qualified.qualificationId &&
				assessQualification(candidate).state === 'passed'
			);
			if (!confirmed) {
				// Keep the failure visible inside the open wizard dialog instead of
				// hiding it behind the modal scrim at page level.
				mutationError = error || t('admin.office.qualify_unconfirmed');
				return;
			}
			step = 5;
		} catch (qualifyError) {
			mutationError = message(qualifyError, t('admin.office.qualify_failed'));
		} finally {
			saving = false;
		}
	}

	function closeActivation(): void {
		if (saving) return;
		activating = null;
		mutationError = '';
		reason = '';
	}

	async function activate(): Promise<void> {
		if (!canManage || saving || !activating) return;
		const target = activating;
		if (!reason.trim()) {
			mutationError = t('admin.office.reason_required');
			return;
		}
		const eligibilityError = activationEligibilityError(target);
		if (eligibilityError) {
			nowMs = currentTime();
			mutationError = eligibilityError;
			return;
		}
		saving = true;
		mutationError = '';
		try {
			const activated = await adminOfficeActivateProvider(
				target.provider.providerId,
				{
					expectedGeneration: target.provider.generation,
					qualificationId: target.qualification.qualificationId,
					scope: { ...ACTIVATION_SCOPE }
				},
				reason.trim()
			);
			const scopeConfirmed = isAllSessionScope(activated.scope);
			activating = null;
			const refreshed = await load();
			if (!refreshed) {
				// A superseded or failed read cannot confirm routing; keep the
				// honest error visible instead of claiming completion.
				if (!error) {
					error = t(scopeConfirmed ? 'admin.office.activate_unconfirmed' : 'admin.office.activate_scope_mismatch');
				}
				return;
			}
			// A server-accepted activation is only reported as success when the
			// returned scope confirms all sessions and the reloaded state shows the
			// same provider routing at the generation and configuration digest that
			// were activated. A failed, superseded, mismatched or differently scoped
			// activation keeps an honest partial-outcome error instead of a full
			// success receipt.
			const expectedGeneration = target.provider.generation + 1;
			const accepted =
				scopeConfirmed &&
				activated.providerId === target.provider.providerId &&
				activated.qualificationId === target.qualification.qualificationId &&
				activated.routeState === 'active_for_scope' &&
				activated.generation === expectedGeneration;
			const active =
				accepted &&
				(officeState?.providers ?? []).some((candidate) =>
					candidate.providerId === target.provider.providerId &&
					candidate.routeState === 'active_for_scope' &&
					candidate.activeQualificationId === target.qualification.qualificationId &&
					candidate.generation === expectedGeneration &&
					candidate.configSha256 === target.provider.configSha256
				);
			if (active) showToast(t('admin.office.activated'));
			else if (!scopeConfirmed) error = t('admin.office.activate_scope_mismatch');
			else if (!error) error = t('admin.office.activate_unconfirmed');
		} catch (activateError) {
			mutationError = message(activateError, t('admin.office.activate_failed'));
		} finally {
			saving = false;
		}
	}

	async function removeProvider(): Promise<void> {
		if (!canManage || saving || !removing || !reason.trim()) return;
		saving = true;
		try {
			await adminOfficeRemoveProvider(removing.providerId, reason.trim());
			removing = null;
			await load();
		} catch (removeError) {
			mutationError = message(removeError, t('admin.office.remove_failed'));
		} finally {
			saving = false;
		}
	}

	function setFeature(key: string, enabled: boolean, label: string): void {
		featureChange = { key, enabled, label };
		reason = '';
		mutationError = '';
	}

	async function saveFeature(): Promise<void> {
		if (!canConfigureFeatures || saving || !featureChange) return;
		if (!reason.trim()) {
			mutationError = t('admin.office.reason_required');
			return;
		}
		saving = true;
		mutationError = '';
		try {
			await adminFeatureSet(featureChange.key, featureChange.enabled, reason.trim());
			featureChange = null;
			await load();
		} catch (featureError) {
			mutationError = message(featureError, t('admin.office.save_failed'));
		} finally {
			saving = false;
		}
	}

	type QualificationView = 'passed' | 'failed' | 'expired' | 'stale' | 'pending' | 'none';

	function assessQualification(candidate: OfficeProviderPolicy): {
		state: QualificationView;
		qualification?: OfficeAdminState['qualifications'][number];
	} {
		const candidates = (officeState?.qualifications ?? []).filter(
			(qualification) =>
				qualification.providerId === candidate.providerId &&
				qualification.providerGeneration === candidate.generation &&
				qualification.configSha256 === candidate.configSha256
		);
		const active = candidate.activeQualificationId
			? candidates.find((qualification) => qualification.qualificationId === candidate.activeQualificationId)
			: undefined;
		if (active) {
			if (active.status === 'failed') return { state: 'failed' };
			if (active.status === 'expired') return { state: 'expired' };
			const expiresAt = parseAdminTimestamp(active.expiresAt);
			if (!Number.isFinite(expiresAt) || expiresAt <= currentTime()) {
				return { state: 'expired' };
			}
			if (active.status !== 'passed') return { state: 'pending' };
			// Mirrors office_provider_activate: only the provider's active qualification,
			// still passed and unexpired for the current generation/config digest, is usable.
			return { state: 'passed', qualification: active };
		}
		let latest: OfficeQualification | undefined;
		let latestTime = Number.NEGATIVE_INFINITY;
		for (const qualification of candidates) {
			const createdAt = parseAdminTimestamp(qualification.createdAt);
			if (createdAt > latestTime) {
				latest = qualification;
				latestTime = createdAt;
			}
		}
		if (!latest) return { state: 'none' };
		if (latest.status === 'failed') return { state: 'failed' };
		if (latest.status === 'expired') return { state: 'expired' };
		const expiresAt = parseAdminTimestamp(latest.expiresAt);
		if (!Number.isFinite(expiresAt) || expiresAt <= currentTime()) {
			return { state: 'expired' };
		}
		if (latest.status !== 'passed') return { state: 'pending' };
		// A passed record that is not the provider's active qualification must not
		// offer activation: the server rejects it with BZ324.
		return { state: 'stale' };
	}

	function activationEligibilityError(target: ActivationTarget): string {
		const current = (officeState?.providers ?? []).find(
			(candidate) => candidate.providerId === target.provider.providerId
		);
		if (!current || current.routeState === 'active_for_scope') {
			return t('admin.office.qualification_stale');
		}
		const assessment = assessQualification(current);
		if (assessment.state !== 'passed' || !assessment.qualification) {
			switch (assessment.state) {
				case 'expired':
					return t('admin.office.qualification_expired');
				case 'failed':
					return t('admin.office.qualification_failed');
				case 'pending':
					return t('admin.office.qualification_pending');
				case 'none':
					return t('admin.office.not_qualified');
				default:
					return t('admin.office.qualification_stale');
			}
		}
		const qualification = assessment.qualification;
		const expiresAt = parseAdminTimestamp(qualification.expiresAt);
		const stillEligible =
			qualification.qualificationId === target.qualification.qualificationId &&
			qualification.providerId === target.provider.providerId &&
			qualification.providerGeneration === target.provider.generation &&
			qualification.providerGeneration === current.generation &&
			qualification.configSha256 === target.provider.configSha256 &&
			qualification.configSha256 === target.qualification.configSha256 &&
			current.generation === target.provider.generation &&
			current.configSha256 === target.provider.configSha256 &&
			qualification.status === 'passed' &&
			Number.isFinite(expiresAt) &&
			expiresAt > currentTime();
		if (stillEligible) return '';
		if (qualification.status !== 'passed') return t('admin.office.qualification_failed');
		if (!Number.isFinite(expiresAt) || expiresAt <= currentTime()) {
			return t('admin.office.qualification_expired');
		}
		return t('admin.office.qualification_stale');
	}

	function qualificationStatusLabel(state: QualificationView): string {
		switch (state) {
			case 'passed':
				return t('admin.office.qualification_passed');
			case 'failed':
				return t('admin.office.qualification_failed');
			case 'expired':
				return t('admin.office.qualification_expired');
			case 'stale':
				return t('admin.office.qualification_stale');
			case 'pending':
				return t('admin.office.qualification_pending');
			default:
				return t('admin.office.not_qualified');
		}
	}

	function qualificationLabel(candidate: OfficeProviderPolicy): string {
		return qualificationStatusLabel(assessQualification(candidate).state);
	}

	function formatExpiry(value: string | undefined): string {
		if (!value) return '';
		const parsed = Date.parse(value);
		return Number.isFinite(parsed)
			? new Intl.DateTimeFormat(localeCode(), {
					year: 'numeric',
					month: 'short',
					day: 'numeric',
					hour: '2-digit',
					minute: '2-digit',
					hour12: false
				}).format(new Date(parsed))
			: value;
	}

	function reviewedValue(value: string): string {
		return value.trim() || t('admin.office.review_none');
	}

	function openActivation(candidate: OfficeProviderPolicy): void {
		const assessment = assessQualification(candidate);
		if (assessment.state !== 'passed' || !assessment.qualification || candidate.routeState === 'active_for_scope') {
			return;
		}
		activating = { provider: candidate, qualification: assessment.qualification };
		reason = '';
		mutationError = '';
	}

	onMount(() => void load());
</script>

<div class="office-page">
	<header class="page-head"><div><h1>{t('admin.office.title')}</h1><p>{t('admin.office.subtitle')}</p></div><Button variant="ghost" size="sm" onclick={load}>{t('admin.common.refresh')}</Button></header>
	{#if error}<div class="sj-alert sj-alert--danger" role="alert">{error}</div>{/if}
	{#if !canManage}<div class="sj-alert sj-alert--info" role="status">{t('admin.office.view_only')}</div>{/if}
	{#if loading && !officeState}<Spinner label={t('common.loading')} />{:else if officeState}
		{@const current = officeState}
		<section><h2>{t('admin.office.availability')}</h2><Card>{#snippet children()}<div class="status-row"><div><strong>{current.providers.some(p => p.routeState === 'active_for_scope') ? t('admin.office.available') : t('admin.office.preview_only')}</strong><p>{t('admin.office.drive_authority')}</p></div><Badge variant={current.providers.some(p => p.routeState === 'active_for_scope') ? 'success' : 'neutral'} label={current.providers.some(p => p.routeState === 'active_for_scope') ? t('admin.office.active') : t('admin.office.inactive')} dot={true} /></div>{/snippet}</Card></section>
		<section><div class="section-head"><div><h2>{t('admin.office.providers')}</h2><p>{t('admin.office.providers_help')}</p></div>{#if canManage}<div class="actions"><Button size="sm" variant="primary" onclick={() => openWizard()}>{t('admin.office.connect_existing')}</Button></div>{/if}</div>
		{#if officeState.providers.length === 0}<EmptyState title={t('admin.office.empty')} />{:else}<div class="provider-list">{#each officeState.providers as p (p.providerId)}<Card>{#snippet children()}<div class="status-row"><div><h3>{p.providerId}</h3><p>{p.buildId ?? t('admin.office.build_unknown')}</p></div><Badge variant={p.routeState === 'active_for_scope' ? 'success' : 'neutral'} label={p.routeState} dot={true} /></div><dl><div><dt>{t('admin.office.generation')}</dt><dd>{p.generation}</dd></div><div><dt>{t('admin.office.qualification')}</dt><dd>{qualificationLabel(p)}</dd></div><div><dt>{t('admin.office.config_digest')}</dt><dd class="mono">{p.configSha256}</dd></div></dl>{#if canManage}<div class="actions"><Button size="sm" variant="secondary" onclick={() => openWizard(p)}>{t('admin.office.configure')}</Button>{#if assessQualification(p).state === 'passed' && p.routeState !== 'active_for_scope'}<Button size="sm" variant="primary" onclick={() => openActivation(p)}>{t('admin.office.activate')}</Button>{/if}<Button size="sm" variant="danger" onclick={() => { removing = p; reason = ''; mutationError = ''; }}>{t('admin.office.remove')}</Button></div>{/if}{/snippet}</Card>{/each}</div>{/if}</section>
		<section><h2>{t('admin.office.release_controls')}</h2>{#if !canConfigureFeatures}<div class="sj-alert sj-alert--info" role="status">{t('admin.office.feature_view_only')}</div>{/if}<div class="flag-grid">{#each featureControls as f}<Card>{#snippet children()}<div class="status-row"><span>{f.label}</span><Badge variant={f.on?'success':'neutral'} label={f.on?t('admin.office.on'):t('admin.office.off')} /></div>{#if canConfigureFeatures}<Button size="sm" variant="secondary" onclick={() => setFeature(f.key,!f.on,f.label)}>{f.on?t('admin.office.disable_feature'):t('admin.office.enable_feature')}</Button>{/if}{/snippet}</Card>{/each}</div></section>
	{/if}
</div>

<Dialog open={wizard} title={t('admin.office.connect_title')} onClose={saving ? undefined : () => (wizard=false)}>{#snippet children()}<div class="dialog-body"><ol class="steps" aria-label={t('admin.office.wizard_progress')}>{#each wizardSteps as item}<li class:current={step===item.number} aria-current={step===item.number?'step':undefined}><span>{item.number}</span><small>{item.label}</small></li>{/each}</ol>{#if step===1}<h3>{t('admin.office.step_name_endpoints')}</h3><p>{t('admin.office.step_endpoint')}</p><Input label={t('admin.office.proof_discovery_url')} bind:value={discoveryUrl} /><Input label={t('admin.office.wopi_public_base_url')} bind:value={wopiBaseUrl} /><Input label={t('admin.office.editor_url')} bind:value={editorUrl} /><Input label={t('admin.office.build_id')} bind:value={buildId} />{:else if step===2}<h3>{t('admin.office.step_name_trust')}</h3><p>{t('admin.office.step_trust')}</p><Input label={t('admin.office.private_allow_hosts')} bind:value={allowHosts} /><Input label={t('admin.office.private_allow_cidrs')} bind:value={allowCidrs} /><Input label={t('admin.office.audit_reason')} bind:value={reason} required={true} />{#if qualificationTarget}<p class="sj-hint">{t('admin.office.edit_allow_hint')}</p>{/if}<div class="office-review" role="group" aria-labelledby="office-save-review-title"><strong id="office-save-review-title">{t('admin.office.save_review_title')}</strong><p>{t('admin.office.save_review_note')}</p><dl class="activation-target" aria-label={t('admin.office.save_review_title')}><div><dt>{t('admin.office.target_provider')}</dt><dd>collabora</dd></div><div><dt>{t('admin.office.proof_discovery_url')}</dt><dd>{reviewedValue(discoveryUrl)}</dd></div><div><dt>{t('admin.office.wopi_public_base_url')}</dt><dd>{reviewedValue(wopiBaseUrl)}</dd></div><div><dt>{t('admin.office.editor_url')}</dt><dd>{reviewedValue(editorUrl)}</dd></div><div><dt>{t('admin.office.build_id')}</dt><dd>{buildId.trim() || t('admin.office.build_unknown')}</dd></div><div><dt>{t('admin.office.private_allow_hosts')}</dt><dd>{reviewedValue(allowHosts)}</dd></div><div><dt>{t('admin.office.private_allow_cidrs')}</dt><dd>{reviewedValue(allowCidrs)}</dd></div><div><dt>{t('admin.office.audit_reason')}</dt><dd>{reviewedValue(reason)}</dd></div></dl></div>{:else if step===3}<h3>{t('admin.office.step_name_review')}</h3><p>{t('admin.office.step_discovery')}</p><dl><div><dt>Discovery</dt><dd>{discoveryUrl}</dd></div><div><dt>WOPI</dt><dd>{wopiBaseUrl}</dd></div></dl>{:else if step===4}<h3>{t('admin.office.step_name_qualification')}</h3><p>{t('admin.office.step_save')}</p><div class="sj-alert sj-alert--info" role="status">{t('admin.office.synthetic_explanation')}</div><Input label={t('admin.office.synthetic_receipt')} bind:value={receiptId} /><Input label={t('admin.office.audit_reason')} bind:value={reason} required={true} />{:else}<h3>{t('admin.office.step_name_finish')}</h3><p>{t('admin.office.step_route')}</p><div class="sj-alert sj-alert--success" role="status"><strong>{t('admin.office.qualification_complete')}</strong><p>{t('admin.office.qualified_inactive')}</p></div>{/if}{#if mutationError}<div class="sj-alert sj-alert--danger" role="alert">{mutationError}</div>{/if}</div>{/snippet}{#snippet footer()}<div class="dialog-actions"><Button variant="ghost" onclick={() => (wizard=false)} disabled={saving}>{t('common.cancel')}</Button>{#if step===2}
	<Button variant="ghost" onclick={() => (step = 1)} disabled={saving}>{t('common.back')}</Button>
{/if}{#if step===1}<Button variant="primary" onclick={() => (step=2)}>{t('onboarding.next')}</Button>{:else if step===2}<Button variant="primary" onclick={configure} disabled={saving}>{t('admin.office.save_configuration')}</Button>{:else if step===3}<Button variant="primary" onclick={() => (step=4)}>{t('onboarding.next')}</Button>{:else if step===4}<Button variant="primary" onclick={qualify} disabled={saving}>{t('admin.office.qualify')}</Button>{:else}<Button variant="primary" onclick={() => (wizard=false)}>{t('onboarding.done')}</Button>{/if}</div>{/snippet}</Dialog>

<Dialog open={!!activating} title={t('admin.office.activate_title')} onClose={saving ? undefined : closeActivation}>{#snippet children()}<div class="dialog-body"><p>{t('admin.office.activate_warning')}</p><dl class="activation-target" aria-label={t('admin.office.activation_target')}><div><dt>{t('admin.office.target_provider')}</dt><dd>{activating?.provider.providerId ?? ''}</dd></div><div><dt>{t('admin.office.build_id')}</dt><dd>{activating?.provider.buildId || t('admin.office.build_unknown')}</dd></div><div><dt>{t('admin.office.qualification')}</dt><dd>{activationAssessment ? qualificationStatusLabel(activationAssessment.state) : ''}</dd></div><div><dt>{t('admin.office.qualification_id')}</dt><dd class="mono">{activating?.qualification.qualificationId ?? ''}</dd></div><div><dt>{t('admin.office.qualification_expires')}</dt><dd><time datetime={activating?.qualification.expiresAt}>{formatExpiry(activating?.qualification.expiresAt)}</time></dd></div><div><dt>{t('admin.office.activation_scope')}</dt><dd>{t('admin.office.scope_all')}</dd></div></dl><p>{t('admin.office.activation_conditions')}</p><Input label={t('admin.office.audit_reason')} bind:value={reason} required={true} />{#if mutationError}<div class="sj-alert sj-alert--danger" role="alert">{mutationError}</div>{/if}</div>{/snippet}{#snippet footer()}<div class="dialog-actions"><Button variant="ghost" onclick={closeActivation} disabled={saving}>{t('common.cancel')}</Button><Button variant="primary" onclick={activate} disabled={saving || activationAssessment?.state !== 'passed'}>{t('admin.office.activate')}</Button></div>{/snippet}</Dialog>
<Dialog open={!!removing} title={t('admin.office.remove_title')} onClose={saving ? undefined : () => { removing = null; mutationError = ''; }}>{#snippet children()}<div class="dialog-body"><p>{t('admin.office.remove_body',{provider:removing?.providerId??''})}</p><Input label={t('admin.office.audit_reason')} bind:value={reason} required={true} />{#if mutationError}<div class="sj-alert sj-alert--danger" role="alert">{mutationError}</div>{/if}</div>{/snippet}{#snippet footer()}<div class="dialog-actions"><Button variant="ghost" onclick={() => { removing = null; mutationError = ''; }} disabled={saving}>{t('common.cancel')}</Button><Button variant="danger" onclick={removeProvider} disabled={saving||!reason.trim()}>{t('admin.office.remove')}</Button></div>{/snippet}</Dialog>
<Dialog open={!!featureChange} title={t('admin.office.release_controls')} onClose={saving ? undefined : () => (featureChange=null)}>{#snippet children()}<div class="dialog-body"><p>{featureChange?.label}</p><Input label={t('admin.office.audit_reason')} bind:value={reason} required={true} />{#if mutationError}<div class="sj-alert sj-alert--danger" role="alert">{mutationError}</div>{/if}</div>{/snippet}{#snippet footer()}<div class="dialog-actions"><Button variant="ghost" onclick={() => (featureChange=null)} disabled={saving}>{t('common.cancel')}</Button><Button variant="primary" onclick={saveFeature} disabled={saving||!reason.trim()}>{featureChange?.enabled?t('admin.office.enable_feature'):t('admin.office.disable_feature')}</Button></div>{/snippet}</Dialog>

<style>
	.activation-target {
		display: grid;
		grid-template-columns: 1fr;
		gap: var(--space-2);
		margin: 0;
		overflow-wrap: anywhere;
	}
	.activation-target dt { color: var(--text-secondary); }
	.activation-target dd { margin: 0; font-weight: var(--weight-medium); }
	.office-review {
		display: grid;
		gap: var(--space-2);
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		overflow-wrap: anywhere;
	}
	.office-review p { margin: 0; }
	.dialog-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: var(--space-2); min-width: 0; width: 100%; }
	.office-page{max-width:1040px}.page-head,.section-head,.status-row,.actions{display:flex;align-items:center;justify-content:space-between;gap:var(--space-3)}.status-row,.actions{flex-wrap:wrap}.status-row>div,.status-row>span{min-width:0;overflow-wrap:anywhere}.page-head p,.section-head p,.status-row p{color:var(--text-secondary);margin:var(--space-1) 0 0}section{margin-top:var(--space-7)}.provider-list{display:grid;gap:var(--space-4)}h3{margin:0;overflow-wrap:anywhere}.flag-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--space-3);margin-top:var(--space-3)}dl{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:var(--space-3)}dt{color:var(--text-secondary);font-size:var(--text-sm)}dd{margin:var(--space-1) 0 0;overflow-wrap:anywhere}.mono{font-family:var(--font-mono);font-size:var(--text-xs)}.dialog-body{display:grid;gap:var(--space-4);width:min(600px,80vw)}.dialog-body>.sj-alert p{margin:var(--space-1) 0 0}.steps{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));list-style:none;padding:0;margin:0}.steps li{display:grid;gap:var(--space-1);text-align:center;border-top:2px solid var(--border-subtle);padding-top:var(--space-2);color:var(--text-secondary)}.steps li.current{border-color:var(--accent);color:var(--text-primary);font-weight:700}.steps small{font-size:var(--text-xs)}

@media(max-width:760px){.page-head,.section-head{align-items:flex-start;flex-direction:column}.flag-grid,dl{grid-template-columns:1fr}.actions{flex-wrap:wrap}.dialog-body{width:min(520px,78vw)}.steps small{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap;border:0}.steps li.current small{position:static;width:auto;height:auto;margin:0;overflow:visible;clip-path:none;white-space:normal}}
</style>

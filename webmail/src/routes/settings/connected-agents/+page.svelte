<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { goto } from '$app/navigation';
	import {
		authenticated,
		authGeneration,
		authIdentity,
		authInitializing,
		fetchPasskeyCredentials,
		user,
	} from '$lib/stores/auth';
	import { effectiveCaps } from '$lib/stores/session';
	import { agentPendingStore } from '$lib/stores/agentPending.svelte';
	import {
		EDGE_DEFAULT_ALLOW_STATUSES,
		createEdgeClient,
		toEdgeProblemError,
		type components,
	} from '$lib/edge/client';
	import MfaReauthHandoff, { type ReauthProofMethod } from '$lib/components/MfaReauthHandoff.svelte';
	import Icon from '$lib/components/Icon.svelte';
	import {
		Badge,
		Button,
		Card,
		Checkbox,
		Dialog,
		EmptyState,
		Input,
		ListSkeleton,
		Select,
		Toast,
		showToast,
	} from '$lib/components/ui';
	import { formatDateTime, locale, t } from '$lib/i18n';
	import { AGENT_SCOPES, agentScopeLabelKey } from '$lib/agent/scopes';
	import type { GrantNarrowing } from '$lib/rules/mcpRuleProposalBridge';
	import { confirmedNarrowing, previewRuleProposal, reviewGrant, type SmartRulesReview } from './smartRulesReview';
	import { reviewCopy } from './reviewCopy';
	import { validate, required, maxLength, normalize } from '$lib/validation';

	// Independent, default-off Stage 0 input. Never infer review authority
	// from agentAccess, pending payloads or the recent activity table.
	let { smartRules }: { smartRules?: SmartRulesReview } = $props();
	const copy = $derived(reviewCopy[$locale]);

	type AgentGrantSummary = components['schemas']['Agent.AgentGrantSummary'];
	type AgentPolicySummary = components['schemas']['Agent.AgentPolicySummary'];
	type AgentAuditEntry = components['schemas']['Agent.AgentAuditEntry'];

	const DEFAULT_AVAILABLE_SCOPES = AGENT_SCOPES;

	const TTL_PRESETS = [86400, 604800, 2592000, 7776000] as const;

	const edge = createEdgeClient({
		loginRedirect: null,
		allowStatuses: [...EDGE_DEFAULT_ALLOW_STATUSES, 403],
	});

	const accountIdentity = $derived($user ? authIdentity($user) : null);
	const entitled = $derived(!!accountIdentity && $authenticated && $user?.accountType !== 'guest' && $effectiveCaps.agentAccess);
	const enabled = $derived(entitled && !$authInitializing);

	let grants = $state<AgentGrantSummary[]>([]);
	let policy = $state<AgentPolicySummary | null>(null);
	let auditEntries = $state<AgentAuditEntry[]>([]);
	let loading = $state(false);
	let loadError = $state<string | null>(null);
	let serverDisabled = $state(false);
	// Personal activity is loaded and retried independently of grants. Only a
	// completed successful read may show the empty state; a failed refresh keeps
	// the last good rows and the time they were last read.
	let auditLoading = $state(false);
	let auditError = $state<string | null>(null);
	let auditLoaded = $state(false);
	let lastAuditSuccessAt = $state<string | null>(null);

	// Grant creation form state (read-only defaults, allowDelegatedMailboxes opt-in false)
	let grantName = $state('');
	let grantNameError = $state<string | undefined>(undefined);
	let selectedScopes = $state<string[]>(DEFAULT_AVAILABLE_SCOPES.filter((s) => s.endsWith(':read')));
	let scopesTouched = $state(false);
	let allowDelegatedMailboxes = $state(false);
	let ttlSecondsStr = $state('2592000');
	let creating = $state(false);
	let formError = $state<string | null>(null);

	// Step-up handoff + one-time token reveal (fenced by pageGeneration)
	let uvPasskeyEnrolled = $state(false);
	let reauthOpen = $state(false);
	let createdToken = $state<string | null>(null);
	let createdGrantName = $state('');
	let tokenCopyState = $state<'idle' | 'copied' | 'failed'>('idle');
	let tokenCopyAttempt = 0;

	// Non-native Edit / Widen Dialog state (step-up via agent.grant.widen)
	let editTarget = $state<AgentGrantSummary | null>(null);
	let editName = $state('');
	let editNameError = $state<string | undefined>(undefined);
	let editScopes = $state<string[]>([]);
	let editAllowDelegated = $state(false);
	let editSaving = $state(false);
	let editError = $state<string | null>(null);
	let editReauthOpen = $state(false);

	// Non-native revoke confirmation Dialog state
	let revokeTarget = $state<AgentGrantSummary | null>(null);
	let revoking = $state(false);
	let revokeError = $state<string | null>(null);

	let pageGeneration = 0;
	let activeAbort: AbortController | null = null;
	let auditAbort: AbortController | null = null;

	let reviewNow = $state(Date.now());
	const review = $derived(
		enabled && !serverDisabled && !agentPendingStore.disabled && !loading && loadError === null
			&& $authenticated && !$authInitializing
			&& $user && $user.accountType !== 'guest' && smartRules?.bridgeEnabled === true
			? smartRules : undefined,
	);
	const reviews = $derived.by(() => {
		if (!review) return [];
		const now = Math.max(reviewNow, Date.now());
		return grants.map(grant => reviewGrant(review, $user?.userId, $authGeneration, grant, policy, now));
	});

	// Wake at the first deadline, including idle expiry, even without a sync event.
	$effect(() => {
		if (!review) return;
		const deadlines = [review.validUntil];
		for (const row of reviews) {
			if (row) deadlines.push(row.validUntil);
		}
		for (const action of agentPendingStore.actions) {
			if (action.toolName === 'rules_propose') deadlines.push(Date.parse(action.expiresAt));
		}
		const next = Math.min(...deadlines.filter(time => time > reviewNow));
		if (!Number.isFinite(next)) return;
		const timer = setTimeout(() => { reviewNow = Date.now(); }, Math.min(next - Date.now(), 2_147_483_647));
		return () => clearTimeout(timer);
	});

	type Selection = { source: SmartRulesReview; grant: AgentGrantSummary; change: GrantNarrowing };
	let selection = $state.raw<Selection | null>(null);
	let approved = $state(false);
	let verifying = $state(false);
	let verificationFailed = $state(false);

	function closeNarrowing() {
		selection = null;
		approved = false;
		verifying = false;
		verificationFailed = false;
	}

	function currentSelection(target: Selection) {
		if (selection !== target || review !== target.source) return false;
		const row = reviews[grants.indexOf(target.grant)];
		const change = row?.advice?.narrowing;
		return row && row.validUntil > Date.now() && change && change.revision === target.change.revision
			&& change.key.domainId === target.change.key.domainId && change.key.ownerId === target.change.key.ownerId
			&& change.key.grantId === target.change.key.grantId
			&& change.keep.join() === target.change.keep.join() && change.remove.join() === target.change.remove.join();
	}

	$effect(() => {
		if (selection && !currentSelection(selection)) closeNarrowing();
	});

	async function confirmNarrowing() {
		const target = selection;
		const handoff = target?.source.narrowing;
		if (!target || !handoff || !approved || verifying || !currentSelection(target)) return;
		const requestedAt = Date.now();
		verifying = true;
		verificationFailed = false;
		try {
			const proof = await handoff.stepUp(target.change);
			if (!currentSelection(target)) return;
			const intent = confirmedNarrowing(target.change, approved, proof, requestedAt, Date.now());
			if (!intent) {
				verificationFailed = true;
				return;
			}
			handoff.onConfirmed(intent);
			closeNarrowing();
		} catch {
			if (selection === target) verificationFailed = true;
		} finally {
			if (selection === target) verifying = false;
		}
	}

	const availableScopes = $derived(
		policy?.maxScopes?.length ? policy.maxScopes : [...DEFAULT_AVAILABLE_SCOPES],
	);

	function scopeDescription(scope: string): string | null {
		const key = agentScopeLabelKey(scope);
		return key ? t(key) : null;
	}

	function scopeOptionLabel(scope: string): string {
		const description = scopeDescription(scope);
		return description ? `${scope} — ${description}` : scope;
	}

	const ttlOptions = $derived.by(() => {
		const maxTtl = policy?.grantMaxTtlSeconds ?? 7776000;
		const filtered = TTL_PRESETS.filter((sec) => sec <= maxTtl);
		const values = filtered.length > 0 ? filtered : [maxTtl];
		return values.map((sec) => {
			if (sec === 86400) return { value: String(sec), label: t('agent.settings.ttl_1d') };
			if (sec === 604800) return { value: String(sec), label: t('agent.settings.ttl_7d') };
			if (sec === 2592000) return { value: String(sec), label: t('agent.settings.ttl_30d') };
			if (sec === 7776000) return { value: String(sec), label: t('agent.settings.ttl_90d') };
			return { value: String(sec), label: `${Math.max(1, Math.round(sec / 86400))}d` };
		});
	});

	const reauthMethods = $derived.by((): ReauthProofMethod[] => {
		const methods: ReauthProofMethod[] = [];
		if (uvPasskeyEnrolled) methods.push('webauthn_uv');
		if ($user?.totp_enabled) methods.push('totp');
		if (methods.length === 0) methods.push('password');
		return methods;
	});

	function defaultReadOnlyScopes(scopes: readonly string[]): string[] {
		return scopes.filter((s) => s.endsWith(':read'));
	}

	// Auth-generation fencing: wipe one-time secret and pending reauth ceremonies on session/user change.
	$effect.pre(() => {
		void accountIdentity;
		void $authGeneration;
		void entitled;
		if (pageGeneration > 0) untrack(() => agentPendingStore.reset());
		pageGeneration += 1;
		activeAbort?.abort();
		activeAbort = null;
		auditAbort?.abort();
		auditAbort = null;
		grants = [];
		policy = null;
		auditEntries = [];
		grantName = '';
		grantNameError = undefined;
		selectedScopes = defaultReadOnlyScopes(DEFAULT_AVAILABLE_SCOPES);
		scopesTouched = false;
		allowDelegatedMailboxes = false;
		ttlSecondsStr = '2592000';
		creating = false;
		formError = null;
		uvPasskeyEnrolled = false;
		editSaving = false;
		revoking = false;
		closeNarrowing();
		createdToken = null;
		createdGrantName = '';
		tokenCopyState = 'idle';
		reauthOpen = false;
		editTarget = null;
		editError = null;
		editReauthOpen = false;
		revokeTarget = null;
		revokeError = null;
		auditError = null;
		auditLoading = false;
		auditLoaded = false;
		lastAuditSuccessAt = null;
		return () => {
			pageGeneration += 1;
			activeAbort?.abort();
			auditAbort?.abort();
		};
	});

	onDestroy(() => {
		closeNarrowing();
		activeAbort?.abort();
		activeAbort = null;
		auditAbort?.abort();
		auditAbort = null;
	});

	type AuditLoadOutcome =
		| { kind: 'ok'; entries: AgentAuditEntry[] }
		| { kind: 'disabled' }
		| { kind: 'error'; message: string }
		| { kind: 'aborted' };

	async function fetchAudit(signal: AbortSignal): Promise<AuditLoadOutcome> {
		try {
			const { data, error, response } = await edge.GET('/api/v1/agent/audit', {
				params: { query: { limit: 50 } },
				signal,
			});
			if (response.status === 403) {
				const problem = toEdgeProblemError(
					error,
					response,
					t('agent.settings.audit_load_error'),
				);
				if (problem.type === 'agent_access_disabled') return { kind: 'disabled' };
				return {
					kind: 'error',
					message: problem.detail || t('agent.settings.audit_load_error'),
				};
			}
			if (!response.ok || !data) {
				const problem = toEdgeProblemError(
					error,
					response,
					t('agent.settings.audit_load_error'),
				);
				return {
					kind: 'error',
					message: problem.detail || t('agent.settings.audit_load_error'),
				};
			}
			const { entries } = data;
			if (!Array.isArray(entries) || entries.some(entry =>
				!Number.isSafeInteger(entry?.id) || !Array.isArray(entry.targetIds) ||
				!entry.targetIds.every((id: unknown) => typeof id === 'string') ||
				![entry.occurredAt, entry.surface, entry.toolOrAction, entry.outcome].every(value => typeof value === 'string')
			) || new SvelteSet(entries.map(entry => entry.id)).size !== entries.length) {
				return { kind: 'error', message: t('agent.settings.audit_load_error') };
			}
			return { kind: 'ok', entries };
		} catch (err) {
			if ((err as { name?: string })?.name === 'AbortError') return { kind: 'aborted' };
			return {
				kind: 'error',
				message:
					err instanceof Error && err.message
						? err.message
						: t('agent.settings.audit_load_error'),
			};
		}
	}

	function applyAuditOutcome(outcome: AuditLoadOutcome, gen: number): void {
		if (gen !== pageGeneration || outcome.kind === 'aborted') return;
		if (outcome.kind === 'disabled') {
			serverDisabled = true;
			grants = [];
			auditEntries = [];
			auditError = null;
			auditLoaded = false;
			lastAuditSuccessAt = null;
			return;
		}
		if (outcome.kind === 'ok') {
			auditEntries = outcome.entries;
			auditError = null;
			auditLoaded = true;
			lastAuditSuccessAt = new Date().toISOString();
			return;
		}
		// Keep the last successful rows and timestamp; only a successful read may
		// replace them or show the empty state.
		auditError = outcome.message;
	}

	async function loadAll(): Promise<void> {
		if (!enabled) return;
		const gen = pageGeneration;
		activeAbort?.abort();
		auditAbort?.abort();
		auditAbort = null;
		const controller = new AbortController();
		activeAbort = controller;
		loading = true;
		auditLoading = true;
		loadError = null;
		serverDisabled = false;

		try {
			const [grantsOutcome, auditOutcome, passkeys] = await Promise.all([
				edge
					.GET('/api/v1/agent/grants', { signal: controller.signal })
					.then((res) => ({ kind: 'response' as const, res }))
					.catch((err: unknown) => ({ kind: 'thrown' as const, err })),
				fetchAudit(controller.signal),
				fetchPasskeyCredentials().catch(() => []),
				agentPendingStore.refresh({ status: 'pending', limit: 50, signal: controller.signal }),
			]);

			if (gen !== pageGeneration || controller.signal.aborted) return;

			uvPasskeyEnrolled = Array.isArray(passkeys)
				? passkeys.some((cred) => Boolean((cred as { uv_capable?: boolean }).uv_capable))
				: false;

			if (grantsOutcome.kind === 'thrown') {
				if ((grantsOutcome.err as { name?: string })?.name === 'AbortError') return;
				loadError =
					grantsOutcome.err instanceof Error && grantsOutcome.err.message
						? grantsOutcome.err.message
						: t('agent.settings.load_error');
			} else {
				const grantsRes = grantsOutcome.res;
				if (grantsRes.response.status === 403) {
					const problem = toEdgeProblemError(grantsRes.error, grantsRes.response);
					if (problem.type === 'agent_access_disabled') {
						serverDisabled = true;
						grants = [];
						auditEntries = [];
						auditError = null;
						auditLoaded = false;
						lastAuditSuccessAt = null;
						return;
					}
				}

				if (!grantsRes.response.ok || !grantsRes.data) {
					const problem = toEdgeProblemError(grantsRes.error, grantsRes.response);
					loadError = problem.detail || t('agent.settings.load_error');
				} else {
					grants = grantsRes.data.grants ?? [];
					policy = grantsRes.data.policy ?? null;
					if (!scopesTouched && policy?.maxScopes?.length) {
						selectedScopes = defaultReadOnlyScopes(policy.maxScopes);
					}
					if (policy) {
						const boundedDefault = Math.min(policy.grantDefaultTtlSeconds, policy.grantMaxTtlSeconds);
						const matchingPreset = TTL_PRESETS.find((p) => p === boundedDefault);
						ttlSecondsStr = String(matchingPreset ?? boundedDefault);
					}
				}
			}

			// Keep a successful activity read even when the grants request failed.
			applyAuditOutcome(auditOutcome, gen);
		} catch (err) {
			if (gen !== pageGeneration) return;
			if ((err as { name?: string })?.name === 'AbortError') return;
			loadError = err instanceof Error ? err.message : t('agent.settings.load_error');
		} finally {
			if (gen === pageGeneration && activeAbort === controller) {
				loading = false;
				auditLoading = false;
				activeAbort = null;
			}
		}
	}

	async function retryAudit(): Promise<void> {
		if (!enabled || auditLoading) return;
		const gen = pageGeneration;
		auditAbort?.abort();
		const controller = new AbortController();
		auditAbort = controller;
		auditLoading = true;
		try {
			const outcome = await fetchAudit(controller.signal);
			if (gen !== pageGeneration || controller.signal.aborted) return;
			applyAuditOutcome(outcome, gen);
		} finally {
			if (gen === pageGeneration && auditAbort === controller) {
				auditLoading = false;
				auditAbort = null;
			}
		}
	}

	// Strictly gated load: zero /api/v1/agent/* calls unless authenticated member & agentAccess enabled.
	$effect(() => {
		void accountIdentity;
		void $authGeneration;
		if (!enabled) {
			activeAbort?.abort();
			activeAbort = null;
			grants = [];
			auditEntries = [];
			policy = null;
			loadError = null;
			loading = false;
			auditAbort?.abort();
			auditAbort = null;
			auditLoading = false;
			auditError = null;
			auditLoaded = false;
			lastAuditSuccessAt = null;
			return;
		}
		untrack(() => void loadAll());
	});

	function toggleScope(scope: string, checked: boolean): void {
		scopesTouched = true;
		if (checked) {
			if (!selectedScopes.includes(scope)) {
				selectedScopes = [...selectedScopes, scope];
			}
		} else {
			selectedScopes = selectedScopes.filter((s) => s !== scope);
		}
	}

	async function submitCreateGrant(reauthToken?: string): Promise<void> {
		if (!enabled) return;
		formError = null;
		grantNameError = undefined;
		const trimmed = normalize(grantName);
		const check = validate(
			{
				grantName: [
					required(t('agent.settings.create_name_required')),
					maxLength(128, t('agent.settings.create_name_too_long')),
				],
			},
			{ grantName: trimmed },
		);
		if (!check.valid) {
			grantNameError = check.errors.grantName;
			formError = check.errors.grantName ?? t('agent.settings.create_name_required');
			return;
		}
		if (selectedScopes.length === 0) {
			formError = t('agent.settings.create_scope_required');
			return;
		}

		const gen = pageGeneration;
		creating = true;
		try {
			const ttlSeconds = Number(ttlSecondsStr);
			const { data, error, response } = await edge.POST('/api/v1/agent/grants', {
				headers: reauthToken ? { 'X-Reauth-Token': reauthToken } : undefined,
				body: {
					name: trimmed,
					scopes: [...selectedScopes],
					allowDelegatedMailboxes,
					...(Number.isFinite(ttlSeconds) && ttlSeconds > 0 ? { ttlSeconds } : {}),
					...(reauthToken ? { reauthToken } : {}),
				},
			});
			if (gen !== pageGeneration) return;

			if (response.status === 403) {
				const problem = toEdgeProblemError(error, response);
				if (problem.type === 'reauth_required') {
					reauthOpen = true;
					return;
				}
				if (problem.type === 'agent_access_disabled') {
					serverDisabled = true;
					return;
				}
				formError = problem.detail || t('agent.settings.create_error');
				return;
			}

			if (!response.ok || !data) {
				const problem = toEdgeProblemError(error, response);
				formError = problem.detail || t('agent.settings.create_error');
				return;
			}

			reauthOpen = false;
			createdToken = data.token;
			createdGrantName = data.grant.name;
			tokenCopyState = 'idle';
			grantName = '';
			allowDelegatedMailboxes = false;
			scopesTouched = false;
			selectedScopes = defaultReadOnlyScopes(availableScopes);
			await loadAll();
		} catch (err) {
			if (gen !== pageGeneration) return;
			formError = err instanceof Error ? err.message : t('agent.settings.create_error');
		} finally {
			if (gen === pageGeneration) {
				creating = false;
			}
		}
	}

	async function handleReauthProof(proof: { method: ReauthProofMethod; token: string }): Promise<void> {
		reauthOpen = false;
		await submitCreateGrant(proof.token);
	}

	function openEditGrant(grant: AgentGrantSummary): void {
		editTarget = grant;
		editName = grant.name;
		editNameError = undefined;
		editScopes = [...grant.scopes];
		editAllowDelegated = grant.allowDelegatedMailboxes;
		editError = null;
		editReauthOpen = false;
	}

	function toggleEditScope(scope: string, checked: boolean): void {
		if (checked) {
			if (!editScopes.includes(scope)) {
				editScopes = [...editScopes, scope];
			}
		} else {
			editScopes = editScopes.filter((s) => s !== scope);
		}
	}

	async function submitEditGrant(reauthToken?: string): Promise<void> {
		const target = editTarget;
		if (!target || !enabled) return;
		editError = null;
		editNameError = undefined;
		const cleanName = normalize(editName);
		const check = validate(
			{
				editName: [
					required(t('agent.settings.create_name_required')),
					maxLength(128, t('agent.settings.create_name_too_long')),
				],
			},
			{ editName: cleanName },
		);
		if (!check.valid) {
			editNameError = check.errors.editName;
			editError = check.errors.editName ?? t('agent.settings.create_name_required');
			return;
		}
		if (editScopes.length === 0) {
			editError = t('agent.settings.create_scope_required');
			return;
		}

		const gen = pageGeneration;
		editSaving = true;
		try {
			const { error, response } = await edge.PATCH('/api/v1/agent/grants/{grantId}', {
				params: { path: { grantId: target.id } },
				headers: reauthToken ? { 'X-Reauth-Token': reauthToken } : undefined,
				body: {
					name: cleanName,
					scopes: [...editScopes],
					allowDelegatedMailboxes: editAllowDelegated,
					...(reauthToken ? { reauthToken } : {}),
				},
			});
			if (gen !== pageGeneration) return;

			if (response.status === 403) {
				const problem = toEdgeProblemError(error, response);
				if (problem.type === 'reauth_required') {
					editReauthOpen = true;
					return;
				}
				if (problem.type === 'agent_access_disabled') {
					serverDisabled = true;
					editTarget = null;
					return;
				}
				editError = problem.detail || t('agent.settings.edit_error');
				return;
			}

			if (!response.ok) {
				const problem = toEdgeProblemError(error, response);
				editError = problem.detail || t('agent.settings.edit_error');
				return;
			}

			editReauthOpen = false;
			editTarget = null;
			showToast(t('agent.settings.edit_success'));
			await loadAll();
		} catch (err) {
			if (gen !== pageGeneration) return;
			editError = err instanceof Error ? err.message : t('agent.settings.edit_error');
		} finally {
			if (gen === pageGeneration) {
				editSaving = false;
			}
		}
	}

	async function handleEditReauthProof(proof: { method: ReauthProofMethod; token: string }): Promise<void> {
		editReauthOpen = false;
		await submitEditGrant(proof.token);
	}

	async function copyRevealedToken(): Promise<void> {
		const token = createdToken;
		if (!token) return;
		const gen = pageGeneration;
		const attempt = ++tokenCopyAttempt;
		tokenCopyState = 'idle';
		let clipboard: Clipboard | undefined;
		try {
			clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined;
		} catch {
			clipboard = undefined;
		}
		if (!clipboard || typeof clipboard.writeText !== 'function') {
			tokenCopyState = 'failed';
			return;
		}
		try {
			await clipboard.writeText(token);
			if (gen !== pageGeneration || attempt !== tokenCopyAttempt || createdToken !== token) return;
			tokenCopyState = 'copied';
			showToast(t('agent.settings.token_copied'));
		} catch {
			if (gen !== pageGeneration || attempt !== tokenCopyAttempt || createdToken !== token) return;
			tokenCopyState = 'failed';
		}
	}

	async function confirmRevoke(): Promise<void> {
		const target = revokeTarget;
		if (!target || !enabled) return;
		const gen = pageGeneration;
		revoking = true;
		revokeError = null;
		try {
			const { error, response } = await edge.DELETE('/api/v1/agent/grants/{grantId}', {
				params: { path: { grantId: target.id } },
			});
			if (gen !== pageGeneration) return;
			if (!response.ok) {
				const problem = toEdgeProblemError(error, response);
				revokeError = problem.detail || t('agent.settings.revoke_error');
				return;
			}
			revokeTarget = null;
			showToast(t('agent.settings.revoke_success'));
			await loadAll();
		} catch (err) {
			if (gen !== pageGeneration) return;
			revokeError = err instanceof Error ? err.message : t('agent.settings.revoke_error');
		} finally {
			if (gen === pageGeneration) {
				revoking = false;
			}
		}
	}

	function formatTimestamp(iso: string | null | undefined): string {
		if (!iso) return '—';
		const d = new Date(iso);
		if (Number.isNaN(d.getTime())) return iso;
		return d.toLocaleString();
	}

	function grantStatus(grant: AgentGrantSummary): { variant: 'success' | 'danger' | 'warning'; label: string } {
		if (grant.revokedAt) {
			return { variant: 'danger', label: t('agent.settings.grant_revoked') };
		}
		const exp = Date.parse(grant.expiresAt);
		if (!Number.isNaN(exp) && exp <= Date.now()) {
			return { variant: 'warning', label: t('agent.settings.grant_expired') };
		}
		return { variant: 'success', label: t('agent.settings.grant_active') };
	}

	function outcomeVariant(outcome: string): 'success' | 'warning' | 'danger' | 'neutral' {
		if (outcome === 'allowed' || outcome === 'executed' || outcome === 'approved') return 'success';
		if (outcome === 'pending_confirmation' || outcome === 'awaiting_org_approval') return 'warning';
		if (outcome === 'denied' || outcome === 'rejected' || outcome === 'failed') return 'danger';
		return 'neutral';
	}
</script>

<div class="sj-agents-page">
	<div class="sj-agents-inner">
		<div class="sj-agents-header">
			<Button variant="ghost" size="sm" onclick={() => goto('/settings')}>
				{#snippet icon()}<Icon name="ArrowLeft" size={16} strokeWidth={1.75} />{/snippet}
				{t('agent.settings.back')}
			</Button>
			<div class="sj-agents-title-row">
				<h1 class="sj-agents-title">{t('agent.settings.title')}</h1>
				{#if enabled && !serverDisabled && agentPendingStore.pendingCount > 0}
					<span data-testid="connected-agents-pending-badge">
						<Badge
							variant="info"
							label={t('agent.settings.pending_badge', { count: String(agentPendingStore.pendingCount) })}
						/>
					</span>
				{/if}
			</div>
			<p class="sj-agents-subtitle">{t('agent.settings.subtitle')}</p>
		</div>

		{#if !enabled || serverDisabled}
			<Card>
				<div data-testid="connected-agents-disabled">
					<EmptyState
						icon="ShieldX"
						title={t('agent.settings.disabled_title')}
						description={t('agent.settings.disabled_body')}
					/>
				</div>
			</Card>
		{:else if loading && grants.length === 0 && agentPendingStore.actions.length === 0}
			<Card>
				<ListSkeleton rows={4} label={t('agent.settings.loading')} />
			</Card>
		{:else}
			{#if loadError}
				<div class="sj-agents-alert sj-agents-alert--danger" role="alert">
					<Icon name="AlertTriangle" size={16} strokeWidth={1.75} />
					<span>{loadError}</span>
				</div>
			{/if}

			{#if createdToken}
				<div class="sj-token-reveal" data-testid="agent-grant-token-reveal" role="status">
					<div class="sj-token-reveal__head">
						<strong>{t('agent.settings.token_reveal_title')}</strong>
						<span class="sj-token-reveal__name">{createdGrantName}</span>
					</div>
					<p class="sj-token-reveal__body">{t('agent.settings.token_reveal_body')}</p>
					<pre class="sj-token-reveal__code">{createdToken}</pre>
					{#if tokenCopyState === 'failed'}
						<p class="sj-token-reveal__error" role="alert" data-testid="agent-token-copy-error">
							{t('agent.settings.token_copy_failed')}
						</p>
					{/if}
					<div class="sj-token-reveal__actions">
						<Button variant="primary" size="sm" onclick={copyRevealedToken}>
							{t('agent.settings.token_copy')}
						</Button>
						<Button
							variant="secondary"
							size="sm"
							onclick={() => {
								createdToken = null;
								createdGrantName = '';
								tokenCopyState = 'idle';
							}}
						>
							{t('agent.settings.token_dismiss')}
						</Button>
					</div>
				</div>
			{/if}

			<!-- Open PendingAgentAction confirmation queue (live via SyncCoordinator) -->
			<Card title={t('agent.settings.pending_title')}>
				<div class="sj-section-toolbar">
					<Button
						variant="secondary"
						size="sm"
						onclick={() => agentPendingStore.refresh({ status: 'pending', limit: 50 })}
						disabled={agentPendingStore.loading}
					>
						{t('agent.settings.pending_refresh')}
					</Button>
				</div>

				{#if agentPendingStore.actions.length === 0}
					<p class="sj-agents-empty">{t('agent.settings.pending_empty')}</p>
				{:else}
					<div class="sj-agents-list">
						{#each agentPendingStore.actions as action (action.actionId)}
							{@const isRule = action.toolName === 'rules_propose' || action.payload?.tool === 'rules_propose'}
							{@const preview = isRule && !agentPendingStore.loading && agentPendingStore.error === null
								? previewRuleProposal(action, reviews.find(row => row?.grant.key.grantId === action.agentGrantId) ?? null,
									Math.max(reviewNow, Date.now()))
								: null}
							<div class="sj-agent-item" data-testid="agent-pending-row-{action.actionId}">
								<div class="sj-agent-item__main">
									{#if isRule}
										<div class="sj-review">
											<strong>{copy.proposal}</strong>
											{#if !preview}
												<span role="status">{copy.invalid}</span>
											{:else if preview.status === 'expired'}
												<span role="status">{copy.expired}</span>
											{:else}
												<span>{action.grantName} · <bdi>{preview.name}</bdi></span>
												<span>{copy.add}</span>
												<strong>{copy.conditions}</strong>
												<pre>{preview.conditions}</pre>
												<strong>{copy.actions}</strong>
												<pre>{preview.actions}</pre>
												<span>{copy.matches} · {preview.matchCount}</span>
												<span>{copy.collisions} · {preview.hurtCount}</span>
												<span>{copy.singleUse} {t('agent.settings.pending_expires', { date: formatDateTime(preview.expires) })}</span>
												{#if preview.status === 'collision'}
													<span role="status">{copy.blocked}</span>
												{/if}
											{/if}
										</div>
									{:else}
										<div class="sj-agent-item__title-row">
											<span class="sj-agent-item__name">{action.summary}</span>
											<Badge variant="warning" label={action.requiredScope} />
										</div>
										<div class="sj-agent-item__meta">
											<span>{action.grantName}</span>
											<span class="sj-mono">{action.toolName}</span>
											<span>{t('agent.settings.pending_expires', { date: formatTimestamp(action.expiresAt) })}</span>
										</div>
									{/if}
								</div>
								{#if !isRule || preview?.status === 'ready'}
									<div class="sj-agent-item__actions">
										<a
											class="sj-review-link"
											href="/agent/confirm/{action.actionId}"
											data-testid="agent-pending-review-{action.actionId}"
										>
											{t('agent.settings.pending_review')}
										</a>
									</div>
								{/if}
							</div>
						{/each}
					</div>
				{/if}
			</Card>

			<!-- Connect New Agent (interactive step-up via MfaReauthHandoff) -->
			<Card title={t('agent.settings.create_title')}>
				<form
					class="sj-create-form"
					data-testid="agent-grant-create-form"
					onsubmit={(e) => {
						e.preventDefault();
						void submitCreateGrant();
					}}
				>
					<Input
						label={t('agent.settings.create_name')}
						placeholder={t('agent.settings.create_name_placeholder')}
						bind:value={grantName}
						error={grantNameError}
						required
						maxlength={128}
						data-testid="agent-grant-name-input"
					/>

					<div class="sj-scope-group">
						<span class="sj-field-label">{t('agent.settings.create_scopes')}</span>
						<div class="sj-scope-grid">
							{#each availableScopes as scope (scope)}
								<Checkbox
									label={scopeOptionLabel(scope)}
									checked={selectedScopes.includes(scope)}
									onchange={(e) => toggleScope(scope, e.currentTarget.checked)}
								/>
							{/each}
						</div>
					</div>

					<div data-testid="agent-grant-delegated-wrap">
						<Checkbox
							id="agent-grant-delegated-toggle"
							label={t('agent.settings.create_delegated')}
							bind:checked={allowDelegatedMailboxes}
						/>
					</div>

					<div class="sj-ttl-row">
						<Select
							label={t('agent.settings.create_ttl')}
							options={ttlOptions}
							bind:value={ttlSecondsStr}
						/>
						{#if policy}
							<p class="sj-ttl-note">
								{t('agent.settings.ttl_max_note', {
									days: String(Math.max(1, Math.round(policy.grantMaxTtlSeconds / 86400))),
									idleDays: String(Math.max(1, Math.round(policy.grantIdleTtlSeconds / 86400))),
								})}
							</p>
						{/if}
					</div>

					{#if formError}
						<div class="sj-agents-alert sj-agents-alert--danger" role="alert">
							<Icon name="AlertTriangle" size={16} strokeWidth={1.75} />
							<span>{formError}</span>
						</div>
					{/if}

					{#if reauthOpen}
						<MfaReauthHandoff
							operation="agent.grant.create"
							methods={reauthMethods}
							onproof={handleReauthProof}
							oncancel={() => {
								reauthOpen = false;
							}}
						/>
					{/if}

					<div class="sj-form-actions">
						<Button
							type="submit"
							variant="primary"
							size="sm"
							disabled={creating}
							data-testid="agent-grant-create-submit"
						>
							{#snippet icon()}<Icon name="KeyRound" size={15} strokeWidth={1.75} />{/snippet}
							{creating ? t('agent.settings.creating') : t('agent.settings.create_submit')}
						</Button>
					</div>
				</form>
			</Card>

			<!-- Active & revoked AgentGrants -->
			<Card title={t('agent.settings.grants_title')}>
				{#if grants.length === 0}
					<p class="sj-agents-empty">{t('agent.settings.grants_empty')}</p>
				{:else}
					<div class="sj-agents-list">
						{#each grants as grant, index (grant.id)}
							{@const st = grantStatus(grant)}
							{@const advice = reviews[index]?.advice}
							<div class="sj-agent-item" data-testid="agent-grant-row-{grant.id}">
								<div class="sj-agent-item__main">
									<div class="sj-agent-item__title-row">
										<span class="sj-agent-item__name">{grant.name}</span>
										<Badge variant={st.variant} dot label={st.label} />
										{#if grant.allowDelegatedMailboxes}
											<Badge variant="accent" label={t('agent.settings.grant_delegated_badge')} />
										{/if}
									</div>
									<div class="sj-agent-item__scopes">
										{#each grant.scopes as scope (scope)}
											{@const description = scopeDescription(scope)}
											<span class="sj-scope-chip" data-scope={scope}>
												<span class="sj-scope-chip__id">{scope}</span>
												{#if description}
													<span class="sj-scope-chip__desc">{description}</span>
												{/if}
											</span>
										{/each}
									</div>
									<div class="sj-agent-item__meta">
										<span>
											{t('agent.settings.grant_meta', {
												prefix: grant.tokenPrefix ?? 'sja_***',
												lastUsed: formatTimestamp(grant.lastUsedAt),
												expires: formatTimestamp(grant.expiresAt),
											})}
										</span>
									</div>
									{#if review && advice && (advice.narrowing || advice.signals.length)}
										{@const change = advice.narrowing}
										<div class="sj-review" data-testid="agent-advisor-{grant.id}">
											<strong>{copy.advisor}</strong>
											{#each advice.signals as signal (signal.scope)}
												{#if signal.scopeDenials >= 2}
													<span><code>{signal.scope}</code> · {copy.denials} · {signal.scopeDenials}</span>
												{/if}
												{#if signal.humanRejections >= 2}
													<span><code>{signal.scope}</code> · {copy.rejections} · {signal.humanRejections}</span>
												{/if}
											{/each}
											<span>{copy.explain}</span>
											{#if change}
												<span>{copy.unused} · <code>{change.remove.join(', ')}</code></span>
												{#if review.narrowing}
													<Button variant="secondary" size="sm" onclick={() => {
														if (review?.narrowing) selection = { source: review, grant, change };
													}}>{copy.review}</Button>
												{:else}
													<span>{copy.unavailable}</span>
												{/if}
											{/if}
										</div>
									{/if}
								</div>
								{#if !grant.revokedAt}
									<div class="sj-agent-item__actions">
										<Button
											variant="secondary"
											size="sm"
											data-testid="agent-grant-edit-{grant.id}"
											onclick={() => openEditGrant(grant)}
										>
											{t('agent.settings.grant_edit')}
										</Button>
										<Button
											variant="danger"
											size="sm"
											data-testid="agent-grant-revoke-{grant.id}"
											aria-label={[
												t('agent.settings.grant_revoke'),
												grant.name,
												grant.clientId,
												grant.id,
											].join(' — ')}
											onclick={() => {
												revokeError = null;
												revokeTarget = grant;
											}}
										>
											{t('agent.settings.grant_revoke')}
										</Button>
									</div>
								{/if}
							</div>
						{/each}
					</div>
				{/if}
			</Card>

			<!-- Read-only Personal agent_audit_log viewer (metadata only, ZERO delete controls) -->
			<Card title={t('agent.settings.audit_title')}>
				<div data-testid="agent-audit-section">
					<p class="sj-audit-note">{t('agent.settings.audit_readonly_note')}</p>
					{#if auditError}
						<div class="sj-audit-error-row">
							<div class="sj-agents-alert sj-agents-alert--danger" role="alert" data-testid="agent-audit-error">
								<Icon name="AlertTriangle" size={16} strokeWidth={1.75} />
								<span>{auditError}</span>
							</div>
							<Button
								variant="secondary"
								size="sm"
								disabled={auditLoading}
								data-testid="agent-audit-retry"
								onclick={() => void retryAudit()}
							>
								{t('common.retry')}
							</Button>
						</div>
					{/if}
					{#if auditError && lastAuditSuccessAt}
						<p class="sj-audit-status" data-testid="agent-audit-last-success">
							<time datetime={lastAuditSuccessAt}>
								{t('agent.settings.audit_last_success', { time: formatTimestamp(lastAuditSuccessAt) })}
							</time>
						</p>
					{/if}
					{#if auditLoading && !auditLoaded}
						<p class="sj-audit-status" role="status" data-testid="agent-audit-loading">
							{t('common.loading')}
						</p>
					{:else if auditLoaded && auditEntries.length === 0 && !auditError}
						<p class="sj-agents-empty" data-testid="agent-audit-empty">
							{t('agent.settings.audit_empty')}
						</p>
					{:else if auditEntries.length > 0}
						<div class="sj-audit-table-wrap">
							<table class="sj-audit-table">
								<thead>
									<tr>
										<th>{t('agent.settings.audit_time')}</th>
										<th>{t('agent.settings.audit_surface')}</th>
										<th>{t('agent.settings.audit_action')}</th>
										<th>{t('agent.settings.audit_outcome')}</th>
										<th>{t('agent.settings.audit_targets')}</th>
									</tr>
								</thead>
								<tbody>
									{#each auditEntries as entry (entry.id)}
										<tr data-testid="agent-audit-row-{entry.id}">
											<td class="sj-mono">{formatTimestamp(entry.occurredAt)}</td>
											<td>{entry.surface}</td>
											<td class="sj-mono">{entry.toolOrAction}</td>
											<td>
												<Badge variant={outcomeVariant(entry.outcome)} label={entry.outcome} />
											</td>
											<td class="sj-mono">
												{entry.targetIds.length > 0 ? entry.targetIds.join(', ') : '—'}
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</div>
			</Card>
		{/if}
	</div>
</div>

<Dialog open={selection !== null} title={copy.advisor} onClose={closeNarrowing}>
	{#if selection}
		<div class="sj-dialog-body">
			<p>{selection.grant.name} · {selection.grant.clientId} · <code>{selection.grant.id}</code></p>
			<p>{copy.unused} · <code>{selection.change.remove.join(', ')}</code></p>
			<p>{copy.keep} · <code>{selection.change.keep.join(', ')}</code></p>
			<Checkbox bind:checked={approved} disabled={verifying} label={copy.confirm} />
			{#if verificationFailed}
				<p role="alert">{copy.failed}</p>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<Button variant="secondary" size="sm" onclick={closeNarrowing}>{t('agent.settings.edit_cancel')}</Button>
		<Button variant="primary" size="sm" disabled={!approved || verifying} onclick={() => void confirmNarrowing()}>
			{verifying ? t('common.loading') : copy.verify}
		</Button>
	{/snippet}
</Dialog>

<Dialog
	open={enabled && editTarget !== null}
	title={t('agent.settings.edit_dialog_title')}
	onClose={() => {
		if (!editSaving) {
			editTarget = null;
			editReauthOpen = false;
		}
	}}
>
	<form
		id="agent-grant-edit-form"
		class="sj-dialog-body"
		data-testid="agent-grant-edit-dialog"
		onsubmit={(e) => {
			e.preventDefault();
			void submitEditGrant();
		}}
	>
		<Input
			label={t('agent.settings.create_name')}
			bind:value={editName}
			error={editNameError}
			required
			maxlength={128}
			disabled={editSaving}
			data-testid="agent-grant-edit-name"
		/>

		<div class="sj-scope-group">
			<span class="sj-field-label">{t('agent.settings.edit_scopes')}</span>
			<div class="sj-scope-grid">
				{#each availableScopes as scope (scope)}
					<div data-testid="agent-grant-edit-scope-{scope}">
						<Checkbox
							label={scopeOptionLabel(scope)}
							checked={editScopes.includes(scope)}
							disabled={editSaving}
							onchange={(e) => toggleEditScope(scope, e.currentTarget.checked)}
						/>
					</div>
				{/each}
			</div>
		</div>

		<div data-testid="agent-grant-edit-delegated">
			<Checkbox
				id="agent-grant-edit-delegated-toggle"
				label={t('agent.settings.create_delegated')}
				bind:checked={editAllowDelegated}
				disabled={editSaving}
			/>
		</div>

		{#if editError}
			<div class="sj-agents-alert sj-agents-alert--danger" role="alert">
				<span>{editError}</span>
			</div>
		{/if}

		{#if editReauthOpen}
			<MfaReauthHandoff
				operation="agent.grant.widen"
				methods={reauthMethods}
				onproof={handleEditReauthProof}
				oncancel={() => {
					editReauthOpen = false;
				}}
			/>
		{/if}
	</form>
	{#snippet footer()}
		<Button
			variant="secondary"
			size="sm"
			disabled={editSaving}
			onclick={() => {
				editTarget = null;
				editReauthOpen = false;
			}}
		>
			{t('agent.settings.edit_cancel')}
		</Button>
		<Button
			variant="primary"
			size="sm"
			disabled={editSaving}
			data-testid="agent-grant-edit-save"
			onclick={() => void submitEditGrant()}
		>
			{editSaving ? t('agent.settings.edit_saving') : t('agent.settings.edit_save')}
		</Button>
	{/snippet}
</Dialog>

<Dialog
	open={enabled && revokeTarget !== null}
	title={t('agent.settings.revoke_dialog_title')}
	onClose={() => {
		if (!revoking) revokeTarget = null;
	}}
>
	<div class="sj-dialog-body" data-testid="agent-grant-revoke-dialog">
		<p>
			{t('agent.settings.revoke_dialog_body', {
				name: revokeTarget?.name ?? '',
			})}
		</p>
		{#if revokeTarget}
			<p><code>{revokeTarget.clientId}</code> · <code>{revokeTarget.id}</code></p>
		{/if}
		{#if revokeError}
			<div class="sj-agents-alert sj-agents-alert--danger" role="alert">
				<span>{revokeError}</span>
			</div>
		{/if}
	</div>
	{#snippet footer()}
		<Button
			variant="secondary"
			size="sm"
			disabled={revoking}
			onclick={() => {
				revokeTarget = null;
			}}
		>
			{t('agent.settings.revoke_cancel')}
		</Button>
		<Button
			variant="danger"
			size="sm"
			disabled={revoking}
			data-testid="agent-grant-revoke-confirm"
			onclick={() => void confirmRevoke()}
		>
			{t('agent.settings.revoke_confirm')}
		</Button>
	{/snippet}
</Dialog>

<Toast />

<style>
	.sj-agents-page {
		height: 100%;
		overflow-y: auto;
		background: var(--surface-page);
		padding: var(--space-6) var(--space-6) var(--space-8);
	}

	.sj-agents-inner {
		max-width: 820px;
		margin: 0 auto;
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}

	.sj-agents-header {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-2);
	}

	.sj-agents-title-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}

	.sj-agents-title {
		margin: 0;
		font-size: var(--text-xl);
		font-weight: 700;
		color: var(--text-primary);
		letter-spacing: -0.02em;
	}

	.sj-agents-subtitle,
	.sj-audit-note,
	.sj-agents-empty,
	.sj-ttl-note {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.sj-audit-note {
		margin-bottom: var(--space-3);
	}

	.sj-section-toolbar {
		display: flex;
		justify-content: flex-end;
		margin-bottom: var(--space-3);
	}

	.sj-agents-alert {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
	}

	.sj-agents-alert--danger {
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-solid);
	}

	.sj-token-reveal {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: var(--space-4);
		border-radius: var(--radius-md);
		background: var(--warning-bg);
		color: var(--warning-fg);
		border: 1px solid var(--border-strong);
	}

	.sj-token-reveal__head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		flex-wrap: wrap;
	}

	.sj-token-reveal__name,
	.sj-token-reveal__body {
		margin: 0;
		font-size: var(--text-sm);
	}

	.sj-token-reveal__error {
		margin: 0;
		font-size: var(--text-sm);
		font-weight: 600;
	}

	.sj-token-reveal__code {
		margin: 0;
		padding: var(--space-3);
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		overflow-x: auto;
		user-select: all;
	}

	.sj-token-reveal__actions,
	.sj-form-actions {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}

	.sj-create-form {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}

	.sj-scope-group {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.sj-field-label {
		font-size: var(--text-xs);
		font-weight: 600;
		color: var(--text-secondary);
	}

	.sj-scope-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(160px, 1fr));
		gap: var(--space-2);
	}

	.sj-ttl-row {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		max-width: 320px;
	}

	.sj-agents-list {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}

	.sj-agent-item {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-3);
		background: var(--surface-sunken);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}

	.sj-agent-item__main {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		min-width: 0;
		flex: 1;
	}

	.sj-agent-item__title-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}

	.sj-agent-item__name {
		font-size: var(--text-md);
		font-weight: 600;
		color: var(--text-primary);
	}

	.sj-agent-item__scopes {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1);
	}

	.sj-scope-chip {
		display: inline-flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-1);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-xs);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-scope-chip__id {
		font-family: var(--font-mono);
	}
	.sj-scope-chip__desc {
		font-family: var(--font-sans);
		color: var(--text-caption);
	}

	.sj-agent-item__meta {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3);
		font-size: var(--text-xs);
		color: var(--text-caption);
	}

	.sj-agent-item__actions {
		flex: none;
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}

	.sj-review {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-2);
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.sj-review pre {
		margin: 0;
		max-width: 100%;
		white-space: pre-wrap;
		font-family: var(--font-mono);
	}

	.sj-review :global(.sj-btn) {
		max-width: 100%;
		white-space: normal;
		height: auto;
		min-height: var(--control-height);
	}

	@media (max-width: 767px) {
		.sj-agent-item {
			flex-direction: column;
		}

		.sj-agent-item__main {
			max-width: 100%;
		}
	}

	.sj-review-link {
		display: inline-flex;
		align-items: center;
		padding: var(--space-1) var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--accent);
		color: var(--text-inverse);
		font-size: var(--text-xs);
		font-weight: 600;
		text-decoration: none;
	}

	.sj-review-link:hover {
		filter: brightness(1.06);
	}

	.sj-audit-table-wrap {
		overflow-x: auto;
	}

	.sj-audit-error-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		margin-bottom: var(--space-3);
		flex-wrap: wrap;
	}

	.sj-audit-error-row .sj-agents-alert {
		flex: 1 1 240px;
	}

	.sj-audit-status {
		margin: 0 0 var(--space-2);
		font-size: var(--text-xs);
		color: var(--text-caption);
	}

	.sj-audit-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-xs);
	}

	.sj-audit-table th,
	.sj-audit-table td {
		text-align: left;
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-default);
		vertical-align: middle;
	}

	.sj-audit-table th {
		font-weight: 600;
		color: var(--text-secondary);
	}

	.sj-mono {
		font-family: var(--font-mono);
	}

	.sj-dialog-body {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.sj-dialog-body p {
		overflow-wrap: anywhere;
		margin: 0;
	}
</style>

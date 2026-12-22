<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { Card, Button, ListSkeleton, EmptyState, Tooltip, showToast } from '$lib/components/ui';
	import Icon, { type IconName } from '$lib/components/Icon.svelte';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import ActivateRoleDialog from '$lib/components/admin/ActivateRoleDialog.svelte';
	import { adminConsoles } from '$lib/stores/auth';
	import { adminMyRoles, adminDeactivateRole, type MyRole, type ActivateResult } from '$lib/admin/client';
	import { roleStatus, remainingMs, remainingMinutes, splitWindow, type JitStatus } from '$lib/admin/jitStatus';
	import { getUnavailableStatus, isUnavailableError } from '$lib/admin/unavailable';
	import { formatDateTime, t } from '$lib/i18n';

	let roles = $state<MyRole[]>([]);
	let loading = $state(true);
	let loadError = $state.raw<unknown>(null);
	let actionError = $state<'activation' | 'deactivation' | null>(null);
	let now = $state(Date.now());
	let activateTarget = $state<MyRole | null>(null);
	let deactivating = $state(false);
	let pending = $state<MyRole[]>([]);
	let readVersion = 0;
	let disposed = false;

	// The layout owns the signed-in identity. Never publish a result after its page is retired.
	onMount(() => {
		void load();
		const tick = setInterval(() => (now = Date.now()), 1000);
		return () => {
			disposed = true;
			clearInterval(tick);
		};
	});

	const wasActive = new Set<number>();
	$effect(() => {
		const n = now;
		for (const role of roles) {
			const st = roleStatus(role, n);
			if (st === 'active' || st === 'expiring') {
				wasActive.add(role.roleGroupId);
			} else if (wasActive.delete(role.roleGroupId) && st === 'dormant') {
				showToast(t('admin.jit.expired_toast', { name: role.name }));
			}
		}
	});

	async function load(activated?: MyRole) {
		const version = ++readVersion;
		loading = true;
		loadError = null;
		actionError = null;
		try {
			const assignments = await adminMyRoles();
			if (disposed || version !== readVersion) return;
			now = Date.now();
			roles = assignments;
			// A pending extension does not replace the end of the current window.
			pending = pending.filter((request) => assignments.some((r) =>
				r.roleGroupId === request.roleGroupId && r.eligible &&
				r.activatedUntil === request.activatedUntil && roleStatus(r, now) !== 'unavailable'
			));
			if (activated) {
				const current = assignments.find((r) => r.roleGroupId === activated.roleGroupId);
				const status = current && roleStatus(current, now);
				if (current && (status === 'active' || status === 'expiring')) {
					showToast(t('admin.jit.activated_toast', { name: current.name }));
				} else {
					actionError = 'activation';
				}
			}
		} catch (err) {
			if (disposed || version !== readVersion) return;
			loadError = err ?? new Error();
			const status = getUnavailableStatus(err);
			if (status === 401 || status === 403 || status === 404) pending = [];
			roles = [];
			wasActive.clear();
		} finally {
			if (!disposed && version === readVersion) loading = false;
		}
	}

	function refresh() {
		if (loading || deactivating) return;
		activateTarget = null;
		void load();
	}

	function fmt(minutes: number): string {
		const w = splitWindow(minutes);
		return t(w.unit === 'hr' ? 'admin.jit.dur_hr' : 'admin.jit.dur_min', { n: String(w.n) });
	}

	function statusLabel(role: MyRole, st: JitStatus, n: number): string {
		switch (st) {
			case 'standing':
				return t('admin.jit.status.standing');
			case 'dormant':
				return t('admin.jit.status.dormant');
			case 'unavailable':
				return t('admin.jit.status.unavailable');
			default: {
				const m = remainingMinutes(role, n);
				return remainingMs(role, n) < 60_000
					? t('admin.jit.status.active_lt')
					: t('admin.jit.status.active', { n: String(m) });
			}
		}
	}

	const STATUS_ICON: Record<JitStatus, IconName> = {
		standing: 'ShieldCheck',
		dormant: 'Moon',
		active: 'Clock',
		expiring: 'AlertTriangle',
		unavailable: 'AlertTriangle',
	};

	function policyInline(role: MyRole): string {
		return t('admin.jit.policy_inline', {
			window: fmt(role.policy.maxDurationMinutes),
			justif: role.policy.requireJustification
				? t('admin.jit.justif_required')
				: t('admin.jit.justif_optional'),
		});
	}

	const liveSummary = $derived.by(() => {
		const active = roles.filter((r) => {
			const s = roleStatus(r, now);
			return s === 'active' || s === 'expiring';
		});
		if (!active.length) return roles.some((r) => roleStatus(r, now) === 'unavailable')
			? '' : t('admin.jit.live_none');
		const soonest = active.reduce((a, b) => (remainingMs(a, now) < remainingMs(b, now) ? a : b));
		return t('admin.jit.live_summary', {
			name: soonest.name,
			time: formatDateTime(soonest.activatedUntil!),
			n: String(remainingMinutes(soonest, now)),
		});
	});

	const dormantOnly = $derived(
		$adminConsoles.length === 0 && roles.length > 0 && !pending.length &&
		roles.every((r) => roleStatus(r, now) === 'dormant')
	);
	const needsRefresh = $derived(!!actionError || pending.length > 0 ||
		roles.some((r) => roleStatus(r, now) === 'unavailable'));

	function onActivated(result: ActivateResult) {
		const target = activateTarget;
		if (!target || disposed) return;
		activateTarget = null;
		if ('pendingApproval' in result) {
			pending = [...pending, target];
			void load();
		} else {
			void load(target);
		}
	}

	async function deactivate(role: MyRole) {
		if (deactivating || loading || disposed || actionError) return;
		deactivating = true;
		try {
			await adminDeactivateRole(role.roleGroupId);
			if (disposed) return;
			wasActive.delete(role.roleGroupId);
			showToast(t('admin.jit.deactivated_toast', { name: role.name }));
			await load();
		} catch {
			if (!disposed) actionError = 'deactivation';
		} finally {
			if (!disposed) deactivating = false;
		}
	}
</script>

<div class="sj-admin-page">
	<header class="sj-admin-head">
		<h1>{t('admin.jit.my_roles_title')}</h1>
		<p class="jit-sub">{t('admin.jit.my_roles_subtitle')}</p>
	</header>

	{#each pending as request (request.roleGroupId)}
		<p class="jit-banner" role="status">{t('admin.jit.pending_approval', { name: request.name })}</p>
	{/each}

	{#if loading}
		<ListSkeleton rows={3} label={t('common.loading')} />
	{:else if loadError !== null}
		{#if isUnavailableError(loadError)}
			<AdminUnavailableState error={loadError} onRetry={refresh} />
		{:else}
			<ErrorFallback
				error={loadError}
				title={getUnavailableStatus(loadError) === 403 ? t('admin.jit.forbidden') : t('admin.jit.load_failed')}
				onRetry={refresh}
			/>
		{/if}
	{:else}
		{#if actionError}
			<p class="jit-error" role="alert">
				{actionError === 'activation' ? t('admin.jit.activation_unconfirmed') : t('admin.jit.deactivation_unconfirmed')}
			</p>
		{/if}

		{#if dormantOnly && !actionError}
			<div class="jit-banner">
				<Icon name="ShieldCheck" size={20} aria-hidden={true} />
				<div class="jit-banner-text">
					<strong>{t('admin.jit.banner_title')}</strong>
					<span>{t('admin.jit.banner_body')}</span>
				</div>
				{#if roles.length === 1}
					<Button onclick={() => (activateTarget = roles[0])}>{t('admin.jit.banner_cta')}</Button>
				{/if}
			</div>
		{/if}

		{#if needsRefresh}
			<div class="jit-recheck">
				<Button variant="secondary" onclick={refresh} disabled={deactivating}>{t('admin.common.refresh')}</Button>
			</div>
		{/if}
		<Card flush={true}>
			{#if roles.length === 0}
				<EmptyState title={t('admin.jit.none_body')} />
			{:else}
				<ul class="jit-rows">
					{#each roles as role (role.roleGroupId)}
						{@const st = roleStatus(role, now)}
						{@const waiting = pending.some((r) => r.roleGroupId === role.roleGroupId)}
						<li class="jit-row" data-role-id={role.roleGroupId}>
							<div class="jit-row-main">
								<div class="jit-role-name">
									<span class="jit-role">{role.name}</span>
									{#if st === 'dormant'}
										<Tooltip text={t('admin.jit.concept_tip')}>
											<button type="button" class="jit-info" aria-label={t('admin.jit.concept_aria')}>
												<Icon name="Info" size={14} aria-hidden={true} />
											</button>
										</Tooltip>
									{/if}
								</div>
								{#if role.scope}
									<span class="jit-meta">{role.scope}</span>
								{/if}
								{#if st === 'dormant'}
									<span class="jit-meta">{policyInline(role)}</span>
								{:else if (st === 'active' || st === 'expiring') && role.activatedUntil}
									<span class="jit-meta">
										{t('admin.jit.until')}
										<time datetime={role.activatedUntil}>{formatDateTime(role.activatedUntil)}</time>
									</span>
								{/if}
							</div>

							<span class="jit-status jit-status--{st}">
								<span class="jit-dot" aria-hidden="true"></span>
								<Icon name={STATUS_ICON[st]} size={14} aria-hidden={true} />
								<span>{statusLabel(role, st, now)}</span>
							</span>

							{#if st === 'standing'}
								<span class="jit-muted">{t('admin.jit.always_on')}</span>
							{:else if st !== 'unavailable' && !waiting && !actionError}
								<div class="jit-action">
									{#if st === 'active'}
										<Button variant="secondary" disabled={deactivating} onclick={() => void deactivate(role)}>
											<Icon name="LogOut" size={14} aria-hidden={true} />
											{t('admin.jit.deactivate')}
										</Button>
									{:else}
										<Button variant="secondary" disabled={deactivating} onclick={() => (activateTarget = role)}>
											{#if st === 'dormant'}<Icon name="Zap" size={14} aria-hidden={true} />{/if}
											{st === 'expiring' ? t('admin.jit.extend') : t('admin.jit.activate')}
										</Button>
									{/if}
								</div>
							{/if}
						</li>
					{/each}
				</ul>
				<div class="jit-live" aria-live="polite">{liveSummary}</div>
			{/if}
		</Card>
	{/if}
</div>

{#if activateTarget}
	<ActivateRoleDialog
		role={activateTarget}
		onClose={() => (activateTarget = null)}
		onRecheck={refresh}
		{onActivated}
	/>
{/if}

<style>
	.sj-admin-page {
		padding: var(--space-4);
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.sj-admin-head,
	.jit-banner-text,
	.jit-row-main {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		min-width: 0;
	}
	.sj-admin-head h1 {
		font-size: var(--text-xl);
	}
	.jit-sub, .jit-muted, .jit-meta, .jit-live {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.jit-banner, .jit-error {
		padding: var(--space-3) var(--space-4);
		border-radius: var(--radius-md);
		font-size: var(--text-sm);
	}
	.jit-banner {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
		background: var(--accent-subtle);
		border: 1px solid var(--border-accent);
		color: var(--accent-fg-on-subtle);
	}
	.jit-banner-text {
		flex: 1 1 24ch;
	}
	.jit-error {
		background: var(--danger-bg);
		color: var(--danger-fg);
	}
	.jit-rows {
		list-style: none;
		margin: 0;
		padding: 0;
	}
	.jit-row {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-3);
		padding: var(--space-3) var(--space-4);
		border-bottom: 1px solid var(--border-subtle);
		min-height: var(--touch-target-min);
	}
	.jit-row:last-child {
		border-bottom: none;
	}
	.jit-row-main {
		flex: 1 1 25ch;
	}
	.jit-role-name {
		display: flex;
		align-items: center;
		gap: var(--space-1);
	}
	.jit-role {
		min-width: 0;
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
	.jit-info {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: var(--space-6);
		height: var(--space-6);
		background: none;
		border: none;
		cursor: help;
		color: var(--text-secondary);
		border-radius: var(--radius-xs);
	}
	.jit-info:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.jit-status {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		max-width: 100%;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-md);
		border: 1px solid var(--border-default);
		background: var(--surface-sunken);
		color: var(--text-secondary);
	}
	.jit-dot {
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		flex: none;
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	.jit-status--standing {
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
		border-color: currentcolor;
	}
	.jit-status--active {
		background: var(--success-bg);
		color: var(--success-fg);
		border-color: currentcolor;
	}
	.jit-status--expiring, .jit-status--unavailable {
		background: var(--warning-bg);
		color: var(--warning-fg);
		border-color: currentcolor;
	}
	.jit-action {
		max-width: 100%;
	}
	.sj-admin-page :global(.sj-btn) {
		max-width: 100%;
		height: auto;
		min-height: var(--control-height);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.jit-live {
		padding: var(--space-2) var(--space-4);
		border-top: 1px solid var(--border-subtle);
	}

	@media (max-width: 767px), (pointer: coarse) {
		.jit-info {
			width: var(--touch-target-min);
			height: var(--touch-target-min);
		}
		.sj-admin-page :global(.sj-btn) {
			min-height: var(--touch-target-min);
		}
	}

	@media (max-width: 767px) {
		.jit-row-main { flex-basis: 100%; }
		.jit-row, .jit-banner { padding: var(--space-3); }
	}

	@media (forced-colors: active) {
		.jit-info:focus-visible { outline: 2px solid Highlight; }
		.jit-status, .jit-banner, .jit-error { border: 1px solid CanvasText; }
	}
</style>

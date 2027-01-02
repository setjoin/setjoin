<!--
	/blocked — end-user blocked screen (CA-2 device lockout + CA-3b policy block).

	CA-2 device lockout (existing): navigated to with ?ref=<correlation-id> when BZ095
	blocks access; explains enrollment + how to get approved. No `block` prop.

	CA-3b policy block (Design Task A): receives a `block` prop with the runtime 403
	payload: { decision, mode, reason, correlation_id, remediation }. Three modes:
	  - hard: "Access blocked by policy" + Contact IT + reason callout.
	  - step_up: "Additional verification needed" + Verify now (routes to MFA/risk flow).
	  - report_only: dismissible info banner (user can continue) — pilot mode.
	Unknown mode falls back to hard (safest).

	Motion: entrance animation (fade + slide) already guarded by reduced-motion block below.
-->
<svelte:options runes={true} />
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { t } from '$lib/i18n';
	import { httpRequest } from '$lib/http';
	import { Button, Spinner } from '$lib/components/ui';
	import { isNative } from '$lib/native';
	import { attachDeviceProofHeaders } from '$lib/native/deviceProof';
	import { blockedCopy, installationOptions, supportMailbox } from '$lib/blocked';
	import { jmapSession } from '$lib/stores/session';
	import Icon from '$lib/components/Icon.svelte';

	// CA-3b: optional policy-block payload. When present, the CA-3b view is shown.
	// In production this comes from a store set by the runtime middleware 403 handler;
	// in tests it is passed as a prop directly (per Design Task A test spec).
	interface PolicyBlock {
		decision: string;
		mode: string;
		reason: string;
		correlation_id: string;
		remediation: string;
		policy_name?: string;
	}

	let { block = null as PolicyBlock | null } = $props();

	// Keep the displayed and copied ID identical. Reject blank or hidden control text.
	function validReference(value: unknown) {
		if (typeof value !== 'string' || !value.trim() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) return undefined;
		return value;
	}

	const ref = $derived(validReference(page.url.searchParams.get('ref')));
	const native = $derived(isNative());
	const copy = $derived(blockedCopy(native));

	const contactEmail = $derived(supportMailbox($jmapSession?.helpEmail, $jmapSession?.username));

	// CA-3b: policy block state machine.
	// Normalise mode: unknown mode → 'hard' (safest fallback).
	const KNOWN_MODES = ['hard', 'step_up', 'report_only'] as const;
	type PolicyMode = typeof KNOWN_MODES[number];
	const policyMode = $derived<PolicyMode>(
		block && KNOWN_MODES.includes(block.mode as PolicyMode) ? (block.mode as PolicyMode) : 'hard'
	);

	const approvalAvailable = $derived(!block && native && copy.actions.some(a => a.id === 'request_approval'));
	let phase = $state<'idle' | 'requested' | 'error'>('idle');
	let isLoading = $state(false);
	let checkResult = $state<'waiting' | 'expired' | 'failed' | null>(null);
	let h1El: HTMLHeadingElement | undefined = $state(undefined);
	let active = false;

	let verification = $state.raw<{ target: PolicyBlock; status: 'pending' | 'failed' } | null>(null);
	const verifyStatus = $derived(verification && verification.target === block ? verification.status : null);

	async function handleVerify() {
		if (!block || policyMode !== 'step_up' || verifyStatus === 'pending') return;
		const request = { target: block, status: 'pending' } as const;
		verification = request;
		try {
			await goto('/inbox');
			if (active && verification === request) verification = null;
		} catch {
			if (active && verification === request) verification = { target: request.target, status: 'failed' };
		}
	}

	const reference = $derived({ value: block ? validReference(block.correlation_id) : ref });
	type CopyNotice = { target: typeof reference; result: 'pending' | 'copied' | 'manual' };
	let notice = $state.raw<CopyNotice | null>(null);
	const copyResult = $derived(notice?.target === reference ? notice.result : null);

	async function copyReference() {
		const target = reference;
		if (!target.value || copyResult === 'pending') return;
		notice = { target, result: 'pending' };
		try {
			await navigator.clipboard.writeText(target.value);
			if (active && target === reference) notice = { target, result: 'copied' };
		} catch {
			if (active && target === reference) notice = { target, result: 'manual' };
		}
	}

	let downloadState = $state<'closed' | 'loading' | 'ready' | 'failed'>('closed');
	let options = $state<ReturnType<typeof installationOptions>>([]);
	let manifestRequest: AbortController | undefined;
	let installButton: HTMLButtonElement | undefined;
	let downloadHeading: HTMLHeadingElement | undefined = $state(undefined);

	onMount(() => {
		active = true;
		h1El?.focus();
		return () => {
			active = false;
			manifestRequest?.abort();
		};
	});

	async function closeDownloads() {
		manifestRequest?.abort();
		downloadState = 'closed';
		options = [];
		await tick();
		if (active) installButton?.focus();
	}

	async function loadDownloads() {
		if (block || native || downloadState === 'loading') return;
		const request = new AbortController();
		manifestRequest = request;
		downloadState = 'loading';
		await tick();
		if (request.signal.aborted) return;
		downloadHeading?.focus();
		try {
			const response = await httpRequest('/downloads', {
				loginRedirect: null,
				mode: 'same-origin',
				redirect: 'error',
				signal: request.signal
			});
			if (request.signal.aborted) return;
			const manifest: unknown = await response.json();
			if (request.signal.aborted) return;
			options = installationOptions(manifest);
			downloadState = 'ready';
		} catch {
			if (!request.signal.aborted) downloadState = 'failed';
		}
	}

	function toggleDownloads(event: MouseEvent) {
		if (downloadState === 'loading') return;
		installButton = event.currentTarget as HTMLButtonElement;
		if (downloadState === 'closed') void loadDownloads();
		else void closeDownloads();
	}

	// Only an explicitly offered approval action can start this flow. Current
	// production hosts offer administrator help instead.
	async function handleRequestApproval() {
		if (!approvalAvailable || isLoading || phase === 'requested') return;
		isLoading = true;
		try {
			const headers = new Headers({ 'Content-Type': 'application/json' });
			await attachDeviceProofHeaders(headers);
			if (!active || !approvalAvailable) return;
			await httpRequest('/api/device/self-enroll', {
				method: 'POST',
				headers,
				loginRedirect: null,
			});
			if (active && approvalAvailable) phase = 'requested';
		} catch {
			if (active && approvalAvailable) phase = 'error';
		} finally {
			isLoading = false;
		}
	}

	async function handleCheckAgain() {
		if (!approvalAvailable || phase !== 'requested' || isLoading) return;
		isLoading = true;
		checkResult = null;
		try {
			const res = await httpRequest('/.well-known/jmap', {
				loginRedirect: null,
				allowStatuses: [401, 403],
			});
			if (!active || !approvalAvailable) return;
			if (res.ok) {
				// The existing route still decides admission after this liveness read.
				await goto('/inbox', { replaceState: true });
			} else {
				checkResult = res.status === 401 ? 'expired' : 'waiting';
			}
		} catch {
			if (active && approvalAvailable) checkResult = 'failed';
		} finally {
			isLoading = false;
		}
	}
</script>

{#snippet copyNotice()}
	<div class="bl-copy-notice" aria-live="polite" aria-atomic="true">
		{#if copyResult === 'copied'}
			{block ? t('blocked.copied') : t('device_lockdown.blocked.copied')}
		{:else if copyResult === 'manual'}
			{t('blocked.copy_manual')}
		{/if}
	</div>
{/snippet}

{#if block}
	<!-- ── CA-3b policy-block view (Design Task A) ── -->
	<main class="bl-page">
		<div class="bl-col">
			<img class="bl-wordmark" src="/brand/logo-wordmark.svg" width="120" height="28" alt="setjoin" />

			{#if policyMode === 'report_only'}
				<!-- Report-only: info banner, NOT a wall — user can continue -->
				<div class="bl-report-banner" role="status" aria-live="polite">
					<p class="bl-report-text">{t('blocked.report_only', { reason: block.reason })}</p>
					<Button variant="primary" size="lg" onclick={() => history.back()}>
						{t('blocked.continue')}
					</Button>
				</div>
			{:else}
				<div class="bl-card">
					<!-- Shield/lock glyph — --text-tertiary (not red; block ≠ user fault) -->
					<div class="bl-icon" aria-hidden="true">
						<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="var(--text-tertiary)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
							<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
							<path d="M7 11V7a5 5 0 0 1 10 0v4"/>
						</svg>
					</div>

					<h1 class="bl-title" tabindex="-1" bind:this={h1El}>
						{policyMode === 'step_up' ? t('blocked.title_stepup') : t('blocked.title_hard')}
					</h1>

					{#if policyMode === 'hard'}
						<p class="bl-body">{t('blocked.signin_ok')}</p>
					{/if}

					<!-- Reason callout — never JSON.stringify(block) -->
					{#if block.reason}
						<div class="bl-reason">{block.reason}</div>
					{/if}

					<!-- CTA -->
					<div class="bl-actions">
						{#if policyMode === 'step_up'}
							<Button variant="primary" size="lg" class="bl-btn-full" onclick={handleVerify} disabled={verifyStatus === 'pending'}>
								{t('blocked.verify')}
							</Button>
							{#if verifyStatus === 'failed'}
								<p class="bl-body" role="alert">{t('blocked.offline_contact')}</p>
							{/if}
						{:else if contactEmail}
							<a class="bl-contact-link" href={'mailto:' + contactEmail}>
								{t('blocked.contact_it')}
							</a>
						{:else}
							<p class="bl-body">{t('blocked.offline_contact')}</p>
						{/if}
					</div>

					<!-- Copyable correlation-ID chip (only when id is non-empty) -->
					{#if reference.value}
						<div class="bl-id-row">
							<span class="bl-id-chip">{reference.value}</span>
							<button
								class="bl-copy-btn"
								aria-label={t('blocked.copy_id')}
								onclick={copyReference}
								disabled={copyResult === 'pending'}
							>
								{#if copyResult === 'copied'}
									<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>
								{:else}
									<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
								{/if}
							</button>
						</div>
						{@render copyNotice()}
						<p class="bl-quote-hint">{t('blocked.quote_to_it')}</p>
					{/if}

					<!-- Tertiary recovery: switch user -->
					<a class="bl-switch-link" href="/login">{t('blocked.switch_user')}</a>
				</div>
			{/if}
		</div>
	</main>
{:else}
	<!-- ── CA-2 device lockdown view (existing) ── -->
<main class="bl-page" data-testid="blocked-page">
	<div class="bl-col">
		<!-- Brand mark (login-screen visual family) -->
		<img
			class="bl-wordmark"
			src="/brand/logo-wordmark.svg"
			width="120"
			height="28"
			alt="setjoin"
		/>

		<div class="bl-card">
			<!-- ShieldAlert in --warning-fg: recoverable, not an alarm -->
			<div class="bl-icon" aria-hidden="true">
				<Icon name="ShieldAlert" size={40} strokeWidth={1.5} color="var(--warning-fg)" />
			</div>

			<div class="bl-intro">
				<h1
					bind:this={h1El}
					tabindex="-1"
					class="bl-title"
					data-testid="blocked-title"
				>
					{t(copy.titleKey)}
				</h1>

				<p class="bl-body" data-testid="blocked-body">{t(copy.bodyKey)}</p>

				<!-- Requested sub-state: success body addition -->
				{#if phase === 'requested' && approvalAvailable}
					<p class="bl-body bl-ack" data-testid="blocked-ack">
						{t('device_lockdown.blocked.requested_ack')}
					</p>
				{/if}
			</div>

			<!-- Recovery actions -->
			<div class="bl-actions" data-testid="blocked-actions">
				{#each copy.actions as action (action.id)}
					{#if action.id === 'request_approval' && approvalAvailable}
						{#if phase === 'requested'}
							<!-- Waiting state: show the requested badge + Check again -->
							<div class="bl-requested-badge" role="status" data-testid="blocked-requested-badge">
								<Icon name="Clock" size={16} strokeWidth={1.75} color="var(--text-secondary)" aria-hidden="true" />
								<span>{t('device_lockdown.blocked.requested')}</span>
							</div>
							<Button
								variant="secondary"
								size="lg"
								class="bl-btn-full"
								disabled={isLoading}
								onclick={handleCheckAgain}
								data-testid="blocked-check-again"
							>
								{#if isLoading}
									<Spinner size={16} label={t('device_lockdown.blocked.checking')} />&nbsp;{t('device_lockdown.blocked.checking')}
								{:else}
									{t('device_lockdown.blocked.check_again')}
								{/if}
							</Button>
							{#if checkResult}
								<p class="bl-body" role="status">{t(`device_lockdown.blocked.check_${checkResult}`)}</p>
							{/if}
						{:else}
							<!-- First-time / error: primary request-approval CTA -->
							<Button
								variant={action.primary ? 'primary' : 'secondary'}
								size="lg"
								class="bl-btn-full"
								disabled={isLoading}
								onclick={handleRequestApproval}
								data-testid="blocked-request-btn"
							>
								{#if isLoading}
									<Spinner size={16} label={t('device_lockdown.blocked.requesting')} />&nbsp;{t('device_lockdown.blocked.requesting')}
								{:else}
									{t(action.labelKey)}
								{/if}
							</Button>
						{/if}
					{:else if action.id === 'install_app' && !native}
						<Button
							variant={action.primary ? 'primary' : 'secondary'}
							size="lg"
							class="bl-btn-full"
							onclick={toggleDownloads}
							aria-expanded={downloadState !== 'closed'}
							aria-controls={downloadState !== 'closed' ? 'install-options' : undefined}
							disabled={downloadState === 'loading'}
							data-testid="blocked-install-btn"
						>
							{t(action.labelKey)}
						</Button>
						{#if downloadState !== 'closed'}
							<section id="install-options" aria-labelledby="install-heading">
								<h2 id="install-heading" tabindex="-1" bind:this={downloadHeading}>
									{t('device_lockdown.blocked.choose_platform')}
								</h2>
								{#if downloadState === 'loading'}
									<p role="status">{t('device_lockdown.blocked.loading_packages')}</p>
								{:else if downloadState === 'failed'}
									<p role="alert">{t('device_lockdown.blocked.packages_failed')}</p>
									<Button variant="secondary" onclick={loadDownloads}>{t('common.retry')}</Button>
								{:else if options.length === 0}
									<p role="status">{t('device_lockdown.blocked.no_packages')}</p>
								{:else}
									<ul data-sveltekit-preload-data="off">
										{#each options as option (option.slug)}
											<li>
												<a href={'/downloads/' + option.slug} data-sveltekit-reload>
													<span>{option.label}</span>
													<span class="bl-package-ext">.{option.ext}</span>
												</a>
											</li>
										{/each}
									</ul>
								{/if}
								<Button variant="ghost" onclick={closeDownloads}>{t('common.back')}</Button>
							</section>
						{/if}
					{:else if action.id === 'contact_admin'}
						{#if contactEmail}
							<a class="bl-contact-link" href={'mailto:' + contactEmail} data-testid="blocked-contact-link">
								{t(action.labelKey)}
							</a>
						{:else}
							<p class="bl-body">{t('blocked.offline_contact')}</p>
						{/if}
					{/if}
				{/each}

				{#if phase === 'error' && approvalAvailable}
					<div class="bl-error" role="alert" data-testid="blocked-error">
						{t('device_lockdown.blocked.request_error')}
					</div>
				{/if}
			</div>

			<!-- Tertiary: de-emphasised copyable reference id (admin aid, not shouted at user) -->
			{#if ref}
				<div class="bl-ref-row" data-testid="blocked-ref-row">
					<span class="bl-ref-text">{t('device_lockdown.blocked.reference', { ref })}</span>
					<button
						class="bl-copy-btn"
						aria-label={t('device_lockdown.blocked.copy_ref_aria', { ref })}
						onclick={copyReference}
						disabled={copyResult === 'pending'}
						data-testid="blocked-copy-ref"
					>
						<Icon name="Copy" size={14} strokeWidth={1.75} aria-hidden="true" />
					</button>
				</div>
				{@render copyNotice()}
			{/if}
		</div>
	</div>
</main>
{/if}

<style>
	/* ── Page ── */
	.bl-page {
		min-height: 100%;
		overflow-wrap: anywhere;
		display: flex;
		align-items: center;
		justify-content: center;
		padding: 24px;
		background: var(--surface-page);
	}

	.bl-col {
		width: min(400px, 100%);
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: 20px;
		/* Entrance animation: fade + 8px slide-up (login-card family) */
		animation: bl-enter var(--duration-base, 200ms) var(--ease-out, ease-out) both;
	}

	@keyframes bl-enter {
		from {
			opacity: 0;
			transform: translateY(8px);
		}
		to {
			opacity: 1;
			transform: translateY(0);
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.bl-col {
			animation: none;
		}
	}

	/* ── Wordmark ── */
	.bl-wordmark {
		display: block;
		margin: 0 auto;
	}

	:global([data-theme='dark']) .bl-wordmark {
		content: url('/brand/logo-wordmark-dark.svg');
	}

	/* ── Card ── */
	.bl-card {
		min-width: 0;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
		box-shadow: var(--shadow-sm);
		padding: 28px 24px;
		display: flex;
		flex-direction: column;
		gap: 16px;
	}

	/* ── Icon ── */
	.bl-icon {
		display: flex;
		justify-content: center;
		margin-bottom: 4px;
	}

	/* ── Typography ── */
	.bl-title {
		font-size: var(--text-xl);
		font-weight: 600;
		letter-spacing: -0.01em;
		margin: 0;
		color: var(--text-primary);
		text-align: center;
		/* allow focus for programmatic focus-on-mount; visually invisible */
		outline: none;
	}

	.bl-body {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: 1.5;
		text-align: center;
	}

	.bl-ack {
		color: var(--text-secondary);
	}

	.bl-intro,
	#install-options {
		display: grid;
		gap: var(--space-3);
	}

	#install-options {
		min-width: 0;
		padding: var(--space-3) 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	#install-heading {
		margin: 0;
		font-size: var(--text-md);
		color: var(--text-primary);
	}

	#install-options p,
	#install-options ul {
		margin: 0;
		padding: 0;
		list-style: none;
	}

	#install-options a {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1);
		min-height: var(--touch-target-min);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
		color: var(--link);
		text-decoration: underline;
		text-underline-offset: 0.18em;
	}

	#install-options a:hover {
		background: var(--surface-hover);
	}

	.bl-package-ext {
		font-family: var(--font-mono);
	}

	.bl-copy-notice {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		text-align: center;
	}

	.bl-copy-notice:empty {
		position: absolute;
	}

	/* ── Requested badge ── */
	.bl-requested-badge {
		display: flex;
		align-items: center;
		justify-content: center;
		gap: 6px;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		padding: 8px 0;
	}

	/* ── Actions ── */
	.bl-actions {
		display: flex;
		flex-direction: column;
		gap: 10px;
	}

	/* Full-width buttons for touch / mobile */
	.bl-actions :global(.bl-btn-full) {
		width: 100%;
	}

	.bl-page :global(.sj-btn) {
		height: auto;
		min-height: var(--touch-target-min);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	/* ── Error ── */
	.bl-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg, color-mix(in srgb, var(--danger-fg) 10%, transparent));
		border-radius: var(--radius-sm);
		padding: 10px 12px;
		text-align: center;
	}

	/* ── Contact link ── */
	.bl-contact-link {
		text-align: center;
		font-size: var(--text-sm);
		color: var(--link);
		text-decoration: none;
		padding: 4px 0;
		min-height: var(--touch-target-min);
		display: flex;
		align-items: center;
		justify-content: center;
	}

	.bl-contact-link:hover {
		text-decoration: underline;
	}

	/* ── Reference row ── */
	.bl-ref-row {
		display: flex;
		align-items: center;
		justify-content: center;
		gap: 6px;
		margin-top: 8px;
	}

	.bl-ref-text {
		min-width: 0;
		user-select: text;
		font-size: var(--text-xs);
		color: var(--text-secondary);
		font-family: var(--font-mono, monospace);
	}

	.bl-copy-btn {
		display: inline-flex;
		flex-shrink: 0;
		align-items: center;
		border: none;
		background: none;
		padding: 4px;
		cursor: pointer;
		color: var(--text-secondary);
		border-radius: var(--radius-sm);
		min-height: var(--touch-target-min);
		min-width: var(--touch-target-min);
		justify-content: center;
	}

	.bl-copy-btn:hover {
		color: var(--text-secondary);
		background: var(--surface-hover);
	}

	.bl-copy-btn:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	/* ── CA-3b policy block additions ── */

	/* report-only: info banner, not a wall */
	.bl-report-banner {
		width: min(400px, 100%);
		background: var(--info-bg);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: 20px;
		display: flex;
		flex-direction: column;
		gap: 12px;
		animation: bl-enter var(--duration-base, 200ms) var(--ease-out, ease-out) both;
	}

	.bl-report-text {
		font-size: var(--text-sm);
		color: var(--info-fg);
		margin: 0;
		line-height: 1.5;
	}

	/* reason callout — wraps, never truncates */
	.bl-reason {
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		padding: 10px 12px;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		line-height: 1.5;
		max-width: 100%;
		overflow-wrap: break-word;
	}

	/* correlation-ID chip row */
	.bl-id-row {
		display: flex;
		align-items: center;
		gap: 6px;
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		padding: 8px 10px;
	}

	.bl-id-chip {
		min-width: 0;
		user-select: text;
		font-family: var(--font-mono, monospace);
		font-size: var(--text-xs);
		color: var(--text-secondary);
		flex: 1;
		word-break: break-all;
	}

	.bl-quote-hint {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		margin: 0;
		text-align: center;
	}

	.bl-switch-link {
		text-align: center;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		text-decoration: none;
		padding: 4px 0;
		min-height: var(--touch-target-min);
		display: flex;
		align-items: center;
		justify-content: center;
	}
	.bl-switch-link:hover { text-decoration: underline; }
	.bl-switch-link:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--radius-sm); }

	.bl-contact-link:focus-visible,
	#install-options a:focus-visible,
	#install-heading:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 2px;
	}

	@media (prefers-reduced-motion: reduce) {
		.bl-report-banner {
			animation: none;
		}
	}

	@media (max-width: 480px) {
		.bl-page { padding: var(--space-3); }
		.bl-card { padding: var(--space-4); }
	}

	@media (forced-colors: active) {
		.bl-copy-btn:focus-visible,
		.bl-contact-link:focus-visible,
		.bl-switch-link:focus-visible,
		#install-options a:focus-visible,
		#install-heading:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>

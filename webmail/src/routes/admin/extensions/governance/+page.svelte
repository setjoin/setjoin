<svelte:options runes={true} />

<script lang="ts">
	import SidecarControlPanel from '$lib/components/admin/sidecar-control/SidecarControlPanel.svelte';
	import { Badge, Button, Dialog, Input } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { authGeneration } from '$lib/stores/auth';
	import { copy } from './copy';
	import {
		extension, macroAudit, policies, reviewPin, reviewStatus, revokeApproval, type Approval
	} from './governance';

	let { sidecarControlEnabled = false }: { sidecarControlEnabled?: boolean } = $props();

	const uid = $props.id();
	const c = $derived(copy[$locale]);
	let digest = $state('');
	let expiry = $state('');
	let now = $state(Date.now());
	let approval = $state.raw<Approval | null>(null);
	let dialog = $state.raw<'approve' | Approval | null>(null);
	const status = $derived(reviewStatus('extension', approval, now));
	const draft = $derived(reviewPin(digest, expiry, now));
	const formatter = $derived(new Intl.DateTimeFormat($locale, {
		timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
	}));

	function closeDialog() {
		dialog = null;
		digest = '';
		expiry = '';
	}

	$effect.pre(() => {
		void $authGeneration;
		approval = null;
		closeDialog();
	});

	function refreshTime() {
		now = Date.now();
		if (dialog && dialog !== 'approve' && reviewStatus('extension', approval, now) !== 'approved') {
			closeDialog();
		}
	}

	// Wake at expiry, including while a decision is open. Bound long timers and recheck after sleep.
	$effect(() => {
		const deadline = status === 'approved' ? approval?.expiresAt : draft.approval?.expiresAt;
		if (deadline === undefined) return;
		const timer = window.setTimeout(refreshTime, Math.min(deadline - now, 60_000));
		return () => window.clearTimeout(timer);
	});

	function openDialog() {
		refreshTime();
		dialog = status === 'approved' ? approval : 'approve';
	}

	function applyDecision() {
		refreshTime();
		if (!dialog) return;
		if (dialog === 'approve') {
			const checked = reviewPin(digest, expiry, now);
			if (!checked.approval || status === 'approved') return;
			approval = checked.approval;
		} else {
			approval = revokeApproval(approval, dialog, now);
		}
		closeDialog();
	}
</script>

<svelte:head><title>{c.title}</title></svelte:head>
<svelte:window onfocus={refreshTime} />

{#snippet packageDetails()}
	<div class="stack">
		<div class="row">
			<strong>{extension.id} · {extension.version}</strong>
			<span>{c.scope}</span>
		</div>
		<p>{c.digest} <code>{extension.sha256}</code></p>
		{#if approval && status === 'approved'}
			<p>{c.expiry} <strong>{formatter.format(approval.expiresAt)}</strong></p>
		{/if}
	</div>
{/snippet}

<div class="governance" lang={$locale}>
	<header class="stack">
		<div class="row">
			<h1>{c.title}</h1>
			<Badge variant="info" label={c.preview} />
		</div>
		<p>{c.intro}</p>
	</header>

	<section class="review" aria-labelledby="{uid}-extension">
		<div class="row">
			<h2 id="{uid}-extension">{c.extension}</h2>
			<div role="status" aria-atomic="true">
				<Badge dot variant={status === 'approved' ? 'info' : 'warning'} label={c[status]} />
			</div>
		</div>
		{@render packageDetails()}
		<div class="row">
			{#if status === 'approved'}<p>{c.consent}</p>{/if}
			<Button variant={status === 'approved' ? 'secondary' : 'primary'} aria-haspopup="dialog" onclick={openDialog}>
				{status === 'approved' ? c.revoke : c.approve}
			</Button>
		</div>
	</section>

	<section aria-labelledby="{uid}-audit">
		<div class="row">
			<h2 id="{uid}-audit">{c.audit}</h2>
			<Badge dot variant="warning" label={c[reviewStatus('macro', approval, now)]} />
		</div>
		<p>{c.auditNote}</p>
		{#each macroAudit.modules as item (item.name)}
			<div class="entry">
				<div class="stack">
					<strong>{item.name} · {item.kind.toUpperCase()}</strong>
					<span>{c[item.verdict]}</span>
				</div>
				<div class="stack">
					{#each item.findings as finding (finding.line + '-' + finding.category)}
						{#if finding.category !== 'syntax'}
							<p>
								{#if finding.category === 'event' || finding.category === 'objectModel' || finding.category === 'xlm4'}
									{c[finding.category]} ·
								{/if}
								{c.line} {finding.line} <code>{finding.text}</code>
							</p>
						{/if}
					{/each}
				</div>
			</div>
		{/each}
	</section>

	<section aria-labelledby="{uid}-policies">
		<h2 id="{uid}-policies">{c.policy}</h2>
		{#each policies as policy (policy.sample.id)}
			{@const kind = policy.sample.kind === 'office-script' ? 'script' : 'connector'}
			<div class="entry">
				<div class="stack">
					<strong>{c[policy.sample.kind]}</strong>
					<Badge dot variant="warning" label={c[reviewStatus(kind, approval, now)]} />
				</div>
				<p>{c[policy.classification]}</p>
			</div>
		{/each}
	</section>

	<section aria-labelledby="{uid}-desktop">
		<div class="row">
			<h2 id="{uid}-desktop">{c.desktop}</h2>
			<Badge dot variant="danger" label={c[reviewStatus('com', approval, now)]} />
		</div>
		<p>{c.boundary}</p>
	</section>

	{#if sidecarControlEnabled === true}
		<SidecarControlPanel />
	{/if}

	<Dialog open={dialog !== null} title={dialog === 'approve' ? c.approve : c.question}
		onClose={closeDialog} focusableBody={dialog !== 'approve'}>
		<div class="stack">
			{@render packageDetails()}
			{#if dialog === 'approve'}
				<Input label={c.pin} mono required autocomplete="off" spellcheck={false}
					hint={c.hint} bind:value={digest} oninput={refreshTime}
					error={digest && draft.digestError ? c[draft.digestError] : undefined} />
				<Input label={c.expiry} type="datetime-local" required bind:value={expiry} oninput={refreshTime}
					error={expiry && draft.expiryError ? c[draft.expiryError] : undefined} />
				<p>{c.consent}</p>
			{:else}
				<p>{c.consequence}</p>
			{/if}
		</div>
		{#snippet footer()}
			<div class="row">
				<Button variant="secondary" onclick={closeDialog}>{c.cancel}</Button>
				{#if dialog === 'approve'}
					<Button disabled={!draft.approval} onclick={applyDecision}>{c.approve}</Button>
				{:else}
					<Button variant="danger" onclick={applyDecision}>{c.revokeNow}</Button>
				{/if}
			</div>
		{/snippet}
	</Dialog>
</div>

<style>
	.governance, section, .stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}

	.governance {
		gap: var(--space-6);
		color: var(--text-secondary);
		font-size: var(--text-md);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
		align-items: center;
		justify-content: space-between;
	}

	h1, h2, strong {
		margin: 0;
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
		line-height: var(--leading-snug);
	}

	h1 { font-size: var(--text-2xl); }
	h2 { font-size: var(--text-lg); }
	p { margin: 0; }
	code { font: var(--text-sm) var(--font-mono); color: var(--text-primary); }

	.review {
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-4);
		gap: var(--space-3);
	}

	.entry {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 2fr);
		gap: var(--space-3);
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-3) var(--space-1);
	}

	.entry .stack {
		justify-items: start;
		align-content: start;
		gap: var(--space-1);
	}

	@media (width <= 767px) {
		.entry { grid-template-columns: minmax(0, 1fr); }
	}

	@media (forced-colors: active) {
		.review, .entry { border-color: currentcolor; }
	}
</style>

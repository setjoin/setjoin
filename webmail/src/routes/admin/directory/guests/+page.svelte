<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import Icon from '$lib/components/Icon.svelte';
	import { Badge, Button, Checkbox, Input, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { exampleGuest, reviewGuestAccess } from './guestLifecycle';

	const labels = $derived(copy[$locale]);
	const initialTime = Date.now();
	let nowMs = $state(initialTime);
	let scenario = $state(exampleGuest(initialTime));
	const review = $derived(reviewGuestAccess(scenario, nowMs));
	const inviteError = $derived(review.blockers.find(reason =>
		reason === 'invalidInviteExpiry' || reason === 'inviteExpired'
	));
	const accountError = $derived(review.blockers.find(reason =>
		reason === 'invalidAccountExpiry' || reason === 'accountExpired'
	));

	function reset() {
		nowMs = Date.now();
		scenario = exampleGuest(nowMs);
	}

	// Both cutoffs fall on minute boundaries. Recheck after a suspended tab resumes.
	onMount(() => {
		let timer: number;
		function refreshClock() {
			window.clearTimeout(timer);
			nowMs = Date.now();
			timer = window.setTimeout(refreshClock, 60_000 - nowMs % 60_000);
		}
		refreshClock();
		document.addEventListener('visibilitychange', refreshClock);
		return () => {
			window.clearTimeout(timer);
			document.removeEventListener('visibilitychange', refreshClock);
		};
	});
</script>

<svelte:head>
	<title>{labels.title}</title>
</svelte:head>

<section class="preview" lang={$locale} aria-labelledby="guest-preview-title">
	<header>
		<h1 id="guest-preview-title">{labels.title}</h1>
		<Button variant="secondary" onclick={reset}>{labels.reset}</Button>
	</header>
	<p>{labels.intro}</p>

	<div class="panel">
		<section aria-labelledby="guest-timing">
			<h2 id="guest-timing">{labels.timing}</h2>
			<div class="fields">
				<Input
					id="guest-invite-expiry"
					type="datetime-local"
					label={labels.inviteExpiry}
					hint={labels.inviteHint}
					bind:value={scenario.inviteExpiresAt}
					aria-invalid={!!inviteError}
					aria-describedby={inviteError}
					required
				/>
				<Input
					id="guest-account-expiry"
					type="datetime-local"
					label={labels.accountExpiry}
					hint={labels.accountHint}
					bind:value={scenario.accountExpiresAt}
					aria-invalid={!!accountError}
					aria-describedby={accountError}
					required
				/>
			</div>
		</section>

		<section aria-labelledby="guest-identity">
			<div class="identity">
				<h2 id="guest-identity">{labels.identity}</h2>
				{#if scenario.externalBadge}
					<Badge variant="info" label={labels.external} />
				{/if}
			</div>
			<div class="fields">
				<Select
					id="guest-role"
					label={labels.role}
					bind:value={scenario.requestedRole}
					options={[
						{ value: 'guest', label: labels.guest },
						{ value: 'member', label: labels.member }
					]}
					aria-invalid={review.blockers.includes('guestRoleRequired')}
					aria-describedby={review.blockers.includes('guestRoleRequired') ? 'guestRoleRequired' : undefined}
				/>
				<Checkbox id="guest-badge" label={labels.showBadge} bind:checked={scenario.externalBadge} />
			</div>
		</section>

		<section aria-labelledby="guest-disclosure">
			<h2 id="guest-disclosure">{labels.disclosure}</h2>
			<p>{labels.notice}</p>
			<Checkbox
				id="guest-disclosure-accepted"
				label={labels.accepted}
				bind:checked={scenario.disclosureAccepted}
			/>
		</section>

		<div class="result" class:allowed={review.allowed} role="status" aria-atomic="true">
			<strong>
				<Icon name={review.allowed ? 'ShieldCheck' : 'ShieldAlert'} size={20} />
				{review.allowed ? labels.allowed : labels.blocked}
			</strong>
			{#if !review.allowed}
				<ul>
					{#each review.blockers as reason (reason)}
						<li id={reason}>{labels.reasons[reason]}</li>
					{/each}
				</ul>
			{/if}
		</div>
	</div>
</section>

<style>
	.preview {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	header, .identity, strong {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}

	header {
		flex-wrap: wrap;
		justify-content: space-between;
	}

	h1, h2, p, ul {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
	}

	h2 {
		font-size: var(--text-lg);
	}

	p {
		max-width: 75ch;
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}

	.panel {
		margin-top: var(--space-2);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
	}

	.panel section, .result {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
	}

	.panel section + section {
		border-top: 1px solid var(--border-default);
	}

	.fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 32ch), 1fr));
		align-items: start;
		gap: var(--space-4);
	}

	.fields > :global(*) {
		min-width: 0;
	}

	.panel :global(.sj-check) {
		align-self: end;
		justify-self: start;
		min-height: var(--control-height);
	}

	.result {
		background: var(--warning-bg);
		border-radius: 0 0 var(--radius-lg) var(--radius-lg);
	}

	.result.allowed {
		background: var(--success-bg);
	}

	strong {
		color: var(--warning-fg);
	}

	.allowed strong {
		color: var(--success-fg);
	}

	ul {
		padding-inline-start: var(--space-5);
		line-height: var(--leading-relaxed);
	}

	@media (pointer: coarse), (width <= 767px) {
		.panel :global(.sj-check) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.result {
			border-top: 1px solid currentcolor;
		}
	}
</style>

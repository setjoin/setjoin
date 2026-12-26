<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { locale, localeCode } from '$lib/i18n';

	// Only active, server-classified memberships belong here. Domains are display data.
	interface Guest {
		userId: number;
		displayName: string;
		domain: string;
		sinceJoinedAt: string | null;
		canDownload: boolean;
		canExport: boolean;
	}

	let {
		channelId,
		channelName,
		guests,
		federatedDomains,
		pendingInviteDomains = [],
		onRevokeGuest,
	}: {
		channelId: number;
		channelName: string;
		guests: readonly Guest[];
		federatedDomains: readonly string[];
		/** One domain per pending invitation, separate from active access. */
		pendingInviteDomains?: readonly string[];
		/** Omit for read-only viewers. The parent verifies the receipt and refreshes the roster. */
		onRevokeGuest?: (channelId: number, userId: number) => Promise<void>;
	} = $props();

	const panelId = $props.id();
	const domainKey = (domain: string) => domain.trim().toLowerCase();
	const partners = $derived(new SvelteSet(federatedDomains.map(domainKey)));
	const domains = $derived.by(() => {
		const groups = new SvelteMap<string, Guest[]>();
		for (const domain of partners) groups.set(domain, []);
		for (const guest of guests) {
			const domain = domainKey(guest.domain);
			const group = groups.get(domain);
			if (group) group.push(guest);
			else groups.set(domain, [guest]);
		}
		return groups;
	});
	const pending = $derived([...new SvelteSet(pendingInviteDomains.map(domainKey))]);
	const timestamp = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), {
			dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC', hourCycle: 'h23',
		});
	});

	interface Confirmation {
		channelId: number;
		userId: number;
		displayName: string;
		domain: string;
		sinceJoinedAt: string | null;
		trigger: HTMLButtonElement;
	}

	let selection = $state.raw<Confirmation | null>(null);
	const selectedMember = $derived(selection && guests.find((guest) => guest.userId === selection?.userId));
	let phase = $state<'confirm' | 'pending' | 'failed' | 'complete'>('confirm');
	let cancelButton = $state<HTMLButtonElement>();
	let heading: HTMLHeadingElement | undefined;

	function matches(target: Confirmation, guest: Guest): boolean {
		return channelId === target.channelId && guest.userId === target.userId &&
			guest.displayName === target.displayName && guest.domain === target.domain &&
			guest.sinceJoinedAt === target.sinceJoinedAt;
	}

	// A room switch, rejoined guest or permission change must invalidate an old prompt.
	$effect(() => {
		const target = selection;
		if (!target) return;
		// A roster refresh can remove the row before either outcome is known.
		const valid = selectedMember ? matches(target, selectedMember) : phase !== 'confirm';
		if (!onRevokeGuest || channelId !== target.channelId || !valid) selection = null;
	});

	$effect(() => {
		if (phase === 'confirm') cancelButton?.focus();
	});

	function begin(guest: Guest, trigger: HTMLButtonElement): void {
		if (phase === 'pending' && selection) return;
		const { userId, displayName, domain, sinceJoinedAt } = guest;
		selection = { channelId, userId, displayName, domain, sinceJoinedAt, trigger };
		phase = 'confirm';
	}

	async function cancel(): Promise<void> {
		if (!selection || phase === 'pending') return;
		const { trigger } = selection;
		selection = null;
		await tick();
		trigger.focus();
	}

	function handleKey(event: KeyboardEvent): void {
		if (event.key !== 'Escape') return;
		event.stopPropagation();
		event.preventDefault();
		void cancel();
	}

	async function revoke(): Promise<void> {
		const target = selection;
		if (!target || !onRevokeGuest || phase === 'pending' || phase === 'complete') return;
		if (!guests.some((guest) => matches(target, guest))) return;
		phase = 'pending';
		try {
			await onRevokeGuest(target.channelId, target.userId);
			if (selection !== target || channelId !== target.channelId) return;
			phase = 'complete';
			// Leave focus alone if the user moved on during the request.
			const focused = document.activeElement;
			if (focused === document.body || cancelButton?.closest('fieldset')?.contains(focused)) {
				heading?.focus();
			}
		} catch {
			if (selection === target && channelId === target.channelId) phase = 'failed';
		}
	}
</script>

{#snippet revokeFailure()}
	<p role="alert">Could not revoke access. Check the room membership and try again.</p>
{/snippet}

<section aria-labelledby={panelId}>
	<header>
		<h2 id={panelId} tabindex="-1" bind:this={heading}>Room access · <bdi>{channelName}</bdi></h2>
		{#if domains.size === 0}
			<span class="badge internal">
				<svg aria-hidden="true" viewBox="0 0 24 24"><path d="M12 3 4 6v6q0 6 8 10 8-4 8-10V6zM8 12l3 3 5-6" /></svg>
				Internal
			</span>
		{/if}
	</header>
	<div role="status">
		{#if selection && selection.channelId === channelId}
			{#if phase === 'pending'}Revoking access for <bdi>{selection.displayName}</bdi>…
			{:else if phase === 'complete'}Access revoked for <bdi>{selection.displayName}</bdi>.{/if}
		{/if}
	</div>

	{#if selection && selection.channelId === channelId && phase === 'failed' && !selectedMember}
		{@render revokeFailure()}
	{/if}

	{#if pending.length}
		<div class="warning" role="alert">
			<strong>Pending invitations ({pendingInviteDomains.length})</strong>
			<p>Check your sharing policy before granting access to {pending.join(', ')}.</p>
		</div>
	{/if}

	{#if domains.size}
		<h3>External domains</h3>
		<ul aria-label="External domains">
			{#each domains as [domain, members] (domain)}
				<li>
					<div class="row">
						<strong><bdi dir="ltr">{domain || 'Domain unavailable'}</bdi></strong>
						{#if partners.has(domain)}
							<span class="badge federated">
								<svg aria-hidden="true" viewBox="0 0 24 24">
									<circle cx="12" cy="12" r="9" /><ellipse cx="12" cy="12" rx="4" ry="9" /><path d="M3 12h18" />
								</svg>
								Federated
							</span>
						{/if}
					</div>
					{#each members as guest (guest.userId)}
						{@const selected = selection !== null && matches(selection, guest)}
						{@const joined = Date.parse(guest.sinceJoinedAt ?? '')}
						<div class="member">
							<div class="row">
								<span class="badge guest">
									<svg aria-hidden="true" viewBox="0 0 24 24">
										<circle cx="10" cy="7" r="4" /><path d="M3 21v-2a6 6 0 0 1 6-6h2a6 6 0 0 1 6 6v2M20 7v6m-3-3h6" />
									</svg>
									Guest
								</span>
								<bdi>{guest.displayName}</bdi>
								{#if onRevokeGuest}
									<button
										type="button"
										hidden={selected}
										disabled={!!selection && phase === 'pending'}
										aria-label={`Revoke access for ${guest.displayName} at ${domain}`}
										onclick={(event) => begin(guest, event.currentTarget)}
									>Revoke access</button>
								{/if}
							</div>
							<p>
								{#if guest.sinceJoinedAt && Number.isFinite(joined)}
									History only since joining on
									<time datetime={guest.sinceJoinedAt}>{timestamp.format(joined)} UTC</time>
								{:else}
									History start unavailable
								{/if}
							</p>
							{#if !guest.canDownload && !guest.canExport}
								<p>Downloads and exports are disabled by policy.</p>
							{:else if !guest.canDownload || !guest.canExport}
								<p>{guest.canDownload ? 'Exports' : 'Downloads'} are disabled by policy.</p>
							{/if}
							{#if selected && phase !== 'complete'}
								<fieldset>
									<legend>Revoke access for <bdi>{guest.displayName}</bdi>?</legend>
									<p>They will lose access to <bdi>{channelName}</bdi> immediately.</p>
									<div class="row">
										<button type="button" bind:this={cancelButton} disabled={phase === 'pending'}
											onclick={() => void cancel()} onkeydown={handleKey}>Cancel</button>
										<button type="button" class="danger" aria-disabled={phase === 'pending'}
											onclick={() => void revoke()} onkeydown={handleKey}>Confirm revocation</button>
									</div>
									{#if phase === 'failed'}
										{@render revokeFailure()}
									{/if}
								</fieldset>
							{/if}
						</div>
					{/each}
				</li>
			{/each}
		</ul>
		{#if partners.size}
			<p>Federated organizations keep their own copies of messages under their own retention policies.</p>
		{/if}
	{/if}
</section>

<style>
	section, fieldset {
		min-inline-size: 0;
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	header, .row, .badge {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	header { justify-content: space-between; }
	h2, h3, p, ul, fieldset { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3, .member, fieldset, .warning, fieldset .row { margin-block-start: var(--space-2); }
	h3, p { color: var(--text-secondary); font-size: var(--text-sm); }
	ul { padding: 0; list-style: none; }
	li { padding-block: var(--list-item-py); font-size: var(--text-md); }
	li + li { border-block-start: 1px solid var(--border-default); }
	.badge {
		gap: var(--space-1);
		padding: var(--space-0-5) var(--space-2);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
	}
	svg {
		width: var(--space-4);
		height: var(--space-4);
		fill: none;
		stroke: currentColor;
		stroke-width: 1.75;
		stroke-linecap: round;
		stroke-linejoin: round;
	}
	.internal { background: var(--success-bg); }
	.internal svg { color: var(--success-fg); }
	.federated { background: var(--info-bg); }
	.federated svg { color: var(--info-fg); }
	.guest, .warning { background: var(--warning-bg); }
	.guest svg { color: var(--warning-fg); }
	.warning { padding: var(--space-2); border-radius: var(--radius-sm); }
	.warning p { color: inherit; }
	.member > .row button { margin-inline-start: auto; }
	button {
		min-block-size: var(--control-height);
		padding-inline: var(--space-3);
		border: 1px solid var(--border-strong);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font: inherit;
		font-size: var(--text-sm);
		cursor: pointer;
	}
	button:hover { background: var(--surface-hover); }
	button:active { background: var(--surface-pressed); }
	.danger, p[role='alert'] { color: var(--danger-fg); }
	.danger { border-color: currentColor; }
	button:disabled, button[aria-disabled='true'] {
		background: var(--surface-disabled);
		color: var(--text-disabled);
		border-color: var(--border-disabled);
		cursor: not-allowed;
	}
	:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	@media (pointer: coarse), (max-width: 767px) {
		button { min-block-size: var(--touch-target-min); min-inline-size: var(--touch-target-min); }
	}
	@media (forced-colors: active) {
		section, fieldset, .badge, button { border-color: ButtonBorder; }
		button:disabled, button[aria-disabled='true'] { color: GrayText; border-color: GrayText; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>

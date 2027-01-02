<svelte:options runes={true} />

<script lang="ts">
	// FederationRosterSheet — Pillar C2 Task 7. The room-federation roster
	// surface: any channel member may open it (federation_room_roster's own
	// R1 proof — no min-role restriction), but the invite/remove/re-admit
	// affordances only render for a hub-shaped room's owner/admin
	// (`canManage`) — a spoke mirror is read-only here by construction (its
	// mutating routes refuse BZ211 server-side; this sheet never even shows
	// the buttons that would hit that wall). The invite dialog carries the
	// RATIFIED Q1 divergence warning at invite time (not only in the export
	// manifest, per the grill hardening) — surfaced here, not a separate
	// component, since it only ever appears inside this flow.
	import { onDestroy } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { authGeneration } from '$lib/stores/auth';
	import * as chatApi from '$lib/chat/api';
	import type { FederationRoomRoster } from '$lib/chat/api';
	import { chatErrorMessage } from '$lib/chat/store.svelte';
	import { Dialog, Button, Input, Badge, EmptyState, Spinner, showToast } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';

	let {
		open,
		channelId,
		canManage,
		onClose,
		onChanged,
	}: {
		open: boolean;
		channelId: number;
		canManage: boolean;
		onClose: () => void;
		/** Called after any successful invite/remove — lets the caller (ChatApp)
		 *  refresh its own header-badge copy of the roster without this sheet
		 *  owning that state. */
		onChanged?: () => void;
	} = $props();

	let loading = $state(false);
	let loadError = $state('');
	let roster = $state<FederationRoomRoster | null>(null);
	const scope = $derived(`${$authGeneration}:${channelId}`);
	const pending = new SvelteSet<string>();
	const busy = $derived(pending.has(scope));
	const editable = $derived(open && canManage && roster?.isHub === true && !loading);
	let revision = 0;
	let destroyed = false;
	onDestroy(() => { destroyed = true; });

	async function load(): Promise<void> {
		const request = ++revision;
		const key = scope;
		const current = () => !destroyed && open && scope === key && request === revision;
		loading = true;
		loadError = '';
		try {
			const result = await chatApi.getFederationRoomRoster(channelId);
			if (!current()) return;
			if (result.members.some((m) => !['active', 'parked', 'revoked', 'left'].includes(m.state))) {
				roster = null;
				loadError = t('common.error');
				return;
			}
			roster = result;
		} catch (e) {
			if (!current()) return;
			loadError = chatErrorMessage(e);
			roster = null;
		} finally {
			if (current()) loading = false;
		}
	}

	// Reload whenever the sheet (re)opens for a (possibly different) channel —
	// the ChannelSettingsSheet reseed-guard pattern (lastKey), never mid-view.
	// Pillar C2 Task 7 review (M3): lastKey must be RESET on close, or
	// reopening for the SAME channel never refetches (the key `true:5` seen
	// on the first open is still lastKey when it reopens — `!open` on close
	// returned early WITHOUT clearing it) — the documented "remove last org
	// then reopen settings" flow would wedge on stale roster state until a
	// full page reload.
	let lastKey: string | null = null;
	let lastGeneration: number | undefined;
	$effect.pre(() => {
		const key = open ? scope : null;
		if (lastKey === key) return;
		const loginChanged = lastKey !== null && lastGeneration !== $authGeneration;
		lastKey = key;
		lastGeneration = $authGeneration;
		revision++;
		roster = null;
		loadError = '';
		loading = false;
		if (!open) return;
		if (loginChanged) {
			onClose();
			return;
		}
		void load();
	});

	let showInvite = $state(false);
	let inviteDomain = $state('');
	let inviteContact = $state('');
	let lastInviteKey: string | null = null;
	$effect.pre(() => {
		const key = open && canManage ? scope : null;
		if (lastInviteKey === key) return;
		lastInviteKey = key;
		showInvite = false;
		inviteDomain = '';
		inviteContact = '';
	});

	function openInvite(prefillDomain = ''): void {
		if (!editable || busy) return;
		inviteDomain = prefillDomain;
		inviteContact = '';
		showInvite = true;
	}

	function submitInvite(): void {
		const domain = inviteDomain.trim();
		const contact = inviteContact.trim();
		if (!showInvite || !domain || !contact) return;
		void mutate(() => chatApi.inviteFederationMember(channelId, domain, contact));
	}

	async function mutate(write: () => Promise<unknown>): Promise<void> {
		if (destroyed || !editable || busy) return;
		const key = scope;
		const current = () => !destroyed && scope === key;
		pending.add(key);
		try {
			await write();
			if (!current()) return;
			showInvite = false;
			if (open) await load();
			if (current()) onChanged?.();
		} catch (e) {
			if (current() && open && canManage) showToast(chatErrorMessage(e), { variant: 'danger' });
		} finally {
			pending.delete(key);
		}
	}

	// Badge variant per Q9-split state (Task 7's plan text: "amber depth-warn
	// / red parked / revoked / left states") — depthWarn is an amber OVERLAY
	// on an otherwise-active member, not its own state.
	function stateVariant(state: string, depthWarn: boolean): 'success' | 'warning' | 'danger' | 'neutral' {
		if (state === 'active') return depthWarn ? 'warning' : 'success';
		if (state === 'parked' || state === 'revoked') return 'danger';
		return 'neutral';
	}
	function stateLabel(state: string): string {
		if (state === 'active') return t('chat.federation.roster.state.active');
		if (state === 'parked') return t('chat.federation.roster.state.parked');
		if (state === 'revoked') return t('chat.federation.roster.state.revoked');
		return t('chat.federation.roster.state.left');
	}
</script>

<Dialog {open} title={t('chat.federation.roster.title')} {onClose}>
	<div class="fed-roster">
		{#if loading}
			<Spinner size={20} />
		{:else if loadError}
			<p class="fed-roster__error" role="alert">{loadError}</p>
		{:else if roster}
			{#if !roster.isHub}
				<p class="fed-roster__hub-note">{t('chat.federation.roster.hub', { domain: roster.hubDomain })}</p>
			{/if}
			{#if roster.members.length === 0}
				<EmptyState title={t('chat.federation.roster.empty')} />
			{:else}
				<ul class="fed-roster__list">
					{#each roster.members as m (m.domain)}
						<li class="fed-roster__row">
							<Badge variant={stateVariant(m.state, m.depthWarn)} label={stateLabel(m.state)} />
							<span class="fed-roster__domain">{m.domain}</span>
							{#if m.depthWarn}
								<span
									class="fed-roster__warn-icon"
									title={t('chat.federation.roster.depthWarn')}
									aria-label={t('chat.federation.roster.depthWarn')}
								>
									<Icon name="AlertTriangle" size={14} />
								</span>
							{/if}
							{#if editable}
								{#if m.state === 'active' || m.state === 'parked'}
									<Button
										variant="ghost"
										size="sm"
										disabled={busy}
										onclick={() => void mutate(() => chatApi.removeFederationMember(channelId, m.domain))}
									>
										{t('chat.federation.roster.remove')}
									</Button>
								{:else}
									<Button variant="ghost" size="sm" disabled={busy} onclick={() => openInvite(m.domain)}>
										{t('chat.federation.roster.readmit')}
									</Button>
								{/if}
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
			{#if editable}
				<Button variant="secondary" disabled={busy} onclick={() => openInvite()}>{t('chat.federation.roster.invite')}</Button>
			{/if}
		{/if}
	</div>
	{#snippet footer()}
		<Button variant="secondary" onclick={onClose}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<Dialog open={showInvite && editable} title={t('chat.federation.invite.title')} onClose={() => (showInvite = false)}>
	<div class="fed-roster__invite-form">
		<p class="fed-roster__warning">{t('chat.federation.invite.warning')}</p>
		<Input
			label={t('chat.federation.invite.memberDomain')}
			hint={t('chat.federation.invite.memberDomainHint')}
			bind:value={inviteDomain}
			disabled={busy}
		/>
		<Input
			label={t('chat.federation.invite.contactAddr')}
			hint={t('chat.federation.invite.contactAddrHint')}
			placeholder="user@domain.example"
			bind:value={inviteContact}
			disabled={busy}
		/>
	</div>
	{#snippet footer()}
		<Button
			variant="primary"
			disabled={busy || !inviteDomain.trim() || !inviteContact.trim()}
			onclick={submitInvite}
		>
			{busy ? t('common.loading') : t('chat.federation.invite.submit')}
		</Button>
		<Button variant="secondary" onclick={() => (showInvite = false)}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>

<style>
	.fed-roster {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.fed-roster__error {
		font-size: var(--text-sm);
		color: var(--text-danger);
		margin: 0;
	}
	.fed-roster__hub-note {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: 0;
	}
	.fed-roster__list {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.fed-roster__row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.fed-roster__domain {
		flex: 1;
		font-size: var(--text-sm);
		color: var(--text-primary);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.fed-roster__warn-icon {
		color: var(--warning-solid);
		display: inline-flex;
	}
	.fed-roster__invite-form {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.fed-roster__warning {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: 0;
		white-space: pre-line;
	}
</style>

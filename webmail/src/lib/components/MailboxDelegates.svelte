<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap } from 'svelte/reactivity';
	import type { SharingDelegate } from '$lib/api/sharing';
	import { Button, Dialog } from '$lib/components/ui';
	import { user } from '$lib/stores/auth';
	import { jmapSession } from '$lib/stores/session';
	import { t } from '$lib/i18n';

	let { delegates, busy, onRevoke }: {
		delegates: SharingDelegate[];
		busy: boolean;
		onRevoke: (userId: number) => Promise<void>;
	} = $props();

	// DELETE targets the grantee on the caller's primary mailbox, across all permissions.
	type Delegate = Pick<SharingDelegate, 'userId' | 'email'> & { permissions: string[] };
	const people = $derived.by(() => {
		const groups = new SvelteMap<number, Delegate>();
		for (const { userId, email, permission } of delegates) {
			const person = groups.get(userId);
			if (person) person.permissions.push(permission);
			else groups.set(userId, { userId, email, permissions: [permission] });
		}
		return [...groups.values()];
	});
	let target = $state<Delegate | null>(null);
	const mailbox = $derived($user?.email?.trim() || $jmapSession?.username?.trim() || t('sharing.my_mailbox'));

	function permissionLabel(permission: string): string {
		const key = `sharing.perm.${permission}`;
		const translated = t(key);
		return translated === key ? permission : translated;
	}

	function confirmRemoval() {
		if (!target || busy) return;
		const id = target.userId;
		target = null;
		void onRevoke(id);
	}
</script>

{#snippet levels(person: Delegate)}
	{#each person.permissions as permission (permission)}
		<span class="smd__level">{permissionLabel(permission)} <code>{permission}</code></span>
	{/each}
{/snippet}

<ul class="smd__list">
	{#each people as person (person.userId)}
		<li class="smd__row">
			<div class="smd__person">
				<span class="smd__email">{person.email}</span>
				{@render levels(person)}
			</div>
			<Button
				variant="ghost"
				size="sm"
				disabled={busy}
				aria-label={t('sharing.revoke_aria', {
					delegate: person.email,
					permission: person.permissions.map(permissionLabel).join(', '),
					mailbox
				})}
				onclick={() => {
					if (person.permissions.length > 1) target = person;
					else void onRevoke(person.userId);
				}}
			>
				{t('sharing.revoke')}
			</Button>
		</li>
	{/each}
</ul>

<Dialog open={target !== null} title={t('sharing.revoke')} onClose={() => (target = null)}>
	{#if target}
		<div class="smd__person">
			<p>{t('sharing.revoke_all', { delegate: target.email, mailbox })}</p>
			{@render levels(target)}
		</div>
	{/if}
	{#snippet footer()}
		<Button variant="secondary" onclick={() => (target = null)}>{t('common.cancel')}</Button>
		<Button variant="danger" disabled={busy} onclick={confirmRemoval}>{t('sharing.revoke')}</Button>
	{/snippet}
</Dialog>

<style>
	.smd__list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.smd__row {
		flex-wrap: wrap;
		gap: var(--space-2);
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.smd__person {
		overflow-wrap: anywhere;
		display: flex;
		flex-direction: column;
	}
	.smd__email {
		color: var(--text-primary);
	}
	.smd__level {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
</style>

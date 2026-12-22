<svelte:options runes={true} />

<script lang="ts">
	import type { DirectoryMember, DirectoryMembersResponse } from '$lib/stores/directory';
	import { directoryMembers } from '$lib/stores/directory';
	import { getPresence } from '$lib/chat/api';
	import { Avatar, Button, Pagination, type LocalPresence } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { normalizeAddresses, addressKindKey } from '$lib/utils/directoryAddresses';
	import { t } from '$lib/i18n';

	let {
		departmentId = 0,
		presenceByMemberId = {},
	}: {
		departmentId?: number;
		presenceByMemberId?: Record<string, LocalPresence | null>;
	} = $props();
	let members = $state<DirectoryMember[]>([]);
	let total = $state(0);
	let offset = $state(0);
	let loading = $state(false);
	let failed = $state(false);
	let fetchedPresence = $state<Record<string, LocalPresence>>({});
	let loadSeq = 0;

	const limit = 50;
	const page = $derived(Math.floor(offset / limit) + 1);

	async function hydratePresence(list: DirectoryMember[], seq: number) {
		const ids = list
			.filter(
				(m) =>
					!m.external &&
					!m.federated &&
					m.presence == null &&
					presenceByMemberId[m.id] === undefined &&
					/^\d+$/.test(m.id),
			)
			.map((m) => Number(m.id))
			.filter((id) => id > 0);
		if (ids.length === 0) return;
		try {
			const map = await getPresence(ids);
			if (seq !== loadSeq || !map || typeof map !== 'object') return;
			const next: Record<string, LocalPresence> = {};
			for (const [id, online] of Object.entries(map)) {
				if (typeof online === 'boolean') {
					next[id] = online ? 'available' : 'offline';
				}
			}
			fetchedPresence = next;
		} catch {
			// Best-effort presence lookup — offline/unauthenticated environments never fail directory rendering.
		}
	}

	async function load(id: number, start: number) {
		if (!Number.isSafeInteger(id) || id <= 0) return;
		const seq = ++loadSeq;
		loading = true;
		failed = false;
		offset = start;
		members = [];
		total = 0;
		fetchedPresence = {};
		try {
			const res: DirectoryMembersResponse = await directoryMembers(id, start, limit);
			if (seq !== loadSeq || departmentId !== id) return;
			if (!Array.isArray(res.list) || (res.departmentId != null && res.departmentId !== String(id)) ||
				(res.offset != null && res.offset !== start)) {
				failed = true;
				return;
			}
			members = res.list;
			total = res.total;
			void hydratePresence(res.list, seq);
		} catch {
			if (seq === loadSeq && departmentId === id) failed = true;
		} finally {
			if (seq === loadSeq && departmentId === id) loading = false;
		}
	}

	function goToPage(p: number) {
		void load(departmentId, Math.max(0, (p - 1) * limit));
	}

	$effect(() => {
		// Only the department resets pagination. A page request never re-runs this effect.
		void load(departmentId, 0);
		return () => { loadSeq++; };
	});
</script>

<div class="member-list">
	{#if !Number.isSafeInteger(departmentId) || departmentId <= 0}
		<p class="empty-text">{t('directory.members.choose')}</p>
	{:else if loading}
		<p class="loading-text" role="status">{t('directory.members.loading')}</p>
	{:else if failed}
		<div role="alert">
			<p>{t('directory.members.error')}</p>
			<Button variant="secondary" onclick={() => void load(departmentId, offset)}>{t('common.retry')}</Button>
		</div>
	{:else if members.length === 0}
		<p class="empty-text">{t('directory.members.empty')}</p>
	{:else}
		{#each members as m (m.id)}
			{@const addr = normalizeAddresses(m.addresses, m.email)}
			<div class="member-card">
				<Avatar
					name={m.displayName}
					src={m.avatar?.blobId ? `/api/blobs/${m.avatar.blobId}` : ''}
					size="lg"
					presence={!m.external && !m.federated ? (m.presence ?? presenceByMemberId[m.id] ?? fetchedPresence[m.id] ?? null) : null}
					external={Boolean(m.external)}
					federated={Boolean(m.federated)}
				/>
				<div class="member-info">
					<div class="member-name">
						{m.displayName}
						{#if m.isManager}
							<span class="manager-badge" title={t('directory.members.manager')}>
								<Icon name="Star" size={12} />
							</span>
						{/if}
					</div>
					{#if m.jobTitle}<div class="member-title">{m.jobTitle}</div>{/if}
					{#if m.department}<div class="member-dept">{m.department}</div>{/if}
					<div class="member-contact">
						<a href="mailto:{addr.primary}">{addr.primary}</a>
						{#if m.phone}<span class="member-phone"> · {m.phone}</span>{/if}
					</div>
					{#if addr.hasMultiple}
						<ul class="member-addresses" aria-label={t('directory.address.other')}>
							{#each addr.secondary as a (a.email)}
								<li>
									<a href="mailto:{a.email}">{a.email}</a>
									<span class="address-kind">{t(addressKindKey(a.type))}</span>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			</div>
		{/each}

		{#if total > limit}
			<Pagination
				{page}
				pageSize={limit}
				{total}
				pageSizeOptions={[limit]}
				onPageChange={goToPage}
			/>
		{/if}
	{/if}
</div>

<style>
	.member-list {
		display: flex;
		flex-direction: column;
		overflow-wrap: anywhere;
		gap: var(--space-1);
	}
	.loading-text, .empty-text {
		color: var(--text-caption);
		font-size: var(--text-sm);
		padding: var(--space-4);
	}
	.member-card {
		display: flex;
		gap: var(--space-3);
		padding: var(--space-2);
		border-radius: var(--radius-md);
		border-bottom: 1px solid var(--border-default);
	}
	.member-card:hover {
		background: var(--surface-hover);
	}
	.member-info {
		flex: 1;
		min-width: 0;
	}
	.member-name {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		font-weight: 600;
		font-size: var(--text-md);
		color: var(--text-primary);
	}
	.manager-badge {
		display: inline-flex;
		color: var(--warning-fg);
	}
	.member-title {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.member-dept {
		font-size: var(--text-xs);
		color: var(--text-tertiary);
	}
	.member-contact {
		font-size: var(--text-xs);
		margin-top: var(--space-0-5);
	}
	.member-contact a {
		color: var(--text-accent);
		text-decoration: none;
	}
	.member-contact a:hover {
		text-decoration: underline;
	}
	.member-phone {
		color: var(--text-tertiary);
	}
	.member-addresses {
		list-style: none;
		margin: var(--space-0-5) 0 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-0-5);
	}
	.member-addresses li {
		font-size: var(--text-xs);
		display: flex;
		align-items: baseline;
		gap: var(--space-1);
		min-width: 0;
	}
	.member-addresses a {
		color: var(--link);
		text-decoration: none;
		overflow-wrap: anywhere;
	}
	.member-addresses a:hover {
		text-decoration: underline;
	}
	.address-kind {
		flex: none;
		font-size: var(--text-sm);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
		color: var(--text-caption);
	}
	.member-list :global(.sj-pagination) {
		flex-wrap: wrap;
	}

	@media (max-width: 767px), (pointer: coarse) {
		.member-list :global(button),
		.member-list :global(select),
		.member-list a {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}

		.member-list a {
			display: inline-flex;
			align-items: center;
		}
	}
</style>

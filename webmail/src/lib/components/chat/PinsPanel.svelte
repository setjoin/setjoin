<svelte:options runes={true} />

<script lang="ts">
	// PinsPanel — A3 QoL Task 16. Renders in the SAME `.chat-app__thread-region`
	// slide-in ThreadPane already uses (desktop 3rd dock region / mobile pushed
	// view — the layout CSS for that region lives in ChatApp.svelte, same
	// convention ThreadPane follows); ChatApp keeps this panel and ThreadPane
	// mutually exclusive (opening one closes the other).
	//
	// Read model: a one-shot chat_message_pins list (chatApi.listPins) — unlike
	// ThreadPane there is no live-push arm here (pin/unpin re-stamp the
	// message's seq under change_seq, DES's own replay path; this panel just
	// re-fetches on open — a stale pin list while it's open is cheap to accept,
	// same "no live fetch for invisible state" posture DES-010 already uses).
	import { onDestroy } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import * as chatApi from '$lib/chat/api';
	import { snippet, validateSearchPage } from './messagePreview';
	import type { ChatMessage, RosterMember } from '$lib/chat/api';
	import { chatErrorMessage } from '$lib/chat/store.svelte';
	import { EmptyState, Spinner, Button, showToast } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t, formatRelativeTime, localeCode } from '$lib/i18n';

	let {
		channelId,
		roster = [],
		onClose,
		onJump,
	}: {
		channelId: number;
		roster?: RosterMember[];
		onClose: () => void;
		onJump: (seq: number) => void;
	} = $props();

	let rows = $state<ChatMessage[]>([]);
	const removing = new SvelteSet<number>();
	let loading = $state(true);
	let revision = 0;
	// [UX #7/#14, pipeline review] a fetch failure used to render identically
	// to "no pinned messages" — distinguish the two, with a retry affordance.
	let error = $state(false);

	async function load(): Promise<void> {
		const owner = ++revision;
		removing.clear();
		loading = true;
		error = false;
		try {
			const pins = await chatApi.listPins(channelId);
			if (owner !== revision) return;
			const current = pins.filter((m) => m.channelId === channelId);
			validateSearchPage(current, { in: channelId });
			rows = current;
		} catch {
			if (owner !== revision) return;
			rows = [];
			error = true;
		} finally {
			if (owner === revision) loading = false;
		}
	}

	let loadedChannel: number | undefined;
	$effect.pre(() => {
		if (loadedChannel === channelId) return;
		loadedChannel = channelId;
		void load();
	});
	onDestroy(() => { revision++; });

	// Pillar C1 Task 3: authorId is null for a federated inbound message —
	// fall back to the remote address (federatedSenderAddr) instead of the
	// roster lookup, which only ever contains the local member.
	function authorName(authorId: number | null, federatedSenderAddr?: string | null): string {
		if (authorId == null) return federatedSenderAddr ?? t('chat.dm.federatedUnknownSender');
		return roster.find((m) => m.userId === authorId)?.displayName ?? String(authorId);
	}

	function formatTime(iso: string): string {
		const time = Date.parse(iso);
		if (!Number.isFinite(time)) return '';
		const diffSec = (Date.now() - time) / 1000;
		if (diffSec < 60) return t('chat.time.justNow');
		if (diffSec < 3600) return formatRelativeTime(-Math.round(diffSec / 60), 'minute');
		if (diffSec < 86400) return formatRelativeTime(-Math.round(diffSec / 3600), 'hour');
		return new Intl.DateTimeFormat(localeCode(), { hour: '2-digit', minute: '2-digit' }).format(time);
	}

	async function unpin(m: ChatMessage, e: Event): Promise<void> {
		e.stopPropagation();
		if (removing.has(m.messageId)) return;
		const owner = revision;
		removing.add(m.messageId);
		try {
			const { pinned } = await chatApi.togglePin(m.messageId);
			if (owner === revision && pinned === false) rows = rows.filter((r) => r.messageId !== m.messageId);
		} catch (err) {
			if (owner === revision) showToast(chatErrorMessage(err), { variant: 'danger' });
		} finally {
			if (owner === revision) removing.delete(m.messageId);
		}
	}
</script>

<div class="pins-panel">
	<div class="pins-panel__header">
		<span class="pins-panel__title">{t('chat.pins.title')}</span>
		<button type="button" class="pins-panel__close" aria-label={t('common.close')} onclick={onClose}>
			<Icon name="X" size={16} />
		</button>
	</div>
	<div class="pins-panel__scroll">
		{#if loading}
			<div class="pins-panel__loading"><Spinner /></div>
		{:else if error}
			<EmptyState title={t('chat.pins.error')}>
				{#snippet action()}
					<Button variant="secondary" size="sm" onclick={() => void load()}>{t('common.retry')}</Button>
				{/snippet}
			</EmptyState>
		{:else if rows.length === 0}
			<EmptyState title={t('chat.pins.empty')} />
		{:else}
			<ul class="pins-panel__list">
				{#each rows as m (m.messageId)}
					<li>
						<button type="button" class="pins-panel__row" onclick={() => onJump(m.seq)}>
							<span class="pins-panel__row-head">
								<span class="pins-panel__author">{authorName(m.authorId, m.federatedSenderAddr)}</span>
								<span class="pins-panel__time">{formatTime(m.createdAt)}</span>
							</span>
							<span class="pins-panel__snippet">{snippet(m)}</span>
						</button>
						<button type="button" class="pins-panel__unpin" aria-label={t('chat.row.unpin')} disabled={removing.has(m.messageId)} onclick={(e) => unpin(m, e)}>
							<Icon name="Pin" size={14} />
						</button>
					</li>
				{/each}
			</ul>
		{/if}
	</div>
</div>

<style>
	.pins-panel {
		display: flex;
		flex-direction: column;
		height: 100%;
		min-width: 0;
		border-left: 1px solid var(--border-default);
		background: var(--surface-card);
	}
	.pins-panel__header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
		min-height: 44px;
	}
	.pins-panel__title {
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-secondary);
	}
	.pins-panel__close {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		min-width: 44px;
		min-height: 44px;
		border: none;
		background: transparent;
		color: var(--text-secondary);
		cursor: pointer;
		border-radius: var(--radius-sm);
	}
	.pins-panel__close:hover {
		background: var(--surface-hover);
	}
	.pins-panel__scroll {
		flex: 1;
		min-height: 0;
		overflow-y: auto;
	}
	.pins-panel__loading {
		display: flex;
		align-items: center;
		justify-content: center;
		height: 100%;
	}
	.pins-panel__list {
		list-style: none;
		margin: 0;
		padding: var(--space-2);
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.pins-panel__list li {
		display: flex;
		align-items: stretch;
		gap: 2px;
	}
	.pins-panel__row {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: 2px;
		text-align: left;
		border: none;
		background: none;
		cursor: pointer;
		padding: var(--space-2);
		border-radius: var(--radius-sm);
	}
	.pins-panel__row:hover {
		background: var(--surface-hover);
	}
	.pins-panel__row-head {
		display: flex;
		align-items: baseline;
		gap: var(--space-2);
	}
	.pins-panel__author {
		font-size: var(--text-xs);
		font-weight: 600;
		color: var(--text-primary);
	}
	.pins-panel__time {
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}
	.pins-panel__snippet {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.pins-panel__unpin {
		flex: none;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 32px;
		border: none;
		background: transparent;
		color: var(--text-caption);
		cursor: pointer;
		border-radius: var(--radius-sm);
	}
	.pins-panel__unpin:hover {
		background: var(--surface-hover);
		color: var(--danger-solid);
	}
</style>

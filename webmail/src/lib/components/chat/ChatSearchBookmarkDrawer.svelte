<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, tick, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { listSaves, searchMessages, toggleSave } from '$lib/chat/api';
	import type { ChatMessage, ChatSearchFilters, Conversation, RosterMember } from '$lib/chat/api';
	import { Button, Checkbox, Drawer, Input, ListSkeleton, Select } from '$lib/components/ui';
	import { formatDateTime, locale, t } from '$lib/i18n';
	import { authGeneration } from '$lib/stores/auth';
	import { snippet, validateSearchPage } from './messagePreview';

	let {
		open = true, channels, senders, onClose, onJump, onCreateFollowUpTask,
	}: {
		open?: boolean;
		channels: readonly Pick<Conversation, 'channelId' | 'name'>[];
		senders: readonly Pick<RosterMember, 'userId' | 'displayName'>[];
		onClose: () => void;
		onJump: (channelId: number, seq: number) => void;
		/** Omit when the task editor is unavailable. The editor owns creation. */
		onCreateFollowUpTask?: (message: ChatMessage) => void;
	} = $props();

	// Drawer-specific copy has no shared catalog entries yet.
	const labels = {
		en: {
			results: 'Search results', saved: 'Saved bookmarks', channel: 'Channel', sender: 'Sender',
			allChannels: 'All channels', allSenders: 'All senders', jump: 'Jump to message',
			task: 'Create follow-up task', bookmarkError: 'Could not confirm the bookmark change.',
		},
		zh: {
			results: '搜索结果', saved: '已保存的书签', channel: '频道', sender: '发送者',
			allChannels: '所有频道', allSenders: '所有发送者', jump: '跳转到消息',
			task: '创建跟进任务', bookmarkError: '无法确认书签更改。',
		},
		de: {
			results: 'Suchergebnisse', saved: 'Gespeicherte Lesezeichen', channel: 'Kanal', sender: 'Absender',
			allChannels: 'Alle Kanäle', allSenders: 'Alle Absender', jump: 'Zur Nachricht',
			task: 'Folgeaufgabe erstellen', bookmarkError: 'Die Änderung am Lesezeichen konnte nicht bestätigt werden.',
		},
	};
	const copy = $derived(labels[$locale]);
	const uid = $props.id();
	const tabs = ['results', 'saved'] as const;
	type Tab = typeof tabs[number];
	type Phase = 'idle' | 'loading' | 'ready' | 'error';
	let activeTab = $state<Tab>('results');
	let query = $state('');
	let channel = $state('');
	let sender = $state('');
	let hasAttachment = $state(false);
	let hits = $state.raw<ChatMessage[]>([]);
	let saved = $state.raw<ChatMessage[]>([]);
	let savedPhase = $state<Phase>('loading');
	let searchPhase = $state<Phase>('idle');
	let pendingBookmark = $state<number | null>(null);
	let bookmarkError = $state(false);
	const drawerOpen = $derived(open);
	const session = $derived({ open: drawerOpen, generation: $authGeneration });
	let bookmarkGeneration: number | undefined;
	const criteria = $derived({ query: query.trim(), channel, sender, hasAttachment });
	let submitted = $state.raw<typeof criteria>();
	const searching = $derived(activeTab === 'results');
	const phase = $derived(!searching ? savedPhase : submitted === criteria ? searchPhase : 'idle');
	const rows = $derived(searching ? hits : saved);
	const savedIds = $derived(new SvelteSet(saved.map((message) => message.messageId)));
	let destroyed = false;
	onDestroy(() => { destroyed = true; });

	$effect(() => {
		if (!session.open) return;
		activeTab = 'results';
		query = '';
		clearFilters();
		submitted = undefined;
		hits = [];
		saved = [];
		if (bookmarkGeneration !== session.generation) pendingBookmark = null;
		bookmarkError = false;
		if (untrack(() => pendingBookmark) === null) void loadSaved();
		else savedPhase = 'loading';
		void tick().then(focusPanel);
	});

	function focusPanel() {
		document.getElementById(uid + (searching ? '-query' : '-saved'))?.focus();
	}

	function clearFilters() {
		channel = '';
		sender = '';
		hasAttachment = false;
	}

	async function loadSaved() {
		const owner = session;
		savedPhase = 'loading';
		try {
			const messages = await listSaves();
			if (owner !== session) return;
			validateSearchPage(messages, {});
			saved = messages;
			savedPhase = 'ready';
		} catch {
			if (owner === session) savedPhase = 'error';
		}
	}

	async function search() {
		const owner = session;
		const request = criteria;
		if (!request.query || (submitted === request && searchPhase === 'loading')) return;
		submitted = request;
		searchPhase = 'loading';
		const filters: ChatSearchFilters = {};
		if (request.channel) filters.in = Number(request.channel);
		if (request.sender) filters.from = Number(request.sender);
		if (request.hasAttachment) filters.has = 'attachment';
		try {
			const messages = await searchMessages(request.query, filters);
			if (owner !== session || submitted !== request) return;
			validateSearchPage(messages, filters);
			hits = messages;
			searchPhase = 'ready';
		} catch {
			if (owner === session && submitted === request) searchPhase = 'error';
		}
	}

	async function toggle(message: ChatMessage, button: HTMLButtonElement) {
		if (pendingBookmark !== null || savedPhase !== 'ready') return;
		const owner = session;
		bookmarkGeneration = owner.generation;
		pendingBookmark = message.messageId;
		bookmarkError = false;
		function beforeRemoval() {
			if (activeTab === 'saved' && document.activeElement === button) focusPanel();
		}
		try {
			const receipt = await toggleSave(message.messageId);
			if (owner !== session) return;
			if (typeof receipt.saved !== 'boolean') throw new Error('Invalid bookmark receipt');
			if (!receipt.saved) beforeRemoval();
			const rest = saved.filter((item) => item.messageId !== message.messageId);
			saved = receipt.saved ? [message, ...rest] : rest;
		} catch {
			if (destroyed || owner !== session) return;
			// A lost response can still mean a committed toggle. Re-read before allowing another.
			bookmarkError = true;
			beforeRemoval();
			await loadSaved();
		} finally {
			if (!destroyed && owner.generation === session.generation) {
				pendingBookmark = null;
				if (session.open && owner !== session) void loadSaved();
			}
		}
	}

	function navigate(event: KeyboardEvent) {
		if (event.key === 'Home') activeTab = 'results';
		else if (event.key === 'End') activeTab = 'saved';
		else if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
			activeTab = searching ? 'saved' : 'results';
		} else return;
		event.preventDefault();
		document.getElementById(uid + '-' + activeTab)?.focus();
	}

	function channelName(id: number) {
		return channels.find((item) => item.channelId === id)?.name ?? t('chat.list.unknownDm');
	}

	function senderName(message: ChatMessage) {
		return message.federatedSenderAddr ?? senders.find((item) => item.userId === message.authorId)?.displayName
			?? (message.authorId === null ? copy.sender : copy.sender + ' ' + message.authorId);
	}

	// Keep context around late matches. Captured odd segments are always plain text.
	function excerpt(message: ChatMessage, term: string) {
		const body = snippet(message) || t('chat.attach.list');
		if (message.deletedAt != null || message.spamQuarantined) return [body];
		const pattern = term ? new RegExp('(' + term.replace(/[.*+?^$()|[\]{}\\]/g, '\\$&') + ')', 'iu') : null;
		const index = pattern ? body.search(pattern) : -1;
		const start = Math.max(0, index - 64);
		const end = start + Math.max(220, term.length + 128);
		const text = (start ? '…' : '') + body.slice(start, end) + (end < body.length ? '…' : '');
		return pattern ? text.split(pattern) : [text];
	}
</script>

<Drawer {open} {onClose} mode="overlay" size="wide" class="chat-search-drawer" title={t('chat.search.placeholder')}>
	<div class="tabs" role="tablist" aria-label={t('chat.list.title')}>
		{#each tabs as tab (tab)}
			<button
				id={uid + '-' + tab}
				type="button"
				role="tab"
				aria-controls={uid + '-panel-' + tab}
				aria-selected={activeTab === tab}
				tabindex={activeTab === tab ? 0 : -1}
				onclick={() => activeTab = tab}
				onkeydown={navigate}
			>
				{copy[tab]}
				{#if tab === 'saved' && savedPhase === 'ready'}
					<span aria-hidden="true">{saved.length}</span>
				{/if}
			</button>
		{/each}
	</div>

	{#each tabs as tab (tab)}
		<div role="tabpanel" id={uid + '-panel-' + tab} aria-labelledby={uid + '-' + tab} hidden={activeTab !== tab}>
			{#if activeTab === tab}
				{#if searching}
					<form role="search" onsubmit={(event) => { event.preventDefault(); void search(); }}>
						<div class="query">
							<Input id={uid + '-query'} type="search" bind:value={query} maxlength={256}
								label={t('chat.search.placeholder')} />
							<Button type="submit" disabled={!criteria.query || phase === 'loading'}>
								<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24">
									<circle cx="10" cy="10" r="7" /><path d="m15 15 6 6" />
								</svg>
								{t('chat.search.title')}
							</Button>
						</div>
						<div class="filters">
							<Select label={copy.channel} bind:value={channel}>
								<option value="">{copy.allChannels}</option>
								{#each channels as item (item.channelId)}
									<option value={String(item.channelId)}>{item.name ?? t('chat.list.unknownDm')}</option>
								{/each}
							</Select>
							<Select label={copy.sender} bind:value={sender}>
								<option value="">{copy.allSenders}</option>
								{#each senders as item (item.userId)}
									<option value={String(item.userId)}>{item.displayName}</option>
								{/each}
							</Select>
						</div>
						<div class="line">
							<Checkbox bind:checked={hasAttachment} label={t('rules.field.has_attachments')} />
							<Button variant="ghost" disabled={!channel && !sender && !hasAttachment}
								onclick={() => { clearFilters(); focusPanel(); }}>
								{t('tasks.board.clear')}
							</Button>
						</div>
					</form>
				{/if}

				{#if bookmarkError}
					<p role="alert">{copy.bookmarkError}</p>
				{/if}
				{#if savedPhase === 'error'}
					<div class="line">
						<p role="alert">{t('chat.saved.error')}</p>
						<Button variant="secondary" aria-label={t('common.retry') + ' · ' + copy.saved}
							onclick={() => { focusPanel(); void loadSaved(); }}>{t('common.retry')}</Button>
					</div>
				{/if}
				{#if phase === 'loading'}
					<ListSkeleton rows={3} label={t('common.loading')} />
				{:else if searching && phase === 'error'}
					<div class="line">
						<p role="alert">{t('chat.search.error')}</p>
						<Button variant="secondary" aria-label={t('common.retry') + ' · ' + copy.results}
							onclick={() => { focusPanel(); void search(); }}>{t('common.retry')}</Button>
					</div>
				{:else if phase !== 'error'}
					<p role="status" aria-live="polite">
						{#if phase === 'idle'}
							{t('chat.search.prompt')}
						{:else if !rows.length}
							{searching ? t('chat.search.empty') : t('chat.saved.empty')}
						{:else}
							{copy[tab]} ({rows.length})
						{/if}
					</p>
				{/if}

				{#if phase === 'ready' && rows.length}
					<ul>
						{#each rows as message (message.messageId)}
							{@const bookmarked = savedIds.has(message.messageId)}
							{@const name = senderName(message)}
							{@const context = name + ' · ' + channelName(message.channelId) + ' · ' + formatDateTime(message.createdAt)}
							<li>
								<div class="line">
									<div class="metadata">
										<strong>{name}</strong>
										{#if message.authorExternal}<span>{t('chat.externalBadge')}</span>{/if}
										{#if message.authorRemoved}<span>{t('chat.removedBadge')}</span>{/if}
										<span>{channelName(message.channelId)}</span>
										<time datetime={message.createdAt}>{formatDateTime(message.createdAt)}</time>
									</div>
									<button type="button" class="bookmark"
										aria-label={(bookmarked ? t('chat.row.unsave') : t('chat.row.save')) + ' · ' + context}
										aria-pressed={bookmarked}
										aria-busy={pendingBookmark === message.messageId}
										aria-disabled={pendingBookmark !== null || savedPhase !== 'ready' || !!message.deletedAt}
										onclick={(event) => { if (!message.deletedAt) void toggle(message, event.currentTarget); }}>
										<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24">
											<path d="M6 3h12a1 1 0 0 1 1 1v17l-7-5-7 5V4a1 1 0 0 1 1-1Z"
												fill={bookmarked ? 'currentColor' : 'none'} />
										</svg>
									</button>
								</div>
								<p class="snippet" dir="auto">
									{#each excerpt(message, searching ? criteria.query : '') as part, i (i)}
										{#if i % 2}<mark>{part}</mark>{:else}{part}{/if}
									{/each}
								</p>
								<div class="actions">
									<Button variant="secondary" aria-label={copy.jump + ' · ' + context}
										onclick={() => onJump(message.channelId, message.seq)}>{copy.jump}</Button>
									{#if onCreateFollowUpTask && !message.deletedAt && !message.spamQuarantined}
										<Button variant="ghost" aria-label={copy.task + ' · ' + context}
											onclick={() => onCreateFollowUpTask?.(message)}>
											<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24">
												<rect x="3" y="3" width="18" height="18" rx="4" /><path d="m7 12 3 3 7-7" />
											</svg>
											{copy.task}
										</Button>
									{/if}
								</div>
							</li>
						{/each}
					</ul>
				{/if}
			{/if}
		</div>
	{/each}
</Drawer>

<style>
	@media (prefers-reduced-motion: no-preference) {
		:global(.sj-drawer.chat-search-drawer) {
			animation: enter var(--duration-base) var(--ease-out);
		}
	}

	@keyframes enter {
		from { transform: translateX(100%); }
	}
	.tabs, .line, .metadata, .actions, .bookmark {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.tabs {
		border-bottom: 1px solid var(--border-default);
		margin-bottom: var(--space-4);
	}
	button {
		background: transparent;
		border: 0;
		font: inherit;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		cursor: pointer;
		border-radius: var(--radius-sm);
	}
	button:hover { background: var(--surface-hover); }
	button:active { background: var(--surface-pressed); }
	button:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	[role='tab'] {
		min-height: var(--tab-height);
		padding: var(--space-1) var(--space-2);
		font-weight: var(--weight-medium);
		border-bottom: var(--space-0-5) solid transparent;
		border-radius: var(--radius-sm) var(--radius-sm) 0 0;
	}
	[role='tab'][aria-selected='true'] { color: var(--text-accent); border-color: var(--accent); }
	.tabs span { margin-inline-start: var(--space-1); font-variant-numeric: tabular-nums; }
	form { display: grid; gap: var(--space-3); }
	.query, .filters {
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto;
		align-items: end;
		gap: var(--space-2);
	}
	.filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	.line { justify-content: space-between; }
	form .line, .metadata, .actions { flex-wrap: wrap; }
	p, .metadata {
		margin: var(--space-3) 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	[role='alert'] { color: var(--danger-fg); }
	ul { list-style: none; margin: 0; padding: 0; }
	li { padding: var(--space-3) 0; border-top: 1px solid var(--border-subtle); }
	.metadata { margin: 0; row-gap: var(--space-1); }
	strong, .snippet { color: var(--text-primary); }
	time { font-size: var(--text-xs); color: var(--text-caption); }
	.snippet {
		white-space: pre-wrap;
		line-height: var(--leading-normal);
		font-size: var(--text-md);
		margin: var(--space-1) 0 var(--space-3);
	}
	mark { background: var(--accent-subtle); color: var(--accent-fg-on-subtle); font-weight: var(--weight-semibold); }
	.bookmark { justify-content: center; flex: none; width: var(--control-height); height: var(--control-height); }
	.bookmark[aria-pressed='true'] { color: var(--text-accent); }
	.bookmark[aria-disabled='true'] { opacity: 0.5; cursor: not-allowed; }
	svg { stroke: currentcolor; stroke-width: 1.75; stroke-linecap: round; stroke-linejoin: round; fill: none; }

	@media (width <= 767px), (pointer: coarse) {
		button, [role='tab'], form :global(.sj-check), form :global(.sj-input), form :global(.sj-select),
		form :global(.sj-btn), .actions :global(.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		button:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		[role='tab'][aria-selected='true'] { border-bottom-color: Highlight; }
		mark { background: Highlight; color: HighlightText; }
		.bookmark[aria-pressed='true'] { outline: 1px solid Highlight; }
	}
</style>

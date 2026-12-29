<!-- webmail/src/lib/components/mail/MailSidebar.svelte -->
<svelte:options runes={true} />

<script lang="ts" module>
	import { t } from '$lib/i18n';

	/** The fixed inbox views — kit canonical list (mail-kit-reference §3) + Archive (A2). */
	export type ViewId = 'inbox' | 'starred' | 'snoozed' | 'scheduled' | 'drafts' | 'sent' | 'archive' | 'all' | 'trash';

	export const VIEWS: { id: ViewId; icon: string }[] = [
		{ id: 'inbox', icon: 'Inbox' },
		{ id: 'starred', icon: 'Star' },
		{ id: 'snoozed', icon: 'Clock' },
		{ id: 'scheduled', icon: 'CalendarClock' },
		{ id: 'drafts', icon: 'FileText' },
		{ id: 'sent', icon: 'Send' },
		{ id: 'archive', icon: 'Archive' },
		{ id: 'all', icon: 'Mail' },
		{ id: 'trash', icon: 'Trash2' },
	];

	export const SHARED_VIEW_IDS: readonly ViewId[] = ['inbox', 'drafts', 'sent', 'trash'];

	export function viewLabel(view: (typeof VIEWS)[number]): string {
		return t(`inbox.view.${view.id}`);
	}

	export function tagLabel(name: string): string {
		return VIEWS.some(v => viewLabel(v) === name) ? name + ' · ' + t('inbox.tag') : name;
	}
</script>

<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import { Button, SidebarItem, IconButton, Input, Tooltip, TAG_COLORS } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { userTags, buildTagTree } from '$lib/stores/tagHelpers';
	import type { Mailbox, SavedSearch } from '$lib/types/jmap';
	import { mailIdentity } from '$lib/mail/identity';
	import type { DelegatedAccount } from '$lib/jmap/client';

	type Hue = (typeof TAG_COLORS)[number];
	// VIEWS.icon is a loose `string` (module-scope const, no Icon.svelte dependency);
	// narrow it here at the one render call site instead of tightening the shared export.
	type IconName = ComponentProps<typeof Icon>['name'];

	interface Props {
		/** Currently selected view id. */
		view: ViewId;
		/** Currently selected tag filter (tag mailbox id), or null. */
		tagFilter: string | null;
		/** All mailboxes (system + user tags). */
		mailboxes: Mailbox[];
		/** Pre-computed counts: unread for Inbox, total for Snoozed, per-tag counts. */
		counts: { inboxUnread: number; snoozedTotal: number; tagCounts: Record<string, number> };
		/** New compose message intent. */
		onCompose: () => void;
		/** View selection intent. */
		onSelectView: (view: ViewId) => void;
		/** Tag filter selection intent. */
		onSelectTag: (tagId: string) => void;
		/** Tag creation intent (from inline TAGS input) — name + chosen hue. */
		onNewTag: (name: string, color: Hue) => void;
		/** Rename/recolor a user tag (Mailbox/set update). */
		onUpdateTag?: (id: string, patch: { name?: string; color?: string }) => void;
		/** Delete a user tag (Mailbox/set destroy). */
		onDeleteTag?: (id: string) => void;
		/** User-defined saved-search folders. */
		savedSearches?: SavedSearch[];
		/** Re-run a saved search intent. */
		onSelectSaved?: (s: SavedSearch) => void;
		/** Delete a saved search intent. */
		onDeleteSaved?: (id: string) => void;
		/** #13 shared-mailbox use-surface: every MAIL-delegated mailbox (session
		 *  accounts other than the caller's own). Renders the SHARED MAILBOXES
		 *  section only when non-empty. */
		primaryEmail?: string;
		primaryId?: string;
		sharedMailboxes?: DelegatedAccount[];
		/** Open a shared mailbox's workspace (/inbox?mbx=<id>) intent. */
		onSelectShared?: (id: string) => void;
		/** True while THIS sidebar instance is rendering a shared mailbox's own
		 *  workspace — collapses to the 4 shared-context views (Inbox/Drafts/
		 *  Sent/Trash) and hides Tags/Saved searches/Snoozed/Scheduled (personal
		 *  features, per the #13 design pin). */
		sharedContext?: boolean;
		/** The currently-open shared mailbox's id (highlights its row) + display
		 *  name/permission-level for the sidebar HEADER block (one of the three
		 *  redundant context signals — see also the page's persistent info strip
		 *  and the compose From Select). */
		activeSharedId?: string | null;
		sharedName?: string;
		sharedPermissionLabel?: string;
		/** Back-to-my-mail (X) intent — clears the shared context. */
		onBackToMyMail?: () => void;
		/** #13 DANGER STATE: read-only shared-mailbox grant — the global Compose
		 *  button (not tied to any one message) is part of the disabled compose/
		 *  reply/forward triad too (see ReadingPane/MessageCard for the
		 *  per-message reply/forward gating). */
		composeDisabled?: boolean;
		composeDisabledReason?: string;
		/** True when rendered inside the narrow-viewport drawer. */
		inDrawer?: boolean;
		/** Currently selected saved-search id (highlights that row when set). */
		activeSavedId?: string | null;
		/** True while this saved-search row has a pending delete in the current workspace. */
		isDeletingSaved?: (id: string) => boolean;
	}

	let {
		view,
		tagFilter = null,
		mailboxes = [],
		counts = { inboxUnread: 0, snoozedTotal: 0, tagCounts: {} },
		onCompose,
		onSelectView,
		onSelectTag,
		onNewTag,
		onUpdateTag = () => {},
		onDeleteTag = () => {},
		savedSearches = [],
		onSelectSaved = () => {},
		onDeleteSaved = () => {},
		isDeletingSaved = () => false,
		primaryEmail = '',
		primaryId = '',
		sharedMailboxes = [],
		onSelectShared = () => {},
		sharedContext = false,
		composeDisabled = false,
		composeDisabledReason = '',
		activeSharedId = null,
		sharedName = '',
		sharedPermissionLabel: _sharedPermissionLabel = '',
		onBackToMyMail = () => {},
		inDrawer = false,
		activeSavedId = null,
	}: Props = $props();

	const switcherId = $props.id();
	const primary = $derived(mailIdentity('primary', primaryId, primaryEmail));
	const scope = $derived(sharedContext ? mailIdentity('shared', activeSharedId ?? '', sharedName) : primary);
	const choices = $derived([
		{ ...primary, id: null, address: primaryEmail },
		...sharedMailboxes.map(acct => ({ ...mailIdentity('shared', acct.id, acct.name), id: acct.id, address: acct.name }))
	]);

	function moveFocus(event: KeyboardEvent) {
		if (event.defaultPrevented || event.isComposing || event.keyCode === 229) return;
		const group = (event.currentTarget as HTMLButtonElement).parentElement;
		if (!group) return;
		const buttons = [...group.querySelectorAll('button')];
		const index = buttons.indexOf(event.currentTarget as HTMLButtonElement);
		if (index < 0) return;
		const next = event.key === 'ArrowDown' ? index + 1 : event.key === 'ArrowUp' ? index - 1
			: event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 : null;
		if (next === null) return;
		event.preventDefault();
		event.stopPropagation();
		buttons[(next + buttons.length) % buttons.length].focus();
	}

	/** The 4 views a shared-mailbox workspace exposes (#13 design pin). */
	let visibleViews = $derived(
		sharedContext ? VIEWS.filter((v) => SHARED_VIEW_IDS.includes(v.id)) : VIEWS,
	);

	/** Map a Mailbox.color to a valid TagHue (sidebar dot), defaulting to blue. */
	function safeTagHue(color?: string): Hue {
		if (color && (TAG_COLORS as ReadonlyArray<string>).includes(color)) {
			return color as Hue;
		}
		return 'blue';
	}

	/** Count rule (mail-kit §3): Inbox=unread, Snoozed=total, others=none. */
	function viewCount(id: ViewId): number | null {
		if (id === 'inbox') return counts.inboxUnread;
		if (id === 'snoozed') return counts.snoozedTotal;
		return null;
	}

	/** Inline new-tag input visibility + value + chosen hue. */
	let showNewTag = $state(false);
	let newTagName = $state('');
	let newTagColor = $state<Hue>('blue');

	function submitNewTag() {
		if (!newTagName.trim()) return;
		onNewTag(newTagName.trim(), newTagColor);
		newTagName = '';
		newTagColor = 'blue';
		showNewTag = false;
	}

	function handleNewTagKeydown(e: KeyboardEvent) {
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.key === 'Enter') {
			submitNewTag();
		} else if (e.key === 'Escape') {
			newTagName = '';
			showNewTag = false;
		}
	}

	/** Inline manage (rename/recolor/delete) state for a single user tag. */
	let editingTagId = $state<string | null>(null);
	let editName = $state('');
	let editColor = $state<Hue>('blue');

	let previousTagOwner: string | undefined;
	$effect.pre(() => {
		const owner = primaryId || primaryEmail;
		if (owner === previousTagOwner) return;
		previousTagOwner = owner;
		showNewTag = false;
		newTagName = '';
		newTagColor = 'blue';
		editingTagId = null;
		editName = '';
		editColor = 'blue';
	});

	function startEdit(tag: Mailbox) {
		editingTagId = tag.id;
		editName = tag.name;
		editColor = safeTagHue(tag.color);
	}

	function cancelEdit() {
		editingTagId = null;
	}

	function commitEdit() {
		if (!editingTagId) return;
		const patch: { name?: string; color?: string } = { color: editColor };
		if (editName.trim()) patch.name = editName.trim();
		onUpdateTag(editingTagId, patch);
		editingTagId = null;
	}

	function removeTag(id: string) {
		onDeleteTag(id);
		editingTagId = null;
	}

	function handleEditKeydown(e: KeyboardEvent) {
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.key === 'Enter') commitEdit();
		else if (e.key === 'Escape') cancelEdit();
	}

	/** User tag tree (filtered to non-location mailboxes, depth-ordered). */
	let tagTree = $derived(buildTagTree(userTags(mailboxes)));
</script>

<!-- 8-swatch hue picker, shared by the new-tag block and the inline edit form. -->
{#snippet colorSwatches(selected: Hue, onPick: (c: Hue) => void)}
	<div class="sj-mail-sidebar__swatches" role="group" aria-label={t('inbox.manage.color')}>
		{#each TAG_COLORS as hue (hue)}
			<button
				type="button"
				class="sj-swatch"
				class:sj-swatch--on={selected === hue}
				style="--sw: var(--tag-{hue}-dot)"
				aria-label={hue}
				aria-pressed={selected === hue}
				onclick={() => onPick(hue)}
			></button>
		{/each}
	</div>
{/snippet}

<nav class="sj-mail-sidebar" class:sj-mail-sidebar--drawer={inDrawer} aria-label={t('inbox.folders')}>
	<!-- #13 shared-mailbox use-surface — context-guard SIGNAL 1: the sidebar
	     header block (shared mailbox name + a "Shared" badge + a back-to-my-mail
	     X). Signal 2 is the page's persistent info strip; signal 3 is the
	     compose From Select — three REDUNDANT signals per the design pin. -->
	{#if sharedMailboxes.length > 0}
		<div class="sj-mail-sidebar__shared-header" data-identity={scope.key}>
			<div class="sj-mail-sidebar__shared-header-row">
				<span class="sj-mail-sidebar__shared-name">{sharedContext ? sharedName : primaryEmail}</span>
				{#if sharedContext}
					<IconButton label={t('inbox.shared.back')} size="sm" onclick={onBackToMyMail}>
						<Icon name="X" size={14} />
					</IconButton>
				{/if}
			</div>
			<div class="sj-mail-sidebar__scope">
				<span class="sj-mail-sidebar__shared-badge">{sharedContext ? t('inbox.shared.badge') : scope.title}</span>
				{#if sharedContext ? activeSharedId : primaryId}
					<span>{sharedContext ? activeSharedId : primaryId}</span>
				{/if}
			</div>
		</div>
	{/if}

	<!-- Compose button (mail-kit §3). #13 DANGER STATE: disabled (not hidden)
	     with a tooltip on a read-only shared-mailbox grant. Hidden in the
	     drawer because the Compose top bar already lives outside it. -->
	{#if !inDrawer}
		<Tooltip text={composeDisabled ? composeDisabledReason : ''} class="sj-mail-sidebar__compose-wrap">
			<Button
				variant="primary"
				class="sj-mail-sidebar__compose"
				data-tour="compose"
				onclick={onCompose}
				disabled={composeDisabled}
			>
				{#snippet icon()}<Icon name="Pencil" size={15} />{/snippet}
				{t('inbox.compose')}
			</Button>
		</Tooltip>
	{/if}

	<!-- Fixed VIEWS (mail-kit §3) — the shared-mailbox workspace collapses this
	     to Inbox/Drafts/Sent/Trash only (#13 design pin: personal features —
	     Snoozed/Scheduled/Archive/All Mail/Tags/Saved searches — are hidden). -->
	{#each visibleViews as v (v.id)}
		<SidebarItem
			label={viewLabel(v)}
			count={viewCount(v.id)}
			active={!activeSavedId && view === v.id && tagFilter === null}
			onclick={() => onSelectView(v.id)}
		>
			{#snippet icon()}<Icon name={v.icon as IconName} size={16} />{/snippet}
		</SidebarItem>
	{/each}

	{#if !sharedContext}
		<!-- TAGS header (mail-kit §3) -->
		<div class="sj-mail-sidebar__tags-header">
			<span>{t('inbox.tag_picker')}</span>
			<IconButton size="sm" label={t('inbox.new_tag')} onclick={() => (showNewTag = !showNewTag)}>
				<Icon name="Plus" size={12} />
			</IconButton>
		</div>

		<!-- Inline new-tag input + hue picker -->
		{#if showNewTag}
			<div class="sj-mail-sidebar__new">
				<Input
					class="sj-mail-sidebar__new-input"
					label={t('inbox.tag_name')}
					placeholder={t('inbox.tag_name')}
					bind:value={newTagName}
					onkeydown={handleNewTagKeydown}
				/>
				{@render colorSwatches(newTagColor, (c) => (newTagColor = c))}
			</div>
		{/if}

		<!-- Tag rows (mail-kit §3) with inline manage (rename/recolor/delete) -->
		{#each tagTree as tag (tag.id)}
			{#if editingTagId === tag.id}
				<div class="sj-mail-sidebar__tag-edit">
					<Input
						class="sj-mail-sidebar__new-input"
						label={t('inbox.manage.name_placeholder')}
						placeholder={t('inbox.manage.name_placeholder')}
						bind:value={editName}
						onkeydown={handleEditKeydown}
					/>
					{@render colorSwatches(editColor, (c) => (editColor = c))}
					<div class="sj-mail-sidebar__tag-edit-actions">
						<Button size="sm" variant="secondary" onclick={commitEdit}>{t('inbox.manage.save')}</Button>
						<IconButton size="sm" label={t('inbox.manage.delete')} onclick={() => removeTag(tag.id)}>
							<Icon name="Trash2" size={14} />
						</IconButton>
					</div>
				</div>
			{:else}
				<div class="sj-mail-sidebar__tag-row">
					<SidebarItem
						label={tagLabel(tag.name)}
						dotColor={safeTagHue(tag.color)}
						depth={tag.depth}
						count={counts.tagCounts[tag.id] ?? null}
						active={tagFilter === tag.id}
						onclick={() => onSelectTag(tag.id)}
					/>
					<IconButton
						class="sj-mail-sidebar__tag-manage"
						size="sm"
						label={t('inbox.manage.edit')}
						onclick={() => startEdit(tag)}
					>
						<Icon name="Pencil" size={12} />
					</IconButton>
				</div>
			{/if}
		{/each}

		<!-- SAVED SEARCHES section (named re-runnable queries; saved from the search bar) -->
		{#if savedSearches.length > 0}
			<div class="sj-mail-sidebar__tags-header">
				<span>{t('inbox.saved_searches')}</span>
			</div>
			{#each savedSearches as s (s.id)}
				<div class="sj-mail-sidebar__saved-row">
					<SidebarItem
						label={s.name}
						active={activeSavedId === s.id}
						onclick={() => onSelectSaved(s)}
					>
						{#snippet icon()}<Icon name="Search" size={16} />{/snippet}
					</SidebarItem>
					<IconButton
						class="sj-mail-sidebar__saved-delete"
						size="sm"
						label={t('inbox.delete_saved_search')}
						disabled={isDeletingSaved(s.id)}
						onclick={() => { if (!isDeletingSaved(s.id)) onDeleteSaved(s.id); }}
					>
						<Icon name="X" size={12} />
					</IconButton>
				</div>
			{/each}
		{/if}
	{/if}

	{#if sharedMailboxes.length > 0}
		<div class="sj-mail-sidebar__accounts">
			<div class="sj-mail-sidebar__tags-header">{t('inbox.shared.section')}</div>
			<div role="group" aria-label={t('mail_scope.switch')}>
				{#each choices as choice, index (choice.key)}
					{@const rowId = `${switcherId}-mailbox-${index}`}
					<button type="button" data-identity={choice.key} onkeydown={moveFocus}
						aria-labelledby={rowId} aria-describedby={rowId + '-scope'}
						aria-current={choice.id === activeSharedId ? 'true' : undefined}
						onclick={() => {
							if (choice.id === activeSharedId) return;
							if (choice.id === null) onBackToMyMail();
							else onSelectShared(choice.id);
						}}>
						<span id={rowId}>{choice.address}</span>
						<span id={rowId + '-scope'} class="sj-mail-sidebar__description">{choice.description}</span>
					</button>
				{/each}
			</div>
			<p>{t('mail_scope.notice')}</p>
		</div>
	{/if}
</nav>

<style>
	.sj-mail-sidebar {
		display: flex;
		flex-direction: column;
		gap: 1px;
		width: 100%;
		padding: 12px 8px;
		background: var(--surface-sidebar);
		border-right: 1px solid var(--border-default);
		overflow-y: auto;
		flex: none;
	}

	/* Desktop: fixed width (mail-kit §3, DESIGN_PATTERNS.md §3.1) */
	@media (min-width: 1280px) {
		.sj-mail-sidebar {
			width: var(--sidebar-width); /* 232px */
			display: flex;
		}
	}

	/* Hidden below 1280px except when rendered inside the drawer; the inbox list
	   provides the compact view selector there. */
	@media (max-width: 1279px) {
		.sj-mail-sidebar:not(.sj-mail-sidebar--drawer) {
			display: none;
		}
	}

	.sj-mail-sidebar--drawer {
		width: 100%;
		padding: 0;
		border-right: none;
	}

	/* #13 shared-mailbox context-guard header (signal 1 of 3). */
	.sj-mail-sidebar__shared-header {
		display: flex;
		flex-direction: column;
		gap: 2px;
		padding: 4px 6px 12px;
		margin-bottom: 4px;
		border-bottom: 1px solid var(--border-default);
	}
	.sj-mail-sidebar__shared-header-row {
		display: flex;
		align-items: center;
		gap: 6px;
		color: var(--text-primary);
	}
	.sj-mail-sidebar__shared-name {
		flex: 1;
		min-width: 0;
		font-size: var(--text-sm);
		font-weight: 600;
		overflow-wrap: anywhere;
	}
	.sj-mail-sidebar__scope {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		overflow-wrap: anywhere;
		font-size: var(--text-sm);
	}
	.sj-mail-sidebar__description {
		display: block;
		font-weight: var(--weight-medium);
	}
	.sj-mail-sidebar__accounts {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	.sj-mail-sidebar__accounts button {
		display: block;
		width: 100%;
		min-height: var(--sidebar-item-height);
		padding: var(--space-2);
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
		background: transparent;
		font: inherit;
		color: inherit;
		text-align: start;
		cursor: pointer;
	}
	.sj-mail-sidebar__accounts button:hover { background: var(--surface-hover); }
	.sj-mail-sidebar__accounts button:active { background: var(--surface-pressed); }
	.sj-mail-sidebar__accounts button[aria-current] {
		font-weight: var(--weight-medium);
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-inline-start-color: var(--accent);
	}
	.sj-mail-sidebar__accounts button:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		.sj-mail-sidebar__accounts button { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.sj-mail-sidebar__accounts button { border-color: ButtonBorder; }
		.sj-mail-sidebar__accounts button[aria-current] {
			border-color: Highlight;
			background: Highlight;
			color: HighlightText;
			forced-color-adjust: none;
		}
		.sj-mail-sidebar__accounts button:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
	.sj-mail-sidebar__shared-badge {
		align-self: flex-start;
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
		font-weight: 600;
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected);
		border-radius: var(--radius-sm);
		padding: 2px 6px;
	}

	.sj-mail-sidebar__tags-header {
		display: flex;
		justify-content: space-between;
		align-items: center;
		padding: 14px 8px 4px;
		font-size: var(--text-2xs);
		font-weight: 600;
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-caption);
	}

	.sj-mail-sidebar :global(.sj-mail-sidebar__compose-wrap) {
		display: flex;
		width: 100%;
	}

	.sj-mail-sidebar :global(.sj-mail-sidebar__compose) {
		flex: 1;
		margin: 0 4px 12px;
		justify-content: flex-start;
	}

	.sj-mail-sidebar :global(.sj-mail-sidebar__new-input) {
		margin: 4px 8px;
	}

	.sj-mail-sidebar__new,
	.sj-mail-sidebar__tag-edit {
		display: flex;
		flex-direction: column;
		gap: 4px;
		padding: 4px 0 8px;
	}

	/* 8-swatch hue picker (new-tag + inline edit). */
	.sj-mail-sidebar__swatches {
		display: flex;
		flex-wrap: wrap;
		gap: 6px;
		padding: 2px 8px;
	}
	.sj-swatch {
		width: 16px;
		height: 16px;
		border-radius: 50%;
		background: var(--sw);
		border: 2px solid transparent;
		cursor: pointer;
		padding: 0;
	}
	.sj-swatch:focus-visible {
		outline: var(--focus-ring);
	}
	.sj-swatch--on {
		border-color: var(--text-primary);
	}

	.sj-mail-sidebar__tag-edit-actions {
		display: flex;
		align-items: center;
		gap: 6px;
		padding: 0 8px;
	}

	/* Tag and saved-search rows: leading .sbitem plus an inline action region. */
	.sj-mail-sidebar__tag-row,
	.sj-mail-sidebar__saved-row {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		flex: none;
		min-width: 0;
	}
	.sj-mail-sidebar__tag-row :global(.sbitem),
	.sj-mail-sidebar__saved-row :global(.sbitem) {
		flex: 1;
		min-width: 0;
	}

	@media (hover: hover) and (pointer: fine) and (min-width: 768px) {
		.sj-mail-sidebar__tag-row:not(:hover, :focus-within) :global(.sj-mail-sidebar__tag-manage),
		.sj-mail-sidebar__saved-row:not(:hover, :focus-within) :global(.sj-mail-sidebar__saved-delete) {
			opacity: 0;
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		.sj-mail-sidebar :global(.sj-iconbtn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}
</style>

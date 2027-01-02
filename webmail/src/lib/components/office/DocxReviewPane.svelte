<svelte:options runes={true} />

<script module lang="ts">
	type Attribution = { id: number; author: string; timestampUtc: string };
	type Message = Attribution & { body: string };

	/** Document order, with replies grouped under their root and linked to their immediate parent. */
	export type DocxReviewItem =
		| (Message & {
			kind: 'comment';
			resolved: boolean;
			anchorText?: string;
			replies: readonly (Message & { parentId: number })[];
		})
		| (Attribution & { kind: 'insertion' | 'deletion'; text: string });

	export type DocxReviewAction =
		| { type: 'accept' | 'reject'; revisionId: number }
		| { type: 'resolve' | 'reopen'; commentId: number }
		| { type: 'reply'; parentId: number; body: string };
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { commentReplyTargets } from './DocxCommentThreadPanel.svelte';
	import { uniqueRevisionIds } from './uniqueBindings';

	let { items, canReview, onReview }: {
		items: readonly DocxReviewItem[];
		canReview: boolean;
		/** Publish refreshed items on success, including assigned reply IDs and cascaded removals. */
		onReview?: (action: DocxReviewAction) => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const filters = {
		all: 'All', open: 'Open', resolved: 'Resolved', insertions: 'Insertions', deletions: 'Deletions'
	};
	const confirmations = {
		accept: 'Revision accepted.', reject: 'Revision rejected.', resolve: 'Comment resolved.',
		reopen: 'Comment reopened.', reply: 'Reply posted.'
	};
	type Draft = { text: string; error: string };
	let filter = $state<keyof typeof filters>('all');
	let collapsed = $state<Record<string, boolean>>({});
	let drafts = $state<Record<number, Draft>>({});
	let pending = $state.raw<DocxReviewAction | null>(null);
	let notice = $state('');
	let failure = $state('');
	let filterControl: HTMLSelectElement | undefined;
	let list: HTMLOListElement | undefined;

	let writable = $derived(canReview === true && typeof onReview === 'function');
	let disabled = $derived(!writable || pending !== null);
	const replyTargets = $derived(commentReplyTargets(items.filter(item => item.kind === 'comment')));
	const revisions = $derived(uniqueRevisionIds(items.filter(item => item.kind !== 'comment').map(item => item.id)));
	let visible = $derived(items.filter(item => {
		switch (filter) {
			case 'open': return item.kind === 'comment' && !item.resolved;
			case 'resolved': return item.kind === 'comment' && item.resolved;
			case 'insertions': return item.kind === 'insertion';
			case 'deletions': return item.kind === 'deletion';
			case 'all': return item.kind === 'comment' || item.kind === 'insertion' || item.kind === 'deletion';
		}
	}));

	const replyKeys = $derived.by(() => {
		const keys: Record<number, Message & { parentId?: number }> = {};
		if (!writable || !replyTargets?.size) return keys;
		function remember({ id, author, timestampUtc, body }: Message, parentId?: number) {
			keys[id] = { id, author, timestampUtc, body, parentId };
		}
		for (const item of items) {
			if (item.kind !== 'comment') continue;
			remember(item);
			for (const child of item.replies) remember(child, child.parentId);
		}
		return keys;
	});
	let prevKey: typeof replyKeys | undefined;
	function sameThread(id: number): boolean {
		const before = prevKey?.[id];
		const after = replyKeys[id];
		return !!before && !!after && before.author === after.author && before.body === after.body &&
			before.timestampUtc === after.timestampUtc && before.parentId === after.parentId &&
			(after.parentId === undefined || sameThread(after.parentId));
	}
	$effect.pre(() => {
		if (replyKeys === prevKey) return;
		if (!writable) {
			drafts = {};
			pending = null;
			notice = '';
			failure = '';
		} else {
			for (const id of Object.keys(drafts).map(Number)) {
				if (!replyTargets?.has(id) || !sameThread(id)) delete drafts[id];
			}
		}
		prevKey = replyKeys;
	});

	function focusItem(index: number) {
		if (!list?.isConnected) return;
		const headings = list.querySelectorAll<HTMLButtonElement>('[data-review-heading]');
		(headings[Math.min(index, headings.length - 1)] ?? filterControl)?.focus();
	}

	function navigate(event: KeyboardEvent, index: number) {
		if (event.altKey || event.ctrlKey || event.metaKey) return;
		switch (event.key) {
			case 'ArrowUp': focusItem(Math.max(0, index - 1)); break;
			case 'ArrowDown': focusItem(index + 1); break;
			case 'Home': focusItem(0); break;
			case 'End': focusItem(visible.length - 1); break;
			default: return;
		}
		event.preventDefault();
	}

	function itemKey(item: DocxReviewItem, index: number) {
		const bound = item.kind === 'comment' ? replyTargets !== undefined : revisions.has(item.id);
		return `${item.kind}-${item.id}` + (bound ? '' : `-${index}`);
	}

	async function submit(action: DocxReviewAction, index: number) {
		if (disabled || !onReview) return;
		if ('revisionId' in action ? !revisions.has(action.revisionId) : !replyTargets) return;
		pending = action;
		failure = '';
		notice = '';
		try {
			await onReview(action);
			if (pending !== action || !writable) return;
			if (action.type === 'reply') delete drafts[action.parentId];
			notice = confirmations[action.type];
		} catch {
			if (pending !== action || !writable) return;
			failure = 'Could not save this review. Try again.';
		} finally {
			if (pending === action) {
				pending = null;
				await tick();
				if (document.activeElement === document.body) focusItem(index);
			}
		}
	}

	function post(parentId: number, draft: Draft, index: number) {
		if (disabled || !replyTargets?.has(parentId)) return;
		const body = draft.text.trim();
		// Match the DOCX review model's XML character set, including supplementary characters.
		if (!body) {
			draft.error = 'Enter a reply.';
		} else if (/[^\t\n\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u.test(body)) {
			draft.error = 'Remove characters that Word cannot store.';
		} else {
			void submit({ type: 'reply', parentId, body }, index);
			return;
		}
		document.getElementById(`${uid}-draft-${parentId}`)?.focus();
	}

	function cancel(id: number) {
		if (disabled) return;
		delete drafts[id];
		failure = '';
		void tick().then(() => document.getElementById(`${uid}-reply-${id}`)?.focus());
	}
</script>

{#snippet reply(message: Message, index: number)}
	{@const draft = drafts[message.id]}
	{@const allowed = replyTargets?.has(message.id)}
	{@const field = `${uid}-draft-${message.id}`}
	{#if writable && allowed && draft}
		<form onsubmit={(event) => {
			event.preventDefault();
			post(message.id, draft, index);
		}}>
			<label for={field}>Reply to {message.author}</label>
			<textarea
				id={field}
				class="input"
				rows="3"
				{disabled}
				bind:value={draft.text}
				aria-invalid={!!draft.error}
				aria-describedby={draft.error ? `${field}-error` : undefined}
				oninput={() => (draft.error = '')}
				onkeydown={(event) => {
					if (event.isComposing) return;
					if (event.key === 'Escape') {
						event.preventDefault();
						event.stopPropagation();
						cancel(message.id);
					} else if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
						event.preventDefault();
						post(message.id, draft, index);
					}
				}}
			></textarea>
			{#if draft.error}
				<p role="alert" id="{field}-error">{draft.error}</p>
			{/if}
			<div class="actions">
				<button type="submit" class="btn btn--primary" {disabled}>Post reply</button>
				<button type="button" class="btn btn--ghost" {disabled} onclick={() => cancel(message.id)}>Cancel</button>
			</div>
		</form>
	{:else}
		<button
			type="button"
			id={allowed ? `${uid}-reply-${message.id}` : undefined}
			class="btn btn--ghost"
			aria-label="Reply to {message.author}"
			disabled={disabled || !allowed}
			onclick={() => {
				if (disabled || !allowed) return;
				drafts[message.id] = { text: '', error: '' };
				void tick().then(() => document.getElementById(field)?.focus());
			}}
		>Reply</button>
	{/if}
{/snippet}

<aside aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">Review</h2>
		<label class="sj-filter-field" for="{uid}-filter">
			Filter
			<select id="{uid}-filter" class="input" bind:this={filterControl} bind:value={filter}
				onchange={() => { notice = ''; failure = ''; }}>
				{#each Object.entries(filters) as [value, label] (value)}
					<option {value}>{label}</option>
				{/each}
			</select>
		</label>
		<p role="status" aria-live="polite" aria-atomic="true">
			{!writable ? 'Read-only.' : pending ? 'Saving…' : notice}
			{visible.length} of {items.length} {items.length === 1 ? 'item' : 'items'}
		</p>
		{#if failure}<p role="alert">{failure}</p>{/if}
	</header>

	<ol bind:this={list} aria-label="Review items" aria-busy={pending !== null}>
		{#each visible as item, index (itemKey(item, index))}
			{@const key = itemKey(item, index)}
			{@const label = item.kind === 'comment'
				? item.resolved ? 'Resolved comment' : 'Open comment'
				: item.kind === 'insertion' ? 'Insertion' : 'Deletion'}
			<li aria-labelledby="{uid}-{key}-heading">
				<h3>
					<button
						id="{uid}-{key}-heading"
						class="heading"
						type="button"
						data-review-heading
						aria-expanded={!collapsed[key]}
						aria-controls="{uid}-{key}"
						onkeydown={(event) => navigate(event, index)}
						onclick={() => (collapsed[key] = !collapsed[key])}
					>
						<span class="kind" class:resolved={item.kind === 'comment' && item.resolved}>{label}</span>
						<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75">
							<path d={collapsed[key] ? 'M9 6l6 6-6 6' : 'M6 9l6 6 6-6'} />
						</svg>
						{@render attribution(item)}
					</button>
				</h3>
				<div class="detail" id="{uid}-{key}" hidden={collapsed[key]}>
					{#if item.kind === 'comment'}
						{#if item.anchorText}<blockquote>{item.anchorText}</blockquote>{/if}
						<p class="body">{item.body}</p>
						{#if item.replies.length}
							{@const authors = Object.fromEntries(item.replies.map(r => [r.id, r.author]))}
							<ol class="replies" aria-label="Replies to {item.author}">
								{#each item.replies as child, i (replyTargets ? child.id : i)}
									<li>
										{@render attribution(child)}
										{#if child.parentId !== item.id}
											<small>In reply to {authors[child.parentId]}</small>
										{/if}
										<p class="body">{child.body}</p>
										{@render reply(child, index)}
									</li>
								{/each}
							</ol>
						{/if}
						<div class="actions">
							<button type="button" class="btn btn--secondary" disabled={disabled || !replyTargets}
								onclick={() => void submit({ type: item.resolved ? 'reopen' : 'resolve', commentId: item.id }, index)}>
								{item.resolved ? 'Reopen' : 'Resolve'}
							</button>
							{@render reply(item, index)}
						</div>
					{:else}
						<p class="body">
							{#if item.kind === 'insertion'}<ins>{item.text}</ins>{:else}<del>{item.text}</del>{/if}
						</p>
						<div class="actions">
							<button type="button" class="btn btn--secondary" disabled={disabled || !revisions.has(item.id)}
								onclick={() => void submit({ type: 'accept', revisionId: item.id }, index)}>Accept</button>
							<button type="button" class="btn btn--ghost" disabled={disabled || !revisions.has(item.id)}
								onclick={() => void submit({ type: 'reject', revisionId: item.id }, index)}>Reject</button>
						</div>
					{/if}
				</div>
			</li>
		{:else}
			<li class="empty">{items.length ? 'No matching review items.' : 'No comments or tracked changes.'}</li>
		{/each}
	</ol>
</aside>

{#snippet attribution(entry: Attribution)}
	<span class="byline">
		<strong><bdi>{entry.author}</bdi></strong>
		<time datetime={entry.timestampUtc}>{entry.timestampUtc.slice(0, 16).replace('T', ' ')} UTC</time>
	</span>
{/snippet}

<style>
	aside {
		display: flex;
		flex-direction: column;
		min-width: 0;
		min-height: 0;
		max-height: 100%;
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, .heading {
		display: grid;
		grid-template-columns: 1fr auto;
		align-items: center;
		gap: var(--space-1) var(--space-2);
		padding: var(--space-3);
	}
	header { border-bottom: 1px solid var(--border-default); }
	h2, h3, p, blockquote, ol { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font: inherit; }
	[role="status"], time, small, blockquote { color: var(--text-caption); font-size: var(--text-sm); }
	header p, .byline { grid-column: 1 / -1; }
	[role="alert"] { color: var(--danger-fg); }
	ol { list-style: none; padding: 0; }
	aside > ol { overflow-y: auto; overscroll-behavior: contain; }
	aside > ol > li { border-bottom: 1px solid var(--border-default); }
	aside > ol > li:focus-within { box-shadow: inset 3px 0 var(--accent); }
	.empty { padding: var(--space-4); color: var(--text-secondary); }
	.heading {
		width: 100%;
		text-align: start;
		background: transparent;
		border: 0;
		cursor: pointer;
		color: inherit;
		font: inherit;
	}
	.heading:hover { background: var(--surface-hover); }
	.heading:active { background: var(--surface-active); }
	.heading:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
	.kind, .byline, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.kind { font-weight: var(--weight-medium); }
	.kind::before {
		content: "";
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--accent);
	}
	.resolved::before { background: var(--success-solid); }
	.byline { justify-content: space-between; }
	.detail { padding: 0 var(--space-3) var(--space-3); }
	.body, blockquote { white-space: pre-wrap; line-height: var(--leading-normal); }
	.body { font-size: var(--text-md); }
	ins { background: var(--success-bg); }
	del { background: var(--danger-bg); }
	.replies, blockquote {
		border-inline-start: 2px solid var(--border-strong);
		padding-inline-start: var(--space-3);
		margin-block: var(--space-2);
	}
	.replies li + li, .actions { margin-top: var(--space-2); }
	form { flex-basis: 100%; display: grid; gap: var(--space-1); min-width: 0; }
	textarea.input {
		display: block;
		width: 100%;
		height: auto;
		padding: var(--space-2);
		line-height: var(--leading-normal);
		resize: vertical;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.btn, select { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.btn, .input, header, aside > ol > li { border-color: ButtonBorder; }
		:disabled { color: GrayText; border-color: GrayText; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		.heading:focus-visible { outline-color: Highlight; }
	}
</style>

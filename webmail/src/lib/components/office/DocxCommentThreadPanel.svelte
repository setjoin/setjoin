<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';
	import type { DocxReviewAction, DocxReviewItem } from './DocxReviewPane.svelte';

	export type DocxCommentThread = Omit<Extract<DocxReviewItem, { kind: 'comment' }>, 'kind'>;
	export type DocxCommentAction = Exclude<DocxReviewAction, { revisionId: number }>;
	type Message = Pick<DocxCommentThread, 'id' | 'author' | 'body' | 'timestampUtc'>;
	type Row = Message & { depth: number; parentAuthor?: string };
	type Thread = { id: number; resolved: boolean; anchor: string; rows: Row[] };

	// tracked_changes::MAX_COMMENTS counts roots and replies. Text limits are local UI budgets.
	const MAX_COMMENTS = 1024;
	const MAX_TEXT = 16_384;
	const MAX_AUTHOR = 512;
	const MAX_DEPTH = 3;
	const MAX_THREAD_DEPTH = 32;
	const invalidXml = /[^\t\n\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u;
	const clean = (text: string) => text.replace(/\p{Bidi_Control}/gu, '');
	const validId = (id: number) => Number.isInteger(id) && id >= 0 && id <= 0xffff_ffff;

	// Preserve the element type when checking readonly arrays at runtime.
	function isList<T>(items: readonly T[] | null): items is readonly T[] {
		return Array.isArray(items);
	}

	function validTimestamp(value: unknown): boolean {
		if (typeof value !== 'string') return false;
		const seconds = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?Z$/.exec(value)?.[1];
		if (!seconds) return false;
		// Date normalizes impossible days. Round-trip whole seconds without losing the source fraction.
		const date = new SvelteDate(seconds + 'Z');
		return Number.isFinite(date.getTime()) && date.toISOString().startsWith(seconds);
	}

	function readMessage({ id, author, body, timestampUtc }: Message): Message | null {
		if (typeof author !== 'string' || author.length > MAX_AUTHOR ||
			/[\t\n]/.test(author) || invalidXml.test(author) ||
			typeof body !== 'string' || body.length > MAX_TEXT || invalidXml.test(body) ||
			!validTimestamp(timestampUtc)) return null;
		const name = clean(author).trim();
		const text = clean(body);
		if (!name || !text.trim()) return null;
		return { id, author: name, body: text, timestampUtc };
	}

	function readThreads(threads: readonly DocxCommentThread[] | null, mode: 'display' | 'targets') {
		if (!isList(threads) || threads.length > MAX_COMMENTS) return null;
		const ids = new SvelteSet<number>();
		const replyTargets = new SvelteSet<number>();
		const groups: Thread[] = [];
		for (const root of threads) {
			if (!root || typeof root.resolved !== 'boolean' || !isList(root.replies) || 'parentId' in root) return null;
			const expected = ids.size + 1 + root.replies.length;
			if (expected > MAX_COMMENTS) return null;
			const { anchorText: anchor = '' } = root;
			if (mode === 'display' && (typeof anchor !== 'string' || anchor.length > MAX_TEXT || invalidXml.test(anchor))) return null;

			const children = new SvelteMap<number, Message[]>();
			for (const reply of root.replies) {
				if (!reply || !validId(reply.parentId)) return null;
				const siblings = children.get(reply.parentId) ?? [];
				siblings.push(reply);
				children.set(reply.parentId, siblings);
			}

			// Iterative preorder keeps siblings stable even when a child precedes its parent.
			const rows: Row[] = [];
			const stack: { message: Message; depth: number; parentAuthor?: string }[] = [
				{ message: root, depth: 1 }
			];
			while (stack.length) {
				const entry = stack.pop();
				if (!entry) break;
				const message = mode === 'display' ? readMessage(entry.message) : entry.message;
				if (!message || !validId(message.id) || ids.has(message.id) || entry.depth > MAX_THREAD_DEPTH) return null;
				ids.add(message.id);
				if (entry.depth < MAX_THREAD_DEPTH) replyTargets.add(message.id);
				if (mode === 'display') {
					rows.push({ ...message, depth: Math.min(entry.depth - 1, MAX_DEPTH), parentAuthor: entry.parentAuthor });
				}
				const depth = entry.depth + 1;
				for (const child of children.get(message.id)?.reverse() ?? []) {
					stack.push({ message: child, depth, parentAuthor: message.author });
				}
			}
			// Orphans, cross-thread links and disconnected cycles never reach the root.
			if (ids.size !== expected) return null;
			if (mode === 'display') groups.push({ id: root.id, resolved: root.resolved, anchor: clean(anchor), rows });
		}
		const full = ids.size === MAX_COMMENTS;
		if (full) replyTargets.clear();
		return { groups, full, replyTargets };
	}

	export function commentReplyTargets(threads: readonly DocxCommentThread[]) {
		return readThreads(threads, 'targets')?.replyTargets;
	}

	const en = {
		title: 'Comments', unavailable: 'Comments unavailable.', empty: 'No comments.',
		readOnly: 'Read-only', full: 'Comment limit reached.', saving: 'Saving…',
		open: 'Open', resolved: 'Resolved', resolve: 'Resolve', reopen: 'Reopen',
		parent: 'In reply to', reply: 'Reply', replyTo: 'Reply to', post: 'Post reply', cancel: 'Cancel',
		invalid: 'Enter a non-empty reply using characters supported by Word.',
		failed: 'Could not save the change. Try again.'
	};
	const copy = {
		en,
		zh: {
			title: '批注', unavailable: '批注暂不可用。', empty: '暂无批注。',
			readOnly: '只读', full: '已达到批注数量上限。', saving: '正在保存…',
			open: '未解决', resolved: '已解决', resolve: '解决', reopen: '重新打开',
			parent: '回复', reply: '回复', replyTo: '回复', post: '发送回复', cancel: '取消',
			invalid: '请输入非空回复，并使用 Word 支持的字符。',
			failed: '无法保存更改，请重试。'
		},
		de: {
			title: 'Kommentare', unavailable: 'Kommentare nicht verfügbar.', empty: 'Keine Kommentare.',
			readOnly: 'Schreibgeschützt', full: 'Kommentarlimit erreicht.', saving: 'Wird gespeichert…',
			open: 'Offen', resolved: 'Erledigt', resolve: 'Erledigen', reopen: 'Erneut öffnen',
			parent: 'Antwort auf den Kommentar von', reply: 'Antworten', replyTo: 'Antworten auf den Kommentar von',
			post: 'Antwort senden', cancel: 'Abbrechen',
			invalid: 'Geben Sie eine Antwort mit Zeichen ein, die Word unterstützt.',
			failed: 'Die Änderung konnte nicht gespeichert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { threads, canReview = false, onReview }: {
		threads: readonly DocxCommentThread[] | null;
		canReview?: boolean;
		/** The owner supplies a new snapshot after saving, including assigned IDs and resolved state. */
		onReview?: (action: DocxCommentAction) => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const snapshot = $derived(readThreads(threads, 'display'));
	const writable = $derived(canReview === true && typeof onReview === 'function' && snapshot !== null);

	// A replacement snapshot or a permission change invalidates drafts and late completions.
	function editorFor(source: typeof snapshot, enabled: boolean) {
		const session = $state({
			canReply: enabled && !source?.full, parentId: null as number | null, text: '',
			invalid: false, failed: false
		});
		return session;
	}
	const editor = $derived(editorFor(snapshot, writable));
	// A refresh can arrive before the callback settles. Keep the lock until it does.
	let pending = $state.raw<DocxCommentAction | null>(null);
	const saving = $derived(pending !== null);
	const locked = $derived(!writable || saving || editor.parentId !== null);
	$effect.pre(() => {
		if (!writable) pending = null;
	});

	async function edit(parentId: number, open: boolean) {
		if (!editor.canReply || saving || (open && (locked || !snapshot?.replyTargets.has(parentId)))) return;
		editor.parentId = open ? parentId : null;
		editor.text = '';
		editor.invalid = editor.failed = false;
		await tick();
		document.getElementById(open ? uid + '-draft' : `${uid}-reply-${parentId}`)?.focus();
	}

	async function submit(action: DocxCommentAction) {
		if (!writable || !onReview || saving) return;
		if (action.type === 'reply') {
			if (!editor.canReply || editor.parentId !== action.parentId) return;
			if (!action.body || editor.text.length > MAX_TEXT || invalidXml.test(action.body)) {
				editor.invalid = true;
				document.getElementById(uid + '-draft')?.focus();
				return;
			}
		} else if (locked) return;
		const current = editor;
		pending = action;
		current.failed = false;
		try {
			await onReview(action);
		} catch {
			current.failed = true;
		}
		if (pending !== action) return;
		pending = null;
		if (!current.failed) {
			current.parentId = null;
			current.text = '';
		}
		await tick();
		if (writable && document.activeElement === document.body) {
			const target = action.type !== 'reply' ? `toggle-${action.commentId}`
				: editor.failed ? 'draft' : `reply-${action.parentId}`;
			document.getElementById(`${uid}-${target}`)?.focus();
		}
	}

	function post(parentId: number) {
		void submit({ type: 'reply', parentId, body: clean(editor.text).trim() });
	}
</script>

<aside class="comments" aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">{labels.title}</h2>
		<p role="status" aria-live="polite" aria-atomic="true">
			{!snapshot ? labels.unavailable : !snapshot.groups.length ? labels.empty : !writable ? labels.readOnly
				: saving ? labels.saving : snapshot.full ? labels.full : ''}
		</p>
	</header>
	{#if editor.failed}<p role="alert">{labels.failed}</p>{/if}
	{#if snapshot?.groups.length}
		<ol aria-busy={saving}>
			{#each snapshot.groups as thread (thread.id)}
				<li class="thread">
					<h3 class:resolved={thread.resolved}>{thread.resolved ? labels.resolved : labels.open}</h3>
					{#if thread.anchor}<blockquote><bdi dir="auto">{thread.anchor}</bdi></blockquote>{/if}
					{#each thread.rows as row (row.id)}
						<article data-depth={row.depth} aria-labelledby="{uid}-author-{row.id}">
							<div class="byline">
								<strong id="{uid}-author-{row.id}"><bdi dir="auto">{row.author}</bdi></strong>
								<time datetime={row.timestampUtc}>{row.timestampUtc.slice(0, 16).replace('T', ' ')} UTC</time>
							</div>
							{#if row.parentAuthor}
								<p class="parent">{labels.parent} <bdi dir="auto">{row.parentAuthor}</bdi></p>
							{/if}
							<p class="body"><bdi dir="auto">{row.body}</bdi></p>
							<div class="actions">
								{#if editor.parentId !== row.id}
									<Button variant="ghost" id="{uid}-reply-{row.id}" disabled={locked || !snapshot.replyTargets.has(row.id)}
										aria-label="{labels.replyTo} {row.author}" onclick={() => void edit(row.id, true)}>
										{labels.reply}
									</Button>
								{/if}
								{#if row.id === thread.id}
									{@const action = thread.resolved ? labels.reopen : labels.resolve}
									<Button variant="secondary" disabled={locked} id="{uid}-toggle-{row.id}"
										aria-label="{action} — {row.author} (#{row.id})"
										onclick={() => void submit({ type: thread.resolved ? 'reopen' : 'resolve', commentId: row.id })}>
										{action}
									</Button>
								{/if}
							</div>
							{#if editor.parentId === row.id}
								<form onsubmit={(event) => { event.preventDefault(); post(row.id); }}>
									<label for="{uid}-draft">{labels.replyTo} <bdi dir="auto">{row.author}</bdi></label>
									<textarea id="{uid}-draft" dir="auto" rows="3" maxlength={MAX_TEXT}
										bind:value={editor.text} disabled={saving} aria-invalid={editor.invalid}
										aria-describedby={editor.invalid ? uid + '-invalid' : undefined}
										oninput={() => { editor.invalid = editor.failed = false; }}
										onkeydown={(event) => {
											if (event.isComposing) return;
											if (event.key === 'Escape') {
												event.preventDefault();
												event.stopPropagation();
												void edit(row.id, false);
											} else if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
												event.preventDefault();
												post(row.id);
											}
										}}
									></textarea>
									{#if editor.invalid}<p role="alert" id="{uid}-invalid">{labels.invalid}</p>{/if}
									<div class="actions">
										<Button type="submit" disabled={saving}>{labels.post}</Button>
										<Button variant="ghost" disabled={saving}
											onclick={() => void edit(row.id, false)}>{labels.cancel}</Button>
									</div>
								</form>
							{/if}
						</article>
					{/each}
				</li>
			{/each}
		</ol>
	{/if}
</aside>

<style>
	.comments {
		min-width: 0;
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, .thread, .comments > [role="alert"] { padding: var(--space-3); }
	header, .byline, .actions, h3 {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	header, .byline { justify-content: space-between; }
	h2, h3, p, blockquote, ol { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-sm); font-weight: var(--weight-medium); }
	h3::before {
		content: "";
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--accent);
	}
	.resolved::before { background: var(--success-solid); }
	ol { list-style: none; padding: 0; }
	.thread { border-block-start: 1px solid var(--border-default); }
	article, blockquote, form { margin-block-start: var(--space-2); }
	article:not([data-depth="0"]), blockquote {
		border-inline-start: 2px solid var(--border-strong);
		padding-inline-start: var(--space-2);
	}
	[data-depth="1"] { margin-inline-start: var(--space-2); }
	[data-depth="2"] { margin-inline-start: var(--space-4); }
	[data-depth="3"] { margin-inline-start: var(--space-6); }
	time, .parent, blockquote, [role="status"] { color: var(--text-secondary); }
	.body { margin-block: var(--space-1); font-size: var(--text-md); white-space: pre-wrap; }
	[role="alert"] { color: var(--danger-fg); }
	form { display: grid; gap: var(--space-2); grid-template-columns: minmax(0, 1fr); }
	textarea {
		min-height: var(--space-16);
		padding: var(--space-2);
		font: inherit;
		color: inherit;
		background: var(--surface-card);
		border: 1px solid var(--text-caption);
		border-radius: var(--radius-sm);
		resize: vertical;
	}
	.comments :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
	}

	@media (forced-colors: none) {
		.comments :global(button.sj-btn:focus-visible), textarea:focus-visible {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		.comments :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
		.comments textarea { min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.comments { border: 1px solid ButtonBorder; }
		h3::before { border: 1px solid CanvasText; }
		.thread, article:not([data-depth="0"]), blockquote, textarea { border-color: ButtonBorder; }
		textarea:disabled, .comments :global(button.sj-btn:disabled) {
			color: GrayText;
			border-color: GrayText;
			opacity: 1;
		}
		.comments :global(button.sj-btn:focus-visible), textarea:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>

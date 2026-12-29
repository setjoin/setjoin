<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { hasActiveEscapeLayer } from '$lib/actions/focusTrap';
	import { Badge, Button, Dialog, Input, ListSkeleton } from '$lib/components/ui';
	import { createEdgeClient } from '$lib/edge/client';
	import { formatDateTime, locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authGeneration, authIdentity, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';
	import { copy } from './copy';
	import {
		canRestore, confirmedRestore, historyFor, keyboardAction, parseFileId, readableFile,
		restoreOutcome, selectRestore, type History, type Selection
	} from './handoff';

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const fileId = $derived(parseFileId(page.url.searchParams.getAll('fileId')));
	const owner = $derived($sessionResolved && $user?.accountType === 'member' && !$isGuestSession &&
		$effectiveCaps.enabledApps.includes('drive') ? authIdentity($user) : null);
	const drive = createEdgeClient({ cache: 'no-store' });
	type View = History | 'loading' | 'failed' | 'unavailable' | 'empty';
	type Message = ReturnType<typeof restoreOutcome> | 'changed' | 'openFailed';

	let view = $state.raw<View>('loading');
	let message = $state<Message | null>(null);
	let selected = $state.raw<Selection | null>(null);
	let digest = $state('');
	let busy = $state(false);
	let retry = $state(0);
	let active = $state.raw<AbortSignal>();
	const history = $derived(typeof view === 'string' ? null : view);
	const ready = $derived(history && selected && confirmedRestore(history, selected, digest));

	async function read(id: number, signal: AbortSignal): Promise<View> {
		try {
			const meta = await drive.GET('/api/drive/nodes', {
				params: { query: { ids: String(id) } }, signal
			});
			signal.throwIfAborted();
			if (!meta.response.ok || !meta.data) return 'failed';
			const file = readableFile(id, meta.data);
			if (!file) return 'unavailable';
			const list = await drive.GET('/api/drive/files/{id}/versions', { params: { path: { id } }, signal });
			if (!list.response.ok || !Array.isArray(list.data)) return 'failed';
			if (file.headVersionId === null && !list.data.length) return 'empty';
			return historyFor(file, list.data) ?? 'failed';
		} catch {
			return 'failed';
		}
	}

	function closeReview() {
		selected = null;
		digest = '';
	}

	$effect.pre(() => {
		void $authGeneration;
		void $discoveryRevision;
		void retry;
		closeReview();
		busy = false;
		message = null;
		view = 'loading';
		const id = fileId;
		if (!id || !owner) return;
		const request = new AbortController();
		active = request.signal;
		const login = mailLoginSignal();
		function revoke() {
			request.abort();
			closeReview();
			busy = false;
			message = null;
			view = 'unavailable';
		}
		if (login.aborted) return revoke();
		login.addEventListener('abort', revoke, { once: true });
		void untrack(() => read(id, request.signal)).then(result => {
			if (!request.signal.aborted) view = result;
		});
		return () => {
			request.abort();
			login.removeEventListener('abort', revoke);
		};
	});

	function review(id: number) {
		if (busy || !history || selected) return;
		digest = '';
		selected = selectRestore(history, id);
	}

	async function restore() {
		const signal = active;
		const pin = selected;
		const input = digest;
		if (!signal || signal.aborted || !pin || !ready || busy) return;
		busy = true;
		message = null;
		closeReview();
		try {
			const fresh = await read(pin.fileId, signal);
			if (signal.aborted) return;
			const request = typeof fresh === 'string' ? null : confirmedRestore(fresh, pin, input);
			if (typeof fresh === 'string' || !request) {
				view = fresh;
				message = fresh === 'failed' ? null : 'changed';
				return;
			}
			const { id, versionId, baseVersionId } = request;
			// Never resubmit an ambiguous write. Reconcile its receipt with one fresh read.
			const receipt = await drive.POST('/api/drive/files/{id}/versions/{versionId}/restore', {
				params: { path: { id, versionId } }, body: { baseVersionId, note: labels.restore }, signal
			}).catch(() => null);
			if (signal.aborted) return;
			const refreshed = await read(id, signal);
			if (signal.aborted) return;
			view = refreshed;
			message = receipt?.response.ok && receipt.data && typeof refreshed !== 'string'
				? restoreOutcome(fresh, refreshed, pin, receipt.data) : 'uncertain';
		} finally {
			if (!signal.aborted) {
				busy = false;
				await tick();
				// The shared trap restores the trigger. Refresh can subsequently remove it.
				if (!signal.aborted && document.activeElement === document.body) {
					document.getElementById(uid + '-failure')?.focus();
				}
			}
		}
	}

	function openEditor() {
		const signal = active;
		if (!signal || signal.aborted || busy || selected || !history?.destination) return;
		message = null;
		void goto(history.destination).catch(() => {
			if (!signal.aborted) message = 'openFailed';
		});
	}

	function shortcut(event: KeyboardEvent) {
		if (!history || busy) return;
		const target = event.target;
		const action = keyboardAction(event, {
			trapped: !!selected || hasActiveEscapeLayer(),
			typing: target instanceof HTMLElement && (target.isContentEditable ||
				!!target.closest('input, textarea, select, [role="textbox"]')),
			editor: !!history.destination
		});
		if (action !== 'editor' && action !== 'history') return;
		event.preventDefault();
		document.getElementById(uid + '-' + action)?.focus();
	}
</script>

<svelte:head><title>{labels.title}</title></svelte:head>
<svelte:window onkeydown={shortcut} />

<div class="handoff" lang={$locale}>
	<header>
		{#if owner}<a href="/drive">{labels.drive}</a>{/if}
		<h1>{labels.title}</h1>
	</header>

	{#if message === 'changed' || message === 'uncertain' || message === 'openFailed'}
		<p class="warning" role="alert" id={uid + '-failure'} tabindex="-1">{labels[message]}</p>
	{:else if message}
		<p role="status">{labels[message]}</p>
	{/if}

	{#if !$sessionResolved}
		<ListSkeleton label={labels.loading} />
	{:else if !owner || !fileId || view === 'unavailable'}
		<p role="alert">{labels.unavailable}</p>
	{:else if view === 'loading'}
		<ListSkeleton label={labels.loading} />
	{:else if view === 'failed' || view === 'empty'}
		<p role={view === 'failed' ? 'alert' : 'status'}>{labels[view]}</p>
		<div><Button onclick={() => retry++}>{labels.refresh}</Button></div>
	{:else if history}
		{@const data = history}
		<section aria-labelledby={uid + '-file'}>
			<h2 id={uid + '-file'}><bdi>{data.file.name}</bdi></h2>
			{#if !data.format}
				<p class="warning" role="alert">{labels.unsupported}</p>
			{:else if !data.destination}
				<p class="warning" role="alert">{labels.noDownload}</p>
			{:else}
				<div class="warning" id={uid + '-limits'}>
					{#if !data.writable}<strong>{labels.readOnly}</strong>{/if}
					<p>{labels[data.format === 'docx' ? 'docxHint' : data.format === 'xlsx' ? 'xlsxHint' : 'pptxHint']}</p>
				</div>
				<div class="actions">
					<Button id={uid + '-editor'} onclick={openEditor} aria-disabled={busy}
						aria-keyshortcuts="Alt+Shift+O"
						aria-describedby={uid + '-file ' + uid + '-limits' + (message === 'openFailed' ? ' ' + uid + '-failure' : '')}>
						{labels[data.format]}
					</Button>
					<span>{labels.keys}</span>
				</div>
			{/if}
		</section>

		<section aria-labelledby={uid + '-history'} aria-busy={busy}>
			<div class="actions">
				<h2 id={uid + '-history'} tabindex="-1" aria-keyshortcuts="Alt+Shift+V">{labels.versions}</h2>
				<Button variant="ghost" aria-disabled={busy} onclick={() => { if (!busy) retry++; }}>
					{labels.refresh}
				</Button>
				{#if busy}<span>{labels.restoring}</span>{/if}
			</div>
			<ol>
				{#each data.versions as row (row.id)}
					{@const current = row.id === data.head.id}
					<li aria-current={current ? 'true' : undefined}>
						<div class="details">
							<div class="actions">
								<strong>{labels.version} {row.id}</strong>
								{#if current}<Badge dot variant="accent" label={labels.current} />{/if}
								{#if row.branchId !== null}<span>{labels.branch} {row.branchId}</span>{/if}
							</div>
							<span id={uid + '-row-' + row.id}><bdi>{row.authorName?.trim() || labels.unknown}</bdi> ·
								<time datetime={row.createdAt}>{formatDateTime(row.createdAt)}</time>
							</span>
							<code dir="ltr">{row.sha256}</code>
						</div>
						{#if canRestore(data, row)}
							<Button variant="secondary" aria-haspopup="dialog" aria-disabled={busy}
								aria-label={labels.review + ' · ' + labels.version + ' ' + row.id}
								aria-describedby={uid + '-row-' + row.id} onclick={() => review(row.id)}>
								{labels.review}
							</Button>
						{:else if !current && data.writable}
							<span>{labels.incompatible}</span>
						{/if}
					</li>
				{/each}
			</ol>
		</section>
	{/if}

	{#if selected}
		<Dialog open title={labels.dialog} onClose={closeReview}>
			<div class="review" id={uid + '-summary'}>
				<strong><bdi>{selected.name}</bdi></strong>
				<p>{labels.version} {selected.versionId} · {labels.current} {selected.baseVersionId}</p>
				<p>{labels.effect}</p>
				<code dir="ltr">{selected.digest}</code>
			</div>
			<Input label={labels.digest} mono bind:value={digest} spellcheck={false} autocomplete="off"
				aria-describedby={uid + '-summary'} error={digest && !ready ? labels.mismatch : undefined} />
			{#snippet footer()}
				<div class="actions">
					<Button variant="secondary" onclick={closeReview}>{labels.cancel}</Button>
					<Button disabled={!ready || busy} onclick={() => void restore()}>{labels.restore}</Button>
				</div>
			{/snippet}
		</Dialog>
	{/if}
</div>

<style>
	.handoff, section, .review, .details {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}

	.handoff {
		gap: var(--space-6);
		max-width: 104ch;
		margin-inline: auto;
		padding: var(--space-5);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	h1, h2, p, ol {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
	}

	h2 {
		font-size: var(--text-lg);
	}

	a {
		display: inline-flex;
		align-items: center;
		min-height: var(--control-height);
	}

	.warning {
		background: var(--warning-bg);
		border-inline-start: var(--space-1) solid var(--warning-solid);
		padding: var(--space-3);
	}

	.actions, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}

	ol {
		list-style: none;
		padding: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
	}

	li {
		justify-content: space-between;
		padding: var(--space-4);
	}

	li + li {
		border-top: 1px solid var(--border-default);
	}

	li[aria-current] {
		background: var(--surface-selected);
	}

	.details {
		min-width: 0;
		gap: var(--space-1);
	}

	span, code {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	code {
		font-family: var(--font-mono);
	}

	.review {
		margin-bottom: var(--space-4);
	}

	.handoff :global(.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		padding-block: var(--space-1);
		white-space: normal;
	}

	a:focus-visible, h2:focus, .warning:focus {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (pointer: coarse), (width <= 767px) {
		a, .handoff :global(.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		a:focus-visible, h2:focus, .warning:focus, .handoff :global(.sj-btn:focus-visible) {
			outline: 2px solid currentcolor;
			outline-offset: var(--space-0-5);
		}
	}
</style>

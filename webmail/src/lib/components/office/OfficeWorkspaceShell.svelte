<svelte:options runes={true} />

<script lang="ts">
	import type { Snippet } from 'svelte';
	import Icon from '$lib/components/Icon.svelte';
	import { Avatar, Badge, Button, CommandBar, Dialog, type CommandBarItem } from '$lib/components/ui';

	const formats = { word: 'DOCX', sheet: 'XLSX', presentation: 'PPTX' } as const;
	type Family = keyof typeof formats;
	type VersionAction = (baseVersionId: number) => void | Promise<void>;

	interface Props {
		title: string;
		family: Family;
		/** Drive owns the pin. Saving never advances it locally. */
		baseVersionId: number;
		coAuthors?: readonly { id: number; name: string }[];
		checkout?: { ownedByMe: boolean; holderName: string } | null;
		readOnly?: boolean;
		offline?: boolean;
		revoked: boolean;
		onSave?: VersionAction;
		onVersionHistory?: VersionAction;
		onExport?: VersionAction;
		onOpenDesktop?: VersionAction;
		onRelease?: VersionAction;
		onReconnect?: () => void | Promise<void>;
		children?: Snippet;
		/** A selectable preview for editors that cannot switch to view mode. */
		preview?: Snippet;
	}

	let {
		title, family, baseVersionId, coAuthors = [], checkout = null,
		readOnly = false, offline = false, revoked, onSave, onVersionHistory,
		onExport, onOpenDesktop, onRelease, onReconnect, children, preview,
	}: Props = $props();

	const uid = $props.id();
	const allowed = $derived(revoked === false);
	const validPin = $derived(Number.isSafeInteger(baseVersionId) && baseVersionId > 0);
	const validFamily = $derived(typeof family === 'string' && Object.hasOwn(formats, family));
	const available = $derived(allowed && validPin && validFamily);
	const ownsCheckout = $derived(checkout?.ownedByMe === true);
	const viewOnly = $derived(readOnly || (checkout !== null && !ownsCheckout));
	const connected = $derived(available && !offline);
	const writable = $derived(connected && !viewOnly);
	const actions = $derived({
		save: writable && onSave,
		history: connected && onVersionHistory,
		export: connected && onExport,
		desktop: writable && onOpenDesktop,
		release: writable && ownsCheckout && onRelease,
		reconnect: available && offline && onReconnect && (() => onReconnect?.()),
	});

	const messages = {
		save: {
			pending: 'Saving new version…', success: 'New version saved.',
			error: 'Could not confirm the save. Check version history before retrying.',
		},
		history: {
			pending: 'Opening version history…', success: '', error: 'Could not open version history.',
		},
		export: {
			pending: 'Preparing export…', success: 'Export started.', error: 'Could not export this version.',
		},
		desktop: {
			pending: 'Opening desktop app…', success: 'Sent to the desktop app.', error: 'Could not open the desktop app.',
		},
		release: {
			pending: 'Releasing checkout…', success: 'Checkout released.', error: 'Could not release the checkout.',
		},
		reconnect: {
			pending: 'Reconnecting…', success: 'Reconnect requested.', error: 'Could not reconnect. Try again.',
		},
	};
	type Action = keyof typeof actions;
	interface Operation {
		action: Action;
		version: number;
		family: Family;
		state: 'pending' | 'success' | 'error';
	}
	let operation = $state.raw<Operation | null>(null);
	const editorKey = $derived(family + '-' + baseVersionId);
	let releaseKey = $state<string | null>(null);
	const busy = $derived(operation?.state === 'pending');

	$effect.pre(() => {
		if (operation) {
			const changed = operation.version !== baseVersionId || operation.family !== family;
			const reconnected = operation.action === 'reconnect' && !offline;
			if (!allowed || changed || reconnected) operation = null;
		}
		if (!actions.release || releaseKey !== editorKey) releaseKey = null;
	});

	async function run(action: Action) {
		const callback = actions[action];
		if (busy || !callback) return;
		const request: Operation = { action, version: baseVersionId, family, state: 'pending' };
		operation = request;
		try {
			await callback(request.version);
			if (operation === request) operation = { ...request, state: 'success' };
		} catch {
			// A previous session must never report into a newly opened document.
			if (operation === request) operation = { ...request, state: 'error' };
		}
	}

	const commands = $derived<CommandBarItem[]>([
		{
			id: 'save', label: 'Save new version', variant: 'primary', icon: saveIcon, priority: 3,
			disabled: busy || !actions.save, onclick: () => void run('save'),
		},
		{
			id: 'history', label: 'Version history', icon: historyIcon, priority: 2,
			disabled: busy || !actions.history, onclick: () => void run('history'),
		},
		{
			id: 'export', label: 'Export', icon: exportIcon, priority: 1,
			disabled: busy || !actions.export, onclick: () => void run('export'),
		},
		{
			id: 'desktop', label: 'Open in desktop app', icon: desktopIcon, align: 'end',
			disabled: busy || !actions.desktop, onclick: () => void run('desktop'),
		},
	]);
</script>

{#snippet saveIcon()}<Icon name="Upload" size={16} aria-hidden="true" />{/snippet}
{#snippet historyIcon()}<Icon name="History" size={16} aria-hidden="true" />{/snippet}
{#snippet exportIcon()}<Icon name="Download" size={16} aria-hidden="true" />{/snippet}
{#snippet desktopIcon()}<Icon name="MonitorSmartphone" size={16} aria-hidden="true" />{/snippet}

<section class="workspace" aria-label="Office workspace">
	{#if !allowed}
		<div class="blocked" role="alert">
			<Icon name="ShieldX" size={32} aria-hidden="true" />
			<h2>Access revoked</h2>
			<p>Contact the owner to request access.</p>
		</div>
	{:else if !validPin || !validFamily}
		<div class="blocked" role="alert">
			<h2>{!validPin ? 'Missing or invalid Drive version' : 'Unsupported document format'}</h2>
			<p>Reopen the file from Drive.</p>
		</div>
	{:else}
		<header>
			<div class="identity">
				<Badge variant="accent" label={formats[family]} />
				<h2 id="{uid}-title" dir="auto">{title}</h2>
				{#if viewOnly}<Badge dot variant="warning" label="Read only" />{/if}
				{#if coAuthors.length > 0}
					<ul aria-label="Co-authors">
						{#each coAuthors as author (author.id)}
							<li aria-label={author.name}><Avatar name={author.name} size="sm" /></li>
						{/each}
					</ul>
				{/if}
			</div>
			<div class="details">
				<span>
					<Icon name="Pin" size={14} aria-hidden="true" />
					Pinned Drive version <code>{baseVersionId}</code>
				</span>
				<span>
					<Icon name={checkout ? 'Lock' : 'Unlock'} size={14} aria-hidden="true" />
					{#if ownsCheckout}
						Checked out by you
					{:else if checkout}
						Checked out by <bdi>{checkout.holderName}</bdi>
					{:else}
						No checkout
					{/if}
				</span>
				{#if ownsCheckout}
					<Button
						variant="ghost" aria-haspopup="dialog" disabled={busy || !actions.release}
						onclick={() => (releaseKey = editorKey)}
					>Release checkout</Button>
				{/if}
			</div>
			<CommandBar items={commands} label="Document actions" size="md" />
		</header>

		{#if offline}
			<div class="offline">
				<span role="status" aria-live="polite">Offline. Reconnect to use Drive actions.</span>
				<Button variant="secondary" disabled={busy || !actions.reconnect} onclick={() => void run('reconnect')}>
					<Icon name="RefreshCw" size={16} aria-hidden="true" /> Reconnect
				</Button>
			</div>
		{/if}
		<div class="notice" role="status" aria-live="polite" aria-atomic="true">
			{#if operation && operation.state !== 'error'}
				{messages[operation.action][operation.state]}
			{/if}
		</div>
		{#if operation?.state === 'error'}
			<p class="notice error" role="alert">{messages[operation.action].error}</p>
		{/if}
		<section class="editor" aria-labelledby="{uid}-title">
			{#key editorKey}
				{#if viewOnly && preview}
					{@render preview()}
				{:else}
					<div class="canvas" inert={viewOnly}>
						{@render children?.()}
					</div>
				{/if}
			{/key}
		</section>

		<Dialog open={releaseKey !== null} title="Release checkout?" onClose={() => (releaseKey = null)}>
			Others will be able to edit this file. Releasing the checkout does not save your changes.
			{#snippet footer()}
				<Button variant="ghost" onclick={() => (releaseKey = null)}>Cancel</Button>
				<Button disabled={busy || !actions.release} onclick={() => {
					if (releaseKey !== editorKey) return;
					releaseKey = null;
					void run('release');
				}}>Release checkout</Button>
			{/snippet}
		</Dialog>
	{/if}
</section>

<style>
	.workspace {
		display: flex;
		flex-direction: column;
		min-width: 0;
		height: 100%;
		background: var(--surface-page);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow: auto;
	}
	header {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
		background: var(--surface-card);
		border-bottom: 1px solid var(--border-default);
	}
	.identity, .details, .details span, ul, .offline {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		overflow-wrap: anywhere;
	}
	h2, p, ul {
		margin: 0;
	}
	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	ul {
		list-style: none;
		margin-inline-start: auto;
		padding: 0;
		gap: var(--space-1);
	}
	.details {
		color: var(--text-secondary);
		column-gap: var(--space-4);
	}
	code {
		font-family: var(--font-mono);
	}
	.offline, .notice:not(:empty) {
		padding: var(--space-2) var(--space-4);
	}
	.offline {
		justify-content: space-between;
		color: var(--warning-fg);
		background: var(--warning-bg);
	}
	.notice {
		color: var(--info-fg);
		background: var(--info-bg);
	}
	.error {
		color: var(--danger-fg);
		background: var(--danger-bg);
	}
	.editor, .blocked {
		flex: 1;
	}
	.canvas {
		height: 100%;
	}
	.blocked {
		display: grid;
		place-content: center;
		justify-items: center;
		text-align: center;
		padding: var(--space-6);
		gap: var(--space-2);
	}

	@media (forced-colors: active) {
		header, .offline, .notice:not(:empty) {
			border-bottom: 1px solid CanvasText;
		}
	}
</style>

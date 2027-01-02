<svelte:options runes={true} />

<script lang="ts">
	import { Button, Dialog } from '$lib/components/ui';
	import {
		reconnectPage, type CachedPage, type PageScope, type Recheck, type Resolution
	} from '$lib/notes/offlineConflictRecovery';

	type Choice = Exclude<Resolution, { kind: 'merge' }>;
	interface Props {
		active: PageScope;
		page: CachedPage;
		check: Recheck;
		/** The caller rechecks the reviewed fork before committing or dismissing the draft. */
		onResolve: (choice: Choice) => void | Promise<void>;
		onCancel: () => void;
	}

	let { active, page, check, onResolve, onCancel }: Props = $props();
	const uid = $props.id();
	const tabs = ['Compare versions', 'Original version'];
	let tab = $state(0);
	let pending = $state(false);
	let submitted = $state(false);
	let failed = $state(false);
	const result = $derived(reconnectPage(active, page, check));
	const editable = $derived(result.state === 'conflict' && tab === 0 && !pending && !submitted);
	const reviewKey = $derived.by(() => {
		if (result.state !== 'conflict') return result.state;
		const { scope, base, local, remote } = result.comparison;
		return JSON.stringify([scope.accountId, scope.deviceId, scope.mailboxId, scope.itemId, scope.surface,
			base.revision, base.body, local.operationId, local.body, remote.revision, remote.body]);
	});

	let generation = 0;
	$effect.pre(() => {
		void reviewKey;
		pending = false;
		submitted = false;
		failed = false;
		return () => { generation += 1; };
	});

	function navigate(event: KeyboardEvent) {
		let next: number;
		switch (event.key) {
			case 'ArrowLeft': next = (tab + tabs.length - 1) % tabs.length; break;
			case 'ArrowRight': next = (tab + 1) % tabs.length; break;
			case 'Home': next = 0; break;
			case 'End': next = tabs.length - 1; break;
			default: return;
		}
		event.preventDefault();
		tab = next;
		document.getElementById(`${uid}-tab-${tab}`)?.focus();
	}

	async function resolve(kind: Choice['kind']) {
		if (!editable || result.state !== 'conflict') return;
		const choice = { kind, reviewed: result.comparison };
		const fresh = reconnectPage(active, page, check, choice);
		if (fresh.state !== 'planned' && fresh.state !== 'keep-remote') {
			failed = true;
			return;
		}
		const attempt = generation;
		pending = true;
		failed = false;
		try {
			await onResolve(choice);
			if (attempt === generation) submitted = true;
		} catch {
			if (attempt === generation) failed = true;
		} finally {
			if (attempt === generation) pending = false;
		}
	}
</script>

{#snippet version(label: string, revision: string, body: string)}
	<section aria-label={label}>
		<strong>{label}</strong>
		<p class="revision">{revision}</p>
		{#if body.length}
			<p class="text" dir="auto">{body}</p>
		{:else}
			<p class="text"><em>Empty page</em></p>
		{/if}
	</section>
{/snippet}

<Dialog open wide focusableBody title="Resolve note conflict" onClose={pending ? undefined : onCancel}>
	{#snippet children()}
		{#if result.state === 'conflict' || result.state === 'read-only'}
			{@const comparison = result.comparison}
			<div class="review" aria-busy={pending}>
				<p>Compare your offline draft with the version on the server.</p>
				<div role="tablist" aria-label="Note versions">
					{#each tabs as label, index (label)}
						<button type="button" role="tab" id="{uid}-tab-{index}"
							aria-controls="{uid}-panel-{index}" aria-selected={tab === index}
							tabindex={tab === index ? 0 : -1} onkeydown={navigate}
							onclick={() => { tab = index; }}>{label}</button>
					{/each}
				</div>
				<div role="tabpanel" id="{uid}-panel-0" aria-labelledby="{uid}-tab-0" tabindex="0" hidden={tab !== 0}>
					<div class="versions">
						{@render version('Local draft', `Based on revision ${comparison.base.revision}`, comparison.local.body)}
						{@render version('Server version', `Revision ${comparison.remote.revision}`, comparison.remote.body)}
					</div>
				</div>
				<div role="tabpanel" id="{uid}-panel-1" aria-labelledby="{uid}-tab-1" tabindex="0" hidden={tab !== 1}>
					{@render version('Original version', `Revision ${comparison.base.revision}`, comparison.base.body)}
				</div>
				{#if result.state === 'read-only'}
					<p>This page is read-only. You can compare versions, but you can’t resolve the conflict.</p>
				{:else if tab !== 0}
					<p>Return to Compare versions to choose which edits to keep.</p>
				{:else}
					<p>Using the local draft replaces the server version. Using the server version discards
						your draft. Keep both to save your draft as a separate page.</p>
					{#if failed}<p role="alert">Couldn’t apply your choice. Review the versions and try again.</p>{/if}
				{/if}
			</div>
		{:else if result.state === 'hidden'}
			<p role="alert">You no longer have access to these versions.</p>
		{:else if result.state === 'inconsistent-revision' || result.state === 'operation-collision'}
			<p role="alert">The revisions couldn’t be verified. Refresh the note before resolving.</p>
		{/if}
		<p role="status" aria-live="polite">
			{#if result.state === 'await-receipt'}
				Waiting for the server to confirm the last save.
			{:else if result.state === 'current' || result.state === 'no-change' || result.state === 'planned' || result.state === 'replayed'}
				There’s no conflict to resolve.
			{:else if result.state === 'conflict'}
				{#if pending}Applying your choice…{:else if submitted}Choice submitted.{/if}
			{/if}
		</p>
	{/snippet}
	{#snippet footer()}
		<div class="actions">
			<Button variant="ghost" disabled={pending} onclick={onCancel}>{submitted ? 'Done' : 'Cancel'}</Button>
			{#if result.state === 'conflict' || result.state === 'read-only'}
				<Button variant="secondary" disabled={!editable} onclick={() => void resolve('keep-local')}>Use local</Button>
				<Button variant="secondary" disabled={!editable} onclick={() => void resolve('keep-remote')}>Use server</Button>
				<Button disabled={!editable} onclick={() => void resolve('keep-both')}>Keep both</Button>
			{/if}
		</div>
	{/snippet}
</Dialog>

<style>
	p { margin: 0; }
	.review, .versions {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}

	@media (min-width: 40rem) {
		.versions { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	}
	section {
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		color: var(--text-primary);
	}
	.revision { color: var(--text-caption); }
	.text { white-space: pre-wrap; margin-block-start: var(--space-3); }
	.actions, [role="tablist"] { display: flex; flex-wrap: wrap; gap: var(--space-2); }
	.actions { justify-content: flex-end; }
	[role="tablist"] { border-bottom: 1px solid var(--border-default); }
	[role="tab"] {
		font: inherit;
		color: var(--text-secondary);
		background: transparent;
		border: 0;
		border-bottom: 2px solid transparent;
		min-height: var(--tab-height);
		padding-inline: var(--space-2);
		cursor: pointer;
	}
	[role="tab"]:hover { background: var(--surface-hover); }
	[role="tab"]:active { background: var(--surface-pressed); }
	[role="tab"][aria-selected="true"] {
		color: var(--text-accent);
		border-color: var(--accent);
		font-weight: var(--weight-semibold);
	}
	[role="tab"]:focus-visible, [role="tabpanel"]:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	[role="alert"] { color: var(--danger-fg); }
	[role="status"]:not(:empty) { margin-block-start: var(--space-2); }

	@media (pointer: coarse), (max-width: 48rem) {
		[role="tab"] { min-height: calc(var(--control-height-lg) + var(--space-1)); }
	}

	@media (forced-colors: active) {
		section, [role="tablist"] { border-color: ButtonBorder; }
		[role="tab"][aria-selected="true"] { border-color: Highlight; }
		[role="tab"]:focus-visible, [role="tabpanel"]:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>

<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { federationBoundary, type ChannelBoundary } from './boundary';
	import { copy } from './copy';

	interface Props {
		channelId: number;
		boundary?: ChannelBoundary | null;
		/** Omit for a status-only badge. The parent owns submission and authorization. */
		action?: {
			kind: 'message' | 'file';
			onRequest: (channelId: number) => void;
			pending?: boolean;
		};
	}

	let { channelId, boundary, action }: Props = $props();
	const id = $props.id();
	const labels = $derived(copy[$locale]);
	const guard = $derived(federationBoundary(channelId, boundary));
	const allowed = $derived(
		(action?.kind === 'message' && guard.canSendMessage) ||
		(action?.kind === 'file' && guard.canShareFile),
	);
	let group = $state<HTMLDivElement>();

	$effect.pre(() => {
		if ((!action || !allowed) && group?.contains(document.activeElement)) {
			group.focus({ preventScroll: true });
		}
	});

	function request() {
		if (allowed && action && !action.pending) action.onRequest(channelId);
	}
</script>

<div class="boundary" role="group" aria-label={labels.audience} aria-describedby={id}
	tabindex="-1" bind:this={group}>
	<div {id} role="status" aria-live="polite" aria-atomic="true">
		{#if guard.state === 'internal'}
			<Badge variant="info" label={labels.internal} dot />
		{:else if guard.state === 'shared'}
			<Badge variant="warning" label={labels.shared} dot />
			<span>{labels.warning}</span>
			<ul aria-label={labels.organizations}>
				{#each guard.externalDomains as domain (domain)}
					<li><bdi dir="ltr">{domain}</bdi></li>
				{/each}
			</ul>
		{:else}
			<Badge variant="danger" label={labels.blocked} dot />
			<span>{labels[guard.state]}</span>
		{/if}
		{#if action && !allowed && (guard.state === 'shared' || guard.state === 'internal')}
			<span>{action.kind === 'message' ? labels.messageBlocked : labels.fileBlocked}</span>
		{/if}
	</div>
	{#if action}
		<Button variant="secondary" aria-describedby={id} disabled={!allowed}
			aria-disabled={!allowed || !!action.pending} aria-busy={!!action.pending} onclick={request}>
			{action?.kind === 'message' ? labels.message : labels.file}
		</Button>
	{/if}
</div>

<style>
	.boundary, [role='status'], ul {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.boundary {
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	[role='status'] {
		flex: 1 1 auto;
		min-inline-size: 0;
	}
	ul {
		margin: 0;
		padding: 0;
		list-style: none;
	}
	li {
		font-family: var(--font-mono);
		font-weight: var(--weight-medium);
	}
	.boundary:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		.boundary { border-color: ButtonBorder; }
		.boundary:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>

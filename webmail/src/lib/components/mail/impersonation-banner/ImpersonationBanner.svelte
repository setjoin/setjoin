<svelte:options runes={true} />

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		actionDisabled, bannerMode, exitRequest,
		type ExitRequest, type MailAccess, type MailActionKind,
	} from './policy';

	interface Action {
		id: string;
		kind: MailActionKind;
		label: string;
		disabled?: boolean;
		run: () => void;
	}

	interface Props {
		access: MailAccess;
		/** Existing, localized mailbox commands with their own permission checks. */
		actions?: readonly Action[];
		/** Verify the captured owner, reset the session or mailbox, then publish access. Reject on failure. */
		onExit: (request: ExitRequest) => void | Promise<void>;
	}

	let { access, actions = [], onExit }: Props = $props();
	const uid = $props.id();
	const words = $derived(copy[$locale]);
	const mode = $derived(bannerMode(access));
	const impersonating = $derived(mode === 'impersonation');
	const mailbox = $derived(access.mailbox?.trim());

	// Label, locale and same-owner object refreshes must not release a pending exit.
	const generation = $derived(access.generation);
	const mailboxId = $derived(access.mailboxId);
	const request = $derived(exitRequest(mode, generation, mailboxId));
	let pending = $state.raw<ExitRequest | null>(null);
	let failed = $state.raw<ExitRequest | null>(null);
	const exiting = $derived(request !== null && pending === request);

	function blocked(action: Action) {
		return exiting || actionDisabled(access, action.kind, action.disabled);
	}

	async function exit(source: ExitRequest) {
		if (source !== request || exiting) return;
		failed = null;
		pending = source;
		try {
			// Only a host change can retire the warning and lift restrictions.
			await onExit({ ...source });
		} catch {
			if (pending === source) {
				pending = null;
				if (source === request) failed = source;
			}
		}
	}
</script>

{#each request ? [request] : [] as source (source)}
	<section class="banner" class:impersonating lang={$locale} aria-labelledby="{uid}-mode">
		<div class="summary" role={impersonating ? 'alert' : 'status'} aria-atomic="true">
			<Icon name={impersonating ? 'ShieldAlert' : 'Users'} size={18} strokeWidth={1.75} aria-hidden="true" />
			<div>
				<div class="identity">
					<strong id="{uid}-mode">{impersonating ? words.impersonation : words.delegation}</strong>
					{#if impersonating && access.delegated}
						<span>{words.delegation}</span>
					{/if}
					<span id="{uid}-mailbox">
						{#if mailbox}
							{words.mailbox} <bdi>{mailbox}</bdi>
						{:else}
							{words.unknownMailbox}
						{/if}
					</span>
				</div>
				{#if impersonating}
					<p id="{uid}-restrictions">{words.restrictions}</p>
				{/if}
			</div>
		</div>

		<div class="controls">
			{#each actions as action (action.id)}
				<Button variant="secondary" disabled={blocked(action)}
					aria-describedby={impersonating && action.kind !== 'standard' ? uid + '-restrictions' : undefined}
					onclick={() => {
						if (source === request && !blocked(action)) action.run();
					}}>
					{action.label}
				</Button>
			{/each}
			<Button variant="primary" disabled={exiting} aria-busy={exiting}
				aria-describedby="{uid}-mailbox" onclick={() => void exit(source)}>
				<Icon name={impersonating ? 'LogOut' : 'ArrowLeft'} size={16} strokeWidth={1.75} aria-hidden="true" />
				{exiting ? words.exiting : impersonating ? words.signOut : words.returnToMailbox}
			</Button>
		</div>

		{#if failed === source}
			<p class="error" role="alert">{words.failed}</p>
		{/if}
	</section>
{/each}

<style>
	.banner,
	.summary,
	.identity,
	.controls {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		min-width: 0;
	}

	.banner {
		background: var(--info-bg);
		color: var(--text-primary);
		border-block-end: 1px solid var(--info-fg);
		padding: var(--space-2) var(--space-3);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.impersonating {
		background: var(--warning-bg);
		border-color: var(--warning-fg);
	}

	.summary {
		flex: 1 1 38ch;
		flex-wrap: nowrap;
		align-items: flex-start;
	}

	.summary > :global(svg) {
		flex: none;
		color: var(--info-fg);
	}

	.impersonating .summary > :global(svg) {
		color: var(--warning-fg);
	}

	.identity {
		gap: var(--space-1) var(--space-3);
	}

	bdi {
		font-weight: var(--weight-semibold);
	}

	p {
		margin: 0;
	}

	.controls :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	.error {
		flex-basis: 100%;
		font-weight: var(--weight-semibold);
	}

	@media (pointer: coarse), (width <= 767px) {
		.controls :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.banner {
			border: 1px solid ButtonBorder;
		}
	}
</style>

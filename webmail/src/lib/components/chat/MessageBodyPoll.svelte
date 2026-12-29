<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';

	const pendingPolls = new SvelteSet<string>();
</script>

<script lang="ts">
	// MessageBodyPoll — the `poll` msg_type genre (A3 QoL Task 9's seam, Task
	// 15's render), split out of MessageRow.svelte (whole-pipeline review
	// arch #9). The poll's anchor message IS the poll (posted through
	// chat_message_send) — its authorId is the creator, so `isMine` already
	// tells us if the viewer created it; no createdBy field exists on
	// chat_poll_results to duplicate that check.
	import { get } from 'svelte/store';
	import { authGeneration } from '$lib/stores/auth';
	import { chatStore, chatErrorMessage } from '$lib/chat/store.svelte';
	import type { StoreMessage } from '$lib/chat/store.svelte';
	import * as chatApi from '$lib/chat/api';
	import type { RosterMember } from '$lib/chat/api';
	import { showToast } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	let {
		message,
		roster = [],
		isMine,
		canModerate
	}: {
		message: StoreMessage;
		/** A3 QoL Task 15 — poll voter-name resolution only. */
		roster?: RosterMember[];
		isMine: boolean;
		canModerate: boolean;
	} = $props();

	const pollId = $derived.by(() => {
		const id = (message.payload as { pollId?: unknown } | null | undefined)?.pollId;
		return typeof id === 'number' && Number.isSafeInteger(id) && id > 0 ? id : null;
	});
	const pollResults = $derived.by(() => {
		if (pollId == null) return undefined;
		const result = chatStore.pollResultsByPollId[pollId];
		if (result?.pollId !== pollId || typeof result.closed !== 'boolean' || typeof result.multi !== 'boolean' ||
			!Array.isArray(result.options) || !result.options.length) return undefined;
		const seen = new SvelteSet<number>();
		for (const opt of result.options) {
			if (!opt || !Number.isSafeInteger(opt.optionId) || opt.optionId < 1 || seen.has(opt.optionId) ||
				!Array.isArray(opt.voters)) return undefined;
			seen.add(opt.optionId);
		}
		return result;
	});
	let canClosePoll = $derived(isMine || canModerate);
	const groupId = $props.id();
	const inputs = $state<Record<number, HTMLInputElement | null>>({});
	const pollKey = $derived(`${$authGeneration}:${pollId}`);
	const pending = $derived(pendingPolls.has(pollKey));

	$effect(() => {
		const pid = pollId;
		if (pid == null || chatStore.pollResultsByPollId[pid]) return;
		void chatStore.loadPollResults(pid);
	});

	function voterName(userId: number): string {
		return roster.find((m) => m.userId === userId)?.displayName ?? String(userId);
	}
	function pollPct(count: number): number {
		if (!pollResults) return 0;
		const total = pollResults.options.reduce((sum, o) => sum + o.count, 0);
		return total > 0 ? Math.round((count / total) * 100) : 0;
	}
	function vote(optionId: number): void {
		// Native change already toggled the input and may have cleared a sibling radio.
		for (const opt of pollResults?.options ?? []) {
			const input = inputs[opt.optionId];
			if (input) input.checked = opt.voters.includes(chatStore.selfUserId ?? -1);
		}
		void updatePoll({ optionId });
	}
	async function updatePoll(choice: { optionId: number } | null): Promise<void> {
		const pid = pollId;
		if (pid == null || !pollResults || pollResults.closed || pending || (choice === null && !canClosePoll)) return;
		const generation = $authGeneration;
		const key = pollKey;
		pendingPolls.add(key);
		try {
			if (choice === null) await chatApi.closePoll(pid);
			else await chatApi.votePoll(pid, choice.optionId);
			if (generation === get(authGeneration)) await chatStore.loadPollResults(pid);
		} catch (err) {
			if (generation === get(authGeneration)) showToast(chatErrorMessage(err), { variant: 'danger' });
		} finally {
			pendingPolls.delete(key);
		}
	}
</script>

<!-- A3 QoL Task 9/15: pollId is stamped into the SAME transaction as the
     send, so a poll message is never observed with a null payload —
     `pollResults` is undefined only until the $effect above's initial
     fetch resolves. -->
<fieldset class="mrow__poll" role={pollResults?.multi ? undefined : 'radiogroup'}>
	<legend class="mrow__poll-question">{pollResults?.question ?? message.body}</legend>
	{#if pollResults}
		{#each pollResults.options as opt (opt.optionId)}
			<label class="mrow__poll-option" class:mrow__poll-option--mine={opt.voters.includes(chatStore.selfUserId ?? -1)}>
				<input
					bind:this={inputs[opt.optionId]}
					type={pollResults.multi ? 'checkbox' : 'radio'}
					name={`poll-${groupId}`}
					aria-label={opt.label}
					checked={opt.voters.includes(chatStore.selfUserId ?? -1)}
					disabled={pollResults.closed || pending}
					onchange={() => vote(opt.optionId)}
				/>
				<span class="mrow__poll-label">{opt.label}</span>
				<span class="mrow__poll-bar"><span class="mrow__poll-bar-fill" style={`width:${pollPct(opt.count)}%`}></span></span>
				<span class="mrow__poll-count">{opt.count === 1 ? t('chat.poll.voteCountOne') : t('chat.poll.voteCount', { n: String(opt.count) })}</span>
				<!-- fixed row footprint (plan): always rendered (never conditional
				     on voters.length) and clipped to one line via CSS, so a
				     growing/shrinking voter list never changes row height. -->
				<span class="mrow__poll-voters">{opt.voters.map(voterName).join(', ')}</span>
			</label>
		{/each}
		{#if pollResults.closed}
			<p class="mrow__poll-final">{t('chat.poll.finalResults')}</p>
		{:else if canClosePoll}
			<button type="button" class="mrow__btn" disabled={pending} onclick={() => updatePoll(null)}>{t('chat.poll.close')}</button>
		{/if}
	{/if}
</fieldset>

<style>
	.mrow__poll {
		flex-basis: 100%;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		margin: 0;
		padding: var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	.mrow__poll-question {
		padding: 0;
		font-weight: 600;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.mrow__poll-option {
		display: grid;
		grid-template-columns: auto 1fr auto;
		align-items: center;
		gap: var(--space-2);
		min-height: 32px;
		padding: 2px 0;
	}
	.mrow__poll-option--mine .mrow__poll-label {
		font-weight: 600;
	}
	.mrow__poll-label {
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.mrow__poll-bar {
		grid-column: 2;
		display: block;
		height: 6px;
		background: var(--surface-sunken);
		border-radius: var(--radius-full);
		overflow: hidden;
	}
	.mrow__poll-bar-fill {
		display: block;
		height: 100%;
		background: var(--accent);
	}
	.mrow__poll-count {
		font-size: var(--text-2xs);
		color: var(--text-caption);
		white-space: nowrap;
	}
	.mrow__poll-voters {
		grid-column: 2 / span 2;
		/* Fixed row footprint (plan): a single clipped line so a growing/
		   shrinking voter list never changes this option's height. */
		max-height: 1.2em;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}
	.mrow__poll-final {
		margin: 0;
		font-size: var(--text-2xs);
		color: var(--text-caption);
		font-style: italic;
	}
	.mrow__btn {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		min-height: 44px;
		justify-content: center;
		border: 1px solid var(--border-default);
		background: transparent;
		border-radius: var(--radius-sm);
		color: var(--text-secondary);
		cursor: pointer;
		font-size: var(--text-xs);
		padding: 0 var(--space-2);
	}
	.mrow__btn:hover {
		background: var(--surface-hover);
	}
</style>

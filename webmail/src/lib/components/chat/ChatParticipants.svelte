<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Button, Input } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { DirectoryAccessError, searchParticipants, validateParticipants, type Participant } from '$lib/chat/participants';

	let { self, accountId, known, existing, disabled, current, onReview, onExpired }: {
		self: number;
		accountId: string | null;
		known: Participant[];
		existing: number[];
		disabled: boolean;
		current: () => boolean;
		onReview: (people: Participant[]) => void;
		onExpired?: () => void;
	} = $props();

	// ChatApp owns the login, mailbox and roster lifetime. This picker is mounted
	// for just one local intent. A refused submit leaves that intent editable.
	let query = $state('');
	let manual = $state('');
	let matches = $state<Participant[]>([]);
	let selected = $state<Participant[]>([]);
	let phase = $state<'idle' | 'searching' | 'loaded' | 'failed'>('idle');
	let controller: AbortController | null = null;

	const candidates = $derived(known.filter((p) => p.id !== self && !existing.includes(p.id)));
	const choices = $derived([...matches, ...candidates.filter((p) => !matches.some((m) => m.id === p.id))]);
	const manualCheck = $derived(manual.trim() ? validateParticipants(manual, choices, existing, self) : null);
	const manualError = $derived.by(() => {
		if (!manualCheck) return '';
		if (manualCheck.ok) return manualCheck.people.some((p) => isSelected(p.id)) ? t('chat.people.duplicate') : '';
		if (manualCheck.reason === 'invalid') return t('chat.people.invalid');
		if (manualCheck.reason === 'duplicate') return t('chat.people.duplicate');
		return t('chat.people.unknown');
	});
	const canSubmit = $derived(!disabled && phase !== 'searching' && selected.length > 0 && manualCheck === null);

	function isSelected(id: number) {
		return selected.some((person) => person.id === id);
	}

	function resetSearch() {
		controller?.abort();
		controller = null;
		phase = 'idle';
		matches = [];
	}
	onDestroy(resetSearch);

	async function search() {
		const text = query.trim();
		if (!accountId || !text || disabled || phase === 'searching' || !current()) return;
		resetSearch();
		const lookup = new AbortController();
		controller = lookup;
		const live = () => controller === lookup && current();
		phase = 'searching';
		try {
			const found = await searchParticipants(accountId, text, self, lookup.signal, live);
			if (!live()) return;
			matches = found;
			phase = 'loaded';
		} catch (error) {
			if (!live()) return;
			if (error instanceof DirectoryAccessError) {
				selected = [];
				manual = '';
				if (error.status === 401) onExpired?.();
			}
			phase = 'failed';
		} finally {
			if (controller === lookup) controller = null;
		}
	}

	function add(person: Participant) {
		if (disabled || !current() || person.id === self || existing.includes(person.id) || isSelected(person.id)) return;
		selected = [...selected, person];
	}
	function addManual() {
		if (disabled || !manualCheck?.ok || manualError || !current()) return;
		selected = [...selected, ...manualCheck.people];
		manual = '';
	}
	function submit() {
		if (canSubmit && current()) onReview(selected);
	}
	function label(person: Participant) {
		return [person.name, person.email].filter(Boolean).join(' · ');
	}
</script>

{#snippet personText(person: Participant)}
	<span class="identity">
		<span>{person.name}</span>
		{#if person.email}<span class="muted">{person.email}</span>{/if}
	</span>
{/snippet}

{#snippet options(people: Participant[])}
	<ul>
		{#each people.filter((p) => !isSelected(p.id)) as person (person.id)}
			<li>
				{#if existing.includes(person.id)}
					{@render personText(person)}
					<span class="muted">{t('chat.people.already')}</span>
				{:else}
					<Button variant="secondary" {disabled} aria-label={t('chat.people.add', { person: label(person) })}
						onclick={() => add(person)}>
						{@render personText(person)}
					</Button>
				{/if}
			</li>
		{/each}
	</ul>
{/snippet}

<div class="picker">
	{#if existing.length}
		<p class="muted">{t('chat.thread.addPeopleHint')}</p>
		<ul aria-label={t('chat.people.already')}>
			{#each known as person (person.id)}
				<li>{@render personText(person)}</li>
			{/each}
		</ul>
	{/if}
	{#if accountId}
		<form onsubmit={(event) => { event.preventDefault(); void search(); }}>
			<Input type="search" label={t('chat.people.find')} bind:value={query} oninput={resetSearch} {disabled} />
			<Button type="submit" variant="secondary" disabled={disabled || !query.trim() || phase === 'searching'}>
				{t('chat.people.search')}
			</Button>
		</form>
		{#if phase === 'failed'}
			<p role="alert">{t('chat.people.failed')}</p>
		{:else if phase === 'searching'}
			<p role="status">{t('common.loading')}</p>
		{:else if phase === 'loaded'}
			{#if matches.length}
				{@render options(matches)}
			{:else}
				<p role="status">{t('chat.people.empty')}</p>
			{/if}
		{/if}
	{:else}
		<p class="muted">{candidates.length ? t('chat.people.unavailable') : t('chat.people.none')}</p>
	{/if}

	{#if candidates.length && phase === 'idle'}
		<h3>{t('chat.people.roster')}</h3>
		{@render options(candidates)}
	{/if}

	{#if choices.length || manual}
		<div class="manual">
			<Input label={t('chat.dm.userIds')} hint={t('chat.dm.userIdsHint')} bind:value={manual} {disabled} />
			<Button variant="secondary" disabled={disabled || !manualCheck || !!manualError} onclick={addManual}>
				{t('chat.people.apply')}
			</Button>
		</div>
		{#if manualError}
			<p role="alert">{manualError}</p>
		{:else if manualCheck}
			<p role="status">{t('chat.people.pending')}</p>
		{/if}
	{/if}

	{#if selected.length}
		<h3>{t('chat.people.selected')}</h3>
		<ul>
			{#each selected as person (person.id)}
				<li>
					{@render personText(person)}
					<Button variant="ghost" {disabled} aria-label={t('chat.people.remove', { person: label(person) })}
						onclick={() => (selected = selected.filter((p) => p.id !== person.id))}>
						{t('common.remove')}
					</Button>
				</li>
			{/each}
		</ul>
	{/if}
	<Button disabled={!canSubmit} onclick={submit}>
		{existing.length ? t('chat.thread.addPeopleSubmit') : t('chat.dm.submit')}
	</Button>
</div>

<style>
	.picker, .identity, ul {
		display: flex;
		flex-direction: column;
		min-width: 0;
		gap: var(--space-2);
		overflow-wrap: anywhere;
		font-size: var(--text-sm);
	}
	.identity { align-items: flex-start; gap: var(--space-0-5); }
	.muted { color: var(--text-caption); font-weight: var(--weight-regular); }
	[role='alert'] { color: var(--danger-fg); }
	h3, p, ul { margin: 0; }
	h3 { font-size: var(--text-sm); color: var(--text-primary); }
	ul { list-style: none; padding: 0; }
	li, form, .manual {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	form { align-items: flex-end; }
	.picker :global(.sj-field) { min-width: 0; flex: 1 1 55%; }
	.picker :global(.sj-btn) { height: auto; min-height: var(--control-height); white-space: normal; overflow-wrap: anywhere; }
	li :global(.sj-btn--secondary) { padding-block: var(--space-2); width: 100%; justify-content: flex-start; text-align: start; }

	@media (max-width: 767px), (pointer: coarse) {
		.picker :global(.sj-btn), .picker :global(.sj-input) { min-height: var(--touch-target-min); }
	}
</style>

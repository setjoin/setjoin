<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Button, Checkbox, Dialog, Select } from '$lib/components/ui';
	import {
		decideSharedPageCopy, previewSharedPageCopy,
		type SharedPageCopyInput, type SharedPageCopyState
	} from '$lib/notes/sharedPageCopy';

	type Target = NonNullable<SharedPageCopyInput['target']>;
	type Destination = Omit<Target, 'sectionId' | 'members'> & {
		title: string;
		sections: readonly { id: string; title: string }[];
		members: readonly (Target['members'][number] & { displayName?: string | null })[];
	};
	type Preview = Extract<SharedPageCopyState, { kind: 'preview' }>;
	type Page = Extract<SharedPageCopyState, { kind: 'copied' }>['page'];
	type Props = Pick<SharedPageCopyInput, 'syntheticPreview' | 'newPageId' | 'source' | 'selectedIds'> & {
		destinations: readonly Destination[];
		onCopy: (page: Page, expected: Pick<Preview, 'sourcePageId' | 'sourceRevision' | 'aclVersion'>) => void | Promise<void>;
		onCancel: () => void;
	};

	let { syntheticPreview, newPageId, source, selectedIds, destinations, onCopy, onCancel }: Props = $props();
	let notebookId = $state('');
	let sectionId = $state('');
	let approved = $state.raw<Preview>();
	let pending = $state(false);
	let submitted = $state(false);
	let failed = $state(false);
	const locked = $derived(pending || submitted);
	function uniqueChoices<T>(rows: readonly T[], idOf: (row: T) => string) {
		const seen = new SvelteSet<string>();
		const duplicates = new SvelteSet<string>();
		for (const row of rows) {
			const id = idOf(row);
			if (seen.has(id)) duplicates.add(id);
			seen.add(id);
		}
		return rows.filter(row => !duplicates.has(idOf(row)));
	}

	const books = $derived(uniqueChoices(destinations, item => item.notebookId).filter(book => book.isShared));
	const book = $derived(books.find(item => item.notebookId === notebookId));
	const sections = $derived(uniqueChoices(book?.sections ?? [], item => item.id));
	const section = $derived(sections.find(item => item.id === sectionId));

	function request(): SharedPageCopyInput {
		return {
			syntheticPreview, newPageId, source, selectedIds, includeMailRefs: false,
			target: book && section ? { ...book, sectionId: section.id } : null,
			// The full list shown below is the audience, with no per-reader exclusions.
			audienceIds: book?.members.map(person => person.userId) ?? null
		};
	}

	const review = $derived(previewSharedPageCopy(request()));
	const confirmed = $derived(review.kind === 'preview' && !!approved);
	const problems = {
		off: 'Copying to shared notebooks is unavailable.',
		'source-unavailable': 'You no longer have access to this note.',
		'invalid-target': 'Choose an editable shared section for the new page.',
		'invalid-audience': 'The member list is incomplete. Refresh the notebook before copying.',
		'invalid-selection': 'Select note text to copy. Mail and attachments cannot be copied.',
		'stale-preview': 'The preview changed. Review the page and confirm again.'
	};

	const copyKey = $derived(review.kind === 'preview' ? JSON.stringify([
		newPageId, notebookId, sectionId, review.sourcePageId, review.sourceRevision, review.aclVersion, review.body
	]) : null);
	const approvalKey = $derived(review.kind === 'preview' ? JSON.stringify([
		newPageId, notebookId, sectionId, review, selectedIds, book?.title, section?.title,
		book?.members.map(person => [person.userId, person.displayName, person.role])
	]) : null);
	let prevKey: string | null = null;
	let prevCopyKey: string | null = null;
	let generation = 0;
	$effect.pre(() => {
		if (prevKey !== approvalKey) {
			prevKey = approvalKey;
			approved = undefined;
		}
		if (prevCopyKey === copyKey) return;
		prevCopyKey = copyKey;
		generation += 1;
		pending = false;
		submitted = false;
		failed = false;
	});
	onDestroy(() => { generation += 1; });

	async function copy() {
		if (locked || !approved || !confirmed || prevKey !== approvalKey) return;
		const result = decideSharedPageCopy(approved, { kind: 'confirm', current: request() });
		if (result.kind !== 'copied') {
			approved = undefined;
			return;
		}
		const { sourcePageId, sourceRevision, aclVersion } = approved;
		const attempt = generation;
		pending = true;
		failed = false;
		try {
			await onCopy(result.page, { sourcePageId, sourceRevision, aclVersion });
			if (attempt === generation) submitted = true;
		} catch {
			if (attempt === generation) failed = true;
		} finally {
			if (attempt === generation) pending = false;
		}
	}
</script>

<Dialog open title="Copy to shared notebook" onClose={pending ? undefined : onCancel}>
	{#snippet children()}
		<div class="copy" aria-busy={pending}>
			{#if review.kind === 'blocked' && (review.reason === 'off' || review.reason === 'source-unavailable')}
				<p role="alert">{problems[review.reason]}</p>
			{:else}
				<p>The original note stays private. Changes to either page won’t sync to the other.</p>
				<p class="notice"><strong>Linked mail references will be removed.</strong>
					Mail content and attachments stay out of the copy.</p>
				<Select label="Shared notebook" bind:value={notebookId} disabled={locked || !books.length}
					options={[{ value: '', label: 'Choose a notebook' },
						...books.map(item => ({ value: item.notebookId, label: item.title }))]}
					onchange={() => { sectionId = ''; }}/>
				<Select label="Section" bind:value={sectionId} disabled={locked || !book?.canEdit || !sections.length}
					options={[{ value: '', label: 'Choose a section' },
						...sections.map(item => ({ value: item.id, label: item.title }))]}/>
				{#if !books.length && destinations.some(item => item.isShared)}
					<p role="alert">All shared notebook IDs are duplicated. Refresh the notebook list before copying.</p>
				{:else if !books.length}
					<p>No shared notebooks are available.</p>
				{:else if book && !book.canEdit}
					<p role="alert">This notebook is read-only. Choose another notebook.</p>
				{:else if book && !book.sections.length}
					<p role="alert">This notebook has no sections.</p>
				{:else if book && !sections.length}
					<p role="alert">All section IDs are duplicated. Refresh the notebook before copying.</p>
				{:else if review.kind === 'blocked' && sectionId}
					<p role="alert">{problems[review.reason]}</p>
				{:else if review.kind === 'preview' && book && section}
					<div class="preview">
						<strong>Page preview · Revision {review.sourceRevision}</strong>
						<p dir="auto">{review.body}</p>
					</div>
					<div>
						<strong>Everyone who can read this page</strong>
						<ul>
							{#each book.members as person (person.userId)}
								<li>{person.displayName || person.userId} · {person.role}</li>
							{/each}
						</ul>
					</div>
					<Checkbox label={`Share this text with everyone in ${book.title} under ${section.title}`}
						checked={confirmed} disabled={locked}
						onchange={event => { approved = event.currentTarget.checked && review.kind === 'preview' ? review : undefined; }}/>
					{#if failed}<p role="alert">Couldn’t copy the page. Try again.</p>{/if}
				{/if}
			{/if}
		</div>
		<p role="status" aria-live="polite">
			{#if pending}Copying page…{:else if submitted}Copy submitted.{:else if confirmed}Ready to copy.{/if}
		</p>
	{/snippet}
	{#snippet footer()}
		<Button variant="secondary" disabled={pending} onclick={onCancel}>{submitted ? 'Done' : 'Cancel'}</Button>
		<Button disabled={locked || !confirmed} onclick={() => void copy()}>Copy page</Button>
	{/snippet}
</Dialog>

<style>
	.copy { display: grid; gap: var(--space-3); grid-template-columns: minmax(0, 1fr); }
	p, ul { margin: 0; }
	ul { padding-inline-start: var(--space-4); }
	strong, .preview { color: var(--text-primary); }
	.notice, .preview {
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.notice { background: var(--warning-bg); }
	.preview p { margin-block-start: var(--space-2); white-space: pre-wrap; }
	[role="alert"] { color: var(--danger-fg); }
	[role="status"]:not(:empty) { margin-block-start: var(--space-2); }

	@media (forced-colors: active) {
		.notice, .preview { border-color: ButtonBorder; }
	}
</style>

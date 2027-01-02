<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Card, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		validateBinding, validateProjectKnowledge,
		type CompanyTx, type PageBinding, type ProjectKnowledge
	} from './projectKnowledge';

	let { enabled = false, tx = null, snapshot = null, onBind }: {
		enabled?: boolean;
		tx?: CompanyTx | null;
		snapshot?: ProjectKnowledge | null;
		/** Synchronous preview notification only. */
		onBind?: (binding: PageBinding) => void;
	} = $props();

	const ui = $derived({
		text: copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' })
	});
	const text = $derived(ui.text);

	// Each validated projection belongs to one identity, company, capability and snapshot.
	// Locale changes leave that projection intact.
	const source = $derived(enabled === true ? validateProjectKnowledge(tx, snapshot) : null);
	const initial = $derived({
		source,
		view: source,
		milestoneId: '',
		pageId: '',
		linked: false
	});
	let draft = $state.raw<typeof initial>();
	// Ignore stale drafts immediately, even before the pre-effect releases them.
	const preview = $derived(draft && draft.source === source ? draft : initial);
	$effect.pre(() => {
		if (draft && draft.source !== source) draft = undefined;
	});
	const view = $derived(preview.view);
	const unbound = $derived(view?.milestones.flatMap(row =>
		row.kind === 'milestone' && row.page === null ? [{ value: row.id, label: row.title }] : []
	) ?? []);
	const binding = $derived(validateBinding(view, preview.milestoneId, preview.pageId));
	const showControls = $derived(unbound.length > 0 && !!view?.choices.length);
	let panel = $state<HTMLElement>();
	// Return focus before a permission change or the last link removes the controls.
	$effect.pre(() => {
		if (!showControls && panel?.contains(document.activeElement)) panel.focus();
	});

	const status = $derived.by(() => {
		if (!view) return text.unavailable;
		if (!view.milestones.length) return text.empty;
		if (preview.linked) return text.linked;
		if (binding) return text.ready;
		if (view.milestones.some(row => row.kind === 'unavailable' || (row.page && 'kind' in row.page))) {
			return text.restricted;
		}
		if (!unbound.length) return text.complete;
		if (tx?.canBind !== true) return text.readOnly;
		return view.choices.length ? text.hint : text.noChoices;
	});

	function chooseMilestone(milestoneId: string) {
		draft = { ...preview, milestoneId, linked: false };
	}

	function choosePage(pageId: string) {
		draft = { ...preview, pageId, linked: false };
	}

	function linkPage() {
		const link = binding;
		if (!view || !link) return;
		const page = view.choices.find(choice => choice.id === link.pageId);
		if (!page) return;
		const milestones = view.milestones.map(row =>
			row.kind === 'milestone' && row.id === link.milestoneId ? { ...row, page } : row
		);
		draft = { ...initial, view: { ...view, milestones }, linked: true };
		onBind?.(link);
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title} tabindex="-1" bind:this={panel}>
		<Card title={text.title}>
			{#snippet actions()}<Badge variant="info" label={text.preview} />{/snippet}
			<div class="content">
				{#if view}
					<h3><bdi>{view.title}</bdi></h3>
					{#if view.milestones.length}
						<ul aria-label={view.title}>
							{#each view.milestones as row, i (row.kind === 'milestone' ? row.id : i)}
								<li>
									{#if row.kind === 'unavailable'}
										<span>{text.unavailable}</span>
									{:else}
										<div>
											<strong><bdi>{row.title}</bdi></strong>
											<span>{text.due} <time datetime={row.dueDate}>{ui.date.format(Date.parse(row.dueDate))}</time></span>
										</div>
										{#if row.page === null}
											<span>{text.unlinked}</span>
										{:else if 'kind' in row.page}
											<span>{text.unavailable}</span>
										{:else}
											<div>
												<span>{text.page}</span>
												<bdi>{row.page.title}</bdi>
											</div>
										{/if}
									{/if}
								</li>
							{/each}
						</ul>
					{/if}
					{#if showControls}
						<div class="controls">
							<div>
								<Select label={text.milestone}
									options={[{ value: '', label: text.selectMilestone }, ...unbound]}
									bind:value={() => preview.milestoneId, chooseMilestone} />
							</div>
							<div>
								<Select label={text.page}
									options={[{ value: '', label: text.selectPage },
										...view.choices.map(page => ({ value: page.id, label: page.title }))]}
									bind:value={() => preview.pageId, choosePage} />
							</div>
							<Button disabled={!binding} onclick={linkPage}>{text.link}</Button>
						</div>
					{/if}
				{/if}
				<p role="status" aria-live="polite" aria-atomic="true">{status}</p>
			</div>
		</Card>
	</section>
{/if}

<style>
	.content {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	h3, ul, p {
		margin: 0;
	}

	h3 {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	ul {
		list-style: none;
		padding: 0;
	}

	li, .controls {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}

	li {
		padding-block: var(--space-3);
		border-block-end: thin solid var(--border-subtle);
	}

	li > *, .controls > div {
		flex: 1 1 18ch;
		min-width: 0;
	}

	li > div {
		display: grid;
		gap: var(--space-1);
	}

	span, p {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.controls {
		align-items: end;
	}
</style>

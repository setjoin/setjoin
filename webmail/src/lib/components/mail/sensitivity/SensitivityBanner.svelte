<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button, Select } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import type { TemplateSource } from '$lib/mail/organizationTemplates';
	import { copy, fontNames } from './copy';
	import { actions, safeFonts, sensitivityMatrix, templateOptions, type MailAction } from './policy';

	interface Props {
		label: unknown;
		blocked?: readonly MailAction[];
		onAction?: (action: MailAction) => void;
		/** Only pass the gated organization catalog in an editable composer. */
		templates?: readonly TemplateSource[];
		onApplyTemplate?: (template: TemplateSource) => void;
	}

	let { label, blocked, onAction, templates = [], onApplyTemplate }: Props = $props();
	const uid = $props.id();
	const words = $derived(copy[$locale]);
	const matrix = $derived(sensitivityMatrix(label, blocked));
	const unknown = $derived(matrix.label === 'unknown');
	const restricted = $derived(matrix.label === 'restricted');

	let templateId = $state('');
	let fontOverride = $state<string>();
	const options = $derived(templateOptions(templates));
	const selected = $derived(options.find((item) => item.source.id === templateId));
	const font = $derived(safeFonts.find((item) => item === (fontOverride ?? selected?.source.fontFamily)));

	function applyTemplate() {
		if (selected && font) onApplyTemplate?.({ ...selected.source, fontFamily: font });
	}
</script>

<section class="banner" aria-label={words.sensitivity}>
	<div class="summary" role="status" aria-atomic="true">
		<strong>{words.sensitivity}</strong>
		<Badge dot variant={unknown ? 'danger' : restricted ? 'warning' : 'info'}
			label={words.labels[matrix.label]} />
		<span>{unknown ? words.unknown : restricted ? words.restricted : words.advisory}</span>
	</div>
	<ul aria-label={words.permissions}>
		{#each actions as action (action)}
			{@const allowed = matrix.allowed[action]}
			{@const statusId = uid + '-' + action}
			<li>
				{#if onAction}
					<Button variant="secondary" disabled={!allowed} aria-describedby={statusId}
						onclick={() => {
							if (matrix.allowed[action]) onAction?.(action);
						}}>
						{words.actions[action]}
					</Button>
				{:else}
					<span>{words.actions[action]}</span>
				{/if}
				<span id={statusId} class:blocked={!allowed}>{allowed ? words.allowed : words.blocked}</span>
			</li>
		{/each}
	</ul>

	{#if onApplyTemplate && templates.length}
		<div class="templates">
			{#if options.length !== templates.length}
				<p role="status">{words.rejected}</p>
			{/if}
			{#if options.length}
				<Select label={words.template}
					options={[{ value: '', label: words.choose },
						...options.map(({ source }) => ({ value: source.id, label: source.name }))]}
					value={selected?.source.id ?? ''}
					onchange={(event) => {
						templateId = event.currentTarget.value;
						fontOverride = undefined;
					}} />
				{#if selected}
					<Select label={words.font} value={font ?? ''}
						options={safeFonts.map((value) => ({ value, label: fontNames[value] }))}
						onchange={(event) => (fontOverride = event.currentTarget.value)} />
					<section aria-label={words.preview} aria-live="polite" aria-atomic="true">
						<strong>{words.preview}</strong>
						<p class="preview">{selected.preview}</p>
					</section>
					<Button variant="secondary" disabled={!font} onclick={applyTemplate}>{words.apply}</Button>
				{/if}
			{/if}
		</div>
	{/if}
</section>

<style>
	.banner,
	.templates {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}

	.banner {
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.summary,
	ul,
	li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-2);
	}

	ul,
	p {
		margin: 0;
	}

	ul {
		list-style: none;
		padding: 0;
		gap: var(--space-2) var(--space-4);
	}

	.summary span,
	li span:last-child {
		color: var(--text-secondary);
	}

	li span.blocked {
		color: var(--danger-fg);
		font-weight: var(--weight-medium);
	}

	.templates {
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-2);
	}

	.preview {
		margin-top: var(--space-1);
		white-space: pre-wrap;
	}

	@media (forced-colors: active) {
		.banner,
		.templates {
			border-color: currentcolor;
		}
	}
</style>

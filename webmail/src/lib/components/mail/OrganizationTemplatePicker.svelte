<svelte:options runes={true} />

<script lang="ts">
	import { DOMSerializer, type Schema } from '@tiptap/pm/model';
	import { Button, Dialog, Select, Switch } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import {
		prepareOrganizationTemplate,
		type OrganizationTemplate,
		type TemplateSource,
	} from '$lib/mail/organizationTemplates';

	let { templates, schema, plainTextOnly, onInsert, onClose }: {
		templates: readonly TemplateSource[];
		schema: Schema;
		plainTextOnly: boolean;
		onInsert: (template: OrganizationTemplate) => void;
		onClose: () => void;
	} = $props();

	const uid = $props.id();
	let selection = $state('');
	let plain = $state<boolean | undefined>();
	const selected = $derived(templates.find((item) => item.id === selection) ?? templates[0]);
	const template = $derived(prepareOrganizationTemplate(selected, schema));
	const showPlain = $derived(plain ?? plainTextOnly);

	function renderPreview(node: HTMLElement) {
		node.replaceChildren(DOMSerializer.fromSchema(schema).serializeFragment(template.content));
	}
</script>

<Dialog open title={t('orgTemplates.title')} {onClose} focusableBody>
	<div class="picker">
		<Select label={t('orgTemplates.choose')}
			options={templates.map(({ id, name }) => ({ value: id, label: name }))}
			value={selected.id} aria-controls={uid}
			onchange={(event) => (selection = event.currentTarget.value)} />
		<Switch label={t('orgTemplates.showPlain')} checked={showPlain}
			onchange={(event) => (plain = event.currentTarget.checked)} />
		<section id={uid} aria-label={t('orgTemplates.preview')} aria-live="polite" aria-atomic="true">
			<div class="preview">
				{#if showPlain}
					<div class="plain">{template.plainText}</div>
				{:else}
					<div {@attach renderPreview}></div>
				{/if}
			</div>
			<p>{t('orgTemplates.font', { font: template.fontFamily })}</p>
			<p>{t('orgTemplates.signature', { signature: template.signature.replaceAll('\n', ' ') })}</p>
			<ul aria-label={t('orgTemplates.accessibility')}>
				<li>{template.accessibility.heading
					? t('orgTemplates.heading', { heading: template.accessibility.heading })
					: t('orgTemplates.noHeading')}</li>
				<li>{t('orgTemplates.alt')}</li>
				<li>{t('orgTemplates.contrast')}</li>
			</ul>
		</section>
	</div>
	{#snippet footer()}
		<Button variant="secondary" onclick={onClose}>{t('common.cancel')}</Button>
		<Button onclick={() => onInsert(template)}>{t('orgTemplates.insert')}</Button>
	{/snippet}
</Dialog>

<style>
	.picker {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.preview {
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-md);
	}

	.preview :global(h2) {
		font-size: var(--text-lg);
		margin: 0;
	}

	.plain {
		white-space: pre-wrap;
	}

	p, ul {
		margin: var(--space-2) 0 0;
	}

	ul {
		padding-inline-start: var(--space-4);
	}

	@media (forced-colors: active) {
		.preview {
			border-color: ButtonBorder;
		}
	}
</style>

<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Checkbox, Input, Select, Textarea } from '$lib/components/ui';
	import type { components } from '$lib/edge/client';
	import { locale, t } from '$lib/i18n';
	import { noteText, plainDocument } from '$lib/notes/types';

	interface Props {
		rawPayload: unknown;
		disabled: boolean;
		onCorrect: (record: components['schemas']['Notes.ImportRecord']) => void;
	}

	let { rawPayload, disabled, onCorrect }: Props = $props();

	function msg(en: string, zh: string, de: string) {
		return { en, zh, de }[$locale];
	}

	function object(value: unknown): value is Record<string, unknown> {
		return !!value && typeof value === 'object' && !Array.isArray(value);
	}

	// The parent keys the draft by batch, item and both revisions.
	const raw: Record<string, unknown> = untrack(() => object(rawPayload) ? rawPayload : {});
	function field(key: string) {
		const value = raw[key];
		return typeof value === 'string' ? value : '';
	}
	const doc = object(raw.content) && raw.content.type === 'doc' && Array.isArray(raw.content.content)
		? $state.snapshot(raw.content) : null;
	const original = typeof raw.content === 'string' ? raw.content : noteText(raw.content);
	const colors = ['yellow', 'green', 'blue', 'pink', 'purple', 'white'];
	let account = $state(field('sourceAccountKey'));
	let item = $state(field('sourceItemId'));
	let title = $state(field('title'));
	let text = $state(original);
	let plain = $state(false);
	let created = $state(field('sourceCreatedAt'));
	let modified = $state(field('sourceModifiedAt'));
	let categories = $state(Array.isArray(raw.categories)
		? raw.categories.filter(value => typeof value === 'string').join('\n') : '');
	let color = $state(colors.includes(field('color')) ? field('color') : '');
	const ready = $derived(!disabled && !!account.trim() && !!item.trim());

	function save() {
		if (!ready) return;
		// Rebuild only supported fields. Never spread quarantined metadata into a write.
		onCorrect({
			sourceAccountKey: account.trim(), sourceItemId: item.trim(), title,
			content: doc && !plain && text === original ? doc : plainDocument(text),
			...(created.trim() && { sourceCreatedAt: created.trim() }),
			...(modified.trim() && { sourceModifiedAt: modified.trim() }),
			...(categories && { categories: categories.split('\n').filter(line => line.trim()) }),
			...(color && { color })
		});
	}
</script>

<Input label={msg('Source account key', '来源账户标识', 'Quellkontoschlüssel')}
	bind:value={account} required {disabled} autocomplete="off" />
<Input label={msg('Source note ID', '来源便笺 ID', 'Quellnotiz-ID')}
	bind:value={item} required {disabled} autocomplete="off" />
<Input label={t('notes.title')} bind:value={title} {disabled} />
<Textarea label={t('notes.body')} bind:value={text} {disabled}
	hint={doc ? msg('Editing the text replaces formatting with plain text.', '编辑正文会将格式转换为纯文本。',
		'Beim Bearbeiten wird die Formatierung durch Klartext ersetzt.') : undefined} />
{#if doc && text === original}
	<Checkbox label={msg('Convert to plain text', '转换为纯文本', 'In Klartext umwandeln')} bind:checked={plain} {disabled} />
{/if}
<Input label={msg('Created (RFC 3339)', '创建时间 (RFC 3339)', 'Erstellt (RFC 3339)')} bind:value={created} {disabled} />
<Input label={msg('Modified (RFC 3339)', '修改时间 (RFC 3339)', 'Geändert (RFC 3339)')} bind:value={modified} {disabled} />
<Textarea label={t('notes.categories')} bind:value={categories} rows={2} {disabled} />
<Select label={t('notes.color')} bind:value={color} {disabled}
	options={[{ value: '', label: t('notes.noColor') },
		...colors.map(value => ({ value, label: t('notes.color.' + value) }))]} />
<Button variant="secondary" disabled={!ready} onclick={save}>
	{msg('Save correction', '保存更正', 'Korrektur speichern')}
</Button>

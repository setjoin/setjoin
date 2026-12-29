<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Checkbox, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import { actions, fieldTypes, triggers, validateSchema, type StudioField } from './schema';

	interface Props {
		enabled?: boolean;
		// The host changes these opaque values when the preview context changes.
		companyId?: string | null;
		identityKey?: string | null;
		capabilityKey?: string | null;
		scopeKey?: string | null;
	}

	let { enabled = false, companyId, identityKey, capabilityKey, scopeKey }: Props = $props();
	const uid = $props.id();
	const labels = $derived(copy[$locale]);

	type Change = { kind: 'added' | 'updated' | 'removed'; key: string; at: number };
	let fields = $state.raw<readonly StudioField[]>([]);
	let change = $state.raw<Change | null>(null);
	let attempted = $state(false);

	function blank() {
		return { label: '', key: '', type: 'text', required: false, trigger: 'none', action: 'notifyOwner' };
	}

	let creating = $state(blank());
	let editing = $state<{ key: string; draft: ReturnType<typeof blank> } | null>(null);
	const draft = $derived(editing?.draft ?? creating);
	let renderedDraft: ReturnType<typeof blank> | undefined;
	$effect(() => {
		renderedDraft = draft;
	});

	function updateDraft(patch: Partial<ReturnType<typeof blank>>) {
		if (enabled === true && draft === renderedDraft) Object.assign(draft, patch);
	}

	const result = $derived.by(() => {
		const { label, key, type, required, trigger, action } = draft;
		const field = { label, key, type, required, workflow: trigger === 'none' ? null : { trigger, action } };
		return validateSchema(editing === null
			? [...fields, field]
			: fields.map((row) => row.key === editing?.key ? field : row));
	});
	const error = $derived(attempted && !result.ok ? result.error : null);
	const status = $derived.by(() => {
		if (error) return labels[error];
		if (editing !== null) return labels.editing + ' · ' + editing.key;
		if (attempted) return labels.ready;
		if (!change) return labels.empty;
		const time = new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
		}).format(change.at);
		return [labels[change.kind], change.key, time + ' UTC'].join(' · ');
	});

	function finishEdit() {
		editing = null;
		attempted = false;
		focusLabel();
	}

	// Track only access and scope so locale changes and ordinary edits preserve the draft.
	let prevKey: readonly (boolean | string | null | undefined)[] | undefined;
	$effect.pre(() => {
		const key = [enabled, companyId, identityKey, capabilityKey, scopeKey];
		if (prevKey?.every((value, index) => value === key[index])) return;
		prevKey = key;
		fields = [];
		change = null;
		creating = blank();
		editing = null;
		attempted = false;
	});

	function focusLabel() {
		document.getElementById(uid + '-label')?.focus();
	}

	function canChange(field: StudioField) {
		return enabled === true && editing === null && fields.includes(field);
	}

	function edit(field: StudioField) {
		if (!canChange(field)) return;
		attempted = false;
		editing = {
			key: field.key,
			draft: {
				label: field.label, key: field.key, type: field.type, required: field.required,
				trigger: field.workflow?.trigger ?? 'none',
				action: field.workflow?.action ?? 'notifyOwner'
			}
		};
		focusLabel();
	}

	function submit(event: SubmitEvent) {
		event.preventDefault();
		if (enabled !== true || draft !== renderedDraft) return;
		const next = result;
		if (!next.ok) {
			attempted = true;
			if (next.error === 'invalidLabel') focusLabel();
			if (next.error === 'invalidKey' || next.error === 'duplicateKey') {
				document.getElementById(uid + '-key')?.focus();
			}
			return;
		}
		fields = next.fields;
		change = { kind: editing === null ? 'added' : 'updated', key: draft.key, at: Date.now() };
		if (!editing) creating = blank();
		finishEdit();
	}

	function remove(field: StudioField) {
		if (!canChange(field)) return;
		fields = fields.filter((row) => row !== field);
		change = { kind: 'removed', key: field.key, at: Date.now() };
		attempted = false;
		focusLabel();
	}
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={labels.title}>
		<Card title={labels.title}>
			<div class="studio">
				<p>{labels.notice}</p>
				<form onsubmit={submit} novalidate>
					<div class="controls">
						<Input
							id={uid + '-label'} label={labels.label}
							bind:value={() => draft.label, (label: string) => updateDraft({ label })}
							error={error === 'invalidLabel' ? labels[error] : undefined} required
						/>
						<Input
							id={uid + '-key'} label={labels.key} mono required spellcheck={false}
							bind:value={() => draft.key, (key: string) => updateDraft({ key })}
							hint={labels.keyHint}
							error={error === 'invalidKey' || error === 'duplicateKey' ? labels[error] : undefined}
						/>
						<Select
							label={labels.type} bind:value={() => draft.type, (type: string) => updateDraft({ type })}
							options={fieldTypes.map((value) => ({ value, label: labels[value] }))}
						/>
					</div>
					<Checkbox
						label={labels.required}
						bind:checked={() => draft.required, (required: boolean) => updateDraft({ required })}
					/>
					<div class="controls">
						<Select
							label={labels.trigger}
							bind:value={() => draft.trigger, (trigger: string) => updateDraft({ trigger })}
							options={[
								{ value: 'none', label: labels.none },
								...triggers.map((value) => ({ value, label: labels[value] }))
							]}
						/>
						{#if draft.trigger !== 'none'}
							<Select
								label={labels.action}
								bind:value={() => draft.action, (action: string) => updateDraft({ action })}
								options={actions.map((value) => ({ value, label: labels[value] }))}
							/>
						{/if}
					</div>
					<div class="actions">
						<Button type="submit">{editing === null ? labels.add : labels.update}</Button>
						{#if editing !== null}
							<Button variant="secondary" onclick={finishEdit}>{labels.cancel}</Button>
						{/if}
					</div>
				</form>
				<div class="preview">
					<h3>{labels.preview} ({fields.length})</h3>
					<p role="status" aria-live="polite" aria-atomic="true" class:invalid={error !== null}>
						{status}
					</p>
					{#if fields.length}
						<ul>
							{#each fields as field (field.key)}
								<li>
									<div class="details">
										<strong>{field.label}</strong>
										<p>
											<code>{field.key}</code> · {labels[field.type]} ·
											{field.required ? labels.required : labels.optional}
										</p>
										{#if field.workflow}
											<p>{labels[field.workflow.trigger]} · {labels[field.workflow.action]}</p>
										{/if}
									</div>
									<div class="actions">
										<Button
											variant="secondary" disabled={editing !== null}
											aria-label={labels.edit + ' ' + field.key} onclick={() => edit(field)}
										>{labels.edit}</Button>
										<Button
											variant="ghost" disabled={editing !== null}
											aria-label={labels.remove + ' ' + field.key} onclick={() => remove(field)}
										>{labels.remove}</Button>
									</div>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			</div>
		</Card>
	</section>
{/if}

<style>
	.studio, form, .preview, .details {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}

	.studio {
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.controls {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 28ch), 1fr));
		align-items: start;
		gap: var(--space-3);
	}

	.actions, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	.preview {
		gap: var(--space-2);
		padding-top: var(--space-4);
		border-top: thin solid var(--border-default);
	}

	ul, h3, p {
		margin: 0;
	}

	ul {
		list-style: none;
		padding: 0;
	}

	li {
		justify-content: space-between;
		padding-block: var(--space-3);
		border-top: thin solid var(--border-subtle);
	}

	.details {
		gap: var(--space-1);
	}

	h3 {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	p {
		color: var(--text-secondary);
	}

	code {
		font-family: var(--font-mono);
	}

	.invalid {
		color: var(--danger-fg);
	}
</style>

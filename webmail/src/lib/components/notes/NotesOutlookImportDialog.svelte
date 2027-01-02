<svelte:options runes={true} />

<script lang="ts" module>
	import type { components } from '$lib/edge/client';

	type Schema = components['schemas'];
	type Batch = Pick<Schema['Notes.ImportBatch'], 'batchId' | 'revision' | 'status' | 'totalItems'
		| 'pendingCount' | 'importedCount' | 'duplicateCount' | 'conflictCount' | 'invalidCount'
		| 'resolvedCount' | 'skippedCount'>;
	type Item = Pick<Schema['Notes.ImportItem'], 'itemId' | 'ordinal' | 'revision' | 'state'
		| 'pageRevision' | 'diffSummary' | 'rawPayload' | 'reason'>;
	type Resolution = Schema['Notes.ImportResolution']['resolution'];
	type Decision = { expectedRevision: number } & (
		| { resolution: 'apply_update'; expectedPageRevision: number }
		| { resolution: Exclude<Resolution, 'apply_update'>; expectedPageRevision?: never }
	);

	export type OutlookImportRequest = { batchId: string; idempotencyKey: string } & (
		| { kind: 'run'; body: Schema['Notes.ImportRun'] }
		| { kind: 'cancel'; body: Schema['Notes.ImportCancel'] }
		| { kind: 'correct'; itemId: string; body: Schema['Notes.ImportCorrection'] }
		| { kind: 'resolve'; itemId: string; body: Decision }
	);

	function validRevision(value: number | null): value is number {
		return value !== null && Number.isSafeInteger(value) && value > 0;
	}
</script>

<script lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { Button, Dialog, Select } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { noteText } from '$lib/notes/types';
	import ImportCorrection from './outlook-import/ImportCorrection.svelte';
	import { copy } from './outlook-import/copy';
	import { validBatchMetadata } from './outlook-import/outlookImport';

	interface Props {
		/** Supply the batch and its items together, refreshed after each accepted write. */
		batch: Batch;
		items: readonly Item[];
		onSubmit: (request: OutlookImportRequest) => void | Promise<void | 'invalid'>;
		onClose: () => void;
	}

	let { batch, items, onSubmit, onClose }: Props = $props();
	let selectedId = $state('');
	let invalidId = $state('');
	let confirming = $state(false);
	let request = $state.raw<OutlookImportRequest>();
	let phase = $state<'idle' | 'sending' | 'failed' | 'sent' | 'rejected'>('idle');
	const locked = $derived(phase !== 'idle' && phase !== 'rejected');
	const validBatch = $derived(validBatchMetadata(batch));
	const active = $derived(validBatch && ['staged', 'running', 'paused'].includes(batch.status));
	const canRun = $derived(active && batch.pendingCount > 0 && validRevision(batch.revision));
	const readableItems = $derived(active && Array.isArray(items) && items.length <= batch.totalItems
		&& items.every(item => typeof item?.state === 'string' && typeof item.ordinal === 'number'));
	const conflicts = $derived(readableItems && batch.conflictCount > 0
		? items.filter(item => item.state === 'conflict_diff') : []);
	const invalid = $derived(readableItems && batch.invalidCount > 0
		? items.filter(item => item.state === 'missing_identity' || item.state === 'invalid_record')
			.sort((a, b) => a.ordinal - b.ordinal) : []);
	const identitiesValid = $derived.by(() => {
		if (!readableItems) return false;
		const ids = new SvelteSet<string>();
		for (const item of items) {
			const itemId = item?.itemId;
			if (typeof itemId !== 'string' || !itemId || itemId.trim() !== itemId || ids.has(itemId)) return false;
			ids.add(itemId);
		}
		const ordinals = new SvelteSet<number>();
		for (const { ordinal } of [...conflicts, ...invalid]) {
			if (!Number.isSafeInteger(ordinal) || ordinal < 1 || ordinal > batch.totalItems || ordinals.has(ordinal)) return false;
			ordinals.add(ordinal);
		}
		return true;
	});
	const current = $derived(identitiesValid && conflicts.length <= batch.conflictCount
		? conflicts.find(item => item.itemId === selectedId) ?? conflicts[0] : undefined);
	const target = $derived(identitiesValid && invalid.length === batch.invalidCount
		? invalid.find(item => item.itemId === invalidId) ?? invalid[0] : undefined);
	const reason = $derived.by(() => {
		if (target?.state === 'missing_identity') return copy[$locale].missing_identity;
		if (target?.reason === 'invalid_timestamp') return copy[$locale].invalid_timestamp;
		if (target?.reason === 'mail_ref_forbidden') return copy[$locale].mail_ref_forbidden;
		return copy[$locale].invalid_record;
	});
	const correctionKey = $derived(JSON.stringify([batch.batchId, batch.revision, target?.itemId, target?.revision]));

	// Only a change to the submitted batch or item can retire its retry key.
	const batchKey = $derived(JSON.stringify([batch.batchId, batch.revision, batch.status]));
	const ambiguousRequest = $derived.by(() => {
		if (!active) return true;
		if (request?.kind === 'correct') return !target || target.itemId !== request.itemId || !validRevision(target.revision);
		if (request?.kind !== 'resolve') return false;
		if (!current || current.itemId !== request.itemId || !validRevision(current.revision)) return true;
		return request.body.resolution === 'apply_update' && current.revision === request.body.expectedRevision
			&& !validRevision(current.pageRevision);
	});
	let submittedKey = $state('');
	function reviewKey(next: OutlookImportRequest) {
		if (next.kind === 'correct') return JSON.stringify([batchKey, correctionKey]);
		if (next.kind === 'resolve') return JSON.stringify([batchKey, current?.itemId, current?.revision,
			next.body.resolution === 'apply_update' ? current?.pageRevision : null]);
		return batchKey;
	}

	let prevKey = '';
	$effect.pre(() => {
		if (locked && !validBatch) return;
		const batchChanged = prevKey !== batchKey;
		if (batchChanged) {
			prevKey = batchKey;
			confirming = false;
		}
		if (!request || (!batchChanged && locked && ambiguousRequest) || submittedKey === reviewKey(request)) return;
		request = undefined;
		phase = 'idle';
	});

	function msg(en: string, zh: string, de: string) {
		return { en, zh, de }[$locale];
	}

	const status = $derived.by(() => {
		if (!validBatch) return t('notes.unavailable');
		switch (batch.status) {
			case 'staged': return msg('Pending', '等待导入', 'Ausstehend');
			case 'running': return msg('Running', '导入中', 'Läuft');
			case 'paused': return msg('Paused', '已暂停', 'Pausiert');
			case 'completed': return msg('Completed', '已完成', 'Abgeschlossen');
			case 'completed_with_errors': return msg('Completed with errors', '已完成，存在错误', 'Mit Fehlern abgeschlossen');
			case 'cancelled': return msg('Cancelled', '已取消', 'Abgebrochen');
			default: return t('notes.unavailable');
		}
	});
	const counts = $derived([
		[msg('Total', '总计', 'Gesamt'), batch.totalItems],
		[msg('Pending', '待处理', 'Ausstehend'), batch.pendingCount],
		[msg('Imported', '已导入', 'Importiert'), batch.importedCount],
		[msg('Duplicates', '重复', 'Duplikate'), batch.duplicateCount],
		[msg('Conflicts', '冲突', 'Konflikte'), batch.conflictCount],
		[msg('Invalid', '无效', 'Ungültig'), batch.invalidCount],
		[msg('Resolved', '已解决', 'Gelöst'), batch.resolvedCount],
		[msg('Skipped', '已跳过', 'Übersprungen'), batch.skippedCount]
	] as const);

	function label(item: Item) {
		const raw = item.rawPayload;
		const title = raw && typeof raw === 'object' && 'title' in raw && typeof raw.title === 'string'
			? raw.title.trim() : '';
		const number = `${msg('Note', '便笺', 'Notiz')} ${item.ordinal}`;
		return title ? `${number} · ${title}` : number;
	}

	const incoming = $derived.by(() => {
		const raw = current?.rawPayload;
		return raw && typeof raw === 'object' && 'content' in raw ? noteText(raw.content) : '';
	});
	const diff = $derived(current?.diffSummary);
	const changes = $derived([
		diff?.title === true && t('notes.title'),
		diff?.content === true && t('notes.body'),
		diff?.categories === true && msg('Categories', '类别', 'Kategorien'),
		diff?.color === true && msg('Color', '颜色', 'Farbe')
	].filter(Boolean).join($locale === 'zh' ? '、' : ', '));
	const timing = $derived.by(() => {
		switch (diff?.temporalDirection) {
			case 'newer': return msg('Newer than the last import.', '比上次导入的版本新。', 'Neuer als der letzte Import.');
			case 'older': return msg('Older than the last import.', '比上次导入的版本旧。', 'Älter als der letzte Import.');
			case 'same': return msg('Same timestamp as the last import.', '与上次导入的时间戳相同。', 'Gleicher Zeitstempel wie beim letzten Import.');
			default: return msg('Unknown modification time.', '修改时间未知。', 'Änderungszeit unbekannt.');
		}
	});

	async function send(next: OutlookImportRequest) {
		if (locked && !(phase === 'failed' && next === request && !ambiguousRequest)) return;
		confirming = false;
		submittedKey = reviewKey(next);
		request = next;
		phase = 'sending';
		try {
			const result = await onSubmit(next);
			if (request === next) phase = result === 'invalid' ? 'rejected' : 'sent';
		} catch {
			if (request === next) phase = 'failed';
		}
	}

	function submitBatch(kind: 'run' | 'cancel') {
		if (locked || !active || !validRevision(batch.revision) || (kind === 'run' ? !canRun : !confirming)) return;
		void send({ kind, batchId: batch.batchId, idempotencyKey: crypto.randomUUID(),
			body: { expectedRevision: batch.revision } });
	}

	function correct(record: Schema['Notes.ImportRecord']) {
		if (locked || !target || !validRevision(target.revision) || !validRevision(batch.revision)) return;
		invalidId = target.itemId;
		void send({ kind: 'correct', batchId: batch.batchId, itemId: target.itemId,
			idempotencyKey: crypto.randomUUID(), body: { expectedRevision: target.revision, record } });
	}

	function resolve(resolution: Resolution) {
		if (locked || !current || !validRevision(current.revision)) return;
		const { revision: expectedRevision, pageRevision } = current;
		let body: Decision;
		if (resolution === 'apply_update') {
			if (!validRevision(pageRevision)) return;
			body = { resolution, expectedRevision, expectedPageRevision: pageRevision };
		} else {
			body = { resolution, expectedRevision };
		}
		selectedId = current.itemId;
		void send({ kind: 'resolve', batchId: batch.batchId, itemId: current.itemId,
			idempotencyKey: crypto.randomUUID(), body });
	}
</script>

<Dialog open wide focusableBody title={msg('Import Outlook notes', '导入 Outlook 便笺', 'Outlook-Notizen importieren')}
	onClose={phase === 'sending' ? undefined : onClose}>
	{#snippet children()}
		<div class="review">
			<div role="status" aria-live="polite">
				<strong class="status" data-status={validBatch ? batch.status : undefined}>{status}</strong>
				{#if phase === 'sending'}
					{msg('Sending request…', '正在提交…', 'Anfrage wird gesendet…')}
				{:else if phase === 'sent'}
					{msg('Request accepted.', '请求已受理。', 'Anfrage angenommen.')}
				{/if}
			</div>
			{#if validBatch}
				<dl>
					{#each counts as [name, count] (name)}
						<div><dt>{name}</dt><dd>{count}</dd></div>
					{/each}
				</dl>
			{/if}
			{#if active && batch.invalidCount > 0}
				<p>{msg('Correct invalid notes before running the import again.', '请更正无效便笺后重新导入。', 'Korrigieren Sie ungültige Notizen vor dem nächsten Importlauf.')}</p>
				{#if target}
					<section>
						<Select label={msg('Review invalid note', '查看无效便笺', 'Ungültige Notiz prüfen')} disabled={locked}
							value={target.itemId} onchange={event => { invalidId = event.currentTarget.value; }}
							options={invalid.map(item => ({ value: item.itemId, label: label(item) }))} />
						<p>{reason}</p>
						{#key correctionKey}
							<ImportCorrection rawPayload={request?.kind === 'correct' && submittedKey === reviewKey(request)
								? request.body.record : target.rawPayload} onCorrect={correct}
								disabled={locked || !validRevision(target.revision) || !validRevision(batch.revision)} />
						{/key}
						{#if phase === 'rejected' && request?.kind === 'correct'}
							<p role="alert">{msg('Correction rejected. Check the fields and note size.',
								'更正未通过，请检查各字段和便笺大小。', 'Korrektur abgelehnt. Prüfen Sie Felder und Größe der Notiz.')}</p>
						{/if}
					</section>
				{:else}
					<p>{copy[$locale].incomplete}</p>
				{/if}
			{/if}
			{#if current}
				{@const disabled = locked || !validRevision(current.revision)}
				<section>
					<Select label={msg('Review conflict', '查看冲突', 'Konflikt prüfen')} disabled={locked}
						value={current.itemId} onchange={event => { selectedId = event.currentTarget.value; }}
						options={conflicts.map(item => ({ value: item.itemId, label: label(item) }))} />
					<div class="incoming">
						<strong>{msg('Outlook version', 'Outlook 版本', 'Outlook-Version')}</strong>
						{timing}
						{#if incoming}<p dir="auto">{incoming}</p>{/if}
					</div>
					<div>
						<strong>{msg('Changed fields', '变更字段', 'Geänderte Felder')}</strong>
						{#if validRevision(current.pageRevision)}
							<span> · {msg('Existing note', '现有便笺', 'Vorhandene Notiz')} · {t('notes.revision')} {current.pageRevision}</span>
						{/if}
						<p>{changes || t('notes.unavailable')}</p>
					</div>
					{#if diff?.locallyModified === true}
						<p class="warning">{msg('Applying the update will replace local edits.', '应用更新将覆盖本地修改。', 'Das Update überschreibt lokale Änderungen.')}</p>
					{/if}
					{#if !validRevision(current.revision) || !validRevision(current.pageRevision)}
						<p role="alert">{t('notes.stale')}</p>
					{/if}
					<div class="actions">
						<Button variant="secondary" {disabled} onclick={() => resolve('keep_existing')}>
							{msg('Keep existing', '保留现有便笺', 'Vorhandene behalten')}
						</Button>
						<Button variant="secondary" {disabled} onclick={() => resolve('save_as_copy')}>
							{msg('Save as copy', '另存为副本', 'Als Kopie speichern')}
						</Button>
						<Button variant="secondary" disabled={disabled || !validRevision(current.pageRevision)}
							onclick={() => resolve('apply_update')}>
							{msg('Apply update', '应用更新', 'Update anwenden')}
						</Button>
					</div>
				</section>
			{:else if active && batch.conflictCount > 0}
				<p>{msg('Conflict details are unavailable.', '暂无冲突详情。', 'Konfliktdetails sind nicht verfügbar.')}</p>
			{/if}
		</div>
		{#if phase === 'failed'}<p role="alert">{t('notes.unknown')}</p>{/if}
		{#if phase === 'rejected' && request?.kind !== 'correct'}
			<p role="alert">{msg('Request rejected. Review the import and try again.',
				'请求被拒绝。请检查导入内容后重试。', 'Anfrage abgelehnt. Prüfen Sie den Import und versuchen Sie es erneut.')}</p>
		{/if}
	{/snippet}
	{#snippet footer()}
		<div class="actions">
			{#if active}
				<Button variant="ghost" disabled={locked || !validRevision(batch.revision)} onclick={() => { confirming = true; }}>
					{msg('Cancel import', '取消导入', 'Import abbrechen')}
				</Button>
			{/if}
			<Button variant="secondary" disabled={phase === 'sending'} onclick={onClose}>{t('common.close')}</Button>
			{#if phase === 'failed'}
				<Button disabled={ambiguousRequest} onclick={() => request && void send(request)}>{t('common.retry')}</Button>
			{:else if canRun}
				<Button disabled={locked} onclick={() => submitBatch('run')}>
					{batch.status === 'running' ? msg('Continue import', '继续导入', 'Import fortsetzen')
						: msg('Start import', '开始导入', 'Import starten')}
				</Button>
			{/if}
		</div>
	{/snippet}
</Dialog>

{#if confirming && active}
	<Dialog open title={msg('Cancel import?', '取消导入？', 'Import abbrechen?')} onClose={() => { confirming = false; }}>
		{#snippet children()}
			{msg('All remaining notes in this batch will be discarded. Imported notes will stay.',
				'将丢弃此批次中所有未处理的便笺，已导入的便笺将保留。',
				'Alle übrigen Notizen dieses Imports werden verworfen. Importierte Notizen bleiben erhalten.')}
		{/snippet}
		{#snippet footer()}
			<div class="actions">
				<Button variant="secondary" onclick={() => { confirming = false; }}>{t('common.back')}</Button>
				<Button variant="danger" onclick={() => submitBatch('cancel')}>
					{msg('Discard remaining notes', '丢弃剩余便笺', 'Übrige Notizen verwerfen')}
				</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}

<style>
	.review, section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
	}
	p, dl, dd { margin: 0; }
	.status, .actions, [role="status"] {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.status, dd, strong { color: var(--text-primary); }
	.status::before {
		content: '';
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}
	[data-status="running"]::before { background: var(--accent); }
	[data-status="completed"]::before { background: var(--success-solid); }
	[data-status="paused"]::before, [data-status="completed_with_errors"]::before { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(4, minmax(0, 1fr));
		gap: var(--space-2) var(--space-6);
		font-variant-numeric: tabular-nums;
	}
	dl div { display: flex; justify-content: space-between; gap: var(--space-1); }
	dd { flex-shrink: 0; font-weight: var(--weight-semibold); }
	section {
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-4);
	}
	.incoming {
		background: var(--surface-page);
		padding: var(--space-3);
	}
	.incoming p {
		margin-top: var(--space-1);
		white-space: pre-wrap;
		color: var(--text-primary);
	}
	.actions { justify-content: flex-end; }
	.warning { color: var(--warning-fg); }
	[role="alert"] { color: var(--danger-fg); margin-top: var(--space-2); }

	@media (max-width: 40rem) {
		dl {
			grid-template-columns: repeat(2, minmax(0, 1fr));
			column-gap: var(--space-4);
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		.actions :global(.sj-btn), section :global(.sj-btn), section :global(select), section :global(.sj-input) {
			min-height: var(--touch-target-min);
		}
		.actions :global(.sj-btn) {
			height: auto;
			white-space: normal;
		}
	}

	@media (forced-colors: active) {
		section { border-color: ButtonBorder; }
		.status::before {
			forced-color-adjust: none;
			background: CanvasText;
		}
	}
</style>

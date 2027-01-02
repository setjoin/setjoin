<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Dialog, Input, Progress, Select } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { formatBytes } from '$lib/utils/display';

	type SyncMode = 'always-keep' | 'on-demand' | 'excluded';
	type Folder = { id: number; name: string; mode: SyncMode };
	type Limits = { uploadKbps: number; downloadKbps: number };
	type ActionResult = void | Promise<void>;

	interface Props {
		usedBytes: number;
		quotaBytes: number | null;
		folders: readonly Folder[];
		paused: boolean;
		offline: boolean;
		uploadKbps: number;
		downloadKbps: number;
		onModeChange: (folderId: number, mode: SyncMode) => ActionResult;
		onPausedChange: (paused: boolean) => ActionResult;
		onBandwidthChange: (limits: Limits) => ActionResult;
		/** The host must recheck eligibility and evict only fully synced local copies. */
		onFreeUpSpace: (folderId: number) => ActionResult;
	}

	let {
		usedBytes, quotaBytes, folders, paused, offline, uploadKbps, downloadKbps,
		onModeChange, onPausedChange, onBandwidthChange, onFreeUpSpace
	}: Props = $props();

	const uid = $props.id();
	const copy = $derived({
		en: {
			active: 'Sync enabled', storage: 'Storage', unknown: 'Quota unavailable',
			folders: 'Folder sync', empty: 'No folders to sync',
			keep: 'Always keep on this device', demand: 'On demand', excluded: 'Excluded',
			hint: 'On-demand files download when opened. Excluded folders stop syncing.',
			free: 'Free up space', confirm: 'Free up space on this device?',
			detail: 'Remove synced local copies from this folder. Files stay in Drive. You’ll need a connection to open them again.',
			bandwidth: 'Bandwidth limits', unlimited: 'Set either limit to 0 for unlimited speed.',
			upload: 'Upload', download: 'Download', invalid: 'Enter a number greater than or equal to 0.',
			saved: 'Settings saved', cleared: 'Local copies removed', failed: 'Couldn’t complete the action. Try again.'
		},
		zh: {
			active: '同步已启用', storage: '存储空间', unknown: '无法获取配额',
			folders: '文件夹同步', empty: '没有可同步的文件夹',
			keep: '始终保留在此设备上', demand: '按需同步', excluded: '不同步',
			hint: '按需同步的文件会在打开时下载。排除的文件夹将停止同步。',
			free: '释放空间', confirm: '要释放此设备上的空间吗？',
			detail: '将移除此文件夹中已同步的本地副本。文件仍保留在云盘中，再次打开时需要联网。',
			bandwidth: '带宽限制', unlimited: '将任一限制设为 0 表示不限速。',
			upload: '上传', download: '下载', invalid: '请输入大于或等于 0 的数字。',
			saved: '设置已保存', cleared: '本地副本已移除', failed: '操作未完成，请重试。'
		},
		de: {
			active: 'Synchronisierung aktiviert', storage: 'Speicher', unknown: 'Speicherlimit unbekannt',
			folders: 'Ordnersynchronisierung', empty: 'Keine Ordner zum Synchronisieren',
			keep: 'Immer auf diesem Gerät behalten', demand: 'Bei Bedarf', excluded: 'Ausgeschlossen',
			hint: 'Dateien werden bei Bedarf beim Öffnen geladen. Ausgeschlossene Ordner werden nicht synchronisiert.',
			free: 'Speicherplatz freigeben', confirm: 'Speicherplatz auf diesem Gerät freigeben?',
			detail: 'Synchronisierte lokale Kopien in diesem Ordner werden entfernt. Die Dateien bleiben in Drive. Zum erneuten Öffnen ist eine Verbindung erforderlich.',
			bandwidth: 'Bandbreitenlimits', unlimited: 'Der Wert 0 hebt das jeweilige Limit auf.',
			upload: 'Upload', download: 'Download', invalid: 'Geben Sie eine Zahl größer oder gleich 0 ein.',
			saved: 'Einstellungen gespeichert', cleared: 'Lokale Kopien entfernt', failed: 'Aktion fehlgeschlagen. Bitte erneut versuchen.'
		}
	}[$locale]);

	const used = $derived(Number.isFinite(usedBytes) ? Math.max(0, usedBytes) : 0);
	const quota = $derived(quotaBytes !== null && Number.isFinite(quotaBytes) && quotaBytes > 0 ? quotaBytes : 0);
	const percent = $derived(quota ? Math.round(Math.min(used / quota, 1) * 100) : 0);
	const usage = $derived(quota
		? t('drive.space.quota.used', { used: formatBytes(used), quota: formatBytes(quota) })
		: `${formatBytes(used)} · ${quotaBytes === null ? t('drive.space.quota.unlimited') : copy.unknown}`);

	const modes = $derived([
		{ value: 'always-keep', label: copy.keep },
		{ value: 'on-demand', label: copy.demand },
		{ value: 'excluded', label: copy.excluded }
	] satisfies { value: SyncMode; label: string }[]);

	// A host can refresh all props together. Invalidate local edits only when
	// the corresponding source value changes, not on a connection update.
	const incomingFolders = $derived(folders);
	const incomingUpload = $derived(uploadKbps);
	const incomingDownload = $derived(downloadKbps);

	// Only display the leaf name. Native paths and identifiers do not belong in the DOM.
	let rows = $derived(incomingFolders.map(folder => ({
		...folder, sourceName: folder.name, name: folder.name.split(/[\\/]/).pop() || '—'
	})));
	let prevPaused = untrack(() => paused);
	let pauseRevision = 0;
	let isPaused = $state(untrack(() => paused));
	$effect.pre(() => {
		if (paused === prevPaused) return;
		prevPaused = paused;
		pauseRevision++;
		isPaused = paused;
	});
	let upload = $derived(String(incomingUpload));
	let download = $derived(String(incomingDownload));
	let feedback = $state<'busy' | 'failed' | 'saved' | 'cleared' | null>(null);
	const busy = $derived(feedback === 'busy');
	let selection = $state<Pick<Folder, 'id' | 'name'> | null>(null);
	const target = $derived(!offline && selection
		? rows.find(row => row.id === selection?.id && row.sourceName === selection.name && row.mode === 'on-demand')
		: undefined);

	// A disconnected or reconfigured folder must never reopen a stale confirmation.
	$effect(() => {
		if (selection && !target) selection = null;
	});

	async function run(action: () => ActionResult, success: 'saved' | 'cleared' = 'saved') {
		if (busy) return;
		feedback = 'busy';
		try {
			await action();
			feedback = success;
		} catch {
			feedback = 'failed';
		}
	}

	function togglePause() {
		const rev = pauseRevision;
		const next = !isPaused;
		void run(async () => {
			await onPausedChange(next);
			if (rev === pauseRevision) isPaused = next;
		});
	}

	function changeMode(folder: Folder, value: string) {
		const mode = modes.find(option => option.value === value)?.value;
		if (!mode || mode === folder.mode || busy) return;
		const previous = rows;
		const updated = rows.map(row => row.id === folder.id ? { ...row, mode } : row);
		rows = updated;
		void run(async () => {
			try {
				await onModeChange(folder.id, mode);
			} catch (error) {
				if (rows === updated) rows = previous;
				throw error;
			}
		});
	}

	function freeSpace() {
		if (!target || busy) return;
		const id = target.id;
		selection = null;
		void run(() => onFreeUpSpace(id), 'cleared');
	}

	function limit(value: string) {
		const number = Number(value);
		return value.trim() && Number.isFinite(number) && number >= 0 ? number : null;
	}

	const up = $derived(limit(upload));
	const down = $derived(limit(download));

	function saveLimits(event: SubmitEvent) {
		event.preventDefault();
		if (up === null || down === null) return;
		const limits = { uploadKbps: up, downloadKbps: down };
		void run(() => onBandwidthChange(limits));
	}
</script>

<section class="card sync" aria-labelledby="{uid}-title">
	<header class="row">
		<div>
			<h2 id="{uid}-title">{t('drive.sync.sheet.title')}</h2>
			<p role="status" class="status" class:warning={offline || isPaused}>
				<span aria-hidden="true"></span>
				{#if offline}{t('presence.offline')} · {/if}
				{isPaused ? t('drive.sync.status.paused') : copy.active}
			</p>
		</div>
		<Button variant="secondary" onclick={togglePause} disabled={busy}>
			<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
				stroke="currentColor" stroke-width="1.75" stroke-linejoin="round">
				<path d={isPaused ? 'M6 4l13 8-13 8z' : 'M5 4h5v16H5zM14 4h5v16h-5z'} />
			</svg>
			{isPaused ? t('drive.sync.sheet.resume') : t('drive.sync.sheet.pause')}
		</Button>
	</header>

	<div class="storage">
		<div class="row">
			<h3>{copy.storage}</h3>
			<p>{usage}{#if quota} · {percent}%{/if}</p>
		</div>
		<Progress value={percent} label="{copy.storage} · {usage}" />
	</div>

	<div class="block">
		<h3>{copy.folders}</h3>
		{#if rows.length}
			<p id="{uid}-hint">{copy.hint}</p>
		{/if}
		{#each rows as folder (folder.id)}
			<div class="row folder">
				<div class="field">
					<Select label={folder.name} options={modes} value={folder.mode} disabled={busy}
						aria-describedby="{uid}-hint"
						onchange={(event) => changeMode(folder, event.currentTarget.value)} />
				</div>
				<Button variant="secondary" aria-label="{copy.free} · {folder.name}" aria-haspopup="dialog"
					disabled={offline || folder.mode !== 'on-demand'} aria-disabled={busy}
					onclick={() => { if (!busy) selection = { id: folder.id, name: folder.sourceName }; }}>
					{copy.free}
				</Button>
			</div>
		{:else}
			<p>{copy.empty}</p>
		{/each}
	</div>

	<form class="block" aria-labelledby="{uid}-limits" novalidate onsubmit={saveLimits}>
		<h3 id="{uid}-limits">{copy.bandwidth}</h3>
		<p id="{uid}-units">{copy.unlimited}</p>
		<div class="row limits">
			<div class="field">
				<Input label="{copy.upload} (KB/s)" type="number" min={0} step="any" required
					bind:value={upload} disabled={busy} aria-describedby="{uid}-units"
					error={up === null ? copy.invalid : undefined} />
			</div>
			<div class="field">
				<Input label="{copy.download} (KB/s)" type="number" min={0} step="any" required
					bind:value={download} disabled={busy} aria-describedby="{uid}-units"
					error={down === null ? copy.invalid : undefined} />
			</div>
			<Button type="submit" disabled={busy || up === null || down === null}>{t('common.save')}</Button>
		</div>
	</form>

	<div aria-live="polite" aria-atomic="true">
		{#if feedback === 'busy'}
			{t('common.saving')}
		{:else if feedback === 'failed'}
			<p class="failure" role="alert">{copy.failed}</p>
		{:else if feedback}
			{copy[feedback]}
		{/if}
	</div>
</section>

{#if target}
	<Dialog open title={copy.confirm} onClose={() => selection = null}>
		<strong>{target.name}</strong>
		<p>{copy.detail}</p>
		{#snippet footer()}
			<Button variant="secondary" onclick={() => selection = null}>{t('common.cancel')}</Button>
			<Button onclick={freeSpace}>{copy.free}</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.sync, .block, .storage {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}

	.sync {
		gap: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	.block {
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-4);
	}

	h2, h3, p {
		margin: 0;
	}

	h2, h3 {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	h2 {
		font-size: var(--text-lg);
	}

	p {
		color: var(--text-secondary);
	}

	.row, .status {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	.row {
		justify-content: space-between;
		font-variant-numeric: tabular-nums;
	}

	.status span {
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--success-solid);
	}

	.warning span {
		background: var(--warning-solid);
	}

	.folder, .limits {
		align-items: end;
		gap: var(--space-3);
	}

	.field {
		flex: 1 1 16ch;
		min-width: 0;
	}

	.folder .field {
		flex-basis: 30ch;
	}

	.failure {
		color: var(--danger-fg);
	}
</style>

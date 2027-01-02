<svelte:options runes={true} />

<script lang="ts">
	import { SvelteDate, SvelteMap } from 'svelte/reactivity';
	import * as api from '$lib/drive/api';
	import { mirrorBridge } from '$lib/drive/mirrorBridge.svelte';
	import { mailLoginGeneration, mailLoginSignal } from '$lib/offline/mailLogin';
	import { Dialog, Button, Checkbox, EmptyState, Spinner } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { locale, t } from '$lib/i18n';

	let { open, onClose }: { open: boolean; onClose: () => void } = $props();

	const failure = $derived({
		en: {
			load: 'Could not load Drive spaces and folders. Try again.',
			folders: 'Could not load the folders in this space. Try again.',
			save: 'Could not save sync settings. Try again.',
			recheck: 'Could not re-check the files in this space. Try again.',
		},
		zh: {
			load: '无法加载云盘空间和文件夹，请重试。',
			folders: '无法加载此空间中的文件夹，请重试。',
			save: '无法保存同步设置，请重试。',
			recheck: '无法重新检查此空间中的文件，请重试。',
		},
		de: {
			load: 'Drive-Bereiche und Ordner konnten nicht geladen werden. Versuchen Sie es erneut.',
			folders: 'Die Ordner in diesem Bereich konnten nicht geladen werden. Versuchen Sie es erneut.',
			save: 'Die Synchronisierungseinstellungen konnten nicht gespeichert werden. Versuchen Sie es erneut.',
			recheck: 'Die Dateien in diesem Bereich konnten nicht erneut geprüft werden. Versuchen Sie es erneut.',
		},
	}[$locale]);

	interface SpaceRow {
		id: number;
		name: string;
		included: boolean;
		excludes: string[];
		folders: string[];
		foldersLoaded: boolean;
		sheet: AbortSignal;
		inclusion?: 'pending' | 'failed';
		saveFailed?: boolean;
		recheck?: { recovering: boolean; error?: 'recheck' | 'folders' };
		aclMode: 'acl';
		acceptUnmanagedAclRisk: boolean;
	}

	let rows = $state<SpaceRow[]>([]);
	let loading = $state(false);
	let failedLoad = $state.raw<AbortSignal | null>(null);
	let saving = $state.raw<Promise<void> | null>(null);
	let selectionRevision: number | undefined;

	/** kebab-case -> camelCase, matching every SyncIssue code / mirror status
	 *  state to its `drive.sync.{issues,status}.<key>` i18n suffix. */
	function toCamel(s: string): string {
		return s.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase());
	}

	const visibleLogin = $derived(open ? $mailLoginGeneration : null);
	$effect(() => {
		if (visibleLogin === null) return;
		const sheet = new AbortController();
		void loadSpaces(AbortSignal.any([sheet.signal, mailLoginSignal()]));
		return () => sheet.abort();
	});

	async function loadSpaces(signal: AbortSignal): Promise<void> {
		if (signal.aborted) return;
		loading = true;
		failedLoad = null;
		rows = [];
		try {
			const spaces = await api.listSpaces();
			if (saving) await saving;
			if (signal.aborted) return;
			const snapshot = await mirrorBridge.readSelection(signal);
			if (signal.aborted) return;
			const configured = new SvelteMap(snapshot.perSpace.map((p) => [p.spaceId, p] as const));
			const visible = new SvelteMap(spaces.map(s => [s.id, s] as const));
			if (visible.size !== spaces.length || snapshot.perSpace.some(p => !p.selectionUnavailable && !visible.has(p.spaceId))) {
				throw new Error('Drive space list changed');
			}
			selectionRevision = snapshot.selectionRevision;
			const next: SpaceRow[] = [];
			for (const s of spaces) {
				const current = configured.get(s.id);
				if (current?.selectionUnavailable) continue;
				if (s.classification !== 'regular' || s.aclMode !== 'acl') {
					if (current) throw new Error('Drive space eligibility changed');
					continue;
				}
				next.push({
					id: s.id,
					name: s.name,
					included: current != null,
					excludes: current ? [...current.excludes] : [],
					folders: [],
					foldersLoaded: false,
					sheet: signal,
					aclMode: 'acl',
					acceptUnmanagedAclRisk: current?.unmanagedAclRiskAccepted === true,
				});
			}
			for (const row of next) {
				if (signal.aborted) return;
				if (row.included) await loadFolders(row);
			}
			if (!signal.aborted) rows = next;
		} catch {
			if (!signal.aborted) failedLoad = signal;
		} finally {
			if (!signal.aborted) loading = false;
		}
	}

	async function loadFolders(row: SpaceRow, current?: () => boolean): Promise<void> {
		const children = await api.tree(row.id, { parent: null });
		if (row.sheet.aborted || (current && !current())) return;
		row.folders = children.filter((c) => c.kind === 'folder').map((c) => c.name);
		row.foldersLoaded = true;
	}

	function isCurrent(row: SpaceRow): boolean {
		return open && !row.sheet.aborted && rows.includes(row);
	}

	// Paused mirrors can retain auth-expired after handoff until a manual pass.
	// Only a fresh pass can recover that row. Expiry retires earlier work.
	function recheckMode(row: SpaceRow) {
		if (!open || !row.included || !mirrorBridge.available) return null;
		const state = statusFor(row.id)?.state;
		if (state === 'idle' || state === 'syncing' || state === 'error') return 'ready';
		return state === 'auth-expired' && mirrorBridge.status.paused ? 'recover' : null;
	}

	$effect.pre(() => {
		for (const row of rows) {
			const attempt = row.recheck;
			if (!attempt) continue;
			const mode = recheckMode(row);
			if (!mode || (mode === 'recover' && !attempt.recovering)) row.recheck = undefined;
			else if (mode === 'ready') attempt.recovering = false;
		}
	});

	async function recheck(row: SpaceRow): Promise<void> {
		const mode = recheckMode(row);
		if (!mode || !isCurrent(row) || (row.recheck && !row.recheck.error)) return;
		row.recheck = { recovering: mode === 'recover' };
		const attempt = row.recheck;
		const current = () => {
			const next = recheckMode(row);
			return row.recheck === attempt && isCurrent(row) &&
				(next === 'ready' || (next === 'recover' && attempt.recovering));
		};
		let step: 'recheck' | 'folders' = 'recheck';
		try {
			await mirrorBridge.resync(row.id);
			if (!current()) return;
			if (recheckMode(row) !== 'ready') {
				attempt.error = 'recheck';
				return;
			}
			attempt.recovering = false;
			// Refresh only the folder choices, preserving edits made during the pass.
			step = 'folders';
			await loadFolders(row, current);
			if (current()) row.recheck = undefined;
		} catch {
			if (current()) attempt.error = step;
		}
	}

	async function toggleIncluded(row: SpaceRow): Promise<void> {
		if (!isCurrent(row) || saving || row.inclusion === 'pending') return;
		row.recheck = undefined;
		if (!row.included && !row.foldersLoaded) {
			// A pending first inclusion must not enter another row's configuration.
			row.inclusion = 'pending';
			try {
				await loadFolders(row);
			} catch {
				if (isCurrent(row)) row.inclusion = 'failed';
				return;
			}
			// Another row may have started saving while the folder list loaded.
			while (saving && isCurrent(row)) await saving;
			if (!isCurrent(row)) return;
			row.inclusion = undefined;
		}
		await saveConfig(row, { included: !row.included });
	}

	async function toggleExclude(row: SpaceRow, folderName: string): Promise<void> {
		const excludes = row.excludes.includes(folderName)
			? row.excludes.filter((f) => f !== folderName)
			: [...row.excludes, folderName];
		await saveConfig(row, { excludes });
	}

	async function toggleUnmanagedRisk(row: SpaceRow): Promise<void> {
		await saveConfig(row, { acceptUnmanagedAclRisk: !row.acceptUnmanagedAclRisk });
	}

	type Settings = Pick<SpaceRow, 'included' | 'excludes' | 'acceptUnmanagedAclRisk'>;

	async function saveConfig(row: SpaceRow, change: Partial<Settings>): Promise<void> {
		if (!isCurrent(row) || saving) return;
		const { included, excludes, acceptUnmanagedAclRisk } = row;
		row.saveFailed = false;
		Object.assign(row, change);
		// Each write replaces the entire configuration. Roll back before another
		// row can include an unconfirmed change in its own write.
		saving = persistConfig(row, { included, excludes, acceptUnmanagedAclRisk });
		await saving;
		saving = null;
	}

	async function persistConfig(row: SpaceRow, previous: Settings): Promise<void> {
		try {
			const revision = selectionRevision;
			if (revision === undefined) throw new Error('Drive selection unavailable');
			const spaces = rows.filter((r) => r.included).map((r) => ({
				spaceId: r.id,
				excludes: [...r.excludes],
				acceptUnmanagedAclRisk: r.acceptUnmanagedAclRisk,
			}));
			await mirrorBridge.configure(spaces, revision);
			if (!isCurrent(row)) return;
			selectionRevision = revision + 1;
			for (const selected of rows) {
				if (statusFor(selected.id)?.state === 'policy-blocked') selected.acceptUnmanagedAclRisk = false;
			}
		} catch {
			if (!isCurrent(row)) return;
			Object.assign(row, previous);
			row.saveFailed = true;
		}
	}

	function statusFor(spaceId: number) {
		return mirrorBridge.status.perSpace.find((p) => p.spaceId === spaceId);
	}
</script>

<Dialog {open} title={t('drive.sync.sheet.title')} onClose={onClose} wide>
	{#if loading}
		<div class="dss-loading"><Spinner label={t('common.loading')} /></div>
	{:else if failedLoad}
		<div class="dss-list">
			<span class="dss-error" role="alert">{failure.load}</span>
			<Button variant="secondary" onclick={() => { if (failedLoad) void loadSpaces(failedLoad); }}>
				{t('common.retry')}
			</Button>
		</div>
	{:else}
		<div class="dss-list">
			{#each rows as row (row.id)}
				{@const st = statusFor(row.id)}
				<div class="dss-space" role="group" aria-label={row.name}>
					<Checkbox checked={row.included || row.inclusion === 'pending'} label={row.name}
						disabled={!!saving || row.inclusion === 'pending'} onchange={() => void toggleIncluded(row)} />
					{#if row.saveFailed}
						<span class="dss-error" role="alert">{row.name} · {failure.save}</span>
					{/if}
					{#if row.inclusion === 'pending'}
						<Spinner size={16} label={t('common.loading')} />
					{:else if row.inclusion === 'failed'}
						<span class="dss-error" role="alert">{row.name} · {failure.folders}</span>
						<Button variant="secondary" size="sm" disabled={!!saving} onclick={() => void toggleIncluded(row)}>
							{t('common.retry')}
						</Button>
					{/if}
					{#if row.included}
						<div class="dss-risk" role="note">
							<Icon name="AlertTriangle" size={16} />
							<div>
								<strong>{t('drive.sync.sheet.aclRiskTitle')}</strong>
								<p>{t('drive.sync.sheet.aclRiskDetail')}</p>
								<Checkbox
									checked={row.acceptUnmanagedAclRisk}
									disabled={!!saving}
									label={t('drive.sync.sheet.acceptAclRisk')}
									onchange={() => void toggleUnmanagedRisk(row)}
								/>
							</div>
						</div>
						<div class="dss-space__meta">
							{#if st}
								<span class="dss-space__state">{t(`drive.sync.status.${toCamel(st.state)}`)}</span>
								{#if st.pendingUploads > 0}
									<span>{t('drive.sync.sheet.pendingUploads', { n: String(st.pendingUploads) })}</span>
								{/if}
								{#if st.lastSyncMs}
									<span>{t('drive.sync.sheet.lastSync', { time: new SvelteDate(st.lastSyncMs).toLocaleString() })}</span>
								{:else}
									<span>{t('drive.sync.sheet.neverSynced')}</span>
								{/if}
							{/if}
							{#if st && st.state !== 'policy-blocked'}
								<Button variant="ghost" size="sm" onclick={() => void mirrorBridge.openRoot(row.id)}>
									<Icon name="Folder" size={14} />
									{t('drive.sync.sheet.openFolder')}
								</Button>
							{/if}
							{#if recheckMode(row)}
								{@const error = row.recheck?.error}
								{@const pending = !!row.recheck && !error}
								{#if error}
									<span class="dss-error" role="alert">{row.name} · {t('drive.sync.status.error')} · {failure[error]}</span>
								{/if}
								<Button variant="ghost" size="sm" aria-busy={pending} aria-disabled={pending}
									onclick={() => void recheck(row)}>
									{#if pending}
										<Spinner size={16} label={t('drive.sync.status.syncing')} />
									{:else}
										<Icon name="RefreshCw" size={14} />
									{/if}
									{error || st?.state === 'auth-expired' ? t('common.retry') : t('drive.sync.sheet.resync')}
								</Button>
							{/if}
						</div>
						{#if row.folders.length > 0}
							<!-- ponytail: top-level folder excludes only (v1) — a nested
							     role="tree" picker for sub-folder excludes is deferred; the
							     server-side exclude match already prefix-matches, so this
							     list stays correct when that lands, just coarser today. -->
							<div class="dss-folders" role="group" aria-label={t('drive.sync.sheet.excludeFolders')}>
								{#each row.folders as folder (folder)}
									<Checkbox
										checked={!row.excludes.includes(folder)}
										disabled={!!saving}
										label={folder}
										onchange={() => void toggleExclude(row, folder)}
									/>
								{/each}
							</div>
						{/if}
					{/if}
				</div>
			{/each}
		</div>

		<div class="dss-issues">
			<h3 class="dss-issues__title">{t('drive.sync.issues.title')}</h3>
			{#if mirrorBridge.status.issues.length === 0}
				<EmptyState title={t('drive.sync.issues.empty')} />
			{:else}
				<ul class="dss-issues__list">
					{#each mirrorBridge.status.issues as issue, i (i)}
						<li class="dss-issues__row">
							<Icon name="AlertTriangle" size={14} />
							<span>{t(`drive.sync.issues.${toCamel(issue.code)}`)}</span>
							<span class="dss-issues__path">{issue.relPath}</span>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}

	{#snippet footer()}
		<Button variant="secondary" onclick={() => void mirrorBridge.setPaused(!mirrorBridge.status.paused)}>
			{mirrorBridge.status.paused ? t('drive.sync.sheet.resume') : t('drive.sync.sheet.pause')}
		</Button>
		<Button variant="primary" onclick={onClose}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<style>
	.dss-loading {
		display: flex;
		justify-content: center;
		padding: var(--space-4);
	}
	.dss-list {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.dss-space {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding-bottom: var(--space-2);
		border-bottom: 1px solid var(--border-subtle);
	}
	.dss-space__meta {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding-left: var(--space-5);
		font-size: var(--text-xs);
		color: var(--text-tertiary);
	}
	.dss-space__state {
		font-weight: var(--weight-medium);
	}
	.dss-error {
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}
	.dss-risk {
		display: flex;
		gap: var(--space-2);
		margin-left: var(--space-5);
		padding: var(--space-3);
		border: 1px solid var(--warning-solid);
		border-radius: var(--radius-md);
		background: var(--warning-bg);
		color: var(--warning-fg);
		font-size: var(--text-sm);
	}
	.dss-risk p {
		margin: var(--space-1) 0 var(--space-2);
		color: var(--text-secondary);
	}
	.dss-folders {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		padding-left: var(--space-5);
	}
	.dss-issues {
		margin-top: var(--space-3);
	}
	.dss-issues__title {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		margin: 0 0 var(--space-2);
	}
	.dss-issues__list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.dss-issues__row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		font-size: var(--text-xs);
		color: var(--warning-fg);
	}
	.dss-issues__path {
		color: var(--text-tertiary);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
</style>

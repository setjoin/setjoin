<svelte:options runes={true} />

<script module lang="ts">
	export type DriveSyncConflictKind =
		| 'RenameConflictCopy'
		| 'ThreeWayMerge'
		| 'LockHeldDefer'
		| 'RevokedWipe';

	type Resolution = Exclude<DriveSyncConflictKind, 'RevokedWipe'>;
</script>

<script lang="ts">
	import { Button, Dialog } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	interface Props {
		open: boolean;
		kind: DriveSyncConflictKind;
		fileName: string;
		/** Optional destination already allocated by the sync engine. */
		copyName?: string;
		/** The host must honor cancellation and recheck access before writing. */
		onResolve: (resolution: Resolution, signal: AbortSignal) => void | Promise<void>;
		onClose: () => void;
	}

	let { open, kind, fileName, copyName, onResolve, onClose }: Props = $props();
	const descriptionId = $props.id();
	const copy = $derived({
		en: {
			RenameConflictCopy: {
				title: 'Keep both versions?',
				detail: 'This file changed on your device and in Drive. Save your edits as a separate copy to keep the Drive version unchanged.',
				action: 'Save a copy'
			},
			ThreeWayMerge: {
				title: 'Merge changes?',
				detail: 'Compare both versions with the last synced version and combine your edits with the changes in Drive.',
				action: 'Merge changes'
			},
			LockHeldDefer: {
				title: 'File locked',
				detail: 'Someone else is editing this file. Keep your changes on this device and retry sync when the lock is released.',
				action: 'Sync later'
			},
			RevokedWipe: {
				title: 'Access revoked',
				detail: 'The local copy and all unsynced changes will be erased from this device. Saving and uploading are blocked.'
			},
			destination: 'New copy',
			dismiss: 'Got it',
			working: 'Applying your choice…',
			failed: 'Could not apply your choice. Try again.'
		},
		zh: {
			RenameConflictCopy: {
				title: '保留两个版本？',
				detail: '此设备和云盘中的文件都已更改。将本地更改另存为副本，云盘中的版本将保持不变。',
				action: '保存副本'
			},
			ThreeWayMerge: {
				title: '合并更改？',
				detail: '以上次同步的版本为基准，对比并合并本地和云盘中的更改。',
				action: '合并更改'
			},
			LockHeldDefer: {
				title: '文件已锁定',
				detail: '其他人正在编辑此文件。将更改保留在此设备上，待文件解锁后重试同步。',
				action: '稍后同步'
			},
			RevokedWipe: {
				title: '访问权限已撤销',
				detail: '此设备上的本地副本和所有未同步的更改都将被清除。无法保存或上传。'
			},
			destination: '新副本',
			dismiss: '知道了',
			working: '正在应用你的选择…',
			failed: '无法应用你的选择，请重试。'
		},
		de: {
			RenameConflictCopy: {
				title: 'Beide Versionen behalten?',
				detail: 'Die Datei wurde auf diesem Gerät und in Drive geändert. Speichern Sie Ihre Änderungen als Kopie. Die Version in Drive bleibt unverändert.',
				action: 'Kopie speichern'
			},
			ThreeWayMerge: {
				title: 'Änderungen zusammenführen?',
				detail: 'Beide Versionen werden mit der zuletzt synchronisierten Version verglichen. Ihre Änderungen werden mit denen in Drive zusammengeführt.',
				action: 'Zusammenführen'
			},
			LockHeldDefer: {
				title: 'Datei gesperrt',
				detail: 'Eine andere Person bearbeitet diese Datei. Ihre Änderungen bleiben auf diesem Gerät. Die Synchronisierung wird nach der Freigabe erneut versucht.',
				action: 'Später synchronisieren'
			},
			RevokedWipe: {
				title: 'Zugriff entzogen',
				detail: 'Die lokale Kopie und alle nicht synchronisierten Änderungen werden von diesem Gerät gelöscht. Speichern und Hochladen sind gesperrt.'
			},
			destination: 'Neue Kopie',
			dismiss: 'Verstanden',
			working: 'Auswahl wird angewendet…',
			failed: 'Die Auswahl konnte nicht angewendet werden. Versuchen Sie es erneut.'
		}
	}[$locale]);

	function leafName(name: string): string {
		return name.split(/[\\/]/).pop()?.replace(/[\p{Cc}\p{Bidi_Control}]/gu, '').trim() || '—';
	}

	// Replacing the conflict also refocuses the dialog if its focused action disappears.
	const conflict = $derived({ open, kind, fileName, copyName });
	let pending = $state<AbortController | null>(null);
	let failed = $state(false);

	$effect.pre(() => {
		conflict;
		failed = false;
		return () => {
			pending?.abort();
			pending = null;
		};
	});

	function close() {
		pending?.abort();
		onClose();
	}

	async function resolve(shown: typeof conflict) {
		if (!open || shown !== conflict || pending || kind === 'RevokedWipe') return;
		const request = new AbortController();
		pending = request;
		failed = false;
		try {
			await onResolve(kind, request.signal);
		} catch {
			// Native errors can contain paths and private server details.
			if (!request.signal.aborted && shown === conflict) failed = true;
			return;
		} finally {
			if (pending === request) pending = null;
		}
		if (!request.signal.aborted && shown === conflict) onClose();
	}
</script>

{#key conflict}
	{@const shown = conflict}
	<div class="conflict">
		<Dialog {open} title={copy[kind].title} onClose={close} focusableBody>
			<div id={descriptionId} class="summary">
				<bdi dir="auto">{leafName(fileName)}</bdi>
				{#if kind === 'RevokedWipe'}
					<p role="alert">{copy.RevokedWipe.detail}</p>
				{:else}
					<p>{copy[kind].detail}</p>
					{#if kind === 'RenameConflictCopy' && copyName}
						<p>{copy.destination} <bdi dir="auto">{leafName(copyName)}</bdi></p>
					{/if}
				{/if}
			</div>
			{#if failed}
				<p role="alert">{copy.failed}</p>
			{:else if pending}
				<p role="status">{copy.working}</p>
			{/if}
			{#snippet footer()}
				<div class="actions">
					{#if kind === 'RevokedWipe'}
						<Button aria-describedby={descriptionId} onclick={close}>{copy.dismiss}</Button>
					{:else}
						<Button variant="secondary" onclick={close}>{t('common.cancel')}</Button>
						<Button
							aria-describedby={descriptionId}
							aria-disabled={!!pending}
							onclick={() => resolve(shown)}
						>{copy[kind].action}</Button>
					{/if}
				</div>
			{/snippet}
		</Dialog>
	</div>
{/key}

<style>
	.summary {
		display: grid;
		gap: var(--space-2);
		overflow-wrap: anywhere;
	}

	bdi {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}

	p {
		margin: 0;
	}

	[role='alert'] {
		border-inline-start: var(--space-1) solid var(--danger-solid);
		padding: var(--space-3);
		background: var(--danger-bg);
		color: var(--text-primary);
	}

	.summary + p {
		margin-top: var(--space-3);
	}

	.actions {
		display: flex;
		flex-wrap: wrap;
		justify-content: flex-end;
		gap: var(--space-2);
	}

	.conflict :global(button) {
		min-height: var(--touch-target-min);
		min-width: var(--touch-target-min);
	}

	.actions :global(button) {
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	.actions :global(button[aria-disabled='true']) {
		cursor: progress;
		opacity: 0.5;
	}

	.actions :global(button.sj-btn--primary[aria-disabled='true']) {
		background: var(--accent);
	}

	@media (forced-colors: active) {
		.actions :global(button.sj-btn--primary[aria-disabled='true']) {
			opacity: 1;
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
	}
</style>

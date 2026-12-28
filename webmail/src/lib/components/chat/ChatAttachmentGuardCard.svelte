<svelte:options runes={true} />

<script module lang="ts">
	type ScanState = 'clean' | 'scanning' | 'quarantined' | 'blocked' | 'unavailable';

	const scanLabels = {
		en: {
			clean: 'Malware scan clean', scanning: 'Scanning for malware…',
			quarantined: 'Quarantined', blocked: 'Blocked', unavailable: 'Scan unavailable',
		},
		zh: {
			clean: '未检测到恶意软件', scanning: '正在扫描恶意软件…',
			quarantined: '已隔离', blocked: '已阻止', unavailable: '扫描不可用',
		},
		de: {
			clean: 'Keine Schadsoftware gefunden', scanning: 'Suche nach Schadsoftware…',
			quarantined: 'In Quarantäne', blocked: 'Blockiert', unavailable: 'Scan nicht verfügbar',
		},
	};
</script>

<script lang="ts">
	import { locale, t } from '$lib/i18n';
	import { formatBytes } from '$lib/utils/display';

	interface Props {
		filename: string;
		sizeBytes: number;
		sha256: string;
		scanState: ScanState;
		canAccess: boolean;
		revoked: boolean;
		onPreview: () => void;
		onDownload: () => void;
	}

	let { filename, sizeBytes, sha256, scanState, canAccess, revoked, onPreview, onDownload }: Props = $props();

	const id = $props.id();
	let card = $state<HTMLElement>();
	let allowed = $derived(revoked === false && canAccess === true && scanState === 'clean');

	function shortHash(digest: string): string {
		return /^[a-f0-9]{64}$/i.test(digest) ? digest.slice(0, 12) : '—';
	}

	// Move focus before the browser disables or removes the focused action.
	$effect.pre(() => {
		if (!allowed && card?.contains(document.activeElement)) {
			card.focus({ preventScroll: true });
		}
	});

	function handleKeydown(event: KeyboardEvent) {
		if (event.key !== 'Escape') return;
		event.preventDefault();
		event.stopPropagation();
		card?.focus({ preventScroll: true });
	}

	function activate(action: () => void) {
		if (allowed) action();
	}
</script>

<article
	bind:this={card}
	tabindex="-1"
	aria-labelledby={revoked ? `${id}-status` : `${id}-name`}
	aria-describedby={revoked ? undefined : `${id}-status`}
>
	{#if !revoked}
		<div class="file">
			<svg aria-hidden="true" width="24" height="24" viewBox="0 0 24 24" fill="none"
				stroke="currentColor" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round">
				<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8M8 17h5" />
			</svg>
			<div>
				<bdi id="{id}-name">{filename}</bdi>
				<div class="metadata">
					<span>{formatBytes(sizeBytes)}</span>
					<code dir="ltr">SHA-256 {shortHash(sha256)}</code>
				</div>
			</div>
		</div>
	{/if}

	<div class="footer">
		<div id="{id}-status" role="status" aria-live="polite" aria-atomic="true">
			{#if revoked}
				{t('drive.history.kind.acl.revoke')}
			{:else}
				<span class="verdict" class:clean={scanState === 'clean'}
					class:danger={scanState === 'blocked' || scanState === 'quarantined'}>
					{scanLabels[$locale][scanState] ?? scanLabels[$locale].unavailable}
				</span>
				{#if !canAccess}
					<span>{t('drive.history.kind.acl.deny')}</span>
				{/if}
			{/if}
		</div>
		{#if !revoked}
			<div class="actions">
				<button type="button" disabled={!allowed} aria-describedby="{id}-name {id}-status"
					onkeydown={handleKeydown} onclick={() => activate(onPreview)}>
					{t('chat.attach.preview')}
				</button>
				<button class="download" type="button" disabled={!allowed} aria-describedby="{id}-name {id}-status"
					onkeydown={handleKeydown} onclick={() => activate(onDownload)}>
					<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
						stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
						<path d="M12 3v12m-5-5 5 5 5-5M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3" />
					</svg>
					{t('chat.attach.download')}
				</button>
			</div>
		{/if}
	</div>
</article>

<style>
	article {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		min-width: 0;
		max-width: var(--dialog-width-wide);
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	.file, .metadata, .footer, .actions, button, .verdict {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.file svg {
		flex: none;
		color: var(--text-secondary);
	}
	bdi {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	.metadata, .footer, .actions {
		flex-wrap: wrap;
	}
	.metadata {
		margin-top: var(--space-1);
		color: var(--text-secondary);
		font-size: var(--text-xs);
	}
	code {
		font-family: var(--font-mono);
		padding: var(--space-0-5) var(--space-1);
		background: var(--surface-sunken);
		border-radius: var(--radius-xs);
	}
	.footer {
		justify-content: space-between;
	}
	.verdict {
		color: var(--warning-fg);
		font-weight: var(--weight-medium);
	}
	.verdict::before {
		content: '';
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	.clean { color: var(--success-fg); }
	.danger { color: var(--danger-fg); }
	button {
		min-height: var(--control-height);
		padding: var(--space-1) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		color: inherit;
		font: inherit;
		background: transparent;
		cursor: pointer;
	}
	.download:enabled {
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
	}
	button:enabled:hover { background: var(--surface-hover); }
	.download:enabled:hover, button:enabled:active { background: var(--accent-subtle-hover); }
	button:disabled {
		color: var(--text-disabled);
		cursor: not-allowed;
	}
	article:focus-visible, button:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (pointer: coarse), (max-width: 767px) {
		button { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		article, button { border-color: ButtonBorder; }
		button:disabled { color: GrayText; border-color: GrayText; }
		article:focus-visible, button:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>

<svelte:options runes={true} />

<script lang="ts">
	import { locale } from '$lib/i18n';
	import { viewportModel, type ViewportProps } from './viewportModel';

	let props: ViewportProps = $props();
	const view = $derived(viewportModel(props));

	function paint(canvas: HTMLCanvasElement) {
		const { pixels } = props;
		if (!pixels) return;
		try {
			const context = canvas.getContext('2d');
			if (!context || pixels.length !== canvas.width * canvas.height * 4) throw new Error('InvalidTile');
			const image = context.createImageData(canvas.width, canvas.height);
			image.data.set(pixels);
			context.putImageData(image, 0, 0);
			// Clear the previous page even when the next paint is skipped or fails.
			return () => context.clearRect(0, 0, canvas.width, canvas.height);
		} catch {
			props.onPaintError?.();
		}
	}

	const labels = $derived({
		en: {
			page: 'PDF page text',
			invalid: 'PDF preview unavailable. Download and export are blocked.',
			unverified: 'Redactions unverified. Download and export are blocked.',
			rejected: 'Redaction check failed. Download and export are blocked.',
			verified: 'Redactions verified. No recoverable text remains in the redacted areas.'
		},
		zh: {
			page: 'PDF 页面文本',
			invalid: 'PDF 预览不可用。已禁止下载和导出。',
			unverified: '尚未验证脱敏结果。已禁止下载和导出。',
			rejected: '脱敏验证失败。已禁止下载和导出。',
			verified: '脱敏验证通过。脱敏区域内没有可恢复的文本。'
		},
		de: {
			page: 'Text der PDF-Seite',
			invalid: 'PDF-Vorschau nicht verfügbar. Download und Export sind gesperrt.',
			unverified: 'Schwärzungen ungeprüft. Download und Export sind gesperrt.',
			rejected: 'Prüfung der Schwärzungen fehlgeschlagen. Download und Export sind gesperrt.',
			verified: 'Schwärzungen geprüft. In den geschwärzten Bereichen ist kein Text wiederherstellbar.'
		}
	}[$locale]);
</script>

{#if view.status === 'invalid'}
	<div role="status">{labels.invalid}</div>
{:else if view.status === 'ready'}
	<div
		role="status"
		data-redaction-status={view.banner.status}
		class:verified={view.banner.canDownloadOrExport}
	>
		{labels[view.banner.status]}
	</div>
	<section aria-label={labels.page}>
		<div class="tile">
			{#key `${view.tile.width}x${view.tile.height}`}
				<canvas aria-hidden="true" width={view.tile.width} height={view.tile.height} {@attach paint}></canvas>
			{/key}
			{#each view.textLayer as run, index (index)}
				<span
					dir="auto"
					style:left="{run.x}px"
					style:top="{run.y}px"
					style:width="{run.width}px"
					style:height="{run.height}px"
				>{run.text}</span>
			{/each}
		</div>
	</section>
{/if}

<style>
	[role='status'] {
		padding: var(--space-3);
		font-size: var(--text-sm);
		color: var(--warning-fg);
		background: var(--warning-bg);
	}

	.verified {
		color: var(--success-fg);
		background: var(--success-bg);
	}

	section {
		overflow: auto;
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
	}

	.tile {
		position: relative;
		width: max-content;
	}

	canvas { display: block; }

	span {
		position: absolute;
		overflow: hidden;
		white-space: pre;
		user-select: text;
	}

	@media (forced-colors: active) {
		section, [role='status'] { border: 1px solid ButtonBorder; }
	}
</style>

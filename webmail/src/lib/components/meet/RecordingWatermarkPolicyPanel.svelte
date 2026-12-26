<svelte:options runes={true} />

<script lang="ts" module>
	/** One recording and viewer per mount. Never pass template contents or rendered marks. */
	export type RecordingWatermarkPolicy = {
		/** Includes playback, tenant and recording permissions. Delivery must recheck access. */
		readonly mayDownload: boolean;
		readonly legalHold: 'clear' | 'active' | 'unknown';
		readonly downloadDlp: 'allow' | 'block' | 'unknown';
	} & (
		| { readonly templateStatus: 'missing' | 'invalid' }
		| {
			readonly templateStatus: 'ready';
			readonly templateName: string;
			readonly placement: { readonly opacity: number; readonly x: number; readonly y: number };
		}
	);

	function previewFor(policy: RecordingWatermarkPolicy | null) {
		if (policy?.templateStatus !== 'ready') return null;
		const { templateName, placement } = policy;
		if (typeof templateName !== 'string' || templateName.length > 512 || !placement) return null;
		const name = templateName.replace(/[\p{Bidi_Control}\p{Cc}\p{Cf}\p{Cs}\u2028\u2029\ufffe\uffff]/gu, '').trim();
		if (!name || new TextEncoder().encode(name).length > 512) return null;

		// recording::watermark_burn_policy uses fractions of the space left after fitting the mark.
		const { opacity, x, y } = placement;
		if (!Number.isFinite(opacity) || opacity < 0.1 || opacity > 1 ||
			!Number.isFinite(x) || x < 0 || x > 1 || !Number.isFinite(y) || y < 0 || y > 1) return null;
		return { name, opacity, x, y };
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	interface Props {
		policy: RecordingWatermarkPolicy | null;
		/** The parent requests a watermarked rendition. Omit for a status-only panel. */
		onDownload?: () => void | Promise<void>;
	}

	let { policy, onDownload }: Props = $props();
	const id = $props.id();
	const copy = $derived({
		en: {
			title: 'Recording watermark', ready: 'Template ready', missing: 'No watermark template',
			invalid: 'Invalid watermark template', unavailable: 'Watermark policy unavailable',
			opacity: 'Opacity', left: 'From left', top: 'From top',
			locked: 'Download locked', allowed: 'Download allowed',
			hold: 'A legal hold prevents downloads.', dlp: 'Data loss prevention (DLP) blocks downloads.',
			unknown: 'Download clearance could not be verified.', denied: 'You do not have permission to download this recording.',
			download: 'Download recording', pending: 'Requesting download…', failed: 'Download failed. Please try again.',
		},
		zh: {
			title: '录制水印', ready: '模板已就绪', missing: '未设置水印模板',
			invalid: '水印模板无效', unavailable: '水印策略暂不可用',
			opacity: '不透明度', left: '距左侧', top: '距顶部',
			locked: '下载已锁定', allowed: '允许下载',
			hold: '录制文件处于法律保全状态，禁止下载。', dlp: '数据丢失防护（DLP）策略禁止下载。',
			unknown: '无法验证您的下载权限。', denied: '您无权下载此录制文件。',
			download: '下载录制文件', pending: '正在请求下载…', failed: '下载失败。请您重试。',
		},
		de: {
			title: 'Wasserzeichen der Aufnahme', ready: 'Vorlage bereit', missing: 'Keine Wasserzeichenvorlage',
			invalid: 'Ungültige Wasserzeichenvorlage', unavailable: 'Wasserzeichenrichtlinie nicht verfügbar',
			opacity: 'Deckkraft', left: 'Von links', top: 'Von oben',
			locked: 'Download gesperrt', allowed: 'Download erlaubt',
			hold: 'Eine rechtliche Aufbewahrungspflicht verhindert den Download.',
			dlp: 'Der Schutz vor Datenverlust (DLP) blockiert den Download.',
			unknown: 'Ihre Downloadberechtigung konnte nicht bestätigt werden.',
			denied: 'Sie dürfen diese Aufnahme nicht herunterladen.',
			download: 'Aufnahme herunterladen', pending: 'Download wird angefordert…',
			failed: 'Download fehlgeschlagen. Bitte versuchen Sie es erneut.',
		},
	}[$locale]);

	const percent = $derived(new Intl.NumberFormat($locale, { style: 'percent', maximumFractionDigits: 2 }));
	const preview = $derived(previewFor(policy));
	const template = $derived(preview ? copy.ready : policy?.templateStatus === 'missing' ? copy.missing
		: policy?.templateStatus === 'invalid' ? copy.invalid : copy.unavailable);
	const allowed = $derived(preview !== null && policy?.mayDownload === true &&
		policy.legalHold === 'clear' && policy.downloadDlp === 'allow');
	const reason = $derived.by(() => {
		if (!policy || allowed) return '';
		const blocks = [
			policy.legalHold === 'active' && copy.hold,
			policy.downloadDlp === 'block' && copy.dlp,
		].filter(Boolean);
		if (blocks.length) return blocks.join(' ');
		if (policy.mayDownload === false) return copy.denied;
		return preview ? copy.unknown : '';
	});

	let pending = $state<symbol | null>(null);
	let failed = $state(false);
	let panel: HTMLElement;
	let heading: HTMLHeadingElement;

	// Revocation detaches late replies even if the same snapshot is later restored.
	$effect.pre(() => {
		const active = document.activeElement;
		if (!onDownload && active instanceof HTMLButtonElement && panel?.contains(active)) heading.focus();
		if (!allowed || !onDownload) {
			pending = null;
			failed = false;
		}
	});

	async function download() {
		if (!allowed || pending || !onDownload) return;
		const request = Symbol();
		pending = request;
		failed = false;
		try {
			await onDownload();
		} catch {
			if (pending === request) failed = true;
		} finally {
			if (pending === request) pending = null;
		}
	}
</script>

<section bind:this={panel} aria-labelledby="{id}-title">
	<h2 bind:this={heading} id="{id}-title" tabindex="-1">{copy.title}</h2>
	<div role="status" aria-atomic="true" id="{id}-status">
		<span class="clearance" class:locked={!allowed}>
			<Icon name={allowed ? 'Unlock' : 'Lock'} size={16} aria-hidden="true" />
			{allowed ? copy.allowed : copy.locked}
		</span>
		<span>{template}</span>
		{#if reason}<p>{reason}</p>{/if}
	</div>
	{#if preview}
		<figure>
			<figcaption><bdi dir="auto">{preview.name}</bdi></figcaption>
			<svg viewBox="0 0 160 90" aria-hidden="true" focusable="false">
				<rect x={120 * preview.x} y={74 * preview.y} width="40" height="16"
					fill="currentColor" fill-opacity={preview.opacity} stroke="currentColor" />
			</svg>
			<dl>
				<dt>{copy.opacity}</dt><dd>{percent.format(preview.opacity)}</dd>
				<dt>{copy.left}</dt><dd>{percent.format(preview.x)}</dd>
				<dt>{copy.top}</dt><dd>{percent.format(preview.y)}</dd>
			</dl>
		</figure>
	{/if}
	{#if onDownload}
		<!-- Keep the same focus target across revocation, refresh and pending requests. -->
		<Button variant="secondary" aria-describedby="{id}-status" aria-disabled={!allowed || pending !== null}
			aria-busy={pending !== null} onclick={() => void download()}>
			{pending ? copy.pending : copy.download}
		</Button>
		{#if failed}<p role="alert">{copy.failed}</p>{/if}
	{/if}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-3);
		background: var(--surface-card);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	h2, figure, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); font-weight: var(--weight-semibold); }
	[role='status'], .clearance, figure {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.clearance {
		max-width: 100%;
		height: auto;
		gap: var(--space-1);
		padding: var(--space-0-5) var(--space-2);
		color: var(--text-primary);
		background: var(--success-bg);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		line-height: var(--leading-normal);
		text-transform: none;
		letter-spacing: normal;
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.locked { background: var(--warning-bg); }
	p, figcaption { flex-basis: 100%; }
	figcaption { font-weight: var(--weight-medium); }
	figure {
		border-block-start: 1px solid var(--border-subtle);
		padding-block-start: var(--space-2);
		column-gap: var(--space-4);
	}
	figure svg {
		width: min(100%, calc(var(--space-16) * 2.5));
		background: var(--surface-sunken);
		color: var(--accent-fg-on-subtle);
		border: 1px solid var(--border-strong);
		border-radius: var(--radius-sm);
	}
	dl {
		display: grid;
		grid-template-columns: 1fr auto;
		column-gap: var(--space-3);
	}
	dt { color: var(--text-secondary); }
	dd { font-variant-numeric: tabular-nums; text-align: end; }
	section :global(button) {
		justify-self: start;
		min-height: var(--control-height);
		max-width: 100%;
		height: auto;
		white-space: normal;
		padding-block: var(--space-1);
	}
	section :global(button[aria-disabled='true']) {
		background: var(--surface-sunken);
		color: var(--text-secondary);
		cursor: not-allowed;
	}

	@media (pointer: coarse), (max-width: 767px) {
		section :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		section :global(button) { border-color: var(--text-caption); }
		h2:focus-visible, section :global(button:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, .clearance, figure, figure svg { border-color: CanvasText; color: CanvasText; }
		section :global(button) { border-color: ButtonBorder; box-shadow: none; }
		section :global(button[aria-disabled='true']) { border-color: GrayText; color: GrayText; }
		h2:focus-visible, section :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>

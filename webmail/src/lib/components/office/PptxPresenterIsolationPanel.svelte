<svelte:options runes={true} />

<script module lang="ts">
	const checks = ['hiddenSlidesExcluded', 'speakerNotesStripped', 'privateReviewCommentsWithheld'] as const;

	/** The host supplies results for the current audience projection, never presenter content. */
	export type PptxPresenterIsolationReport = Readonly<Record<typeof checks[number], boolean>>;

	const copy = {
		en: {
			title: 'Audience view privacy',
			unavailable: 'Privacy checks are unavailable. Please keep the audience screen blank.',
			passed: 'Checks passed',
			warning: 'Please stop sharing. The audience may see private content.',
			hiddenSlidesExcluded: ['Hidden slides', 'Excluded', 'Not excluded'],
			speakerNotesStripped: ['Speaker notes', 'Removed', 'Not removed'],
			privateReviewCommentsWithheld: ['Private review comments', 'Withheld', 'Not withheld'],
			show: 'Show sharing tips', hide: 'Hide sharing tips',
			tips: 'Share only the slide show window. Keep presenter view on your own screen and check the audience view before sharing.'
		},
		zh: {
			title: '观众视图隐私检查',
			unavailable: '暂时无法检查隐私。请您暂时将观众屏幕设为黑屏。',
			passed: '已通过的检查',
			warning: '请您停止共享。观众可能会看到私密内容。',
			hiddenSlidesExcluded: ['隐藏的幻灯片', '已排除', '未排除'],
			speakerNotesStripped: ['演讲者备注', '已移除', '未移除'],
			privateReviewCommentsWithheld: ['私密审阅批注', '已隐藏', '未隐藏'],
			show: '显示共享提示', hide: '隐藏共享提示',
			tips: '请您只共享幻灯片放映窗口，将演示者视图保留在自己的屏幕上，并在共享前检查观众视图。'
		},
		de: {
			title: 'Datenschutz in der Publikumsansicht',
			unavailable: 'Die Datenschutzprüfungen sind nicht verfügbar. Lassen Sie den Bildschirm für das Publikum schwarz.',
			passed: 'Bestandene Prüfungen',
			warning: 'Beenden Sie die Freigabe. Das Publikum könnte private Inhalte sehen.',
			hiddenSlidesExcluded: ['Ausgeblendete Folien', 'Ausgeschlossen', 'Nicht ausgeschlossen'],
			speakerNotesStripped: ['Sprechernotizen', 'Entfernt', 'Nicht entfernt'],
			privateReviewCommentsWithheld: ['Private Überprüfungskommentare', 'Zurückgehalten', 'Nicht zurückgehalten'],
			show: 'Tipps zur Freigabe anzeigen', hide: 'Tipps zur Freigabe ausblenden',
			tips: 'Geben Sie nur das Fenster der Bildschirmpräsentation frei. Behalten Sie die Referentenansicht auf Ihrem Bildschirm und prüfen Sie vor der Freigabe die Publikumsansicht.'
		}
	} as const;
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale as appLocale, type Locale } from '$lib/i18n';

	let { report, locale }: {
		report: PptxPresenterIsolationReport | null;
		locale?: Locale;
	} = $props();

	const uid = $props.id();
	const language = $derived.by(() => {
		const requested = locale ?? $appLocale;
		return requested === 'zh' || requested === 'de' ? requested : 'en';
	});
	const labels = $derived(copy[language]);
	const results = $derived.by(() => {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		const rows = [];
		for (const key of checks) {
			if (!Object.hasOwn(report, key)) return null;
			const passed = report[key];
			if (typeof passed !== 'boolean') return null;
			rows.push({ key, passed });
		}
		return rows;
	});
	const passed = $derived(results?.filter(row => row.passed).length ?? 0);
	const score = $derived.by(() => {
		const numbers = new Intl.NumberFormat(language);
		return `${numbers.format(passed)} / ${numbers.format(checks.length)}`.replace(/[\p{Cc}\p{Cf}]/gu, '');
	});

	let panel: HTMLElement;
	let heading: HTMLHeadingElement;
	let expanded = $state(false);

	$effect.pre(() => {
		if (results) return;
		if (panel?.querySelector('button:focus')) heading.focus();
		expanded = false;
	});
</script>

<section class="pptx-isolation" lang={language} aria-labelledby="{uid}-title" bind:this={panel}>
	<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{labels.title}</h2>
	<div role="status" aria-live="polite" aria-atomic="true">
		{#if results}
			<p class="pptx-score">{labels.passed} <strong><bdi dir="auto">{score}</bdi></strong></p>
			{#if passed !== checks.length}
				<p class="pptx-warning">{labels.warning}</p>
			{/if}
		{:else}
			<p>{labels.unavailable}</p>
		{/if}
	</div>
	{#if results}
		<dl>
			{#each results as row (row.key)}
				{@const [name, pass, fail] = labels[row.key]}
				<div class="pptx-check">
					<dt>{name}</dt>
					<dd class:pptx-warning={!row.passed}>{row.passed ? pass : fail}</dd>
				</div>
			{/each}
		</dl>
	{/if}
	<Button variant="secondary" disabled={!results} aria-expanded={expanded}
		aria-controls="{uid}-tips" onclick={() => expanded = !expanded}>
		{expanded ? labels.hide : labels.show}
	</Button>
	<p id="{uid}-tips" hidden={!expanded}>{labels.tips}</p>
</section>

<style>
	.pptx-isolation {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font: var(--text-md)/var(--leading-normal) var(--font-sans);
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	.pptx-score, .pptx-check {
		display: flex;
		align-items: baseline;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	.pptx-score { color: var(--text-secondary); }
	.pptx-check {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dd {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		color: var(--success-fg);
		font-weight: var(--weight-semibold);
	}
	dd::before {
		content: '';
		flex: none;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	.pptx-warning { color: var(--danger-fg); }
	.pptx-isolation :global(button.sj-btn) {
		justify-self: start;
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.pptx-isolation :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, .pptx-isolation :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.pptx-isolation, .pptx-check, .pptx-isolation :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		dd, .pptx-warning, .pptx-score { color: CanvasText; }
		dd::before { border: 1px solid CanvasText; }
		.pptx-isolation :global(button.sj-btn:disabled) {
			color: GrayText;
			border-color: GrayText;
			opacity: 1;
		}
		h2:focus-visible, .pptx-isolation :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>

<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'protectedRefBlocks', 'immutableReleaseTagLocks', 'maintainerApprovals', 'staleCasRefusals',
	] as const;

	/** Aggregate guard results only. The host retains ref names, object IDs and deletion authority. */
	export type DriveGitRefDeleteReport = Readonly<Record<(typeof metrics)[number], number>>;

	function project(report: DriveGitRefDeleteReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)
			|| !metrics.every(key => Object.hasOwn(report, key))) return null;

		const counts = metrics.map(key => ({ key, n: report[key] }));
		return counts.every(({ n }) => Number.isSafeInteger(n) && n >= 0) ? counts : null;
	}

	const en = {
		title: 'Git ref deletion',
		unavailable: 'The ref deletion report is unavailable.',
		protection: 'Protected refs and locked release tags cannot be deleted.',
		approval: 'Only maintainers can approve other deletions.',
		protectedRefBlocks: 'Blocked attempts to delete protected refs',
		immutableReleaseTagLocks: 'Locked release tags',
		maintainerApprovals: 'Maintainer approvals',
		staleCasRefusals: 'Refusals because the ref changed (CAS)',
		refresh: 'Refresh report', pending: 'Refreshing report…',
		failed: 'Could not refresh the report. Please try again.',
	};
	const copy = {
		en,
		zh: {
			title: '删除 Git 引用',
			unavailable: '引用删除报告暂不可用。',
			protection: '受保护的引用和已锁定的发布标签无法删除。',
			approval: '只有维护者可以批准其他删除请求。',
			protectedRefBlocks: '因引用受保护而阻止删除的次数',
			immutableReleaseTagLocks: '已锁定的发布标签数',
			maintainerApprovals: '维护者批准次数',
			staleCasRefusals: '因引用已更改而拒绝删除的次数（CAS）',
			refresh: '刷新报告', pending: '正在刷新报告…',
			failed: '无法刷新报告，请您重试。',
		},
		de: {
			title: 'Löschen von Git-Referenzen',
			unavailable: 'Der Bericht zu Löschanträgen ist nicht verfügbar.',
			protection: 'Geschützte Referenzen und gesperrte Release-Tags können nicht gelöscht werden.',
			approval: 'Nur Maintainer dürfen andere Löschanträge genehmigen.',
			protectedRefBlocks: 'Blockierte Löschversuche bei geschützten Referenzen',
			immutableReleaseTagLocks: 'Gesperrte Release-Tags',
			maintainerApprovals: 'Genehmigungen durch Maintainer',
			staleCasRefusals: 'Ablehnungen wegen geänderter Referenzen (CAS)',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		report: DriveGitRefDeleteReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const counts = $derived(project(report));
	const number = $derived(new Intl.NumberFormat($locale));

	function formatCount(n: number) {
		return number.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll('\u034f', '');
	}

	// A replacement report or callback gets its own feedback, even if an earlier request is pending.
	class Refresh {
		state = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(counts && typeof onRefresh === 'function' ? new Refresh() : null);
	const busy = $derived(refresh?.state === 'pending');
	const status = $derived.by(() => {
		if (!counts) return text.unavailable;
		const sentences = [text.protection, text.approval];
		if (refresh?.state) sentences.push(text[refresh.state]);
		return sentences.join($locale === 'zh' ? '' : ' ');
	});

	async function reload() {
		const current = refresh;
		if (!current || current.state === 'pending' || typeof onRefresh !== 'function') return;
		current.state = 'pending';
		try {
			await onRefresh();
			current.state = null;
		} catch {
			current.state = 'failed';
		}
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!refresh && header?.querySelector('button') === document.activeElement) heading.focus();
	});
</script>

<section class="ref-delete" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{text.title}</h2>
		{#if refresh}
			<Button variant="secondary" aria-describedby="{uid}-status"
				aria-disabled={busy} aria-busy={busy} onclick={() => void reload()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden={true} />{/snippet}
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		{#if counts}<span class="ref-delete-dot" aria-hidden="true"></span>{/if}{status}
	</p>
	{#if counts}
		<dl>
			{#each counts as { key, n } (key)}
				<div>
					<dt>{text[key]}</dt>
					<dd><bdi dir="auto">{formatCount(n)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ref-delete {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd {
		margin: 0;
	}
	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	.ref-delete-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-1);
		border-radius: var(--radius-full);
		background: var(--info-fg);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-default);
	}
	dl div {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
		gap: var(--space-1);
	}
	dt {
		color: var(--text-secondary);
	}
	dd {
		font-variant-numeric: tabular-nums;
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}
	.ref-delete :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.ref-delete :global(button.sj-btn:not([aria-disabled='true']):hover) {
		border-color: var(--text-primary);
	}
	.ref-delete :global(button.sj-btn[aria-disabled='true']) {
		cursor: wait;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.ref-delete :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ref-delete :global(button.sj-btn[aria-disabled='true']),
		.ref-delete :global(button.sj-btn[aria-disabled='true']:hover),
		.ref-delete :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .ref-delete :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ref-delete, dl, .ref-delete :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.ref-delete, dt {
			color: CanvasText;
		}
		.ref-delete-dot {
			border: 1px solid CanvasText;
		}
		.ref-delete :global(button.sj-btn:not([aria-disabled='true']):hover) {
			border-color: Highlight;
		}
		.ref-delete :global(button.sj-btn[aria-disabled='true']),
		.ref-delete :global(button.sj-btn[aria-disabled='true']:hover),
		.ref-delete :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus, .ref-delete :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>

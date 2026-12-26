<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Host policy and aggregate counts only. Never pass keys, signer identities or tag bodies. */
	export interface DriveGitTagGpgReport {
		signedAnnotatedTagsRequired: boolean;
		immutableReleaseTags: boolean;
		/** Existing locks can outlive the policy for new tags. */
		lockedTags: number;
		expiredSignerRefusals: number;
		revokedSignerRefusals: number;
	}

	const en = {
		title: 'Git release tag policy',
		unavailable: 'Release tag policy is unavailable.',
		required: 'Release tags must be annotated and signed with GPG.',
		optional: 'GPG-signed annotated tags are not required.',
		immutable: 'Once published, release tags cannot be changed or deleted.',
		mutable: 'New release tags are not automatically locked.',
		lockedTags: 'Locked release tags',
		expiredSignerRefusals: 'Refusals due to expired signing keys',
		revokedSignerRefusals: 'Refusals due to revoked signing keys',
		refresh: 'Refresh policy', pending: 'Refreshing policy…',
		failed: 'Could not refresh the policy. Please try again.',
	};
	const copy = {
		en,
		zh: {
			title: 'Git 发布标签策略',
			unavailable: '发布标签策略暂不可用。',
			required: '发布标签必须是经过 GPG 签名的附注标签。',
			optional: '发布标签无需使用经过 GPG 签名的附注标签。',
			immutable: '发布标签一经发布便无法更改或删除。',
			mutable: '新的发布标签不会自动锁定。',
			lockedTags: '已锁定的发布标签数',
			expiredSignerRefusals: '因签名密钥过期而拒绝的次数',
			revokedSignerRefusals: '因签名密钥被吊销而拒绝的次数',
			refresh: '刷新策略', pending: '正在刷新策略…',
			failed: '无法刷新策略，请您重试。',
		},
		de: {
			title: 'Richtlinie für Git-Release-Tags',
			unavailable: 'Die Richtlinie für Release-Tags ist nicht verfügbar.',
			required: 'Release-Tags müssen annotiert und mit GPG signiert sein.',
			optional: 'Mit GPG signierte, annotierte Tags sind nicht vorgeschrieben.',
			immutable: 'Nach der Veröffentlichung können Sie Release-Tags weder ändern noch löschen.',
			mutable: 'Neue Release-Tags werden nicht automatisch gesperrt.',
			lockedTags: 'Gesperrte Release-Tags',
			expiredSignerRefusals: 'Ablehnungen wegen abgelaufener Signaturschlüssel',
			revokedSignerRefusals: 'Ablehnungen wegen widerrufener Signaturschlüssel',
			refresh: 'Richtlinie aktualisieren', pending: 'Richtlinie wird aktualisiert…',
			failed: 'Die Richtlinie konnte nicht aktualisiert werden. Versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;

	const metrics = ['lockedTags', 'expiredSignerRefusals', 'revokedSignerRefusals'] as const;
	const fields = ['signedAnnotatedTagsRequired', 'immutableReleaseTags', ...metrics] as const;

	function project(report: DriveGitTagGpgReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)
			|| !fields.every(key => Object.hasOwn(report, key))) return null;

		const { signedAnnotatedTagsRequired, immutableReleaseTags, lockedTags,
			expiredSignerRefusals, revokedSignerRefusals } = report;
		const counts = { lockedTags, expiredSignerRefusals, revokedSignerRefusals };
		if (typeof signedAnnotatedTagsRequired !== 'boolean' || typeof immutableReleaseTags !== 'boolean'
			|| metrics.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)) return null;

		return { signedAnnotatedTagsRequired, immutableReleaseTags, counts };
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		report: DriveGitTagGpgReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const view = $derived(project(report));
	const separator = $derived($locale === 'zh' ? '' : ' ');
	const policy = $derived(view ? [
		view.signedAnnotatedTagsRequired ? text.required : text.optional,
		view.immutableReleaseTags ? text.immutable : text.mutable,
	].join(separator) : text.unavailable);
	const number = $derived(new Intl.NumberFormat($locale));

	function formatCount(n: number) {
		return number.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// Each report and callback pair owns its feedback. Late completions update only that pair.
	class Refresh {
		state = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(view && typeof onRefresh === 'function' ? new Refresh() : null);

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

<section class="tag-gpg" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{text.title}</h2>
		{#if refresh}
			<Button variant="secondary" aria-describedby="{uid}-status"
				aria-disabled={refresh.state === 'pending'} aria-busy={refresh.state === 'pending'}
				onclick={() => void reload()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden={true} />{/snippet}
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		{#if view}
			<span class="tag-gpg-dot" aria-hidden="true"
				data-protected={view.signedAnnotatedTagsRequired && view.immutableReleaseTags}></span>
		{/if}
		{policy}{#if refresh?.state}
			<span class="tag-gpg-feedback">{separator}{text[refresh.state]}</span>
		{/if}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{text[key]}</dt>
					<dd><bdi dir="auto">{formatCount(view.counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.tag-gpg {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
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
	.tag-gpg-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-1);
		border-radius: var(--radius-full);
		background: var(--warning-fg);
	}
	.tag-gpg-dot[data-protected='true'] {
		background: var(--success-fg);
	}
	.tag-gpg-feedback {
		display: block;
		margin-top: var(--space-1);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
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
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.tag-gpg :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.tag-gpg :global(button.sj-btn:not([aria-disabled='true']):hover) {
		border-color: var(--text-primary);
	}
	.tag-gpg :global(button.sj-btn[aria-disabled='true']) {
		cursor: not-allowed;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.tag-gpg :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.tag-gpg :global(button.sj-btn[aria-disabled='true']),
		.tag-gpg :global(button.sj-btn[aria-disabled='true']:hover),
		.tag-gpg :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-disabled);
			color: var(--text-secondary);
		}
		h2:focus, .tag-gpg :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.tag-gpg, dl, .tag-gpg :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.tag-gpg, dt {
			color: CanvasText;
		}
		.tag-gpg-dot {
			border: 1px solid CanvasText;
		}
		.tag-gpg :global(button.sj-btn:not([aria-disabled='true']):hover) {
			border-color: Highlight;
		}
		.tag-gpg :global(button.sj-btn[aria-disabled='true']),
		.tag-gpg :global(button.sj-btn[aria-disabled='true']:hover),
		.tag-gpg :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus, .tag-gpg :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>

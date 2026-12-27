<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	/** Repository metadata only. The host keeps note contents and credentials private. */
	export interface DriveGitNotesPolicyStatus {
		/** Complete list of up to 256 distinct, fully qualified refs/notes/ names. */
		allowedNamespaces: readonly string[];
		auditNotesLocked: boolean;
		usedObjects: number;
		/** Object count. Zero means no capacity, and usage may exceed a reduced limit. */
		objectQuota: number;
	}

	const en = {
		title: 'Git notes policy', unavailable: 'Git notes policy is unavailable.',
		namespaces: 'Allowed namespaces', empty: 'No namespaces are allowed.',
		audit: 'Audit notes', locked: 'Locked', unlocked: 'Unlocked',
		usage: 'Note objects used', of: 'of', full: 'Quota reached', over: 'Quota exceeded',
		refresh: 'Refresh policy', pending: 'Refreshing policy…',
		failed: 'Could not refresh the policy. Please try again.',
	};
	const copy = {
		en,
		zh: {
			title: 'Git 注释策略', unavailable: 'Git 注释策略暂不可用。',
			namespaces: '允许的命名空间', empty: '未允许任何命名空间。',
			audit: '审计注释', locked: '已锁定', unlocked: '未锁定',
			usage: '已用注释对象数', of: '/', full: '已达到配额', over: '已超出配额',
			refresh: '刷新策略', pending: '正在刷新策略…', failed: '无法刷新策略，请您重试。',
		},
		de: {
			title: 'Richtlinie für Git-Notizen', unavailable: 'Die Richtlinie für Git-Notizen ist nicht verfügbar.',
			namespaces: 'Zulässige Namensräume', empty: 'Keine Namensräume zugelassen.',
			audit: 'Audit-Notizen', locked: 'Gesperrt', unlocked: 'Nicht gesperrt',
			usage: 'Verwendete Notizobjekte', of: 'von', full: 'Kontingent erreicht', over: 'Kontingent überschritten',
			refresh: 'Richtlinie aktualisieren', pending: 'Richtlinie wird aktualisiert…',
			failed: 'Die Richtlinie konnte nicht aktualisiert werden. Versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;

	const encoder = new TextEncoder();
	function validNamespace(ref: string) {
		if (typeof ref !== 'string' || ref.length > 4096 || !ref.startsWith('refs/notes/')) return false;
		// Stripping controls must never turn a different ref into an allowed name.
		const clean = ref.replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu, '');
		return clean === ref && encoder.encode(ref).length <= 4096
			&& !ref.endsWith('.') && !ref.includes('..') && !ref.includes('@{')
			&& !/[\s~^:?*[\\]/u.test(ref)
			&& ref.split('/').every(part =>
				part.length > 0 && !part.startsWith('.') && !part.startsWith('-') && !part.endsWith('.lock'));
	}

	function project(status: DriveGitNotesPolicyStatus | null) {
		if (!status || typeof status !== 'object' || Array.isArray(status)) return null;
		if (!Object.hasOwn(status, 'allowedNamespaces') || !Object.hasOwn(status, 'auditNotesLocked')
			|| !Object.hasOwn(status, 'usedObjects') || !Object.hasOwn(status, 'objectQuota')) return null;
		const { allowedNamespaces, auditNotesLocked, usedObjects, objectQuota } = status;
		if (!Array.isArray(allowedNamespaces) || allowedNamespaces.length > 256
			|| typeof auditNotesLocked !== 'boolean'
			|| !Number.isSafeInteger(usedObjects) || usedObjects < 0
			|| !Number.isSafeInteger(objectQuota) || objectQuota < 0) return null;

		const names = new SvelteSet<string>();
		for (let i = 0; i < allowedNamespaces.length; i++) {
			if (!Object.hasOwn(allowedNamespaces, i)) return null;
			const ref = allowedNamespaces[i];
			if (!validNamespace(ref) || names.has(ref)) return null;
			names.add(ref);
		}
		return { names: [...names], auditNotesLocked, usedObjects: usedObjects || 0, objectQuota: objectQuota || 0 };
	}
</script>

<script lang="ts">
	import Lock from 'lucide-svelte/icons/lock';
	import LockOpen from 'lucide-svelte/icons/lock-open';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { status, onRefresh }: {
		status: DriveGitNotesPolicyStatus | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const number = $derived(new Intl.NumberFormat($locale));
	const policy = $derived(project(status));

	function formatCount(value: number) {
		return number.format(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// Scope feedback to the current snapshot and callback, including late failures.
	class Refresh {
		message = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(policy && typeof onRefresh === 'function' ? new Refresh() : null);
	async function reload() {
		const current = refresh;
		if (!current || current.message === 'pending' || !onRefresh) return;
		current.message = 'pending';
		try {
			await onRefresh();
			current.message = null;
		} catch {
			current.message = 'failed';
		}
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if ((!refresh || refresh.message === 'pending') && header?.contains(document.activeElement)) {
			heading.focus();
		}
	});
</script>

<section lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} tabindex="-1" id="{uid}-title">{labels.title}</h2>
		{#if refresh}
			<Button variant="secondary" disabled={refresh.message === 'pending'} onclick={() => void reload()}>
				{labels.refresh}
			</Button>
		{/if}
	</header>
	<div role="status">
		{#if !policy}
			{labels.unavailable}
		{:else if refresh?.message}
			{labels[refresh.message]}
		{/if}
	</div>
	{#if policy}
		{@const LockIcon = policy.auditNotesLocked ? Lock : LockOpen}
		<dl>
			<div>
				<dt>{labels.audit}</dt>
				<dd>
					<LockIcon size={16} strokeWidth={1.75} aria-hidden="true" />
					{policy.auditNotesLocked ? labels.locked : labels.unlocked}
				</dd>
			</div>
			<div>
				<dt>{labels.usage}</dt>
				<dd>
					<span>
						<bdi dir="auto">{formatCount(policy.usedObjects)}</bdi>
						{labels.of}
						<bdi dir="auto">{formatCount(policy.objectQuota)}</bdi>
					</span>
					{#if policy.usedObjects >= policy.objectQuota}
						<strong class="notes-quota-warning">
							{policy.usedObjects > policy.objectQuota ? labels.over : labels.full}
						</strong>
					{/if}
				</dd>
			</div>
		</dl>
		<h3 id="{uid}-names">{labels.namespaces}</h3>
		{#if policy.names.length}
			<ul aria-labelledby="{uid}-names">
				{#each policy.names as ref (ref)}
					<li><code><bdi dir="auto">{ref}</bdi></code></li>
				{/each}
			</ul>
		{:else}
			<p>{labels.empty}</p>
		{/if}
	{/if}
</section>

<style>
	section {
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, dd, dl {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	header {
		justify-content: space-between;
	}
	h2, h3, dd, p, ul {
		margin: 0;
	}
	h2, h3, strong {
		font-weight: var(--weight-semibold);
	}
	h2 {
		font-size: var(--text-lg);
	}
	h3 {
		margin-bottom: var(--space-1);
		font-size: var(--text-md);
	}
	dl {
		align-items: flex-start;
		gap: var(--space-3) var(--space-6);
		margin-block: var(--space-3);
		padding-block: var(--space-3);
		border-block: 1px solid var(--border-default);
	}
	dt, p, [role='status'] {
		color: var(--text-secondary);
	}
	[role='status']:not(:empty) {
		margin-top: var(--space-2);
	}
	dd {
		margin-top: var(--space-1);
		font-weight: var(--weight-medium);
		font-variant-numeric: tabular-nums;
	}
	dd :global(svg) {
		width: var(--space-4);
		height: var(--space-4);
		flex: none;
	}
	.notes-quota-warning {
		color: var(--danger-fg);
	}
	.notes-quota-warning::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-1);
		vertical-align: middle;
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	ul {
		padding-inline-start: var(--space-4);
	}
	code {
		font-family: var(--font-mono);
		font-size: inherit;
	}
	header :global(.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		header :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, header :global(.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, dl, header :global(.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.notes-quota-warning {
			color: CanvasText;
		}
		.notes-quota-warning::before {
			border: 1px solid CanvasText;
		}
		header :global(.sj-btn:disabled) {
			color: GrayText;
			border-color: GrayText;
			opacity: 1;
		}
		h2:focus, header :global(.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>

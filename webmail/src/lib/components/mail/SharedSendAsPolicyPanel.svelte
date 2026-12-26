<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const permissions = ['sendAs', 'sendOnBehalf', 'fullAccess'] as const;
	const modes = ['both', 'shared_only', 'delegate_only'] as const;

	/** Counts of explicit grants for one mailbox. A delegate may hold several grants. */
	export interface SharedSendAsPolicyReport {
		readonly sendAs: number;
		readonly sendOnBehalf: number;
		readonly fullAccess: number;
		readonly sentCopyMode: typeof modes[number];
	}

	function snapshot(report: SharedSendAsPolicyReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)
			|| !Object.hasOwn(report, 'sentCopyMode')
			|| !permissions.every(key => Object.hasOwn(report, key))) return null;
		const mode = report.sentCopyMode;
		if (!modes.includes(mode)) return null;
		const rows = permissions.map(key => ({ key, count: report[key] }));
		if (!rows.every(({ count }) => Number.isSafeInteger(count) && count >= 0)) return null;
		return { mode, rows };
	}

	const en = {
		title: 'Shared mailbox delegation',
		grants: 'Delegates by permission',
		sendAs: 'Send as',
		sendAsHint: 'Recipients see only the shared mailbox as the sender.',
		sendOnBehalf: 'Send on behalf of',
		sendOnBehalfHint: 'Recipients see who sent the message on behalf of the shared mailbox.',
		fullAccess: 'Full access',
		fullAccessHint: 'Delegates can open and manage the shared mailbox.',
		sent: 'Sent copies',
		both: 'Dual write is on. The shared mailbox and the delegate’s mailbox each get a copy.',
		shared_only: 'Dual write is off. Only the shared mailbox gets a copy.',
		delegate_only: 'Dual write is off. Only the delegate’s mailbox gets a copy.',
		summary: 'Each permission is counted separately.',
		empty: 'No delegates have these permissions.',
		unavailable: 'Delegation settings are unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', complete: 'Refresh complete.',
		failed: 'Could not refresh the settings. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '共享邮箱委托',
			grants: '各项权限的受托人数',
			sendAs: '以共享邮箱身份发送',
			sendAsHint: '收件人看到的发件人只有共享邮箱。',
			sendOnBehalf: '代表共享邮箱发送',
			sendOnBehalfHint: '收件人可以看到是谁代表共享邮箱发送了邮件。',
			fullAccess: '完全访问',
			fullAccessHint: '受托人可以打开和管理共享邮箱。',
			sent: '已发送邮件副本',
			both: '已启用双写。共享邮箱和受托人邮箱各保存一份副本。',
			shared_only: '已关闭双写。仅共享邮箱保存副本。',
			delegate_only: '已关闭双写。仅受托人邮箱保存副本。',
			summary: '每项权限分别统计受托人数。',
			empty: '尚未向任何人授予这些权限。',
			unavailable: '无法获取委托设置。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', complete: '刷新完成。',
			failed: '无法刷新设置。请您重试。'
		},
		de: {
			title: 'Stellvertretung für das freigegebene Postfach',
			grants: 'Stellvertretungen nach Berechtigung',
			sendAs: 'Senden als',
			sendAsHint: 'Als Absender ist nur das freigegebene Postfach sichtbar.',
			sendOnBehalf: 'Senden im Auftrag von',
			sendOnBehalfHint: 'Empfänger sehen, wer die Nachricht im Auftrag des Postfachs gesendet hat.',
			fullAccess: 'Vollzugriff',
			fullAccessHint: 'Stellvertretungen können das freigegebene Postfach öffnen und verwalten.',
			sent: 'Kopien gesendeter Nachrichten',
			both: 'Doppelte Ablage aktiv. Das freigegebene Postfach und das Postfach der Stellvertretung erhalten je eine Kopie.',
			shared_only: 'Doppelte Ablage deaktiviert. Nur das freigegebene Postfach erhält eine Kopie.',
			delegate_only: 'Doppelte Ablage deaktiviert. Nur das Postfach der Stellvertretung erhält eine Kopie.',
			summary: 'Jede Berechtigung wird einzeln gezählt.',
			empty: 'Diese Berechtigungen wurden noch niemandem erteilt.',
			unavailable: 'Die Einstellungen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', complete: 'Aktualisierung abgeschlossen.',
			failed: 'Die Einstellungen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import RefreshCw from 'lucide-svelte/icons/refresh-cw';
	import { Button } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both data and action. */
		report: SharedSendAsPolicyReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const view = $derived(snapshot(report));
	const rows = $derived(view?.rows.map(({ key, count }) => ({
		key, label: copy[key], hint: copy[`${key}Hint`],
		value: formatNumber(count || 0).replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '').replaceAll('\u034f', '')
	})));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'complete' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const summary = view.rows.every(row => row.count === 0) ? copy.empty : copy.summary;
		return phase ? copy[phase] + ($locale === 'zh' ? '' : ' ') + summary : summary;
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Move focus while the outgoing button is still connected.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const started = action;
		if (!started || busy) return;
		phase = 'pending';
		try {
			await started.run();
			if (action === started) phase = 'complete';
		} catch {
			if (action === started) phase = 'failed';
		}
	}
</script>

<section class="shared-sendas" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<RefreshCw size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:sendas-warning={!view || phase === 'failed'}>
		{status}
	</p>
	{#if view && rows}
		<dl aria-label={copy.grants}>
			{#each rows as row (row.key)}
				<div>
					<dt>{row.label}</dt>
					<dd>
						<bdi dir="auto">{row.value}</bdi>
						{row.hint}
					</dd>
				</div>
			{/each}
		</dl>
		<div class="sendas-copies">
			<h3>{copy.sent}</h3>
			<p>
				<span class="sendas-dot" class:sendas-dual={view.mode === 'both'} aria-hidden="true"></span>
				{copy[view.mode]}
			</p>
		</div>
	{/if}
</section>

<style>
	.shared-sendas {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3, dt { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	p, dd { color: var(--text-secondary); }
	.sendas-warning { color: var(--danger-fg); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-4);
		border-block: 1px solid var(--border-default);
		padding-block: var(--space-3);
	}
	bdi {
		display: block;
		margin-block: var(--space-1);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
		color: var(--text-primary);
	}
	.sendas-copies p { margin-top: var(--space-1); }
	.sendas-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.sendas-dual { background: var(--success-solid); }
	.shared-sendas :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.shared-sendas :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.shared-sendas :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.shared-sendas :global(button.sj-btn) { border-color: var(--border-hover); }
		.shared-sendas :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.shared-sendas :global(button.sj-btn[aria-disabled='true']),
		.shared-sendas :global(button.sj-btn[aria-disabled='true']:hover),
		.shared-sendas :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .shared-sendas :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.shared-sendas, .shared-sendas :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.shared-sendas, p, dd, bdi, .sendas-warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.sendas-dot { border: 1px solid CanvasText; }
		.shared-sendas :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.shared-sendas :global(button.sj-btn[aria-disabled='true']),
		.shared-sendas :global(button.sj-btn[aria-disabled='true']:hover),
		.shared-sendas :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .shared-sendas :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>

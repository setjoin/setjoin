<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const grants = ['activeSendAsGrants', 'activeSendOnBehalfGrants'] as const;
	const safeguards = ['silentUpgradeDenials', 'crossTenantBlocks', 'guestBlocks', 'latchedRevocations'] as const;
	const fields = [...grants, ...safeguards] as const;
	type Field = (typeof fields)[number];

	/** One authorized scope. The server tracks revocation per grant. Counts may overlap. */
	export type SharedSendAsPolicyReport = Readonly<Record<Field, number>>;

	function snapshot(report: SharedSendAsPolicyReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Shared mailbox sending permissions',
		activeSendAsGrants: 'Active Send As grants',
		activeSendOnBehalfGrants: 'Active Send on Behalf grants',
		rights: 'Send on Behalf shows the delegate as the sender. Only Send As shows the shared mailbox alone.',
		protection: 'Blocked attempts and revocations',
		silentUpgradeDenials: 'Silent upgrades to Send As denied',
		crossTenantBlocks: 'Cross-tenant attempts blocked',
		guestBlocks: 'Guest attempts blocked',
		latchedRevocations: 'Revocations still in effect',
		revoked: 'Revoked grants cannot be reused.',
		upgrade: 'Send on Behalf never grants Send As.',
		restricted: 'Only users in the same tenant who are not guests can send.',
		clear: 'No blocked attempts or revocations reported.',
		unavailable: 'Sending permission counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', refreshing: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '共享邮箱发送权限',
			activeSendAsGrants: '有效的“以共享邮箱身份发送”授权数',
			activeSendOnBehalfGrants: '有效的“代表共享邮箱发送”授权数',
			rights: '代表共享邮箱发送时，收件人可以看到代理发件人。只有以共享邮箱身份发送时，才仅显示共享邮箱。',
			protection: '拦截与撤销',
			silentUpgradeDenials: '拒绝自动提升为“以共享邮箱身份发送”权限的次数',
			crossTenantBlocks: '拦截跨租户发送的次数',
			guestBlocks: '拦截访客发送的次数',
			latchedRevocations: '仍然生效的撤销数',
			revoked: '已撤销的授权无法重复使用。',
			upgrade: '“代表共享邮箱发送”权限不包含“以共享邮箱身份发送”权限。',
			restricted: '只有同一租户内的非访客用户才能发送邮件。',
			clear: '暂无拦截或撤销记录。',
			unavailable: '暂时无法获取发送权限统计。请您稍后再试。',
			refresh: '刷新统计', refreshing: '正在刷新统计…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Sendeberechtigungen für freigegebene Postfächer',
			activeSendAsGrants: 'Aktive Berechtigungen für „Senden als“',
			activeSendOnBehalfGrants: 'Aktive Berechtigungen für „Senden im Auftrag“',
			rights: 'Bei „Senden im Auftrag“ ist die Vertretung als Absender sichtbar. Nur bei „Senden als“ erscheint allein das freigegebene Postfach.',
			protection: 'Blockierte Versuche und Widerrufe',
			silentUpgradeDenials: 'Abgelehnte automatische Erweiterungen auf „Senden als“',
			crossTenantBlocks: 'Blockierte Versuche aus anderen Mandanten',
			guestBlocks: 'Blockierte Sendeversuche von Gästen',
			latchedRevocations: 'Weiterhin wirksame Widerrufe',
			revoked: 'Widerrufene Berechtigungen können nicht erneut verwendet werden.',
			upgrade: '„Senden im Auftrag“ berechtigt nicht zum „Senden als“.',
			restricted: 'Nur Personen aus demselben Mandanten ohne Gaststatus dürfen senden.',
			clear: 'Keine blockierten Versuche oder Widerrufe gemeldet.',
			unavailable: 'Die Zahlen zu den Sendeberechtigungen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', refreshing: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: SharedSendAsPolicyReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const blocked = $derived(view && safeguards.some(key => view[key] > 0));
	const status = $derived(view ? [
		view.latchedRevocations > 0 && copy.revoked,
		view.silentUpgradeDenials > 0 && copy.upgrade,
		(view.crossTenantBlocks > 0 || view.guestBlocks > 0) && copy.restricted,
		!blocked && copy.clear,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A new snapshot or callback retires the previous request and its feedback.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'refreshing';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="shared-send-as" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.refreshing} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	{#if view}
		{#snippet metrics(keys: readonly Field[])}
			<dl>
				{#each keys as key (key)}
					<div>
						<dt>{copy[key]}</dt>
						<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
					</div>
				{/each}
			</dl>
		{/snippet}
		{@render metrics(grants)}
		<p>{copy.rights}</p>
		<h3>{copy.protection}</h3>
		{@render metrics(safeguards)}
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || blocked || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
</section>

<style>
	.shared-send-as {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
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
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, h3, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 {
		font-size: var(--text-md);
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; flex: none; }
	.shared-send-as :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.shared-send-as :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.shared-send-as :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.shared-send-as :global(button.sj-btn) { border-color: var(--border-active); }
		.shared-send-as :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.shared-send-as :global(button.sj-btn[aria-disabled='true']),
		.shared-send-as :global(button.sj-btn[aria-disabled='true']:hover),
		.shared-send-as :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .shared-send-as :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.shared-send-as, .shared-send-as :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.shared-send-as, dt, p, .warning { color: CanvasText; }
		h3 { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.shared-send-as :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.shared-send-as :global(button.sj-btn[aria-disabled='true']),
		.shared-send-as :global(button.sj-btn[aria-disabled='true']:hover),
		.shared-send-as :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .shared-send-as :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>

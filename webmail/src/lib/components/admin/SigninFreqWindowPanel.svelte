<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['validSessions', 'forcedReauthTriggers', 'expiredWindowBlocks', 'revokedPolicyLatches'] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregates only. Session, event and policy counts can overlap. */
	export type SigninFreqWindowReport = Readonly<Record<Field, number>>;

	function snapshot(report: SigninFreqWindowReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// An earlier getter can remove a later field. Never enumerate session data.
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
		title: 'Conditional Access sign-in frequency',
		validSessions: 'Valid sessions',
		forcedReauthTriggers: 'Required re-authentication prompts',
		expiredWindowBlocks: 'Access blocks after the sign-in window expired',
		revokedPolicyLatches: 'Persistent blocks for revoked policies',
		empty: 'No sign-in activity reported.',
		valid: 'Sessions are within the sign-in window.',
		reauth: 'Users were asked to sign in again.',
		expired: 'Access was blocked because the sign-in window expired.',
		revoked: 'Revoked policies remain blocked.',
		unavailable: 'Sign-in counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '条件访问登录频率',
			validSessions: '有效会话数',
			forcedReauthTriggers: '强制重新验证次数',
			expiredWindowBlocks: '因登录有效期届满而阻止访问的次数',
			revokedPolicyLatches: '持续被阻止的已撤销策略数',
			empty: '暂无登录活动记录。',
			valid: '会话均在登录有效期内。',
			reauth: '系统已要求用户重新登录。',
			expired: '登录有效期已过，访问已被阻止。',
			revoked: '已撤销的策略仍被阻止。',
			unavailable: '暂时无法获取登录统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Anmeldehäufigkeit für bedingten Zugriff',
			validSessions: 'Gültige Sitzungen',
			forcedReauthTriggers: 'Aufforderungen zur erneuten Anmeldung',
			expiredWindowBlocks: 'Sperren nach Ablauf des Anmeldezeitfensters',
			revokedPolicyLatches: 'Dauerhafte Sperren für widerrufene Richtlinien',
			empty: 'Keine Anmeldeaktivität gemeldet.',
			valid: 'Die Sitzungen liegen innerhalb des Anmeldezeitfensters.',
			reauth: 'Benutzer wurden zur erneuten Anmeldung aufgefordert.',
			expired: 'Der Zugriff wurde wegen des abgelaufenen Anmeldezeitfensters gesperrt.',
			revoked: 'Widerrufene Richtlinien bleiben gesperrt.',
			unavailable: 'Die Anmeldestatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the report on scope changes. Null withdraws both counts and refresh. */
		report: SigninFreqWindowReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	// Keep pending work and feedback local to this report and callback.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;
		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new Refresh(run) : null;
	});
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const lines: string[] = [];
		let tone = 'info';
		if (!counts) {
			lines.push(copy.unavailable);
			tone = 'warning';
		} else {
			if (counts.revokedPolicyLatches) lines.push(copy.revoked);
			if (counts.expiredWindowBlocks) lines.push(copy.expired);
			if (counts.forcedReauthTriggers) lines.push(copy.reauth);
			if (lines.length || phase === 'failed') tone = counts.revokedPolicyLatches ? 'critical' : 'warning';
			if (!lines.length) lines.push(counts.validSessions ? copy.valid : copy.empty);
			if (phase) lines.push(copy[phase]);
		}
		return { tone, text: lines.join($locale === "zh" ? "" : " ") };
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		current.phase = 'pending';
		try {
			const { run } = current;
			await run();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="signin-freq" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dot" aria-hidden="true" class:warning={status.tone === 'warning'}
			class:critical={status.tone === 'critical'}></span>{status.text}
	</p>
	{#if counts}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(counts[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.signin-freq {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.dot.warning { background: var(--warning-solid); }
	.dot.critical { background: var(--danger-solid); }
	.spinner { display: inline-flex; }
	.signin-freq :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.signin-freq :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.signin-freq :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.signin-freq :global(button.sj-btn) { border-color: var(--text-caption); }
		.signin-freq :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.signin-freq :global(button.sj-btn[aria-disabled='true']),
		.signin-freq :global(button.sj-btn[aria-disabled='true']:hover),
		.signin-freq :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .signin-freq :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.signin-freq, .signin-freq :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.signin-freq, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.signin-freq :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.signin-freq :global(button.sj-btn[aria-disabled='true']),
		.signin-freq :global(button.sj-btn[aria-disabled='true']:hover),
		.signin-freq :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .signin-freq :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>

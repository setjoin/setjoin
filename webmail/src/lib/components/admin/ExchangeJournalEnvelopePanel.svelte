<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Aggregate evidence only. The parent keeps envelope and message data out of the UI. */
	export interface JournalEnvelopeStatus {
		p1Verified: number;
		p2Verified: number;
		bccVerified: number;
		digestMatch: boolean;
		ruleIds: readonly string[];
	}

	const messages = {
		en: {
			title: 'Exchange journal capture',
			p1: 'P1 envelopes verified', p2: 'P2 messages verified', bcc: 'BCC recipients verified',
			match: 'Digests match.', mismatch: 'Digests differ. Please review the journal capture.',
			rules: 'Allowed rule IDs', none: 'No matching rules.', hidden: 'Some rule IDs are hidden.',
			unavailable: 'Journal capture status is unavailable.',
			refresh: 'Refresh status', pending: 'Refreshing status…',
			failed: 'Refresh failed. Please try again.'
		},
		zh: {
			title: 'Exchange 日志归档',
			p1: '已验证的信封数（P1）', p2: '已验证的原始邮件数（P2）', bcc: '已验证的密送收件人数（BCC）',
			match: '摘要一致。', mismatch: '摘要不一致。请您检查日志归档。',
			rules: '允许显示的规则 ID', none: '没有匹配的规则。', hidden: '部分规则 ID 已隐藏。',
			unavailable: '日志归档状态暂不可用。',
			refresh: '刷新状态', pending: '正在刷新状态…', failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Exchange-Journalerfassung',
			p1: 'Geprüfte P1-Umschläge', p2: 'Geprüfte P2-Nachrichten', bcc: 'Geprüfte BCC-Empfänger',
			match: 'Prüfsummen stimmen überein.',
			mismatch: 'Prüfsummen weichen ab. Prüfen Sie die Journalerfassung.',
			rules: 'Zugelassene Regel-IDs', none: 'Keine passenden Regeln.', hidden: 'Einige Regel-IDs sind ausgeblendet.',
			unavailable: 'Der Status der Journalerfassung ist nicht verfügbar.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, Record<string, string>>;

	const maxRules = 256;

	function validRuleId(id: unknown): id is string {
		if (typeof id !== 'string' || id.length > 64) return false;
		// A stripped ID must never acquire another rule's permission.
		const clean = id.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
		return clean === id && /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(clean);
	}

	function project(status: JournalEnvelopeStatus | null, allowed: readonly string[]) {
		if (!status) return null;
		const { p1Verified, p2Verified, bccVerified, digestMatch, ruleIds } = status;
		if (![p1Verified, p2Verified, bccVerified].every(n => Number.isSafeInteger(n) && n >= 0)
			|| typeof digestMatch !== 'boolean' || !Array.isArray(ruleIds) || ruleIds.length > maxRules) return null;

		const rules: string[] = [];
		let hidden = false;
		const allowlist = Array.isArray(allowed) && allowed.length <= maxRules ? allowed : [];
		for (const id of ruleIds) {
			if (!validRuleId(id) || !allowlist.includes(id)) hidden = true;
			else if (!rules.includes(id)) rules.push(id);
		}
		return { p1Verified, p2Verified, bccVerified, digestMatch, rules, hidden };
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	interface Props {
		status: JournalEnvelopeStatus | null;
		/** Independently authorized, case-sensitive IDs. Omission hides all IDs. */
		allowedRuleIds?: readonly string[];
		onRefresh?: () => void | Promise<void>;
	}

	let { status, allowedRuleIds = [], onRefresh }: Props = $props();
	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], number: new Intl.NumberFormat(localeCode()) });
	const snapshot = $derived(project(status, allowedRuleIds));
	const action = $derived(snapshot && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let request = $state.raw<{ action: NonNullable<typeof action>; pending: boolean }>();
	const current = $derived(request?.action === action ? request : undefined);
	const summary = $derived.by(() => {
		if (!snapshot) return copy.unavailable;
		const result = snapshot.digestMatch ? copy.match : copy.mismatch;
		if (!current) return result;
		return [result, current.pending ? copy.pending : copy.failed].join($locale === 'zh' ? '' : ' ');
	});
	let notice: HTMLParagraphElement;
	let controls: HTMLDivElement;

	$effect.pre(() => {
		if ((!action || current?.pending) && controls?.contains(document.activeElement)) notice.focus();
	});

	async function refresh() {
		if (!action || current?.pending) return;
		const started = action;
		request = { action: started, pending: true };
		try {
			await started.run();
			if (action === started) request = undefined;
		} catch {
			// Ignore late failures after the parent replaces the evidence or handler.
			if (action === started) request = { action: started, pending: false };
		}
	}
</script>

<section class="journal-envelope" lang={$locale} aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">{copy.title}</h2>
		<div class="journal-actions" bind:this={controls}>
			{#if action}
				<Button variant="secondary" disabled={current?.pending} onclick={() => void refresh()}>
					{copy.refresh}
				</Button>
			{/if}
		</div>
	</header>
	<p role="status" aria-atomic="true" tabindex="-1" bind:this={notice}
		class:journal-warning={snapshot?.digestMatch === false || current?.pending === false}>
		{summary}
	</p>
	{#if snapshot}
		<dl>
			<div><dt>{copy.p1}</dt><dd>{copy.number.format(snapshot.p1Verified)}</dd></div>
			<div><dt>{copy.p2}</dt><dd>{copy.number.format(snapshot.p2Verified)}</dd></div>
			<div><dt>{copy.bcc}</dt><dd>{copy.number.format(snapshot.bccVerified)}</dd></div>
		</dl>
		<h3 id="{uid}-rules">{copy.rules}</h3>
		{#if snapshot.rules.length}
			<ul aria-labelledby="{uid}-rules">
				{#each snapshot.rules as id (id)}
					<li><bdi dir="auto">{id}</bdi></li>
				{/each}
			</ul>
		{:else if !snapshot.hidden}
			<p>{copy.none}</p>
		{/if}
		{#if snapshot.hidden}<p>{copy.hidden}</p>{/if}
	{/if}
</section>

<style>
	.journal-envelope {
		display: grid;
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
	header, ul { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
	header { justify-content: space-between; }
	h2, h3, p, dl, dd, ul { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
	.journal-warning { color: var(--danger-fg); font-weight: var(--weight-semibold); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
		border-block: 1px solid var(--border-default);
		padding-block: var(--space-3);
	}
	dt { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	ul { padding: 0; list-style: none; }
	li {
		font-family: var(--font-mono);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
	}
	.journal-actions :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.journal-actions :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		p:focus-visible, .journal-actions :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.journal-envelope, li, .journal-actions :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		dl { border-color: ButtonBorder; }
		.journal-envelope, dt, .journal-warning { color: CanvasText; }
		.journal-actions :global(button.sj-btn:disabled) { color: GrayText; border-color: GrayText; }
		p:focus-visible, .journal-actions :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>

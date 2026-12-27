<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	const tiers = ['low', 'medium', 'high'] as const;
	const actions = ['quarantine', 'block', 'notify'] as const;
	const badge = { quarantine: 'warning', block: 'danger', notify: 'info' } as const;

	export interface MailTransportRuleDlpHit {
		/** Opaque review key. Never displayed or used in DOM attributes. */
		id: string;
		/** Display name from policy configuration. Never supply message content. */
		policyName: string;
		matchCount: number;
		confidence: (typeof tiers)[number];
		action: (typeof actions)[number];
	}

	export interface MailTransportRuleDlpReport {
		/** One authorized snapshot of up to 200 hits, already classified by the caller. */
		hits: readonly MailTransportRuleDlpHit[];
	}

	function readHits(report: MailTransportRuleDlpReport | null) {
		const hits = report?.hits;
		if (!Array.isArray(hits) || hits.length > 200) return null;
		const ids = new SvelteSet<string>();
		const rows: MailTransportRuleDlpHit[] = [];
		for (const hit of hits) {
			if (typeof hit?.id !== 'string' || !/^[a-zA-Z0-9._:-]{1,128}$/.test(hit.id)
				|| ids.has(hit.id) || typeof hit.policyName !== 'string' || hit.policyName.length > 256
				|| !Number.isSafeInteger(hit.matchCount) || hit.matchCount < 1
				|| !tiers.includes(hit.confidence) || !actions.includes(hit.action)) return null;
			const policyName = hit.policyName.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
			if (!policyName) return null;
			ids.add(hit.id);
			// Project only approved metadata. Never copy the source object or classifier evidence.
			const { id, matchCount, confidence, action } = hit;
			rows.push({ id, policyName, matchCount, confidence, action });
		}
		return rows;
	}

	const en = {
		title: 'Transport rule DLP hits',
		redacted: 'You can see match counts and confidence levels. Matched content is hidden.',
		unavailable: 'The DLP report is unavailable.', empty: 'No DLP policies matched.',
		matches: 'Matches', confidence: 'Confidence', low: 'Low', medium: 'Medium', high: 'High',
		quarantine: 'Quarantine', block: 'Block', notify: 'Notify',
		review: 'Review quarantine', opening: 'Opening quarantine…',
		failed: 'Could not open quarantine. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '邮件传输规则 DLP 命中记录',
			redacted: '您可以查看匹配次数和置信度。匹配内容已隐藏。',
			unavailable: 'DLP 报告暂不可用。', empty: '没有命中任何 DLP 策略。',
			matches: '匹配次数', confidence: '置信度', low: '低', medium: '中', high: '高',
			quarantine: '隔离', block: '阻止', notify: '通知',
			review: '查看隔离邮件', opening: '正在打开隔离邮件…', failed: '无法打开隔离邮件，请您重试。'
		},
		de: {
			title: 'DLP-Treffer bei Transportregeln',
			redacted: 'Sie sehen die Trefferzahl und die Konfidenzstufe. Die erkannten Inhalte bleiben verborgen.',
			unavailable: 'Der DLP-Bericht ist nicht verfügbar.', empty: 'Keine DLP-Richtlinie hat einen Treffer gemeldet.',
			matches: 'Treffer', confidence: 'Konfidenz', low: 'Niedrig', medium: 'Mittel', high: 'Hoch',
			quarantine: 'Quarantäne', block: 'Blockieren', notify: 'Benachrichtigen',
			review: 'Quarantäne prüfen', opening: 'Quarantäne wird geöffnet…',
			failed: 'Die Quarantäne konnte nicht geöffnet werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Badge, Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onReviewQuarantine }: {
		report: MailTransportRuleDlpReport | null;
		/** Open the parent-owned review. This panel cannot release or mutate messages. */
		onReviewQuarantine?: (hitId: string) => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	// Keep pending IDs across valid refreshes only while the same reviewer is available.
	const snapshot = $derived({ rows: readHits(report), failed: new SvelteSet<string>() });
	const rows = $derived(snapshot.rows);
	const pending = new SvelteMap<string, symbol>();
	let reviewHandler: typeof onReviewQuarantine;
	let focusedId = $state<string | null>(null);
	let heading: HTMLHeadingElement;

	function canReview(hit: MailTransportRuleDlpHit) {
		return hit.action === 'quarantine' && typeof onReviewQuarantine === 'function';
	}

	$effect.pre(() => {
		if (!rows || reviewHandler !== onReviewQuarantine) {
			pending.clear();
			snapshot.failed.clear();
		}
		reviewHandler = onReviewQuarantine;
	});

	$effect.pre(() => {
		if (focusedId !== null && !rows?.some(hit => hit.id === focusedId && canReview(hit))) {
			focusedId = null;
			heading.focus();
		}
	});

	async function review(hit: MailTransportRuleDlpHit) {
		if (!rows?.includes(hit) || !canReview(hit) || !onReviewQuarantine || pending.has(hit.id)) return;
		const { failed } = snapshot;
		const token = Symbol();
		pending.set(hit.id, token);
		failed.delete(hit.id);
		try {
			await onReviewQuarantine(hit.id);
		} catch {
			if (pending.get(hit.id) === token) failed.add(hit.id);
		} finally {
			if (pending.get(hit.id) === token) pending.delete(hit.id);
		}
	}
</script>

<section class="panel" lang={$locale} aria-labelledby="{uid}-title">
	<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
	<p role="status" aria-atomic="true">
		{#if rows?.length === 0}{copy.empty}
		{:else if rows?.some(hit => canReview(hit) && pending.has(hit.id))}{copy.opening}{/if}
	</p>
	{#if !rows}
		<p role="alert">{copy.unavailable}</p>
	{:else if rows.length}
		<p>{copy.redacted}</p>
		<ul>
			{#each rows as hit, index (hit.id)}
				{@const label = `${uid}-policy-${index}`}
				{@const busy = pending.has(hit.id)}
				<li>
					<div class="details">
						<header>
							<h3 id={label}><bdi dir="auto">{hit.policyName}</bdi></h3>
							<Badge dot variant={badge[hit.action]} label={copy[hit.action]} />
						</header>
						<dl>
							<div><dt>{copy.matches}</dt><dd>{numbers.format(hit.matchCount)}</dd></div>
							<div><dt>{copy.confidence}</dt><dd>{copy[hit.confidence]}</dd></div>
						</dl>
					</div>
					{#if canReview(hit)}
						<div class="review">
							<Button variant="secondary" aria-labelledby="{label}-review {label}"
								aria-disabled={busy} aria-busy={busy}
								onfocus={() => focusedId = hit.id} onblur={() => focusedId = null}
								onclick={() => void review(hit)}>
								<span id="{label}-review">{copy.review}</span>
							</Button>
							{#if snapshot.failed.has(hit.id)}
								<p role="alert">{copy.failed}</p>
							{/if}
						</div>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	.panel {
		min-width: 0;
		padding: var(--space-5);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, h3, p, ul, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
	dt, p { color: var(--text-secondary); }
	p[role="status"]:empty { position: absolute; }
	p[role="alert"] { color: var(--danger-fg); }
	ul { list-style: none; padding: 0; }
	li, header, dl, dl div {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	li {
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-3);
		justify-content: space-between;
	}
	.panel, .details, .review {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	dl { column-gap: var(--space-5); }
	dd { font-weight: var(--weight-semibold); font-variant-numeric: tabular-nums; }
	.details header > :global(span), .review :global(button) {
		height: auto;
		white-space: normal;
		max-width: 100%;
		padding-block: var(--space-1);
		font-size: var(--text-sm);
	}
	.review :global(button) {
		min-height: var(--control-height);
		overflow-wrap: anywhere;
		justify-self: start;
	}
	.review :global(button[aria-disabled="true"]) { cursor: wait; color: var(--text-secondary); }

	@media (pointer: coarse), (max-width: 767px) {
		.review :global(button) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.review :global(button[aria-disabled="true"]:hover) {
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus-visible, .review :global(button:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.panel, .review :global(button) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		li { border-color: ButtonBorder; }
		.review :global(button[aria-disabled="true"]), .review :global(button[aria-disabled="true"]:hover) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus-visible, .review :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>

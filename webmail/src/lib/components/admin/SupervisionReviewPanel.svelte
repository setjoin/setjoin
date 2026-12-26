<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	const dispositions = ['Approve', 'Escalate', 'Flag'] as const;
	export type SupervisionDisposition = (typeof dispositions)[number];

	export interface SupervisionReviewItem {
		/** Opaque queue key. Never displayed or used as a DOM identifier. */
		id: string;
		sender?: string | null;
		recipient?: string | null;
		sampled?: boolean;
		lexiconHit?: boolean;
		/** Resolved by the caller, including aliases and blind recipients. */
		conflictOfInterest: boolean | null;
		legalHold: boolean | null;
	}

	const messages = {
		en: {
			title: 'Supervision review queue', message: 'Message',
			sender: 'Sender', recipient: 'Recipient', redacted: 'Redacted',
			sampled: 'Random sample', lexiconHit: 'Keyword match', hold: 'Legal hold',
			conflict: 'Conflict of interest. Another reviewer must review this message.',
			unknown: 'Review eligibility or hold status is unknown.', readOnly: 'Read only',
			Approve: 'Approve', Escalate: 'Escalate', Flag: 'Flag',
			loading: 'Loading the review queue…', empty: 'No messages are waiting for review.',
			error: 'Could not load the review queue.', unavailable: 'Review queue unavailable.',
			pending: 'Submitting decision…', sent: 'Decision submitted. Refresh to check the status.',
			failed: 'Decision unconfirmed. Refresh the queue before trying again.',
			refresh: 'Refresh the queue to check this message before reviewing it again.'
		},
		zh: {
			title: '监督审核队列', message: '邮件',
			sender: '发件人', recipient: '收件人', redacted: '已隐去',
			sampled: '随机抽样', lexiconHit: '关键词匹配', hold: '法律保留',
			conflict: '存在利益冲突，须由其他审核人审核此邮件。',
			unknown: '审核资格或保留状态未知。', readOnly: '只读',
			Approve: '批准', Escalate: '上报', Flag: '标记',
			loading: '正在加载审核队列…', empty: '没有待审核的邮件。',
			error: '无法加载审核队列。', unavailable: '审核队列不可用。',
			pending: '正在提交审核决定…', sent: '已提交审核决定，请刷新以查看状态。',
			failed: '审核决定尚未确认，请刷新队列后再试。',
			refresh: '请刷新队列，确认邮件状态后再审核。'
		},
		de: {
			title: 'Warteschlange für die Aufsichtsprüfung', message: 'Nachricht',
			sender: 'Absender', recipient: 'Empfänger', redacted: 'Geschwärzt',
			sampled: 'Stichprobe', lexiconHit: 'Schlüsselworttreffer', hold: 'Rechtliche Aufbewahrungspflicht',
			conflict: 'Interessenkonflikt. Eine andere Person muss diese Nachricht prüfen.',
			unknown: 'Prüfberechtigung oder Aufbewahrungsstatus unbekannt.', readOnly: 'Schreibgeschützt',
			Approve: 'Genehmigen', Escalate: 'Eskalieren', Flag: 'Markieren',
			loading: 'Warteschlange wird geladen…', empty: 'Keine Nachrichten zur Prüfung.',
			error: 'Die Warteschlange konnte nicht geladen werden.', unavailable: 'Warteschlange nicht verfügbar.',
			pending: 'Entscheidung wird übermittelt…', sent: 'Entscheidung übermittelt. Aktualisieren Sie den Status.',
			failed: 'Entscheidung unbestätigt. Aktualisieren Sie die Warteschlange vor einem erneuten Versuch.',
			refresh: 'Aktualisieren Sie die Warteschlange vor einer erneuten Prüfung.'
		}
	} satisfies Record<Locale, Record<SupervisionDisposition, string> & Record<string, string>>;

	// Reveal at most two initials. Display names, lists and malformed input stay redacted.
	function masked(address: string | null | undefined, redacted: string) {
		if (typeof address !== 'string' || address.length > 254) return redacted;
		const match = /^([a-z0-9])[a-z0-9._+-]*@([a-z0-9])[a-z0-9-]*(?:\.[a-z0-9-]+)+$/i.exec(address);
		return match ? `${match[1]}•••@${match[2]}•••` : redacted;
	}

	function validPage(items?: readonly SupervisionReviewItem[] | null): items is readonly SupervisionReviewItem[] {
		if (!Array.isArray(items) || items.length > 200) return false;
		for (const item of items) {
			if (typeof item?.id !== 'string' || !item.id || item.id.length > 128 || item.id.trim() !== item.id) return false;
		}
		return new SvelteSet(items.map(item => item.id)).size === items.length;
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	interface Props {
		/** Up to 200 authorized items with unique keys of at most 128 characters.
		 * Replace the page after a decision or session change. */
		items?: readonly SupervisionReviewItem[] | null;
		loading?: boolean;
		error?: boolean | string | null;
		onDisposition?: (id: string, disposition: SupervisionDisposition) => void | Promise<void>;
	}

	let { items, loading = false, error = null, onDisposition }: Props = $props();
	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const failed = $derived(error !== null && error !== false);
	const queue = $derived(!failed && loading === false && validPage(items)
		? { items, results: new SvelteMap<string, 'sent' | 'failed' | 'refresh'>() }
		: null);
	const pending = new SvelteSet<string>();

	function blocker(item: SupervisionReviewItem) {
		if (item.conflictOfInterest === true) return 'conflict';
		if (item.conflictOfInterest !== false || typeof item.legalHold !== 'boolean') return 'unknown';
		if (typeof onDisposition !== 'function') return 'readOnly';
		if (pending.has(item.id)) return 'pending';
		return queue?.results.get(item.id);
	}

	async function submit(item: SupervisionReviewItem, disposition: SupervisionDisposition) {
		if (!queue?.items.includes(item) || !onDisposition || blocker(item)) return;
		const { results } = queue;
		const { id } = item;
		pending.add(id);
		try {
			await onDisposition(id, disposition);
			results.set(id, 'sent');
		} catch {
			// A rejected request may still have committed. Wait for a fresh page.
			results.set(id, 'failed');
		} finally {
			// A page loaded mid-request cannot confirm the outcome for the same key.
			if (queue && queue.results !== results && queue.items.some(entry => entry.id === id)) {
				queue.results.set(id, 'refresh');
			}
			pending.delete(id);
		}
	}
</script>

<section class="card panel" aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">{copy.title}</h2>
	{#if failed}
		<p role="alert">{copy.error}</p>
	{:else if loading}
		<ListSkeleton rows={3} label={copy.loading} />
	{:else if !queue}
		<p role="status">{copy.unavailable}</p>
	{:else if queue.items.length === 0}
		<p role="status">{copy.empty}</p>
	{:else}
		<ul>
			{#each queue.items as item, index (item.id)}
				{@const row = `${uid}-message-${index}`}
				{@const reason = blocker(item)}
				<li>
					<div class="details">
						<header>
							<h3 id={row}>{copy.message} {index + 1}</h3>
							{#if item.sampled === true}<span>{copy.sampled}</span>{/if}
							{#if item.lexiconHit === true}<span>{copy.lexiconHit}</span>{/if}
							{#if item.legalHold === true}
								<span class="hold">
									<Icon name="Lock" size={16} strokeWidth={1.75} aria-hidden="true" />
									{copy.hold}
								</span>
							{/if}
						</header>
						<dl>
							<div><dt>{copy.sender}</dt><dd><bdi>{masked(item.sender, copy.redacted)}</bdi></dd></div>
							<div><dt>{copy.recipient}</dt><dd><bdi>{masked(item.recipient, copy.redacted)}</bdi></dd></div>
						</dl>
						{#if reason}
							<p id="{row}-status" role={reason === 'failed' ? 'alert' : 'status'}>{copy[reason]}</p>
						{/if}
					</div>
					<div class="actions" role="group" aria-labelledby={row}>
						{#each dispositions as disposition (disposition)}
							<Button variant="secondary" disabled={!!reason}
								aria-describedby={reason ? `${row} ${row}-status` : row}
								onclick={() => void submit(item, disposition)}>
								{copy[disposition]}
							</Button>
						{/each}
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	.panel {
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, h3, p, ul, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); margin-bottom: var(--space-3); }
	h3 { font-size: var(--text-lg); }
	ul { list-style: none; padding: 0; }
	li, header, dl, dl div, .actions, .hold {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	li {
		justify-content: space-between;
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-3);
		gap: var(--space-3);
	}
	.details { display: grid; gap: var(--space-2); }
	header span {
		border-radius: var(--radius-sm);
		padding: var(--space-1) var(--space-2);
		background: var(--surface-sunken);
	}
	.hold { background: var(--warning-bg); font-weight: var(--weight-medium); }
	dl { column-gap: var(--space-4); }
	dt, p { color: var(--text-secondary); }
	dd { font-family: var(--font-mono); }
	p[role="alert"] { color: var(--danger-fg); }
	.actions :global(button) {
		height: auto;
		min-height: var(--control-height);
		white-space: normal;
	}
	.actions :global(button:focus-visible) { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		.actions :global(button) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.panel, header span, .actions :global(button) { border: 1px solid ButtonBorder; }
		li { border-color: ButtonBorder; }
		.actions :global(button:disabled) { color: GrayText; border-color: GrayText; opacity: 1; }
		.actions :global(button:focus-visible) { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>

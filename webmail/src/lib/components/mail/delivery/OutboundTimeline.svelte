<svelte:options runes={true} />
<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import type { Recipient, Attempt } from '$lib/types/delivery';
	import Icon from '$lib/components/Icon.svelte';
	import { formatRelativeTime, locale, t } from '$lib/i18n';

	type IconName = ComponentProps<typeof Icon>['name'];

	let { recipients, overallStatus }: { recipients: Recipient[]; overallStatus?: string } = $props();

	// Use the occurrence within each address or attempt number. An unrelated
	// recipient moving earlier in the list must not take over an open disclosure.
	function keyedRows<T>(items: T[], identify: (item: T) => string | number) {
		const counts: Record<string, number> = Object.create(null);
		return items.map((item) => {
			const id = identify(item);
			const occurrence = counts[id] ?? 0;
			counts[id] = occurrence + 1;
			return { key: `${occurrence}:${id}`, item };
		});
	}

	const rows = $derived(keyedRows(recipients, (r) => r.email));
	const hasHistory = $derived.by(() => {
		const byAddress: Record<string, boolean> = Object.create(null);
		for (const r of recipients) {
			if (r.attempts.length) byAddress[r.email] = true;
		}
		return byAddress;
	});

	// Older traces defaulted a second copy to queued after consuming the
	// address history. Neither an unattempted send nor a success follows from that.
	function displayStatus(r: Recipient): string | null {
		if (r.status === 'queued' && (hasHistory[r.email] || overallStatus === 'delivered' ||
			overallStatus === 'bounced' || overallStatus === 'uncertain')) return null;
		if (r.status === 'deferred' && overallStatus === 'uncertain') return null;
		return r.status;
	}

	// D-D5: auto-expand the first bounce once, then respect the user's choice.
	let openKey = $state<string | null>();
	$effect(() => {
		if (openKey === undefined) {
			openKey = rows.find(({ item }) => item.status === 'bounced')?.key ?? null;
		} else if (openKey !== null && !rows.some(({ key }) => key === openKey)) {
			openKey = null;
		}
	});

	// ── D-D3 chip taxonomy: icon + WORD + colour. The WORD is the colour-blind guarantee. ──
	type ChipMeta = { cls: string; icon: IconName; label: string };
	function chipMeta(status: string | null): ChipMeta {
		switch (status) {
			case null:
				return { cls: 'chip--neutral', icon: 'CircleDashed', label: t('admin.queue.unknown') };
			case 'delivered':
				return { cls: 'chip--ok', icon: 'CheckCheck', label: t('delivery.outbound.status.delivered') };
			case 'bounced':
				return { cls: 'chip--bad', icon: 'XCircle', label: t('delivery.outbound.status.bounced') };
			case 'deferred':
				return { cls: 'chip--warn', icon: 'Clock', label: t('delivery.outbound.status.deferred') };
			case 'uncertain':
				return { cls: 'chip--warn', icon: 'AlertTriangle', label: t('admin.device_review.unconfirmed') };
			case 'queued':
				return { cls: 'chip--info', icon: 'Clock', label: t('delivery.outbound.status.queued') };
			default:
				// Unknown queue states stay visible verbatim instead of crashing or inventing a label.
				return { cls: 'chip--info', icon: 'Clock', label: status };
		}
	}

	// ── Relative time via the app's i18n util (never a raw timestamp). ──
	// Returns a human "{rel}" fragment for an ISO string relative to now (past or future).
	function relParts(iso: string | null): { rel: string; future: boolean } | null {
		void $locale;
		if (!iso) return null;
		const t = Date.parse(iso);
		if (Number.isNaN(t)) return null;
		const diffMs = t - Date.now(); // >0 future, <0 past
		const future = diffMs > 0;
		const absSec = Math.round(Math.abs(diffMs) / 1000);
		let value: number;
		let unit: Intl.RelativeTimeFormatUnit;
		if (absSec < 60) {
			value = absSec;
			unit = 'second';
		} else if (absSec < 3600) {
			value = Math.round(absSec / 60);
			unit = 'minute';
		} else if (absSec < 86400) {
			value = Math.round(absSec / 3600);
			unit = 'hour';
		} else {
			value = Math.round(absSec / 86400);
			unit = 'day';
		}
		// Intl.RelativeTimeFormat: negative => past ("2 minutes ago"), positive => future ("in 8 minutes").
		const rel = formatRelativeTime(future ? value : -value, unit);
		return { rel, future };
	}

	function deliveredWhen(iso: string | null): string {
		const p = relParts(iso);
		return p ? t('delivery.outbound.delivered', { when: p.rel }) : t('delivery.outbound.time_unknown');
	}

	function codeText(code: number | null, text: string | null): string {
		const parts: string[] = [];
		if (code != null) parts.push(String(code));
		if (text) parts.push(text);
		return parts.join(' ');
	}

	// An address can appear again without a separate attempt history.
	function deferredWhen(r: Recipient): string {
		const p = relParts(r.nextAttemptAt);
		const attemptNo = r.attempts.at(-1)?.n;
		if (attemptNo === undefined) return p?.future ? p.rel : '';
		if (p && p.future) return t('delivery.outbound.next_attempt', { rel: p.rel, n: String(attemptNo) });
		if (p && !p.future) return t('delivery.outbound.retrying_now', { n: String(attemptNo) });
		return t('delivery.outbound.retrying_attempt', { n: String(attemptNo) });
	}

	// An uncertain position can carry history from a different copy of the address.
	function subText(r: Recipient): string {
		switch (r.status) {
			case 'queued':
				return t('delivery.outbound.waiting_to_send');
			case 'uncertain':
				return t('admin.trace_review.event_held');
			default:
				return r.status;
		}
	}

	// ── Truthful aria-label, built by OMITTING null clauses (D-D8). ──
	function ariaLabel(r: Recipient, i: number, n: number, status: string | null, label: string): string {
		const parts: string[] = [
			t('delivery.outbound.recipient_of', { index: String(i + 1), count: String(n) }),
			r.email,
			label,
		];
		switch (status) {
			case 'delivered':
				if (r.mxHost) parts.push(t('delivery.outbound.to_host', { mx: r.mxHost }));
				if (r.lastSmtpCode != null) parts.push(t('delivery.outbound.smtp_code', { code: String(r.lastSmtpCode) }));
				break;
			case 'bounced':
				if (r.mxHost) parts.push(t('delivery.outbound.rejected_by', { mx: r.mxHost }));
				if (r.lastSmtpCode != null) parts.push(t('delivery.outbound.smtp_code', { code: String(r.lastSmtpCode) }));
				if (r.lastSmtpText) parts.push(r.lastSmtpText);
				break;
			case 'deferred': {
				const when = deferredWhen(r);
				if (when) parts.push(when);
				if (r.lastSmtpCode != null) parts.push(t('delivery.outbound.smtp_code', { code: String(r.lastSmtpCode) }));
				break;
			}
			case 'uncertain':
				parts.push(subText(r));
				break;
			case 'queued':
				parts.push(t('delivery.outbound.not_yet_attempted'));
				break;
		}
		return parts.join(', ');
	}

	// ── Per-attempt expanded value: "{rel} · {mx} · {TLS?} · {code} {text}" (D-D6). ──
	function attemptValue(a: Attempt): { when: string; mx: string | null; tls: boolean; codeText: string } {
		return {
			when: relParts(a.at)?.rel ?? t('delivery.outbound.time_unknown'),
			mx: a.mxHost,
			tls: a.tls,
			codeText: codeText(a.smtpCode, a.smtpText),
		};
	}

	function toggle(key: string) {
		openKey = openKey === key ? null : key;
	}

	const n = $derived(recipients.length);
</script>

<ol class="rcpts" role="list">
	{#each rows as { key, item: r }, i (key)}
		{@const status = displayStatus(r)}
		{@const chip = chipMeta(status)}
		<li class="rcpt" class:rcpt--open={openKey === key}>
			<button
				type="button"
				class="rcpt__btn"
				aria-expanded={openKey === key}
				aria-label={ariaLabel(r, i, n, status, chip.label)}
				onclick={() => toggle(key)}
			>
				<span class="chip {chip.cls}">
					<Icon name={chip.icon} size={14} class="chip__ic" />
					<span class="chip__word">{chip.label}</span>
				</span>
				<span class="rcpt__main">
					<span class="rcpt__email">{r.email}</span>
					<span class="rcpt__sub">
						{#if status === 'delivered'}
							<!-- D-D11: no {code} inline on the happy path -->
							{#if r.mxHost}
								{t('delivery.outbound.to_prefix')} <span class="mx">{r.mxHost}</span> · {deliveredWhen(r.deliveredAt)}
							{:else}
								{deliveredWhen(r.deliveredAt)}
							{/if}
						{:else if status === 'bounced'}
							{#if r.mxHost}
								{t('delivery.outbound.rejected_by_prefix')} <span class="mx">{r.mxHost}</span>{t('delivery.outbound.rejected_by_suffix')}
							{:else}
								{t('delivery.outbound.rejected')}
							{/if}
							{#if codeText(r.lastSmtpCode, r.lastSmtpText)} · <span class="rcpt__code">{codeText(r.lastSmtpCode, r.lastSmtpText)}</span>{/if}
						{:else if status === 'deferred'}
							{@const when = deferredWhen(r)}
							{@const code = codeText(r.lastSmtpCode, r.lastSmtpText)}
							{when}{#if code}{#if when} · {/if}<span class="rcpt__code">{code}</span>{/if}
						{:else if status !== null}
							{subText(r)}
						{/if}
					</span>
				</span>
				<span class="chev" aria-hidden="true">›</span>
			</button>
			{#if openKey === key}
				<div class="rcpt__detail">
					{#if r.attempts.length === 0}
						<p class="att__empty">{status === 'queued' ? t('delivery.outbound.no_attempts') : t('admin.trace_review.details_missing')}</p>
					{:else}
						<div class="att">
							{#each keyedRows(r.attempts, (attempt) => attempt.n) as { key: attemptKey, item: a }, ai (attemptKey)}
								{@const v = attemptValue(a)}
								{#if ai > 0}<span class="att__sep" aria-hidden="true"></span>{/if}
								<span class="att__n">{t('delivery.outbound.attempt', { n: String(a.n) })}</span>
								<span class="att__v">
									{v.when}{#if v.mx} · <span class="mono">{v.mx}</span>{/if}{#if v.tls} · TLS{/if}{#if v.codeText} · <span class="mono">{v.codeText}</span>{/if}
								</span>
							{/each}
						</div>
					{/if}
				</div>
			{/if}
		</li>
	{/each}
</ol>

<style>
	.rcpts {
		list-style: none;
		margin: 0;
		padding: 0;
	}

	.rcpt {
		border-bottom: 1px solid var(--border-subtle);
	}

	.rcpt__btn {
		all: unset;
		cursor: pointer;
		display: flex;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-3) var(--space-2);
		width: 100%;
		box-sizing: border-box;
	}

	.rcpt__btn:hover {
		background: var(--surface-hover);
		border-radius: var(--radius-sm);
	}

	.rcpt__btn:focus-visible {
		box-shadow: var(--focus-ring);
		border-radius: var(--radius-sm);
	}

	/* Fixed-width chip column (104px structural constant) so emails left-align.
	   The chip WORD never truncates — it is the colour-blind guarantee. */
	.chip {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		flex: none;
		width: 104px; /* structural constant — fixed chip column, no token */
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
	}

	.chip :global(.chip__ic) {
		flex: none;
	}

	.chip__word {
		white-space: nowrap; /* never truncate the word */
	}

	.chip--ok {
		color: var(--success-fg);
	}
	.chip--warn {
		color: var(--warning-fg);
	}
	.chip--bad {
		color: var(--danger-fg);
	}
	.chip--info {
		color: var(--info-fg);
	}
	.chip--neutral {
		color: var(--text-secondary);
	}

	.rcpt__main {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: 2px; /* tight 2px stack — structural, no token */
	}

	.rcpt__email {
		font-size: var(--text-sm);
		color: var(--text-primary);
		font-weight: var(--weight-medium);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.rcpt__sub {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.rcpt__sub .mx {
		font-family: var(--font-mono);
		color: var(--text-primary);
	}

	.rcpt__code {
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}

	.chev {
		color: var(--text-caption);
		font-size: var(--text-xs);
		flex: none;
		transition: transform var(--duration-fast) var(--ease-out);
	}

	.rcpt--open .chev {
		transform: rotate(90deg);
	}

	/* Expanded attempt history */
	.rcpt__detail {
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		margin: 0 var(--space-2) var(--space-3);
		padding: var(--space-3);
	}

	.att {
		display: grid;
		grid-template-columns: 64px 1fr; /* "attempt {n}" / value — 64px structural constant */
		gap: var(--space-2) var(--space-3);
		font-size: var(--text-xs);
	}

	.att__n {
		font-family: var(--font-mono);
		color: var(--text-secondary);
	}

	.att__v {
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}

	.att__v .mono {
		font-family: var(--font-mono);
	}

	.att__sep {
		grid-column: 1 / -1;
		border-top: 1px dashed var(--border-default);
		margin: 2px 0; /* hairline gap — structural */
	}

	.att__empty {
		margin: 0;
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
</style>

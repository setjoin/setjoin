<svelte:options runes={true} />

<script lang="ts">
	import { Badge } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import OutboundTimeline from '$lib/components/mail/delivery/OutboundTimeline.svelte';
	import type { TraceEvent, TraceRecord, TraceTimeline } from '$lib/admin/client';
	import { t } from '$lib/i18n';

	let { timeline, record = null }: { timeline: TraceTimeline; record?: TraceRecord | null } = $props();

	const dateTimeFormatter = new Intl.DateTimeFormat(undefined, {
		year: 'numeric',
		month: 'short',
		day: '2-digit',
		hour: '2-digit',
		minute: '2-digit',
	});

	function fmtDate(iso: string): string {
		const ms = Date.parse(iso);
		return Number.isFinite(ms) ? dateTimeFormatter.format(ms) : '—';
	}

	type EventVariant = 'success' | 'info' | 'danger' | 'warning' | 'neutral';

	function eventVariant(ev: string): EventVariant {
		switch (ev) {
			case 'delivered': return 'success';
			case 'received': return 'info';
			case 'bounced': return 'danger';
			case 'deferred': return 'warning';
			case 'queued': return 'warning';
			default: return 'neutral';
		}
	}

	type IconName =
		| 'MailCheck'
		| 'Inbox'
		| 'MailMinus'
		| 'Clock'
		| 'ShieldAlert'
		| 'Archive'
		| 'ShieldBan'
		| 'Route'
		| 'Mail';

	function eventIcon(ev: string): IconName {
		switch (ev) {
			case 'delivered': return 'MailCheck';
			case 'received': return 'Inbox';
			case 'bounced': return 'MailMinus';
			case 'deferred': return 'Clock';
			case 'queued': return 'Clock';
			case 'spam_filtered': return 'ShieldAlert';
			case 'quarantined': return 'ShieldBan';
			case 'archived': return 'Archive';
			case 'rule_applied': return 'Route';
			default: return 'Mail';
		}
	}

	type DotColor = string;

	function eventDotColor(ev: string): DotColor {
		switch (ev) {
			case 'delivered': return 'var(--success-solid)';
			case 'received': return 'var(--info-solid)';
			case 'bounced': return 'var(--danger-solid)';
			case 'deferred':
			case 'queued': return 'var(--warning-solid)';
			default: return 'var(--text-tertiary)';
		}
	}

	function queueStatusVariant(status: string): EventVariant {
		switch (status) {
			case 'delivered': return 'success';
			case 'bounced':
			case 'failed': return 'danger';
			case 'queued':
			case 'pending':
			case 'deferred': return 'warning';
			default: return 'neutral';
		}
	}

	function eventKey(ev: TraceEvent, index: number): string {
		return [ev.occurredAt, ev.event, ev.fromAddr ?? '', ev.rcptAddr ?? '', ev.remoteHost ?? '', index].join('|');
	}

	function isRecord(value: unknown): value is Record<string, unknown> {
		return typeof value === 'object' && value !== null && !Array.isArray(value);
	}

	function reportedReason(details: unknown): string | null {
		if (typeof details === 'string') {
			const text = details.trim();
			return text === '' ? null : text;
		}
		if (!isRecord(details)) return null;
		for (const key of ['reason', 'error', 'message']) {
			const value = details[key];
			if (typeof value === 'string' && value.trim() !== '') return value.trim();
		}
		return null;
	}

	function hasDetails(details: unknown): boolean {
		return details !== null && details !== undefined && details !== '';
	}

	function formatDetails(details: unknown): string {
		if (typeof details === 'string') return details;
		try {
			return JSON.stringify(details, null, 2) ?? '';
		} catch {
			return String(details);
		}
	}

	let reason = $derived(record ? reportedReason(record.details) : null);
</script>

<div class='dtd'>
	{#if record}
		<section class='dtd-lead' aria-label={t('admin.trace_review.selected_event')}>
			<div class='dtd-lead-head'>
				<p class='dtd-section-label'>{t('admin.trace_review.selected_event')}</p>
				<Badge variant={eventVariant(record.event)} label={record.event} />
			</div>
			<dl class='dtd-lead-grid'>
				<div class='dtd-lead-item'>
					<dt>{t('admin.trace_review.event_result')}</dt>
					<dd>{record.event || '—'}</dd>
				</div>
				<div class='dtd-lead-item'>
					<dt>{t('admin.trace_review.event_time')}</dt>
					<dd>{fmtDate(record.occurredAt)}</dd>
				</div>
				<div class='dtd-lead-item'>
					<dt>{t('admin.trace_review.from_label')}</dt>
					<dd class='dtd-mono dtd-break'>{record.fromAddr || '—'}</dd>
				</div>
				<div class='dtd-lead-item'>
					<dt>{t('admin.trace_review.to_label')}</dt>
					<dd class='dtd-mono dtd-break'>{record.rcptAddr || '—'}</dd>
				</div>
				<div class='dtd-lead-item dtd-lead-wide'>
					<dt>{t('admin.trace_review.message_id')}</dt>
					<dd class='dtd-mono dtd-break'>{record.messageId || '—'}</dd>
				</div>
			</dl>
			<p class='dtd-reason'>
				<span class='dtd-reason-label'>{t('admin.trace_review.reported_reason')}:</span>
				{#if reason}<span class='dtd-break'>{reason}</span>{:else}<span>{t('admin.trace_review.no_reason_reported')}</span>{/if}
			</p>
			{#if hasDetails(record.details)}
				<details class='dtd-details'>
					<summary>{t('admin.trace_review.returned_details')}</summary>
					<pre class='dtd-details-text'>{formatDetails(record.details)}</pre>
				</details>
			{:else}
				<p class='dtd-missing'>{t('admin.trace_review.details_missing')}</p>
			{/if}
		</section>
	{/if}

	{#if timeline.events.length === 0}
		<p class='dtd-empty'>No delivery events recorded for this message.</p>
	{:else}
		<ol class='dtd-timeline' aria-label='Delivery timeline'>
			{#each timeline.events as ev, index (eventKey(ev, index))}
				<li class='dtd-event'>
					<span class='dtd-dot' style='background: {eventDotColor(ev.event)}' aria-hidden='true'>
						<Icon name={eventIcon(ev.event)} size={12} />
					</span>
					<div class='dtd-event-body'>
						<div class='dtd-event-head'>
							<Badge variant={eventVariant(ev.event)} label={ev.event} />
							<span class='dtd-ts'>{fmtDate(ev.occurredAt)}</span>
						</div>
						<div class='dtd-event-meta'>
							<span class='dtd-meta'>{t('admin.trace_review.from_label')}: <span class='dtd-mono dtd-break'>{ev.fromAddr || '—'}</span></span>
							<span class='dtd-meta'>{t('admin.trace_review.to_label')}: <span class='dtd-mono dtd-break'>{ev.rcptAddr || '—'}</span></span>
							{#if ev.remoteHost}<span class='dtd-meta dtd-mono dtd-host dtd-break'>{ev.remoteHost}</span>{/if}
						</div>
						{#if hasDetails(ev.details)}
							<details class='dtd-details'>
								<summary>{t('admin.trace_review.returned_details')}</summary>
								<pre class='dtd-details-text'>{formatDetails(ev.details)}</pre>
							</details>
						{:else}
							<p class='dtd-missing'>{t('admin.trace_review.details_missing')}</p>
						{/if}
					</div>
				</li>
			{/each}
		</ol>
	{/if}

	<section class='dtd-message' aria-label={t('admin.trace_review.message_level_status')}>
		<p class='dtd-section-label'>{t('admin.trace_review.message_level_status')}</p>
		<p class='dtd-status-line'>
			<span class='dtd-status-label'>{t('admin.trace_review.overall_status')}:</span>
			{#if timeline.overallStatus}
				<Badge variant={queueStatusVariant(timeline.overallStatus)} dot label={timeline.overallStatus} />
			{:else}
				<span>{t('admin.trace_review.not_reported')}</span>
			{/if}
		</p>
		{#if timeline.queue}
			{@const q = timeline.queue}
			<p class='dtd-queue-label'>Live queue</p>
			<div class='dtd-queue-row'>
				<Badge variant={queueStatusVariant(q.status)} dot label={q.status} />
				<span class='dtd-queue-attempts'>{q.attemptCount} {q.attemptCount === 1 ? t('admin.trace_review.attempt') : t('admin.trace_review.attempts')}</span>
			</div>
			<p class='dtd-queue-next'>{t('admin.trace_review.next_attempt')}: {#if q.nextAttemptAt}<span class='dtd-mono'>{fmtDate(q.nextAttemptAt)}</span>{:else}<span>{t('admin.trace_review.not_reported')}</span>{/if}</p>
			{#if q.lastError}
				<p class='dtd-queue-err'>{t('admin.trace_review.last_error')}: <span class='dtd-break'>{q.lastError}</span></p>
			{:else}
				<p class='dtd-queue-next'>{t('admin.trace_review.last_error')}: <span>{t('admin.trace_review.not_reported')}</span></p>
			{/if}
		{:else}
			<p class='dtd-caveat'>{t('admin.trace_review.queue_absent')}</p>
		{/if}
	</section>

	{#if timeline.recipients && timeline.recipients.length > 0}
		<div class='dtd-recipients'>
			<p class='dtd-section-label'>Per-recipient delivery</p>
			<OutboundTimeline recipients={timeline.recipients} overallStatus={timeline.overallStatus} />
		</div>
	{:else if timeline.detailExpired}
		<p class='dtd-caveat'>Per-recipient delivery detail is no longer available (delivery history is kept for the configured retention window). Overall status is from the send queue.</p>
	{:else if timeline.multiRecipient}
		<p class='dtd-caveat'>Per-recipient delivery detail isn't available for this message.</p>
	{/if}

	<div class='dtd-caveats'>
		<p class='dtd-caveat'>Events older than ~30 days are pruned and may not appear.</p>
		<p class='dtd-caveat'>Bounce reason is best-effort text, not a remote SMTP response code.</p>
	</div>
</div>

<style>
	.dtd {
		padding: var(--space-3) var(--space-4) var(--space-2);
		min-width: 0;
	}

	.dtd-empty {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0 0 var(--space-2);
	}

	.dtd-lead {
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: var(--space-3);
		margin: 0 0 var(--space-3);
		background: var(--surface-card);
		min-width: 0;
	}

	.dtd-lead-head {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
		margin-bottom: var(--space-2);
	}

	.dtd-lead-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr));
		gap: var(--space-2) var(--space-3);
		margin: 0;
	}

	.dtd-lead-item {
		min-width: 0;
	}

	.dtd-lead-wide {
		grid-column: 1 / -1;
	}

	.dtd-lead-item dt {
		font-size: var(--text-2xs);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-tertiary);
	}

	.dtd-lead-item dd {
		margin: var(--space-1) 0 0;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.dtd-reason {
		margin: var(--space-2) 0 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.dtd-reason-label {
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.dtd-details {
		margin: var(--space-2) 0 0;
	}

	.dtd-details summary {
		cursor: pointer;
		font-size: var(--text-xs);
		color: var(--accent);
	}

	.dtd-details-text {
		margin: var(--space-2) 0 0;
		padding: var(--space-2);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		background: var(--surface-raised);
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-secondary);
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		word-break: break-word;
	}

	.dtd-missing {
		margin: var(--space-2) 0 0;
		font-size: var(--text-2xs);
		color: var(--text-tertiary);
	}

	.dtd-timeline {
		list-style: none;
		margin: 0 0 var(--space-3);
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.dtd-event {
		display: flex;
		gap: var(--space-2);
		align-items: flex-start;
		min-width: 0;
	}

	.dtd-dot {
		flex: none;
		width: var(--space-5);
		height: var(--space-5);
		border-radius: var(--radius-full);
		display: flex;
		align-items: center;
		justify-content: center;
		color: var(--text-inverse);
	}

	.dtd-event-body {
		flex: 1;
		min-width: 0;
	}

	.dtd-event-head {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}

	.dtd-ts {
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}

	.dtd-event-meta {
		display: flex;
		gap: var(--space-2);
		margin-top: var(--space-1);
		flex-wrap: wrap;
	}

	.dtd-meta {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		overflow-wrap: anywhere;
	}

	.dtd-mono {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.dtd-break {
		overflow-wrap: anywhere;
		word-break: break-word;
	}

	.dtd-host::before {
		content: 'via ';
		font-family: var(--font-sans);
		color: var(--text-tertiary);
	}

	.dtd-message {
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
		margin-bottom: var(--space-3);
		min-width: 0;
	}

	.dtd-status-line {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
		margin: 0 0 var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.dtd-status-label {
		color: var(--text-primary);
	}

	.dtd-section-label {
		font-size: var(--text-2xs);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-tertiary);
		margin: 0 0 var(--space-2);
	}

	.dtd-queue-label {
		font-size: var(--text-2xs);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-tertiary);
		margin: var(--space-2) 0 var(--space-1);
	}

	.dtd-queue-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		margin-bottom: var(--space-1);
		flex-wrap: wrap;
	}

	.dtd-queue-attempts {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.dtd-queue-next {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: var(--space-1) 0;
		overflow-wrap: anywhere;
	}

	.dtd-queue-err {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		margin: var(--space-1) 0;
		font-family: var(--font-mono);
		overflow-wrap: anywhere;
	}

	.dtd-recipients {
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
		margin-bottom: var(--space-3);
	}

	.dtd-caveats {
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-2);
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}

	.dtd-caveat {
		font-size: var(--text-2xs);
		color: var(--text-tertiary);
		margin: 0;
		overflow-wrap: anywhere;
	}

	@media (max-width: 480px) {
		.dtd-lead-grid {
			grid-template-columns: 1fr;
		}
	}

	@media (forced-colors: active) {
		.dtd-details summary:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: var(--space-1);
		}
	}
</style>

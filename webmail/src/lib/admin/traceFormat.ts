import { localeCode, t } from '$lib/i18n';

export const TRACE_EVENTS = [
	'received',
	'delivered',
	'bounced',
	'deferred',
	'spam_filtered',
	'rule_applied',
	'quarantined',
	'held',
	'archived',
	'expired',
] as const;

const EVENT_KEYS: Record<string, string> = {
	received: 'admin.trace_review.event_received',
	delivered: 'admin.trace_review.event_delivered',
	bounced: 'admin.trace_review.event_bounced',
	deferred: 'admin.trace_review.event_deferred',
	spam_filtered: 'admin.trace_review.event_spam_filtered',
	rule_applied: 'admin.trace_review.event_rule_applied',
	quarantined: 'admin.trace_review.event_quarantined',
	held: 'admin.trace_review.event_held',
	archived: 'admin.trace_review.event_archived',
	expired: 'admin.trace_review.event_expired',
	queued: 'admin.trace_review.event_queued',
	pending: 'admin.trace_review.event_pending',
	sending: 'admin.trace_review.event_sending',
	uncertain: 'admin.device_review.unconfirmed',
	failed: 'admin.trace_review.event_failed',
};

/** Localize known trace events; unknown machine values stay visible verbatim. */
export function traceEventLabel(event: string): string {
	return Object.hasOwn(EVENT_KEYS, event) ? t(EVENT_KEYS[event]) : event;
}

export type TraceEventVariant = 'success' | 'info' | 'danger' | 'warning' | 'neutral';

export function traceEventVariant(event: string): TraceEventVariant {
	switch (event) {
		case 'delivered':
			return 'success';
		case 'received':
			return 'info';
		case 'bounced':
			return 'danger';
		case 'deferred':
		case 'uncertain':
		case 'queued':
			return 'warning';
		case 'pending':
		case 'sending':
			return 'info';
		default:
			return 'neutral';
	}
}

/** Local date, 24h time with seconds and zone so same-minute events remain distinguishable. */
export function formatTraceDateTime(iso: string): string {
	const ms = Date.parse(iso);
	if (!Number.isFinite(ms)) return '—';
	try {
		return new Intl.DateTimeFormat(localeCode(), {
			year: 'numeric',
			month: 'short',
			day: '2-digit',
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit',
			hourCycle: 'h23',
			timeZoneName: 'short',
		}).format(ms);
	} catch {
		return '—';
	}
}

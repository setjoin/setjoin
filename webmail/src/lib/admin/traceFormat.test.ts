import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import { formatTraceDateTime, traceEventLabel, traceEventVariant } from './traceFormat';

afterEach(() => {
	setLocale('en');
});

describe('trace format helpers', () => {
	it('localizes known event labels and keeps unknown values visible', () => {
		setLocale('en');
		expect(traceEventLabel('delivered')).toBe('Delivered');
		setLocale('de');
		expect(traceEventLabel('delivered')).toBe('Zugestellt');
		setLocale('zh');
		expect(traceEventLabel('delivered')).toBe('已投递');
		expect(traceEventLabel('future_event')).toBe('future_event');
	});

	it('maps event badges consistently for list and timeline', () => {
		expect(traceEventVariant('delivered')).toBe('success');
		expect(traceEventVariant('received')).toBe('info');
		expect(traceEventVariant('bounced')).toBe('danger');
		expect(traceEventVariant('deferred')).toBe('warning');
		expect(traceEventVariant('queued')).toBe('warning');
		expect(traceEventVariant('future_event')).toBe('neutral');
	});

	it('formats date, 24h seconds and zone with the live locale, and marks invalid input', () => {
		const date = new Date(2026, 2, 15, 13, 4, 5).toISOString();
		setLocale('en');
		const english = formatTraceDateTime(date);
		expect(english).toContain('2026');
		expect(english).toContain('13:04:05');
		expect(english).toMatch(/UTC|GMT|[+-]\d{1,2}|[A-Z]{3,5}/);
		setLocale('de');
		const german = formatTraceDateTime(date);
		expect(german).toContain('13:04:05');
		expect(german).not.toBe(english);
		expect(formatTraceDateTime('not-a-date')).toBe('—');
	});
});

import { afterEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { setLocale, t } from '$lib/i18n';
import type { ThreatRow } from './threatView';
import { formatThreatTime } from './threatView';
import {
	filterThreatRowsByRisk,
	outcomeBadgeVariant,
	outcomeInterpretationKey,
	riskForOutcome,
	validateThreatCsv,
	type ThreatRiskFilter,
} from './threatReview';

// Independent oracle: the real auth_attempts.outcome CHECK constraint, not the
// threat page's own vocabulary. The explicit classification below is the
// operator-facing meaning: refusals/lockouts are high risk, CAPTCHA challenges
// are medium, and completed sign-ins are low.
const EXPECTED_RISK: Record<string, 'low' | 'medium' | 'high'> = {
	success: 'low',
	failure: 'high',
	captcha_needed: 'medium',
	threat_blocked: 'high',
	geo_blocked: 'high',
	lockout: 'high',
	spray_detected: 'high',
	rate_limited: 'high',
};

function sqlOutcomeValues(): string[] {
	const baseline = readFileSync(
		resolve(process.cwd(), '../sql/dbschema/V001__baseline.sql'),
		'utf8',
	);
	const matched = baseline.match(
		/CONSTRAINT auth_attempts_outcome_check CHECK \(\(outcome = ANY \(ARRAY\[(.*?)\]\)\)\)/,
	);
	if (!matched) throw new Error('auth_attempts_outcome_check not found');
	return Array.from(matched[1].matchAll(/'([^']+)'::text/g), (match) => match[1]).sort();
}

const outcomes = sqlOutcomeValues();

function attemptRow(outcome: string): ThreatRow {
	return {
		id: 1,
		view: 'attempts',
		occurredAt: '2026-08-02T00:00:00Z',
		sourceIp: '198.51.100.7',
		targetUsername: 'alice@test.local',
		protocol: 'imap',
		outcome,
		failureReason: null,
		geoCountry: null,
	};
}

afterEach(() => {
	setLocale('en');
});

describe('auth_attempts.outcome interpretation and risk filtering', () => {
	it('covers every real SQL outcome with a risk and a localized meaning', () => {
		expect(new Set(outcomes)).toEqual(new Set(Object.keys(EXPECTED_RISK)));
	});

	it.each(outcomes)('classifies and localizes real outcome %s', (outcome) => {
		const risk = EXPECTED_RISK[outcome];
		expect(riskForOutcome(outcome)).toBe(risk);
		expect(outcomeBadgeVariant(outcome)).toBe(
			risk === 'high' ? 'danger' : risk === 'medium' ? 'warning' : 'success',
		);
		const meaningKey = outcomeInterpretationKey(outcome);
		expect(meaningKey).toBeTruthy();
		expect(meaningKey).not.toBe('admin.threat_review.outcome.unrecognized');
		for (const locale of ['en', 'de', 'zh'] as const) {
			setLocale(locale);
			const meaning = t(meaningKey!);
			expect(meaning).not.toBe(meaningKey);
			expect(meaning).not.toBe('Unrecognized outcome');
			expect(meaning.length).toBeGreaterThan(0);
		}
	});

	it.each(outcomes)('includes real outcome %s under its risk filter and excludes it from others', (outcome) => {
		const row = attemptRow(outcome);
		const expected = EXPECTED_RISK[outcome];
		for (const filter of ['All', 'Low', 'Medium', 'High'] as ThreatRiskFilter[]) {
			const kept = filterThreatRowsByRisk([row], filter).length === 1;
			expect(kept).toBe(filter === 'All' || filter.toLowerCase() === expected);
		}
	});
});

describe('threat CSV record boundaries', () => {
	it('validates the last quoted empty field even without a line ending', () => {
		const header = 'cidr,source,added_at\r\n';
		expect(validateThreatCsv('feed-blocks', header)).toEqual({ count: 0 });
		expect(validateThreatCsv('feed-blocks', header + 'example,feed,""')).toEqual({ count: 1 });
		for (const ending of ['', '\r\n']) {
			expect(() => validateThreatCsv('feed-blocks', header + '""' + ending)).toThrow('invalid_csv');
		}
	});
});

describe('threat timestamps', () => {
	it('shows local date, seconds and time zone instead of bare time-of-day', () => {
		const date = new Date(2026, 2, 15, 13, 4, 5);
		setLocale('en');
		const formatted = formatThreatTime(date.toISOString());
		expect(formatted).not.toBeNull();
		expect(formatted).not.toBe('13:04:05');
		expect(formatted).toContain('2026');
		expect(formatted).toContain('13:04:05');
		expect(formatted).toMatch(/Mar/);
		expect(formatted).toMatch(/(?:UTC|GMT|[+-]\d{1,2}|[A-Z]{2,5})/);
	});

	it('uses the active locale', () => {
		const date = new Date(2026, 2, 15, 13, 4, 5).toISOString();
		setLocale('en');
		const english = formatThreatTime(date);
		setLocale('de');
		const german = formatThreatTime(date);
		expect(english).not.toBeNull();
		expect(german).not.toBeNull();
		expect(german).not.toBe(english);
		expect(german).toContain('13:04:05');
		expect(german).not.toContain('Mar');
	});

	it('uses a 00–23 clock even at midnight', () => {
		const date = new Date(2026, 2, 15, 0, 5, 6).toISOString();
		const formatted = formatThreatTime(date);
		expect(formatted).toContain('00:05:06');
		expect(formatted).not.toContain('24:05:06');
	});
});

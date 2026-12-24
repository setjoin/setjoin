import { describe, expect, it } from 'vitest';
import { complianceVariant, severityVariant } from './devicePresentation';

describe('devicePresentation', () => {
	it.each([
		['compliant', 'success'],
		['non_compliant', 'danger'],
		['grace', 'warning'],
		['quarantined', 'danger'],
		['', 'neutral'],
		['unknown', 'neutral'],
	])('maps compliance status %j to the %s badge variant', (status, variant) => {
		expect(complianceVariant(status)).toBe(variant);
	});

	it.each([
		['critical', 'danger'],
		['error', 'danger'],
		['warn', 'warning'],
		['info', 'neutral'],
		['debug', 'neutral'],
	])('maps event severity %j to the %s badge variant', (severity, variant) => {
		expect(severityVariant(severity)).toBe(variant);
	});
});

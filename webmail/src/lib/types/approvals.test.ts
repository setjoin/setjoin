import { describe, expect, it } from 'vitest';
import { isPersonalApproval } from './approvals';

describe('isPersonalApproval', () => {
	it('accepts only an explicit personal consumer name', () => {
		expect(isPersonalApproval(JSON.parse('{"consumerType":"drive.access"}'))).toBe(true);
		expect(isPersonalApproval(JSON.parse('{"consumerType":"unknown"}'))).toBe(false);
		expect(isPersonalApproval(Object.create({ consumerType: 'drive.access' }))).toBe(false);
	});

	it('rejects malformed rows without coercing consumer values to property keys', () => {
		expect(isPersonalApproval(JSON.parse('{"consumerType":["drive.access"]}'))).toBe(false);
		expect(isPersonalApproval(JSON.parse('{"consumerType":{"toString":null}}'))).toBe(false);
		expect(isPersonalApproval(JSON.parse('null'))).toBe(false);
	});
});

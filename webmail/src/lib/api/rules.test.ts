import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createRule, deleteRule, getApplyStatus, listRules, updateRule, type RuleInput } from './rules';

const rule = {
	name: 'Archive', enabled: true, priority: 1, runOn: 'server', stopProcessing: false,
	conditions: [], actions: [{ type: 'archive' }]
};

describe('personal rule IDs and receipts', () => {
	beforeEach(() => {
		vi.stubGlobal('fetch', vi.fn());
	});
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('accepts distinct IDs and rejects duplicate or partial lists', async () => {
		const rows = [{ ...rule, id: 1 }, { ...rule, id: 2 }];
		vi.mocked(fetch).mockResolvedValueOnce(Response.json(rows))
			.mockResolvedValueOnce(Response.json([rows[0], rows[0]]))
			.mockResolvedValueOnce(Response.json(rows, { status: 206 }));
		await expect(listRules()).resolves.toEqual(rows);
		await expect(listRules()).rejects.toThrow('Invalid rules list');
		await expect(listRules()).rejects.toThrow('Invalid rules list');
	});

	it('requires a confirmed creation with a positive exact ID', async () => {
		const input = rule as RuleInput;
		for (const response of [
			Response.json({}), Response.json({ id: 0 }), Response.json({ id: '1' }),
			Response.json({ id: 2 ** 53 }), Response.json({ id: 1 }, { status: 202 })
		]) {
			vi.mocked(fetch).mockResolvedValueOnce(response);
			await expect(createRule(input)).rejects.toThrow('Unconfirmed rule creation');
		}
		vi.mocked(fetch).mockResolvedValueOnce(Response.json({ id: 1 }, { status: 201 }));
		await expect(createRule(input)).resolves.toBe(1);
		expect(fetch).toHaveBeenCalledTimes(6);
	});

	it('rejects ambiguous targets before dispatch', async () => {
		await expect(deleteRule(2 ** 53)).rejects.toThrow('Invalid rule ID');
		await expect(updateRule(0, { enabled: false })).rejects.toThrow('Invalid rule ID');
		await expect(getApplyStatus('..')).rejects.toThrow('Invalid action ID');
		expect(fetch).not.toHaveBeenCalled();
	});

	it('does not report pending updates or deletions as completed', async () => {
		vi.mocked(fetch).mockResolvedValueOnce(new Response(null, { status: 202 }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }));
		await expect(updateRule(1, { enabled: false })).rejects.toThrow();
		await expect(deleteRule(1)).rejects.toThrow();
		expect(fetch).toHaveBeenCalledTimes(2);
	});
});

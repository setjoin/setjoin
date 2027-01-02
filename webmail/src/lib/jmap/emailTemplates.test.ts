import { describe, it, expect, vi, beforeEach } from 'vitest';

// Mock the client seam so we assert the method shaping + response parsing in
// isolation (mirrors the savedsearches / quicksteps client wrappers).
const jmapCall = vi.fn();
vi.mock('./client', () => ({
	jmapCall: (...args: unknown[]) => jmapCall(...args),
	getAccountId: vi.fn(async () => 'a1'),
}));

import { emailTemplateList, emailTemplateSet, emailTemplateDelete } from './emailTemplates';

function resp(payload: Record<string, unknown>) {
	return { methodResponses: [['EmailTemplate/x', payload, '0']] };
}

describe('emailTemplates client', () => {
	beforeEach(() => jmapCall.mockReset());

	it('emailTemplateList calls EmailTemplate/list and normalizes ids to strings', async () => {
		jmapCall.mockResolvedValue(
			resp({ list: [{ id: 7, name: 'Follow-up', subject: 'Hi', bodyHtml: '<p>x</p>' }] })
		);
		const out = await emailTemplateList();
		expect(jmapCall).toHaveBeenCalledWith([['EmailTemplate/list', { accountId: 'a1' }, '0']]);
		expect(out).toEqual([{ id: '7', name: 'Follow-up', subject: 'Hi', bodyHtml: '<p>x</p>' }]);
	});

	it('emailTemplateList returns [] when list is absent', async () => {
		jmapCall.mockResolvedValue(resp({}));
		expect(await emailTemplateList()).toEqual([]);
	});

	it('emailTemplateSet calls EmailTemplate/set with name/subject/bodyHtml and returns the row', async () => {
		jmapCall.mockResolvedValue(
			resp({ created: { id: 9, name: 'Ping', subject: 'S', bodyHtml: '<b>b</b>' } })
		);
		const row = await emailTemplateSet('Ping', 'S', '<b>b</b>');
		expect(jmapCall).toHaveBeenCalledWith([
			['EmailTemplate/set', { accountId: 'a1', name: 'Ping', subject: 'S', bodyHtml: '<b>b</b>' }, '0'],
		]);
		expect(row).toEqual({ id: '9', name: 'Ping', subject: 'S', bodyHtml: '<b>b</b>' });
	});

	it('emailTemplateDelete calls EmailTemplate/delete and returns the per-record receipt', async () => {
		jmapCall.mockResolvedValue(resp({ result: { deleted: true, id: '3' } }));
		const receipt = await emailTemplateDelete('3');
		expect(jmapCall).toHaveBeenCalledWith([['EmailTemplate/delete', { accountId: 'a1', id: '3' }, '0']]);
		expect(receipt).toEqual({ deleted: true, id: '3' });
	});

	it('emailTemplateDelete preserves a deleted:false receipt and normalizes numeric ids', async () => {
		jmapCall.mockResolvedValue(resp({ result: { deleted: false, id: 3 } }));
		await expect(emailTemplateDelete('3')).resolves.toEqual({ deleted: false, id: '3' });
	});

	it.each([
		{},
		{ result: null },
		{ result: { deleted: true } },
		{ result: { deleted: 'yes', id: '3' } },
		{ result: { deleted: true, id: '   ' } },
		{ result: { deleted: true, id: '4' } },
		{ result: { deleted: false, id: 4 } },
	])('emailTemplateDelete rejects a missing or malformed receipt (%j)', async (payload) => {
		jmapCall.mockResolvedValue(resp(payload));
		await expect(emailTemplateDelete('3')).rejects.toThrow(/deletion receipt/);
	});

	it('rejects a numeric deletion receipt beyond exact integer precision', async () => {
		const id = Number.MAX_SAFE_INTEGER + 1;
		jmapCall.mockResolvedValue(resp({ result: { deleted: true, id } }));
		await expect(emailTemplateDelete(String(id))).rejects.toThrow(/deletion receipt/);
	});

	it('emailTemplateDelete surfaces a method-level error envelope', async () => {
		jmapCall.mockResolvedValue(resp({ type: 'notFound', description: 'template not found' }));
		await expect(emailTemplateDelete('3')).rejects.toThrow('template not found');
	});

	it('throws when the gateway returns a method-level error envelope', async () => {
		jmapCall.mockResolvedValue(resp({ type: 'invalidArguments', description: 'name required' }));
		await expect(emailTemplateSet('', '', '')).rejects.toThrow('name required');
	});
});

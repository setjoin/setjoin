import { randomUUID } from 'node:crypto';
import type { Page } from '@playwright/test';
import { test, expect } from './fixtures/test';
import { apiToken, loginAsAdmin } from './helpers';

async function replay(page: Page, path: string) {
	const ack = page.waitForResponse(r => new URL(r.url()).pathname === path && r.request().method() === 'POST');
	await page.getByRole('button', { name: 'Preview matches' }).click();
	const response = await ack;
	expect(response.status()).toBe(200);
	return response;
}

test.describe('Unsaved mail policy previews @admin', () => {
	test('transport preview, explicit save and unsaved edit', async ({ page }) => {
		const name = `Replay ${randomUUID()}`;
		const subject = 'E2E seeded message 1';
		await loginAsAdmin(page);
		await page.goto('/admin/rules');
		await page.getByRole('button', { name: 'New transport rule' }).click();
		await page.getByLabel('Rule name', { exact: true }).fill(name);
		const value = page.getByLabel('Match text', { exact: true });
		await value.fill(subject);
		await page.getByLabel('Rule action', { exact: true }).selectOption('archive');
		const first = await replay(page, '/api/admin/rules/replay');
		expect(first.request().postDataJSON()).toEqual({
			conditions: [{ field: 'subject', op: 'contains', value: subject }],
			actions: [{ type: 'archive' }]
		});
		await expect(page.getByText(/^[1-9]\d* of \d+ messages matched$/)).toBeVisible();
		await page.getByText(/^Recent matches/).click();
		await expect(page.getByText(subject, { exact: true }).first()).toBeVisible();
		const before = await page.request.get('/api/admin/rules');
		expect(before.status()).toBe(200);
		expect(await before.text()).not.toContain(name);

		const created = page.waitForResponse(r => new URL(r.url()).pathname === '/api/admin/rules' && r.request().method() === 'POST');
		await page.getByRole('button', { name: 'Save rule' }).click();
		const response = await created;
		expect(response.status()).toBe(201);
		const { id } = await response.json() as { id: number };
		try {
			const row = page.getByRole('row').filter({ hasText: name });
			await expect(row.getByRole('switch')).not.toBeChecked();
			await row.getByRole('button', { name: 'Edit transport rule' }).click();
			await expect(value).toHaveValue(subject);
			await value.fill(name);
			await replay(page, '/api/admin/rules/replay');
			await expect(page.getByText(/^0 of \d+ messages matched$/)).toBeVisible();
			await value.fill('another revision');
			await expect(page.getByText(/messages matched$/)).toHaveCount(0);
			const saved = await page.request.get('/api/admin/rules');
			expect(saved.status()).toBe(200);
			expect(await saved.json()).toContainEqual(expect.objectContaining({
				id, enabled: false, conditions: [{ field: 'subject', op: 'contains', value: subject }]
			}));
		} finally {
			const removed = await page.request.delete(`/api/admin/rules/${id}`);
			expect(removed.status()).toBe(204);
		}
	});

	test('DLP preview returns counts only, reflects edits and leaves patterns alone', async ({ page, request }) => {
		await loginAsAdmin(page);
		await page.goto('/admin/rules');
		await page.getByRole('tab', { name: 'DLP patterns' }).click();
		const before = await page.request.get('/api/admin/dlp/patterns');
		expect(before.status()).toBe(200);
		await page.getByRole('button', { name: 'Add pattern' }).click();
		await page.getByLabel('Pattern name').fill('Unsaved policy');
		const regex = page.getByLabel('Regex pattern');
		await regex.fill('body of seeded message [1-3]');
		await page.getByLabel('Severity and action').selectOption('critical');
		const result = await replay(page, '/api/admin/dlp/replay');
		await expect(page.getByText('Regular expression', { exact: true })).toBeVisible();
		expect(await result.json()).toEqual({
			totalScanned: expect.any(Number), matchCount: expect.any(Number), hurtCount: expect.any(Number),
			hurtBreakdown: { replied: expect.any(Number), marked: expect.any(Number), trusted: expect.any(Number), rescued: expect.any(Number) },
			reasons: [{ reasonKind: 'regex', matchCount: expect.any(Number), hurtCount: expect.any(Number) }]
		});
		await regex.clear();
		await expect(page.getByText('Regular expression', { exact: true })).toHaveCount(0);
		await page.getByLabel('Keywords').fill('body of seeded message, nonexistent769');
		await page.getByLabel('Minimum confidence (%)').fill('50');
		await page.getByLabel('Blocked file extensions').fill('.example769');
		await page.getByLabel('Maximum attachment size (bytes)').fill('100000000');
		await page.getByLabel('Severity and action').selectOption('low');
		const edited = await replay(page, '/api/admin/dlp/replay');
		const candidate = edited.request().postDataJSON();
		expect(candidate).toEqual({
			regexPatterns: [], keywords: ['body of seeded message', 'nonexistent769'], minConfidence: 0.5,
			blockedFileTypes: ['example769'], maxAttachmentSize: 100000000, action: 'warn'
		});
		await expect(page.getByText(/^[1-9]\d* of \d+ messages matched$/)).toBeVisible();
		await expect(page.getByText('0 HURT collisions')).toBeVisible();
		const after = await page.request.get('/api/admin/dlp/patterns');
		expect(after.status()).toBe(200);
		expect(await after.json()).toEqual(await before.json());

		const token = await apiToken(request, 'limited-admin@test.local', 'AdminPass123!');
		const headers = { Authorization: `Bearer ${token}` };
		const dlp = await request.post('/api/admin/dlp/replay', { headers, data: candidate });
		expect(dlp.status()).toBe(403);
		const rule = await request.post('/api/admin/rules/replay', {
			headers, data: { conditions: [], actions: [{ type: 'flag' }] }
		});
		expect(rule.status()).toBe(403);
	});
});

import { randomUUID } from 'node:crypto';
import type { APIRequestContext, Page } from '@playwright/test';
import type { DlpPattern } from '../src/lib/admin/policy-replay';
import { test, expect } from './fixtures/test';
import { apiToken, loginAsAdmin, psql } from './helpers';

async function replay(page: Page, path: string) {
	const ack = page.waitForResponse(r => new URL(r.url()).pathname === path && r.request().method() === 'POST');
	await page.getByRole('button', { name: 'Preview matches' }).click();
	const response = await ack;
	expect(response.status()).toBe(200);
	return response;
}

async function setEmail(
	request: APIRequestContext, token: string, accountId: string, changes: Record<string, unknown>
) {
	const res = await request.post('/jmap', {
		headers: { Authorization: `Bearer ${token}` },
		data: {
			using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
			methodCalls: [['Email/set', { accountId, ...changes }, 'set']]
		}
	});
	expect(res.status()).toBe(200);
	const { methodResponses } = await res.json();
	expect(methodResponses[0][0]).toBe('Email/set');
	return methodResponses[0][1] as { updated?: Record<string, unknown>; destroyed?: string[] };
}

type SenderLists = { safe: string[]; blocked: string[]; generation: string };

async function runCleanup(steps: Array<() => Promise<void>>, label: string) {
	const errors: unknown[] = [];
	for (const step of steps) {
		try {
			await step();
		} catch (err) {
			errors.push(err);
		}
	}
	if (errors.length === 1) {
		throw errors[0];
	}
	if (errors.length > 1) {
		throw new AggregateError(errors, `Multiple cleanup steps failed in ${label}`);
	}
}

async function readSenders(request: APIRequestContext, token: string): Promise<SenderLists> {
	const res = await request.get('/api/settings/senders', {
		headers: { Authorization: `Bearer ${token}` }
	});
	expect(res.status()).toBe(200);
	return await res.json() as SenderLists;
}

async function writeSenders(
	request: APIRequestContext,
	token: string,
	safe: string[],
	blocked: string[]
): Promise<void> {
	const current = await readSenders(request, token);
	const operationId = randomUUID();
	const expectedGeneration = String(current.generation);
	const res = await request.put('/api/settings/senders', {
		headers: {
			Authorization: `Bearer ${token}`,
			'Idempotency-Key': operationId,
			'If-Match': `"${expectedGeneration}"`
		},
		data: { safe, blocked, expectedGeneration, operationId }
	});
	expect(res.status()).toBe(200);
}

test.describe('Unsaved mail policy previews @admin', () => {
	test('transport preview, explicit save and unsaved edit', async ({ page, workerUser, request }) => {
		const token = `AdminHurt802-${randomUUID()}`;
		const name = `Replay ${randomUUID()}`;
		const subject = `${token} target`;
		const workerToken = await apiToken(request, workerUser.email, workerUser.password);
		const rowMb = psql(`SELECT id || ',' || user_id || ',' || email FROM public.mailboxes WHERE email = '${workerUser.email}' AND is_primary`);
		const [mailbox, userId, email] = rowMb.split(',');
		expect(mailbox).toMatch(/^\d+$/);
		expect(userId).toMatch(/^\d+$/);
		const trustedSender = `trusted-${token}@sender.test`;
		const overlapSender = `overlap-${token}@sender.test`;
		const rescuedSender = `rescued-${token}@sender.test`;
		let ruleId: number | undefined;
		let baselineSenders: SenderLists | undefined;
		const ids: string[] = [];
		const deliverMsg = (suffix: string, sender: string) => {
			const id = psql(`SELECT deliver('${token}-${suffix}', '<${token}-${suffix}@test.local>', '${sender}',
				'Sender', '${email}', '[]', '[]', '[]', '${subject} ${suffix}', NULL, NULL, 'private-${token}',
				NULL, 200, FALSE, now(), 'pass', 'pass', 'pass', 0.0, NULL)`);
			expect(id).toMatch(/^\d+$/);
			ids.push(id);
			return id;
		};
		try {
			const ordinaryId = deliverMsg('ordinary', 'ordinary@sender.test');
			const markedId = deliverMsg('marked', 'marked@sender.test');
			const repliedId = deliverMsg('replied', 'replied@sender.test');
			deliverMsg('trusted', trustedSender);
			const rescuedId = deliverMsg('rescued', rescuedSender);
			const overlapId = deliverMsg('overlap', overlapSender);

			expect(ordinaryId).toMatch(/^\d+$/);
			const flagged = await setEmail(request, workerToken, mailbox, {
				update: {
					[markedId]: { 'keywords/$flagged': true },
					[overlapId]: { 'keywords/$flagged': true }
				}
			});
			expect(Object.keys(flagged.updated ?? {})).toEqual([markedId, overlapId]);
			psql(`UPDATE public.messages SET is_answered = true WHERE mailbox_id = ${mailbox} AND id IN (${repliedId}, ${overlapId})`);
			baselineSenders = await readSenders(request, workerToken);
			await writeSenders(
				request,
				workerToken,
				[...new Set([...baselineSenders.safe, trustedSender, overlapSender])],
				baselineSenders.blocked
			);
			psql(`INSERT INTO public.rule_applications(mailbox_id, message_id, received_at, rule_id, rescued_at, rescue_kind, sender_hash)
				SELECT mailbox_id, id, received_at, 999997, now(), 'inbox', public.rule_sender_hash(mailbox_id, from_addr)
				FROM public.messages WHERE mailbox_id = ${mailbox} AND id IN (${rescuedId}, ${overlapId})`);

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
			const firstJson = await first.json();
			expect(firstJson.matchCount).toBe(6);
			expect(firstJson.hurtCount).toBe(5);
			expect(firstJson.hurtBreakdown).toEqual({ replied: 2, marked: 2, trusted: 2, rescued: 2 });
			await expect(page.getByText(new RegExp(`^6 of ${firstJson.totalScanned} messages matched$`))).toBeVisible();
			await expect(page.getByText('5 HURT collisions')).toBeVisible();
			await page.getByText(/^Recent matches/).click();
			await expect(page.getByText(`${subject} ordinary`, { exact: true }).first()).toBeVisible();
			const before = await page.request.get('/api/admin/rules');
			expect(before.status()).toBe(200);
			expect(await before.text()).not.toContain(name);

			const created = page.waitForResponse(r => new URL(r.url()).pathname === '/api/admin/rules' && r.request().method() === 'POST');
			await page.getByRole('button', { name: 'Save rule' }).click();
			const response = await created;
			expect(response.status()).toBe(201);
			ruleId = (await response.json() as { id: number }).id;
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
				id: ruleId, enabled: false, conditions: [{ field: 'subject', op: 'contains', value: subject }]
			}));
		} finally {
			await runCleanup(
				[
					async () => {
						if (ruleId) {
							const removed = await page.request.delete(`/api/admin/rules/${ruleId}`);
							expect(removed.status()).toBe(204);
						}
					},
					async () => {
						if (baselineSenders) {
							await writeSenders(request, workerToken, baselineSenders.safe, baselineSenders.blocked);
						}
					},
					async () => {
						if (ids.length) {
							for (const phase of ['trash', 'destroy']) {
								const deleted = await setEmail(request, workerToken, mailbox, { destroy: ids });
								expect(deleted.destroyed, phase).toEqual(expect.arrayContaining(ids));
							}
						}
					}
				],
				'transport preview'
			);
		}
	});

	test('DLP preview returns counts only, reflects edits and leaves patterns alone', async ({ page, workerUser, request }) => {
		const token = `DlpHurt802-${randomUUID()}`;
		const workerToken = await apiToken(request, workerUser.email, workerUser.password);
		const rowMb = psql(`SELECT id || ',' || user_id || ',' || email FROM public.mailboxes WHERE email = '${workerUser.email}' AND is_primary`);
		const [mailbox, userId, email] = rowMb.split(',');
		expect(mailbox).toMatch(/^\d+$/);
		expect(userId).toMatch(/^\d+$/);
		const trustedSender = `trusted-${token}@sender.test`;
		const overlapSender = `overlap-${token}@sender.test`;
		const rescuedSender = `rescued-${token}@sender.test`;
		let baselineSenders: SenderLists | undefined;
		const ids: string[] = [];
		const deliverMsg = (suffix: string, sender: string) => {
			const id = psql(`SELECT deliver('${token}-${suffix}', '<${token}-${suffix}@test.local>', '${sender}',
				'Sender', '${email}', '[]', '[]', '[]', '${token} subj ${suffix}', NULL, NULL, 'private-${token} body [1-3]',
				NULL, 200, FALSE, now(), 'pass', 'pass', 'pass', 0.0, NULL)`);
			expect(id).toMatch(/^\d+$/);
			ids.push(id);
			return id;
		};
		try {
			const ordinaryId = deliverMsg('ordinary', 'ordinary@sender.test');
			const markedId = deliverMsg('marked', 'marked@sender.test');
			const repliedId = deliverMsg('replied', 'replied@sender.test');
			deliverMsg('trusted', trustedSender);
			const rescuedId = deliverMsg('rescued', rescuedSender);
			const overlapId = deliverMsg('overlap', overlapSender);

			expect(ordinaryId).toMatch(/^\d+$/);
			const flagged = await setEmail(request, workerToken, mailbox, {
				update: {
					[markedId]: { 'keywords/$flagged': true },
					[overlapId]: { 'keywords/$flagged': true }
				}
			});
			expect(Object.keys(flagged.updated ?? {})).toEqual([markedId, overlapId]);
			psql(`UPDATE public.messages SET is_answered = true WHERE mailbox_id = ${mailbox} AND id IN (${repliedId}, ${overlapId})`);
			baselineSenders = await readSenders(request, workerToken);
			await writeSenders(
				request,
				workerToken,
				[...new Set([...baselineSenders.safe, trustedSender, overlapSender])],
				baselineSenders.blocked
			);
			psql(`INSERT INTO public.rule_applications(mailbox_id, message_id, received_at, rule_id, rescued_at, rescue_kind, sender_hash)
				SELECT mailbox_id, id, received_at, 999996, now(), 'inbox', public.rule_sender_hash(mailbox_id, from_addr)
				FROM public.messages WHERE mailbox_id = ${mailbox} AND id IN (${rescuedId}, ${overlapId})`);

			await loginAsAdmin(page);
			await page.goto('/admin/rules');
			await page.getByRole('tab', { name: 'DLP patterns' }).click();
			const before = await page.request.get('/api/admin/dlp/patterns');
			expect(before.status()).toBe(200);
			await page.getByRole('button', { name: 'Add pattern' }).click();
			await page.getByLabel('Pattern name').fill('Unsaved policy');
			const regex = page.getByLabel('Regex pattern');
			await regex.fill(`private-${token} body \\[1-3\\]`);
			await page.getByLabel('Severity and action').selectOption('critical');
			const result = await replay(page, '/api/admin/dlp/replay');
			await expect(page.getByText('Regular expression', { exact: true })).toBeVisible();
			const regexJson = await result.json();
			expect(regexJson).toEqual({
				totalScanned: expect.any(Number), matchCount: 6, hurtCount: 5,
				hurtBreakdown: { replied: 2, marked: 2, trusted: 2, rescued: 2 },
				reasons: [{ reasonKind: 'regex', matchCount: 6, hurtCount: 5 }]
			});
			await expect(page.getByText(new RegExp(`^6 of ${regexJson.totalScanned} messages matched$`))).toBeVisible();
			await expect(page.getByText('5 HURT collisions')).toBeVisible();

			// Match only the ordinary and flagged messages, leaving four nonmatching controls.
			await regex.fill(`^${token} subj (ordinary|marked) `);
			const pair = await replay(page, '/api/admin/dlp/replay');
			expect(pair.request().postDataJSON().action).toBe('block');
			const pairJson = await pair.json();
			expect(pairJson).toEqual({
				totalScanned: expect.any(Number), matchCount: 2, hurtCount: 1,
				hurtBreakdown: { replied: 0, marked: 1, trusted: 0, rescued: 0 },
				reasons: [{ reasonKind: 'regex', matchCount: 2, hurtCount: 1 }]
			});
			await expect(page.getByText(new RegExp(`^2 of ${pairJson.totalScanned} messages matched$`))).toBeVisible();
			await expect(page.getByText('1 HURT collision', { exact: true })).toBeVisible();
			await expect(page.getByText('Matches 2 · HURT 1', { exact: true })).toBeVisible();
			await regex.clear();
			await expect(page.getByText('Regular expression', { exact: true })).toHaveCount(0);
			await page.getByLabel('Keywords').fill(`private-${token}, nonexistent769`);
			await page.getByLabel('Minimum confidence (%)').fill('50');
			await page.getByLabel('Blocked file extensions').fill('.example769');
			await page.getByLabel('Maximum attachment size (bytes)').fill('100000000');
			await page.getByLabel('Severity and action').selectOption('low');
			const edited = await replay(page, '/api/admin/dlp/replay');
			const candidate = edited.request().postDataJSON();
			expect(candidate).toEqual({
				regexPatterns: [], keywords: [`private-${token}`, 'nonexistent769'], minConfidence: 0.5,
				blockedFileTypes: ['example769'], maxAttachmentSize: 100000000, action: 'warn'
			});
			const warnJson = await edited.json();
			expect(warnJson.matchCount).toBe(6);
			expect(warnJson.hurtCount).toBe(0);
			await expect(page.getByText(new RegExp(`^6 of ${warnJson.totalScanned} messages matched$`))).toBeVisible();
			await expect(page.getByText('0 HURT collisions')).toBeVisible();
			await expect(page.getByText(/These extra criteria apply only to this preview/)).toBeVisible();
			await page.getByRole('button', { name: 'Cancel', exact: true }).click();
			await page.getByRole('button', { name: 'Add pattern' }).click();
			await expect(page.getByLabel('Pattern name')).toHaveValue('');
			await expect(page.getByLabel('Keywords')).toHaveValue('');
			await expect(page.getByLabel('Minimum confidence (%)')).toHaveValue('100');
			await expect(page.getByLabel('Blocked file extensions')).toHaveValue('');
			await expect(page.getByLabel('Maximum attachment size (bytes)')).toHaveValue('0');
			await expect(page.getByText(/messages matched$/)).toHaveCount(0);
			const after = await page.request.get('/api/admin/dlp/patterns');
			expect(after.status()).toBe(200);
			expect(await after.json()).toEqual(await before.json());

			const limToken = await apiToken(request, 'limited-admin@test.local', 'AdminPass123!');
			const headers = { Authorization: `Bearer ${limToken}` };
			const dlp = await request.post('/api/admin/dlp/replay', { headers, data: candidate });
			expect(dlp.status()).toBe(403);
			const rule = await request.post('/api/admin/rules/replay', {
				headers, data: { conditions: [], actions: [{ type: 'flag' }] }
			});
			expect(rule.status()).toBe(403);
		} finally {
			await runCleanup(
				[
					async () => {
						if (baselineSenders) {
							await writeSenders(request, workerToken, baselineSenders.safe, baselineSenders.blocked);
						}
					},
					async () => {
						if (ids.length) {
							for (const phase of ['trash', 'destroy']) {
								const deleted = await setEmail(request, workerToken, mailbox, { destroy: ids });
								expect(deleted.destroyed, phase).toEqual(expect.arrayContaining(ids));
							}
						}
					}
				],
				'DLP preview'
			);
		}
	});

	test('a saved DLP pattern reopens with only the persisted criteria', async ({ page }) => {
		const path = '/api/admin/dlp/patterns';
		const name = `Saved-${randomUUID()}`;
		const pattern = { name, regex: `^${name}$`, severity: 'high', enabled: false };
		type Stored = DlpPattern & { id: number };
		const readPatterns = async (): Promise<Stored[]> => {
			const response = await page.request.get(path);
			expect(response.status()).toBe(200);
			const rows: unknown = await response.json();
			if (!Array.isArray(rows) || !rows.every(row =>
				Number.isSafeInteger(row?.id) && row.id > 0 && typeof row.name === 'string'
				&& typeof row.regex === 'string' && typeof row.severity === 'string'
				&& typeof row.enabled === 'boolean'
			)) throw new Error('Expected a complete list of DLP patterns');
			expect(new Set(rows.map(row => row.id)).size).toBe(rows.length);
			return rows;
		};
		// PUT replaces all rows in priority order. Only the database-assigned IDs change.
		const expectReplacement = async (previous: Stored[], expected: DlpPattern[]) => {
			const saved = await readPatterns();
			expect(saved).toEqual(expected.map(row => ({ ...row, id: expect.any(Number) })));
			const oldIds = new Set(previous.map(row => row.id));
			expect(saved.filter(row => oldIds.has(row.id))).toEqual([]);
		};

		await loginAsAdmin(page);
		await page.goto('/admin/rules');
		const tab = page.getByRole('tab', { name: 'DLP patterns' });
		await tab.click();
		const before = await readPatterns();
		expect(before.some(row => row.name === name)).toBe(false);
		await page.getByRole('button', { name: 'Add pattern' }).click();
		const editor = page.locator('form').filter({ has: page.getByLabel('Pattern name') });
		await editor.getByLabel('Pattern name').fill(name);
		await editor.getByLabel('Regex pattern').fill(pattern.regex);
		await editor.getByLabel('Severity and action').selectOption(pattern.severity);
		await editor.getByRole('switch').click();
		await expect(editor.getByRole('switch')).not.toBeChecked();
		await editor.getByLabel('Keywords').fill('preview-only');
		await editor.getByLabel('Minimum confidence (%)').fill('50');
		await editor.getByLabel('Blocked file extensions').fill('.example769');
		await editor.getByLabel('Maximum attachment size (bytes)').fill('100000000');

		try {
			const written = page.waitForResponse(r => new URL(r.url()).pathname === path && r.request().method() === 'PUT');
			await editor.getByRole('button', { name: 'Save', exact: true }).click();
			const ack = await written;
			expect(ack.status()).toBe(200);
			expect(ack.request().postDataJSON()).toEqual([...before, pattern]);
			await expect(editor).toHaveCount(0);
			await expectReplacement(before, [...before, pattern]);

			await page.reload();
			await tab.click();
			const row = page.getByRole('row').filter({ hasText: name });
			await row.getByRole('button', { name: 'Edit pattern' }).click();
			await expect(editor.getByLabel('Pattern name')).toHaveValue(name);
			await expect(editor.getByLabel('Regex pattern')).toHaveValue(pattern.regex);
			await expect(editor.getByLabel('Severity and action')).toHaveValue(pattern.severity);
			await expect(editor.getByRole('switch')).not.toBeChecked();
			await expect(editor.getByLabel('Keywords')).toHaveValue('');
			await expect(editor.getByLabel('Minimum confidence (%)')).toHaveValue('100');
			await expect(editor.getByLabel('Blocked file extensions')).toHaveValue('');
			await expect(editor.getByLabel('Maximum attachment size (bytes)')).toHaveValue('0');
		} finally {
			// The API replaces the entire list. Preserve any unrelated rows.
			const current = await readPatterns();
			const others = current.filter(item => item.name !== name);
			if (others.length !== current.length) {
				const removed = await page.request.put(path, { data: others });
				expect(removed.status()).toBe(200);
				await expectReplacement(current, others);
			}
		}
	});
});

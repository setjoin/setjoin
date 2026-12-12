import { test, expect, type APIRequestContext, type Page } from './fixtures/test';
import { apiToken, loginAs, psql, reloadAfterServiceWorkerControl } from './helpers';

const rules = '/api/settings/rules';
const exception = { operator: 'NOT', conditions: [{ field: 'protected', op: 'is_true' }] };

function ack(page: Page, method: string, path: string) {
	return page.waitForResponse(r => r.request().method() === method && new URL(r.url()).pathname === path);
}

function deliver(email: string, subject: string, ref: string): string {
	const id = psql(`SELECT deliver('${ref}', '<${ref}@test.local>', '${ref}@sender.test',
		'Orders', '${email}', '[]', '[]', '[]', '${subject}', NULL, NULL, 'private-766-body',
		NULL, 200, FALSE, now(), 'pass', 'pass', 'pass', 0.0, NULL)`);
	expect(id).toMatch(/^\d+$/);
	return id;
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

test.describe('Personal rule preview @user-parallel', () => {
	test('previews a draft, preserves the exception and sweeps only an unprotected match', async ({
		page, workerUser, request
	}) => {
		test.setTimeout(75_000);
		const { email, password } = workerUser;
		const token = await apiToken(request, email, password);
		const mailbox = psql(`SELECT id FROM mailboxes WHERE email='${email}' AND is_primary`);
		expect(mailbox).toMatch(/^\d+$/);
		const suffix = `${workerUser.index}-${Date.now()}`;
		const name = `E2E archive ${suffix}`;
		const match = `E2E orders ${suffix}`;
		const marked = `${match} flagged`;
		const ordinary = `${match} ordinary`;
		const ids: string[] = [];
		let ruleId: number | undefined;
		try {
			ids.push(deliver(email, marked, `e2e-protected-${suffix}`));
			ids.push(deliver(email, ordinary, `e2e-ordinary-${suffix}`));
			const result = await setEmail(request, token, mailbox, {
				update: { [ids[0]]: { 'keywords/$flagged': true } }
			});
			expect(Object.keys(result.updated ?? {})).toEqual([ids[0]]);
			await loginAs(page, email, password);
			await page.goto('/settings/rules');
			await page.getByRole('button', { name: 'New rule' }).click();
			await page.getByRole('textbox', { name: 'Name', exact: true }).fill(name);
			await page.getByPlaceholder('Value', { exact: true }).fill(match);

			const preview = page.getByRole('region', { name: 'Preview' });
			const chip = preview.getByRole('button', { name: 'Exclude protected' });
			const save = page.getByRole('button', { name: 'Save rule' });
			const row = page.locator('.sj-rules-entry').filter({ has: page.getByText(name, { exact: true }) });
			const check = ack(page, 'POST', rules + '/replay');
			await page.getByRole('combobox', { name: 'Action', exact: true }).selectOption('archive');
			const replay = await check;
			expect(replay.status()).toBe(200);
			expect(await replay.text()).not.toContain('private-766-body');
			await expect(preview).toContainText('2 matches in');
			await expect(preview).toContainText('1 protected message would be hidden');
			await expect(preview).toContainText('Flagged or pinned');
			await expect(preview.getByText(marked, { exact: true }).first()).toBeVisible();
			await preview.getByText('Sample matches').click();
			await expect(preview.getByText(ordinary, { exact: true })).toBeVisible();
			await chip.press('Enter');
			await expect(chip).toHaveAttribute('aria-pressed', 'true');
			await expect(preview).toContainText('1 match in');
			await expect(preview).not.toContainText('would be hidden');
			const created = ack(page, 'POST', rules);
			await save.click();
			const response = await created;
			expect(response.status()).toBe(201);
			ruleId = (await response.json() as { id: number }).id;
			expect(ruleId).toBeGreaterThan(0);
			await expect(row).toContainText('Exclude protected');
			await reloadAfterServiceWorkerControl(page);

			await row.getByRole('button', { name: 'Edit rule' }).click();
			await expect(chip).toHaveAttribute('aria-pressed', 'true');
			await expect(preview).toContainText('1 match in');
			await chip.click();
			await expect(preview).toContainText('1 protected message would be hidden');
			// A deliberate human save is allowed even with a warning.
			const edit = ack(page, 'PUT', `${rules}/${ruleId}`);
			await save.click();
			expect((await edit).status()).toBe(204);
			await expect(row).toBeVisible();
			await row.getByRole('button', { name: 'Apply to existing mail' }).click();
			await expect(preview).toContainText('1 protected message would be hidden');
			await chip.click();
			await expect(preview).toContainText('1 match in');
			await expect(row.getByRole('button', { name: 'Apply now' })).toHaveCount(0);
			const narrow = ack(page, 'PUT', `${rules}/${ruleId}`);
			await save.click();
			const narrowed = await narrow;
			expect(narrowed.status()).toBe(204);
			expect(narrowed.request().postDataJSON()).toEqual({
				conditions: [{ field: 'subject', op: 'contains', value: match }, exception]
			});

			await expect(row).toContainText('Exclude protected');
			await row.getByRole('button', { name: 'Apply to existing mail' }).click();
			await expect(preview).toContainText('1 match in');
			const enqueue = ack(page, 'POST', `${rules}/${ruleId}/apply`);
			await row.getByRole('button', { name: 'Apply now' }).click();
			const queued = await enqueue;
			expect(queued.status()).toBe(202);
			const { actionId } = await queued.json() as { actionId: string };
			let processed = 0;
			await expect.poll(async () => {
				const status = await page.request.get(`${rules}/apply/${actionId}`);
				expect(status.status()).toBe(200);
				const progress = await status.json() as { status: string; processed?: number };
				processed = progress.processed ?? 0;
				return progress.status;
			}, { timeout: 30_000 }).toBe('done');
			expect(processed).toBeGreaterThanOrEqual(ids.length);
			await expect(row.getByRole('status')).toContainText(`Checked ${processed} messages.`, { timeout: 10_000 });
			expect(psql(`SELECT m.id FROM messages m JOIN message_tags mt
				ON mt.message_id=m.id AND mt.received_at=m.received_at
				WHERE m.mailbox_id=${mailbox} AND m.id IN (${ids.join(',')})
				AND mt.tag_id=get_tag_id('Inbox',${mailbox})`)).toBe(ids[0]);
			expect(psql(`SELECT message_id FROM rule_applications WHERE mailbox_id=${mailbox}
				AND rule_id=${ruleId} AND sweep_id='${actionId}'`)).toBe(ids[1]);
		} finally {
			if (ruleId) {
				const deleted = await request.delete(`${rules}/${ruleId}`, {
					headers: { Authorization: `Bearer ${token}` }
				});
				expect(deleted.status()).toBe(204);
			}
			if (ids.length) {
				// Destruction first moves an Inbox or archived message to Trash.
				for (const phase of ['trash', 'destroy']) {
					const result = await setEmail(request, token, mailbox, { destroy: ids });
					expect(result.destroyed, phase).toEqual(expect.arrayContaining(ids));
				}
			}
		}
	});
});

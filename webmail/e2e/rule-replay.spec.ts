import { randomUUID } from 'node:crypto';
import type { components } from '../src/lib/edge/schema';
import { test, expect, type APIRequestContext, type Page } from './fixtures/test';
import { apiToken, loginAs, psql, reloadAfterServiceWorkerControl } from './helpers';

const rules = '/api/settings/rules';
const exception = { operator: 'NOT', conditions: [{ field: 'protected', op: 'is_true' }] };
type UserRule = components['schemas']['Rules.UserRule'];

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

type SenderLists = { safe: string[]; blocked: string[]; generation: string };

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

function ack(page: Page, method: string, path: string) {
	return page.waitForResponse(r => r.request().method() === method && new URL(r.url()).pathname === path);
}

function deliver(email: string, subject: string, ref: string, sender = `${ref}@sender.test`): string {
	const id = psql(`SELECT deliver('${ref}', '<${ref}@test.local>', '${sender}',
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

// Read all effects in one snapshot. An unrelated label such as Other can
// coexist with Inbox or Muted, so track location separately from all tags.
function ruleEffects(mailbox: string, ids: string[]) {
	return JSON.parse(psql(`WITH mail AS (
		SELECT m.id, m.is_flagged, m.thread_id,
			array_agg(t.name ORDER BY t.id) AS tags,
			COALESCE(array_agg(t.name) FILTER (WHERE t.exclusive_group = 'location'), '{}') AS locations
		FROM messages m
		JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
		JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = m.mailbox_id
		WHERE m.mailbox_id = ${mailbox} AND m.id IN (${ids.join(',')}) AND NOT m.is_deleted
		GROUP BY m.id, m.is_flagged, m.thread_id
	)
	SELECT jsonb_build_object(
		'mail', (SELECT jsonb_object_agg(id, mail) FROM mail),
		'threads', (SELECT count(DISTINCT thread_id) FROM mail),
		'seq', COALESCE((SELECT seq FROM jmap_entity_state
			WHERE mailbox_id = ${mailbox} AND datatype = 'Rule'), 0),
		'audit', ARRAY(SELECT to_jsonb(a) FROM mailbox_audit_log a
			WHERE mailbox_id = ${mailbox} AND action LIKE 'rule.%' ORDER BY id),
		'applications', ARRAY(SELECT to_jsonb(a) FROM rule_applications a
			WHERE mailbox_id = ${mailbox} ORDER BY id),
		'sweeps', ARRAY(SELECT id FROM rules_retro_sweeps
			WHERE mailbox_id = ${mailbox} AND status IN ('pending', 'processing')
			UNION ALL SELECT id FROM scheduled_actions
			WHERE mailbox_id = ${mailbox} AND action_kind = 'rules_retro'
				AND status IN ('pending', 'enqueued', 'processing') ORDER BY id)
	)`)) as {
		mail: Record<string, { is_flagged: boolean; tags: string[]; locations: string[] }>;
		threads: number;
		seq: number;
		audit: unknown[];
		applications: unknown[];
		sweeps: string[];
	};
}

test.describe('Personal rule preview @user-parallel', () => {
	test('previews all protected signals, preserves the exception and sweeps only unprotected mail', async ({
		page, workerUser, request
	}) => {
		test.setTimeout(90_000);
		const { email, password } = workerUser;
		const token = await apiToken(request, email, password);
		const rowMb = psql(`SELECT id || ',' || user_id FROM mailboxes WHERE email='${email}' AND is_primary`);
		const [mailbox, userId] = rowMb.split(',');
		expect(mailbox).toMatch(/^\d+$/);
		expect(userId).toMatch(/^\d+$/);
		const suffix = `${workerUser.index}-${Date.now()}`;
		const name = `E2E archive ${suffix}`;
		const match = `E2E orders ${suffix}`;
		const marked = `${match} flagged`;
		const replied = `${match} replied`;
		const trusted = `${match} trusted`;
		const rescued = `${match} rescued`;
		const rescuedFollowup = `${match} rescued followup`;
		const markedTrusted = `${match} marked and trusted`;
		const overlap = `${match} overlap`;
		const ordinary = `${match} ordinary`;
		const trustedSender = `trusted-${suffix}@sender.test`;
		const overlapTrustedSender = `overlap-trusted-${suffix}@sender.test`;
		const rescuedSender = `rescued-${suffix}@sender.test`;
		const ids: string[] = [];
		const deliverTracked = (subject: string, ref: string, sender = `${ref}@sender.test`) => {
			const id = deliver(email, subject, ref, sender);
			ids.push(id);
			return id;
		};
		let baselineSenders: SenderLists | undefined;
		let ruleId: number | undefined;
		try {
			const markedId = deliverTracked(marked, `e2e-marked-${suffix}`);
			const repliedId = deliverTracked(replied, `e2e-replied-${suffix}`);
			deliverTracked(trusted, `e2e-trusted-${suffix}`, trustedSender);
			const rescuedId = deliverTracked(rescued, `e2e-rescued-${suffix}`, rescuedSender);
			deliverTracked(rescuedFollowup, `e2e-rescued2-${suffix}`, rescuedSender);
			const markedTrustedId = deliverTracked(markedTrusted, `e2e-marked-trusted-${suffix}`, trustedSender);
			const overlapId = deliverTracked(overlap, `e2e-overlap-${suffix}`, overlapTrustedSender);
			const ordinaryId = deliverTracked(ordinary, `e2e-ordinary-${suffix}`);
			const protectedIds = ids.filter(id => id !== ordinaryId);

			baselineSenders = await readSenders(request, token);
			await writeSenders(
				request,
				token,
				[...new Set([...baselineSenders.safe, trustedSender, overlapTrustedSender])],
				baselineSenders.blocked
			);

			const result = await setEmail(request, token, mailbox, {
				update: {
					[markedId]: { 'keywords/$flagged': true },
					[markedTrustedId]: { 'keywords/$flagged': true },
					[overlapId]: { 'keywords/$flagged': true }
				}
			});
			expect(Object.keys(result.updated ?? {})).toEqual([markedId, markedTrustedId, overlapId]);
			psql(`UPDATE public.messages SET is_answered = true WHERE mailbox_id = ${mailbox} AND id IN (${repliedId}, ${overlapId})`);
			psql(`INSERT INTO public.rule_applications(mailbox_id, message_id, received_at, rule_id, rescued_at, rescue_kind, sender_hash)
				SELECT ${mailbox}, id, received_at, 999999, now(), 'inbox', public.rule_sender_hash(${mailbox}, from_addr)
				FROM public.messages WHERE mailbox_id = ${mailbox} AND id IN (${rescuedId}, ${overlapId})`);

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
			const replayBody = await replay.text();
			expect(replayBody).not.toContain('private-766-body');
			const replayJson = JSON.parse(replayBody) as {
				matchCount: number;
				hurtCount: number;
				hurtMatches: Array<{ subject: string; reasons: string[] }>;
			};
			expect(replayJson.matchCount).toBe(8);
			expect(replayJson.hurtCount).toBe(7);
			expect(replayJson.hurtMatches).toHaveLength(7);
			const reasonsBySubject = new Map(replayJson.hurtMatches.map(item => [item.subject, item.reasons]));
			expect(reasonsBySubject.get(marked)).toEqual(['marked']);
			expect(reasonsBySubject.get(replied)).toEqual(['replied']);
			expect(reasonsBySubject.get(trusted)).toEqual(['trusted']);
			expect(reasonsBySubject.get(rescued)).toEqual(['rescued']);
			expect(reasonsBySubject.get(rescuedFollowup)).toEqual(['rescued']);
			expect(reasonsBySubject.get(markedTrusted)).toEqual(['marked', 'trusted']);
			expect(reasonsBySubject.get(overlap)).toEqual(['replied', 'marked', 'trusted', 'rescued']);
			await expect(preview).toContainText('8 matches in');
			await expect(preview).toContainText('7 protected messages would be hidden');
			await expect(preview).toContainText('Flagged or pinned');
			await expect(preview).toContainText('Replied to');
			await expect(preview).toContainText('Safe sender or contact');
			await expect(preview).toContainText('Previously rescued message or sender');
			for (const subject of [marked, replied, trusted, rescued, rescuedFollowup, markedTrusted, overlap]) {
				await expect(preview.getByText(subject, { exact: true }).first()).toBeVisible();
			}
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
			await expect(preview).toContainText('7 protected messages would be hidden');
			// A deliberate human save is allowed even with a warning.
			const edit = ack(page, 'PUT', `${rules}/${ruleId}`);
			await save.click();
			expect((await edit).status()).toBe(204);
			await expect(row).toBeVisible();
			await row.getByRole('button', { name: 'Apply to existing mail' }).click();
			await expect(preview).toContainText('7 protected messages would be hidden');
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
			const inboxLeft = psql(`SELECT m.id FROM messages m JOIN message_tags mt
				ON mt.message_id=m.id AND mt.received_at=m.received_at
				WHERE m.mailbox_id=${mailbox} AND m.id IN (${ids.join(',')})
				AND mt.tag_id=get_tag_id('Inbox',${mailbox}) ORDER BY m.id`);
			expect(inboxLeft.split('\n').filter(Boolean)).toEqual(
				[...protectedIds].sort((a, b) => Number(a) - Number(b))
			);
			expect(psql(`SELECT message_id FROM rule_applications WHERE mailbox_id=${mailbox}
				AND rule_id=${ruleId} AND sweep_id='${actionId}'`)).toBe(ordinaryId);
		} finally {
			await runCleanup(
				[
					async () => {
						if (baselineSenders) {
							await writeSenders(request, token, baselineSenders.safe, baselineSenders.blocked);
						}
					},
					async () => {
						if (ruleId) {
							const deleted = await request.delete(`${rules}/${ruleId}`, {
								headers: { Authorization: `Bearer ${token}` }
							});
							expect(deleted.status()).toBe(204);
						}
					},
					async () => {
						if (ids.length) {
							// Destruction first moves an Inbox or archived message to Trash.
							for (const phase of ['trash', 'destroy']) {
								const result = await setEmail(request, token, mailbox, { destroy: ids });
								expect(result.destroyed, phase).toEqual(expect.arrayContaining(ids));
							}
						}
					}
				],
				'rule-replay'
			);
		}
	});

	test('Mute thread survives preview, save and reopen and mutes only matching delivery', async ({
		page, workerUser, request
	}, testInfo) => {
		test.setTimeout(90_000);
		const { email, password, index } = workerUser;
		const token = await apiToken(request, email, password);
		const headers = { Authorization: `Bearer ${token}` };
		const [mailbox, userId] = psql(`SELECT id, user_id FROM mailboxes
			WHERE email = '${email}' AND is_primary`).split('|');
		expect(mailbox).toMatch(/^\d+$/);
		expect(userId).toMatch(/^\d+$/);
		expect(mailbox).not.toBe(userId);

		const run = `${testInfo.project.name}-${index}-${Date.now()}`;
		expect(run).toMatch(/^[a-z0-9-]+$/);
		const marker = `mute-${run}`;
		const name = `E2E ${marker}`;
		const program = {
			conditions: [{ field: 'subject', op: 'contains', value: marker }],
			actions: [{ type: 'mute_thread' }]
		};
		const ids: string[] = [];
		const deliverTracked = (subject: string) => {
			// Each ref supplies a fresh Message-ID and sender. To and Cc are empty.
			const id = deliver(email, subject, `e2e-${marker}-${ids.length}`);
			ids.push(id);
			return id;
		};
		const readRules = async () => {
			const response = await request.get(rules + '-list', { headers });
			expect(response.status()).toBe(200);
			return await response.json() as UserRule[];
		};
		let ruleId: number | undefined;
		try {
			const marked = deliverTracked(`Original ${marker}`);
			const control = deliverTracked(`Original control ${run}`);
			const flagged = await setEmail(request, token, mailbox, {
				update: { [marked]: { 'keywords/$flagged': true } }
			});
			expect(Object.keys(flagged.updated ?? {})).toEqual([marked]);
			const originalRules = await readRules();
			const baseline = ruleEffects(mailbox, ids);
			expect(baseline.threads).toBe(2);
			for (const id of [marked, control]) {
				expect(baseline.mail[id].is_flagged).toBe(id === marked);
				expect(baseline.mail[id].locations).toEqual(['Inbox']);
				expect(baseline.mail[id].tags).not.toContain('Muted');
			}

			await loginAs(page, email, password);
			await page.goto('/settings/rules');
			await page.getByRole('button', { name: 'New rule' }).click();
			await page.getByRole('textbox', { name: 'Name', exact: true }).fill(name);
			const value = page.getByPlaceholder('Value', { exact: true });
			const folder = page.getByPlaceholder('Folder or tag name', { exact: true });
			const action = page.getByRole('combobox', { name: 'Action', exact: true });
			await expect(value).toHaveValue('');
			await folder.fill('Inbox');
			await action.selectOption({ label: 'Mute thread' });
			await expect(folder).toHaveCount(0);
			const checking = ack(page, 'POST', rules + '/replay');
			await value.fill(marker);
			const replay = await checking;
			expect(replay.request().postDataJSON()).toEqual(program);
			expect(replay.status()).toBe(200);
			expect(await replay.json()).toMatchObject({
				matchCount: 1, sampleMatches: [{ messageId: Number(marked) }],
				hurtCount: 1, hurtMatches: [{ messageId: Number(marked), reasons: ['marked'] }]
			});
			const preview = page.getByRole('region', { name: 'Preview' });
			await expect(preview).toContainText('1 protected message would be hidden');
			await expect(preview).toContainText('Flagged or pinned');
			await expect(preview.getByRole('button', { name: 'Exclude protected' })).toHaveAttribute('aria-pressed', 'false');
			expect(await readRules()).toEqual(originalRules);
			expect(ruleEffects(mailbox, ids)).toEqual(baseline);

			const creating = ack(page, 'POST', rules);
			await page.getByRole('button', { name: 'Save rule' }).click();
			const created = await creating;
			expect(created.status()).toBe(201);
			const { id } = await created.json() as { id: number };
			expect(id).toBeGreaterThan(0);
			expect(originalRules.map(rule => rule.id)).not.toContain(id);
			ruleId = id;
			const input = created.request().postDataJSON() as components['schemas']['Rules.RuleInput'];
			expect(input.name).toBe(name);
			expect({ conditions: input.conditions, actions: input.actions }).toEqual(program);
			const row = page.locator('.sj-rules-entry').filter({ has: page.getByText(name, { exact: true }) });
			await expect(row).toBeVisible();
			const saved = ruleEffects(mailbox, ids);
			expect(saved).toEqual({
				...baseline,
				seq: baseline.seq + 1,
				audit: [...baseline.audit, expect.objectContaining({
					action: 'rule.create', actor_user_id: Number(userId), details: { rule_id: ruleId }
				})]
			});

			const listing = ack(page, 'GET', rules + '-list');
			await reloadAfterServiceWorkerControl(page);
			const listed = await listing;
			expect(listed.status()).toBe(200);
			const stored = await listed.json() as UserRule[];
			expect(stored).toHaveLength(originalRules.length + 1);
			expect(stored.filter(rule => rule.id !== ruleId)).toEqual(originalRules);
			const rule = stored.find(rule => rule.id === ruleId);
			expect(rule).toMatchObject({ name, mailboxId: Number(mailbox), enabled: true, runOn: 'server' });
			expect(rule?.conditions).toEqual(program.conditions);
			expect(rule?.actions).toEqual(program.actions);
			await row.getByRole('button', { name: 'Edit rule' }).click();
			await expect(action).toHaveValue('mute_thread');
			await expect(folder).toHaveCount(0);
			await expect(preview).toContainText('1 protected message would be hidden');
			expect(ruleEffects(mailbox, ids)).toEqual(saved);

			const rejected = await request.put(`${rules}/${ruleId}`, {
				headers,
				data: { name: `${name} edited`, actions: [{ type: 'mute_thread', params: { folder: 'Inbox' } }] }
			});
			expect(rejected.status()).toBe(400);
			expect(rejected.headers()['content-type']).toContain('application/problem+json');
			expect(await rejected.json()).toMatchObject({
				status: 400, type: 'https://setjoin.com/errors/validation-failed', detail: 'invalid rule program or operand'
			});
			expect(await readRules()).toEqual(stored);
			expect(ruleEffects(mailbox, ids)).toEqual(saved);

			const match = deliverTracked(`New ${marker}`);
			const other = deliverTracked(`New control ${run}`);
			const delivered = ruleEffects(mailbox, ids);
			expect(delivered.threads).toBe(4);
			expect(delivered.mail).toMatchObject(baseline.mail);
			expect(delivered.mail[match].locations).toEqual([]);
			expect(delivered.mail[match].tags).toContain('Muted');
			expect(delivered.mail[other].locations).toEqual(['Inbox']);
			expect(delivered.mail[other].tags).not.toContain('Muted');
			expect(delivered.applications).toEqual([...baseline.applications, expect.objectContaining({
				message_id: Number(match), rule_id: ruleId, sweep_id: null
			})]);
		} finally {
			await runCleanup([
				async () => {
					if (ruleId) {
						const deleted = await request.delete(`${rules}/${ruleId}`, { headers });
						expect(deleted.status()).toBe(204);
					}
				},
				...ids.flatMap(id => ['trash', 'destroy'].map(phase => async () => {
					const result = await setEmail(request, token, mailbox, { destroy: [id] });
					expect(result.destroyed, `${phase} ${id}`).toEqual([id]);
				})),
				async () => {
					if (ruleId) expect((await readRules()).map(rule => rule.id)).not.toContain(ruleId);
				},
				async () => {
					if (ids.length) {
						expect(psql(`SELECT id FROM messages WHERE mailbox_id = ${mailbox}
							AND id IN (${ids.join(',')}) AND NOT is_deleted`)).toBe('');
					}
				}
			], 'mute thread');
		}
	});
});

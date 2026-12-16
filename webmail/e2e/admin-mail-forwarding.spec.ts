import { randomUUID } from 'node:crypto';
import { test, expect } from './fixtures/test';
import { apiToken, loginAsAdmin, psql } from './helpers';

// The outgoing worker can never observe these synthetic jobs. The delivery and
// sweep assertions execute on one PostgreSQL connection and roll back together.
function checkDelivery(ruleId: number, address: string, keep: boolean) {
	if (!Number.isSafeInteger(ruleId) || ruleId <= 0 || !/^forward-[0-9a-f-]+@target\.test$/.test(address)) {
		throw new Error('Unexpected synthetic forwarding fixture identity');
	}
	const message = address.split('@')[0];
	const raw = 'From: Origin <origin@sender.test>\r\nTo: admin@test.local\r\nSubject: Forwarding check\r\n\r\nOriginal body';
	psql(`BEGIN;
		DO $check$
		DECLARE
			mb bigint; historical bigint; arriving bigint; job uuid; observed boolean;
			sweep_rule bigint; sweep_status text;
			sender text; queue_row outbound_queue%ROWTYPE;
			original text := '${raw}';
		BEGIN
			SELECT id INTO STRICT mb FROM mailboxes WHERE email='admin@test.local' AND is_primary;
			IF NOT EXISTS (SELECT 1 FROM rules WHERE id=${ruleId} AND mailbox_id=mb AND NOT is_transport_rule
				AND rule_forwarding_keep(actions) IS ${keep ? 'TRUE' : 'FALSE'}) THEN RAISE EXCEPTION 'wrong saved preference'; END IF;
			UPDATE rules SET enabled=false WHERE id=${ruleId} AND mailbox_id=mb;
			historical := deliver(original, '<${message}-old@test.local>', 'origin@sender.test','Origin','admin@test.local',
				'[]','[]','[]','Forwarding check',NULL,NULL,'Original body',NULL,80,FALSE,now(),'pass','pass','pass',0.0,NULL);
			UPDATE rules SET enabled=true,stop_processing=true WHERE id=${ruleId} AND mailbox_id=mb;
			INSERT INTO rules(mailbox_id,name,priority,conditions,actions)
				VALUES (mb,'Independent synthetic filter',100,'[{"field":"subject","op":"equals","value":"Forwarding check"}]','[{"type":"flag"}]');
			-- V321 and later enqueue WorkQueue chunks. Run only the sweep we just
			-- enqueued, on this same transaction, first for the forward then all rules.
			FOREACH sweep_rule IN ARRAY ARRAY[${ruleId}, NULL]::bigint[] LOOP
				job := rules_apply_retroactive(mb,sweep_rule,'all');
				SELECT rules_retro_execute_chunk(id, claim_generation, 'e2e-forward')->>'status'
					INTO STRICT sweep_status
					FROM work_queue_claim('e2e-forward', ARRAY['rules.retro_chunk'], 1, 60, NULL)
					WHERE rules_retro_payload_sweep_id(payload) = job;
				IF sweep_status IS DISTINCT FROM 'done' THEN RAISE EXCEPTION 'incomplete historical sweep: %', sweep_status; END IF;
				SELECT is_flagged INTO STRICT observed FROM messages WHERE mailbox_id=mb AND id=historical;
				IF observed IS DISTINCT FROM (sweep_rule IS NULL) THEN RAISE EXCEPTION 'independent rule mismatch'; END IF;
				IF EXISTS(SELECT 1 FROM outbound_queue WHERE message_id='<${message}-old@test.local>') THEN
					RAISE EXCEPTION 'historical mail forwarded';
				END IF;
			END LOOP;
			arriving := deliver(original, '<${message}-new@test.local>', 'origin@sender.test','Origin','admin@test.local',
				'[]','[]','[]','Forwarding check',NULL,NULL,'Original body',NULL,80,FALSE,now(),'pass','pass','pass',0.0,NULL);
			SELECT * INTO STRICT queue_row FROM outbound_queue WHERE message_id='<${message}-new@test.local>';
			SELECT 'noreply-forward@' || COALESCE((SELECT name FROM domains WHERE is_primary LIMIT 1),
				(SELECT name FROM domains WHERE is_local LIMIT 1),'localhost') INTO sender;
			IF queue_row.from_addr IS DISTINCT FROM sender OR queue_row.rcpt_addrs IS DISTINCT FROM ARRAY['${address}']::text[]
				OR queue_row.raw_ref IS DISTINCT FROM original OR NOT queue_row.forward_unwrap_links OR queue_row.status <> 'pending' THEN
				RAISE EXCEPTION 'queued envelope, visible sender or content mismatch';
			END IF;
			IF (EXISTS (SELECT 1 FROM messages WHERE mailbox_id=mb AND id=arriving)) <> ${keep} THEN
				RAISE EXCEPTION 'incoming original retention mismatch';
			END IF;
		END $check$;
		ROLLBACK;`);
}

test.describe('Incoming mailbox forwarding @admin', () => {
	for (const keep of [true, false]) {
		test(`create with keep original ${keep}, reopen and change preference`, async ({ page, request }) => {
			const address = `forward-${randomUUID()}@target.test`;
			await loginAsAdmin(page);
			await page.goto('/admin/rules');
			await page.getByRole('button', { name: 'Forward incoming mail', exact: true }).click();
			const keepBox = page.getByRole('checkbox', { name: 'Keep the original message' });
			await expect(keepBox).toBeChecked();
			await page.getByLabel('Forward to', { exact: true }).fill(address);
			const keepLabel = page.getByText('Keep the original message', { exact: true });
			if (!keep) await keepLabel.click();
			await expect(keepBox).toBeChecked({ checked: keep });
			const created = page.waitForResponse(r => new URL(r.url()).pathname === '/api/admin/rules' && r.request().method() === 'POST');
			await page.getByRole('button', { name: 'Save', exact: true }).click();
			const response = await created;
			expect(response.status()).toBe(201);
			const { id } = await response.json() as { id: number };
			try {
				await page.reload();
				const row = page.getByRole('row').filter({ hasText: address });
				await row.getByRole('button', { name: 'Edit forwarding' }).click();
				await expect(page.getByLabel('Forward to', { exact: true })).toHaveValue(address);
				await expect(keepBox).toBeChecked({ checked: keep });
				checkDelivery(id, address, keep);
				await keepLabel.click();
				await expect(keepBox).toBeChecked({ checked: !keep });
				const updated = page.waitForResponse(r => new URL(r.url()).pathname === `/api/admin/rules/${id}` && r.request().method() === 'PATCH');
				await page.getByRole('button', { name: 'Save', exact: true }).click();
				expect((await updated).status()).toBe(204);
				await page.reload();
				await row.getByRole('button', { name: 'Edit forwarding' }).click();
				await expect(keepBox).toBeChecked({ checked: !keep });
				checkDelivery(id, address, !keep);
				// An authenticated client may lose the race to another editor. A stale or
				// custom observation must never replace the saved disposition.
				const stale = await page.request.patch(`/api/admin/rules/${id}`, {
					data: { address, keepOriginal: keep, observedActions: [] }
				});
				expect(stale.status()).toBe(409);
				const forged = await page.request.post('/api/admin/rules?forwarding=1', {
					data: { address, keepOriginal: false, mailboxId: -1 }
				});
				expect(forged.status()).toBe(400);
				if (keep) {
					const narrowToken = await apiToken(request, 'limited-admin@test.local', 'AdminPass123!');
					const denied = await request.post('/api/admin/rules?forwarding=1', {
						headers: { Authorization: `Bearer ${narrowToken}` },
						data: { address, keepOriginal: false }
					});
					expect(denied.status()).toBe(403);
				}
			} finally {
				const removed = await page.request.delete(`/api/admin/rules/${id}`);
				expect(removed.status()).toBe(204);
			}
		});
	}
});

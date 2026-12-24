import { test, expect, type APIRequestContext, type Page } from './fixtures/test';
import { apiToken, loginAs, psql } from './helpers';

/**
 * #924 All Mail against the real disposable stack (PostgreSQL, setjoind, the
 * gateway and Webmail). Messages are delivered through the product `deliver()`
 * reducer; membership changes go through the JMAP `Email/set`, `Mailbox/set`
 * and `Email/query` endpoints the page itself calls. No frontend response is
 * mocked.
 *
 * The fixture uses one `@user-parallel` worker mailbox and unique names. It
 * proves the server-owned scope: a tagless archive and a two-label archive are
 * in All Mail exactly once, Trash/Spam are excluded from both total and page,
 * ordinary label + text search stays inside All Mail, page two follows the
 * filtered total, archiving from the reading pane keeps the row in All Mail,
 * and choosing Trash replaces the old search and restores `/recover`.
 *
 * Two non-marker controls (one unlabelled Inbox row, one labelled Inbox row)
 * keep the unfiltered All Mail population at 53 and the label-only population
 * at 3, so the marker search (51) and label+text search (2) must actually
 * remove rows. Cleanup destroys only IDs still live before each pass: the
 * already-Trash fixture is tombstoned on pass one and must not be expected in
 * `destroyed` on pass two.
 */

type MethodResponse = [string, Record<string, unknown>, string];

async function jmap(request: APIRequestContext, token: string, calls: unknown[][]): Promise<MethodResponse[]> {
	const res = await request.post('/jmap', {
		headers: { Authorization: `Bearer ${token}` },
		data: {
			using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
			methodCalls: calls,
		},
	});
	expect(res.status()).toBe(200);
	const body = await res.json() as { methodResponses: MethodResponse[] };
	return body.methodResponses;
}

async function setEmail(
	request: APIRequestContext,
	token: string,
	accountId: string,
	changes: Record<string, unknown>,
): Promise<{
	updated?: Record<string, unknown>;
	destroyed?: string[];
	notDestroyed?: Record<string, unknown>;
}> {
	const [response] = await jmap(request, token, [['Email/set', { accountId, ...changes }, 'set']]);
	expect(response[0]).toBe('Email/set');
	return response[1] as {
		updated?: Record<string, unknown>;
		destroyed?: string[];
		notDestroyed?: Record<string, unknown>;
	};
}

function row(page: Page, subject: string) {
	return page.getByRole('button', { name: new RegExp(`message from .*${subject}`) });
}

async function runCleanup(steps: Array<() => Promise<void>>, label: string) {
	const errors: unknown[] = [];
	for (const step of steps) {
		try {
			await step();
		} catch (err) {
			errors.push(err);
		}
	}
	if (errors.length === 1) throw errors[0];
	if (errors.length > 1) throw new AggregateError(errors, `Multiple cleanup steps failed in ${label}`);
}

test.use({ viewport: { width: 1280, height: 2000 } });

test.describe('All Mail scope and paging @user-parallel', () => {
	test('includes tagless archives, narrows inside All Mail, pages by the filtered total and excludes Trash and Spam', async ({
		page, workerUser, request,
	}) => {
		test.setTimeout(120_000);
		const { email, password } = workerUser;
		const token = await apiToken(request, email, password);
		const mailbox = psql(`SELECT id FROM mailboxes WHERE email='${email}' AND is_primary`);
		expect(mailbox).toMatch(/^\d+$/);
		const tagId = (name: string) => psql(`SELECT get_tag_id('${name}', ${mailbox})`);
		const inboxTag = tagId('Inbox');
		const trashTag = tagId('Trash');
		const spamTag = tagId('Spam');
		for (const id of [inboxTag, trashTag, spamTag]) expect(id).toMatch(/^\d+$/);

		const run = `${workerUser.index}${Date.now()}`;
		const marker = `e2eallmail${run}`;
		const labelOne = `e2elabela${run}`;
		const labelTwo = `e2elabelb${run}`;
		const sender = `allmail-${run}@sender.test`;
		const refPrefix = `e2e-allmail-${run}`;
		const ref = (label: string) => `${refPrefix}-${label}`;
		const markerless = new Set(['control', 'labelonly']);
		const subjectFor = (label: string) => markerless.has(label)
			? `E2E ${run} ${label}`
			: `E2E ${marker} ${label}`;

		let labelOneId = '';
		let labelTwoId = '';
		let messageIds: string[] = [];

		try {
			// Non-system labels are created through the real Mailbox/set endpoint.
			const [created] = await jmap(request, token, [[
				'Mailbox/set',
				{ accountId: mailbox, create: { l1: { name: labelOne }, l2: { name: labelTwo } } },
				'labels',
			]]);
			expect(created[0]).toBe('Mailbox/set');
			const labelRows = created[1].created as Record<string, { id: string }>;
			expect(Object.keys(labelRows).sort()).toEqual(['l1', 'l2']);
			labelOneId = labelRows.l1.id;
			labelTwoId = labelRows.l2.id;
			expect(labelOneId).toMatch(/^\d+$/);
			expect(labelTwoId).toMatch(/^\d+$/);

			// 48 ordinary Inbox messages share the unique marker so the All Mail
			// text result is 51 rows total once the three visible marker specials
			// join them. Two markerless Inbox controls make the unfiltered All Mail
			// population 53 and the label-only population 3.
			psql(`DO $$ BEGIN
				FOR g IN 1..48 LOOP
					PERFORM deliver('${refPrefix}-bulk-' || g, '<${refPrefix}-bulk-' || g || '@test.local>', '${sender}',
						'All Mail probe', '${email}', '[]'::JSONB, '[]'::JSONB, '[]'::JSONB,
						'E2E ${marker} bulk ' || g, NULL, NULL, 'All Mail probe body', NULL,
						200, FALSE, now(), 'pass', 'pass', 'pass', 0.0, NULL);
				END LOOP;
			END $$;`);

			const specials = ['archive', 'labels', 'inbox', 'trash', 'spam', 'control', 'labelonly'];
			psql(specials.map((label) => `SELECT deliver('${ref(label)}', '<${ref(label)}@test.local>',
				'${sender}', 'All Mail probe', '${email}', '[]'::JSONB, '[]'::JSONB, '[]'::JSONB,
				'${subjectFor(label)}', NULL, NULL, 'All Mail probe body', NULL,
				200, FALSE, now(), 'pass', 'pass', 'pass', 0.0, NULL);`).join('\n'));

			const idFor = (subject: string) => {
				const id = psql(`SELECT id FROM messages WHERE mailbox_id=${mailbox} AND subject='${subject}'`);
				expect(id, subject).toMatch(/^\d+$/);
				return id;
			};
			const specialIds = Object.fromEntries(
				specials.map((label) => [label, idFor(subjectFor(label))]),
			) as Record<string, string>;
			const archiveId = specialIds.archive;
			const inboxId = specialIds.inbox;
			const bulkIds = psql(`SELECT string_agg(id::text, ',' ORDER BY id) FROM messages
				WHERE mailbox_id=${mailbox} AND subject LIKE 'E2E ${marker} bulk %'`).split(',').filter(Boolean);
			expect(bulkIds).toHaveLength(48);
			messageIds = [...Object.values(specialIds), ...bulkIds];
			expect(messageIds).toHaveLength(55);

			// Arrange the scope through the product interface: no location tag for
			// the archive, two labels for the multi-label archive, Trash and Spam
			// carrying the ordinary label to prove they stay out of All Mail. The
			// whole-map / patch updates leave Trash and Spam as the primary tag,
			// matching a real move-to-Trash/Spam state.
			const updated = await setEmail(request, token, mailbox, {
				update: {
					[specialIds.archive]: { mailboxIds: {} },
					// Keep the two-label archive a whole-map label change: no
					// location tag is primary. The Trash/Spam patch paths below do
					// leave their destination as the primary tag.
					[specialIds.labels]: { mailboxIds: { [labelOneId]: true, [labelTwoId]: true } },
					[specialIds.inbox]: { mailboxIds: { [inboxTag]: true, [labelOneId]: true } },
					[specialIds.labelonly]: { mailboxIds: { [inboxTag]: true, [labelOneId]: true } },
					[specialIds.trash]: {
						[`mailboxIds/${inboxTag}`]: false,
						[`mailboxIds/${trashTag}`]: true,
						[`mailboxIds/${labelOneId}`]: true,
					},
					[specialIds.spam]: {
						[`mailboxIds/${inboxTag}`]: false,
						[`mailboxIds/${spamTag}`]: true,
						[`mailboxIds/${labelOneId}`]: true,
					},
				},
			});
			expect(Object.keys(updated.updated ?? {}).sort()).toEqual([
				specialIds.archive, specialIds.labels, specialIds.inbox,
				specialIds.trash, specialIds.spam, specialIds.labelonly,
			].sort());
			expect(psql(`SELECT count(*) FROM message_tags WHERE message_id=${archiveId}`)).toBe('0');
			const primaryTag = (id: string) => psql(`SELECT COALESCE(string_agg(t.name, ','), '') FROM message_tags mt
				JOIN tags t ON t.id = mt.tag_id WHERE mt.message_id=${id} AND mt.is_primary`);
			expect(primaryTag(specialIds.trash)).toBe('Trash');
			expect(primaryTag(specialIds.spam)).toBe('Spam');

			await loginAs(page, email, password);
			await page.getByRole('navigation', { name: 'Main navigation' }).getByRole('button', { name: 'Mail' }).click();
			await expect(page).toHaveURL(/\/inbox/);
			const folders = page.getByRole('navigation', { name: 'Mail folders' });
			const allMail = folders.getByRole('button', { name: 'All Mail', exact: true });
			await allMail.click();
			await expect(allMail).toHaveAttribute('aria-current', 'true');
			const range = page.locator('.sj-inbox__range');

			// Unfiltered All Mail: 55 delivered - Trash - Spam = 53. The tagless and
			// two-label archives, the labelled Inbox row and both non-marker
			// controls are visible; Trash and Spam rows never enter it.
			await expect(range).toContainText('1–50 of 53', { timeout: 15_000 });
			await expect(page.getByRole('grid')).toHaveAttribute('aria-rowcount', '50');
			await expect(row(page, `E2E ${marker} archive`)).toBeVisible();
			await expect(row(page, `E2E ${marker} labels`)).toBeVisible();
			await expect(row(page, `E2E ${marker} inbox`)).toBeVisible();
			await expect(row(page, `E2E ${run} control`)).toBeVisible();
			await expect(row(page, `E2E ${run} labelonly`)).toBeVisible();
			await expect(row(page, `E2E ${marker} trash`)).toHaveCount(0);
			await expect(row(page, `E2E ${marker} spam`)).toHaveCount(0);

			// Archive the labelled Inbox row from the reading pane. It keeps its
			// ordinary label, so it stays in All Mail with its count unchanged.
			await row(page, `E2E ${marker} inbox`).click();
			const heading = page.getByRole('heading', { name: `E2E ${marker} inbox` });
			await expect(heading).toBeVisible();
			const archived = page.waitForResponse((response) =>
				response.url().includes('/jmap') && response.request().method() === 'POST' &&
				(response.request().postData() ?? '').includes('Email/set')
			);
			await page.locator('.sj-reading-pane__toolbar').getByRole('button', { name: 'Archive', exact: true }).click();
			expect((await archived).status()).toBe(200);
			await expect(heading).toHaveCount(0);
			await expect(row(page, `E2E ${marker} inbox`)).toBeVisible();
			await expect.poll(() => psql(`SELECT COALESCE(string_agg(t.name, ',' ORDER BY t.name), '') FROM message_tags mt
				JOIN tags t ON t.id = mt.tag_id
				WHERE mt.message_id=${inboxId} AND mt.received_at=(SELECT received_at FROM messages WHERE id=${inboxId})`))
				.toBe(labelOne);
			await expect(range).toContainText('1–50 of 53');

			// Text search keeps the All Mail scope. The unfiltered count was 53;
			// both non-marker controls disappear and the marker total is 51 =
			// 48 bulk + tagless archive + two-label archive + labelled Inbox row.
			// Trash/Spam and a per-label duplicate would change that total.
			const search = page.getByRole('textbox', { name: 'Search mail' });
			await search.fill(marker);
			await search.press('Enter');
			await expect(range).toContainText('1–50 of 51', { timeout: 15_000 });
			await expect(page.getByRole('grid')).toHaveAttribute('aria-rowcount', '50');
			await expect(row(page, `E2E ${run} control`)).toHaveCount(0);
			await expect(row(page, `E2E ${run} labelonly`)).toHaveCount(0);
			const loadMore = page.getByRole('button', { name: /Load more.*1 remaining/i });
			await expect(loadMore).toBeVisible();
			await loadMore.click();
			await expect(range).toContainText('1–51 of 51');
			await expect(page.getByRole('grid')).toHaveAttribute('aria-rowcount', '51');
			await expect(page.getByRole('button', { name: /Load more/i })).toHaveCount(0);

			// Label-only in All Mail is 3 (labels archive, archived inbox row and
			// the markerless labelled control). Trash/Spam carry the same label and
			// stay excluded.
			await search.fill(`label:${labelOne}`);
			await search.press('Enter');
			await expect(range).toContainText('1–3 of 3', { timeout: 15_000 });
			await expect(page.getByRole('grid')).toHaveAttribute('aria-rowcount', '3');
			await expect(row(page, `E2E ${marker} labels`)).toBeVisible();
			await expect(row(page, `E2E ${marker} inbox`)).toBeVisible();
			await expect(row(page, `E2E ${run} labelonly`)).toBeVisible();
			await expect(row(page, `E2E ${run} control`)).toHaveCount(0);
			await expect(row(page, `E2E ${marker} archive`)).toHaveCount(0);
			await expect(row(page, `E2E ${marker} trash`)).toHaveCount(0);
			await expect(row(page, `E2E ${marker} spam`)).toHaveCount(0);

			// Adding the text term narrows the labelled All Mail set from 3 to 2:
			// the markerless labelled control disappears, while Trash/Spam stay out.
			await search.fill(`label:${labelOne} ${marker}`);
			await search.press('Enter');
			await expect(range).toContainText('1–2 of 2', { timeout: 15_000 });
			await expect(page.getByRole('grid')).toHaveAttribute('aria-rowcount', '2');
			await expect(row(page, `E2E ${marker} labels`)).toBeVisible();
			await expect(row(page, `E2E ${marker} inbox`)).toBeVisible();
			await expect(row(page, `E2E ${run} labelonly`)).toHaveCount(0);
			await expect(row(page, `E2E ${run} control`)).toHaveCount(0);
			await expect(row(page, `E2E ${marker} archive`)).toHaveCount(0);
			await expect(row(page, `E2E ${marker} trash`)).toHaveCount(0);
			await expect(row(page, `E2E ${marker} spam`)).toHaveCount(0);

			// Choosing Trash is an explicit destination: the previous label/text
			// query is cleared, the Trash row is shown and `/recover` returns.
			await folders.getByRole('button', { name: 'Trash', exact: true }).click();
			await expect(row(page, `E2E ${marker} trash`)).toBeVisible({ timeout: 15_000 });
			await expect(search).toHaveValue('');
			await expect(row(page, `E2E ${marker} spam`)).toHaveCount(0);
			await expect(page.getByRole('link', { name: 'Recover deleted mail' })).toHaveAttribute('href', '/recover');

			// Returning to All Mail restores its own unfiltered scope, not the
			// cleared query: the archives and both controls are visible again.
			await allMail.click();
			await expect(range).toContainText('1–50 of 53', { timeout: 15_000 });
			await expect(row(page, `E2E ${marker} archive`)).toBeVisible();
			await expect(row(page, `E2E ${marker} inbox`)).toBeVisible();
			await expect(row(page, `E2E ${run} control`)).toBeVisible();
			await expect(row(page, `E2E ${run} labelonly`)).toBeVisible();
		} finally {
			await runCleanup(
				[
					async () => {
						// Resolve live IDs before EACH pass. A message whose primary tag
						// is already Trash is tombstoned by pass one; sending it again
						// produces `notDestroyed` rather than a second `destroyed` entry.
						// The Message-ID prefix also catches a partially failed arrange.
						const liveIds = () => psql(`SELECT COALESCE(string_agg(id::text, ',' ORDER BY id), '') FROM messages
							WHERE mailbox_id=${mailbox} AND NOT is_deleted
								AND (message_id LIKE '<e2e-allmail-${run}-%' OR id IN (${messageIds.join(',') || '0'}))`)
							.split(',').filter(Boolean);
						for (let pass = 1; pass <= 3; pass++) {
							const ids = liveIds();
							if (!ids.length) break;
							const result = await setEmail(request, token, mailbox, { destroy: ids });
							expect(result.notDestroyed ?? {}, `notDestroyed on destroy pass ${pass}`).toEqual({});
							expect(result.destroyed, `destroyed on destroy pass ${pass}`)
								.toEqual(expect.arrayContaining(ids));
						}
						expect(liveIds(), 'every delivered fixture is tombstoned').toEqual([]);
					},
					async () => {
						const remaining = psql(`SELECT COALESCE(string_agg(id::text, ','), '') FROM tags
							WHERE mailbox_id=${mailbox} AND name IN ('${labelOne}', '${labelTwo}')`)
							.split(',').filter(Boolean);
						const ids = [...new Set([labelOneId, labelTwoId, ...remaining].filter(Boolean))];
						if (!ids.length) return;
						const [response] = await jmap(request, token, [[
							'Mailbox/set', { accountId: mailbox, destroy: ids }, 'destroy-labels',
						]]);
						expect(response[0]).toBe('Mailbox/set');
						expect(response[1].destroyed).toEqual(expect.arrayContaining(ids));
					},
				],
				'all-mail',
			);
		}
	});
});

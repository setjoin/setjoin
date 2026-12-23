import { test, expect, type APIRequestContext } from './fixtures/test';
import { fileURLToPath } from 'node:url';
import { loginAs, psql, reloadAfterServiceWorkerControl } from './helpers';

/**
 * WAVE-5 tail smoke specs cover task start dates and contact photos.
 * tasks-crud.spec.ts covers assignment, recurrence and subtasks.
 * contacts-vcard-import.spec.ts covers vCard import.
 * See retired-docs:superpowers/plans/archive/2026-07-03-wave5-tail-program.md (W4).
 */

// e2e/fixtures/inline-image.png — reused from inline-image.spec.ts (a tiny real
// PNG for the file-upload path; not spec-owned data, just a shared fixture).
const INLINE_PNG = fileURLToPath(new URL('./fixtures/inline-image.png', import.meta.url));

test.describe('Tasks features smoke @user-parallel', () => {
  test('start date: the field round-trips through the Edit dialog', async ({ page, workerUser }) => {
    const title = `E2E start date ${Date.now()}`;
    const startAt = '2027-01-15T09:30';

    await loginAs(page, workerUser.email, workerUser.password);
    await page.goto('/tasks');
    await expect(page.getByRole('button', { name: 'New task' })).toBeVisible({ timeout: 15000 });

    await page.getByRole('button', { name: 'New task' }).click();
    const dialog = page.getByRole('dialog', { name: 'New task' });
    await expect(dialog).toBeVisible({ timeout: 10000 });
    await dialog.getByLabel('Title').fill(title);
    await dialog.getByLabel('Start date').fill(startAt);
    const committed = page.waitForResponse(
      (res) => res.url().includes('/jmap') && res.request().method() === 'POST' &&
        (res.request().postData() ?? '').includes('Task/set')
    );
    await dialog.getByRole('button', { name: 'Save', exact: true }).click();
    await committed;
    await expect(dialog).toBeHidden({ timeout: 10000 });

    await page.getByText(title).first().click();
    const detail = page.getByRole('dialog', { name: title });
    await expect(detail).toBeVisible({ timeout: 10000 });
    await detail.getByRole('button', { name: 'Edit', exact: true }).click();
    const edit = page.getByRole('dialog', { name: 'Edit task' });
    await expect(edit.getByLabel('Start date')).toHaveValue(startAt);
  });
});

test.describe('Contacts features smoke @user-parallel', () => {
  let created: { accountId: string; id: string } | undefined;

  async function deleteCreatedContact(request: APIRequestContext) {
    if (!created) return;
    const { accountId, id } = created;
    const removed = await request.post('/jmap', {
      data: {
        using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:contacts'],
        methodCalls: [['ContactCard/set', { accountId, destroy: [id] }, '0']],
      },
    });
    expect(removed.status()).toBe(200);
    const { methodResponses } = await removed.json();
    expect(methodResponses[0][0]).toBe('ContactCard/set');
    // Contact creation returns a string id and deletion returns numeric ids.
    expect(methodResponses[0][1].destroyed.map(String)).toEqual([id]);
    created = undefined;
  }

  test.afterEach(async ({ request }) => deleteCreatedContact(request));

  // The seed provisions no addressbook for worker users (same arrangement as
  // contacts-vcard-import.spec.ts).
  test.beforeEach(({ workerUser }) => {
    psql(`INSERT INTO addressbooks (mailbox_id, name, is_default)
          SELECT m.id, 'Contacts', TRUE FROM mailboxes m
          WHERE m.email = '${workerUser.email}'
            AND NOT EXISTS (SELECT 1 FROM addressbooks ab WHERE ab.mailbox_id = m.id)`);
  });

  test('photo: uploading an image renders the avatar preview', async ({ page, request, workerUser }) => {
    await loginAs(page, workerUser.email, workerUser.password);
    // ContactsApp defaults to the Directory tab; "New contact" lives on the
    // personal Contacts tab (same flag contacts-vcard-import.spec.ts sets).
    await page.evaluate(() => localStorage.setItem('directoryMode', 'false'));
    await page.getByRole('navigation', { name: 'Main navigation' }).getByRole('button', { name: 'Contacts' }).click();
    await expect(page).toHaveURL(/contacts/);

    await page.getByRole('button', { name: 'New contact' }).click();
    const dialog = page.getByRole('dialog', { name: 'New contact' });
    await expect(dialog).toBeVisible({ timeout: 10000 });

    const uploadAck = page.waitForResponse((r) => /\/api\/blobs\//.test(r.url()) && r.request().method() === 'PUT');
    await dialog.locator('#contact-photo').setInputFiles(INLINE_PNG);
    const upload = await uploadAck;
    expect(upload.ok()).toBe(true);

    const preview = dialog.locator('img.preview');
    await expect(preview).toBeVisible({ timeout: 10000 });
    await expect(preview).toHaveAttribute('src', /^blob:/);
    await preview.evaluate((img: HTMLImageElement) => img.decode());

    const name = `E2E photo ${Date.now()}`;
    await dialog.getByLabel('Address Book').selectOption({ label: 'Contacts' });
    await dialog.getByLabel('Display Name').fill(name);
    const committed = page.waitForResponse(
      (res) => res.url().includes('/jmap') && res.request().method() === 'POST' &&
        (res.request().postData() ?? '').includes('ContactCard/set')
    );
    await dialog.getByRole('button', { name: 'Create', exact: true }).click();
    const response = await committed;
    expect(response.status()).toBe(200);
    const { methodResponses } = await response.json();
    expect(methodResponses[0][0]).toBe('ContactCard/set');
    const result = methodResponses[0][1];
    const id = result.created?.k1?.id;
    expect(id).toMatch(/^\d+$/);
    expect(result.accountId).toMatch(/^\d+$/);
    created = { id, accountId: result.accountId };
    await expect(dialog).toBeHidden({ timeout: 10000 });

    page = await reloadAfterServiceWorkerControl(page);
    const photo = page.getByRole('img', { name, exact: true });
    await expect(photo).toBeVisible({ timeout: 15000 });
    await expect(photo).toHaveAttribute('src', new URL(upload.url()).pathname);
    await photo.evaluate((img: HTMLImageElement) => img.decode());

    const editor = page.getByRole('dialog', { name: 'Edit contact' });
    const draft = editor.getByLabel('Display Name');
    const save = async () => {
      const ack = page.waitForResponse((res) => res.url().endsWith('/jmap') &&
        res.request().method() === 'POST' && (res.request().postData() ?? '').includes('ContactCard/set'));
      await editor.getByRole('button', { name: 'Save', exact: true }).click();
      const response = await ack;
      expect(response.status()).toBe(200);
      const edit = response.request().postDataJSON().methodCalls.find(([method]: [string]) => method === 'ContactCard/set');
      expect(edit[1].update[id]).not.toHaveProperty('avatar');
      const { methodResponses } = await response.json();
      expect(methodResponses[0][0]).toBe('ContactCard/set');
      return methodResponses[0][1];
    };
    const edit = async (current: string, next: string) => {
      await page.getByText(current, { exact: true }).click();
      await page.getByRole('dialog').getByRole('button', { name: 'Edit', exact: true }).click();
      await draft.fill(next);
    };

    await edit(name, name + ' edited');
    expect((await save()).updated.map(String)).toEqual([id]);
    await expect(editor).toBeHidden();
    await expect(page.getByRole('img', { name: name + ' edited', exact: true })).toHaveAttribute('src', new URL(upload.url()).pathname);

    // A known removal blocks the command locally. To exercise a genuine
    // per-item rejection, delete this test's card after the editor dispatches
    // its update but before the service receives it. Never mock the response.
    await edit(name + ' edited', name + ' pending');
    let heldUpdates = 0;
    await page.route('**/jmap', async (route) => {
      const outgoing = route.request();
      const body = outgoing.method() === 'POST' ? outgoing.postDataJSON() : null;
      const targetsThisCard = body?.methodCalls?.some(
        ([method, args]: [string, { accountId?: string; update?: Record<string, unknown> }]) =>
          method === 'ContactCard/set' && args.accountId === result.accountId &&
          !!args.update && Object.hasOwn(args.update, id)
      );
      if (!targetsThisCard) return route.fallback();
      heldUpdates++;
      expect(heldUpdates).toBe(1);
      expect(created).toEqual({ id, accountId: result.accountId });
      await deleteCreatedContact(request);
      await route.continue();
    });
    expect((await save()).notUpdated[id].type).toBe('notFound');
    expect(heldUpdates).toBe(1);
    await expect(editor.getByRole('alert')).toContainText('no longer exists');
    await expect(draft).toHaveValue(name + ' pending');
    await editor.getByRole('button', { name: 'Cancel' }).click();
  });
});

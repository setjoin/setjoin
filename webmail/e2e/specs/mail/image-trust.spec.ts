import { test, expect } from '../../fixtures/test';
import { fileURLToPath } from 'node:url';
import { loginAsUser, psql, reloadAfterServiceWorkerControl, sandboxedSnapshot } from '../../helpers';

/**
 * Per-sender remote-image trust (WAVE-5 #5, V091 user_image_allow). Full journey:
 * banner blocks remote images → "Always load images from this sender" persists it
 * → a FRESH page load (new client-side imageTrust cache) auto-allows → the durable
 * undo surface (/settings/privacy "Trusted senders") lists + removes it → removal
 * re-blocks. Remote-image gating only applies in the HTML view (plain text is the
 * default render mode — see MessageCard's `{#if htmlMode && remoteImagesBlocked}`),
 * so each open explicitly switches to "Show HTML" first.
 */
// Playwright's registration blocker reads navigator.serviceWorker in
// every frame, including opaque sandboxed email. Use the real worker here.
test.use({ serviceWorkers: 'allow' });

test.describe('Remote-image per-sender trust @user', () => {
  test('banner → always load → survives reload → removable from Settings → banner returns', async ({ page, allowExpectedErrors }, testInfo) => {
    if (testInfo.project.use.trace && testInfo.project.use.trace !== 'off') allowExpectedErrors(sandboxedSnapshot);
    const remoteImage = 'https://example.test/pixel.png';
    const png = fileURLToPath(new URL('../../fixtures/inline-image.png', import.meta.url));
    let loads = 0;
    await page.context().route(remoteImage, (route) => {
      loads++;
      return route.fulfill({ path: png, contentType: 'image/png' });
    });
    const ts = Date.now();
    const sender = `imgtrust-${ts}@partner.test`;
    const subject = `E2E image trust ${ts}`;

    psql(
      `SELECT deliver('imgtrust-${ts}', '<imgtrust-${ts}@test.local>', '${sender}', 'Img Trust', ` +
      `'alice@test.local', '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, '${subject}', NULL, NULL, ` +
      `'Plain fallback for the image-trust check.', ` +
      `'<p>Hello</p><img src="${remoteImage}">', 300, FALSE, now(), ` +
      `'pass', 'pass', 'pass', 0.0, NULL)`
    );

    await loginAsUser(page);
    await page.getByRole('navigation', { name: 'Main navigation' }).getByRole('button', { name: 'Mail' }).click();
    await expect(page).toHaveURL(/inbox/);

    async function openInHTMLMode() {
      await page.getByRole('button', { name: new RegExp(subject) }).click();
      await expect(page.getByText(subject, { exact: false }).first()).toBeVisible({ timeout: 10000 });
      await page.getByRole('button', { name: 'Show HTML' }).click();
      await expect(page.getByTitle('Email HTML content')).toHaveAttribute('sandbox', '');
    }

    await openInHTMLMode();
    await expect(page.getByText('Remote images were blocked to protect your privacy.')).toBeVisible({
      timeout: 10000,
    });

    expect(loads).toBe(0);
    const addAck = page.waitForResponse(
      (r) => r.url().includes('/api/settings/trusted-senders') && r.request().method() === 'POST',
      { timeout: 10000 }
    );
    await page.getByRole('button', { name: 'Always load images from this sender' }).click();
    expect((await addAck).ok()).toBe(true);
    await expect.poll(() => loads).toBeGreaterThan(0);
    // The toast text is duplicated (visual + a11y live-region echo) — .first() is enough.
    await expect(page.getByText(`Images from ${sender} will always load`).first()).toBeVisible({
      timeout: 10000,
    });
    // A toast under the cursor never auto-dismisses; move off it (rule 6, e2e/AGENTS.md).
    await page.mouse.move(0, 0);

    // Fresh load → a new imageTrust store instance must fetch the server list and
    // auto-allow. Persistence, not the optimistic client state from the click above.
    const beforeReload = loads;
    page = await reloadAfterServiceWorkerControl(page);
    await openInHTMLMode();
    await expect(page.getByText('Remote images were blocked to protect your privacy.')).not.toBeVisible({
      timeout: 10000,
    });

    await expect.poll(() => loads).toBeGreaterThan(beforeReload);
    // The durable undo surface (design pin: a one-way door otherwise).
    await page.goto('/settings/privacy');
    await expect(page.getByText('Trusted senders', { exact: true })).toBeVisible({ timeout: 15000 });
    await expect(page.getByText(sender)).toBeVisible({ timeout: 10000 });

    const removeAck = page.waitForResponse(
      (r) =>
        r.url().includes(`/api/settings/trusted-senders/${encodeURIComponent(sender)}`) &&
        r.request().method() === 'DELETE',
      { timeout: 10000 }
    );
    await page.getByRole('button', { name: `Remove ${sender}` }).click();
    expect((await removeAck).ok()).toBe(true);
    const afterRemoval = loads;
    await expect(page.getByText(sender)).not.toBeVisible({ timeout: 10000 });

    // Back in Mail: removal un-trusts the sender again (no reload needed — the
    // imageTrust cache is a process-wide singleton the settings page just mutated).
    await page.getByRole('navigation', { name: 'Main navigation' }).getByRole('button', { name: 'Mail' }).click();
    await openInHTMLMode();
    await expect(page.getByText('Remote images were blocked to protect your privacy.')).toBeVisible({
      timeout: 10000,
    });
    expect(loads).toBe(afterRemoval);
  });
});

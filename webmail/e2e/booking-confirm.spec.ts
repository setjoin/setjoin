import { expect, test, type Page } from './fixtures/test';
import { reloadAfterServiceWorkerControl } from './helpers';
import { bookingRequestStatus, arrangePendingBooking, bookingPage, createBookingPage, deleteBookingPage, firstBookingSlot, setBookingFeature } from './booking-fixtures';

function countWrites(page: Page, operation: 'confirm' | 'cancel') {
  let requests = 0;
  page.on('request', (req) => {
    if (req.method() === 'POST' && req.url().endsWith(`/api/public/booking/${operation}`)) requests++;
  });
  return () => requests;
}

test.describe('Booking confirmation and cancellation @user', () => {
  let adminToken = '';
  let ownerToken = '';
  const createdIds = new Set<string>();

  test.beforeEach(async ({ request }) => {
    ({ adminToken, ownerToken } = await setBookingFeature(request, true, adminToken, ownerToken));
  });

  test.afterEach(async ({ request }) => {
    for (const id of createdIds) {
      await deleteBookingPage(request, ownerToken, id);
    }
    createdIds.clear();
    if (adminToken) {
      await setBookingFeature(request, true, adminToken, ownerToken).catch(() => undefined);
    }
    adminToken = '';
    ownerToken = '';
  });

  test('confirms a reducer-arranged pending request, cancels it, and reloads to single-use invalid', async ({ page, request, allowExpectedErrors }) => {
    allowExpectedErrors({
      reason: 'Reopening the original single-use booking link intentionally returns HTTP 409',
      http: { status: 409, method: 'POST', url: /\/api\/public\/booking\/confirm$/ },
    });
    const suffix = `${Date.now()}`;
    const created = await createBookingPage(
      request,
      ownerToken,
      bookingPage(`e2e-confirm-${suffix}`),
    );
    createdIds.add(created.id);
    const slot = await firstBookingSlot(request, created.slug);
    const email = `booking-confirm-${suffix}@example.test`;
    const verifyToken = `e2e-confirm-token-${suffix}`;

    // This is a real reducer arrange, not a raw booking_requests INSERT. It
    // supplies a known token while keeping email/object-store delivery out of
    // the browser contract under test.
    arrangePendingBooking({
      slug: created.slug,
      start: slot.start,
      email,
      name: 'Confirm E2E User',
      verifyToken,
    });

    const confirmations = countWrites(page, 'confirm');
    const confirmAck = page.waitForResponse((r) =>
      r.url().endsWith('/api/public/booking/confirm') && r.request().method() === 'POST',
    );
    await page.goto(`/book/confirm?token=${encodeURIComponent(verifyToken)}`);
    expect((await confirmAck).status()).toBe(200);
    await expect(page.getByText('Your booking is confirmed. A calendar invite is on its way.')).toBeVisible();

    await expect(page).toHaveURL(/\/book\/confirm$/);
    const cancellations = countWrites(page, 'cancel');
    const open = page.getByRole('button', { name: 'Cancel this booking', exact: true });
    const review = page.getByRole('dialog', { name: 'Cancel this booking?' });
    await open.click();
    await expect(review).toContainText('Cancellation cannot be undone.');
    await review.getByRole('button', { name: 'Go back' }).click();
    await expect(open).toBeFocused();
    expect(cancellations()).toBe(0);
    await open.click();
    const cancelAck = page.waitForResponse((r) =>
      r.url().endsWith('/api/public/booking/cancel') && r.request().method() === 'POST',
    );
    await review.getByRole('button', { name: 'Confirm cancellation' }).click();
    expect((await cancelAck).status()).toBe(200);
    await expect(page.getByText('This booking has been cancelled.')).toBeVisible();
    expect(cancellations()).toBe(1);
    await expect.poll(() => bookingRequestStatus(created.slug, email)).toBe('cancelled');

    // Reloading the cleaned landing must not repeat either write.
    page = await reloadAfterServiceWorkerControl(page);
    await expect(page.getByText('This link is invalid or has expired.')).toBeVisible();
    expect(confirmations()).toBe(1);
    expect(cancellations()).toBe(1);

    // Reopening the original link must still exercise the single-use 409.
    const reloadConfirm = page.waitForResponse((r) =>
      r.url().endsWith('/api/public/booking/confirm') && r.request().method() === 'POST',
    );
    await page.goto(`/book/confirm?token=${encodeURIComponent(verifyToken)}`);
    expect((await reloadConfirm).status()).toBe(409);
    expect(confirmations()).toBe(2);
    await expect(page.getByText('This link is invalid or has expired.')).toBeVisible();
  });

  test('renders invalid state for missing, bad-confirm, and bad-cancel tokens', async ({ page, allowExpectedErrors }) => {
    allowExpectedErrors(
      {
        reason: 'Invalid booking confirm token intentionally returns HTTP 409',
        http: { status: 409, method: 'POST', url: /\/api\/public\/booking\/confirm$/ },
      },
      {
        reason: 'Invalid booking cancel token intentionally returns HTTP 409',
        http: { status: 409, method: 'POST', url: /\/api\/public\/booking\/cancel$/ },
      },
    );
    await page.goto('/book/confirm');
    await expect(page.getByText('This link is invalid or has expired.')).toBeVisible();

    const badVerify = page.waitForResponse((r) =>
      r.url().endsWith('/api/public/booking/confirm') && r.request().method() === 'POST',
    );
    await page.goto(`/book/confirm?token=e2e-invalid-${Date.now()}`);
    expect((await badVerify).status()).toBe(409);
    await expect(page.getByText('This link is invalid or has expired.')).toBeVisible();

    const cancellations = countWrites(page, 'cancel');
    await page.goto(`/book/confirm?cancel=e2e-invalid-cancel-${Date.now()}`);
    const review = page.getByRole('dialog', { name: 'Cancel this booking?' });
    await expect(review).toContainText('booking email');
    await expect(page).toHaveURL(/\/book\/confirm$/);
    await page.keyboard.press('Escape');
    const open = page.getByRole('button', { name: 'Cancel this booking', exact: true });
    await expect(open).toBeFocused();
    expect(cancellations()).toBe(0);
    await open.click();
    const badCancel = page.waitForResponse((r) =>
      r.url().endsWith('/api/public/booking/cancel') && r.request().method() === 'POST',
    );
    await review.getByRole('button', { name: 'Confirm cancellation' }).click();
    expect((await badCancel).status()).toBe(409);
    expect(cancellations()).toBe(1);
    await expect(page.getByText('This link is invalid or has expired.')).toBeVisible();
  });
});

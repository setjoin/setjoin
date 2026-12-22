import { expect, test, type Page } from './fixtures/test';
import { reloadAfterServiceWorkerControl } from './helpers';
import { bookingRequestStatus, arrangePendingBooking, bookingPage, createBookingPage, deleteBookingPage, firstBookingSlot, setBookingFeature } from './booking-fixtures';

function countCancellations(page: Page) {
  let requests = 0;
  page.on('request', (req) => {
    if (req.method() === 'POST' && req.url().endsWith('/api/public/booking/cancel')) requests++;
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
      reason: 'Reloading a single-use booking verify URL intentionally returns HTTP 409',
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

    const confirmAck = page.waitForResponse((r) =>
      r.url().endsWith('/api/public/booking/confirm') && r.request().method() === 'POST',
    );
    await page.goto(`/book/confirm?token=${encodeURIComponent(verifyToken)}`);
    expect((await confirmAck).status()).toBe(200);
    await expect(page.getByText('Your booking is confirmed. A calendar invite is on its way.')).toBeVisible();

    const cancellations = countCancellations(page);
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

    // Reloading the original verify URL proves the token is single-use and
    // exercises the route's persisted invalid state, not only in-memory UI.
    let reloadConfirm: ReturnType<typeof page.waitForResponse>;
    page = await reloadAfterServiceWorkerControl(page, (reopened) => {
      reloadConfirm = reopened.waitForResponse((r) =>
        r.url().endsWith('/api/public/booking/confirm') && r.request().method() === 'POST',
      );
    });
    expect((await reloadConfirm!).status()).toBe(409);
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

    const cancellations = countCancellations(page);
    await page.goto(`/book/confirm?cancel=e2e-invalid-cancel-${Date.now()}`);
    const review = page.getByRole('dialog', { name: 'Cancel this booking?' });
    await expect(review).toContainText('booking email');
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

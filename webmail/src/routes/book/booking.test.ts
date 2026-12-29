import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  render,
  screen,
  fireEvent,
  waitFor,
  within,
} from "@testing-library/svelte/svelte5";
import { page } from "$app/state";
import { tick } from "svelte";
import { SvelteDate, SvelteURLSearchParams } from "svelte/reactivity";
import { localWeek } from "./window";
import PublicBookingPage from "./[slug]/+page.svelte";
import ConfirmPage from "./confirm/+page.svelte";

const {
  getBookingPage,
  getBookingSlots,
  submitBooking,
  confirmBooking,
  cancelBooking,
  BookingNotFoundError,
  BookingSlotGoneError,
  BookingTokenInvalidError,
} = vi.hoisted(() => {
  class BookingNotFoundError extends Error {}
  class BookingSlotGoneError extends Error {}
  class BookingTokenInvalidError extends Error {}
  return {
    getBookingPage: vi.fn(),
    getBookingSlots: vi.fn(),
    submitBooking: vi.fn(async () => {}),
    confirmBooking: vi.fn(),
    cancelBooking: vi.fn(async () => {}),
    BookingNotFoundError,
    BookingSlotGoneError,
    BookingTokenInvalidError,
  };
});

vi.mock("$lib/api/publicBooking", () => ({
  getBookingPage,
  getBookingSlots,
  submitBooking,
  confirmBooking,
  cancelBooking,
  BookingNotFoundError,
  BookingSlotGoneError,
  BookingTokenInvalidError,
}));

const META = {
  slug: "jane-30",
  title: "30 min chat",
  description: "A quick intro",
  durationMinutes: 30,
  timezone: "UTC",
  questions: [],
  ownerName: "Jane",
};

function futureSlot(hoursFromNow: number): { start: string; end: string } {
  const start = new SvelteDate(Date.now() + hoursFromNow * 3600_000);
  const end = new SvelteDate(start.getTime() + 30 * 60_000);
  return { start: start.toISOString(), end: end.toISOString() };
}

describe("/book/[slug] (public booking page)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (page as { params: Record<string, string> }).params = { slug: "jane-30" };
  });
  afterEach(() => {
    (page as { params: Record<string, string> }).params = {};
  });

  it("shows a generic not-found state for an unknown slug", async () => {
    getBookingPage.mockRejectedValue(new BookingNotFoundError());
    render(PublicBookingPage);
    await waitFor(() => {
      expect(screen.getByText("This page doesn't exist.")).toBeTruthy();
    });
  });

  it("shows a retryable error when slots fail to load and recovers without reloading the page", async () => {
    getBookingPage.mockResolvedValue(META);
    getBookingSlots
      .mockRejectedValueOnce(new Error("network down"))
      .mockResolvedValueOnce([futureSlot(48)]);
    render(PublicBookingPage);

    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toMatch(
        /couldn't load the available times/i,
      );
    });
    await fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    await waitFor(() => expect(screen.getByText("30 min chat")).toBeTruthy());
    expect(getBookingPage).toHaveBeenCalledTimes(2);
    expect(getBookingSlots).toHaveBeenCalledTimes(2);
  });

  it("renders slots grouped by day and reveals the form on pick", async () => {
    getBookingPage.mockResolvedValue(META);
    getBookingSlots.mockResolvedValue([futureSlot(48)]);
    render(PublicBookingPage);
    await waitFor(() => expect(screen.getByText("30 min chat")).toBeTruthy());

    const slotButtons = await screen.findAllByRole("button", { name: /./ });
    const timeSlot = slotButtons.find((b) =>
      b.getAttribute("aria-label")?.match(/\d/),
    );
    expect(timeSlot).toBeTruthy();
    await fireEvent.click(timeSlot!);

    await waitFor(() => expect(screen.getByText("Your details")).toBeTruthy());
  });

  it("submitting the form posts start/email/name/answers/website and shows the check-email state", async () => {
    getBookingPage.mockResolvedValue(META);
    getBookingSlots.mockResolvedValue([futureSlot(48)]);
    render(PublicBookingPage);
    await waitFor(() => expect(screen.getByText("30 min chat")).toBeTruthy());

    const slotButtons = await screen.findAllByRole("button", { name: /./ });
    const timeSlot = slotButtons.find((b) =>
      b.getAttribute("aria-label")?.match(/\d/),
    );
    await fireEvent.click(timeSlot!);
    await waitFor(() => expect(screen.getByText("Your details")).toBeTruthy());

    const emailInput = screen.getByLabelText("Email") as HTMLInputElement;
    await fireEvent.input(emailInput, { target: { value: "ext@example.org" } });
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));

    await waitFor(() => expect(submitBooking).toHaveBeenCalledTimes(1));
    const call = submitBooking.mock.calls[0] as unknown as [
      string,
      {
        start: string;
        email: string;
        name: string;
        answers: Record<string, string>;
        website: string;
      },
    ];
    expect(call[0]).toBe("jane-30");
    expect(call[1].email).toBe("ext@example.org");
    expect(call[1].website).toBe(""); // honeypot never filled by a real user
    expect(screen.getByText(/We sent a confirmation link/)).toBeTruthy();
  });

  it("a 409 slot-gone response re-fetches slots and announces assertively", async () => {
    getBookingPage.mockResolvedValue(META);
    getBookingSlots
      .mockResolvedValueOnce([futureSlot(48)])
      .mockResolvedValueOnce([]);
    submitBooking.mockRejectedValueOnce(new BookingSlotGoneError());
    render(PublicBookingPage);
    await waitFor(() => expect(screen.getByText("30 min chat")).toBeTruthy());

    const slotButtons = await screen.findAllByRole("button", { name: /./ });
    const timeSlot = slotButtons.find((b) =>
      b.getAttribute("aria-label")?.match(/\d/),
    );
    await fireEvent.click(timeSlot!);
    await waitFor(() => expect(screen.getByText("Your details")).toBeTruthy());

    const emailInput = screen.getByLabelText("Email") as HTMLInputElement;
    await fireEvent.input(emailInput, { target: { value: "ext@example.org" } });
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));

    await waitFor(() => expect(getBookingSlots).toHaveBeenCalledTimes(2));
    const live = document.querySelector('[aria-live="assertive"]');
    expect(live?.textContent).toMatch(/just taken/);
  });
});

describe("booking dates and in-flight selection (#897)", () => {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const localSlot = (day: number, hour: number) => ({
    start: new SvelteDate(2026, 2, day, hour).toISOString(),
    end: new SvelteDate(2026, 2, day, hour, 30).toISOString(),
  });

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new SvelteDate(2026, 2, 8, 0, 5).getTime());
    (page as { params: Record<string, string> }).params = { slug: META.slug };
    getBookingPage.mockResolvedValue({
      ...META,
      timezone: new SvelteDate(Date.now()).getTimezoneOffset() < 0 ? "America/Los_Angeles" : "Asia/Shanghai",
      questions: [{ id: "purpose", label: "Purpose", required: true }],
    });
    getBookingSlots.mockResolvedValue([localSlot(9, 14), localSlot(10, 10)]);
    submitBooking.mockReset().mockResolvedValue(undefined);
  });

  afterEach(() => {
    vi.useRealTimers();
    (page as { params: Record<string, string> }).params = {};
  });

  it("leaves no gap between weeks when the anchor date skips midnight", () => {
    // In America/Santiago, September 6 starts at 01:00 and September 13 at 00:00.
    const anchor = new SvelteDate(2026, 8, 6, 12).getTime();
    const midnight = new SvelteDate(2026, 8, 13).getTime();
    expect(localWeek(anchor, 0).end).toBe(midnight);
    expect(localWeek(anchor, 1)).toEqual({
      start: midnight, end: new SvelteDate(2026, 8, 20).getTime(),
    });
  });

  it("requests inclusive page dates but shows only starts in the local seven-day range", async () => {
    // The LA browser crosses the March DST boundary in 167 elapsed hours.
    // In Shanghai, the first local midnight still falls on March 7 in LA.
    const east = new SvelteDate(Date.now()).getTimezoneOffset() < 0;
    getBookingSlots.mockResolvedValue([
      localSlot(7, 23), localSlot(8, 1), localSlot(14, 23), localSlot(15, 0),
    ]);
    render(PublicBookingPage);
    await screen.findByText(META.title);
    expect(getBookingSlots).toHaveBeenCalledWith(
      META.slug,
      east ? "2026-03-07" : "2026-03-08",
      east ? "2026-03-14" : "2026-03-15",
    );
    const slots = screen.getAllByRole("button", { name: /\d:\d\d/ });
    expect(slots).toHaveLength(2);
    expect(slots[0]).toHaveAccessibleName(/Mar(?:ch)? 8.*01:00/);
    expect(slots[1]).toHaveAccessibleName(/Mar(?:ch)? 14.*23:00/);
    expect(document.body).toHaveTextContent(zone);
    expect(document.body).toHaveTextContent(east ? "America/Los_Angeles" : "Asia/Shanghai");
  });

  it("announces both years and the local zone on an empty week, then moves forward and back", async () => {
    vi.setSystemTime(new SvelteDate(2026, 11, 29, 12).getTime());
    getBookingSlots.mockResolvedValue([]);
    render(PublicBookingPage);
    await screen.findByText(META.title);
    expect(screen.queryByText(/just taken/i)).toBeNull();
    expect(screen.getByText(/no times available this week/i)).toBeVisible();
    const range = () => screen.getAllByRole("status").find((node) => node.textContent?.includes(zone));
    expect(range()).toHaveAttribute("aria-live", "polite");
    expect(range()).toHaveTextContent(/Dec(?:ember)? 29, 2026.*Jan(?:uary)? 4, 2027/);
    await fireEvent.click(screen.getByRole("button", { name: "Next week" }));
    await waitFor(() => expect(range()).toHaveTextContent(/Jan(?:uary)? 5, 2027.*Jan(?:uary)? 11, 2027/));
    await fireEvent.click(screen.getByRole("button", { name: "Previous week" }));
    await waitFor(() => expect(range()).toHaveTextContent(/Dec(?:ember)? 29, 2026.*Jan(?:uary)? 4, 2027/));
    expect(getBookingSlots).toHaveBeenCalledTimes(3);
  });

  it("distinguishes the two autumn instants even when both clocks read 01:30", async () => {
    vi.setSystemTime(new SvelteDate(2026, 9, 30, 12).getTime());
    const first = { start: "2026-11-01T08:30:00Z", end: "2026-11-01T08:45:00Z" };
    const second = { start: "2026-11-01T09:30:00Z", end: "2026-11-01T09:45:00Z" };
    getBookingSlots.mockResolvedValue([first, second]);
    render(PublicBookingPage);
    await screen.findByText(META.title);
    const slots = screen.getAllByRole("button", { name: /\d:\d\d/ });
    expect(slots).toHaveLength(2);
    expect(slots[0].textContent).not.toBe(slots[1].textContent);
    expect(slots[0].getAttribute("aria-label")).not.toBe(slots[1].getAttribute("aria-label"));
    await fireEvent.click(slots[1]);
    await fillDetails();
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));
    expect(submitBooking).toHaveBeenCalledWith(META.slug, expect.objectContaining({ start: second.start }));
  });

  async function fillDetails() {
    for (const [label, value] of [
      ["Name", "Example"], ["Email", "booker@example.test"], ["Purpose", "Planning"],
    ]) {
      await fireEvent.input(screen.getByLabelText(label), { target: { value } });
    }
  }

  async function startBooking() {
    render(PublicBookingPage);
    await fireEvent.click(await screen.findByRole("button", { name: /Mar(?:ch)? 9/ }));
    await fillDetails();
  }

  it("locks selection and form data during submission and repeats the submitted slot on the receipt", async () => {
    const pending = Promise.withResolvers<void>();
    submitBooking.mockReturnValueOnce(pending.promise);
    try {
      await startBooking();
      const book = screen.getByRole("button", { name: "Book" });
      const cancel = screen.getByRole("button", { name: "Cancel" });
      await fireEvent.click(book);
      expect(book).toBeDisabled();
      expect(cancel).toBeDisabled();
      for (const label of ["Name", "Email", "Purpose"]) {
        expect(screen.getByLabelText(label)).toBeDisabled();
      }
      await fireEvent.click(cancel);
      await fireEvent.submit(book.closest("form")!);
      expect(screen.queryByRole("button", { name: "Next week" })).toBeNull();
      expect(submitBooking).toHaveBeenCalledOnce();
      expect(submitBooking).toHaveBeenCalledWith(META.slug, {
        start: localSlot(9, 14).start, email: "booker@example.test", name: "Example",
        answers: { purpose: "Planning" }, website: "",
      });
      pending.resolve();
      expect(await screen.findByText(/We sent a confirmation link to booker@example\.test/)).toBeVisible();
      expect(document.body).toHaveTextContent(/Mar(?:ch)? 9.*14:00.*14:30/);
      expect(screen.queryByText(/booking is confirmed/i)).toBeNull();
    } finally {
      pending.resolve();
    }
  });

  it("keeps answers after a conflict, then submits the replacement slot exactly once", async () => {
    getBookingSlots.mockResolvedValueOnce([localSlot(9, 14)]).mockResolvedValueOnce([localSlot(10, 10)]);
    submitBooking.mockRejectedValueOnce(new BookingSlotGoneError());
    await startBooking();
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));
    const alternative = await screen.findByRole("button", { name: /Mar(?:ch)? 10/ });
    const notice = screen.getByText("That time was just taken — please pick another.");
    expect(notice).toHaveAttribute("aria-live", "assertive");
    expect(notice.compareDocumentPosition(alternative) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await fireEvent.click(alternative);
    expect(screen.getByLabelText("Name")).toHaveValue("Example");
    expect(screen.getByLabelText("Email")).toHaveValue("booker@example.test");
    expect(screen.getByLabelText("Purpose")).toHaveValue("Planning");
    expect(screen.queryByText(/just taken/i)).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));
    await screen.findByText(/We sent a confirmation link/);
    expect(submitBooking).toHaveBeenCalledTimes(2);
    expect(submitBooking).toHaveBeenLastCalledWith(META.slug, expect.objectContaining({
      start: localSlot(10, 10).start, answers: { purpose: "Planning" },
    }));
  });

  it("directs a booker to verify a lost submission without exposing the failure or offering an immediate repost", async () => {
    submitBooking.mockRejectedValueOnce(new TypeError("private transport detail"));
    await startBooking();
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));
    const warning = await screen.findByRole("alert");
    expect(warning).toHaveTextContent(/could not verify/i);
    expect(warning).toHaveTextContent(/email/i);
    expect(document.body).not.toHaveTextContent(/private transport detail|We sent a confirmation link/);
    expect(screen.queryByRole("button", { name: /^(Book|Retry)$/ })).toBeNull();
    expect(submitBooking).toHaveBeenCalledOnce();
  });

  it("keeps a conflicting draft through a failed refresh and recovers via reads only", async () => {
    getBookingSlots
      .mockResolvedValueOnce([localSlot(9, 14)])
      .mockRejectedValueOnce(new Error("network down"))
      .mockResolvedValueOnce([localSlot(10, 10)]);
    submitBooking.mockRejectedValueOnce(new BookingSlotGoneError());
    await startBooking();
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));
    const retry = await screen.findByRole("button", { name: "Retry" });
    expect(screen.queryByRole("button", { name: /Mar(?:ch)? 9/ })).toBeNull();
    expect(screen.getByText(/just taken/i)).toBeVisible();
    await fireEvent.click(retry);
    await fireEvent.click(await screen.findByRole("button", { name: /Mar(?:ch)? 10/ }));
    expect(screen.getByLabelText("Email")).toHaveValue("booker@example.test");
    expect(screen.getByLabelText("Purpose")).toHaveValue("Planning");
    expect(submitBooking).toHaveBeenCalledOnce();
  });

  it("drops removed and relabelled answers when a conflict retry refreshes the form", async () => {
    const purpose = { id: "purpose", label: "Purpose", required: true };
    getBookingPage
      .mockResolvedValueOnce({ ...META, questions: [
        purpose,
        { id: "notes", label: "Notes", required: false },
        { id: "contact", label: "Phone", required: false },
      ] })
      .mockResolvedValueOnce({ ...META, questions: [
        purpose, { id: "contact", label: "Company", required: false },
      ] });
    getBookingSlots
      .mockResolvedValueOnce([localSlot(9, 14)])
      .mockRejectedValueOnce(new Error("network down"))
      .mockResolvedValueOnce([localSlot(10, 10)]);
    submitBooking.mockRejectedValueOnce(new BookingSlotGoneError());
    await startBooking();
    await fireEvent.input(screen.getByLabelText("Notes"), { target: { value: "Draft" } });
    await fireEvent.input(screen.getByLabelText("Phone"), { target: { value: "123" } });
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));
    await fireEvent.click(await screen.findByRole("button", { name: "Retry" }));
    expect(submitBooking).toHaveBeenCalledWith(META.slug, expect.objectContaining({
      answers: { purpose: "Planning", notes: "Draft", contact: "123" },
    }));
    await fireEvent.click(await screen.findByRole("button", { name: /Mar(?:ch)? 10/ }));
    expect(screen.queryByLabelText("Notes")).toBeNull();
    expect(screen.getByLabelText("Company")).toHaveValue("");
    expect(screen.getByLabelText("Purpose")).toHaveValue("Planning");
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));
    expect(submitBooking).toHaveBeenCalledTimes(2);
    expect(submitBooking).toHaveBeenLastCalledWith(META.slug, expect.objectContaining({
      start: localSlot(10, 10).start, answers: { purpose: "Planning" },
    }));
  });

  it("does not carry a late submission into another booking page", async () => {
    const pending = Promise.withResolvers<void>();
    submitBooking.mockReturnValueOnce(pending.promise);
    const previous = render(PublicBookingPage);
    await fireEvent.click(await screen.findByRole("button", { name: /Mar(?:ch)? 9/ }));
    await fillDetails();
    await fireEvent.click(screen.getByRole("button", { name: "Book" }));
    previous.unmount();
    (page as { params: Record<string, string> }).params = { slug: "other-page" };
    getBookingPage.mockResolvedValueOnce({ ...META, slug: "other-page", title: "Other page" });
    render(PublicBookingPage);
    await screen.findByText("Other page");
    pending.resolve();
    await pending.promise;
    expect(screen.queryByText(/confirmation link/i)).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: /Mar(?:ch)? 10/ }));
    expect(screen.getByLabelText("Email")).toHaveValue("");
    expect(submitBooking).toHaveBeenCalledOnce();
  });

  it("fails closed on an unusable schedule zone without claiming an empty week", async () => {
    getBookingPage.mockResolvedValueOnce({ ...META, timezone: "Invalid/Zone" });
    render(PublicBookingPage);
    await screen.findByRole("alert");
    expect(getBookingSlots).not.toHaveBeenCalled();
    expect(screen.queryByText(/no times available|just taken/i)).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByRole("button", { name: /Mar(?:ch)? 9/ });
    expect(getBookingSlots).toHaveBeenCalledOnce();
  });
});

describe("/book/confirm (email-verification + cancel landing)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (page as { url: { searchParams: URLSearchParams } }).url.searchParams =
      new URLSearchParams();
  });
  afterEach(() => {
    (page as { url: { searchParams: URLSearchParams } }).url.searchParams =
      new URLSearchParams();
  });

  it("confirms a valid token and shows the confirmed state", async () => {
    (page as { url: { searchParams: URLSearchParams } }).url.searchParams =
      new URLSearchParams("token=tok1");
    confirmBooking.mockResolvedValue({ ok: true, cancelToken: "cxl1" });
    render(ConfirmPage);
    await waitFor(() =>
      expect(screen.getByText(/booking is confirmed/i)).toBeTruthy(),
    );
    expect(confirmBooking).toHaveBeenCalledWith("tok1");
  });

  it("shows an invalid-token state for a bad/expired token", async () => {
    (page as { url: { searchParams: URLSearchParams } }).url.searchParams =
      new URLSearchParams("token=bad");
    confirmBooking.mockRejectedValue(new BookingTokenInvalidError());
    render(ConfirmPage);
    await waitFor(() =>
      expect(screen.getByText(/invalid or has expired/i)).toBeTruthy(),
    );
  });

  it.each(["email link", "confirmed page"])(
    "reviews cancellation from the %s and sends it only after explicit confirmation",
    async (entry) => {
      const fromEmail = entry === "email link";
      (page as { url: { searchParams: URLSearchParams } }).url.searchParams =
        new URLSearchParams(fromEmail ? "cancel=cxl1" : "token=tok1");
      confirmBooking.mockResolvedValue({ ok: true, cancelToken: "cxl1" });
      const pending = Promise.withResolvers<void>();
      cancelBooking.mockReset().mockReturnValueOnce(pending.promise);
      render(ConfirmPage);
      const openReview = async () => {
        const button = await screen.findByRole("button", {
          name: "Cancel this booking",
        });
        await fireEvent.click(button);
      };
      if (!fromEmail) await openReview();
      expect(confirmBooking).toHaveBeenCalledTimes(fromEmail ? 0 : 1);
      expect(cancelBooking).not.toHaveBeenCalled();

      const review = () => screen.getByRole("dialog", { name: "Cancel this booking?" });
      expect(review()).toHaveTextContent(/booking email/i);
      expect(review()).toHaveTextContent(/cannot be undone/i);
      expect(document.body).not.toHaveTextContent("cxl1");
      await fireEvent.keyDown(document, { key: "Escape" });
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(cancelBooking).not.toHaveBeenCalled();

      await openReview();
      await fireEvent.click(within(review()).getByRole("button", { name: "Go back" }));
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(cancelBooking).not.toHaveBeenCalled();

      await openReview();
      const commit = within(review()).getByRole("button", {
        name: "Confirm cancellation",
      });
      await Promise.all([fireEvent.click(commit), fireEvent.click(commit)]);
      expect(cancelBooking).toHaveBeenCalledTimes(1);
      expect(cancelBooking).toHaveBeenCalledWith("cxl1");
      expect(screen.getByRole("status")).toHaveTextContent(/cancelling/i);
      expect(screen.queryByText(/has been cancelled/i)).toBeNull();
      pending.resolve();
      await waitFor(() =>
        expect(screen.getByText(/has been cancelled/i)).toBeTruthy(),
      );
      expect(cancelBooking).toHaveBeenCalledTimes(1);
    },
  );

  it("keeps the verification link out of history and labels the operation before and after the receipt", async () => {
    const previous = window.location.href;
    const previousPath = page.url.pathname;
    page.url.pathname = "/book/confirm";
    page.url.searchParams.set("token", "sample-verify");
    const pending = Promise.withResolvers<{ ok: true }>();
    confirmBooking.mockReturnValueOnce(pending.promise);
    try {
      history.replaceState(history.state, "", "/book/confirm?token=sample-verify");
      render(ConfirmPage);
      expect(window.location.search).toBe("");
      expect(screen.getByRole("heading", { name: "Confirming booking" })).toBeVisible();
      expect(document.title).toContain("Confirming booking");
      expect(screen.getByRole("status")).toHaveTextContent(/confirming/i);
      pending.resolve({ ok: true });
      expect(await screen.findByRole("heading", { name: "Booking confirmed" })).toBeVisible();
      expect(document.title).toContain("Booking confirmed");
      expect(screen.getByRole("status")).toHaveTextContent(/booking is confirmed/i);
      expect(screen.getByRole("status")).toHaveTextContent(/contact the organizer/i);
      expect(screen.queryByRole("button", { name: "Cancel this booking" })).toBeNull();
      expect(confirmBooking).toHaveBeenCalledOnce();
      expect(cancelBooking).not.toHaveBeenCalled();
    } finally {
      pending.resolve({ ok: true });
      page.url.pathname = previousPath;
      history.replaceState(history.state, "", previous);
    }
  });

  it("binds cancellation review to the latest link and ignores a late verification on the same page", async () => {
    const params = new SvelteURLSearchParams("token=first");
    (page as { url: { searchParams: URLSearchParams } }).url.searchParams = params;
    const pending = Promise.withResolvers<{ ok: true; cancelToken: string }>();
    confirmBooking.mockReturnValueOnce(pending.promise);
    try {
      render(ConfirmPage);
      expect(confirmBooking).toHaveBeenCalledWith("first");
      params.set("source", "email");
      await tick();
      expect(confirmBooking).toHaveBeenCalledOnce();

      params.delete("token");
      params.set("cancel", "second");
      await tick();
      expect(screen.getByRole("dialog")).toBeVisible();
      pending.resolve({ ok: true, cancelToken: "previous" });
      await pending.promise;
      await tick();
      expect(screen.queryByText(/booking is confirmed/i)).toBeNull();
      expect(cancelBooking).not.toHaveBeenCalled();
      await fireEvent.click(screen.getByRole("button", { name: "Confirm cancellation" }));
      expect(cancelBooking).toHaveBeenCalledOnce();
      expect(cancelBooking).toHaveBeenCalledWith("second");
    } finally {
      pending.resolve({ ok: true, cancelToken: "previous" });
    }
  });

  it("uses the new cancellation link and ignores its late receipt after an ambiguous link", async () => {
    const params = new SvelteURLSearchParams("cancel=first");
    (page as { url: { searchParams: URLSearchParams } }).url.searchParams = params;
    const pending = Promise.withResolvers<void>();
    cancelBooking.mockReturnValueOnce(pending.promise);
    try {
      render(ConfirmPage);
      params.set("cancel", "second");
      await tick();
      await fireEvent.click(screen.getByRole("button", { name: "Confirm cancellation" }));
      expect(cancelBooking).toHaveBeenCalledWith("second");
      params.append("cancel", "third");
      await tick();
      expect(screen.getByRole("status")).toHaveTextContent(/invalid or has expired/i);
      pending.resolve();
      await pending.promise;
      await tick();
      expect(screen.getByRole("status")).toHaveTextContent(/invalid or has expired/i);
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(screen.queryByRole("button", { name: "Cancel this booking" })).toBeNull();
      expect(cancelBooking).toHaveBeenCalledOnce();
      expect(confirmBooking).not.toHaveBeenCalled();
    } finally {
      pending.resolve();
    }
  });

  it("does not act on a link with both operations", async () => {
    page.url.searchParams.set("token", "sample-verify");
    page.url.searchParams.set("cancel", "sample-cancel");
    render(ConfirmPage);
    expect(await screen.findByText(/invalid or has expired/i)).toBeVisible();
    expect(screen.getByRole("status")).toHaveTextContent(/latest booking email/i);
    expect(screen.getByRole("status")).toHaveTextContent(/organizer/i);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(confirmBooking).not.toHaveBeenCalled();
    expect(cancelBooking).not.toHaveBeenCalled();
  });

  it.each(["confirmation", "cancellation"])(
    "keeps a lost %s response distinct from an expired or successful link",
    async (action) => {
      const cancel = action === "cancellation";
      page.url.searchParams.set(cancel ? "cancel" : "token", "sample-link");
      const lost = new TypeError("private transport detail");
      if (cancel) cancelBooking.mockRejectedValueOnce(lost);
      else confirmBooking.mockRejectedValueOnce(lost);
      render(ConfirmPage);
      if (cancel) {
        await fireEvent.click(screen.getByRole("button", { name: "Confirm cancellation" }));
      }
      const status = screen.getByRole("status");
      await waitFor(() => expect(status).toHaveTextContent(/could not verify/i));
      expect(status).toHaveTextContent(/organizer/i);
      expect(document.body).not.toHaveTextContent(/private transport detail|sample-link|has expired|is confirmed|has been cancelled/i);
      expect(screen.queryByRole("button", { name: /retry|cancel this booking/i })).toBeNull();
      expect(confirmBooking).toHaveBeenCalledTimes(cancel ? 0 : 1);
      expect(cancelBooking).toHaveBeenCalledTimes(cancel ? 1 : 0);
    },
  );

  it("describes an explicit rate limit without claiming the result is unknown", async () => {
    page.url.searchParams.set("token", "sample-verify");
    confirmBooking.mockRejectedValueOnce(Object.assign(new Error("rate limit"), { status: 429 }));
    render(ConfirmPage);
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(/temporarily unavailable/i));
    expect(screen.getByRole("status")).not.toHaveTextContent(/expired|could not verify/i);
    expect(confirmBooking).toHaveBeenCalledOnce();
  });

  it("explains an unavailable slot at confirmation without showing appointment details", async () => {
    page.url.searchParams.set("token", "sample-verify");
    confirmBooking.mockRejectedValueOnce(new BookingSlotGoneError());
    render(ConfirmPage);
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(/time is no longer available/i));
    expect(screen.getByRole("status")).not.toHaveTextContent(/expired|sample-verify/i);
    expect(confirmBooking).toHaveBeenCalledOnce();
  });

  it("labels cancellation progress and success separately, without retaining the link in history", async () => {
    const before = window.location.href;
    const pending = Promise.withResolvers<void>();
    try {
      history.replaceState(history.state, "", "/book/confirm?cancel=sample");
      page.url.searchParams.set("cancel", "sample");
      cancelBooking.mockReset().mockReturnValueOnce(pending.promise);
      render(ConfirmPage);
      expect(window.location.search).toBe("");
      await fireEvent.click(screen.getByRole("button", { name: "Confirm cancellation" }));
      expect(document.title).toContain("Cancelling booking");
      expect(screen.getByRole("heading", { name: "Cancelling booking" })).toBeVisible();
      expect(screen.getByRole("status")).toHaveTextContent(/cancelling/i);
      pending.resolve();
      await screen.findByRole("heading", { name: "Booking cancelled" });
      expect(document.title).toContain("Booking cancelled");
      expect(screen.getByRole("status")).toHaveTextContent(/has been cancelled/i);
      expect(screen.queryByRole("button", { name: /undo/i })).toBeNull();
      expect(cancelBooking).toHaveBeenCalledOnce();
    } finally {
      pending.resolve();
      history.replaceState(history.state, "", before);
    }
  });

  it.each([404, 409])("does not infer expiry or a temporary outage from an unclassified %i link refusal", async (code) => {
    page.url.searchParams.set("token", "sample");
    confirmBooking.mockRejectedValueOnce(code === 404
      ? new BookingNotFoundError()
      : Object.assign(new Error("private response"), { status: code }));
    render(ConfirmPage);
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(/latest booking email/i));
    expect(screen.getByRole("status")).toHaveTextContent(/organizer/i);
    expect(document.body).not.toHaveTextContent(/private response|expired|temporarily|is confirmed|has been cancelled/i);
    expect(cancelBooking).not.toHaveBeenCalled();
  });
});

import { test, expect } from "./fixtures/test";
import { CONSOLES } from "../src/lib/admin/consoles";

interface ExpectedHTTPFailure {
  status: number;
  url: RegExp;
  visible: RegExp;
}

// These are deliberate default-stack states, not blanket status exceptions.
// Each entry pins the exact request and the operator-visible explanation.
const EXPECTED_HTTP_FAILURES: Record<string, ExpectedHTTPFailure[]> = {
  "/admin/storage": [
    {
      status: 503,
      url: /\/api\/admin\/storage\/status$/,
      visible: /Service temporarily unavailable|服务暂时不可用/,
    },
  ],
  "/admin/migration": [
    {
      status: 404,
      url: /\/api\/admin\/migration\/source\/imap$/,
      visible: /Source Configuration/,
    },
  ],
  "/admin/guests": [
    {
      status: 404,
      url: /\/api\/admin\/guests$/,
      visible: /Feature disabled|功能已关闭/,
    },
    {
      status: 404,
      url: /\/api\/admin\/guest-profiles$/,
      visible: /Feature disabled|功能已关闭/,
    },
    {
      status: 404,
      url: /\/api\/admin\/guest-profile-domains$/,
      visible: /Feature disabled|功能已关闭/,
    },
  ],
  "/admin/chat-compliance": [
    {
      status: 404,
      url: /\/api\/admin\/chat-compliance\/overview$/,
      visible: /Feature disabled|功能已关闭/,
    },
  ],
};

// The heading can render before a response replaces the page with its error
// boundary. Require the real initial reads and a usable view after settlement.
const REQUIRED_GETS: Record<string, string[]> = {
  "/admin/updates": [
    "/api/admin/updates/summary",
    "/api/admin/updates/devices?limit=50&offset=0",
  ],
  "/admin/dmarc": [
    "/api/admin/dmarc/live",
    "/api/admin/dmarc/failures?limit=100",
    "/api/admin/dmarc/trend",
  ],
  "/admin/mam/policies": ["/api/admin/mam/policies"],
  "/admin/terms-of-use": ["/api/admin/terms-of-use"],
  "/admin/drive": ["/api/drive/spaces?admin=1"],
  "/admin/system": [
    "/api/admin/system/config?prefix=listen.addr",
    "/api/admin/system/config?prefix=http.mode",
  ],
};

/**
 * Every canonical admin navigation target must load through the real gateway.
 * Feature-specific specs own mutations and option matrices; this suite is the
 * source-bound route/visibility/error floor and grows automatically with the
 * console catalog.
 */
test.describe("Canonical admin route matrix @admin", () => {
  for (const item of CONSOLES.flatMap((console) => console.items)) {
    test(`${item.path} loads with its exact browser and API state`, async ({
      page,
      allowExpectedErrors,
    }) => {
      const httpFailures: Array<{
        status: number;
        method: string;
        url: string;
      }> = [];
      const requestedPaths: string[] = [];
      const expectedFailures = EXPECTED_HTTP_FAILURES[item.path] ?? [];
      if (expectedFailures.length > 0) {
        allowExpectedErrors(
          ...expectedFailures.map((expected) => ({
            reason: `${item.path} expects default-stack HTTP ${expected.status} for ${expected.url}`,
            http: { method: "GET", status: expected.status, url: expected.url },
          })),
        );
      }

      await page.addInitScript(() => {
        const trackedWindow = window as typeof window & {
          __setjoinPendingFetches?: number;
        };
        trackedWindow.__setjoinPendingFetches = 0;
        const originalFetch = window.fetch.bind(window);
        window.fetch = async (...args) => {
          trackedWindow.__setjoinPendingFetches =
            (trackedWindow.__setjoinPendingFetches ?? 0) + 1;
          try {
            return await originalFetch(...args);
          } finally {
            trackedWindow.__setjoinPendingFetches = Math.max(
              0,
              (trackedWindow.__setjoinPendingFetches ?? 1) - 1,
            );
          }
        };
      });

      page.on("response", (response) => {
        if (response.status() >= 400) {
          httpFailures.push({
            status: response.status(),
            method: response.request().method(),
            url: response.url(),
          });
        }
      });
      page.on("request", (request) => {
        const url = new URL(request.url());
        requestedPaths.push(url.pathname + url.search);
      });

      const reads = (REQUIRED_GETS[item.path] ?? []).map((path) =>
        page.waitForResponse((response) => {
          const url = new URL(response.url());
          return response.request().method() === "GET" && url.pathname + url.search === path;
        }),
      );
      const [response, ...loaded] = await Promise.all([
        page.goto(item.path, { waitUntil: "domcontentloaded" }),
        ...reads,
      ]);
      expect(response?.status(), `${item.path} document status`).toBeLessThan(
        400,
      );
      for (const read of loaded) expect(read.status(), read.url()).toBe(200);
      const heading = page.locator('main h1, main [role="heading"][aria-level="1"], h1').first();
      await expect(heading).toBeVisible();
      await page.waitForFunction(async () => {
        const trackedWindow = window as typeof window & {
          __setjoinPendingFetches?: number;
        };
        if ((trackedWindow.__setjoinPendingFetches ?? 0) !== 0) return false;
        await new Promise<void>((resolve) =>
          requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
        );
        return (trackedWindow.__setjoinPendingFetches ?? 0) === 0;
      });

      await expect(heading).toBeVisible();
      if (item.path === "/admin/updates") {
        const summary = await loaded[0].json();
        const { devices } = await loaded[1].json();
        expect(Array.isArray(devices)).toBe(true);
        await expect(heading).toHaveText("Client Versions");
        await expect(page.getByText("Total devices", { exact: true })).toBeVisible();
        if (summary.total_devices === 0) {
          expect(devices).toHaveLength(0);
          await expect(page.getByText("No devices registered.", { exact: true })).toBeVisible();
        } else {
          expect(devices.length).toBeGreaterThan(0);
          await expect(page.getByText("Version Distribution", { exact: true })).toBeVisible();
        }
      } else if (item.path === "/admin/drive") {
        const spaces = await loaded[0].json();
        expect(Array.isArray(spaces)).toBe(true);
        await expect(page.getByText(spaces.length ? "Active checkouts" : "No spaces found.", { exact: true })).toBeVisible();
      } else if (item.path === "/admin/system") {
        await expect(page.getByLabel("Listen address")).toHaveValue(":80");
        await expect(page.getByLabel("HTTP port mode")).toHaveValue("redirect");
      } else if (item.path === "/admin/terms-of-use") {
        await expect(page.getByRole("row", { name: /E2E Acceptable Use/ })).toBeVisible();
      } else if (item.path === "/admin/mam/policies") {
        await expect(page.getByText("Global policies", { exact: true })).toBeVisible();
        await expect(page.getByText("Group policies", { exact: true })).toBeVisible();
      } else if (item.path === "/admin/dmarc") {
        await expect(page.getByRole("columnheader", { name: "Domain", exact: true })).toBeVisible();
      } else if (item.path === "/admin/logs") {
        await expect(page.getByRole("tab", { name: "System", exact: true })).toHaveAttribute("aria-selected", "true");
        await expect(page.getByText(/System logs are unavailable/i)).toBeVisible();
        await expect(page.getByLabel("Search messages")).toBeDisabled();
        expect(
          requestedPaths.some((path) => path.startsWith("/api/admin/system/logs")),
          "/admin/logs must not call the retired system log endpoint",
        ).toBe(false);
      }

      const unexpectedFailures = httpFailures.filter(
        (failure) =>
          !expectedFailures.some(
            (expected) =>
              failure.method === "GET" &&
              expected.status === failure.status &&
              expected.url.test(failure.url),
          ),
      );
      expect(
        unexpectedFailures,
        `${item.path} unexpected HTTP failures`,
      ).toEqual([]);
      for (const expectedFailure of expectedFailures) {
        expect(
          httpFailures.some(
            (failure) =>
              failure.method === "GET" &&
              expectedFailure.status === failure.status &&
              expectedFailure.url.test(failure.url),
          ),
          `${item.path} expected ${expectedFailure.status} ${expectedFailure.url}`,
        ).toBe(true);
        await expect(
          page.getByText(expectedFailure.visible).first(),
        ).toBeVisible();
      }

      await expect(page).toHaveURL(
        new RegExp(
          `${item.path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:/|\\?|$)`,
        ),
      );
    });
  }
});

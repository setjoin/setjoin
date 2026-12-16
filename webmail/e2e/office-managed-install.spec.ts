import { test, expect } from "./fixtures/test";

test.describe("Admin Apps read-only Collabora boundary @admin", () => {
  test("shows retired managed installation notice, keeps history readable, and navigates to /admin/office", async ({
    page,
  }) => {
    const mutations: string[] = [];
    page.on("request", (request) => {
      const pathname = new URL(request.url()).pathname;
      if (pathname.startsWith("/api/admin/apps") && request.method() !== "GET") {
        mutations.push(`${request.method()} ${pathname}`);
      }
    });

    const catalog = page.waitForResponse(
      (response) =>
        new URL(response.url()).pathname === "/api/admin/apps" &&
        response.request().method() === "GET",
    );
    await page.goto("/admin/apps");
    const response = await catalog;
    expect(response.status()).toBe(200);
    const { app } = (await response.json()) as {
      app: { managedDeliveryEnabled: boolean; allowedActions: string[] };
    };
    expect(app.managedDeliveryEnabled).toBe(false);
    expect(app.allowedActions).not.toContain("install");

    await expect(
      page.getByRole("heading", { name: "Applications", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Collabora CODE", exact: true }),
    ).toBeVisible();
    await expect(page.locator("[data-managed-install-retired]")).toContainText(
      "Managed Collabora installation is retired",
    );
    await expect(
      page.getByRole("heading", { name: "Installed revisions", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Operations", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Install", exact: true }),
    ).toHaveCount(0);
    await expect(page.getByRole("dialog")).toHaveCount(0);

    const officeGet = page.waitForResponse(
      (res) =>
        new URL(res.url()).pathname === "/api/admin/office" &&
        res.request().method() === "GET",
    );
    await page
      .getByRole("link", { name: "Open Office configuration", exact: true })
      .click();
    expect((await officeGet).status()).toBe(200);
    await expect(page).toHaveURL(/\/admin\/office(?:\?|$)/);
    await expect(
      page.getByRole("heading", { name: "Office", exact: true }),
    ).toBeVisible();
    expect(mutations).toEqual([]);
  });
});

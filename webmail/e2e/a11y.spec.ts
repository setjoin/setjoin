import { test, expect, type Page } from './fixtures/test';
import AxeBuilder from '@axe-core/playwright';
import { expectVisibleFocusOutline } from './a11y-helpers';
import { apiToken, loginAsAdmin, loginAsUser, setFeature } from './helpers';
import { TEST_USERS } from './fixtures/test-data';

type Theme = 'light' | 'dark';

const THEMES: readonly Theme[] = ['light', 'dark'];
const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'];
const FAILING_IMPACTS = new Set(['critical', 'serious', 'moderate']);

interface AxeExclusion {
  selector: string;
  justification: string;
}

interface ExpectAccessibleOptions {
  exclude?: AxeExclusion[];
}

async function expectAccessible(
  page: Page,
  label: string,
  options: ExpectAccessibleOptions = {},
): Promise<void> {
  let builder = new AxeBuilder({ page }).withTags(WCAG_TAGS);
  for (const entry of options.exclude ?? []) {
    if (!entry.justification.trim()) {
      throw new Error(`Axe exclusion for "${entry.selector}" on "${label}" requires a non-empty justification`);
    }
    builder = builder.exclude(entry.selector);
  }

  const results = await builder.analyze();
  const violations = results.violations.filter(
    (v) => v.impact !== undefined && v.impact !== null && FAILING_IMPACTS.has(v.impact),
  );
  const diagnostics = violations.map((v) => ({
    id: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.map((n) => ({
      target: n.target,
      failureSummary: n.failureSummary,
    })),
  }));

  expect(
    violations,
    `Accessibility violations (${label}):\n${JSON.stringify(diagnostics, null, 2)}`,
  ).toEqual([]);
}

async function setTheme(page: Page, theme: Theme): Promise<void> {
  await page.emulateMedia({ colorScheme: theme });
  await page.addInitScript((mode: Theme) => {
    localStorage.setItem('sj-theme', mode);
  }, theme);
}

async function expectTheme(page: Page, theme: Theme): Promise<void> {
  if (theme === 'dark') {
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  } else {
    await expect(page.locator('html')).not.toHaveAttribute('data-theme', 'dark');
  }
}

// Logged-OUT a11y check: an empty storageState overrides the project's
// logged-in fixture (cookies + localStorage) so the login page renders rather
// than redirecting to /apps. Keep this describe title untagged so it runs under
// both browser projects and the static PR check.
test.describe('Accessibility basics (login page)', () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test('login page has accessible form elements', async ({ page }) => {
    await page.goto('/');
    // Labels are associated via for/id by the Input primitive; if this regresses
    // the form is inaccessible (or the anonymous shell is stuck — see the redirect
    // loop fixed in +layout.svelte).
    await expect(page.getByLabel(/email/i)).toBeVisible();
    await expect(page.getByLabel(/password/i)).toBeVisible();
    await expect(page.getByRole('button', { name: /continue/i })).toBeVisible();
  });

  for (const theme of THEMES) {
    test(`login page (${theme}) has no WCAG AA accessibility violations`, async ({ page }) => {
      await setTheme(page, theme);
      await page.goto('/');
      await expectTheme(page, theme);
      await expect(page.getByLabel(/email/i)).toBeVisible();
      await expect(page.getByLabel(/password/i)).toBeVisible();
      await expect(page.getByRole('button', { name: /continue/i })).toBeVisible();
      await expectAccessible(page, `login (${theme})`);
    });
  }

  test('login page (forced-colors) passes WCAG AA and shows visible focus outlines', async ({ page }) => {
    await page.emulateMedia({ forcedColors: 'active' });
    await page.goto('/');
    const emailInput = page.getByLabel(/email/i);
    const passwordInput = page.getByLabel(/password/i);
    const continueBtn = page.getByRole('button', { name: /continue/i });
    await expect(emailInput).toBeVisible();
    await expect(passwordInput).toBeVisible();
    await expect(continueBtn).toBeVisible();

    const activeForcedColors = await page.evaluate(() => window.matchMedia('(forced-colors: active)').matches);
    expect(activeForcedColors).toBe(true);

    await expectAccessible(page, 'login (forced-colors)');
    await expectVisibleFocusOutline(page, emailInput);
    await expectVisibleFocusOutline(page, passwordInput);

    // The static server deliberately answers unknown discovery requests with a 404.
    // Keep the browser error guard active while exercising the successful form state.
    const origin = new URL(page.url()).origin;
    const discovery = new URL('/api/discover?domain=test.local', origin).href;
    let reads = 0;
    // A controlling service worker can own the same GET on a warm page.
    await page.context().route((url) => url.href === discovery, async (route) => {
      expect(route.request().method()).toBe('GET');
      reads += 1;
      await route.fulfill({ status: 200, json: { url: origin, login_field: 'email' } });
    });
    const discovered = page.waitForResponse(discovery);

    // Continue stays disabled until both fields have text; populate to test enabled button focus.
    await emailInput.fill('alice@test.local');
    await passwordInput.fill('TestPass123!');
    await expect(continueBtn).toBeEnabled();
    const response = await discovered;
    expect(response.status()).toBe(200);
    await expectVisibleFocusOutline(page, continueBtn);
    expect(reads).toBe(1);
  });
});

interface UserRouteCase {
  rail: string;
  path: string;
  url: RegExp;
  appId?: 'drive' | 'meet' | 'chat';
  featureKey?: string;
  loadingSelector?: string;
}

const USER_ROUTES: readonly UserRouteCase[] = [
  { rail: 'Mail', path: '/inbox', url: /\/inbox/ },
  { rail: 'Calendar', path: '/calendar', url: /\/calendar/ },
  { rail: 'Contacts', path: '/contacts', url: /\/contacts/ },
  { rail: 'Tasks', path: '/tasks', url: /\/tasks/ },
  {
    rail: 'Drive',
    path: '/drive',
    url: /\/drive/,
    appId: 'drive',
    featureKey: 'feature.drive',
    loadingSelector: '.drive-app__loading',
  },
  {
    rail: 'Meet',
    path: '/meet',
    url: /\/meet/,
    appId: 'meet',
    featureKey: 'feature.meet',
    loadingSelector: '.meet-app__loading',
  },
  {
    rail: 'Chat',
    path: '/chat',
    url: /\/chat/,
    appId: 'chat',
    featureKey: 'feature.chat',
    loadingSelector: '.chat-app__loading',
  },
  { rail: 'Settings', path: '/settings', url: /\/settings/ },
];

async function waitForAppCapability(
  page: Page,
  appId: string,
  expected: boolean,
): Promise<void> {
  await expect
    .poll(
      async () => {
        const res = await page.request.get('/.well-known/jmap');
        if (!res.ok()) return null;
        const body = (await res.json()) as {
          effectiveCapabilities?: { apps?: Record<string, boolean> };
        };
        return body.effectiveCapabilities?.apps?.[appId] ?? null;
      },
      { timeout: 10000 },
    )
    .toBe(expected);
}

// Authenticated user shell: each core app route renders in both light and dark
// themes without bouncing to login, preserves its URL and shell landmarks, and
// passes WCAG AA axe checks. Default-OFF capability apps (e.g. Chat, Meet) are
// temporarily enabled only when disabled on the target stack and restored in
// afterEach so +layout.svelte's capability route guard keeps them mounted.
test.describe('Accessibility basics (authenticated user routes) @user', () => {
  let adminToken = '';
  let flippedApp: { appId: string; featureKey: string } | null = null;

  test.afterEach(async ({ page, request }) => {
    if (!flippedApp) return;
    const { appId, featureKey } = flippedApp;
    flippedApp = null;
    await setFeature(request, adminToken, featureKey, false);
    await waitForAppCapability(page, appId, false);
  });

  for (const app of USER_ROUTES) {
    for (const theme of THEMES) {
      test(`${app.rail} page (${theme}) loads and passes WCAG AA accessibility checks`, async ({
        page,
        request,
      }) => {
        await loginAsUser(page);

        if (app.appId && app.featureKey) {
          const capRes = await page.request.get('/.well-known/jmap');
          const capJson = (await capRes.json()) as {
            effectiveCapabilities?: { apps?: Record<string, boolean> };
          };
          if (capJson.effectiveCapabilities?.apps?.[app.appId] === false) {
            adminToken = await apiToken(request, TEST_USERS.admin.email, TEST_USERS.admin.password);
            await setFeature(request, adminToken, app.featureKey, true);
            flippedApp = { appId: app.appId, featureKey: app.featureKey };
            await waitForAppCapability(page, app.appId, true);
          }
        }

        await setTheme(page, theme);
        await page.goto(app.path);
        await expectTheme(page, theme);
        await expect(page).toHaveURL(app.url);
        await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
        await expect(page.getByLabel(/password/i)).toHaveCount(0);
        await expect
          .poll(async () => (await page.locator('#main-content').boundingBox())?.width ?? 0)
          .toBeGreaterThan(0);

        if (app.loadingSelector) {
          await expect(page.locator(app.loadingSelector)).toHaveCount(0, { timeout: 15000 });
        }
        await expect(page.locator('#main-content [aria-busy="true"]')).toHaveCount(0, { timeout: 15000 });

        await expectAccessible(page, `${app.rail} ${app.path} (${theme})`);
      });
    }
  }

  for (const app of USER_ROUTES.filter((r) => r.path === '/inbox' || r.path === '/settings')) {
    test(`${app.rail} page (forced-colors) passes WCAG AA and shows visible focus outlines`, async ({ page }) => {
      await loginAsUser(page);
      await page.emulateMedia({ forcedColors: 'active' });
      await page.goto(app.path);
      await expect(page).toHaveURL(app.url);
      await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
      await expect(page.locator('#main-content [aria-busy="true"]')).toHaveCount(0, { timeout: 15000 });

      await expectAccessible(page, `${app.rail} ${app.path} (forced-colors)`);
      const focusTarget =
        app.path === '/inbox'
          ? page
              .locator('#main-content button[data-tour="compose"]:visible')
              .and(page.getByRole('button', { name: /compose/i }))
              .first()
          : page.locator('#main-content a, #main-content button, #main-content input, #main-content select').first();
      await expect(focusTarget).toBeVisible();
      await expect(focusTarget).toBeEnabled();
      await expectVisibleFocusOutline(page, focusTarget);
    });
  }
});

interface AdminRouteCase {
  name: string;
  path: string;
  url: RegExp;
}

const ADMIN_ROUTES: readonly AdminRouteCase[] = [
  { name: 'Dashboard', path: '/admin', url: /\/admin\/?$/ },
  { name: 'Users', path: '/admin/users', url: /\/admin\/users/ },
  { name: 'Domains', path: '/admin/domains', url: /\/admin\/domains/ },
  { name: 'Features', path: '/admin/features', url: /\/admin\/features/ },
  { name: 'Audit log', path: '/admin/audit', url: /\/admin\/audit/ },
  { name: 'Roles', path: '/admin/roles', url: /\/admin\/roles/ },
];

test.describe('Accessibility basics (admin routes) @admin', () => {
  for (const route of ADMIN_ROUTES) {
    for (const theme of THEMES) {
      test(`Admin ${route.name} (${theme}) loads and passes WCAG AA accessibility checks`, async ({
        page,
      }) => {
        await loginAsAdmin(page);
        await setTheme(page, theme);
        await page.goto(route.path);
        await expectTheme(page, theme);
        await expect(page).toHaveURL(route.url);
        await expect(
          page.locator('main h1, main [role="heading"][aria-level="1"], h1').first(),
        ).toBeVisible({ timeout: 15000 });
        await expect(page.locator('main [aria-busy="true"]')).toHaveCount(0, { timeout: 15000 });
        await expectAccessible(page, `admin ${route.path} (${theme})`);
      });
    }
  }

  for (const route of ADMIN_ROUTES.filter((r) => ['/admin', '/admin/users', '/admin/roles'].includes(r.path))) {
    test(`Admin ${route.name} (forced-colors) passes WCAG AA and shows visible focus outlines`, async ({
      page,
    }) => {
      await loginAsAdmin(page);
      await page.emulateMedia({ forcedColors: 'active' });
      await page.goto(route.path);
      await expect(page).toHaveURL(route.url);
      await expect(
        page.locator('main h1, main [role="heading"][aria-level="1"], h1').first(),
      ).toBeVisible({ timeout: 15000 });
      await expect(page.locator('main [aria-busy="true"]')).toHaveCount(0, { timeout: 15000 });

      await expectAccessible(page, `admin ${route.path} (forced-colors)`);
      // The mobile hamburger is mounted but hidden at desktop widths.
      const focusTarget = page.locator('main :is(button, input, select, a):visible').first();
      await expect(focusTarget).toBeVisible();
      await expectVisibleFocusOutline(page, focusTarget);
    });
  }
});

test.describe('Accessibility basics (authenticated overlays) @user', () => {
  for (const theme of THEMES) {
    test(`Command Palette (${theme}) passes WCAG AA accessibility checks`, async ({ page }) => {
      await loginAsUser(page);
      await setTheme(page, theme);
      await page.goto('/inbox');
      await expectTheme(page, theme);
      await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();

      await page.locator('.sj-topbar-command-pill').click();
      await expect(page.locator('.command-palette[role="dialog"]')).toBeVisible();
      await expectAccessible(page, `command palette (${theme})`);
    });

    test(`Shortcuts Dialog (${theme}) passes WCAG AA accessibility checks`, async ({ page }) => {
      await loginAsUser(page);
      await setTheme(page, theme);
      await page.goto('/inbox');
      await expectTheme(page, theme);
      await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();

      await page.locator('#main-content').focus();
      await page.keyboard.press('?');
      await expect(page.locator('.sj-dialog[role="dialog"]')).toBeVisible();
      await expectAccessible(page, `shortcuts dialog (${theme})`);
    });

    test(`Mobile Global Drawer (${theme}) passes WCAG AA accessibility checks`, async ({ page }) => {
      await page.setViewportSize({ width: 375, height: 812 });
      await loginAsUser(page);
      await setTheme(page, theme);
      await page.goto('/inbox');
      await expectTheme(page, theme);
      await expect(page.locator('.sj-burger-lg button')).toBeVisible();

      await page.locator('.sj-burger-lg button').click();
      await expect(page.locator('.sj-drawer[role="dialog"]')).toBeVisible();
      await expectAccessible(page, `mobile global drawer (${theme})`);
    });

    test(`Compose Window (${theme}) passes WCAG AA accessibility checks`, async ({ page }) => {
      await loginAsUser(page);
      await setTheme(page, theme);
      await page.goto('/inbox');
      await expectTheme(page, theme);
      await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();

      await page.locator('[data-tour="compose"]:visible').first().click();
      await expect(page.getByTestId('compose-screen')).toBeVisible();
      await expect(page.locator('.ProseMirror')).toBeVisible();
      await expectAccessible(page, `compose window (${theme})`);
      await page.emulateMedia({ forcedColors: 'active' });
      const compose = page.getByTestId('compose-screen');
      await expectVisibleFocusOutline(page, compose.locator('.cp-input--select'));
      await expectVisibleFocusOutline(page, compose.locator('.cp-input--subject'));
      await expectVisibleFocusOutline(page, compose.locator('.cp-reveal-btn').first());
    });
  }
});

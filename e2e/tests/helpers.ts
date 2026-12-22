import { expect, type APIRequestContext, type APIResponse, type Page } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

export const ADMIN_USERNAME = "admin";
export const ADMIN_PASSWORD = "E2e-Secure-Passw0rd!42";

/** Root used by scripts/run-server.sh (override with OPNRS_E2E_ROOT if needed). */
export const E2E_ROOT = process.env.OPNRS_E2E_ROOT || "/tmp/opnrs-e2e-root";

/** Real base64 32-byte WireGuard test keys (same vectors as the Rust tests). */
export const WG_PRIVATE_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
export const WG_PEER_PUBLIC_KEY = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
export const WG_PEER_PSK = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
export const BGP_MD5_PASSWORD = "bgp-md5-secret-e2e";

export const SHOTS_DIR = path.resolve(__dirname, "..", "screenshots");

/** Open the top-right account and appearance popover if it is closed. */
export async function openAccountMenu(page: Page): Promise<void> {
  const toggle = page.locator("#account-toggle");
  const menu = page.locator("#account-menu");
  if (!(await menu.isVisible())) {
    await toggle.click();
  }
  await expect(menu).toBeVisible();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
}

export function shotPath(name: string): string {
  fs.mkdirSync(SHOTS_DIR, { recursive: true });
  return path.join(SHOTS_DIR, name);
}

/** Take a full-page screenshot into e2e/screenshots/. */
export async function shot(page: Page, name: string): Promise<void> {
  await page.screenshot({ path: shotPath(`${name}.png`), fullPage: true, animations: "disabled" });
}

const acceptDialogsBound = new WeakSet<Page>();

/** Accept every confirm()/alert() dialog on the page (needed for delete/restore forms). Idempotent. */
export function acceptDialogs(page: Page): void {
  if (acceptDialogsBound.has(page)) return;
  acceptDialogsBound.add(page);
  page.on("dialog", (dialog) => {
    void dialog.accept().catch(() => {
      /* dialog was already handled by a test-level handler */
    });
  });
}

/** Read the page CSRF token from <meta name="csrf-token">. */
export async function csrfToken(page: Page): Promise<string> {
  const token = await page.locator('meta[name="csrf-token"]').getAttribute("content");
  if (!token) throw new Error("csrf meta token missing");
  return token;
}

/** Log in through the real login form and land on the dashboard. */
export async function login(
  page: Page,
  username: string = ADMIN_USERNAME,
  password: string = ADMIN_PASSWORD,
): Promise<void> {
  await page.goto("/login");
  await expect(page.locator(".login-card")).toBeVisible();
  await page.locator("#username").fill(username);
  await page.locator("#password").fill(password);
  await page.getByRole("button", { name: "Login" }).click();
  await page.waitForURL((url) => url.pathname === "/", { timeout: 15_000 });
  await expect(page.locator(".navbar-user")).toContainText(`${username}@`);
}

/** Login via UI, returning the CSRF token of the authenticated session. */
export async function loginAndCsrf(page: Page, username = ADMIN_USERNAME, password = ADMIN_PASSWORD): Promise<string> {
  await login(page, username, password);
  return csrfToken(page);
}

/**
 * Submit an application/x-www-form-urlencoded form using the browser
 * context's cookies. Does not follow redirects so status/Location can be
 * asserted. `_csrf` is filled from the current page meta unless explicitly
 * passed (use `csrf: null` to omit it).
 */
export async function postForm(
  page: Page,
  url: string,
  fields: Record<string, string>,
  opts: { csrf?: string | null } = {},
): Promise<APIResponse> {
  let token: string | null | undefined = opts.csrf;
  if (token === undefined) token = await csrfToken(page);
  const form: Record<string, string> = { ...fields };
  if (token !== null) form._csrf = token;
  return page.request.post(url, { form, maxRedirects: 0 });
}

/** Read the flash alert text after a redirect (base.html alert). */
export async function expectFlash(page: Page, text: string | RegExp): Promise<void> {
  await expect(page.locator(".page-content-main > .container-fluid > .alert[role=alert]").first()).toContainText(text);
}

/** Assert the branded HTML error page (error.html) with status and optional details. */
export async function expectErrorPage(page: Page, status: number, text?: string | RegExp): Promise<void> {
  await expect(page.locator(".error-panel")).toBeVisible();
  await expect(page.locator(".error-panel .panel-title")).toHaveText(`Error ${status}`);
  if (text !== undefined) {
    await expect(page.locator(".error-panel")).toContainText(text);
  }
}

/** Assert the sidebar active item and breadcrumb/title/footer chrome on a page. */
export async function expectPageChrome(page: Page, opts: { title?: string | RegExp; activePath?: string } = {}): Promise<void> {
  await expect(page.locator("header.page-head nav.navbar")).toBeVisible();
  await expect(page.locator("aside.page-side#navigation")).toBeVisible();
  await expect(page.locator(".page-content-head .breadcrumb")).toBeVisible();
  await expect(page.locator(".page-content-head h1")).toBeVisible();
  await expect(page.locator("footer.page-foot")).toContainText("OPNrs");
  if (opts.title !== undefined) {
    await expect(page.locator(".page-content-head h1")).toHaveText(opts.title);
  }
  if (opts.activePath !== undefined) {
    const active = page.locator(".sidebar-nav a.menu-item.active");
    await expect(active).toHaveCount(1);
    await expect(active).toHaveAttribute("href", opts.activePath);
  }
}

/** Ensure an interface exists in config (idempotent via UI form POST). */
export async function ensureInterface(
  page: Page,
  name: string,
  description: string,
  mode: "none" | "static" | "dhcp",
  address = "",
  bits = "24",
): Promise<void> {
  const resp = await postForm(page, "/interfaces/assignments", {
    name,
    description,
    enabled: "1",
    ipv4_mode: mode,
    ipv4_address: address,
    ipv4_subnet_bits: bits,
    ipv6_mode: "none",
    ipv6_address: "",
    ipv6_prefix_len: "64",
    mtu: "",
  });
  // 303 Created, or 422 if it already exists (duplicate) - tolerate existing identical interface.
  if (resp.status() === 303) return;
  const body = await resp.text();
  if (resp.status() === 422 && /already exists|duplicate/i.test(body)) return;
  // Already-existing interface with same name yields a 409 or 422 validation issue depending on validator.
  if (resp.status() === 409) return;
  if (resp.status() === 422) {
    // Confirm it exists already by checking the assignments page.
    await page.goto("/interfaces/assignments");
    if (await page.locator("table.table tbody tr", { hasText: name }).count()) return;
  }
  throw new Error(`ensureInterface(${name}) failed: HTTP ${resp.status()} ${body.slice(0, 300)}`);
}

/** Delete an interface through the UI form endpoint, ignoring 404. */
export async function deleteInterfaceIfExists(page: Page, name: string): Promise<void> {
  const resp = await postForm(page, `/interfaces/assignments/${name}/delete`, {});
  if (resp.status() !== 303 && resp.status() !== 404) {
    throw new Error(`deleteInterface(${name}) unexpected HTTP ${resp.status()}: ${(await resp.text()).slice(0, 200)}`);
  }
}

/** Create an alias via the UI form endpoint (returns response for caller assertions). */
export async function createAlias(
  page: Page,
  name: string,
  kind: string,
  content: string,
  description = "",
): Promise<APIResponse> {
  return postForm(page, "/firewall/aliases", { name, kind, content, description, enabled: "1" });
}

/** Delete an alias via its id discovered from the aliases table. */
export async function deleteAliasByName(page: Page, name: string): Promise<boolean> {
  await page.goto("/firewall/aliases");
  const row = page.locator("table.table tbody tr", { hasText: name });
  if ((await row.count()) === 0) return false;
  acceptDialogs(page);
  await row.locator('form[action$="/delete"] button').click();
  await page.waitForLoadState("domcontentloaded");
  return true;
}

/** Create a temporary viewer user through the UI and return its id (from the edit link). */
export async function createViewer(
  page: Page,
  username: string,
  password: string,
  description = "E2E viewer",
): Promise<string> {
  const resp = await postForm(page, "/system/users", {
    username,
    password,
    role: "viewer",
    description,
  });
  expect(resp.status(), await resp.text()).toBe(303);
  await page.goto("/system/users");
  const row = page.locator("table.table tbody tr", { hasText: username }).first();
  await expect(row).toBeVisible();
  const href = await row.locator('a[href$="/edit"]').getAttribute("href");
  if (!href) throw new Error("viewer edit link missing");
  const m = href.match(/\/system\/users\/([^/]+)\/edit/);
  if (!m) throw new Error(`unexpected edit href ${href}`);
  return m[1];
}

/** Delete a user via UI form endpoint, ignoring 404. */
export async function deleteUserById(page: Page, id: string): Promise<void> {
  const resp = await postForm(page, `/system/users/${id}/delete`, {});
  if (resp.status() !== 303 && resp.status() !== 404) {
    throw new Error(`deleteUser(${id}) unexpected HTTP ${resp.status()}`);
  }
}

/** Wait until the sidebar menu contains a link matching the given text. */
export async function openSidebarItem(page: Page, label: string): Promise<void> {
  const item = page.locator(".sidebar-nav a.menu-item", { hasText: label }).first();
  await expect(item).toBeVisible();
  await item.click();
  await page.waitForLoadState("domcontentloaded");
}

/** Parse a JSON response body, asserting HTTP 2xx. */
export async function expectJsonOk(resp: APIResponse, status = 200): Promise<any> {
  const text = await resp.text();
  expect(resp.status(), text).toBe(status);
  return JSON.parse(text);
}

/** POST a form and, if the server redirects (303), follow the Location so flash messages render. */
export async function postAndFollow(
  page: Page,
  url: string,
  fields: Record<string, string>,
  opts: { csrf?: string | null } = {},
): Promise<APIResponse> {
  const resp = await postForm(page, url, fields, opts);
  const loc = resp.headers()["location"];
  if (loc) {
    await page.goto(loc);
  }
  return resp;
}

/** Ensure a physical interface exists (tolerates already-existing conflict). */
export async function ensureTestInterface(
  page: Page,
  name: string,
  description: string,
  mode: "none" | "static" | "dhcp",
  address = "",
  bits = "24",
): Promise<void> {
  const resp = await postForm(page, "/interfaces/assignments", {
    name, description, enabled: "1", ipv4_mode: mode, ipv4_address: address, ipv4_subnet_bits: bits,
    ipv6_mode: "none", ipv6_address: "", ipv6_prefix_len: "64", mtu: "",
  });
  if (resp.status() !== 303 && resp.status() !== 409) {
    throw new Error(`ensureTestInterface(${name}) failed: HTTP ${resp.status()} ${(await resp.text()).slice(0, 300)}`);
  }
}

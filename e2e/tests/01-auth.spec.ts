import { test, expect } from "@playwright/test";
import { ADMIN_PASSWORD, ADMIN_USERNAME, login, openAccountMenu, postForm } from "./helpers";

test.describe("Authentication & session security", () => {
  test("unauthenticated requests redirect to /login and preserve next target", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/login$/);

    await page.goto("/firewall/rules");
    await expect(page).toHaveURL(/\/login\?next=%2Ffirewall%2Frules$/);
    await expect(page.locator(".login-card")).toBeVisible();
    await expect(page.locator('input[name="next"]')).toHaveValue("/firewall/rules");

    // Protected API routes answer 401 JSON instead of redirecting.
    const api = await page.request.get("/api/v1/interfaces");
    expect(api.status()).toBe(401);
    expect((await api.json()).error.code).toBe("unauthorized");
  });

  test("login page renders branded card, form and HttpOnly CSRF cookie", async ({ page, context }) => {
    await page.goto("/login");
    await expect(page).toHaveTitle("Login | OPNrs");
    await expect(page.locator(".login-card")).toBeVisible();
    await expect(page.locator(".login-brand .login-title")).toHaveText("OPNrs");
    await expect(page.locator(".login-brand img")).toBeVisible();
    await expect(page.locator(".login-subtitle")).toContainText("Firewall");
    await expect(page.locator("#username")).toBeVisible();
    await expect(page.locator("#password")).toBeVisible();
    await expect(page.locator('form[action="/login"]')).toBeVisible();
    await expect(page.locator('input[name="_csrf"]')).toHaveAttribute("value", /^[A-Za-z0-9_-]{24,}$/);

    const cookies = await context.cookies();
    const csrfCookie = cookies.find((c) => c.name === "opnrs_csrf");
    expect(csrfCookie, "opnrs_csrf double-submit cookie must be set").toBeTruthy();
    expect(csrfCookie!.httpOnly).toBe(true);
    expect(csrfCookie!.sameSite).toBe("Strict");
    // Hidden field matches the cookie value.
    const hidden = await page.locator('input[name="_csrf"]').inputValue();
    expect(hidden).toBe(csrfCookie!.value);
    // Not readable from JavaScript because it is HttpOnly.
    const jsCookie = await page.evaluate(() => document.cookie);
    expect(jsCookie).not.toContain("opnrs_csrf");
    // Session cookie must not exist before login.
    expect(cookies.find((c) => c.name === "opnrs_session")).toBeUndefined();
  });

  test("wrong password shows a generic error and never leaks whether the user exists", async ({ page, context }) => {
    await page.goto("/login");
    await page.locator("#username").fill("ghost_wrong_pw");
    await page.locator("#password").fill("Not-The-Password-123!");
    await page.getByRole("button", { name: "Login" }).click();

    await expect(page.locator('.login-card .alert-danger[role="alert"]')).toHaveText("Invalid username or password.");
    await expect(page).toHaveURL(/\/login/);
    // The username is preserved, the password is not echoed.
    await expect(page.locator("#username")).toHaveValue("ghost_wrong_pw");
    await expect(page.locator(".login-body")).toBeVisible();
    const html = await page.content();
    expect(html).not.toContain("Not-The-Password-123!");

    const cookies = await context.cookies();
    expect(cookies.find((c) => c.name === "opnrs_session")).toBeUndefined();

    // Same generic message for a real user with a wrong password (use admin only once; a
    // successful login below resets the limiter counter for admin).
    await page.goto("/login");
    await page.locator("#username").fill(ADMIN_USERNAME);
    await page.locator("#password").fill("Definitely-Wrong-Passw0rd!");
    await page.getByRole("button", { name: "Login" }).click();
    await expect(page.locator('.login-card .alert-danger[role="alert"]')).toHaveText("Invalid username or password.");

    // Now the correct credentials succeed, proving the error did not lock the account after 1 failure.
    await page.goto("/login");
    await page.locator("#username").fill(ADMIN_USERNAME);
    await page.locator("#password").fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: "Login" }).click();
    await page.waitForURL((url) => url.pathname === "/");
    await expect(page.locator(".navbar-user")).toContainText(`${ADMIN_USERNAME}@`);
  });

  test("login form rejects a bad CSRF token (double-submit mismatch)", async ({ page }) => {
    await page.goto("/login");
    // page.request shares the browser context cookies, so opnrs_csrf is sent.
    const resp = await postForm(
      page,
      "/login",
      { username: ADMIN_USERNAME, password: ADMIN_PASSWORD, next: "" },
      { csrf: "wrong-csrf-token" },
    );
    expect(resp.status()).toBe(400);
    const body = await resp.text();
    expect(body).toContain("Your login form expired or was invalid. Please try again.");
    expect(body).not.toContain("Invalid username or password.");
    // No session cookie was issued.
    const cookies = await page.context().cookies();
    expect(cookies.find((c) => c.name === "opnrs_session")).toBeUndefined();
  });

  test("successful admin login redirects to dashboard and shows identity", async ({ page, context }) => {
    await login(page);
    await expect(page).toHaveURL(/\/$/);
    await expect(page).toHaveTitle("Dashboard | OPNrs");
    await expect(page.locator(".navbar-user")).toHaveText("admin@fw01.home.arpa");
    await expect(page.locator("#account-toggle .role-badge")).toHaveText("admin");
    await expect(page.locator(".sidebar-nav a.menu-item.active")).toHaveAttribute("href", "/");

    const cookies = await context.cookies();
    const session = cookies.find((c) => c.name === "opnrs_session");
    expect(session, "session cookie must be set").toBeTruthy();
    expect(session!.httpOnly).toBe(true);
    expect(session!.sameSite).toBe("Strict");
    // Login CSRF cookie is cleared after success.
    expect(cookies.find((c) => c.name === "opnrs_csrf")).toBeUndefined();
    // Session cookie is not readable from JS.
    const jsCookie = await page.evaluate(() => document.cookie);
    expect(jsCookie).not.toContain("opnrs_session");

    // Visiting /login while authenticated redirects back to the dashboard.
    await page.goto("/login");
    await expect(page).toHaveURL(/\/$/);
  });

  test("logout clears the session and protected pages redirect to login again", async ({ page, context }) => {
    await login(page);
    await expect(page).toHaveURL(/\/$/);

    await openAccountMenu(page);
    await page.locator('.navbar form[action="/logout"] button[type="submit"]').click();
    await page.waitForURL((url) => url.pathname === "/login");
    await expect(page.locator(".login-card")).toBeVisible();

    const cookies = await context.cookies();
    const session = cookies.find((c) => c.name === "opnrs_session");
    expect(session === undefined || session.value === "").toBeTruthy();

    await page.goto("/system/general");
    await expect(page).toHaveURL(/\/login\?next=%2Fsystem%2Fgeneral$/);
    await expect(page.locator(".login-card")).toBeVisible();
  });

  test("open redirect next=//evil.example is neutralised to the dashboard", async ({ page, playwright }) => {
    await page.goto("/login?next=//evil.example");
    await expect(page.locator('input[name="next"]')).toHaveValue("/");

    await page.locator("#username").fill(ADMIN_USERNAME);
    await page.locator("#password").fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: "Login" }).click();
    await page.waitForURL((url) => url.pathname === "/");
    expect(new URL(page.url()).host).toBe("127.0.0.1:18080");
    await expect(page.locator(".navbar-user")).toContainText("admin@");

    // Direct POSTs with malicious next values are also rewritten to "/". The
    // `request` fixture has its own cookie jar, so each attempt fetches a fresh
    // login CSRF cookie + matching hidden token first.
    for (const evil of ["//evil.example", "https://evil.example/", "javascript:alert(1)", "http://x", "/\\evil.example"]) {
      const ctx = await playwright.request.newContext({ baseURL: "http://127.0.0.1:18080" });
      const loginPage = await ctx.get("/login");
      expect(loginPage.status()).toBe(200);
      const html = await loginPage.text();
      const m = html.match(/name="_csrf" value="([^"]+)"/);
      expect(m, "login csrf hidden input").toBeTruthy();
      const resp = await ctx.post("/login", {
        form: { _csrf: m![1], username: ADMIN_USERNAME, password: ADMIN_PASSWORD, next: evil },
        maxRedirects: 0,
      });
      expect(resp.status(), `evil next ${evil}`).toBe(303);
      expect(resp.headers()["location"], `evil next ${evil}`).toBe("/");
      await ctx.dispose();
    }
    expect(page.url()).not.toContain("evil.example");
  });

  test("rate limiting locks out a nonexistent username with a retry message", async ({ page }) => {
    const username = `ghost_lockout_${Date.now()}`;
    for (let attempt = 1; attempt <= 5; attempt++) {
      await page.goto("/login");
      await page.locator("#username").fill(username);
      await page.locator("#password").fill(`Wrong-Password-${attempt}!`);
      await page.getByRole("button", { name: "Login" }).click();
      await expect(page.locator('.login-card .alert-danger[role="alert"]')).toHaveText("Invalid username or password.");
    }

    // Sixth attempt is rejected by the limiter before password verification.
    await page.goto("/login");
    await page.locator("#username").fill(username);
    await page.locator("#password").fill("Another-Wrong-Password-6!");
    const [response] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/login") && r.request().method() === "POST"),
      page.getByRole("button", { name: "Login" }).click(),
    ]);
    expect(response.status()).toBe(429);
    expect(response.headers()["retry-after"]).toBeTruthy();
    await expect(page.locator('.login-card .alert-danger[role="alert"]')).toContainText(
      "Too many failed login attempts. Try again in",
    );

    // Admin is NOT affected by the nonexistent user's lockout.
    await login(page);
    await expect(page).toHaveURL(/\/$/);
  });
});

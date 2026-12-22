import { test, expect } from "@playwright/test";
import crypto from "node:crypto";
import { login, csrfToken, expectFlash, expectPageChrome, postForm, shot } from "./helpers";

function base32Decode(input: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = input.toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error(`invalid base32 character ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
      value &= (1 << bits) - 1;
    }
  }
  return Buffer.from(out);
}

function totp(secret: string, timestamp = Math.floor(Date.now() / 1000)): string {
  const counter = Math.floor(timestamp / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac("sha1", base32Decode(secret)).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

test.describe("AAA, TOTP login, encrypted backups and power actions", () => {
  test("TOTP enrollment and login through UI and API", async ({ page }) => {
    await login(page);
    const csrf = await csrfToken(page);
    const create = await page.request.post("/api/v1/users", {
      headers: { "X-CSRF-Token": csrf },
      data: {
        username: "otp-e2e",
        password: "Strong-Totp-Passw0rd!42",
        role: "operator",
        description: "TOTP E2E user",
      },
    });
    expect(create.status()).toBe(201);
    const uid = (await create.json()).data.id as string;
    const enable = await page.request.post(`/api/v1/users/${uid}/totp/enable`, {
      headers: { "X-CSRF-Token": csrf },
    });
    expect(enable.status()).toBe(200);
    const secret = (await enable.json()).data.secret as string;
    expect(secret.length).toBeGreaterThan(15);
    const enrollmentStep = Math.floor(Date.now() / 1000) - 30;
    const confirm = await page.request.post(`/api/v1/users/${uid}/totp/confirm`, {
      headers: { "X-CSRF-Token": csrf },
      data: { code: totp(secret, enrollmentStep) },
    });
    expect(confirm.status()).toBe(200);

    // Edit user page shows the enablement panel and secret for the admin.
    await page.goto(`/system/users/${uid}/edit`);
    await expect(page.locator(".panel", { hasText: "Two-Factor Authentication" })).toContainText("TOTP enabled");

    // Password-only login prompts for the authenticator code.
    await page.context().clearCookies();
    await page.goto("/login");
    await page.locator("#username").fill("otp-e2e");
    await page.locator("#password").fill("Strong-Totp-Passw0rd!42");
    await page.getByRole("button", { name: "Login" }).click();
    await expect(page.locator(".login-card .alert-danger")).toContainText("Enter your authenticator code.");
    await expect(page.locator(".login-card")).toBeVisible();
    await expect(page.locator("#otp")).toBeVisible();

    // Correct code logs in.
    await page.locator("#username").fill("otp-e2e");
    await page.locator("#password").fill("Strong-Totp-Passw0rd!42");
    await page.locator("#otp").fill(totp(secret));
    await page.getByRole("button", { name: "Login" }).click();
    await page.waitForURL((url) => url.pathname === "/");
    await expect(page.locator(".navbar-user")).toContainText("otp-e2e@");

    // API login requires otp and rejects missing code.
    await page.context().clearCookies();
    const noOtp = await page.request.post("/api/v1/auth/login", {
      data: { username: "otp-e2e", password: "Strong-Totp-Passw0rd!42" },
    });
    expect(noOtp.status()).toBe(401);
    expect((await noOtp.json()).error.code).toBe("otp_required");

    // Cleanup as admin.
    await login(page);
    const adminCsrf = await csrfToken(page);
    const del = await page.request.delete(`/api/v1/users/${uid}`, {
      headers: { "X-CSRF-Token": adminCsrf },
    });
    expect(del.status()).toBe(200);
  });

  test("AAA settings page saves LDAP/RADIUS config and redacts secrets", async ({ page }) => {
    await login(page);
    await page.goto("/system/aaa");
    await expectPageChrome(page, { title: "Authentication (AAA)", activePath: "/system/aaa" });
    await expect(page.locator('form[action="/system/aaa/save"]')).toHaveCount(1);
    await page.locator('input[name="enabled"]').check();
    await page.locator('input[name="ldap_enabled"]').check();
    await page.locator("#ldap_url").fill("ldaps://127.0.0.1:13890");
    await page.locator("#ldap_base_dn").fill("dc=example,dc=test");
    await page.locator("#aaa_mappings").fill("ops-admins = admin");
    await page.locator('input[name="radius_enabled"]').check();
    await page.locator("#radius_server").fill("127.0.0.1");
    await page.locator("#radius_port").fill("11812");
    await page.locator("#radius_secret").fill("Radius-E2E-Secret");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Authentication (AAA) settings saved.");
    await expect(page.locator("body")).not.toContainText("Radius-E2E-Secret");

    const api = await (await page.request.get("/api/v1/auth/aaa")).json();
    expect(api.data.enabled).toBe(true);
    expect(api.data.ldap.url).toBe("ldaps://127.0.0.1:13890");
    expect(api.data.radius.secret).toBe("[redacted]");
    await shot(page, "system-aaa");

    // Invalid mapping shows error and does not save.
    await page.locator("#aaa_mappings").fill("missing-role-separator");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expect(page.locator(".error-panel")).toContainText("Error 400");

    // Disable AAA again so subsequent tests keep local-only auth.
    await page.goto("/system/aaa");
    await page.locator('input[name="enabled"]').uncheck();
    await page.locator('input[name="ldap_enabled"]').uncheck();
    await page.locator('input[name="radius_enabled"]').uncheck();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Authentication (AAA) settings saved.");
  });

  test("backup pages and encrypted backup UI, power action forms", async ({ page }) => {
    await login(page);
    await page.goto("/system/backup");
    await expectPageChrome(page, { title: "Backups & Revisions", activePath: "/system/backup" });
    await expect(page.locator('form[action="/system/backup/encrypt"]')).toHaveCount(1);
    await page.locator("#backup_passphrase").fill("Backup-UI-Passphrase-2026");
    await page.getByRole("button", { name: "Create encrypted backup" }).click();
    await expectFlash(page, "Encrypted backup");
    await expect(page.locator(".panel", { hasText: "Stored encrypted backups" })).toContainText(".opnrsbak");

    // Encrypted API export/import roundtrip.
    const csrf = await csrfToken(page);
    const enc = await page.request.post("/api/v1/config/backup/encrypt", {
      headers: { "X-CSRF-Token": csrf },
      data: { passphrase: "Backup-UI-Passphrase-2026" },
    });
    expect(enc.status()).toBe(200);
    const blob = (await enc.json()).data.data as string;
    expect(blob.length).toBeGreaterThan(40);
    const dec = await page.request.post("/api/v1/config/backup/decrypt-import", {
      headers: { "X-CSRF-Token": csrf },
      data: { passphrase: "Backup-UI-Passphrase-2026", data: blob, apply: false },
    });
    expect(dec.status()).toBe(200);
    expect((await dec.json()).data.restored).toBe(true);
    await shot(page, "system-backup-encrypted");

    await page.goto("/system/backup/auto");
    await expectPageChrome(page, { title: "Automatic Backups", activePath: "/system/backup/auto" });
    await page.locator('input[name="enabled"]').check();
    await page.locator("#auto_passphrase").fill("Auto-Backup-Passphrase-2026");
    await page.locator("#auto_interval").fill("3600");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Automatic backup settings saved.");
    const auto = await (await page.request.get("/api/v1/backup")).json();
    expect(auto.data.enabled).toBe(true);
    expect(auto.data.passphrase).toBe("[redacted]");
    const applied = await postForm(page, "/apply", {});
    expect(applied.status()).toBe(303);
    await page.goto("/system/backup/auto");
    await page.getByRole("button", { name: "Create encrypted backup now" }).click();
    await expectFlash(page, "Encrypted backup");
    await shot(page, "system-backup-auto");
    // Disable again for repeatable state.
    await page.goto("/system/backup/auto");
    await page.locator('input[name="enabled"]').uncheck();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Automatic backup settings saved.");

    await page.goto("/system/general");
    await expect(page.locator('form[action="/system/reboot"]')).toHaveCount(1);
    await expect(page.locator('form[action="/system/shutdown"]')).toHaveCount(1);
    await expect(page.locator('form[action="/system/reboot"]')).toContainText("Reboot");
    // API refuses reboot without confirmation and never calls shutdown in tests.
    const bad = await page.request.post("/api/v1/system/reboot", {
      headers: { "X-CSRF-Token": csrf },
      data: { confirm: "nope" },
    });
    expect(bad.status()).toBe(400);
  });
});

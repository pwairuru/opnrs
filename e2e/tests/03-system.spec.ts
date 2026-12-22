import { test, expect } from "@playwright/test";
import { ADMIN_PASSWORD, acceptDialogs, expectErrorPage, expectFlash, login, openAccountMenu, postForm, shot } from "./helpers";

test.describe("System pages: settings, users, tokens, plugins, backups, audit, password", () => {
  test("general settings save and validation error page", async ({ page }) => {
    await login(page);
    await page.goto("/system/general");
    await expect(page.locator('select[name="theme"]')).toHaveCount(0);
    await shot(page, "system-general");
    await page.locator('input[name="hostname"]').fill("edge01");
    await page.locator('input[name="domain"]').fill("home.arpa");
    await page.locator('input[name="timezone"]').fill("Europe/Berlin");
    await page.locator('textarea[name="dns_servers"]').fill("9.9.9.9\n2620:fe::fe");
    await page.getByRole("button", { name: "Save" }).click();
    await expectFlash(page, "System settings saved.");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "opnsense");
    await expect(page.locator('input[name="hostname"]')).toHaveValue("edge01");
    const cfg = await (await page.request.get("/api/v1/system")).json();
    expect(cfg.data.hostname).toBe("edge01");
    expect(cfg.data.timezone).toBe("Europe/Berlin");
    expect(cfg.data.dns_servers).toEqual(["9.9.9.9", "2620:fe::fe"]);

    // Invalid hostname → 422 HTML error page with issues.
    await page.locator('input[name="hostname"]').fill("BAD HOST");
    await page.getByRole("button", { name: "Save" }).click();
    await expectErrorPage(page, 422);
    await expect(page.locator(".error-details")).toContainText("system.hostname");

    // Bad DNS IP → 400
    await page.goto("/system/general");
    await page.locator('textarea[name="dns_servers"]').fill("999.1.1.1");
    await page.getByRole("button", { name: "Save" }).click();
    await expectErrorPage(page, 400);

    // Restore sensible values.
    await page.goto("/system/general");
    await page.locator('input[name="hostname"]').fill("fw01");
    await page.locator('input[name="domain"]').fill("home.arpa");
    await page.locator('input[name="timezone"]').fill("UTC");
    await page.locator('textarea[name="dns_servers"]').fill("");
    await page.getByRole("button", { name: "Save" }).click();
    await expectFlash(page, "System settings saved.");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "opnsense");
  });

  test("account menu theme choices switch and persist per browser", async ({ page }) => {
    await login(page);
    const html = page.locator("html");
    const toggle = page.locator("#account-toggle");
    const darkOption = page.locator('[data-theme-option="opnsense-dark"]');
    const lightOption = page.locator('[data-theme-option="opnsense"]');
    await expect(html).toHaveAttribute("data-theme", "opnsense");
    await expect(toggle).toBeVisible();
    await expect(page.locator("#theme-toggle")).toHaveCount(0);
    await expect(darkOption).not.toBeVisible();
    await openAccountMenu(page);
    await shot(page, "theme-toggle-light");

    await darkOption.click();
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");
    await expect(darkOption).toHaveAttribute("aria-checked", "true");
    await expect(lightOption).toHaveAttribute("aria-checked", "false");
    await shot(page, "theme-toggle-dark");
    await page.keyboard.press("Escape");
    await expect(page.locator("#account-menu")).toBeHidden();
    await expect(toggle).toBeFocused();

    // The browser preference follows navigation and reloads.
    await page.goto("/system/general");
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");
    await page.reload();
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");

    await openAccountMenu(page);
    await lightOption.click();
    await expect(html).toHaveAttribute("data-theme", "opnsense");
    await expect(lightOption).toHaveAttribute("aria-checked", "true");
    await page.keyboard.press("Escape");
    await page.reload();
    await expect(html).toHaveAttribute("data-theme", "opnsense");

    // Selecting a theme is a browser preference, not a configuration mutation.
    const web = await (await page.request.get("/api/v1/web")).json();
    expect(web.data.theme).toBe("opnsense");
  });

  test("users create, edit, disable and delete; last admin protected", async ({ page }) => {
    await login(page);
    await page.goto("/system/users");
    await page.locator('input[name="username"]').fill("alice");
    await page.locator('input[name="password"]').fill("Quiet-Strong-Passw0rd#5");
    await page.selectOption('select[name="role"]', "operator");
    await page.locator('input[name="description"]').fill("Ops");
    await page.getByRole("button", { name: "Add user" }).click();
    await expectFlash(page, "User `alice` created.");
    const row = page.locator("table.table tbody tr", { hasText: "alice" });
    await expect(row).toBeVisible();
    await expect(row).toContainText("operator");
    await shot(page, "system-users");

    await row.locator('a[href$="/edit"]').click();
    await expect(page.locator('input[value="alice"]')).toBeVisible();
    await page.selectOption('select[name="role"]', "viewer");
    await page.locator('input[name="description"]').fill("Read only");
    await page.getByRole("button", { name: "Save changes" }).click();
    await expectFlash(page, "User `alice` updated.");
    await expect(page.locator("table.table tbody tr", { hasText: "alice" })).toContainText("viewer");

    // Duplicate username rejected (409 page).
    const dup = await postForm(page, "/system/users", {
      username: "alice", password: "Quiet-Strong-Passw0rd#5", role: "viewer", description: "",
    });
    expect(dup.status()).toBe(409);

    // Weak/username-containing password rejected.
    const aliceRow = page.locator("table.table tbody tr", { hasText: "alice" });
    const editHref = await aliceRow.locator('a[href$="/edit"]').getAttribute("href");
    const weak = await postForm(page, editHref!, { role: "viewer", description: "", password: "alice-is-my-password" });
    expect(weak.status()).toBe(422);

    // Deleting the last active admin is rejected.
    acceptDialogs(page);
    const adminRow = page.locator("table.table tbody tr", { hasText: "admin" }).first();
    await adminRow.locator('form[action$="/delete"] button').click();
    await expectErrorPage(page, 409, "last active administrator");

    // Delete alice.
    await page.goto("/system/users");
    await page.locator("table.table tbody tr", { hasText: "alice" }).locator('form[action$="/delete"] button').click();
    await expectFlash(page, "User `alice` deleted.");
    await expect(page.locator("table.table tbody tr", { hasText: "alice" })).toHaveCount(0);
  });

  test("API tokens: secret shown once, never listed again, delete", async ({ page }) => {
    await login(page);
    await page.goto("/system/tokens");
    await page.locator('input[name="name"]').fill("automation");
    await page.selectOption('select[name="role"]', "operator");
    await page.locator('input[name="expires_days"]').fill("30");
    await page.locator('input[name="description"]').fill("CI runner");
    await page.getByRole("button", { name: "Create token" }).click();
    await expect(page.locator(".secret-box")).toBeVisible();
    const secret = (await page.locator(".secret-box").innerText()).trim();
    expect(secret).toMatch(/^opnrs_[A-Za-z0-9_-]+_[A-Za-z0-9_-]{40,}$/);
    await expect(page.locator(".alert-warning")).toContainText("shown only once");
    await shot(page, "system-tokens");

    await page.goto("/system/tokens");
    await expect(page.locator("table.table tbody tr", { hasText: "automation" })).toBeVisible();
    expect(await page.content()).not.toContain(secret);
    acceptDialogs(page);
    await page.locator("table.table tbody tr", { hasText: "automation" }).locator('form[action$="/delete"] button').click();
    await expectFlash(page, "Token `automation` deleted.");
  });

  test("plugins list, disable/enable and dependency validation", async ({ page }) => {
    await login(page);
    await page.goto("/system/plugins");
    await expect(page.locator("table.table tbody tr")).toHaveCount(48);
    await expect(page.locator("table.table tbody tr", { hasText: "Firewall" }).first()).toContainText("built-in");
    await shot(page, "system-plugins");
    acceptDialogs(page);
    const dhcp = page.locator("table.table tbody tr", { hasText: "DHCPv4 Server" });
    await dhcp.locator('form[action$="/disable"] button').click();
    await expectFlash(page, "Plugin `dhcp` disabled.");
    await expect(page.locator("table.table tbody tr", { hasText: "DHCPv4 Server" })).toContainText("disabled");

    // network has dependents → cannot be disabled.
    const network = page.locator("table.table tbody tr", { hasText: "Interfaces, VLAN" });
    await network.locator('form[action$="/disable"] button').click();
    await expectErrorPage(page, 422);
    await expect(page.locator(".error-details")).toContainText("requires plugin");

    await page.goto("/system/plugins");
    await page.locator("table.table tbody tr", { hasText: "DHCPv4 Server" }).locator('form[action$="/enable"] button').click();
    await expectFlash(page, "Plugin `dhcp` enabled.");
  });

  test("backups: export, revisions, import and rollback", async ({ page }) => {
    await login(page);
    // Produce two distinguishable configurations.
    for (const host of ["edge1", "edge2"]) {
      const r = await postForm(page, "/system/general", {
        hostname: host, domain: "lan", timezone: "UTC", dns_servers: "",
      });
      expect(r.status()).toBe(303);
    }
    await page.goto("/system/backup");
    const rows = page.locator("table.table tbody tr");
    expect(await rows.count()).toBeGreaterThanOrEqual(3);
    await shot(page, "system-backup");

    // Export download contains the full configuration.
    const exportResp = await page.request.get("/system/backup/export");
    expect(exportResp.status()).toBe(200);
    expect(exportResp.headers()["content-disposition"]).toContain("attachment");
    const exported = await exportResp.json();
    expect(exported.system.hostname).toBe("edge2");
    expect(exported.users[0].password_hash).toContain("$argon2");

    // Import modified JSON via the textarea form.
    const modified = structuredClone(exported);
    modified.system.hostname = "imported-fw";
    await page.locator('textarea[name="config_json"]').fill(JSON.stringify(modified));
    acceptDialogs(page);
    await page.getByRole("button", { name: "Import configuration" }).click();
    await expectFlash(page, "Configuration imported.");
    const afterImport = await (await page.request.get("/api/v1/system")).json();
    expect(afterImport.data.hostname).toBe("imported-fw");

    // Invalid JSON is a 400 error page.
    const bad = await postForm(page, "/system/backup/import", { config_json: "{not json" });
    expect(bad.status()).toBe(400);

    // Rollback to the oldest revision restores the initial hostname "fw01".
    await page.goto("/system/backup");
    const oldest = page.locator("table.table tbody tr").last();
    await oldest.locator('form[action*="/rollback/"] button').click();
    await expectFlash(page, "Configuration rolled back");
    const restored = await (await page.request.get("/api/v1/system")).json();
    expect(restored.data.hostname).toBe("fw01");
  });

  test("audit log lists security-relevant actions", async ({ page }) => {
    await login(page);
    const r = await postForm(page, "/system/tokens", { name: "audit-token", role: "viewer", expires_days: "", description: "" });
    expect(r.status()).toBe(201);
    await page.goto("/system/audit");
    const table = page.locator("table.table");
    await expect(table).toContainText("login");
    await expect(table).toContainText("token.create");
    await expect(table).toContainText("admin");
    await expect(table).toContainText("success");
    await shot(page, "system-audit");
  });

  test("change own password revokes sessions and requires new password", async ({ page }) => {
    await login(page);
    const targetUser = "admin";
    const newPassword = "Fresh-Strong-Passw0rd#9";
    await page.goto("/system/password");
    await page.locator('input[name="current_password"]').fill(ADMIN_PASSWORD);
    await page.locator('input[name="new_password"]').fill(newPassword);
    await page.locator('input[name="confirm_password"]').fill("Mismatch-Passw0rd#9");
    await page.getByRole("button", { name: "Change password" }).click();
    await expectErrorPage(page, 400);
    await page.goto("/system/password");
    await page.locator('input[name="current_password"]').fill("wrong-current-password");
    await page.locator('input[name="new_password"]').fill(newPassword);
    await page.locator('input[name="confirm_password"]').fill(newPassword);
    await page.getByRole("button", { name: "Change password" }).click();
    await expectErrorPage(page, 403);
    await page.goto("/system/password");
    await page.locator('input[name="current_password"]').fill(ADMIN_PASSWORD);
    await page.locator('input[name="new_password"]').fill(newPassword);
    await page.locator('input[name="confirm_password"]').fill(newPassword);
    await page.getByRole("button", { name: "Change password" }).click();
    await page.waitForURL((u) => u.pathname === "/login");
    // Old credentials no longer work, new ones do.
    await page.locator("#username").fill(targetUser);
    await page.locator("#password").fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: "Login" }).click();
    await expect(page.locator('.login-card .alert-danger[role="alert"]')).toContainText("Invalid username or password.");
    await page.goto("/login");
    await page.locator("#username").fill(targetUser);
    await page.locator("#password").fill(newPassword);
    await page.getByRole("button", { name: "Login" }).click();
    await page.waitForURL((u) => u.pathname === "/");
    await expect(page.locator(".navbar-user")).toContainText("admin@");

    // Restore the shared admin password so later spec files can still log in.
    await page.goto("/system/password");
    await page.locator('input[name="current_password"]').fill(newPassword);
    await page.locator('input[name="new_password"]').fill(ADMIN_PASSWORD);
    await page.locator('input[name="confirm_password"]').fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: "Change password" }).click();
    await page.waitForURL((u) => u.pathname === "/login");
  });
});

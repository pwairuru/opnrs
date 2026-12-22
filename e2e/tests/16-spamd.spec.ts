import { test, expect } from "@playwright/test";
import {
  acceptDialogs,
  ensureTestInterface,
  expectFlash,
  expectPageChrome,
  login,
} from "./helpers";

test.describe("Spamd settings, lists and secret handling", () => {
  test("settings save, sync key stays hidden, and list add/delete updates all_order", async ({ page }) => {
    await login(page);
    await ensureTestInterface(page, "em0", "LAN", "none", "");
    const secret = "E2eSpamdSyncKey-2026";
    await page.goto("/services/spamd");
    await expectPageChrome(page, { title: "Spamd", activePath: "/services/spamd" });
    await expect(page.locator('form[action="/services/spamd/settings"]')).toHaveCount(1);
    await expect(page.locator('form[action="/services/spamd/lists"]')).toHaveCount(1);
    await expect(page.locator("body")).toContainText("No lists configured yet");

    await page.locator('form[action="/services/spamd/settings"] input[name="enabled"]').check();
    await page.locator("#spamd_mode").selectOption("greylist");
    await page.locator("#spamd_error_code").selectOption("450");
    await page.locator("#spamd_bind_address").fill("127.0.0.1");
    await page.locator("#spamd_port").fill("18025");
    await page.locator("#spamd_pf_interfaces").selectOption(["em0"]);
    await page.locator("#spamd_allowed_domains").fill("example.test\n@example.org");
    await page.locator("#spamd_banner_hostname").fill("mail.example.test");
    await page.locator("#spamd_sync_key").fill(secret);
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Spamd settings saved.");
    await expect(page.locator("#spamd_port")).toHaveValue("18025");
    expect(
      await page.locator("#spamd_pf_interfaces").evaluate((el) =>
        Array.from((el as HTMLSelectElement).selectedOptions).map((option) => option.value),
      ),
    ).toEqual(["em0"]);
    await expect(page.locator("#spamd_sync_key")).toHaveValue("");
    await expect(page.locator("#spamd_sync_key")).toHaveAttribute(
      "placeholder",
      "stored, leave blank to keep",
    );
    await expect(page.locator("body")).not.toContainText(secret);

    let cfg = await (await page.request.get("/api/v1/spamd")).json();
    expect(cfg.data.enabled).toBe(true);
    expect(cfg.data.mode).toBe("greylist");
    expect(cfg.data.error_code).toBe("450");
    expect(cfg.data.bind_address).toBe("127.0.0.1");
    expect(cfg.data.port).toBe(18025);
    expect(cfg.data.pf_interfaces).toEqual(["em0"]);
    expect(cfg.data.allowed_domains).toEqual(["example.test", "@example.org"]);
    expect(cfg.data.banner_hostname).toBe("mail.example.test");
    expect(cfg.data.sync_key).toBe("[redacted]");
    expect(JSON.stringify(cfg)).not.toContain(secret);

    // Saving again with the key field blank keeps the stored secret.
    await page.locator("#spamd_port").fill("18026");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Spamd settings saved.");
    cfg = await (await page.request.get("/api/v1/spamd")).json();
    expect(cfg.data.port).toBe(18026);
    expect(cfg.data.sync_key).toBe("[redacted]");
    await page.goto("/services/spamd");
    await expect(page.locator("body")).not.toContainText(secret);

    // Add a blacklist list with inline message, file method and source path.
    await page.locator("#spamd_list_name").fill("blacklist1");
    await page.locator("#spamd_list_capability").selectOption("black");
    await page.locator("#spamd_list_method").selectOption("file");
    await page.locator("#spamd_list_source").fill("/etc/mail/spamd.blacklist");
    await page.locator("#spamd_list_message").fill("554 5.7.1 Blacklisted by spamd");
    await page.getByRole("button", { name: "Add list" }).click();
    await expectFlash(page, "Spamd list `blacklist1` added.");
    const row = page.locator("table.table tbody tr", { hasText: "blacklist1" });
    await expect(row).toBeVisible();
    await expect(row).toContainText("black");
    await expect(row).toContainText("file");
    await expect(row).toContainText("/etc/mail/spamd.blacklist");
    await expect(row).toContainText("554 5.7.1 Blacklisted by spamd");
    await expect(page.locator("#spamd_all_order")).toHaveValue("blacklist1");
    await expect(page.locator("body")).not.toContainText(secret);

    cfg = await (await page.request.get("/api/v1/spamd")).json();
    expect(cfg.data.lists).toHaveLength(1);
    expect(cfg.data.lists[0].name).toBe("blacklist1");
    expect(cfg.data.lists[0].capability).toBe("black");
    expect(cfg.data.lists[0].method).toBe("file");
    expect(cfg.data.lists[0].source).toBe("/etc/mail/spamd.blacklist");
    expect(cfg.data.lists[0].message).toBe("554 5.7.1 Blacklisted by spamd");
    expect(cfg.data.all_order).toEqual(["blacklist1"]);
    expect(JSON.stringify(cfg)).not.toContain(secret);

    acceptDialogs(page);
    await page.locator('form[action="/services/spamd/lists/0/delete"] button').click();
    await expectFlash(page, "Spamd list deleted.");
    await expect(page.locator("table.table tbody tr", { hasText: "blacklist1" })).toHaveCount(0);
    cfg = await (await page.request.get("/api/v1/spamd")).json();
    expect(cfg.data.lists).toEqual([]);
    expect(cfg.data.all_order).toEqual([]);
    await expect(page.locator("body")).toContainText("No lists configured yet");
  });
});

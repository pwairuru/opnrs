import { test, expect } from "@playwright/test";
import { login, csrfToken, ensureInterface, postForm, expectFlash, expectPageChrome, shot } from "./helpers";

test.describe("Firewall visibility and system diagnostics", () => {
  test("firewall log, states, tables and neighbors pages render live data", async ({ page }) => {
    await login(page);
    await page.goto("/diagnostics/firewall-log");
    await expectPageChrome(page, { title: "Firewall Log", activePath: "/diagnostics/firewall-log" });
    await expect(page.locator("table.table tbody tr").first()).toContainText("em0");
    await expect(page.locator("table.table tbody tr").first()).toContainText("pass");
    await shot(page, "diagnostics-firewall-log");

    await page.goto("/diagnostics/states");
    await expectPageChrome(page, { title: "Firewall States", activePath: "/diagnostics/states" });
    await expect(page.locator("table.table tbody tr").first()).toContainText("ESTABLISHED");

    const csrf = await csrfToken(page);
    const kill = await postForm(page, "/diagnostics/states/kill", {
      kind: "address",
      value: "192.168.1.10",
    });
    expect(kill.status()).toBe(303);
    await page.goto(kill.headers()["location"]);
    await expectFlash(page, "State entry killed.");
    await shot(page, "diagnostics-states");

    await page.goto("/diagnostics/tables");
    await expectPageChrome(page, { title: "Firewall Tables", activePath: "/diagnostics/tables" });
    await expect(page.locator(".panel", { hasText: "LAN_NET" })).toContainText("192.168.1.0/24");
    const addForm = page.locator('form[action="/diagnostics/tables/LAN_NET/add"]');
    await addForm.locator('input[name="entry"]').fill("192.168.1.77");
    await addForm.getByRole("button", { name: "Add entry" }).click();
    await expectFlash(page, "Table `LAN_NET` entry added.");
    await shot(page, "diagnostics-tables");

    await page.goto("/diagnostics/neighbors");
    await expectPageChrome(page, { title: "ARP / NDP Neighbors", activePath: "/diagnostics/neighbors" });
    await expect(page.locator("table.table tbody")).toContainText("192.168.1.1");
    await expect(page.locator("table.table tbody")).toContainText("fe80::1%em0");

    await page.goto("/diagnostics/activity");
    await expectPageChrome(page, { title: "System Activity", activePath: "/diagnostics/activity" });
    await expect(page.locator("pre.code-output").first()).toContainText("load averages");
    await shot(page, "diagnostics-activity");

    await page.goto("/diagnostics/logs?source=messages");
    await expectPageChrome(page, { title: "System Logs", activePath: "/diagnostics/logs" });

    // API read endpoints use the same native output.
    const apiLog = await (await page.request.get("/api/v1/firewall/log?limit=10")).json();
    expect(apiLog.data.length).toBeGreaterThan(0);
    const apiTables = await (await page.request.get("/api/v1/firewall/tables")).json();
    expect(apiTables.data).toContain("LAN_NET");
    const apiTable = await (await page.request.get("/api/v1/firewall/tables/LAN_NET")).json();
    expect(apiTable.data).toContain("192.168.1.0/24");
    const apiStates = await (await page.request.get("/api/v1/firewall/states")).json();
    expect(apiStates.meta.count).toBeGreaterThan(0);
    const apiActivity = await (await page.request.get("/api/v1/diagnostics/activity")).json();
    expect(apiActivity.data.uptime).toContain("load averages");
    void csrf;
  });

  test("packet capture validates and runs; API rejects injection", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");
    await page.goto("/diagnostics/capture");
    await expectPageChrome(page, { title: "Packet Capture", activePath: "/diagnostics/capture" });
    await page.locator("#interface").selectOption("em0");
    await page.locator("#count").fill("4");
    await page.locator("#snaplen").fill("128");
    await page.locator("#filter").fill("tcp port 443");
    await page.getByRole("button", { name: "Start capture" }).click();
    await expect(page.locator(".panel", { hasText: "Capture Output" })).toContainText("IP 192.168.1.10");
    await expect(page.locator("p.form-help.mono")).toContainText("tcpdump -n -i em0 -c 4 -s 128 tcp port 443");
    await shot(page, "diagnostics-capture");

    // Bad filter renders branded 400 page and never runs.
    await page.goto("/diagnostics/capture");
    await page.locator("#filter").fill("-w /tmp/x");
    await page.getByRole("button", { name: "Start capture" }).click();
    await expect(page.locator(".error-panel")).toContainText("Error 400");
    await expect(page.locator(".error-panel")).toContainText("filter tokens must not start with '-'");

    const csrf = await csrfToken(page);
    const res = await page.request.post("/api/v1/diagnostics/capture", {
      headers: { "X-CSRF-Token": csrf },
      data: { interface: "em0", count: 2, filter: "tcp && id" },
    });
    expect(res.status()).toBe(400);
    const ok = await page.request.post("/api/v1/diagnostics/capture", {
      headers: { "X-CSRF-Token": csrf },
      data: { interface: "em0", count: 2, filter: "tcp port 80" },
    });
    expect(ok.status()).toBe(200);
    const kill = await page.request.post("/api/v1/firewall/states/kill", {
      headers: { "X-CSRF-Token": csrf },
      data: { address: "192.168.1.10", confirm: true },
    });
    expect(kill.status()).toBe(200);
  });
});

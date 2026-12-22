import { test, expect } from "@playwright/test";
import {
  acceptDialogs,
  createViewer,
  csrfToken,
  deleteUserById,
  ensureInterface,
  expectFlash,
  expectPageChrome,
  login,
  postForm,
  shot,
} from "./helpers";

function settingsForm(overrides: Record<string, string> = {}) {
  return {
    enabled: "1",
    skip_interfaces: "lo0",
    log_interface: "",
    block_policy: "drop",
    state_policy: "floating",
    optimization: "normal",
    limit_states: "",
    limit_src_nodes: "",
    limit_frags: "",
    limit_tables: "",
    limit_table_entries: "",
    limit_anchors: "",
    limit_pktdelay_pkts: "",
    syncookies: "adaptive",
    reassemble: "yes",
    timeouts: "",
    ...overrides,
  };
}

function ruleForm(overrides: Record<string, string> = {}) {
  return {
    action: "pass",
    direction: "in",
    interface: "em0",
    family: "inet",
    protocol: "tcp",
    src_negate: "",
    src_addr_type: "any",
    src_addr_value: "",
    src_port_type: "any",
    src_port_value: "",
    dst_negate: "",
    dst_addr_type: "any",
    dst_addr_value: "",
    dst_port_type: "port",
    dst_port_value: "18080",
    icmp_type: "",
    schedule: "",
    label: "ddos-e2e",
    description: "E2E DDoS rule",
    use_flags: "",
    flags_set: "",
    flags_keep: "",
    state: "keep",
    enabled: "1",
    log: "1",
    quick: "1",
    ...overrides,
  };
}

test.describe("DDoS protection, state limits and overload tables", () => {
  test("firewall settings persist DDoS controls and reject invalid input", async ({ page }) => {
    await login(page);
    await page.goto("/firewall/settings");
    await expect(page.locator('input[name="limit_src_states"]')).toHaveCount(0);
    await page.locator('select[name="syncookies"]').selectOption("always");
    await page.locator('input[name="limit_tables"]').fill("1000");
    await page.locator('input[name="limit_table_entries"]').fill("100000");
    await page.locator('input[name="limit_anchors"]').fill("512");
    await page.locator('input[name="limit_pktdelay_pkts"]').fill("10000");
    await page.locator('input[name="state_defaults_pflow"]').check();
    await page.locator('input[name="state_defaults_no_sync"]').check();
    await page.locator('select[name="reassemble"]').selectOption("yes_no_df");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Firewall settings saved.");

    const settingsResp = await page.request.get("/api/v1/firewall/settings");
    expect(settingsResp.status()).toBe(200);
    const settings = (await settingsResp.json()).data;
    expect(settings.syncookies).toBe("always");
    expect(settings.limit_tables).toBe(1000);
    expect(settings.limit_table_entries).toBe(100000);
    expect(settings.limit_anchors).toBe(512);
    expect(settings.limit_pktdelay_pkts).toBe(10000);
    expect(settings.state_defaults).toEqual({ pflow: true, no_sync: true });
    expect(settings.reassemble).toEqual({ enabled: true, no_df: true });

    await page.reload();
    await expect(page.locator('select[name="syncookies"]')).toHaveValue("always");
    await expect(page.locator('input[name="limit_tables"]')).toHaveValue("1000");
    await expect(page.locator('input[name="limit_table_entries"]')).toHaveValue("100000");
    await expect(page.locator('input[name="limit_anchors"]')).toHaveValue("512");
    await expect(page.locator('input[name="limit_pktdelay_pkts"]')).toHaveValue("10000");
    await expect(page.locator('input[name="state_defaults_pflow"]')).toBeChecked();
    await expect(page.locator('input[name="state_defaults_no_sync"]')).toBeChecked();
    await expect(page.locator('select[name="reassemble"]')).toHaveValue("yes_no_df");

    const badEnum = await postForm(page, "/firewall/settings", settingsForm({ syncookies: "bogus" }));
    expect(badEnum.status(), await badEnum.text()).toBe(400);
    const badLimit = await postForm(page, "/firewall/settings", settingsForm({ limit_tables: "0" }));
    expect(badLimit.status(), await badLimit.text()).toBe(422);

    const afterInvalid = (await (await page.request.get("/api/v1/firewall/settings")).json()).data;
    expect(afterInvalid.syncookies).toBe("always");
    expect(afterInvalid.limit_tables).toBe(1000);
  });

  test("rule DDoS limits round trip, invalid overload rejected and DDoS page flush works", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");

    const create = await postForm(page, "/firewall/rules/new", ruleForm({
      label: "ddos-e2e",
      description: "E2E DDoS rule with limits",
      max_src_states: "10",
      max_src_nodes: "20",
      max_src_conn: "2",
      max_src_conn_rate_count: "5",
      max_src_conn_rate_seconds: "60",
      source_track: "rule",
      overload_table: "ddos_blocked",
      overload_flush: "global",
      no_sync: "1",
    }));
    expect(create.status(), await create.text()).toBe(303);

    const rulesResp = await page.request.get("/api/v1/firewall/rules");
    expect(rulesResp.status()).toBe(200);
    const rules = (await rulesResp.json()).data;
    const rule = rules.find((r: any) => r.label === "ddos-e2e");
    expect(rule).toBeTruthy();
    expect(rule.max_src_states).toBe(10);
    expect(rule.max_src_nodes).toBe(20);
    expect(rule.max_src_conn).toBe(2);
    expect(rule.max_src_conn_rate).toEqual({ count: 5, seconds: 60 });
    expect(rule.source_track).toBe("rule");
    expect(rule.overload_table).toBe("ddos_blocked");
    expect(rule.overload_flush).toBe("global");
    expect(rule.no_sync).toBe(true);

    await page.goto(`/firewall/rules/${encodeURIComponent(rule.id)}/edit`);
    await expect(page.locator('input[name="max_src_states"]')).toHaveValue("10");
    await expect(page.locator('input[name="max_src_nodes"]')).toHaveValue("20");
    await expect(page.locator('input[name="max_src_conn"]')).toHaveValue("2");
    await expect(page.locator('input[name="max_src_conn_rate_count"]')).toHaveValue("5");
    await expect(page.locator('input[name="max_src_conn_rate_seconds"]')).toHaveValue("60");
    await expect(page.locator('select[name="source_track"]')).toHaveValue("rule");
    await expect(page.locator('input[name="overload_table"]')).toHaveValue("ddos_blocked");
    await expect(page.locator('select[name="overload_flush"]')).toHaveValue("global");
    await expect(page.locator('input[name="no_sync"]')).toBeChecked();

    const badOverload = await postForm(page, "/firewall/rules/new", ruleForm({
      label: "ddos-bad",
      description: "overload without a connection limit",
      overload_table: "ddos_nolimit",
      overload_flush: "global",
    }));
    expect(badOverload.status(), await badOverload.text()).toBe(422);

    await page.goto("/firewall/ddos");
    await expectPageChrome(page, { title: "DDoS Protection" });
    const main = page.locator("main");
    await expect(main).toContainText("ddos_blocked");
    await expect(main).toContainText("ddos-e2e");
    await expect(main).toContainText(/syncookies/i);
    await expect(page.locator('a[href="/firewall/settings"]').first()).toBeVisible();
    await shot(page, "firewall-ddos");

    acceptDialogs(page);
    await page.getByRole("button", { name: /flush/i }).first().click();
    await expectFlash(page, "Table `ddos_blocked` flushed.");

    const csrf = await csrfToken(page);
    const apiFlush = await page.request.post("/api/v1/firewall/tables/ddos_blocked/flush", {
      headers: { "X-CSRF-Token": csrf },
    });
    const apiFlushText = await apiFlush.text();
    expect(apiFlush.status(), apiFlushText).toBe(200);
    expect(apiFlushText).toContain('"flushed":true');
    const apiFlushJson = JSON.parse(apiFlushText);
    expect((apiFlushJson.data ?? apiFlushJson).flushed).toBe(true);
  });

  test("viewer can see DDoS protection but cannot flush tables", async ({ page, browser }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");
    const create = await postForm(page, "/firewall/rules/new", ruleForm({
      label: "ddos-viewer",
      description: "E2E DDoS viewer rule",
      dst_port_value: "18090",
      max_src_conn: "1",
      overload_table: "ddos_viewer_tbl",
      overload_flush: "flush",
    }));
    expect(create.status(), await create.text()).toBe(303);

    const viewerId = await createViewer(page, "ddos_viewer", "Ddos-Viewer-Passw0rd#7");
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    try {
      const vpage = await ctx.newPage();
      await login(vpage, "ddos_viewer", "Ddos-Viewer-Passw0rd#7");
      await vpage.goto("/firewall/ddos");
      await expect(vpage.locator(".page-content-head h1")).toHaveText("DDoS Protection");
      await expect(vpage.locator("main")).toContainText("ddos_viewer_tbl");
      await expect(vpage.locator('form[action*="/flush"]')).toHaveCount(0);
      await expect(vpage.getByRole("button", { name: /flush/i })).toHaveCount(0);

      const viewerCsrf = await csrfToken(vpage);
      const denied = await vpage.request.post("/api/v1/firewall/tables/ddos_viewer_tbl/flush", {
        headers: { "X-CSRF-Token": viewerCsrf },
      });
      expect(denied.status()).toBe(403);
    } finally {
      await ctx.close();
      await deleteUserById(page, viewerId);
    }
  });
});

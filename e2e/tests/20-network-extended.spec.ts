import { test, expect, type Page } from "@playwright/test";
import {
  csrfToken,
  ensureInterface,
  expectFlash,
  expectPageChrome,
  login,
  shot,
} from "./helpers";

async function ensureRdomain(page: Page, csrf: string, id: number, name: string): Promise<void> {
  const resp = await page.request.post("/api/v1/rdomains", {
    headers: { "X-CSRF-Token": csrf },
    data: { id, name, description: "E2E routing domain", enabled: true },
  });
  if ([200, 201, 409].includes(resp.status())) return;
  // Fall back to config export/import when the rdomain CRUD endpoint is not mounted.
  const exported = await page.request.get("/api/v1/config/export");
  expect(exported.status(), await exported.text()).toBe(200);
  const cfg = await exported.json();
  cfg.network = cfg.network || {};
  cfg.network.rdomains = cfg.network.rdomains || [];
  if (!cfg.network.rdomains.some((r: any) => r.id === id)) {
    cfg.network.rdomains.push({ id, name, description: "E2E routing domain", enabled: true });
  }
  const imported = await page.request.post("/api/v1/config/import", {
    headers: { "X-CSRF-Token": csrf },
    data: cfg,
  });
  expect(imported.status(), await imported.text()).toBe(200);
}

test.describe("Network extended options", () => {
  test("PPPoE peer options, tunnel modes and HA pfsync", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");
    await ensureInterface(page, "em1", "WAN", "static", "203.0.113.2", "24");
    const csrf = await csrfToken(page);
    await ensureRdomain(page, csrf, 1, "red");

    // PPPoE with peer authentication, peer flags, dial-on-demand, IPv6 default route and rdomain.
    await page.goto("/interfaces/pppoe");
    await expectPageChrome(page, { title: "PPPoE Interfaces", activePath: "/interfaces/pppoe" });
    await expect(page.locator("#pppoe_peer_proto")).toBeVisible();
    await expect(page.locator("#pppoe_peer_key")).toHaveAttribute("type", "password");
    await page.locator("#pppoe_device").fill("pppoe0");
    await page.locator("#pppoe_parent").selectOption("em1");
    await page.locator("#pppoe_auth_proto").selectOption("pap");
    await page.locator("#pppoe_auth_name").fill("user@isp.example");
    await page.locator("#pppoe_auth_key").fill("Pppoe-E2e-Auth-Secret-2026");
    await page.locator("#pppoe_peer_proto").selectOption("chap");
    await page.locator("#pppoe_peer_name").fill("peer@isp.example");
    await page.locator("#pppoe_peer_key").fill("Pppoe-E2e-Peer-Secret-2026");
    await page.locator('input[name="peer_flag_callin"]').check();
    await page.locator('input[name="peer_flag_norechallenge"]').check();
    await page.locator('input[name="dial_on_demand"]').check();
    await page.locator('input[name="add_ipv6_default_route"]').check();
    await page.locator("#pppoe_rdomain").selectOption("1");
    await page.locator("#pppoe_mtu").fill("1492");
    await page.locator("#pppoe_description").fill("E2E PPPoE peer");
    await page.getByRole("button", { name: "Add PPPoE interface" }).click();
    await expectFlash(page, "PPPoE");
    const pppoeRow = page.locator("table.table tbody tr", { hasText: "pppoe0" });
    await expect(pppoeRow).toContainText("em1");
    await expect(pppoeRow).toContainText("chap");
    await expect(pppoeRow).toContainText("peer@isp.example");
    await expect(pppoeRow).toContainText("callin");
    await expect(pppoeRow).toContainText("norechallenge");
    await expect(pppoeRow).toContainText("link1");
    await expect(pppoeRow).toContainText("ipv6 default route");
    await expect(page.locator("body")).not.toContainText("Pppoe-E2e-Auth-Secret-2026");
    await expect(page.locator("body")).not.toContainText("Pppoe-E2e-Peer-Secret-2026");
    const pppoeResp = await page.request.get("/api/v1/pppoe");
    expect(pppoeResp.status()).toBe(200);
    const pppoeText = await pppoeResp.text();
    expect(pppoeText).not.toContain("Pppoe-E2e-Auth-Secret-2026");
    expect(pppoeText).not.toContain("Pppoe-E2e-Peer-Secret-2026");
    const pppoeJson = JSON.parse(pppoeText);
    const pppoeItem = pppoeJson.data.find((p: any) => p.device === "pppoe0");
    expect(pppoeItem).toBeTruthy();
    expect(pppoeItem.auth_key).toBe("<redacted>");
    expect(pppoeItem.peer_key).toBe("<redacted>");
    expect(pppoeItem.peer_proto).toBe("chap");
    expect(pppoeItem.peer_name).toBe("peer@isp.example");
    expect(pppoeItem.peer_flags).toEqual(["callin", "norechallenge"]);
    expect(pppoeItem.dial_on_demand).toBe(true);
    expect(pppoeItem.add_ipv6_default_route).toBe(true);
    expect(pppoeItem.rdomain).toBe(1);
    await shot(page, "network-pppoe-extended");

    // Tunnels: VXLAN learning, VXLAN endpoint, GRE keepalive/prio/df, MGRE and NVGRE.
    await page.goto("/interfaces/tunnels");
    await expectPageChrome(page, { title: "Tunnels", activePath: "/interfaces/tunnels" });

    await page.locator("#tunnel_kind").selectOption("vxlan");
    await page.locator("#tunnel_device").fill("vxlan1");
    await page.locator("#tunnel_parent").selectOption("em0");
    await page.locator("#tunnel_local").fill("192.168.1.1");
    await page.locator("#tunnel_remote").fill("239.1.1.1");
    await page.locator("#tunnel_vnetid").fill("100");
    await page.locator("#tunnel_description").fill("E2E VXLAN learning");
    await page.getByRole("button", { name: "Add tunnel" }).click();
    await expectFlash(page, "Tunnel");
    await expect(page.locator("table.table tbody tr", { hasText: "vxlan1" })).toContainText("learning");

    await page.locator("#tunnel_kind").selectOption("vxlan");
    await page.locator("#tunnel_device").fill("vxlan2");
    await page.locator("#tunnel_local").fill("192.168.1.1");
    await page.locator("#tunnel_vnetid").fill("200");
    await page.locator("#tunnel_endpoints").fill(
      "203.0.113.20 02:00:00:00:00:20\n203.0.113.21 02:00:00:00:00:21",
    );
    await page.locator("#tunnel_ipv4_mode").selectOption("static");
    await page.locator("#tunnel_ipv4_address").fill("10.10.0.1");
    await page.locator("#tunnel_ipv4_bits").fill("24");
    await page.locator("#tunnel_ipv6_mode").selectOption("none");
    await page.locator("#tunnel_description").fill("E2E VXLAN endpoint");
    await page.getByRole("button", { name: "Add tunnel" }).click();
    await expectFlash(page, "Tunnel");
    const endpointRow = page.locator("table.table tbody tr", { hasText: "vxlan2" });
    await expect(endpointRow).toContainText("endpoint");
    await expect(endpointRow).toContainText("2 endpoints");

    await page.locator("#tunnel_kind").selectOption("gre");
    await page.locator("#tunnel_device").fill("gre0");
    await page.locator("#tunnel_local").fill("192.168.1.1");
    await page.locator("#tunnel_remote").fill("203.0.113.5");
    await page.locator("#tunnel_rdomain").selectOption("1");
    await page.locator("#tunnel_tunneldomain").selectOption("1");
    await page.locator("#tunnel_keepalive_period").fill("10");
    await page.locator("#tunnel_keepalive_count").fill("3");
    await page.locator("#tunnel_rxprio").selectOption("outer");
    await page.locator("#tunnel_txprio").selectOption("payload");
    await page.locator('input[name="df"]').check();
    await page.locator('input[name="vnetflowid"]').check();
    await page.locator("#tunnel_description").fill("E2E GRE");
    await page.getByRole("button", { name: "Add tunnel" }).click();
    await expectFlash(page, "Tunnel");
    const greRow = page.locator("table.table tbody tr", { hasText: "gre0" });
    await expect(greRow).toContainText("10s x3");
    await expect(greRow).toContainText("rx outer");
    await expect(greRow).toContainText("df");
    await expect(greRow).toContainText("vnetflowid");

    await page.locator("#tunnel_kind").selectOption("mgre");
    await page.locator("#tunnel_device").fill("mgre0");
    await page.locator("#tunnel_local").fill("192.168.1.1");
    await page.locator("#tunnel_keepalive_period").fill("10");
    await page.locator("#tunnel_keepalive_count").fill("3");
    await page.locator("#tunnel_description").fill("E2E MGRE");
    await page.getByRole("button", { name: "Add tunnel" }).click();
    await expectFlash(page, "Tunnel");
    await expect(page.locator("table.table tbody tr", { hasText: "mgre0" })).toContainText("mgre");

    await page.locator("#tunnel_kind").selectOption("nvgre");
    await page.locator("#tunnel_device").fill("nvgre0");
    await page.locator("#tunnel_parent").selectOption("em0");
    await page.locator("#tunnel_local").fill("192.168.1.1");
    await page.locator("#tunnel_remote").fill("239.1.1.2");
    await page.locator("#tunnel_vnetid").fill("42");
    await page.locator("#tunnel_keepalive_period").fill("10");
    await page.locator("#tunnel_keepalive_count").fill("3");
    await page.locator("#tunnel_description").fill("E2E NVGRE");
    await page.getByRole("button", { name: "Add tunnel" }).click();
    await expectFlash(page, "Tunnel");
    await expect(page.locator("table.table tbody tr", { hasText: "nvgre0" })).toContainText("nvgre");
    await shot(page, "network-tunnels-extended");

    const tunnelsResp = await page.request.get("/api/v1/tunnels");
    expect(tunnelsResp.status()).toBe(200);
    const tunnelsJson = await tunnelsResp.json();
    const byDevice = (device: string) => tunnelsJson.data.find((t: any) => t.device === device);
    const learning = byDevice("vxlan1");
    expect(learning.kind).toBe("vxlan");
    expect(learning.parent).toBe("em0");
    expect(learning.remote).toBe("239.1.1.1");
    expect(learning.vnetid).toBe(100);
    const endpoint = byDevice("vxlan2");
    expect(endpoint.remote).toBeNull();
    expect(endpoint.endpoints.length).toBe(2);
    expect(endpoint.endpoints[0].dest_address).toBe("203.0.113.20");
    expect(endpoint.endpoints[0].dest_mac).toBe("02:00:00:00:00:20");
    expect(endpoint.ipv4.address).toBe("10.10.0.1");
    const gre = byDevice("gre0");
    expect(gre.kind).toBe("gre");
    expect(gre.keepalive).toEqual({ period: 10, count: 3 });
    expect(gre.rxprio).toBe("outer");
    expect(gre.txprio).toBe("payload");
    expect(gre.df).toBe(true);
    expect(gre.vnetflowid).toBe(true);
    expect(gre.rdomain).toBe(1);
    expect(gre.tunneldomain).toBe(1);
    const mgre = byDevice("mgre0");
    expect(mgre.kind).toBe("mgre");
    expect(mgre.remote).toBeNull();
    expect(mgre.keepalive.count).toBe(3);
    const nvgre = byDevice("nvgre0");
    expect(nvgre.kind).toBe("nvgre");
    expect(nvgre.parent).toBe("em0");
    expect(nvgre.remote).toBe("239.1.1.2");
    expect(nvgre.vnetid).toBe(42);

    // HA pfsync settings and status table.
    await page.goto("/interfaces/ha");
    await expectPageChrome(page, { title: "High Availability", activePath: "/interfaces/ha" });
    await expect(page.locator("body")).toContainText("proto pfsync");
    await page.locator('form[action="/interfaces/ha/settings"] input[name="enabled"]').check();
    await page.locator('form[action="/interfaces/ha/settings"] input[name="pfsync_enabled"]').check();
    await page.locator("#pfsync_device").fill("pfsync0");
    await page.locator("#pfsync_syncdev").selectOption("em1");
    await page.locator("#pfsync_syncpeer").fill("203.0.113.9");
    await page.locator("#pfsync_maxupd").fill("5");
    await page.locator('form[action="/interfaces/ha/settings"] input[name="pfsync_defer"]').check();
    await page.getByRole("button", { name: "Save HA settings" }).click();
    await expectFlash(page, "availability settings saved.");
    const pfsyncTable = page.locator("table.table").nth(1);
    await expect(pfsyncTable).toContainText("pfsync interface");
    await expect(pfsyncTable).toContainText("syncdev");
    await expect(pfsyncTable).toContainText("maxupd");
    const haResp = await page.request.get("/api/v1/ha");
    expect(haResp.status()).toBe(200);
    const haJson = await haResp.json();
    expect(haJson.data.enabled).toBe(true);
    expect(haJson.data.pfsync.enabled).toBe(true);
    expect(haJson.data.pfsync.device).toBe("pfsync0");
    expect(haJson.data.pfsync.syncdev).toBe("em1");
    expect(haJson.data.pfsync.syncpeer).toBe("203.0.113.9");
    expect(haJson.data.pfsync.maxupd).toBe(5);
    expect(haJson.data.pfsync.defer).toBe(true);
    await shot(page, "network-ha-extended");
  });
});

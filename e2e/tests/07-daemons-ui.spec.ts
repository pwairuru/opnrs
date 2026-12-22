import { test, expect } from "@playwright/test";
import { login, acceptDialogs, csrfToken, postForm } from "./helpers";

const PAGES: Array<[string, string]> = [
  ["/vpn/ipsec", "IPsec"],
  ["/vpn/npppd", "PPTP/L2TP (NPPPD)"],
  ["/services/relayd", "relayd"],
  ["/services/nsd", "NSD"],
  ["/services/inetd", "inetd"],
  ["/services/ifstated", "ifstated"],
  ["/routing/rip", "RIP"],
  ["/routing/eigrp", "EIGRP"],
  ["/routing/ldp", "LDP"],
  ["/routing/dvmrp", "DVMRP"],
  ["/routing/mrouted", "mrouted"],
];

test.describe("Additional daemon pages and runtime service control", () => {
  test("all new daemon UI pages render with navigation chrome", async ({ page }) => {
    await login(page);
    for (const [path, title] of PAGES) {
      const resp = await page.goto(path);
      expect(resp?.status(), path).toBe(200);
      await expect(page.locator(".page-content-head h1")).toHaveText(title);
      await expect(page.locator("header.page-head nav.navbar")).toBeVisible();
      await expect(page.locator("aside.page-side#navigation")).toBeVisible();
      const csrf = await csrfToken(page);
      expect(csrf.length, `${path} csrf`).toBeGreaterThan(10);
      expect(await page.locator("form").count(), `${path} forms`).toBeGreaterThan(0);
    }
    // OSPF page exposes the IPv4/IPv6 family selector once an area exists.
    await page.goto("/routing/ospf");
    let resp = await postForm(page, "/routing/ospf/areas", { area_id: "0.0.0.0" });
    expect(resp.status()).toBe(303);
    await page.goto("/routing/ospf");
    await expect(page.locator('select[name="family"]')).toHaveCount(1);
    await expect(page.locator('select[name="family"] option[value="inet6"]')).toHaveCount(1);
  });

  test("IPsec and NPPPD secrets are never rendered back into HTML", async ({ page }) => {
    await login(page);
    const secret = "SpecFlowSecret2026";
    await page.goto("/vpn/ipsec");
    let resp = await postForm(page, "/vpn/ipsec/tunnels", {
      name: "e2e-v2",
      version: "ikev2",
      mode: "active",
      local_gateway: "192.168.100.140",
      remote_gateway: "192.168.100.141",
      local_network: "10.250.0.0/24",
      remote_network: "10.251.0.0/24",
      psk: secret,
    });
    expect(resp.status()).toBe(303);
    resp = await postForm(page, "/vpn/ipsec/settings", { enabled: "1" });
    expect(resp.status()).toBe(303);
    await page.goto("/vpn/ipsec");
    await expect(page.locator("body")).toContainText("e2e-v2");
    expect(await page.content()).not.toContain(secret);

    await page.goto("/vpn/npppd");
    resp = await postForm(page, "/vpn/npppd/settings", {
      enabled: "0",
      protocol: "l2tp",
      listen: "127.0.0.1",
      max_sessions: "10",
      pool_start: "10.249.0.2",
      pool_end: "10.249.0.10",
      local_address: "10.249.0.1",
      pppx_interface: "pppx0",
      dns_servers: "127.0.0.1",
    });
    expect(resp.status()).toBe(303);
    resp = await postForm(page, "/vpn/npppd/users", {
      name: "e2euser",
      password: "E2eUserPassw0rd1",
      framed_ip: "10.249.0.5",
    });
    expect(resp.status()).toBe(303);
    resp = await postForm(page, "/vpn/npppd/settings", {
      enabled: "1",
      protocol: "l2tp",
      listen: "127.0.0.1",
      max_sessions: "10",
      pool_start: "10.249.0.2",
      pool_end: "10.249.0.10",
      local_address: "10.249.0.1",
      pppx_interface: "pppx0",
      dns_servers: "127.0.0.1",
    });
    expect(resp.status()).toBe(303);
    await page.goto("/vpn/npppd");
    await expect(page.locator("body")).toContainText("e2euser");
    expect(await page.content()).not.toContain("E2eUserPassw0rd1");
  });

  test("status services page starts/stops/restarts services via CSRF-protected forms and API", async ({ page }) => {
    await login(page);
    acceptDialogs(page);
    await page.goto("/status/services");
    const row = page.locator("table.table tbody tr", { hasText: "pf" }).first();
    await expect(row).toBeVisible();
    await expect(row.locator('form[action="/status/services/pf/restart"]')).toHaveCount(1);
    await row.locator('form[action="/status/services/pf/restart"] button').click();
    await page.waitForLoadState("domcontentloaded");
    await expect(page.locator(".alert[role=alert]").first()).toContainText("Service pf restart succeeded.");

    const csrf = await csrfToken(page);
    const api = await page.request.post("/api/v1/services/pf/start", {
      headers: { "X-CSRF-Token": csrf },
    });
    expect(api.status()).toBe(200);
    const body = await api.json();
    expect(body.data.service).toBe("pf");
    expect(body.data.action).toBe("start");

    const list = await page.request.get("/api/v1/services");
    expect(list.status()).toBe(200);
    const lj = await list.json();
    expect(lj.data.some((s: { name: string; managed: boolean }) => s.name === "pf" && s.managed)).toBe(true);
  });
});

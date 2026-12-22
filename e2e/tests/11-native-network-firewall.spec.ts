import { test, expect } from "@playwright/test";
import {
  acceptDialogs,
  csrfToken,
  ensureInterface,
  expectFlash,
  expectPageChrome,
  login,
  postForm,
  shot,
} from "./helpers";

test.describe("Native network and firewall parity UI", () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");
    await ensureInterface(page, "em1", "WAN", "static", "203.0.113.2", "24");
  });

  test("virtual IPs, PPPoE and tunnels pages round trip", async ({ page }) => {
    await page.goto("/interfaces/virtual_ips");
    await expectPageChrome(page, { title: "Virtual IPs", activePath: "/interfaces/virtual_ips" });
    await page.locator("#vip_interface").selectOption("em0");
    await page.locator("#vip_address").fill("192.168.1.20");
    await page.locator("#vip_description").fill("E2E VIP");
    await page.getByRole("button", { name: "Add virtual IP" }).click();
    await expectFlash(page, "Virtual IP");
    await expect(page.locator("table.table tbody tr", { hasText: "192.168.1.20" })).toContainText("em0");
    const aliases = await (await page.request.get("/api/v1/ip_aliases")).json();
    expect(aliases.data.some((a: any) => a.address === "192.168.1.20" && a.interface === "em0")).toBe(true);
    await shot(page, "network-virtual-ips");

    await page.goto("/interfaces/pppoe");
    await expectPageChrome(page, { title: "PPPoE Interfaces", activePath: "/interfaces/pppoe" });
    await page.locator("#pppoe_device").fill("pppoe0");
    await page.locator("#pppoe_parent").selectOption("em1");
    await page.locator("#pppoe_auth_proto").selectOption("pap");
    await page.locator("#pppoe_auth_name").fill("user@isp.example");
    await page.locator("#pppoe_auth_key").fill("Pppoe-E2e-Secret-2026");
    await page.locator("#pppoe_mtu").fill("1492");
    await page.getByRole("button", { name: "Add PPPoE interface" }).click();
    await expectFlash(page, "PPPoE");
    await expect(page.locator("table.table tbody tr", { hasText: "pppoe0" })).toContainText("em1");
    await expect(page.locator("body")).not.toContainText("Pppoe-E2e-Secret-2026");
    const pppoe = await (await page.request.get("/api/v1/pppoe")).json();
    expect(pppoe.data[0].auth_key).toBe("<redacted>");
    await shot(page, "network-pppoe");

    await page.goto("/interfaces/tunnels");
    await expectPageChrome(page, { title: "Tunnels", activePath: "/interfaces/tunnels" });
    await page.locator("#tunnel_kind").selectOption("vxlan");
    await page.locator("#tunnel_device").fill("vxlan0");
    await page.locator("#tunnel_local").fill("192.168.1.1");
    await page.locator("#tunnel_remote").fill("203.0.113.5");
    await page.locator("#tunnel_remote_port").fill("4789");
    await page.locator("#tunnel_vnetid").fill("42");
    await page.locator("#tunnel_ipv4_mode").selectOption("none");
    await page.locator("#tunnel_ipv6_mode").selectOption("none");
    await page.locator("#tunnel_description").fill("E2E VXLAN");
    await page.getByRole("button", { name: "Add tunnel" }).click();
    await expectFlash(page, "Tunnel");
    await expect(page.locator("table.table tbody tr", { hasText: "vxlan0" })).toContainText("vxlan");
    await expect(page.locator("table.table tbody tr", { hasText: "vxlan0" })).toContainText("42");
    await shot(page, "network-tunnels");
  });

  test("multi-WAN gateway groups, HA CARP and status pages", async ({ page }) => {
    const csrf = await csrfToken(page);
    const gw = await page.request.post("/api/v1/gateways", {
      headers: { "X-CSRF-Token": csrf },
      data: {
        id: "gw-wan1",
        name: "WAN1",
        interface: "em1",
        family: "inet",
        address: "203.0.113.1",
        default_gateway: true,
        far: false,
        description: "WAN gateway",
        enabled: true,
      },
    });
    expect([201, 409]).toContain(gw.status());

    await page.goto("/interfaces/multiwan");
    await expectPageChrome(page, { title: "Multi-WAN", activePath: "/interfaces/multiwan" });
    await page.locator("#group_name").fill("WAN_GROUP");
    await page.locator("#group_mode").selectOption("failover");
    await page.locator("#group_members").selectOption(["WAN1"]);
    await page.locator("#group_check_targets").fill("192.0.2.1");
    await page.getByRole("button", { name: "Add gateway group" }).click();
    await expectFlash(page, "Gateway group");
    await expect(page.locator("table.table tbody tr", { hasText: "WAN_GROUP" }).first()).toContainText("failover");
    const groups = await (await page.request.get("/api/v1/gateway_groups")).json();
    expect(groups.data.some((g: any) => g.name === "WAN_GROUP")).toBe(true);
    const status = await (await page.request.get("/api/v1/multiwan/status")).json();
    expect(status.data.groups.some((g: any) => g.name === "WAN_GROUP")).toBe(true);
    await shot(page, "network-multiwan");

    await page.goto("/interfaces/ha");
    await expectPageChrome(page, { title: "High Availability", activePath: "/interfaces/ha" });
    await page.locator("#carp_device").fill("carp0");
    await page.locator("#carp_parent").selectOption("em0");
    await page.locator("#carp_address").fill("192.168.1.254");
    await page.locator("#carp_prefix_len").fill("24");
    await page.locator("#carp_vhid").fill("10");
    await page.locator("#carp_pass").fill("Carp-E2e-Pass-2026!");
    await page.locator("#carp_description").fill("E2E CARP VIP");
    await page.getByRole("button", { name: "Add CARP interface" }).click();
    await expectFlash(page, "CARP");
    await expect(page.locator("table.table tbody tr", { hasText: "carp0" })).toContainText("192.168.1.254");
    await expect(page.locator("body")).not.toContainText("Carp-E2e-Pass");
    // Save HA settings enabled (CARP already enabled satisfies validation).
    await page.locator('form[action="/interfaces/ha/settings"] input[name="enabled"]').check();
    await page.getByRole("button", { name: "Save HA settings" }).click();
    await expectFlash(page, "availability settings saved.");
    const ha = await (await page.request.get("/api/v1/ha")).json();
    expect(ha.data.enabled).toBe(true);
    expect(ha.data.carp[0].pass).toBe("[redacted]");
    await shot(page, "network-ha");
  });

  test("traffic shaping and NAT settings pages plus rule fields", async ({ page }) => {
    await page.goto("/firewall/shaper");
    await expectPageChrome(page, { title: "Traffic Shaping", activePath: "/firewall/shaper" });
    await expect(page).toHaveTitle("Traffic Shaping | OPNrs");
    await page.locator('form[action="/firewall/shaper/settings"] input[name="enabled"]').check();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Traffic shaping");
    await page.locator("#state_name").fill("dns-limit");
    await page.locator("#state_id").fill("1");
    await page.locator("#state_limit").fill("1000");
    await page.locator("#state_description").fill("DNS state limit");
    await page.locator("#state_rate_count").fill("100");
    await page.locator("#state_rate_seconds").fill("10");
    await page.getByRole("button", { name: "Add state limiter" }).click();
    await expectFlash(page, "State limiter");
    await expect(page.locator("table.table tbody tr", { hasText: "dns-limit" })).toBeVisible();
    await page.locator("#source_name").fill("src-limit");
    await page.locator("#source_id").fill("2");
    await page.locator("#source_entries").fill("10000");
    await page.locator("#source_limit").fill("1000");
    await page.locator("#source_inet_mask").fill("32");
    await page.locator("#source_inet6_mask").fill("64");
    await page.getByRole("button", { name: "Add source limiter" }).click();
    await expectFlash(page, "Source limiter");
    const shaper = await (await page.request.get("/api/v1/shaper")).json();
    expect(shaper.data.enabled).toBe(true);
    expect(shaper.data.state_limiters[0].name).toBe("dns-limit");
    expect(shaper.data.source_limiters[0].name).toBe("src-limit");
    await shot(page, "firewall-shaper");

    // Create a rule using the new fields.
    const resp = await postForm(page, "/firewall/rules/new", {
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
      dst_port_value: "443",
      icmp_type: "",
      schedule: "",
      label: "shaped-web",
      description: "E2E shaped rule",
      state: "keep",
      enabled: "1",
      log: "1",
      quick: "1",
      delay_ms: "50",
      prio: "2",
      state_limiter: "dns-limit",
      source_limiter: "src-limit",
      pflow: "1",
      use_flags: "",
      flags_set: "",
      flags_keep: "",
    });
    expect(resp.status(), await resp.text()).toBe(303);
    const rules = await (await page.request.get("/api/v1/firewall/rules")).json();
    const rule = rules.data.find((r: any) => r.label === "shaped-web");
    expect(rule.delay_ms).toBe(50);
    expect(rule.prio).toBe(2);
    expect(rule.state_limiter).toBe("dns-limit");
    expect(rule.source_limiter).toBe("src-limit");
    expect(rule.pflow).toBe(true);

    await page.goto("/firewall/nat/settings");
    await expectPageChrome(page, { title: "NAT Settings", activePath: "/firewall/nat/settings" });
    await page.locator("#mode").selectOption("hybrid");
    await page.getByRole("button", { name: "Save mode" }).click();
    await expectFlash(page, "NAT");
    await page.locator("#one_source_type").selectOption("host");
    await page.locator("#one_source_value").fill("192.168.1.10");
    await page.locator("#one_target_type").selectOption("host");
    await page.locator("#one_target_value").fill("203.0.113.10");
    await page.locator("#one_interface").selectOption("em1");
    await page.locator("#one_description").fill("E2E 1:1");
    await page.getByRole("button", { name: "Add 1:1 NAT rule" }).click();
    await expectFlash(page, "1:1 NAT");
    await page.locator("#npt_internal_type").selectOption("network");
    await page.locator("#npt_internal_value").fill("fd00:1::/64");
    await page.locator("#npt_external_type").selectOption("network");
    await page.locator("#npt_external_value").fill("2001:db8:1::/64");
    await page.locator("#npt_interface").selectOption("em1");
    await page.getByRole("button", { name: "Add NPTv6 rule" }).click();
    await expectFlash(page, "NPTv6");
    const nat = await (await page.request.get("/api/v1/nat/settings")).json();
    expect(nat.data.mode).toBe("hybrid");
    expect(nat.data.one_to_one[0].source.value).toBe("192.168.1.10");
    expect(nat.data.nptv6[0].internal.value).toBe("fd00:1::/64");
    await shot(page, "firewall-nat-settings");
  });
});

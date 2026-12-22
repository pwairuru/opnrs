import { test, expect } from "@playwright/test";
import {
  WG_PRIVATE_KEY,
  csrfToken,
  ensureTestInterface,
  expectFlash,
  expectPageChrome,
  login,
  postAndFollow,
  postForm,
  shot,
} from "./helpers";

test.describe("Routing domains, routing tables and LDP full UI", () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
    await ensureTestInterface(page, "em0", "LAN", "static", "192.168.1.1");
    await ensureTestInterface(page, "em1", "WAN", "static", "203.0.113.2");
    await ensureTestInterface(page, "em2", "OPT", "none", "");
    await ensureTestInterface(page, "em3", "LDP", "none", "");
    await ensureTestInterface(page, "bridge0", "VPLS bridge", "none", "");

    // Daemons and pf rules may only reference routing domains defined and
    // enabled in network.rdomains. Tests in this file share one server, so
    // skip ids already created by an earlier test.
    const csrf = await csrfToken(page);
    const existingResp = await page.request.get("/api/v1/rdomains");
    expect(existingResp.status()).toBe(200);
    const existingIds = new Set<number>(
      ((await existingResp.json()).data as Array<{ id: number }>).map((r) => r.id),
    );
    for (const [id, name] of [
      [3, "wg"],
      [4, "eigrp"],
      [5, "rip"],
      [7, "ldp"],
      [9, "ospf"],
      [12, "bgp"],
    ] as Array<[number, string]>) {
      if (existingIds.has(id)) continue;
      const resp = await page.request.post("/api/v1/rdomains", {
        headers: { "X-CSRF-Token": csrf },
        data: { id, name, description: `${name} routing domain`, enabled: true },
      });
      expect(resp.status(), await resp.text()).toBe(201);
    }
  });

  test("BGP, OSPF, RIP and EIGRP rdomain/rtable settings via forms and API", async ({ page }) => {
    await page.goto("/routing/bgp");
    await expectPageChrome(page, { title: "BGP", activePath: "/routing/bgp" });
    await expect(page.locator('input[name="rtable"]')).toBeVisible();
    await expect(page.locator('input[name="fib_update"]')).toBeChecked();
    let resp = await postAndFollow(page, "/routing/bgp/settings", {
      enabled: "",
      asn: "65001",
      router_id: "192.0.2.1",
      networks: "203.0.113.0/24",
      rtable: "12",
      fib_update: "1",
      log_updates: "1",
    });
    expect(resp.status()).toBe(303);
    await expectFlash(page, "BGP settings saved.");
    const bgp = await (await page.request.get("/api/v1/bgp")).json();
    expect(bgp.data.rtable).toBe(12);
    expect(bgp.data.fib_update).toBe(true);
    await page.goto("/routing/bgp");
    await expect(page.locator('input[name="rtable"]')).toHaveValue("12");

    await page.goto("/routing/ospf");
    await expectPageChrome(page, { title: "OSPF", activePath: "/routing/ospf" });
    await expect(page.locator('input[name="rdomain"]')).toBeVisible();
    resp = await postAndFollow(page, "/routing/ospf/settings", {
      enabled: "",
      router_id: "192.0.2.3",
      fib_update: "1",
      rdomain: "9",
    });
    expect(resp.status()).toBe(303);
    await expectFlash(page, "OSPF settings saved.");
    const ospf = await (await page.request.get("/api/v1/ospf")).json();
    expect(ospf.data.rdomain).toBe(9);
    await page.goto("/routing/ospf");
    await expect(page.locator('input[name="rdomain"]')).toHaveValue("9");

    await page.goto("/routing/rip");
    await expectPageChrome(page, { title: "RIP", activePath: "/routing/rip" });
    await expect(page.locator('input[name="rdomain"]')).toBeVisible();
    await expect(page.locator("main")).toContainText("route6d has no native rdomain configuration keyword");
    resp = await postAndFollow(page, "/routing/rip/settings", {
      enabled: "",
      fib_update: "1",
      redistribute_connected: "",
      split_horizon: "",
      ipv6_advertise_statics: "",
      ipv6_log_updates: "",
      ipv6_ignore_interfaces: "",
      rdomain: "5",
    });
    expect(resp.status()).toBe(303);
    await expectFlash(page, "RIP settings saved.");
    const rip = await (await page.request.get("/api/v1/rip")).json();
    expect(rip.data.rdomain).toBe(5);
    await page.goto("/routing/rip");
    await expect(page.locator('input[name="rdomain"]')).toHaveValue("5");

    await page.goto("/routing/eigrp");
    await expectPageChrome(page, { title: "EIGRP", activePath: "/routing/eigrp" });
    await expect(page.locator('input[name="rdomain"]')).toBeVisible();
    resp = await postAndFollow(page, "/routing/eigrp/settings", {
      enabled: "",
      router_id: "",
      ipv4_asn: "",
      ipv4_interfaces: "",
      ipv4_redistribute_connected: "",
      ipv6_asn: "",
      ipv6_interfaces: "",
      ipv6_redistribute_connected: "",
      rdomain: "4",
    });
    expect(resp.status()).toBe(303);
    await expectFlash(page, "EIGRP settings saved.");
    const eigrp = await (await page.request.get("/api/v1/eigrp")).json();
    expect(eigrp.data.rdomain).toBe(4);
    await page.goto("/routing/eigrp");
    await expect(page.locator('input[name="rdomain"]')).toHaveValue("4");
  });

  test("LDP rich settings, MD5 signatures, neighbors, VPLS and redaction", async ({ page }) => {
    const globalSecret = "E2eLdpGlobalSecret1";
    const neighborSecret = "E2eLdpNeighborSecret2";
    const neighborKey = "aabbccdd";

    await page.goto("/routing/ldp");
    await expectPageChrome(page, { title: "LDP", activePath: "/routing/ldp" });
    for (const marker of [
      "LDP Global Settings",
      "Global TCP MD5 Signatures",
      "LDP Neighbors",
      "L2VPN / VPLS",
    ]) {
      await expect(page.locator("main")).toContainText(marker);
    }

    await page.locator('input[name="enabled"]').check();
    await page.locator("#router_id").fill("192.0.2.1");
    await page.locator("#transport_preference").selectOption("ipv6");
    await page.locator("#ldp-rdomain").fill("7");
    await page.locator("#ldp-fib-update").selectOption("no");
    await page.locator('input[name="ds_cisco_interop"]').check();
    await page.locator('input[name="ipv4_enabled"]').check();
    await page.locator("#ipv4_interfaces").fill("em0\nem1 holdtime=180 interval=5");
    await page.locator("#ipv4_targeted_neighbors").fill("192.0.2.10");
    await page.locator("#ipv4_explicit_null").selectOption("yes");
    await page.locator("#ipv4_gtsm_enable").selectOption("no");
    await page.locator("#ipv4_keepalive").fill("60");
    await page.locator("#ipv4_targeted_hello_accept").selectOption("yes");
    await page.locator("#ipv4_transport_address").fill("192.0.2.1");
    await page.locator('input[name="ipv6_enabled"]').check();
    await page.locator("#ipv6_transport_address").fill("2001:db8::1");
    await page.locator("#ipv6_interfaces").fill("em2 holdtime=120 interval=3");
    await page.locator("#ipv6_targeted_neighbors").fill("2001:db8::2 holdtime=80 interval=4");
    await page.locator("#ipv6_explicit_null").selectOption("no");
    await page.locator("#ipv6_gtsm_enable").selectOption("yes");
    await page.locator("#ipv6_keepalive").fill("45");
    await page.locator("#ipv6_targeted_hello_accept").selectOption("yes");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "LDP settings saved.");

    await expect(page.locator("#ipv4_interfaces")).toHaveValue("em0\nem1 holdtime=180 interval=5");
    await expect(page.locator("#ipv4_targeted_neighbors")).toHaveValue("192.0.2.10");
    await expect(page.locator("#ipv6_interfaces")).toHaveValue("em2 holdtime=120 interval=3");
    await expect(page.locator("#ldp-rdomain")).toHaveValue("7");

    // Global TCP MD5 signature: write-only secret, never rendered back.
    await page.locator("#ldp-md5-action").selectOption("password");
    await page.locator("#ldp-md5-secret").fill(globalSecret);
    await page.locator("#ldp-md5-prefix").fill("192.0.2.0/24");
    await page.getByRole("button", { name: "Add signature" }).click();
    await expectFlash(page, "LDP TCP MD5 signature added.");
    await expect(page.locator("main")).toContainText("192.0.2.0/24");
    await expect(page.locator("main")).toContainText("configured (hidden)");
    expect(await page.content()).not.toContain(globalSecret);

    await page.locator("#ldp-md5-action").selectOption("key");
    await page.locator("#ldp-md5-secret").fill("0011223344556677");
    await page.getByRole("button", { name: "Add signature" }).click();
    await expectFlash(page, "LDP TCP MD5 signature added.");
    expect(await page.content()).not.toContain("0011223344556677");

    // Neighbor parameter block with write-only MD5 entries.
    await page.locator("#ldp-neighbor-lsr-id").fill("192.0.2.50");
    await page.locator("#ldp-neighbor-keepalive").fill("120");
    await page.locator("#ldp-neighbor-gtsm-enable").selectOption("yes");
    await page.locator("#ldp-neighbor-gtsm-hops").fill("5");
    await page.locator("#ldp-neighbor-md5sig").fill(`password ${neighborSecret}\nkey ${neighborKey}\nno`);
    await page.getByRole("button", { name: "Add neighbor" }).click();
    await expectFlash(page, "LDP neighbor added.");
    await expect(page.locator("main")).toContainText("192.0.2.50");
    let html = await page.content();
    expect(html).not.toContain(neighborSecret);
    expect(html).not.toContain(neighborKey);

    // VPLS block with two pseudowires.
    await page.locator("#ldp-vpls-name").fill("vpls1");
    await page.locator("#ldp-vpls-bridge").selectOption("bridge0");
    await page.locator("#ldp-vpls-mtu").fill("1500");
    await page.locator("#ldp-vpls-pw-type").selectOption("ethernet");
    await page.locator("#ldp-vpls-interfaces").selectOption(["em3"]);
    await page.locator("#ldp-vpls-pseudowires").fill(
      "mpw1 100 192.0.2.20 neighbor-addr=192.0.2.20 control-word=yes status-tlv=no\n" +
      "mpw2 200 192.0.2.21 neighbor-addr=2001:db8::9 control-word=no status-tlv=yes",
    );
    await page.getByRole("button", { name: "Add L2VPN" }).click();
    await expectFlash(page, "LDP L2VPN added.");
    await expect(page.locator("main")).toContainText("vpls1");
    await expect(page.locator("main")).toContainText("mpw1");
    await expect(page.locator("main")).toContainText("192.0.2.20");

    html = await page.content();
    expect(html).not.toContain(globalSecret);
    expect(html).not.toContain(neighborSecret);
    expect(html).not.toContain("0011223344556677");
    expect(html).not.toContain(neighborKey);

    const apiText = await (await page.request.get("/api/v1/ldp")).text();
    expect(apiText).not.toContain(globalSecret);
    expect(apiText).not.toContain(neighborSecret);
    expect(apiText).not.toContain("0011223344556677");
    expect(apiText).not.toContain(neighborKey);
    expect(apiText).toContain("[redacted]");
    const ldp = JSON.parse(apiText).data;
    expect(ldp.enabled).toBe(true);
    expect(ldp.rdomain).toBe(7);
    expect(ldp.ds_cisco_interop).toBe(true);
    expect(ldp.fib_update).toBe(false);
    expect(ldp.ipv4_interfaces[1].name).toBe("em1");
    expect(ldp.ipv4_interfaces[1].link_hello_holdtime).toBe(180);
    expect(ldp.tcp_md5sig[0].action).toBe("password");
    expect(ldp.tcp_md5sig[0].prefix).toBe("192.0.2.0/24");
    expect(ldp.tcp_md5sig[1].action).toBe("key");
    expect(ldp.neighbors[0].lsr_id).toBe("192.0.2.50");
    expect(ldp.neighbors[0].md5sig[0].secret).toBe("[redacted]");
    expect(ldp.l2vpns[0].name).toBe("vpls1");
    expect(ldp.l2vpns[0].mtu).toBe(1500);
    expect(ldp.l2vpns[0].pw_type).toBe("ethernet");
    expect(ldp.l2vpns[0].pseudowires).toHaveLength(2);
    expect(ldp.l2vpns[0].pseudowires[0].pw_id).toBe(100);

    // Global config endpoint is redacted too.
    const configText = await (await page.request.get("/api/v1/config")).text();
    expect(configText).not.toContain(globalSecret);
    expect(configText).not.toContain(neighborSecret);
    expect(configText).not.toContain("0011223344556677");

    // Entering the redaction placeholder for a new signature is rejected.
    await page.locator("#ldp-md5-action").selectOption("password");
    await page.locator("#ldp-md5-secret").fill("[redacted]");
    const rejected = await postForm(page, "/routing/ldp/md5sig", {
      action: "password",
      secret: "[redacted]",
      prefix: "",
    });
    expect(rejected.status()).toBe(400);
    await shot(page, "routing-ldp");
  });

  test("WireGuard rtable and firewall rule rdomain/rtable via UI and API", async ({ page }) => {
    await page.goto("/vpn/wireguard");
    await expectPageChrome(page, { title: "WireGuard", activePath: "/vpn/wireguard" });
    await expect(page.locator('input[name="rtable"]')).toBeVisible();
    const wgResp = await postForm(page, "/vpn/wireguard/interfaces", {
      name: "wg0",
      description: "road warrior",
      private_key: WG_PRIVATE_KEY,
      listen_port: "51820",
      rtable: "3",
      addresses: "10.200.0.1/24",
      enabled: "1",
    });
    expect(wgResp.status()).toBe(303);
    await page.goto("/vpn/wireguard");
    await expect(page.locator("main")).toContainText("Routing table");
    await expect(page.locator("main")).toContainText("wg0");
    const wg = await (await page.request.get("/api/v1/wireguard")).json();
    expect(wg.data.interfaces[0].rtable).toBe(3);
    expect(wg.data.interfaces[0].private_key).toBe("[redacted]");
    expect(await page.content()).not.toContain(WG_PRIVATE_KEY);
    await shot(page, "vpn-wireguard");

    // Firewall rule with rdomain and rtable instead of interface.
    await page.goto("/firewall/rules/new");
    await expect(page.locator('input[name="rdomain"]')).toBeVisible();
    await expect(page.locator('input[name="rtable"]')).toBeVisible();
    const rule = {
      action: "pass",
      direction: "in",
      interface: "",
      rdomain: "9",
      rtable: "7",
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
      dst_port_type: "any",
      dst_port_value: "",
      icmp_type: "",
      schedule: "",
      label: "rd-rule",
      description: "rdomain rule",
      use_flags: "",
      flags_set: "",
      flags_keep: "",
      state: "keep",
      enabled: "1",
      log: "",
      quick: "1",
    };
    const created = await postForm(page, "/firewall/rules/new", rule);
    expect(created.status()).toBe(303);

    // Interface and rdomain together is rejected clearly.
    const both = await postForm(page, "/firewall/rules/new", { ...rule, interface: "em0" });
    expect(both.status()).toBe(400);
    expect(await both.text()).toContain("specify either interface or rdomain, not both");

    await page.goto("/firewall/rules");
    const row = page.locator("table.table tbody tr", { hasText: "rd-rule" }).first();
    await expect(row).toContainText("rdomain 9");
    const rules = await (await page.request.get("/api/v1/firewall/rules")).json();
    const stored = rules.data.find((r: any) => r.label === "rd-rule");
    expect(stored.interface).toBe("");
    expect(stored.rdomain).toBe(9);
    expect(stored.rtable).toBe(7);

    await page.goto(`/firewall/rules/${stored.id}/edit`);
    await expect(page.locator('input[name="rdomain"]')).toHaveValue("9");
    await expect(page.locator('input[name="rtable"]')).toHaveValue("7");
    await expect(page.locator('select[name="interface"]')).toHaveValue("");

    // The config plan includes the rendered pf filter anchor.
    const planResp = await page.request.get("/api/v1/config/plan");
    expect(planResp.status()).toBe(200);
    const planText = await planResp.text();
    expect(planText).toContain("opnrs-filter.anchor");
  });
});

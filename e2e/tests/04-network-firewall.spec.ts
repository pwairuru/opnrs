import { test, expect } from "@playwright/test";
import { acceptDialogs, expectErrorPage, expectFlash, login, postForm, shot } from "./helpers";

function ifaceForm(name: string, description: string, mode: string, address: string, bits: string, mtu = "") {
  return {
    name, description, enabled: "1", ipv4_mode: mode, ipv4_address: address, ipv4_subnet_bits: bits,
    ipv6_mode: "none", ipv6_address: "", ipv6_prefix_len: "64", mtu,
  };
}


async function ensureIface(page: any, form: Record<string, string>): Promise<void> {
  const r = await postForm(page, "/interfaces/assignments", form);
  if (r.status() !== 303 && r.status() !== 409) {
    throw new Error(`ensureIface(${form.name}) unexpected HTTP ${r.status()}: ${(await r.text()).slice(0, 300)}`);
  }
}

function ruleForm(overrides: Record<string, string> = {}) {
  return {
    action: "pass", direction: "in", interface: "em0", family: "inet", protocol: "tcp",
    src_negate: "", src_addr_type: "alias", src_addr_value: "LAN_NET", src_port_type: "any", src_port_value: "",
    dst_negate: "", dst_addr_type: "any", dst_addr_value: "", dst_port_type: "port", dst_port_value: "443",
    icmp_type: "", schedule: "", label: "web", description: "allow web",
    use_flags: "", flags_set: "", flags_keep: "", state: "keep", enabled: "1", log: "1", quick: "1",
    ...overrides,
  };
}

test.describe("Interfaces, routing and firewall configuration", () => {
  test("interfaces: add, edit, validation error and delete", async ({ page }) => {
    await login(page);
    await page.goto("/interfaces/assignments");
    const add = async (form: Record<string, string>) => {
      await page.goto("/interfaces/assignments");
      for (const [k, v] of Object.entries(form)) {
        const el = page.locator(`[name="${k}"]`).last();
        if (!(await el.isVisible())) continue;
        const tag = await el.evaluate((e) => e.tagName);
        if (tag === "SELECT") await el.selectOption(v);
        else if ((await el.getAttribute("type")) === "checkbox") { if (v) await el.check(); else await el.uncheck(); }
        else await el.fill(v);
      }
      await page.getByRole("button", { name: "Add interface" }).click();
    };
    await add(ifaceForm("em0", "LAN", "static", "192.168.1.1", "24"));
    await expectFlash(page, "Interface `em0` added.");
    await add(ifaceForm("em1", "WAN", "static", "203.0.113.2", "24"));
    await expectFlash(page, "Interface `em1` added.");
    await add(ifaceForm("em2", "t1", "none", "", "24"));
    await add(ifaceForm("em3", "t2", "none", "", "24"));
    await page.goto("/interfaces/assignments");
    await expect(page.locator("table.table tbody tr", { hasText: "em0" })).toContainText("192.168.1.1/24");
    await shot(page, "interfaces");

    // Edit em0 with MTU.
    await page.goto("/interfaces/assignments/edit/em0");
    await expect(page.locator("input#name")).toHaveValue("em0");
    await page.locator('input[name="description"]').fill("LAN edited");
    await page.locator('input[name="mtu"]').fill("1400");
    await page.getByRole("button", { name: "Save changes" }).click();
    await expectFlash(page, "Interface `em0` updated.");
    const iface = await (await page.request.get("/api/v1/interfaces/em0")).json();
    expect(iface.data.description).toBe("LAN edited");
    expect(iface.data.mtu).toBe(1400);

    // Invalid name → 422 error page.
    const bad = await postForm(page, "/interfaces/assignments", ifaceForm("BAD NAME", "x", "none", "", "24"));
    expect(bad.status()).toBe(422);
    expect(await bad.text()).toContain("network.interfaces[4]");
  });

  test("VLANs, trunks, gateways and static routes forms", async ({ page }) => {
    await login(page);
    for (const [name, desc, mode, addr] of [
      ["em0", "LAN", "static", "192.168.1.1"],
      ["em1", "WAN", "static", "203.0.113.2"],
      ["em2", "t1", "none", ""],
      ["em3", "t2", "none", ""],
    ]) {
      await ensureIface(page, ifaceForm(name, desc, mode, addr, "24"));
    }
    // VLAN
    const vlan = await postForm(page, "/interfaces/vlans", {
      device: "vlan10", parent: "em0", tag: "10", description: "Guest",
      ipv4_mode: "static", ipv4_address: "10.10.0.1", ipv4_subnet_bits: "24",
      ipv6_mode: "none", ipv6_address: "", ipv6_prefix_len: "64", mtu: "", enabled: "1",
    });
    expect(vlan.status()).toBe(303);
    await page.goto("/interfaces/vlans");
    await expect(page.locator("table.table tbody tr", { hasText: "vlan10" })).toContainText("vlan 10 on em0");
    await expect(page.locator("table.table tbody tr", { hasText: "vlan10" })).toContainText("10.10.0.1/24");
    // Edit page loads current values.
    await page.locator("table.table tbody tr", { hasText: "vlan10" }).locator('a[href*="/edit/"]').click();
    await expect(page.locator('input[name="device"]')).toHaveValue("vlan10");
    await expect(page.locator('input[name="tag"]')).toHaveValue("10");
    await expect(page.locator('select[name="parent"]')).toHaveValue("em0");

    // Invalid VLAN tag rejected.
    const badTag = await postForm(page, "/interfaces/vlans", {
      device: "vlan5000", parent: "em0", tag: "5000", description: "",
      ipv4_mode: "none", ipv4_address: "", ipv4_subnet_bits: "24",
      ipv6_mode: "none", ipv6_address: "", ipv6_prefix_len: "64", mtu: "", enabled: "1",
    });
    expect(badTag.status()).toBe(422);

    // Trunk
    const trunk = await postForm(page, "/interfaces/trunks", {
      device: "trunk0", members: "em2\nem3", protocol: "broadcast", description: "uplink",
      ipv4_mode: "none", ipv4_address: "", ipv4_subnet_bits: "24",
      ipv6_mode: "none", ipv6_address: "", ipv6_prefix_len: "64", mtu: "", enabled: "1",
    });
    expect(trunk.status()).toBe(303);
    await page.goto("/interfaces/trunks");
    await expect(page.locator("table.table tbody tr", { hasText: "trunk0" })).toContainText("broadcast");
    await expect(page.locator("table.table tbody tr", { hasText: "trunk0" })).toContainText("em2, em3");

    // Gateway
    const gw = await postForm(page, "/interfaces/gateways", {
      name: "WAN_GW", interface: "em1", family: "inet", address: "203.0.113.1",
      description: "upstream", default_gateway: "1", enabled: "1",
    });
    expect(gw.status()).toBe(303);
    await page.goto("/interfaces/gateways");
    const gwRow = page.locator("table.table tbody tr", { hasText: "WAN_GW" });
    await expect(gwRow).toContainText("203.0.113.1");
    await expect(gwRow).toContainText("default");
    await shot(page, "gateways");
    await gwRow.locator('a[href*="/edit/"]').click();
    await expect(page.locator('input[name="name"]')).toHaveValue("WAN_GW");

    // Static route
    const route = await postForm(page, "/interfaces/routes", {
      network: "10.99.0.0/24", gateway: "WAN_GW", description: "lab", enabled: "1",
    });
    expect(route.status()).toBe(303);
    await page.goto("/interfaces/routes");
    const routeRow = page.locator("table.table tbody tr", { hasText: "10.99.0.0/24" });
    await expect(routeRow).toContainText("WAN_GW");
    await routeRow.locator('a[href*="/edit/"]').click();
    await page.locator('input[name="description"]').fill("lab2");
    await page.getByRole("button", { name: "Save changes" }).click();
    await expectFlash(page, "Static route updated.");
    await expect(page.locator("table.table tbody tr", { hasText: "10.99.0.0/24" })).toContainText("lab2");

    // Route referencing unknown gateway rejected.
    const badRoute = await postForm(page, "/interfaces/routes", { network: "10.98.0.0/24", gateway: "NOPE", description: "", enabled: "1" });
    expect(badRoute.status()).toBe(422);

    await page.goto("/interfaces/settings");
    await expect(page.locator("table.table")).toContainText("net.inet.ip.forwarding");
    await expect(page.locator("table.table")).toContainText("net.inet6.ip6.forwarding");
  });

  test("aliases, schedules and firewall rules CRUD with toggle and reorder", async ({ page }) => {
    test.setTimeout(120_000);
    await login(page);
    await ensureIface(page, ifaceForm("em0", "LAN", "static", "192.168.1.1", "24"));
    expect((await postForm(page, "/firewall/aliases", {
      name: "LAN_NET", kind: "network", content: "192.168.1.0/24", description: "LAN network", enabled: "1",
    })).status()).toBe(303);
    expect((await postForm(page, "/firewall/schedules", {
      name: "WORK", description: "office", start_time: "08:00", end_time: "18:00",
      mon: "1", tue: "1", wed: "1", thu: "1", fri: "1",
    })).status()).toBe(303);
    await page.goto("/firewall/aliases");
    await expect(page.locator("table.table tbody tr", { hasText: "LAN_NET" })).toContainText("192.168.1.0/24");
    await shot(page, "firewall-aliases");

    // Rule referencing missing alias is rejected with validation issue.
    const bad = await postForm(page, "/firewall/rules/new", ruleForm({ src_addr_value: "NO_SUCH_ALIAS" }));
    expect(bad.status()).toBe(422);
    expect(await bad.text()).toContain("NO_SUCH_ALIAS");

    // Valid rule.
    expect((await postForm(page, "/firewall/rules/new", ruleForm())).status()).toBe(303);
    await page.goto("/firewall/rules");
    const firstRow = page.locator("table.table tbody tr").first();
    await expect(firstRow).toContainText("pass");
    await expect(firstRow).toContainText("LAN_NET");
    await expect(firstRow).toContainText("port 443");
    await expect(firstRow).toContainText("web");
    await shot(page, "firewall-rules");

    // Edit page renders current values.
    await firstRow.locator('a[href$="/edit"]').click();
    await expect(page.locator('input[name="src_addr_value"]')).toHaveValue("LAN_NET");
    await expect(page.locator('input[name="dst_port_value"]')).toHaveValue("443");
    await expect(page.locator('select[name="action"]')).toHaveValue("pass");
    await shot(page, "firewall-rule-edit");

    // Toggle rule off.
    await page.goto("/firewall/rules");
    await page.locator("table.table tbody tr").first().getByRole("button", { name: "Disable" }).click();
    await expectFlash(page, "Rule state changed.");
    await expect(page.locator("table.table tbody tr").first()).toContainText("off");

    // Second rule (port 80) and move it up.
    expect((await postForm(page, "/firewall/rules/new", ruleForm({ dst_port_value: "80", label: "web80", description: "http" }))).status()).toBe(303);
    await page.goto("/firewall/rules");
    await expect(page.locator("table.table tbody tr")).toHaveCount(2);
    const secondRow = page.locator("table.table tbody tr").nth(1);
    await expect(secondRow).toContainText("port 80");
    await secondRow.locator(`form[action$="/move/up"] button`).click();
    await expectFlash(page, "Rule order updated.");
    await expect(page.locator("table.table tbody tr").first()).toContainText("port 80");
    await expect(page.locator("table.table tbody tr").first()).toContainText("web80");

    // Edit second rule via form: change port to 8080 and label.
    await page.locator("table.table tbody tr").first().locator('a[href$="/edit"]').click();
    await page.locator('input[name="dst_port_value"]').fill("8080");
    await page.locator('input[name="label"]').fill("web-alt");
    await page.getByRole("button", { name: "Save changes" }).click();
    await expectFlash(page, "Firewall rule updated.");
    await expect(page.locator("table.table tbody tr").first()).toContainText("port 8080");
    await expect(page.locator("table.table tbody tr").first()).toContainText("web-alt");

    // Deleting a referenced alias is rejected.
    const aliasResp = await postForm(page, "/firewall/aliases/lan-id-missing/delete", {});
    expect(aliasResp.status()).toBe(404);
    await page.goto("/firewall/aliases");
    acceptDialogs(page);
    await page.locator("table.table tbody tr", { hasText: "LAN_NET" }).locator('form[action$="/delete"] button').click();
    await expectErrorPage(page, 422);
  });

  test("firewall settings persist and render back", async ({ page }) => {
    await login(page);
    await ensureIface(page, ifaceForm("em1", "WAN", "static", "203.0.113.2", "24"));
    await page.goto("/firewall/settings");
    await page.locator('select[name="skip_interfaces"]').selectOption(["lo0"]);
    await page.locator('select[name="log_interface"]').selectOption("em1");
    await page.selectOption('select[name="block_policy"]', "return");
    await page.selectOption('select[name="state_policy"]', "if-bound");
    await page.selectOption('select[name="optimization"]', "conservative");
    await page.locator('input[name="limit_states"]').fill("5000");
    await page.locator('textarea[name="timeouts"]').fill("tcp.established 3600\nudp.first 20");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Firewall settings saved.");
    await expect(page.locator('select[name="block_policy"]')).toHaveValue("return");
    await expect(page.locator('select[name="state_policy"]')).toHaveValue("if-bound");
    await expect(page.locator('select[name="optimization"]')).toHaveValue("conservative");
    await expect(page.locator('input[name="limit_states"]')).toHaveValue("5000");
    await expect(page.locator('textarea[name="timeouts"]')).toHaveValue(/tcp\.established 3600/);
    const settings = await (await page.request.get("/api/v1/firewall/settings")).json();
    expect(settings.data.block_policy).toBe("return");
    expect(settings.data.limit_states).toBe(5000);

    // Invalid timeout key rejected.
    const bad = await postForm(page, "/firewall/settings", {
      enabled: "1", skip_interfaces: "lo0", block_policy: "drop", state_policy: "floating", optimization: "normal", timeouts: "bogus.key 10",
    });
    expect(bad.status()).toBe(422);
  });

  test("NAT port forward and outbound NAT forms", async ({ page }) => {
    await login(page);
    await ensureIface(page, ifaceForm("em0", "LAN", "static", "192.168.1.1", "24"));
    await ensureIface(page, ifaceForm("em1", "WAN", "static", "203.0.113.2", "24"));

    const pf = await postForm(page, "/firewall/nat/port_forward", {
      interface: "em1", family: "inet", protocol: "tcp", description: "web server",
      source_type: "any", source_value: "", destination_type: "interface", destination_value: "em1",
      destination_port: "443", redirect_target: "192.168.1.10", redirect_port: "8443", enabled: "1",
    });
    expect(pf.status()).toBe(303);
    await page.goto("/firewall/nat/port_forward");
    const row = page.locator("table.table tbody tr", { hasText: "192.168.1.10:8443" });
    await expect(row).toBeVisible();
    await shot(page, "nat-port-forward");
    await row.locator('a[href$="/edit"]').click();
    await expect(page.locator('input[name="redirect_target"]')).toHaveValue("192.168.1.10");
    await page.locator('input[name="redirect_port"]').fill("9443");
    await page.getByRole("button", { name: "Save changes" }).click();
    await expectFlash(page, "Port forward updated.");
    await expect(page.locator("table.table tbody tr", { hasText: "192.168.1.10:9443" })).toBeVisible();

    const bad = await postForm(page, "/firewall/nat/port_forward", {
      interface: "em1", family: "inet", protocol: "tcp", source_type: "any", destination_type: "any",
      destination_port: "0", redirect_target: "192.168.1.10", redirect_port: "80",
    });
    expect(bad.status()).toBe(422);

    const out = await postForm(page, "/firewall/nat/outbound", {
      interface: "em1", family: "inet", protocol: "any", description: "LAN out",
      src_addr_type: "network", src_addr_value: "192.168.1.0/24", src_port_type: "any", src_port_value: "",
      dst_addr_type: "any", dst_addr_value: "", dst_port_type: "any", dst_port_value: "",
      target_type: "interface_address", target_value: "em1", enabled: "1",
    });
    expect(out.status()).toBe(303);
    await page.goto("/firewall/nat/outbound");
    const orow = page.locator("table.table tbody tr", { hasText: "(em1)" });
    await expect(orow).toBeVisible();
    await expect(orow).toContainText("192.168.1.0/24");
    await shot(page, "nat-outbound");
    acceptDialogs(page);
    await orow.locator('form[action$="/delete"] button').click();
    await expectFlash(page, "Outbound NAT rule deleted.");
  });
});

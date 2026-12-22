import { test, expect } from "@playwright/test";
import {
  BGP_MD5_PASSWORD, WG_PEER_PSK, WG_PEER_PUBLIC_KEY, WG_PRIVATE_KEY,
  acceptDialogs, ensureTestInterface, expectErrorPage, expectFlash, login, postAndFollow, postForm, shot,
} from "./helpers";

function ifaceForm(name: string, description: string, mode: string, address: string) {
  return {
    name, description, enabled: "1", ipv4_mode: mode, ipv4_address: address, ipv4_subnet_bits: "24",
    ipv6_mode: "none", ipv6_address: "", ipv6_prefix_len: "64", mtu: "",
  };
}

test.describe("Services: DHCP, DNS, RAD, NTP, WireGuard, BGP, OSPF", () => {
  test("DHCP settings, pool, reservations and validation", async ({ page }) => {
    await login(page);
    await ensureTestInterface(page, "em0", "LAN", "static", "192.168.1.1");
    // Enabling without a pool is rejected.
    const emptyEnable = await postForm(page, "/services/dhcp/settings", {
      enabled: "1", authoritative: "1", default_lease_time: "3600", max_lease_time: "7200",
    });
    expect(emptyEnable.status()).toBe(422);
    expect((await postForm(page, "/services/dhcp/settings", {
      enabled: "", authoritative: "1", default_lease_time: "3600", max_lease_time: "7200",
    })).status()).toBe(303);
    const pool = await postAndFollow(page, "/services/dhcp/pools", {
      interface: "em0", subnet: "192.168.1.0", subnet_bits: "24", range_start: "192.168.1.100", range_end: "192.168.1.200",
      routers: "192.168.1.1", dns_servers: "192.168.1.1\n9.9.9.9", domain: "home.arpa", ntp_servers: "192.168.1.1",
      description: "LAN pool",
    });
    expect(pool.status()).toBe(303);
    await expectFlash(page, "DHCP pool added.");
    await expect(page.locator(".panel", { hasText: "Pool:" })).toContainText("192.168.1.100");
    await expect(page.locator(".panel", { hasText: "Pool:" })).toContainText("192.168.1.200");
    expect((await postForm(page, "/services/dhcp/settings", {
      enabled: "1", authoritative: "1", default_lease_time: "3600", max_lease_time: "7200",
    })).status()).toBe(303);
    const res = await postForm(page, "/services/dhcp/pools/0/reservations", {
      mac: "AA:BB:CC:DD:EE:FF", ip: "192.168.1.10", hostname: "printer", description: "HP",
    });
    expect(res.status()).toBe(303);
    await page.goto("/services/dhcp");
    await expect(page.locator("table.table tbody tr", { hasText: "aa:bb:cc:dd:ee:ff" })).toContainText("192.168.1.10");
    await shot(page, "services-dhcp");
    // Reservation inside dynamic range rejected.
    const badRes = await postForm(page, "/services/dhcp/pools/0/reservations", {
      mac: "AA:BB:CC:DD:EE:00", ip: "192.168.1.150", hostname: "",
    });
    expect(badRes.status()).toBe(422);
    // Bad MAC rejected.
    const badMac = await postForm(page, "/services/dhcp/pools/0/reservations", {
      mac: "zz:zz:zz:zz:zz:zz", ip: "192.168.1.11", hostname: "",
    });
    expect(badMac.status()).toBe(400);
    const cfg = await (await page.request.get("/api/v1/dhcp")).json();
    expect(cfg.data.enabled).toBe(true);
    expect(cfg.data.interfaces[0].reservations[0].mac).toBe("aa:bb:cc:dd:ee:ff");
  });

  test("Unbound DNS settings and overrides", async ({ page }) => {
    await login(page);
    await page.goto("/services/dns");
    await page.locator('form[action="/services/dns/settings"] input[name="enabled"]').check();
    await page.locator('input[name="port"]').fill("53");
    await page.locator('textarea[name="interfaces"]').fill("127.0.0.1\n192.168.1.1");
    await page.locator('textarea[name="access_control"]').fill("192.168.1.0/24\n10.0.0.0/8");
    await page.locator('textarea[name="forwarders"]').fill("9.9.9.9@853\n1.1.1.1");
    await page.locator('input[name="num_threads"]').fill("2");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Unbound DNS settings saved.");
    const dns = await (await page.request.get("/api/v1/dns")).json();
    expect(dns.data.enabled).toBe(true);
    expect(dns.data.num_threads).toBe(2);
    expect(dns.data.forwarders).toEqual([{ address: "9.9.9.9", port: 853 }, { address: "1.1.1.1", port: null }]);

    await page.goto("/services/dns");
    const hostForm = page.locator('form[action="/services/dns/overrides/host"]');
    await hostForm.locator('input[name="hostname"]').fill("nas");
    await hostForm.locator('input[name="domain"]').fill("home.arpa");
    await hostForm.locator('select[name="record_type"]').selectOption("a");
    await hostForm.locator('input[name="value"]').fill("192.168.1.20");
    await hostForm.locator('input[name="description"]').fill("NAS");
    await hostForm.getByRole("button", { name: "Add host override" }).click();
    await expectFlash(page, "Host override added.");

    const domForm = page.locator('form[action="/services/dns/overrides/domain"]');
    await domForm.locator('input[name="domain"]').fill("corp.example");
    await domForm.locator('textarea[name="servers"]').fill("10.99.0.53\n10.99.0.54");
    await domForm.locator('input[name="description"]').fill("corp");
    await domForm.getByRole("button", { name: "Add domain override" }).click();
    await expectFlash(page, "Domain override added.");
    await page.goto("/services/dns");
    const pageText = await page.locator("main").innerText();
    expect(pageText).toContain("nas");
    expect(pageText).toContain("corp.example");
    await shot(page, "services-dns");
    const bad = await postForm(page, "/services/dns/overrides/host", {
      hostname: "bad", domain: "home.arpa", record_type: "a", value: "not-an-ip", description: "",
    });
    expect(bad.status()).toBe(422);
  });

  test("Router advertisements and NTP settings", async ({ page }) => {
    await login(page);
    await ensureTestInterface(page, "em0", "LAN", "static", "192.168.1.1");
    expect((await postForm(page, "/services/rad/settings", { enabled: "1" })).status()).toBe(422);
    const rad = await postForm(page, "/services/rad/interfaces", {
      interface: "em0", prefixes: "2001:db8:1::/64", rdnss: "2001:db8:1::1", dnssl: "home.arpa",
      router_lifetime: "1800", managed: "", other: "", auto_prefix: "",
    });
    expect(rad.status()).toBe(303);
    expect((await postForm(page, "/services/rad/settings", { enabled: "1" })).status()).toBe(303);
    await page.goto("/services/rad");
    await expect(page.locator("main")).toContainText("2001:db8:1::/64");
    await expect(page.locator("main")).toContainText("2001:db8:1::1");
    await expect(page.locator("main")).toContainText("home.arpa");
    await shot(page, "services-rad");
    const radCfg = await (await page.request.get("/api/v1/rad")).json();
    expect(radCfg.data.enabled).toBe(true);
    expect(radCfg.data.interfaces[0].prefixes[0].prefix).toBe("2001:db8:1::/64");

    await page.goto("/services/ntp");
    await page.locator('input[name="enabled"]').check();
    await page.locator('textarea[name="servers"]').fill("0.pool.ntp.org\n1.pool.ntp.org");
    await page.locator('textarea[name="listen"]').fill("*");
    await page.locator('textarea[name="constraints"]').fill("https://www.google.com/");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "NTP settings saved.");
    const ntp = await (await page.request.get("/api/v1/ntp")).json();
    expect(ntp.data.servers).toHaveLength(2);
    expect(ntp.data.constraints).toEqual(["https://www.google.com/"]);
    const badNtp = await postForm(page, "/services/ntp", { enabled: "1", servers: "", listen: "", constraints: "" });
    expect(badNtp.status()).toBe(422);
    await shot(page, "services-ntp");
  });

  test("WireGuard secrets never reach the DOM", async ({ page }) => {
    await login(page);
    expect((await postForm(page, "/vpn/wireguard/settings", { enabled: "1" })).status()).toBe(422);
    const iface = await postForm(page, "/vpn/wireguard/interfaces", {
      name: "wg0", description: "road warrior", private_key: WG_PRIVATE_KEY, listen_port: "51820",
      addresses: "10.200.0.1/24", enabled: "1",
    });
    expect(iface.status()).toBe(303);
    expect((await postForm(page, "/vpn/wireguard/settings", { enabled: "1" })).status()).toBe(303);
    await page.goto("/vpn/wireguard");
    await expect(page.locator("main")).toContainText("wg0");
    await expect(page.locator("main")).toContainText("road warrior");
    await expect(page.locator("main")).toContainText("configured, hidden");
    expect(await page.content()).not.toContain(WG_PRIVATE_KEY);

    const wgId = (await (await page.request.get("/api/v1/wireguard")).json()).data.interfaces[0].id;
    const peer = await postForm(page, "/vpn/wireguard/peers", {
      interface_id: wgId, description: "laptop", public_key: WG_PEER_PUBLIC_KEY, preshared_key: WG_PEER_PSK,
      endpoint: "vpn.example.com:51820", allowed_ips: "10.200.0.2/32", persistent_keepalive: "25", enabled: "1",
    });
    expect(peer.status()).toBe(303);
    await page.goto("/vpn/wireguard");
    const html = await page.content();
    expect(html).toContain(WG_PEER_PUBLIC_KEY);
    expect(html).toContain("laptop");
    expect(html).not.toContain(WG_PRIVATE_KEY);
    expect(html).not.toContain(WG_PEER_PSK);
    // API redaction as well.
    const apiText = await (await page.request.get("/api/v1/wireguard")).text();
    expect(apiText).not.toContain(WG_PRIVATE_KEY);
    expect(apiText).not.toContain(WG_PEER_PSK);
    expect(apiText).toContain("[redacted]");
    await shot(page, "vpn-wireguard");
    // Invalid key rejected.
    const badKey = await postForm(page, "/vpn/wireguard/interfaces", {
      name: "wg1", description: "", private_key: "not-a-key", listen_port: "", addresses: "10.201.0.1/24", enabled: "1",
    });
    expect(badKey.status()).toBe(422);
  });

  test("BGP neighbors hide MD5 passwords and OSPF area/interface flow", async ({ page }) => {
    await login(page);
    expect((await postForm(page, "/routing/bgp/settings", {
      enabled: "1", asn: "65001", router_id: "192.0.2.1", networks: "203.0.113.0/24", log_updates: "1",
    })).status()).toBe(303);
    const neighbor = await postForm(page, "/routing/bgp/neighbors", {
      address: "192.0.2.2", remote_as: "65002", description: "upstream", multihop: "2",
      password: BGP_MD5_PASSWORD, enabled: "1",
    });
    expect(neighbor.status()).toBe(303);
    await page.goto("/routing/bgp");
    await expect(page.locator("main")).toContainText("192.0.2.2");
    await expect(page.locator("main")).toContainText("upstream");
    expect(await page.content()).not.toContain(BGP_MD5_PASSWORD);
    const bgp = await (await page.request.get("/api/v1/bgp")).json();
    expect(bgp.data.asn).toBe(65001);
    expect(bgp.data.neighbors[0].password).toBe("[redacted]");
    await shot(page, "routing-bgp");

    await ensureTestInterface(page, "em0", "LAN", "static", "192.168.1.1");
    const ospf = { enabled: "1", router_id: "192.0.2.3", fib_update: "1" };
    expect((await postForm(page, "/routing/ospf/settings", ospf)).status()).toBe(422);
    expect((await postForm(page, "/routing/ospf/areas", { area_id: "0.0.0.0" })).status()).toBe(303);
    expect((await postForm(page, "/routing/ospf/areas/0/interfaces", { name: "em0", metric: "10", passive: "" })).status()).toBe(303);
    expect((await postForm(page, "/routing/ospf/settings", ospf)).status()).toBe(303);
    await page.goto("/routing/ospf");
    await expect(page.locator("main")).toContainText("0.0.0.0");
    await expect(page.locator("main")).toContainText("em0");
    await expect(page.locator('input[name="router_id"]')).toHaveValue("192.0.2.3");
    // Empty area while enabled is rejected.
    const emptyArea = await postForm(page, "/routing/ospf/areas", { area_id: "0.0.0.1" });
    expect(emptyArea.status()).toBe(422);
    await shot(page, "routing-ospf");
  });
});

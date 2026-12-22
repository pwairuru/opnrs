import { test, expect } from "@playwright/test";
import {
  acceptDialogs,
  csrfToken,
  ensureInterface,
  expectFlash,
  expectPageChrome,
  login,
  shot,
} from "./helpers";

test.describe("Parity expansion UI", () => {
  test("package-backed services, DNS security, wireless AP, GeoIP, shaper classes, packages and firmware", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");
    const csrf = await csrfToken(page);
    for (const id of ["squid", "suricata", "openvpn"]) {
      const enabled = await page.request.post(`/api/v1/plugins/${id}/enable`, {
        headers: { "X-CSRF-Token": csrf },
      });
      expect(enabled.status()).toBe(200);
    }

    // Squid
    await page.goto("/services/squid");
    await expectPageChrome(page, { title: "Squid Proxy", activePath: "/services/squid" });
    await page.locator('form[action="/services/squid/settings"] input[name="enabled"]').check();
    await page.locator("#squid_blocked_domains").fill("ads.example.test");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Squid settings saved.");
    const squid = await (await page.request.get("/api/v1/squid")).json();
    expect(squid.data.enabled).toBe(true);
    expect(squid.data.blocked_domains).toContain("ads.example.test");
    await shot(page, "parity-squid");

    // Suricata
    await page.goto("/services/suricata");
    await expectPageChrome(page, { title: "Suricata IDS", activePath: "/services/suricata" });
    await page.locator('form[action="/services/suricata/settings"] input[name="enabled"]').check();
    await page.locator("#suricata_interfaces").selectOption(["em0"]);
    await page.locator("#suricata_mode").selectOption("ids");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Suricata settings saved.");
    const suricata = await (await page.request.get("/api/v1/suricata")).json();
    expect(suricata.data.enabled).toBe(true);
    expect(suricata.data.mode).toBe("ids");
    await shot(page, "parity-suricata");

    // OpenVPN instance with a write-only password
    await page.goto("/vpn/openvpn");
    await expectPageChrome(page, { title: "OpenVPN", activePath: "/vpn/openvpn" });
    await page.locator("#openvpn_name").fill("server1");
    await page.locator("#openvpn_role").selectOption("server");
    await page.locator("#openvpn_server_network").fill("10.8.0.0/24");
    await page.locator("#openvpn_ca_path").fill("/etc/ssl/opnrs/ca.crt");
    await page.locator("#openvpn_cert_path").fill("/etc/ssl/opnrs/server.crt");
    await page.locator("#openvpn_key_path").fill("/etc/ssl/opnrs/server.key");
    await page.getByRole("button", { name: "Add instance" }).click();
    await expectFlash(page, "OpenVPN instance added.");
    const openvpn = await (await page.request.get("/api/v1/openvpn")).json();
    expect(openvpn.data.instances[0].name).toBe("server1");
    await shot(page, "parity-openvpn");

    // GeoIP settings and alias
    await page.goto("/firewall/geoip");
    await expectPageChrome(page, { title: "GeoIP", activePath: "/firewall/geoip" });
    await page.locator('form[action="/firewall/geoip/settings"] input[name="enabled"]').check();
    await page.locator("#geoip_blocks_path").fill("/var/db/opnrs/geoip/GeoLite2-Country-Blocks-IPv4.csv");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "GeoIP settings saved.");
    await page.locator("#geoip_alias_name").fill("GEO_TEST");
    await page.locator("#geoip_alias_description").fill("Test countries");
    await page.locator("#geoip_alias_countries").fill("US\nDE");
    await page.getByRole("button", { name: "Add GeoIP alias" }).click();
    await expectFlash(page, "GeoIP alias added.");
    const geoip = await (await page.request.get("/api/v1/geoip")).json();
    expect(geoip.data.config.enabled).toBe(true);
    expect(geoip.data.aliases.some((a: any) => a.name === "GEO_TEST" && a.content.includes("US"))).toBe(true);
    await shot(page, "parity-geoip");

    // Wireless access point with redacted PSK
    await page.goto("/interfaces/wireless");
    await expectPageChrome(page, { title: "Wireless Access Point", activePath: "/interfaces/wireless" });
    await page.locator('form[action="/interfaces/wireless/settings"] input[name="enabled"]').check();
    await page.getByRole("button", { name: "Save wireless settings" }).click();
    await expectFlash(page, "Wireless settings saved.");
    await ensureInterface(page, "iwm0", "WiFi radio", "none", "");
    await page.goto("/interfaces/wireless");
    await page.locator("#wifi_interface").fill("wlan0");
    await page.locator("#wifi_parent").selectOption("iwm0");
    await page.locator("#wifi_ssid").fill("OPNrs Guest");
    await page.locator("#wifi_psk").fill("Wireless-E2E-Secret-2026");
    await page.locator("#wifi_ipv4_mode").selectOption("static");
    await page.locator("#wifi_ipv4_address").fill("192.168.50.1");
    await page.getByRole("button", { name: "Add wireless access point" }).click();
    await expectFlash(page, "Wireless access point `wlan0` added.");
    const wireless = await (await page.request.get("/api/v1/wireless")).json();
    expect(wireless.data.radios[0].psk).toBe("[redacted]");
    await expect(page.locator("body")).not.toContainText("Wireless-E2E-Secret-2026");
    await shot(page, "parity-wireless");

    // Traffic shaping classes
    await page.goto("/firewall/shaper");
    await page.locator("#class_name").fill("interactive");
    await page.locator("#class_priority").fill("6");
    await page.locator("#class_delay").fill("5");
    await page.locator("#class_description").fill("Voice and SSH");
    await page.getByRole("button", { name: "Add class" }).click();
    await expectFlash(page, "Traffic shaping class `interactive` created.");
    const shaper = await (await page.request.get("/api/v1/shaper")).json();
    expect(shaper.data.classes[0].name).toBe("interactive");
    await shot(page, "parity-shaper-classes");

    // DNS security subscriptions
    await page.goto("/services/dns");
    await page.locator("#subscription_name").fill("ads-test");
    await page.locator("#subscription_url").fill("https://example.test/blocklist.txt");
    await page.getByRole("button", { name: "Add subscription" }).click();
    await expectFlash(page, "DNS blocklist subscription added.");
    await shot(page, "parity-dns-security");

    // Package manager and firmware updater pages
    await page.goto("/system/packages");
    await expectPageChrome(page, { title: "Packages", activePath: "/system/packages" });
    await expect(page.locator("table.table")).toContainText("squid");
    await expect(page.locator("table.table")).toContainText("suricata");
    await expect(page.locator("table.table")).toContainText("openvpn");
    await shot(page, "parity-packages");
    await page.goto("/system/firmware");
    await expectPageChrome(page, { title: "Firmware Update", activePath: "/system/firmware" });
    await page.getByRole("button", { name: "Check for updates" }).click();
    await expectFlash(page, "Firmware check");
    await shot(page, "parity-firmware");

    // Seamless plugin toggle installs/removes the package through the UI.
    await page.goto("/system/plugins");
    acceptDialogs(page);
    const squidRow = page.locator("table.table tbody tr", { hasText: "Squid Proxy" });
    await squidRow.locator('form[action$="/disable"] button').click();
    await expectFlash(page, "Removed package(s): squid");
    await page.locator("table.table tbody tr", { hasText: "Squid Proxy" }).locator('form[action$="/enable"] button').click();
    await expectFlash(page, "Installed package(s): squid");
  });
});

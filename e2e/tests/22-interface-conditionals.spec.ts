import { test, expect } from "@playwright/test";
import {
  ensureInterface,
  expectFlash,
  expectPageChrome,
  login,
} from "./helpers";

async function selectedValues(locator: import("@playwright/test").Locator): Promise<string[]> {
  return locator.evaluate((el) =>
    Array.from((el as HTMLSelectElement).selectedOptions).map((option) => option.value),
  );
}

test.describe("Interface selection comboboxes and conditional form fields", () => {
  test("captive portal, AAA and firewall rule reveal only relevant controls", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");
    await ensureInterface(page, "em1", "WAN", "static", "203.0.113.2", "24");

    // Captive portal: authentication backends follow the selected methods.
    await page.goto("/services/captiveportal");
    await expectPageChrome(page, { title: "Captive Portal", activePath: "/services/captiveportal" });
    await expect(page.locator("#cp_interfaces")).toHaveAttribute("multiple", "");
    for (const method of ["click_through", "password", "voucher", "local_users", "ldap", "active_directory", "radius"]) {
      const box = page.locator(`input[name="auth_methods"][value="${method}"]`);
      if (method === "click_through") await box.check();
      else await box.uncheck();
    }
    await page.locator("#cp_auth_mode").selectOption("click_through");
    const ldapHeading = page.locator("h3", { hasText: "LDAP backend" });
    const adHeading = page.locator("h3", { hasText: "Active Directory backend" });
    const radiusHeading = page.locator("h3", { hasText: "RADIUS backend" });
    await expect(ldapHeading).toBeHidden();
    await expect(adHeading).toBeHidden();
    await expect(radiusHeading).toBeHidden();
    await expect(page.locator("#cp_password")).toBeHidden();

    await page.locator('input[name="auth_methods"][value="ldap"]').check();
    await expect(ldapHeading).toBeVisible();
    await expect(page.locator("#cp_ldap_url")).toBeVisible();
    await page.locator('input[name="auth_methods"][value="active_directory"]').check();
    await expect(adHeading).toBeVisible();
    await page.locator('input[name="auth_methods"][value="ldap"]').uncheck();
    await expect(ldapHeading).toBeHidden();
    await expect(adHeading).toBeVisible();
    await page.locator('input[name="auth_methods"][value="active_directory"]').uncheck();
    await page.locator('input[name="auth_methods"][value="radius"]').check();
    await expect(radiusHeading).toBeVisible();
    await expect(page.locator("#cp_radius_server")).toBeVisible();
    await page.locator('input[name="auth_methods"][value="radius"]').uncheck();
    await page.locator('input[name="auth_methods"][value="password"]').check();
    await expect(page.locator("#cp_password")).toBeVisible();

    // Save a minimal click-through portal with multiple interfaces selected.
    await page.locator('input[name="auth_methods"][value="password"]').uncheck();
    await page.locator('input[name="auth_methods"][value="click_through"]').check();
    await page.locator("#cp_interfaces").selectOption(["em0", "em1"]);
    await page.locator("#cp_title").fill("Conditional Portal");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Captive portal settings saved.");
    await page.reload();
    expect(await selectedValues(page.locator("#cp_interfaces"))).toEqual(["em0", "em1"]);
    await expect(ldapHeading).toBeHidden();

    // AAA: backend fields are hidden until the backend is enabled.
    await page.goto("/system/aaa");
    await expectPageChrome(page, { title: "Authentication (AAA)", activePath: "/system/aaa" });
    const ldapEnabled = page.locator('input[name="ldap_enabled"]');
    const radiusEnabled = page.locator('input[name="radius_enabled"]');
    await ldapEnabled.uncheck();
    await radiusEnabled.uncheck();
    await expect(page.locator("#ldap_url")).toBeHidden();
    await expect(page.locator("#radius_server")).toBeHidden();
    await ldapEnabled.check();
    await expect(page.locator("#ldap_url")).toBeVisible();
    await ldapEnabled.uncheck();
    await expect(page.locator("#ldap_url")).toBeHidden();
    await radiusEnabled.check();
    await expect(page.locator("#radius_server")).toBeVisible();
    await radiusEnabled.uncheck();
    await expect(page.locator("#radius_server")).toBeHidden();

    // Firewall rule: interface is a select, TCP flags follow protocol and use_flags.
    await page.goto("/firewall/rules/new");
    await expect(page.locator('select#interface option[value="em0"]')).toHaveCount(1);
    await page.locator("#interface").selectOption("em0");
    const flagsFieldset = page.locator("fieldset", { hasText: "TCP flags" });
    await page.locator("#protocol").selectOption("udp");
    await expect(flagsFieldset).toBeHidden();
    await page.locator("#protocol").selectOption("tcp");
    await expect(flagsFieldset).toBeVisible();
    await expect(page.locator("#flags_set")).toBeHidden();
    await page.locator('input[name="use_flags"]').check();
    await expect(page.locator("#flags_set")).toBeVisible();
    await page.locator("#flags_set").selectOption(["S", "A"]);
    await page.locator("#flags_keep").selectOption(["S", "A"]);
    await page.locator('select[name="src_addr_type"]').selectOption("any");
    await page.locator('select[name="dst_addr_type"]').selectOption("any");
    await page.locator('select[name="dst_port_type"]').selectOption("any");
    await page.locator("#label").fill("ifui-tcp-flags");
    await page.locator("#description").fill("conditional UI flags test");
    await page.getByRole("button", { name: "Create rule" }).click();
    await expectFlash(page, "Firewall rule created.");
    const rules = await (await page.request.get("/api/v1/firewall/rules")).json();
    const rule = rules.data.find((item: any) => item.label === "ifui-tcp-flags");
    expect(rule).toBeTruthy();
    expect(rule.tcp_flags.set).toEqual(["syn", "ack"]);
    expect(rule.tcp_flags.keep).toEqual(["syn", "ack"]);
    await page.goto(`/firewall/rules/${rule.id}/edit`);
    expect(await selectedValues(page.locator("#flags_set"))).toEqual(["S", "A"]);
    await expect(page.locator("#interface")).toHaveValue("em0");
  });

  test("service, NAT, VPN and network forms hide irrelevant option fields", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");
    await ensureInterface(page, "em1", "WAN", "static", "203.0.113.2", "24");

    // DDNS provider-specific fields.
    await page.goto("/services/ddns");
    await page.locator("#ddns_provider").selectOption("http");
    await expect(page.locator("#ddns_update_url")).toBeVisible();
    await expect(page.locator("#ddns_server")).toBeHidden();
    await page.locator("#ddns_provider").selectOption("dyn_dns2");
    await expect(page.locator("#ddns_server")).toBeVisible();
    await expect(page.locator("#ddns_update_url")).toBeHidden();
    await page.locator("#ddns_provider").selectOption("rfc2136");
    await expect(page.locator("#ddns_zone")).toBeVisible();

    // DHCP relay sections follow their enable checkboxes; interfaces are selects.
    await page.goto("/services/dhcrelay");
    await page.locator('input[name="ipv4_enabled"]').uncheck();
    await page.locator('input[name="ipv6_enabled"]').uncheck();
    await expect(page.locator("#relay-v4-iface")).toBeHidden();
    await expect(page.locator("#relay-v6-iface")).toBeHidden();
    await page.locator('input[name="ipv4_enabled"]').check();
    await expect(page.locator("#relay-v4-iface")).toBeVisible();
    await page.locator("#relay-v4-iface").selectOption("em0");
    await page.locator('input[name="ipv6_enabled"]').check();
    await expect(page.locator("#relay-v6-iface")).toBeVisible();
    await page.locator("#relay-v6-iface").selectOption("em1");

    // Proxy sections follow enable checkboxes; interfaces are selects.
    await page.goto("/services/proxies");
    await page.locator('input[name="ftp_enabled"]').uncheck();
    await page.locator('input[name="tftp_enabled"]').uncheck();
    await expect(page.locator("#ftp-iface")).toBeHidden();
    await expect(page.locator("#tftp-iface")).toBeHidden();
    await page.locator('input[name="ftp_enabled"]').check();
    await page.locator('input[name="tftp_enabled"]').check();
    await expect(page.locator("#ftp-iface")).toBeVisible();
    await page.locator("#ftp-iface").selectOption("em0");
    await expect(page.locator("#tftp-iface")).toBeVisible();
    await page.locator("#tftp-iface").selectOption("em1");

    // Outbound NAT endpoint fields follow address/port/protocol selectors.
    await page.goto("/firewall/nat/port_forward");
    await page.locator('select[name="source_type"]').selectOption("any");
    await expect(page.locator('input[name="source_value"]')).toBeHidden();
    await page.locator('select[name="source_type"]').selectOption("host");
    await expect(page.locator('input[name="source_value"]')).toBeVisible();
    await page.locator('input[name="nat_reflection"]').uncheck();
    await expect(page.locator("#reflection_interfaces")).toBeHidden();
    await page.locator('input[name="nat_reflection"]').check();
    await expect(page.locator("#reflection_interfaces")).toBeVisible();

    await page.goto("/firewall/nat/outbound");
    await page.locator("#protocol").selectOption("tcp");
    await page.locator('select[name="src_port_type"]').selectOption("any");
    await expect(page.locator('input[name="src_port_value"]')).toBeHidden();
    await page.locator('select[name="src_port_type"]').selectOption("port");
    await expect(page.locator('input[name="src_port_value"]')).toBeVisible();
    await page.locator("#protocol").selectOption("any");
    await expect(page.locator('select[name="src_port_type"]')).toBeHidden();

    // IPsec tunnel authentication and RADIUS fields.
    await page.goto("/vpn/ipsec");
    await expect(page.locator("#psk")).toBeVisible();
    await expect(page.locator("#local_cert_path")).toBeHidden();
    await page.locator("#auth").selectOption("certificate");
    await expect(page.locator("#psk")).toBeHidden();
    await expect(page.locator("#local_cert_path")).toBeVisible();
    await page.locator("#auth").selectOption("psk");
    await expect(page.locator("#psk")).toBeVisible();
    await page.locator("#ipsec_radius_server").fill("");
    await expect(page.locator("#ipsec_radius_port")).toBeHidden();
    await page.locator("#ipsec_radius_server").fill("192.0.2.20");
    await expect(page.locator("#ipsec_radius_port")).toBeVisible();

    // Wireless PSK and static addressing conditionals.
    await page.goto("/interfaces/wireless");
    await page.locator("#wifi_security").selectOption("open");
    await expect(page.locator("#wifi_psk")).toBeHidden();
    await page.locator("#wifi_security").selectOption("wpa2_psk");
    await expect(page.locator("#wifi_psk")).toBeVisible();
    await page.locator("#wifi_ipv4_mode").selectOption("none");
    await expect(page.locator("#wifi_ipv4_address")).toBeHidden();
    await page.locator("#wifi_ipv4_mode").selectOption("static");
    await expect(page.locator("#wifi_ipv4_address")).toBeVisible();
    await page.locator("#wifi_ipv6_mode").selectOption("none");
    await expect(page.locator("#wifi_ipv6_address")).toBeHidden();
    await page.locator("#wifi_ipv6_mode").selectOption("static");
    await expect(page.locator("#wifi_ipv6_address")).toBeVisible();

    // Tunnel kind-specific fields.
    await page.goto("/interfaces/tunnels");
    await page.locator("#tunnel_kind").selectOption("vxlan");
    await expect(page.locator("#tunnel_remote_port")).toBeVisible();
    await expect(page.locator("#tunnel_endpoints")).toBeVisible();
    await expect(page.locator("#tunnel_keepalive_period")).toBeHidden();
    await page.locator("#tunnel_kind").selectOption("gre");
    await expect(page.locator("#tunnel_keepalive_period")).toBeVisible();
    await expect(page.locator("#tunnel_remote_port")).toBeHidden();
    await expect(page.locator("#tunnel_endpoints")).toBeHidden();

    // HA pfsync and config sync sections.
    await page.goto("/interfaces/ha");
    await page.locator('form[action="/interfaces/ha/settings"] input[name="pfsync_enabled"]').uncheck();
    await expect(page.locator("#pfsync_syncdev")).toBeHidden();
    await page.locator('form[action="/interfaces/ha/settings"] input[name="pfsync_enabled"]').check();
    await expect(page.locator("#pfsync_syncdev")).toBeVisible();
    await page.locator('form[action="/interfaces/ha/settings"] input[name="config_sync_enabled"]').uncheck();
    await expect(page.locator("#config_sync_peer_url")).toBeHidden();
    await page.locator('form[action="/interfaces/ha/settings"] input[name="config_sync_enabled"]').check();
    await expect(page.locator("#config_sync_peer_url")).toBeVisible();

    // WireGuard keepalive only appears for peers with an endpoint.
    await page.goto("/vpn/wireguard");
    await page.locator("#name").fill("wg0");
    await page.locator("#addresses").fill("10.200.0.1/24");
    await page.locator("#private_key").fill("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=");
    await page.getByRole("button", { name: "Add interface" }).click();
    await expectFlash(page, "WireGuard interface `wg0` created.");
    await expect(page.locator("#persistent_keepalive")).toBeHidden();
    await page.locator("#endpoint").fill("vpn.example.test:51820");
    await expect(page.locator("#persistent_keepalive")).toBeVisible();
    await page.locator("#endpoint").fill("");
    await expect(page.locator("#persistent_keepalive")).toBeHidden();

    // RAD prefixes are ignored when auto-discover is enabled.
    await page.goto("/services/rad");
    await expect(page.locator("#prefixes")).toBeVisible();
    await page.locator('input[name="auto_prefix"]').check();
    await expect(page.locator("#prefixes")).toBeHidden();
    await page.locator('input[name="auto_prefix"]').uncheck();
    await expect(page.locator("#prefixes")).toBeVisible();

    // LDP IPv4/IPv6 sections.
    await page.goto("/routing/ldp");
    await page.locator('input[name="ipv4_enabled"]').uncheck();
    await expect(page.locator("#ipv4_interfaces")).toBeHidden();
    await page.locator('input[name="ipv4_enabled"]').check();
    await expect(page.locator("#ipv4_interfaces")).toBeVisible();
    await page.locator('input[name="ipv6_enabled"]').uncheck();
    await expect(page.locator("#ipv6_interfaces")).toBeHidden();
    await page.locator('input[name="ipv6_enabled"]').check();
    await expect(page.locator("#ipv6_interfaces")).toBeVisible();
  });

  test("system and daemon forms gate dependent fields", async ({ page }) => {
    await login(page);

    // mTLS client-certificate enforcement only matters once a client CA is configured.
    await page.goto("/system/general");
    const requireCert = page.locator('input[name="tls_require_client_cert"]');
    await expect(requireCert).toBeHidden();
    await page.locator("#tls_client_ca_path").fill("/etc/ssl/opnrs/client-ca.pem");
    await expect(requireCert).toBeVisible();
    await page.locator("#tls_client_ca_path").fill("");

    // SMTP delivery fields follow the SMTP host.
    await page.goto("/status/monitoring");
    await expect(page.locator("#mon_smtp_port")).toBeHidden();
    await page.locator("#mon_smtp_host").fill("smtp.example.test");
    await expect(page.locator("#mon_smtp_port")).toBeVisible();
    await page.locator("#mon_smtp_host").fill("");
    await expect(page.locator("#mon_smtp_port")).toBeHidden();

    // SNMPv3 encryption requires an authentication key.
    await page.goto("/services/snmpd");
    await expect(page.locator("#snmp-enc-cipher")).toBeHidden();
    await expect(page.locator("#snmp-enc-key")).toBeHidden();
    await page.locator("#snmp-auth-key").fill("auth-secret-123");
    await expect(page.locator("#snmp-enc-cipher")).toBeVisible();
    await expect(page.locator("#snmp-enc-key")).toBeVisible();
    await page.locator("#snmp-auth-key").fill("");
    await expect(page.locator("#snmp-enc-cipher")).toBeHidden();
  });

  test("multi-select trunk members and spamd diversion interfaces round trip", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");
    await ensureInterface(page, "em1", "WAN", "static", "203.0.113.2", "24");
    await ensureInterface(page, "trkm0", "Trunk member 0", "none", "");
    await ensureInterface(page, "trkm1", "Trunk member 1", "none", "");

    await page.goto("/interfaces/trunks");
    await expect(page.locator("#members")).toHaveAttribute("multiple", "");
    await page.locator("#device").fill("trunkuie2e");
    await page.locator("#members").selectOption(["trkm0", "trkm1"]);
    await page.locator("#protocol").selectOption("roundrobin");
    await page.locator("#description").fill("UI multi-select trunk");
    await page.getByRole("button", { name: "Add trunk" }).click();
    await expectFlash(page, "Trunk `trunkuie2e` added.");
    const trunkRow = page.locator("table.table tbody tr", { hasText: "trunkuie2e" });
    await expect(trunkRow).toContainText("trkm0, trkm1");

    await page.goto("/services/spamd");
    await page.locator("#spamd_mode").selectOption("blacklist_only");
    await expect(page.locator("fieldset", { hasText: "Greylist timings" })).toBeHidden();
    await page.locator("#spamd_mode").selectOption("greylist");
    await expect(page.locator("fieldset", { hasText: "Greylist timings" })).toBeVisible();
    await page.locator('input[name="spamlogd_enabled"]').uncheck();
    await expect(page.locator("#spamd_spamlogd_interface")).toBeHidden();
    await page.locator('input[name="spamlogd_enabled"]').check();
    await expect(page.locator("#spamd_spamlogd_interface")).toBeVisible();
    await expect(page.locator("#spamd_pf_interfaces")).toHaveAttribute("multiple", "");
    await page.locator("#spamd_pf_interfaces").selectOption(["em0", "em1"]);
    expect(await selectedValues(page.locator("#spamd_pf_interfaces"))).toEqual(["em0", "em1"]);
  });
});

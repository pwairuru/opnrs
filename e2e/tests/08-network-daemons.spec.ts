import { test, expect } from "@playwright/test";
import {
  login,
  acceptDialogs,
  csrfToken,
  ensureTestInterface,
  postForm,
  expectFlash,
  expectErrorPage,
  expectPageChrome,
  shot,
} from "./helpers";

const PAGES: Array<[string, string]> = [
  ["/services/dhcpclient", "DHCP/SLAAC Clients"],
  ["/services/dhcrelay", "DHCP Relay"],
  ["/services/httpd", "HTTP Server"],
  ["/services/unwind", "Unwind Resolver"],
  ["/services/snmpd", "SNMP Agent"],
  ["/services/lldpd", "LLDP"],
  ["/services/smtpd", "SMTP Server"],
  ["/services/proxies", "FTP/TFTP Proxies"],
];

test.describe("New OpenBSD network daemons, forms, secrets and plugin visibility", () => {
  test("all new network daemon pages render with navigation chrome and forms", async ({ page }) => {
    await login(page);
    for (const [path, title] of PAGES) {
      const resp = await page.goto(path);
      expect(resp?.status(), path).toBe(200);
      await expectPageChrome(page, { title, activePath: path });
      await expect(page.locator(`form[action="${path}/settings"]`)).toHaveCount(1);
      const csrf = await csrfToken(page);
      expect(csrf.length, `${path} csrf`).toBeGreaterThan(10);
    }
    await page.goto("/services/snmpd");
    await shot(page, "network-snmpd");
  });

  test("DHCP/SLAAC client and DHCP relay forms create and delete configuration", async ({ page }) => {
    await login(page);
    await ensureTestInterface(page, "vether0", "DHCP client", "none", "");
    await ensureTestInterface(page, "vether1", "DHCP downstream", "none", "");
    await page.goto("/services/dhcpclient");
    await page.locator('input[name="enabled"]').check();
    await page.locator('input[name="rapid_commit"]').check();
    await page.locator('input[name="slaacd"]').check();
    await page.locator('input[name="resolvd"]').check();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "DHCP/SLAAC client settings saved.");

    await page.locator("#dhcpclient-name").selectOption("vether0");
    await page.locator('input[name="ignore_dns"]').check();
    await page.locator('input[name="prefer_ipv6"]').check();
    await page.locator("#dhcpclient-hostname").fill("edge");
    await page.locator("#dhcpclient-id").fill("01:aa:bb:cc:dd:ee:ff");
    await page.locator("#dhcpclient-vendor").fill("opnrs");
    await page.getByRole("button", { name: "Add interface" }).click();
    await expectFlash(page, "DHCPv4 client interface `vether0` added.");
    const v4Row = page.locator("table.table tbody tr", { hasText: "vether0" });
    await expect(v4Row).toContainText("ignore dns, prefer ipv6");
    await expect(v4Row).toContainText("01:aa:bb:cc:dd:ee:ff");
    await expect(v4Row).toContainText("opnrs");

    await page.locator("#dhcpclient-upstream").selectOption("vether0");
    await page.locator("#dhcpclient-downstreams").selectOption(["vether1"]);
    await page.getByRole("button", { name: "Add prefix delegation" }).click();
    await expectFlash(page, "DHCPv6 prefix delegation rule added.");
    await expect(page.locator("table.table tbody tr", { hasText: "vether1/64" })).toBeVisible();

    const cfg = await (await page.request.get("/api/v1/dhcpclient")).json();
    expect(cfg.data.enabled).toBe(true);
    expect(cfg.data.rapid_commit).toBe(true);
    expect(cfg.data.v4_interfaces[0].name).toBe("vether0");
    expect(cfg.data.v4_interfaces[0].send_hostname).toBe("edge");
    expect(cfg.data.v4_interfaces[0].vendor_class_id).toBe("opnrs");
    expect(cfg.data.prefix_delegation[0].upstream_interface).toBe("vether0");
    expect(cfg.data.prefix_delegation[0].downstream_interfaces[0].interface).toBe("vether1");
    expect(cfg.data.prefix_delegation[0].downstream_interfaces[0].prefix_len).toBe(64);

    // Malformed prefix length is rejected as a 400 page.
    const badPrefix = await postForm(page, "/services/dhcpclient/pd", {
      upstream_interface: "vether0",
      downstream_interfaces: "vether1/nope",
    });
    expect(badPrefix.status()).toBe(400);
    expect(await badPrefix.text()).toContain("invalid prefix length");
    await page.goto("/services/dhcpclient");

    acceptDialogs(page);
    await page.locator('form[action="/services/dhcpclient/v4/0/delete"] button').click();
    await expectFlash(page, "DHCPv4 client interface deleted.");
    await page.locator('form[action="/services/dhcpclient/pd/0/delete"] button').click();
    await expectFlash(page, "DHCPv6 prefix delegation rule deleted.");

    await page.goto("/services/dhcrelay");
    await page.locator('input[name="enabled"]').check();
    await page.locator('input[name="ipv4_enabled"]').check();
    await page.locator("#relay-v4-iface").selectOption("vether0");
    await page.locator("#relay-v4-servers").fill("10.251.0.1");
    await page.locator('input[name="add_agent_info"]').check();
    await page.locator("#relay-circuit").fill("live-circuit");
    await page.locator('input[name="ipv6_enabled"]').check();
    await page.locator("#relay-v6-iface").selectOption("vether1");
    await page.locator("#relay-v6-dest").fill("fd10:250::2%vether0");
    await page.locator("#relay-v6-remote").fill("relay6");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "DHCP relay settings saved.");
    await expect(page.locator("#relay-circuit")).toHaveValue("live-circuit");
    await expect(page.locator("#relay-v6-dest")).toHaveValue("fd10:250::2%vether0");
    const relay = await (await page.request.get("/api/v1/dhcrelay")).json();
    expect(relay.data.enabled).toBe(true);
    expect(relay.data.ipv4.servers).toEqual(["10.251.0.1"]);
    expect(relay.data.ipv4.add_agent_info).toBe(true);
    expect(relay.data.ipv6.listen_interface).toBe("vether1");
    expect(relay.data.ipv6.destinations).toEqual(["fd10:250::2%vether0"]);

    // A unicast DHCPv6 destination without an output interface fails validation (422).
    const bad = await postForm(page, "/services/dhcrelay/settings", {
      enabled: "1",
      ipv6_enabled: "1",
      v6_interface: "vether1",
      v6_destinations: "fd10:250::2",
    });
    expect(bad.status()).toBe(422);
  });

  test("HTTP server, unwind resolver and lldpd forms and validation", async ({ page }) => {
    await login(page);
    await page.goto("/services/httpd");
    await page.locator("#httpd-name").fill("opnrs.live");
    await page.locator("#httpd-listen-address").fill("127.0.0.1");
    await page.locator("#httpd-listen-port").fill("18084");
    await page.locator("#httpd-root").fill("/opnrs");
    await page.locator("#httpd-index").fill("OPNRS_E2E_HTTPD\n");
    await page.getByRole("button", { name: "Add server" }).click();
    await expectFlash(page, "HTTP server `opnrs.live` added.");

    await page.locator('input[name="enabled"]').check();
    await page.locator("#httpd-prefork").fill("2");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "HTTP server settings saved.");

    await page.locator("#httpd-loc-path").fill("/old/*");
    await page.locator("#httpd-loc-redirect").fill("https://example.test/new");
    await page.getByRole("button", { name: "Add location to server 0" }).click();
    await expectFlash(page, "HTTP location added.");
    await expect(page.locator("table.table", { hasText: "opnrs.live" })).toContainText("/old/*");
    await expect(page.locator("table.table", { hasText: "opnrs.live" })).toContainText(
      "https://example.test/new",
    );
    await shot(page, "network-httpd");

    // Duplicate listener rejected with 422 page.
    await page.locator("#httpd-name").fill("other.live");
    await page.locator("#httpd-listen-port").fill("18084");
    await page.locator("#httpd-root").fill("/other");
    await page.getByRole("button", { name: "Add server" }).click();
    await expectErrorPage(page, 422);
    await expect(page.locator(".error-details")).toContainText("duplicate HTTP listener 127.0.0.1:18084");
    await page.goto("/services/httpd");

    acceptDialogs(page);
    await page.locator('form[action="/services/httpd/servers/0/locations/0/delete"] button').click();
    await expectFlash(page, "HTTP location deleted.");
    // Disable before removing the last server.
    await page.locator('input[name="enabled"]').uncheck();
    await page.locator("#httpd-prefork").fill("2");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "HTTP server settings saved.");
    await page.locator('form[action="/services/httpd/servers/0/delete"] button').click();
    await expectFlash(page, "HTTP server deleted.");
    const httpdCfg = await (await page.request.get("/api/v1/httpd")).json();
    expect(httpdCfg.data.enabled).toBe(false);
    expect(httpdCfg.data.servers).toEqual([]);

    await page.goto("/services/unwind");
    await page.locator('input[name="enabled"]').check();
    await page.locator('input[name="log_blocked"]').check();
    await page.locator("#unwind-blocklist").fill("blocked.live\ntracking.example.test\n");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Unwind settings saved.");
    await page.locator("#unwind-address").fill("127.0.0.1");
    await page.locator("#unwind-port").fill("15353");
    await page.getByRole("button", { name: "Add forwarder" }).click();
    await expectFlash(page, "Unwind forwarder added.");
    await page.locator("#unwind-force-resolver").selectOption("forwarder");
    await page.locator("#unwind-force-domains").fill("home.arpa");
    await page.locator('input[name="accept_bogus"]').check();
    await page.getByRole("button", { name: "Add force rule" }).click();
    await expectFlash(page, "Unwind force rule added.");
    await expect(page.locator("table.table", { hasText: "home.arpa" })).toContainText("accept bogus");
    await expect(page.locator("table.table", { hasText: "127.0.0.1" })).toContainText("15353");
    const unwind = await (await page.request.get("/api/v1/unwind")).json();
    expect(unwind.data.forwarders[0].port).toBe(15353);
    expect(unwind.data.force[0].resolver).toBe("forwarder");
    expect(unwind.data.force[0].accept_bogus).toBe(true);

    // DoT without authentication name fails validation.
    const badDot = await postForm(page, "/services/unwind/forwarders", {
      address: "192.0.2.53",
      tls: "1",
    });
    expect(badDot.status()).toBe(422);

    acceptDialogs(page);
    await page.locator('form[action="/services/unwind/forwarders/0/delete"] button').click();
    await expectFlash(page, "Unwind forwarder deleted.");
    await page.locator('form[action="/services/unwind/forces/0/delete"] button').click();
    await expectFlash(page, "Unwind force rule deleted.");

    await page.goto("/services/lldpd");
    await page.locator('input[name="enabled"]').check();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "LLDP settings saved.");
    await expect(page.locator('input[name="enabled"]')).toBeChecked();
    await expectPageChrome(page, { title: "LLDP", activePath: "/services/lldpd" });
    const lldp = await (await page.request.get("/api/v1/lldpd")).json();
    expect(lldp.data.enabled).toBe(true);
  });

  test("SNMP agent secrets never render and users/OIDs/secrets round-trip", async ({ page }) => {
    await login(page);
    const community = "E2eSnmpCommunitySecret";
    const authKey = "E2eSnmpAuthKey26";
    const encKey = "E2eSnmpEncKey26X";
    await page.goto("/services/snmpd");
    await page.locator('input[name="enabled"]').check();
    await page.locator("#snmp-address").fill("127.0.0.1");
    await page.locator("#snmp-port").fill("10161");
    await page.locator("#snmp-seclevel").selectOption("auth");
    await page.locator("#snmp-community").fill(community);
    await page.locator("#snmp-contact").fill("ops@example.test");
    await page.locator("#snmp-location").fill("Lab Rack");
    await page.locator("#snmp-name").fill("fw01.live");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "SNMP agent settings saved.");

    await page.locator("#snmp-user").fill("monitor");
    await page.locator("#snmp-auth-proto").selectOption("hmac-sha256");
    await page.locator("#snmp-auth-key").fill(authKey);
    await page.locator("#snmp-enc-cipher").selectOption("aes");
    await page.locator("#snmp-enc-key").fill(encKey);
    await page.getByRole("button", { name: "Add user" }).click();
    await expectFlash(page, "SNMPv3 user `monitor` added.");

    await page.locator("#snmp-oid").fill("1.3.6.1.4.1.30155.42.1");
    await page.locator("#snmp-oid-name").fill("opnrsLive");
    await page.locator("#snmp-oid-value").fill("ok");
    await page.getByRole("button", { name: "Add OID" }).click();
    await expectFlash(page, "Custom OID added.");

    await page.goto("/services/snmpd");
    await expect(page.locator("table.table", { hasText: "monitor" })).toContainText(
      "auth hmac-sha256 (key set)",
    );
    await expect(page.locator("table.table", { hasText: "opnrsLive" })).toContainText(
      "1.3.6.1.4.1.30155.42.1",
    );
    await expect(page.locator("#snmp-community")).toHaveValue("");
    const html = await page.content();
    expect(html).not.toContain(community);
    expect(html).not.toContain(authKey);
    expect(html).not.toContain(encKey);

    // API redacts and preserves secrets on placeholder round-trip.
    const apiGet = await page.request.get("/api/v1/snmpd");
    const apiJson = await apiGet.json();
    expect(apiJson.data.read_only_community).toBe("[redacted]");
    expect(apiJson.data.users[0].auth_key).toBe("[redacted]");
    expect(apiJson.data.users[0].enc_key).toBe("[redacted]");
    expect(JSON.stringify(apiJson)).not.toContain(community);
    expect(JSON.stringify(apiJson)).not.toContain(authKey);

    // Saving with an empty community field keeps the existing secret.
    await page.locator("#snmp-location").fill("Lab Rack 2");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "SNMP agent settings saved.");
    await expect(page.locator("#snmp-community")).toHaveAttribute("placeholder", "********");
    await expect(page.locator("#snmp-location")).toHaveValue("Lab Rack 2");
    expect(await page.content()).not.toContain(community);

    acceptDialogs(page);
    await page.locator('form[action="/services/snmpd/users/0/delete"] button').click();
    await expectFlash(page, "SNMPv3 user deleted.");
    await page.locator('form[action="/services/snmpd/oids/0/delete"] button').click();
    await expectFlash(page, "Custom OID deleted.");

    // Invalid OID is rejected as a 422 page.
    await page.locator("#snmp-oid").fill("not-an-oid");
    await page.locator("#snmp-oid-name").fill("bad");
    await page.locator("#snmp-oid-value").fill("x");
    await page.getByRole("button", { name: "Add OID" }).click();
    await expectErrorPage(page, 422);
  });

  test("SMTP server and FTP/TFTP proxy forms save validated settings", async ({ page }) => {
    await login(page);
    await ensureTestInterface(page, "vether0", "proxy interface", "none", "");
    await page.goto("/services/smtpd");
    await page.locator('input[name="enabled"]').check();
    await page.locator("#smtpd-address").fill("127.0.0.1");
    await page.locator("#smtpd-port").fill("2525");
    await page.locator("#smtpd-hostname").fill("mail.e2e.example");
    await page.locator('input[name="local_delivery"]').check();
    await page.locator('input[name="relay_enabled"]').check();
    await page.locator("#smtpd-relay-host").fill("192.0.2.25");
    await page.locator("#smtpd-relay-port").fill("2526");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "SMTP server settings saved.");
    await expect(page.locator("#smtpd-hostname")).toHaveValue("mail.e2e.example");
    await expect(page.locator("#smtpd-relay-host")).toHaveValue("192.0.2.25");
    const smtpd = await (await page.request.get("/api/v1/smtpd")).json();
    expect(smtpd.data.enabled).toBe(true);
    expect(smtpd.data.listen_port).toBe(2525);
    expect(smtpd.data.local_delivery).toBe(true);
    expect(smtpd.data.relay.host).toBe("192.0.2.25");
    expect(smtpd.data.relay.port).toBe(2526);

    // Enabling without local delivery or relay is rejected.
    const noAction = await postForm(page, "/services/smtpd/settings", {
      enabled: "1",
      listen_address: "127.0.0.1",
      listen_port: "2525",
    });
    expect(noAction.status()).toBe(422);

    await page.goto("/services/proxies");
    await page.locator('input[name="enabled"]').check();
    await page.locator('input[name="ftp_enabled"]').check();
    await page.locator("#ftp-iface").selectOption("vether0");
    await page.locator("#ftp-listen").fill("127.0.0.1");
    await page.locator("#ftp-port").fill("18021");
    await page.locator("#ftp-max").fill("50");
    await page.locator("#ftp-tag").fill("ftp-proxy");
    await page.locator('input[name="ftp_anonymous_only"]').check();
    await page.locator('input[name="tftp_enabled"]').check();
    await page.locator("#tftp-iface").selectOption("vether0");
    await page.locator("#tftp-listen").fill("127.0.0.1");
    await page.locator("#tftp-port").fill("16969");
    await page.locator("#tftp-wait").fill("3");
    await page.locator('input[name="tftp_verbose"]').check();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "FTP/TFTP proxy settings saved.");
    await expect(page.locator("#ftp-iface")).toHaveValue("vether0");
    await expect(page.locator("#tftp-port")).toHaveValue("16969");
    const proxies = await (await page.request.get("/api/v1/proxies")).json();
    expect(proxies.data.enabled).toBe(true);
    expect(proxies.data.ftp.interface).toBe("vether0");
    expect(proxies.data.ftp.max_sessions).toBe(50);
    expect(proxies.data.ftp.anonymous_only).toBe(true);
    expect(proxies.data.tftp.interface).toBe("vether0");
    expect(proxies.data.tftp.transwait).toBe(3);
    expect(proxies.data.tftp.verbose).toBe(true);

    // Address-family mismatch is rejected (422 page).
    await page.locator("#ftp-listen").fill("::1");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectErrorPage(page, 422);
    await expect(page.locator(".error-details")).toContainText("listen_address must be IPv6 when ipv6 is enabled and IPv4 otherwise");
  });

  test("disabled plugins have no UI entries or routes until re-enabled", async ({ page }) => {
    await login(page);
    acceptDialogs(page);

    // Disable a new plugin from the Plugins page.
    await page.goto("/system/plugins");
    const httpdRow = page.locator("table.table tbody tr", { hasText: "HTTP Server" });
    await httpdRow.locator('form[action$="/disable"] button').click();
    await expectFlash(page, "Plugin `httpd` disabled.");
    await expect(page.locator(".sidebar-nav a.menu-item", { hasText: "HTTP Server" })).toHaveCount(0);
    await expect(page.locator(".sidebar-nav a.menu-item", { hasText: "Unwind Resolver" })).toHaveCount(1);

    let resp = await page.goto("/services/httpd");
    expect(resp?.status()).toBe(404);
    await expectErrorPage(page, 404, "plugin `httpd` is disabled");
    await expect(page.locator(".sidebar-nav a.menu-item", { hasText: "HTTP Server" })).toHaveCount(0);
    const api = await page.request.get("/api/v1/httpd");
    expect(api.status()).toBe(404);
    expect(await api.text()).toContain("plugin `httpd` is disabled");
    // Direct form POST while disabled is also hidden (404).
    const post = await postForm(page, "/services/httpd/settings", { enabled: "1" });
    expect(post.status()).toBe(404);

    await page.goto("/system/plugins");
    await page
      .locator("table.table tbody tr", { hasText: "HTTP Server" })
      .locator('form[action$="/enable"] button')
      .click();
    await expectFlash(page, "Plugin `httpd` enabled.");
    await expect(page.locator(".sidebar-nav a.menu-item", { hasText: "HTTP Server" })).toHaveCount(1);
    expect((await page.goto("/services/httpd"))?.status()).toBe(200);
    expect((await page.request.get("/api/v1/httpd")).status()).toBe(200);

    // Disabling firewall hides its dashboard widget, action, menu section and
    // routes; every dependent plugin must be disabled first.
    for (const id of ["proxies", "pflow", "captiveportal", "shaper", "multiwan", "ha", "geoip", "nat", "spamd", "firewall"]) {
      await page.goto("/system/plugins");
      const row = page.locator(`table.table tbody tr:has(form[action="/system/plugins/${id}/disable"])`);
      await row.locator('form[action$="/disable"] button').click();
      await expectFlash(page, `Plugin \`${id}\` disabled.`);
    }
    await page.goto("/");
    await expect(page.locator(".widget-title", { hasText: "Firewall (pf)" })).toHaveCount(0);
    await expect(page.locator('a[href="/firewall/rules/new"]')).toHaveCount(0);
    await expect(page.locator('.sidebar-nav .menu-group[data-section="firewall"]')).toHaveCount(0);
    resp = await page.goto("/firewall/rules");
    expect(resp?.status()).toBe(404);
    await expectErrorPage(page, 404, "plugin `firewall` is disabled");
    expect((await page.request.get("/api/v1/firewall/rules")).status()).toBe(404);
    // Core status pages keep working.
    expect((await page.goto("/status/interfaces"))?.status()).toBe(200);
    expect((await page.goto("/status/services"))?.status()).toBe(200);

    for (const id of ["firewall", "nat", "proxies", "geoip"]) {
      await page.goto("/system/plugins");
      const row = page.locator(`table.table tbody tr:has(form[action="/system/plugins/${id}/enable"])`);
      await row.locator('form[action$="/enable"] button').click();
      await expectFlash(page, `Plugin \`${id}\` enabled.`);
    }
    await page.goto("/");
    await expect(page.locator(".widget-title", { hasText: "Firewall (pf)" })).toHaveCount(1);
    await expect(page.locator('a[href="/firewall/rules/new"]')).toHaveCount(1);
    expect((await page.goto("/firewall/rules"))?.status()).toBe(200);
  });
});

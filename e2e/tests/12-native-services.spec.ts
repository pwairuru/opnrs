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

test.describe("Native services parity UI", () => {
  test("ACME, DDNS, captive portal, pflow and syslog pages", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");

    // ACME
    await page.goto("/system/acme");
    await expectPageChrome(page, { title: "ACME Certificates", activePath: "/system/acme" });
    await page.locator("#acme_authority_name").fill("letsencrypt");
    await page.locator("#acme_api_url").fill("https://acme-v02.api.letsencrypt.org/directory");
    await page.locator("#acme_account_key_path").fill("/etc/acme/account.key");
    await page.locator("#acme_contact").fill("mailto:admin@example.test");
    await page.getByRole("button", { name: "Add authority" }).click();
    await expectFlash(page, "ACME authority added.");
    await page.locator("#acme_handle").fill("fw.example.test");
    await page.locator("#acme_domain").fill("fw.example.test");
    await page.locator("#acme_domain_key_path").fill("/etc/acme/fw.key");
    await page.locator("#acme_certificate_path").fill("/etc/acme/fw.crt");
    await page.locator("#acme_full_chain_path").fill("/etc/acme/fw.fullchain.pem");
    await page.getByRole("button", { name: "Add domain" }).click();
    await expectFlash(page, "ACME domain added.");
    await page.locator('form[action="/system/acme/settings"] input[name="enabled"]').check();
    await page.locator("#acme_challenge_dir").fill("/var/www/acme");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "ACME settings saved.");
    const acme = await (await page.request.get("/api/v1/acme")).json();
    expect(acme.data.enabled).toBe(true);
    expect(acme.data.authorities[0].name).toBe("letsencrypt");
    expect(acme.data.domains[0].handle).toBe("fw.example.test");
    await shot(page, "native-acme");

    // DDNS with secret redaction
    await page.goto("/services/ddns");
    await expectPageChrome(page, { title: "Dynamic DNS", activePath: "/services/ddns" });
    await page.locator("#ddns_name").fill("home.example.test");
    await page.locator("#ddns_provider").selectOption("dyn_dns2");
    await page.locator("#ddns_server").fill("members.dyndns.org");
    await page.locator("#ddns_hostname").fill("home.example.test");
    await page.locator("#ddns_username").fill("ddnsuser");
    await page.locator("#ddns_password").fill("Ddns-E2e-Secret-2026");
    await page.getByRole("button", { name: "Add service" }).click();
    await expectFlash(page, "Dynamic DNS service");
    await page.locator('form[action="/services/ddns/settings"] input[name="enabled"]').check();
    await page.locator("#ddns_update_interval").fill("600");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Dynamic DNS settings saved.");
    await expect(page.locator("body")).not.toContainText("Ddns-E2e-Secret-2026");
    const ddns = await (await page.request.get("/api/v1/ddns")).json();
    expect(ddns.data.config.services[0].provider.password).toBe("[redacted]");
    await shot(page, "native-ddns");

    // Captive portal settings + voucher + public portal click-through + kick
    await page.goto("/services/captiveportal");
    await expectPageChrome(page, { title: "Captive Portal", activePath: "/services/captiveportal" });
    await page.locator('form[action="/services/captiveportal/settings"] input[name="enabled"]').check();
    await page.locator("#cp_interfaces").selectOption(["em0"]);
    await page.locator("#cp_port").fill("18088");
    await page.locator("#cp_auth_mode").selectOption("click_through");
    await page.locator("#cp_title").fill("E2E Captive Portal");
    await page.locator("#cp_welcome_text").fill("Welcome E2E");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Captive portal settings saved.");
    const cp = await (await page.request.get("/api/v1/captiveportal")).json();
    expect(cp.data.enabled).toBe(true);
    await page.locator("#cp_voucher_code").fill("WIFI-E2E-2026");
    await page.locator("#cp_voucher_description").fill("E2E voucher");
    await page.getByRole("button", { name: "Add voucher" }).click();
    await expectFlash(page, "Voucher added.");
    await expect(page.locator("body")).not.toContainText("WIFI-E2E-2026");
    await shot(page, "native-captiveportal");
    // The public portal serves the applied snapshot rather than unapplied edits.
    const applied = await postForm(page, "/apply", {});
    expect(applied.status()).toBe(303);
    await expect
      .poll(
        async () => {
          try {
            return (await page.request.get("http://127.0.0.1:18088/portal")).status();
          } catch {
            return 0;
          }
        },
        { timeout: 15000 },
      )
      .toBe(200);

    // Public portal is served on its dedicated loopback listener.
    await page.context().clearCookies();
    await page.goto("http://127.0.0.1:18088/portal");
    await expect(page.locator("#portal-card")).toContainText("E2E Captive Portal");
    await expect(page.locator("#portal-card")).toContainText("Connect to the Internet");
    await page.getByRole("button", { name: "Connect to the Internet" }).click();
    await expect(page.locator("#portal-card")).toContainText("Connected as click-through");
    await expect(page.locator("#portal-card")).toContainText("127.0.0.1");
    // Admin logs in again and kicks the session.
    await login(page);
    await page.goto("/services/captiveportal");
    await expect(page.locator("table.table", { hasText: "127.0.0.1" })).toBeVisible();
    acceptDialogs(page);
    await page.locator('form[action^="/services/captiveportal/sessions/"] button').click();
    await expectFlash(page, "Portal session removed.");
    const sessions = await (await page.request.get("/api/v1/captiveportal/sessions")).json();
    expect(sessions.meta.count).toBe(0);

    // pflow
    await page.goto("/services/pflow");
    await expectPageChrome(page, { title: "Flow Export (pflow)", activePath: "/services/pflow" });
    await page.locator('form[action="/services/pflow/settings"] input[name="enabled"]').check();
    await page.locator("#pflow_source").fill("192.168.1.1");
    await page.locator("#pflow_destination").fill("192.168.1.50:2055");
    await page.locator("#pflow_protocol").selectOption("ipfix");
    await page.locator("#pflow_mtu").fill("1400");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "pflow settings saved.");
    const pflow = await (await page.request.get("/api/v1/pflow")).json();
    expect(pflow.data.enabled).toBe(true);
    expect(pflow.data.protocol).toBe("ipfix");
    await shot(page, "native-pflow");

    // syslog
    await page.goto("/system/syslog");
    await expectPageChrome(page, { title: "System Logging", activePath: "/system/syslog" });
    await page.locator('form[action="/system/syslog/settings"] input[name="enabled"]').check();
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "System logging settings saved.");
    await page.locator("#syslog_host").fill("192.168.1.60");
    await page.locator("#syslog_port").fill("514");
    await page.locator("#syslog_protocol").selectOption("udp");
    await page.locator("#syslog_filter").fill("*.*");
    await page.getByRole("button", { name: "Add remote server" }).click();
    await expectFlash(page, "Remote syslog server added.");
    const syslog = await (await page.request.get("/api/v1/syslog")).json();
    expect(syslog.data.remote_servers[0].host).toBe("192.168.1.60");
    await shot(page, "native-syslog");
  });

  test("monitoring settings, webhooks, alert rules and DNS/DHCP/IPsec depth forms", async ({ page }) => {
    await login(page);
    await ensureInterface(page, "em0", "LAN", "static", "192.168.1.1", "24");

    // Monitoring
    await page.goto("/status/monitoring");
    await expectPageChrome(page, { title: "Monitoring", activePath: "/status/monitoring" });
    await page.locator('form[action="/status/monitoring/settings"] input[name="enabled"]').check();
    await page.locator('input[name="prometheus_enabled"]').check();
    await page.locator('input[name="prometheus_public"]').check();
    await page.locator("#mon_sample_interval").fill("5");
    await page.locator("#mon_retention").fill("7");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Monitoring settings saved.");
    await page.locator("#mon_webhook_name").fill("ops-chat");
    await page.locator("#mon_webhook_url").fill("https://hooks.example.test/alert");
    await page.getByRole("button", { name: "Add webhook" }).click();
    await expectFlash(page, "Webhook added.");
    await page.locator("#mon_rule_name").fill("High PF states");
    await page.locator("#mon_rule_metric").selectOption("pf_states_high");
    await page.locator("#mon_rule_threshold").fill("50000");
    await page.locator("#mon_rule_duration").fill("30");
    await page.locator("#mon_rule_severity").selectOption("warning");
    await page.locator("#mon_rule_description").fill("E2E alert");
    await page.getByRole("button", { name: "Add alert rule" }).click();
    await expectFlash(page, "Alert rule added.");
    const mon = await (await page.request.get("/api/v1/monitoring")).json();
    expect(mon.data.config.enabled).toBe(true);
    expect(mon.data.config.alert_rules[0].name).toBe("High PF states");
    expect(mon.data.config.webhooks[0].name).toBe("ops-chat");
    const metrics = await page.request.get("/metrics");
    expect(metrics.status()).toBe(200);
    await expect
      .poll(async () => (await page.request.get("/metrics")).text(), { timeout: 15000 })
      .toContain("opnrs_");
    await shot(page, "native-monitoring");

    // DNS advanced fields + blocklist
    await page.goto("/services/dns");
    await page.locator('form[action="/services/dns/settings"] input[name="enabled"]').check();
    await page.locator("#forwarders").fill("9.9.9.9");
    await page.locator('input[name="tls_upstream"]').check();
    await page.locator('input[name="register_dhcp_leases"]').check();
    await page.locator("#dns64_prefix").fill("64:ff9b::/96");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "Unbound DNS settings saved.");
    await page.locator('form[action="/services/dns/blocklists"] input[name="name"]').fill("ads");
    await page.locator("#blocklist_domains").fill("ads.example.test\ntracker.example.test");
    await page.getByRole("button", { name: "Add blocklist" }).click();
    await expectFlash(page, "DNS blocklist added.");
    const dns = await (await page.request.get("/api/v1/dns")).json();
    expect(dns.data.tls_upstream).toBe(true);
    expect(dns.data.register_dhcp_leases).toBe(true);
    expect(dns.data.dns64_prefix).toBe("64:ff9b::/96");
    expect(dns.data.blocklists[0].domains).toContain("ads.example.test");
    await shot(page, "native-dns");

    // DHCP advanced pool fields
    await page.goto("/services/dhcp");
    const poolForm = page.locator('form[action="/services/dhcp/pools"]');
    await poolForm.locator('select[name="interface"]').selectOption("em0");
    await poolForm.locator('input[name="subnet"]').fill("192.168.1.0");
    await poolForm.locator('input[name="subnet_bits"]').fill("24");
    await poolForm.locator('input[name="range_start"]').fill("192.168.1.100");
    await poolForm.locator('input[name="range_end"]').fill("192.168.1.200");
    await poolForm.locator('textarea[name="routers"]').fill("192.168.1.1");
    await poolForm.locator('textarea[name="dns_servers"]').fill("192.168.1.1");
    await poolForm.locator('input[name="domain"]').fill("home.arpa");
    await poolForm.locator('textarea[name="domain_search"]').fill("home.arpa\nlab.arpa");
    await poolForm.locator('input[name="next_server"]').fill("192.168.1.2");
    await poolForm.locator('input[name="boot_file"]').fill("pxelinux.0");
    await poolForm.locator('input[name="tftp_server"]').fill("tftp.home.arpa");
    await poolForm.getByRole("button", { name: "Add pool" }).click();
    await expectFlash(page, "DHCP pool added.");
    const dhcp = await (await page.request.get("/api/v1/dhcp")).json();
    expect(dhcp.data.interfaces[0].domain_search).toEqual(["home.arpa", "lab.arpa"]);
    expect(dhcp.data.interfaces[0].next_server).toBe("192.168.1.2");
    expect(dhcp.data.interfaces[0].boot_file).toBe("pxelinux.0");
    expect(dhcp.data.interfaces[0].tftp_server).toBe("tftp.home.arpa");
    await shot(page, "native-dhcp");

    // IPsec certificate/mobile/RADIUS fields
    await page.goto("/vpn/ipsec");
    await page.locator("#ipsec_radius_server").fill("192.168.1.20");
    await page.locator("#ipsec_radius_port").fill("1812");
    await page.locator("#ipsec_radius_secret").fill("Ipsec-Radius-E2e-Secret");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "IPsec settings saved.");
    await expect(page.locator("body")).not.toContainText("Ipsec-Radius-E2e-Secret");
    const tunnelForm = page.locator('form[action="/vpn/ipsec/tunnels"]');
    await tunnelForm.locator("#name").fill("e2e-cert");
    await tunnelForm.locator("#version").selectOption("ikev2");
    await tunnelForm.locator("#mode").selectOption("active");
    await tunnelForm.locator("#local_gateway").fill("192.168.1.1");
    await tunnelForm.locator("#remote_gateway").fill("203.0.113.9");
    await tunnelForm.locator("#local_network").fill("192.168.1.0/24");
    await tunnelForm.locator("#remote_network").fill("10.9.0.0/24");
    await tunnelForm.locator("#auth").selectOption("certificate");
    await tunnelForm.locator("#ikeauth").selectOption("eap_radius");
    await tunnelForm.locator("#local_cert_path").fill("/etc/iked/certs/fw.crt");
    await tunnelForm.locator("#local_key_path").fill("/etc/iked/private/local.key");
    await tunnelForm.locator("#ca_path").fill("/etc/iked/ca/ca.crt");
    await tunnelForm.locator("#srcid").fill("fw.example.test");
    await tunnelForm.locator("#dstid").fill("peer.example.test");
    await tunnelForm.locator("#config_pool").fill("10.200.0.0/24");
    await tunnelForm.locator("#dns_servers").fill("192.168.1.1");
    await tunnelForm.getByRole("button", { name: "Add tunnel" }).click();
    await expectFlash(page, "IPsec tunnel");
    const ipsec = await (await page.request.get("/api/v1/ipsec")).json();
    expect(ipsec.data.radius.secret).toBe("[redacted]");
    expect(ipsec.data.tunnels[0].auth).toBe("certificate");
    expect(ipsec.data.tunnels[0].ikeauth).toBe("eap_radius");
    expect(ipsec.data.tunnels[0].config_pool).toBe("10.200.0.0/24");
    await shot(page, "native-ipsec");
  });
});

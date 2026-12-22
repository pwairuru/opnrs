import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import {
  ADMIN_PASSWORD, ADMIN_USERNAME, E2E_ROOT, acceptDialogs, csrfToken, expectErrorPage, expectFlash,
  login, postForm, shot,
} from "./helpers";

test.describe("Diagnostics, status, apply workflow, security and API", () => {
  test("diagnostics run validated commands and render output", async ({ page }) => {
    await login(page);
    await page.goto("/diagnostics/ping");
    await page.locator('input[name="target"]').fill("192.168.1.1");
    await page.locator('input[name="count"]').fill("2");
    await page.getByRole("button", { name: "Run ping" }).click();
    const out = page.locator("pre.code-output");
    await expect(out).toContainText("PING 192.168.1.1");
    await expect(out).toContainText("2 packets transmitted, 2 packets received");
    await expect(page.locator("main")).toContainText("ping -c 2 192.168.1.1");
    await expect(page.locator("main")).toContainText("exit 0");

    // Option injection attempt is rejected.
    const bad = await postForm(page, "/diagnostics/ping", { target: "-c 5 127.0.0.1", count: "2" });
    expect(bad.status()).toBe(400);
    expect(await bad.text()).toContain("target must not start with");

    await page.goto("/diagnostics/traceroute");
    await page.locator('input[name="target"]').fill("example.com");
    await page.getByRole("button", { name: "Run traceroute" }).click();
    await expect(page.locator("pre.code-output")).toContainText("traceroute to example.com");
    await expect(page.locator("pre.code-output")).toContainText("hops max");

    await page.goto("/diagnostics/dns");
    await page.locator('input[name="name"]').fill("example.com");
    await page.selectOption('select[name="record_type"]', "A");
    await page.getByRole("button", { name: "Run lookup" }).click();
    await expect(page.locator("pre.code-output")).toContainText("93.184.216.34");
    await expect(page.locator("main")).toContainText("dig +short +time=3 +tries=1 example.com A");
    await shot(page, "diagnostics-dns");
  });

  test("status pages show simulated live OpenBSD status", async ({ page }) => {
    await login(page);
    await page.goto("/status/interfaces");
    const main = page.locator("main");
    await expect(main).toContainText("em0");
    await expect(main).toContainText("192.168.1.1/24");
    await expect(main).toContainText("08:00:27:aa:bb:01");
    await expect(main).toContainText("active");
    await expect(main).toContainText("203.0.113.2");
    await shot(page, "status-interfaces");
    await page.goto("/status/routes");
    await expect(main).toContainText("default");
    await expect(main).toContainText("203.0.113.1");
    await expect(main).toContainText("10.200.0.0/24");
    await page.goto("/status/services");
    await expect(main).toContainText("Enabled");
    await expect(main).toContainText("unbound");
    await expect(main).toContainText("pf");
  });

  test("apply writes pf.conf, anchors, rc.conf.local and sysctl.conf", async ({ page }) => {
    await login(page);
    expect((await postForm(page, "/firewall/aliases", {
      name: "LAN_NET", kind: "network", content: "192.168.1.0/24", description: "LAN network", enabled: "1",
    })).status()).toBe(303);
    await page.goto("/firewall/rules/new");
    expect((await postForm(page, "/firewall/rules/new", {
      action: "pass", direction: "in", interface: "em0", family: "inet", protocol: "any",
      src_negate: "", src_addr_type: "alias", src_addr_value: "LAN_NET", src_port_type: "any", src_port_value: "",
      dst_negate: "", dst_addr_type: "any", dst_addr_value: "", dst_port_type: "any", dst_port_value: "",
      icmp_type: "", schedule: "", label: "lan", description: "allow LAN", use_flags: "", flags_set: "", flags_keep: "",
      state: "keep", enabled: "1", log: "", quick: "1",
    })).status()).toBe(303);
    await page.goto("/");
    await expect(page.locator(".apply-banner")).toContainText("Pending changes");
    await page.locator('.apply-banner button[type="submit"]').click();
    await page.waitForURL((u) => u.pathname === "/" && u.search.includes("kind=success"));
    await expect(page.locator(".alert-success")).toContainText("Configuration applied");
    await expect(page.locator(".apply-banner")).toHaveCount(0);
    await shot(page, "dashboard-after-apply");

    const pf = fs.readFileSync(path.join(E2E_ROOT, "etc/pf.conf"), "utf8");
    expect(pf).toContain("# Managed by opnrs - do not edit");
    expect(pf).toContain("table <LAN_NET> persist { 192.168.1.0/24 }");
    expect(pf).toContain('anchor "opnrs-filter"');
    const pfDir = path.join(E2E_ROOT, "etc/opnrs/pf");
    expect(pf).toContain(`load anchor "opnrs-filter" from "${pfDir}/opnrs-filter.anchor"`);
    expect(pf).toContain(`load anchor "opnrs-nat" from "${pfDir}/opnrs-nat.anchor"`);
    const filter = fs.readFileSync(path.join(E2E_ROOT, "etc/opnrs/pf/opnrs-filter.anchor"), "utf8");
    expect(filter).toContain("pass in quick on em0 inet from <LAN_NET> to any keep state label \"lan\"");
    expect(filter.trimEnd().endsWith('block drop log quick all label "opnrs-default-deny"')).toBe(true);
    const nat = fs.readFileSync(path.join(E2E_ROOT, "etc/opnrs/pf/opnrs-nat.anchor"), "utf8");
    expect(nat).toContain("# Managed by opnrs - do not edit");
    const rc = fs.readFileSync(path.join(E2E_ROOT, "etc/rc.conf.local"), "utf8");
    expect(rc).toContain("opnrsd_flags=\"\"");
    expect(rc).toContain("pf=YES");
    const sysctl = fs.readFileSync(path.join(E2E_ROOT, "etc/sysctl.conf"), "utf8");
    expect(sysctl).toContain("net.inet.ip.forwarding=1");
    expect(sysctl).toContain("net.inet6.ip6.forwarding=1");
    // Second apply creates a private backup snapshot.
    await postForm(page, "/firewall/aliases", { name: "SECOND_NET", kind: "network", content: "10.44.0.0/24", description: "", enabled: "1" });
    const apply2 = await postForm(page, "/apply", {});
    expect(apply2.status()).toBe(303);
    const backups = path.join(E2E_ROOT, "var/db/opnrs/backups");
    const snapshots = fs.readdirSync(backups);
    expect(snapshots.length).toBeGreaterThanOrEqual(1);
    const pfSnapshot = snapshots
      .map((name) => path.join(backups, name, "etc/pf.conf"))
      .find((file) => fs.existsSync(file));
    expect(pfSnapshot, "a backup snapshot containing etc/pf.conf").toBeTruthy();
    expect(fs.readFileSync(pfSnapshot!, "utf8")).toContain("LAN_NET");
    // Audit log never contains secrets.
    const audit = fs.readFileSync(path.join(E2E_ROOT, "var/log/opnrs/audit.jsonl"), "utf8");
    expect(audit).not.toContain(ADMIN_PASSWORD);
    expect(audit).not.toContain("$argon2");
    for (const line of audit.trim().split("\n")) expect(() => JSON.parse(line)).not.toThrow();
  });

  test("stored XSS and flash params are escaped, never executed", async ({ page }) => {
    await login(page);
    const marker = "<script>window.__opnrsXss=1</script>";
    const resp = await postForm(page, "/firewall/aliases", {
      name: "XSS_NET", kind: "network", content: "10.66.0.0/24", description: `${marker} {{7*7}}`, enabled: "1",
    });
    expect(resp.status()).toBe(303);
    await page.goto("/firewall/aliases");
    await expect(page.locator("table.table tbody tr", { hasText: "XSS_NET" })).toContainText("{{7*7}}");
    const html = await page.content();
    expect(html).not.toContain(marker);
    expect(html).toContain("&lt;script&gt;window.__opnrsXss=1&lt;/script&gt;");
    expect(await page.evaluate(() => (window as any).__opnrsXss)).toBeUndefined();
    await page.goto("/?flash=%3Cimg%20src%3Dx%20onerror%3Dwindow.__opnrsXss%3D2%3E%20%7B%7B7*7%7D%7D&kind=info");
    await expect(page.locator(".alert-info")).toContainText("{{7*7}}");
    expect(await page.evaluate(() => (window as any).__opnrsXss)).toBeUndefined();
    expect(await page.content()).not.toContain("<img src=x onerror=");
  });

  test("CSRF missing token rejected; viewer is read-only and blocked from admin pages", async ({ page, browser }) => {
    await login(page);
    const noCsrf = await postForm(page, "/firewall/aliases", {
      name: "CSRF_NET", kind: "network", content: "10.77.0.0/24", description: "", enabled: "1",
    }, { csrf: null });
    expect(noCsrf.status()).toBe(403);
    expect(await noCsrf.text()).toContain("missing or invalid CSRF token");
    await page.goto("/firewall/aliases");
    await expect(page.locator("table.table tbody tr", { hasText: "CSRF_NET" })).toHaveCount(0);

    // Create a viewer account.
    const created = await postForm(page, "/system/users", {
      username: "eve", password: "Quiet-Strong-Passw0rd#1", role: "viewer", description: "Read only",
    });
    expect(created.status()).toBe(303);
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const vpage = await ctx.newPage();
    await login(vpage, "eve", "Quiet-Strong-Passw0rd#1");
    await vpage.goto("/system/users");
    await expectErrorPage(vpage, 403, "administrator privileges required");
    await vpage.goto("/");
    const vcsrf = await csrfToken(vpage);
    const denied = await postForm(vpage, "/firewall/aliases", {
      name: "EVE_NET", kind: "network", content: "10.88.0.0/24", description: "", enabled: "1",
    }, { csrf: vcsrf });
    expect(denied.status()).toBe(403);
    expect(await denied.text()).toContain("insufficient privileges");
    const applyDenied = await postForm(vpage, "/apply", {}, { csrf: vcsrf });
    expect(applyDenied.status()).toBe(403);
    await ctx.close();
  });

  test("REST API smoke: auth, CSRF, tokens, redaction, plan and audit", async ({ page, playwright }) => {
    await login(page);
    const health = await (await page.request.get("/api/v1/health")).json();
    expect(health.data.status).toBe("ok");
    const me = await (await page.request.get("/api/v1/auth/me")).json();
    expect(me.data.username).toBe(ADMIN_USERNAME);
    expect(me.data.role).toBe("admin");
    const config = await (await page.request.get("/api/v1/config")).json();
    expect(config.data.users[0].password_hash).toBe("[redacted]");
    expect(JSON.stringify(config)).not.toContain("$argon2");
    const plan = await (await page.request.get("/api/v1/config/plan")).json();
    expect(plan.data.artifacts.map((a: any) => a.path)).toContain("etc/pf.conf");
    expect(plan.data.validators.join(" ")).toContain("pfctl -nf");

    // Creating resources without CSRF is rejected.
    const noCsrf = await page.request.post("/api/v1/firewall/aliases", {
      data: { id: "api1", name: "API_NET", kind: "network", content: ["10.90.0.0/24"], enabled: true },
    });
    expect(noCsrf.status()).toBe(403);
    expect((await noCsrf.json()).error.code).toBe("csrf_failed");

    const csrf = await csrfToken(page);
    const withCsrf = await page.request.post("/api/v1/firewall/aliases", {
      headers: { "X-CSRF-Token": csrf },
      data: { id: "api1", name: "API_NET", kind: "network", content: ["10.90.0.0/24"], enabled: true },
    });
    expect(withCsrf.status()).toBe(201);

    // API token: created once, works as Bearer without CSRF, respects role.
    const tokenResp = await page.request.post("/api/v1/tokens", {
      headers: { "X-CSRF-Token": csrf },
      data: { name: "e2e-viewer", role: "viewer" },
    });
    expect(tokenResp.status()).toBe(201);
    const tokenJson = await tokenResp.json();
    const secret = tokenJson.data.secret;
    expect(secret).toMatch(/^opnrs_/);
    const viewerCtx = await playwright.request.newContext({
      baseURL: "http://127.0.0.1:18080",
      extraHTTPHeaders: { Authorization: `Bearer ${secret}` },
    });
    expect((await viewerCtx.get("/api/v1/interfaces")).status()).toBe(200);
    const deny = await viewerCtx.post("/api/v1/firewall/aliases", {
      data: { id: "api2", name: "API2", kind: "network", content: ["10.91.0.0/24"], enabled: true },
    });
    expect(deny.status()).toBe(403);
    expect((await viewerCtx.get("/api/v1/users")).status()).toBe(403);
    await viewerCtx.dispose();

    // WireGuard redaction via API.
    const wgKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const wgPut = await page.request.put("/api/v1/wireguard", {
      headers: { "X-CSRF-Token": csrf },
      data: { enabled: false, interfaces: [{ id: "wg1", name: "wg0", private_key: wgKey, addresses: ["10.200.0.1/24"], enabled: true }] },
    });
    expect(wgPut.status()).toBe(200);
    expect(await wgPut.text()).not.toContain(wgKey);
    const wgGet = await page.request.get("/api/v1/wireguard");
    expect(await wgGet.text()).not.toContain(wgKey);
    expect((await wgGet.json()).data.interfaces[0].private_key).toBe("[redacted]");

    // Audit requires admin (session has it), returns events.
    const audit = await page.request.get("/api/v1/audit?limit=5");
    expect(audit.status()).toBe(200);
    expect((await audit.json()).data.length).toBeLessThanOrEqual(5);
    // Restore wireguard disabled to leave clean state.
    await page.request.put("/api/v1/wireguard", {
      headers: { "X-CSRF-Token": csrf },
      data: { enabled: false, interfaces: [] },
    });
  });

  test("unauthenticated API calls are rejected and UI POSTs do not mutate", async ({ page, request }) => {
    const r = await request.get("/api/v1/config");
    expect(r.status()).toBe(401);
    expect((await r.json()).error.code).toBe("unauthorized");
    const post = await request.post("/system/general", { form: { hostname: "pwned" }, maxRedirects: 0 });
    expect(post.status()).toBe(303);
    expect(post.headers()["location"]).toContain("/login");
    await login(page);
    const sys = await (await page.request.get("/api/v1/system")).json();
    expect(sys.data.hostname).toBe("fw01");
  });
});

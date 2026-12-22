import { test, expect } from "@playwright/test";
import { ADMIN_USERNAME, login, openAccountMenu, shot, expectPageChrome, postForm } from "./helpers";

test.describe("Dashboard, charts, visual design and navigation", () => {
  test("login page screenshot and design tokens", async ({ page }) => {
    await page.goto("/login");
    await shot(page, "login");
    await expect(page.locator(".login-card")).toBeVisible();
    const brand = await page.locator(".login-brand img").getAttribute("src");
    expect(brand).toBe("/static/logo.svg");
    const font = await page.evaluate(() => getComputedStyle(document.body).fontFamily);
    expect(font.toLowerCase()).toMatch(/sans|source|segoe|system/);
  });

  test("dashboard renders widgets, simulated status and live SVG charts", async ({ page }) => {
    test.setTimeout(90_000);
    await login(page);
    await expect(page).toHaveTitle("Dashboard | OPNrs");
    await expect(page.locator(".widget")).toHaveCount(5);
    const body = page.locator(".widgets");
    await expect(body).toContainText("System Information");
    await expect(body).toContainText("fw01.home.arpa");
    await expect(body).toContainText("OpenBSD 8.0");
    await expect(body).toContainText("Firewall (pf)");
    await expect(page.locator(".widget").filter({ hasText: "Firewall (pf)" })).toContainText("Enabled");
    await expect(page.locator(".widget").filter({ hasText: "Firewall (pf)" })).toContainText("State searches");
    await expect(body).toContainText("em0");
    await expect(body).toContainText("192.168.1.1/24");
    await expect(body).toContainText("default");
    await expect(body).toContainText("203.0.113.1");
    await expect(body).toContainText("unbound");
    await expect(body).toContainText("WireGuard road warrior");
    await expect(body).toContainText("Configured features");

    // Health summary and key metrics.
    await expect(page.locator(".dashboard-hero")).toContainText("Simulation mode active");
    await expect(page.locator(".metric-tile")).toHaveCount(6);
    await expect(page.locator('[data-metric="firewall"]')).toContainText("Enabled");
    await expect(page.locator('[data-metric="load"]')).toContainText("0.12");
    await expect(page.locator('[data-metric="load"]')).toContainText("CPU 15% busy");
    await expect(page.locator('[data-metric="memory"]')).toContainText("19.0%");
    await expect(page.locator('[data-metric="memory"]')).toContainText("120.0 MiB used of 632.0 MiB total");
    await expect(page.locator('[data-metric="disk"]')).toContainText("27%");
    await expect(page.locator('[data-metric="interfaces"]')).toContainText("4 / 4");
    await expect(page.locator('[data-metric="services"]')).toContainText("4 enabled");
    await shot(page, "dashboard");

    // Charts: the dashboard polls live samples every 5s without a page reload.
    await expect(page.locator(".charts-grid .chart-card")).toHaveCount(3);
    const em0Bar = page.locator(".bar-row", { hasText: "em0" });
    await expect(em0Bar).toBeVisible();
    const rxWidth = await em0Bar.locator("svg.bar-svg rect.bar-rx").getAttribute("width");
    expect(Number(rxWidth)).toBeGreaterThan(50);
    expect(await page.locator(".bar-row").count()).toBeGreaterThanOrEqual(3);
    const trafficCard = page.locator('[data-chart-card="traffic"]');
    const pfCard = page.locator('[data-chart-card="pf"]');
    const samplesBefore = await trafficCard.locator("[data-chart-samples]").textContent();
    await expect(trafficCard.locator("[data-chart-samples]")).not.toHaveText(samplesBefore || "", { timeout: 20_000 });
    await expect(trafficCard.locator(".chart-y-tick")).toHaveCount(5);
    await expect(trafficCard.locator(".chart-x-tick").first()).toBeVisible();
    await expect
      .poll(async () => trafficCard.locator(".chart-x-tick").count(), { timeout: 20_000 })
      .toBeGreaterThanOrEqual(2);
    await expect(pfCard.locator(".chart-y-tick")).toHaveCount(5);
    await expect(pfCard.locator(".chart-x-tick").first()).toBeVisible();
    await expect
      .poll(async () => pfCard.locator(".chart-x-tick").count(), { timeout: 20_000 })
      .toBeGreaterThanOrEqual(2);
    await expect(trafficCard.locator(".chart-y-tick").last()).toContainText("0 B/s");
    await expect(trafficCard.locator(".chart-y-tick").first()).toContainText("/s");
    await expect(trafficCard.locator(".chart-x-tick").first()).toContainText(/^\d{2}:\d{2}:\d{2}$/);
    await expect(pfCard.locator(".chart-y-tick").last()).toContainText("0");
    const lastTimeBefore = await trafficCard.locator(".chart-x-tick").last().textContent();
    await expect(trafficCard.locator(".chart-x-tick").last()).not.toHaveText(lastTimeBefore || "", { timeout: 20_000 });
    const rx = page.locator("svg.chart-svg polyline.chart-line.rx");
    const tx = page.locator("svg.chart-svg polyline.chart-line.tx");
    const pf = page.locator("svg.chart-svg polyline.chart-line.pf");
    await expect(rx).toBeVisible();
    await expect(tx).toBeVisible();
    await expect(pf).toBeVisible();
    for (const line of [rx, tx, pf]) {
      const pts = await line.getAttribute("points");
      expect(pts && pts.split(" ").length, "line chart must have points").toBeGreaterThanOrEqual(2);
    }
    await expect(page.locator(".chart-legend").first()).toContainText("/s");
    await expect(page.locator(".chart-meta").first()).toContainText("Peak");
    await shot(page, "dashboard-charts");
  });

  test("OPNsense-like layout, CSS tokens and icon sprite", async ({ page }) => {
    await login(page);
    const nav = await page.locator("header.page-head nav.navbar").evaluate((el) => {
      const cs = getComputedStyle(el);
      const r = el.getBoundingClientRect();
      return { bg: cs.backgroundColor, height: r.height, position: getComputedStyle(el.parentElement!).position };
    });
    expect(nav.bg).toBe("rgb(255, 255, 255)");
    expect(nav.height).toBeGreaterThan(50);
    expect(nav.height).toBeLessThan(62);
    const side = await page.locator("aside.page-side").evaluate((el) => {
      const cs = getComputedStyle(el);
      return { width: el.getBoundingClientRect().width, position: cs.position };
    });
    expect(side.width).toBeGreaterThan(220);
    expect(side.width).toBeLessThan(240);
    expect(side.position).toBe("fixed");
    const contentBg = await page.locator(".page-content").evaluate((el) => getComputedStyle(el).backgroundColor);
    expect(contentBg).toBe("rgb(247, 247, 247)");
    // Brand icons for sections exist in the SVG sprite.
    for (const id of ["icon-shield", "icon-services", "icon-network", "icon-route", "icon-lock", "icon-laptop"]) {
      await expect(page.locator(`svg.svg-sprite symbol#${id}`)).toHaveCount(1);
    }
    // No inline scripts or style attributes (strict CSP build).
    const html = await page.content();
    expect(html).not.toContain("<script>");
    expect(html).not.toMatch(/ style="/);
    // Primary button uses the OPNsense orange-red accent.
    await page.goto("/firewall/rules/new");
    const btnBg = await page.locator("button.btn-primary").first().evaluate((el) => getComputedStyle(el).backgroundColor);
    expect(btnBg).toBe("rgb(192, 62, 20)");
    // Font/logo assets load.
    const logoOk = await page.evaluate(async () => (await fetch("/static/logo.svg")).ok);
    expect(logoOk).toBe(true);
  });

  test("security headers and CSP are sent on HTML, API and static responses", async ({ page, request }) => {
    for (const path of ["/login", "/", "/static/app.css", "/api/v1/health"]) {
      const resp = await request.get(path, { maxRedirects: 0 });
      const headers = resp.headers();
      expect(headers["content-security-policy"], path).toContain("default-src 'self'");
      expect(headers["content-security-policy"], path).toContain("frame-ancestors 'none'");
      expect(headers["content-security-policy"], path).not.toContain("unsafe-inline");
      expect(headers["x-content-type-options"], path).toBe("nosniff");
      expect(headers["x-frame-options"], path).toBe("DENY");
      expect(headers["referrer-policy"], path).toBe("no-referrer");
      expect(headers["permissions-policy"], path).toBeTruthy();
      expect(headers["server"], path).toBeUndefined();
    }
    await page.goto("/login");
    await expect(page.locator('link[rel="stylesheet"][href="/static/app.css"]')).toHaveCount(1);
    await expect(page.locator('script[src="/static/app.js"]')).toHaveCount(1);
  });

  test("sidebar search filters menu items and restores on clear", async ({ page }) => {
    await login(page);
    const search = page.locator("#menu-search");
    await expect(search).toBeVisible();
    await search.fill("WireGuard");
    await expect(page.locator(".sidebar-nav a.menu-item", { hasText: "WireGuard" })).toBeVisible();
    await expect(page.locator(".sidebar-nav a.menu-item", { hasText: "General Settings" })).toBeHidden();
    await expect(page.locator(".menu-group.search-hidden")).not.toHaveCount(0);
    await search.fill("");
    await expect(page.locator(".menu-group.search-hidden")).toHaveCount(0);
    // Collapsed sections are restored to their previous state; expand System to see its items.
    await page.locator('.menu-group[data-section="system"] .menu-group-title').click();
    await expect(page.locator(".sidebar-nav a.menu-item", { hasText: "General Settings" })).toBeVisible();
  });

  test("every menu page loads with active sidebar item, title, breadcrumb and footer", async ({ page }) => {
    await login(page);
    const pages: Array<[string, string, string]> = [
      ["/system/general", "General Settings", "/system/general"],
      ["/system/users", "Users", "/system/users"],
      ["/system/tokens", "API Tokens", "/system/tokens"],
      ["/system/plugins", "Plugins", "/system/plugins"],
      ["/system/backup", "Backups & Revisions", "/system/backup"],
      ["/system/audit", "Audit Log", "/system/audit"],
      ["/system/password", "Change Password", "/system/password"],
      ["/interfaces/assignments", "Interfaces", "/interfaces/assignments"],
      ["/interfaces/vlans", "VLANs", "/interfaces/vlans"],
      ["/interfaces/bridges", "Bridges", "/interfaces/bridges"],
      ["/interfaces/trunks", "Trunks", "/interfaces/trunks"],
      ["/interfaces/gateways", "Gateways", "/interfaces/gateways"],
      ["/interfaces/routes", "Static Routes", "/interfaces/routes"],
      ["/interfaces/settings", "Interface Settings", "/interfaces/settings"],
      ["/firewall/rules", "Firewall Rules", "/firewall/rules"],
      ["/firewall/rules/new", "Add Firewall Rule", "/firewall/rules"],
      ["/firewall/aliases", "Aliases", "/firewall/aliases"],
      ["/firewall/schedules", "Schedules", "/firewall/schedules"],
      ["/firewall/settings", "Firewall Settings", "/firewall/settings"],
      ["/firewall/nat/port_forward", "Port Forward", "/firewall/nat/port_forward"],
      ["/firewall/nat/outbound", "Outbound NAT", "/firewall/nat/outbound"],
      ["/services/dhcp", "DHCPv4 Server", "/services/dhcp"],
      ["/services/dns", "General", "/services/dns"],
      ["/services/rad", "Router Advertisements", "/services/rad"],
      ["/services/ntp", "NTP", "/services/ntp"],
      ["/vpn/wireguard", "WireGuard", "/vpn/wireguard"],
      ["/routing/bgp", "BGP", "/routing/bgp"],
      ["/routing/ospf", "OSPF", "/routing/ospf"],
      ["/status/interfaces", "Interfaces", "/status/interfaces"],
      ["/status/routes", "Routes", "/status/routes"],
      ["/status/services", "Services", "/status/services"],
      ["/diagnostics/ping", "Ping", "/diagnostics/ping"],
      ["/diagnostics/traceroute", "Traceroute", "/diagnostics/traceroute"],
      ["/diagnostics/dns", "DNS Lookup", "/diagnostics/dns"],
    ];
    for (const [path, title, active] of pages) {
      const resp = await page.goto(path);
      expect(resp?.status(), path).toBe(200);
      await expectPageChrome(page, { title, activePath: active });
      await expect(page.locator(".breadcrumb")).toContainText(/\w/);
    }
  });

  test("dark theme and responsive mobile screenshots", async ({ browser }) => {
    const desktop = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await desktop.newPage();
    await login(page);
    // Switch to dark theme from the account and appearance menu.
    await openAccountMenu(page);
    await page.locator('[data-theme-option="opnsense-dark"]').click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "opnsense-dark");
    await page.keyboard.press("Escape");
    await page.goto("/");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "opnsense-dark");
    await shot(page, "dashboard-dark");
    // Back to light.
    await openAccountMenu(page);
    await page.locator('[data-theme-option="opnsense"]').click();
    await page.keyboard.press("Escape");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "opnsense");
    await desktop.close();

    const mobile = await browser.newContext({ viewport: { width: 375, height: 812 } });
    const m = await mobile.newPage();
    await m.goto("/login");
    await shot(m, "login-mobile");
    await m.locator("#username").fill(ADMIN_USERNAME);
    await m.locator("#password").fill("E2e-Secure-Passw0rd!42");
    await m.getByRole("button", { name: "Login" }).click();
    await m.waitForURL((u) => u.pathname === "/");
    await expect(m.locator("#nav-toggle")).toBeVisible();
    // Sidebar is off-canvas until toggled.
    const before = await m.locator("body").evaluate((el) => el.classList.contains("nav-open"));
    expect(before).toBe(false);
    await shot(m, "dashboard-mobile");
    await m.locator("#nav-toggle").click();
    await expect(m.locator("body")).toHaveClass(/nav-open/);
    await shot(m, "dashboard-mobile-sidebar");
    await mobile.close();
  });

  test("apply banner appears only after a change and apply clears it", async ({ page }) => {
    await login(page);
    // Clear any pending change left by earlier tests in this serial file.
    if (await page.locator(".apply-banner").count()) {
      await page.locator('.apply-banner button[type="submit"]').click();
      await page.waitForURL((u) => u.pathname === "/" && u.search.includes("kind=success"));
    }
    await expect(page.locator(".apply-banner")).toHaveCount(0);
    const resp = await postForm(page, "/firewall/aliases", {
      name: "BANNER_NET", kind: "network", content: "10.55.0.0/24", description: "banner test", enabled: "1",
    });
    expect(resp.status()).toBe(303);
    await page.goto("/");
    await expect(page.locator(".apply-banner")).toContainText("Pending changes");
    await page.locator('.apply-banner button[type="submit"]').click();
    await page.waitForURL((u) => u.pathname === "/" && u.search.includes("kind=success"));
    await expect(page.locator(".apply-banner")).toHaveCount(0);
    await expect(page.locator(".alert-success")).toContainText("Configuration applied");
  });
});

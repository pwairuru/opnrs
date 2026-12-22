import { test, expect } from "@playwright/test";
import {
  acceptDialogs,
  csrfToken,
  expectFlash,
  expectPageChrome,
  login,
  postForm,
  shot,
} from "./helpers";

test.describe("relayd full model UI", () => {
  test("adds loadbalance/hash/source-hash relays, redirect, router and removes them", async ({ page }) => {
    await login(page);
    await page.goto("/services/relayd");
    await expectPageChrome(page, { title: "relayd", activePath: "/services/relayd" });
    const csrf = await csrfToken(page);
    expect(csrf.length).toBeGreaterThan(10);

    // Router rtable 7 must reference an enabled routing domain.
    const rd = await page.request.post("/api/v1/rdomains", {
      headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      data: { id: 7, name: "rd7", description: "relayd router table", enabled: true },
    });
    expect(rd.status()).toBe(201);

    const relayForm = page.locator('form[action="/services/relayd/relays"]');
    await expect(relayForm).toBeVisible();

    // Loadbalance relay with HTTP check, TLS and table options.
    await page.locator("#relay-name").fill("e2elb");
    await page.locator("#relay-listen-address").fill("127.0.0.1");
    await page.locator("#relay-listen-port").fill("18443");
    await page.locator("#relay-protocol").selectOption("http");
    await page.locator("#relay-mode").selectOption("loadbalance");
    await page.locator("#relay-mode-key").fill("sessid");
    await page.locator("#relay-backends").fill("127.0.0.1:8081\n192.0.2.10:8081");
    await page.locator("#relay-check-type").selectOption("http");
    await page.locator("#relay-check-path").fill("/health");
    await page.locator("#relay-check-host").fill("www.example.test");
    await page.locator("#relay-check-expect").selectOption("code");
    await page.locator("#relay-check-code").fill("204");
    await relayForm.locator('input[name="listen_tls"]').check();
    await relayForm.locator('input[name="forward_tls"]').check();
    await relayForm.locator('input[name="retry"]').fill("2");
    await page.locator("#relay-proxy-protocol").selectOption("v2");
    await page.locator("#relay-session-timeout").fill("900");
    await relayForm.locator('input[name="table_disabled"]').check();
    await page.locator("#relay-table-timeout").fill("300");
    await page.locator("#relay-table-interval").fill("20");
    await page.locator("#relay-demote-group").fill("uplinks");
    await relayForm.locator('input[name="http_websockets"]').check();
    await page.locator("#relay-http-headerlen").fill("16384");
    await relayForm.locator('input[name="tcp_sack"]').check();
    await page.locator("#relay-tls-ciphers").fill("HIGH:!aNULL");
    await relayForm.getByRole("button", { name: "Add relay" }).click();
    await expectFlash(page, "Relay `e2elb` added.");

    let api = await page.request.get("/api/v1/relayd");
    expect(api.status()).toBe(200);
    let body = await api.json();
    expect(body.data.relays).toHaveLength(1);
    let relay = body.data.relays[0];
    expect(relay.name).toBe("e2elb");
    expect(relay.mode).toBe("loadbalance");
    expect(relay.mode_key).toBe("sessid");
    expect(relay.listen_tls).toBe(true);
    expect(relay.forward_tls).toBe(true);
    expect(relay.retry).toBe(2);
    expect(relay.proxy_protocol).toBe("v2");
    expect(relay.session_timeout_secs).toBe(900);
    expect(relay.table_disabled).toBe(true);
    expect(relay.table_timeout_ms).toBe(300);
    expect(relay.table_interval_secs).toBe(20);
    expect(relay.demote_group).toBe("uplinks");
    expect(relay.http_websockets).toBe(true);
    expect(relay.http_headerlen).toBe(16384);
    expect(relay.tcp_sack).toBe(true);
    expect(relay.tls_ciphers).toBe("HIGH:!aNULL");
    expect(relay.check.type).toBe("http");
    expect(relay.check.path).toBe("/health");
    expect(relay.check.host).toBe("www.example.test");
    expect(relay.check.expect.code).toBe(204);

    // Hash relay with hex key and TCP check.
    await page.goto("/services/relayd");
    await page.locator("#relay-name").fill("e2ehash");
    await page.locator("#relay-listen-address").fill("127.0.0.1");
    await page.locator("#relay-listen-port").fill("18085");
    await page.locator("#relay-protocol").selectOption("tcp");
    await page.locator("#relay-mode").selectOption("hash");
    await page.locator("#relay-mode-key").fill("0x000102030405060708090a0b0c0d0e0f");
    await page.locator("#relay-backends").fill("127.0.0.1:18086\n192.0.2.10:18086");
    await page.locator("#relay-check-type").selectOption("tcp");
    await page.locator('form[action="/services/relayd/relays"]').getByRole("button", { name: "Add relay" }).click();
    await expectFlash(page, "Relay `e2ehash` added.");

    // Source-hash relay with safe token key.
    await page.goto("/services/relayd");
    await page.locator("#relay-name").fill("e2esrc");
    await page.locator("#relay-listen-address").fill("127.0.0.1");
    await page.locator("#relay-listen-port").fill("18087");
    await page.locator("#relay-protocol").selectOption("tcp");
    await page.locator("#relay-mode").selectOption("source-hash");
    await page.locator("#relay-mode-key").fill("client-key");
    await page.locator("#relay-backends").fill("127.0.0.1:18088\n192.0.2.11:18088");
    await page.locator("#relay-check-type").selectOption("script");
    await page.locator("#relay-check-script-path").fill("/usr/local/bin/check");
    await page.locator('form[action="/services/relayd/relays"]').getByRole("button", { name: "Add relay" }).click();
    await expectFlash(page, "Relay `e2esrc` added.");

    api = await page.request.get("/api/v1/relayd");
    body = await api.json();
    expect(body.data.relays).toHaveLength(3);
    expect(body.data.relays[1].mode).toBe("hash");
    expect(body.data.relays[1].mode_key).toBe("0x000102030405060708090a0b0c0d0e0f");
    expect(body.data.relays[1].check.type).toBe("tcp");
    expect(body.data.relays[2].mode).toBe("source-hash");
    expect(body.data.relays[2].mode_key).toBe("client-key");
    expect(body.data.relays[2].check.type).toBe("script");
    expect(body.data.relays[2].check.path).toBe("/usr/local/bin/check");

    // Redirection using least-states (redirection-only mode).
    await page.goto("/services/relayd");
    await page.locator('form[action="/services/relayd/redirects"]').getByRole("button", { name: "Add redirection" }).scrollIntoViewIfNeeded();
    await page.locator("#redirect-name").fill("e2eredir");
    await page.locator("#redirect-listen-address").fill("127.0.0.1");
    await page.locator("#redirect-listen-port").fill("18089");
    await page.locator("#redirect-proto").selectOption("tcp");
    await page.locator("#redirect-mode").selectOption("least-states");
    await page.locator("#redirect-backends").fill("192.0.2.20:8080\n192.0.2.21:8080");
    await page.locator("#redirect-check-type").selectOption("tcp");
    await page.locator("#redirect-pftag").fill("REDIRECTED");
    await page.locator('form[action="/services/relayd/redirects"]').getByRole("button", { name: "Add redirection" }).click();
    await expectFlash(page, "Redirect `e2eredir` added.");

    // Router with route networks and rtable/rtlabel.
    await page.locator('form[action="/services/relayd/routers"]').getByRole("button", { name: "Add router" }).scrollIntoViewIfNeeded();
    await page.locator("#router-name").fill("e2euplinks");
    await page.locator("#router-routes").fill("0.0.0.0/0\n192.0.2.0/24");
    await page.locator("#router-gateways").fill("192.0.2.1:80\n192.0.2.2:80");
    await page.locator("#router-rtable").fill("7");
    await page.locator("#router-rtlabel").fill("wan");
    await page.locator("#router-check-type").selectOption("icmp");
    await page.locator('form[action="/services/relayd/routers"]').getByRole("button", { name: "Add router" }).click();
    await expectFlash(page, "Router `e2euplinks` added.");

    api = await page.request.get("/api/v1/relayd");
    body = await api.json();
    expect(body.data.redirects).toHaveLength(1);
    expect(body.data.redirects[0].mode).toBe("least-states");
    expect(body.data.redirects[0].check.type).toBe("tcp");
    expect(body.data.routers).toHaveLength(1);
    expect(body.data.routers[0].rtable).toBe(7);
    expect(body.data.routers[0].rtlabel).toBe("wan");
    expect(body.data.routers[0].routes).toEqual(["0.0.0.0/0", "192.0.2.0/24"]);
    expect(body.data.routers[0].gateways).toHaveLength(2);

    await page.goto("/services/relayd");
    for (const needle of [
      "e2elb",
      "loadbalance",
      "sessid",
      "http /health host www.example.test code 204",
      "listen tls, forward tls",
      "e2ehash",
      "0x000102030405060708090a0b0c0d0e0f",
      "e2esrc",
      "source-hash",
      "e2eredir",
      "least-states",
      "REDIRECTED",
      "e2euplinks",
      "192.0.2.0/24",
      "192.0.2.1:80",
      "wan",
    ]) {
      await expect(page.locator("body")).toContainText(needle);
    }
    await shot(page, "relayd-full-options");

    // Global settings save through the settings form.
    await page.locator('form[action="/services/relayd/settings"] input[name="timeout_ms"]').fill("1000");
    await page.locator('form[action="/services/relayd/settings"] input[name="interval_secs"]').fill("10");
    await page.locator('form[action="/services/relayd/settings"] input[name="prefork"]').fill("4");
    await page.locator('form[action="/services/relayd/settings"] select[name="log_level"]').selectOption("verbose");
    await page.locator('form[action="/services/relayd/settings"] input[name="enabled"]').check();
    await page.locator('form[action="/services/relayd/settings"]').getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "relayd settings saved.");
    api = await page.request.get("/api/v1/relayd");
    body = await api.json();
    expect(body.data.enabled).toBe(true);
    expect(body.data.timeout_ms).toBe(1000);
    expect(body.data.interval_secs).toBe(10);
    expect(body.data.prefork).toBe(4);
    expect(body.data.log_level).toBe("verbose");

    // Disable before removing everything.
    await page.locator('form[action="/services/relayd/settings"] input[name="enabled"]').uncheck();
    await page.locator('form[action="/services/relayd/settings"]').getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "relayd settings saved.");
    await page.goto("/services/relayd");
    acceptDialogs(page);

    for (const [kind, name, flash] of [
      ["redirects", "e2eredir", "Redirect deleted."],
      ["routers", "e2euplinks", "Router deleted."],
    ] as const) {
      const row = page.locator("table.table tbody tr", { hasText: name }).first();
      await expect(row).toBeVisible();
      await row.locator(`form[action^="/services/relayd/${kind}/"] button`).click();
      await page.waitForLoadState("domcontentloaded");
      await expectFlash(page, flash);
    }
    for (const [name, flash] of [
      ["e2elb", "Relay deleted."],
      ["e2ehash", "Relay deleted."],
      ["e2esrc", "Relay deleted."],
    ]) {
      const row = page.locator("table.table tbody tr", { hasText: name }).first();
      await expect(row).toBeVisible();
      await row.locator('form[action^="/services/relayd/relays/"] button').click();
      await page.waitForLoadState("domcontentloaded");
      await expectFlash(page, flash);
    }
    api = await page.request.get("/api/v1/relayd");
    body = await api.json();
    expect(body.data.relays).toHaveLength(0);
    expect(body.data.redirects).toHaveLength(0);
    expect(body.data.routers).toHaveLength(0);

    // CSRF is still required for the new edge endpoints.
    const csrfForm = await postForm(
      page,
      "/services/relayd/routers",
      { name: "evil", routes: "0.0.0.0/0", gateways: "192.0.2.1:80" },
      { csrf: null },
    );
    expect(csrfForm.status()).toBe(403);
  });
});

import { test, expect } from "@playwright/test";
import {
  acceptDialogs,
  csrfToken,
  expectFlash,
  expectPageChrome,
  login,
  shot,
} from "./helpers";

test.describe("Additional gateway daemon pages", () => {
  test("radiusd, tftpd, rtrd and bgplgd configure, redact secrets and delete", async ({ page }) => {
    await login(page);

    const pages: Array<[string, string, string]> = [
      ["/services/radiusd", "RADIUS Server", 'form[action="/services/radiusd/settings"]'],
      ["/services/tftpd", "TFTP Server", 'form[action="/services/tftpd/settings"]'],
      ["/routing/rtrd", "RPKI-to-Router (rtrd)", 'form[action="/routing/rtrd/settings"]'],
      ["/services/bgplgd", "BGP Looking Glass (bgplgd)", 'form[action="/services/bgplgd/settings"]'],
    ];
    for (const [path, title, formSelector] of pages) {
      const resp = await page.goto(path);
      expect(resp?.status(), path).toBe(200);
      await expectPageChrome(page, { title, activePath: path });
      await expect(page.locator(formSelector)).toBeVisible();
      const csrf = await csrfToken(page);
      expect(csrf.length, `${path} csrf`).toBeGreaterThan(10);
    }

    // RADIUS client + module + rules; secrets must never render back.
    await page.goto("/services/radiusd");
    const clientSecret = "RadiusdE2eClientSecret2026";
    const moduleSecret = "RadiusdE2eModuleSecret2026";
    await page.locator("#radiusd-client-network").fill("127.0.0.1/32");
    await page.locator("#radiusd-client-secret").fill(clientSecret);
    await expect(
      page.locator('form[action="/services/radiusd/clients"] input[type="checkbox"][name="msgauth_required"]'),
    ).toBeChecked();
    await page
      .locator('form[action="/services/radiusd/clients"]')
      .getByRole("button", { name: "Add client" })
      .click();
    await expectFlash(page, "RADIUS client `127.0.0.1/32` added.");

    await page.locator("#radiusd-module-name").fill("radius");
    await page.locator("#radiusd-module-path").fill("");
    await page
      .locator("#radiusd-module-options")
      .fill(`secret=${moduleSecret}\nserver=127.0.0.1`);
    await page
      .locator('form[action="/services/radiusd/modules"]')
      .getByRole("button", { name: "Add module" })
      .click();
    await expectFlash(page, "RADIUS module `radius` added.");

    await page.goto("/services/radiusd");
    await page.locator("#radiusd-listeners").fill("127.0.0.1 port 18120\n127.0.0.1 accounting port 18121");
    await page.locator("#radiusd-authenticate").fill("* by radius");
    await page.locator("#radiusd-authentication-filters").fill("");
    await page.locator("#radiusd-accounting").fill("* to radius");
    const radiusdSettings = page.locator('form[action="/services/radiusd/settings"]');
    await radiusdSettings.locator('input[name="enabled"]').check();
    await radiusdSettings.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "RADIUS server settings saved.");

    await expect(page.locator("body")).toContainText("127.0.0.1/32");
    await expect(page.locator("body")).toContainText("configured");
    await expect(page.locator("body")).toContainText("server=127.0.0.1");
    await expect(page.locator("body")).toContainText("secret");
    const radiusdHtml = await page.content();
    expect(radiusdHtml).not.toContain(clientSecret);
    expect(radiusdHtml).not.toContain(moduleSecret);
    expect(radiusdHtml).toContain("127.0.0.1 accounting port 18121");
    expect(radiusdHtml).toContain("* by radius");
    expect(radiusdHtml).toContain("* to radius");

    const radiusdResp = await page.request.get("/api/v1/radiusd");
    expect(radiusdResp.status()).toBe(200);
    const radiusdText = await radiusdResp.text();
    expect(radiusdText).not.toContain(clientSecret);
    expect(radiusdText).not.toContain(moduleSecret);
    const radiusd = JSON.parse(radiusdText).data;
    expect(radiusd.enabled).toBe(true);
    expect(radiusd.listeners).toHaveLength(2);
    expect(radiusd.listeners[0].accounting).toBe(false);
    expect(radiusd.listeners[0].port).toBe(18120);
    expect(radiusd.listeners[1].accounting).toBe(true);
    expect(radiusd.listeners[1].port).toBe(18121);
    expect(radiusd.clients).toHaveLength(1);
    expect(radiusd.clients[0].network).toBe("127.0.0.1/32");
    expect(radiusd.clients[0].secret).toBe("[redacted]");
    expect(radiusd.clients[0].msgauth_required).toBe(true);
    expect(radiusd.modules).toHaveLength(1);
    expect(radiusd.modules[0].name).toBe("radius");
    expect(radiusd.modules[0].options).toEqual([
      { key: "secret", value: "[redacted]" },
      { key: "server", value: "127.0.0.1" },
    ]);
    expect(radiusd.authenticate[0].patterns).toEqual(["*"]);
    expect(radiusd.authenticate[0].module).toBe("radius");
    expect(radiusd.accounting[0].module).toBe("radius");
    await shot(page, "gateway-extra-radiusd");

    // TFTP server
    await page.goto("/services/tftpd");
    await expectPageChrome(page, { title: "TFTP Server", activePath: "/services/tftpd" });
    await page.locator("#tftpd-directory").fill("/tftpboot");
    await page.locator("#tftpd-listen-address").fill("127.0.0.1");
    await page.locator("#tftpd-port").fill("16969");
    const tftpdSettings = page.locator('form[action="/services/tftpd/settings"]');
    await tftpdSettings.locator('input[name="enabled"]').check();
    await tftpdSettings.locator('input[name="ipv4_only"]').check();
    await tftpdSettings.locator('input[name="create_files"]').check();
    await tftpdSettings.locator('input[name="write"]').check();
    await tftpdSettings.locator('input[name="ip_subdirs"]').check();
    await tftpdSettings.locator('input[name="verbose"]').check();
    await tftpdSettings.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "TFTP server settings saved.");
    await expect(page.locator("body")).toContainText(
      "tftpd -4 -c -i -l 127.0.0.1 -p 16969 -v /tftpboot",
    );
    const tftpdResp = await page.request.get("/api/v1/tftpd");
    expect(tftpdResp.status()).toBe(200);
    const tftpd = (await tftpdResp.json()).data;
    expect(tftpd.enabled).toBe(true);
    expect(tftpd.directory).toBe("/tftpboot");
    expect(tftpd.listen_address).toBe("127.0.0.1");
    expect(tftpd.port).toBe(16969);
    expect(tftpd.ipv4_only).toBe(true);
    expect(tftpd.ipv6_only).toBe(false);
    expect(tftpd.create_files).toBe(true);
    expect(tftpd.write).toBe(true);
    expect(tftpd.ip_subdirs).toBe(true);
    expect(tftpd.rewrite_socket).toBeNull();
    expect(tftpd.verbose).toBe(true);
    expect(tftpd.foreground).toBe(false);

    // RPKI-to-Router
    await page.goto("/routing/rtrd");
    await expectPageChrome(page, { title: "RPKI-to-Router (rtrd)", activePath: "/routing/rtrd" });
    await page.locator("#rtrd-bind-address").fill("127.0.0.1");
    await page.locator("#rtrd-max-version").selectOption("1");
    await page.locator("#rtrd-port").fill("18323");
    await page.locator("#rtrd-socket").fill("/tmp/opnrs-rtrd.sock");
    const rtrdSettings = page.locator('form[action="/routing/rtrd/settings"]');
    await rtrdSettings.locator('input[name="enabled"]').check();
    await rtrdSettings.locator('input[name="verbose"]').check();
    await rtrdSettings.locator('input[name="foreground"]').check();
    await rtrdSettings.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "rtrd settings saved.");
    await expect(page.locator("body")).toContainText(
      "rtrd -b 127.0.0.1 -m 1 -p 18323 -s /tmp/opnrs-rtrd.sock -v -f",
    );
    const rtrdResp = await page.request.get("/api/v1/rtrd");
    expect(rtrdResp.status()).toBe(200);
    const rtrd = (await rtrdResp.json()).data;
    expect(rtrd.enabled).toBe(true);
    expect(rtrd.bind_address).toBe("127.0.0.1");
    expect(rtrd.max_version).toBe(1);
    expect(rtrd.port).toBe(18323);
    expect(rtrd.socket).toBe("/tmp/opnrs-rtrd.sock");
    expect(rtrd.verbose).toBe(true);
    expect(rtrd.foreground).toBe(true);

    // BGP looking glass
    await page.goto("/services/bgplgd");
    await expectPageChrome(page, {
      title: "BGP Looking Glass (bgplgd)",
      activePath: "/services/bgplgd",
    });
    await page.locator("#bgplgd-socket").fill("/tmp/opnrs-bgplgd.sock");
    await page.locator("#bgplgd-bgpd-socket").fill("/var/run/bgpd.rsock");
    await page.locator("#bgplgd-bgpctl-path").fill("/usr/sbin/bgpctl");
    await page.locator("#bgplgd-user").fill("www");
    const bgplgdSettings = page.locator('form[action="/services/bgplgd/settings"]');
    await bgplgdSettings.locator('input[name="enabled"]').check();
    await bgplgdSettings.locator('input[name="foreground"]').check();
    await bgplgdSettings.getByRole("button", { name: "Save settings" }).click();
    await expectFlash(page, "bgplgd settings saved.");
    const bgplgdResp = await page.request.get("/api/v1/bgplgd");
    expect(bgplgdResp.status()).toBe(200);
    const bgplgd = (await bgplgdResp.json()).data;
    expect(bgplgd.enabled).toBe(true);
    expect(bgplgd.socket).toBe("/tmp/opnrs-bgplgd.sock");
    expect(bgplgd.bgpd_socket).toBe("/var/run/bgpd.rsock");
    expect(bgplgd.bgpctl_path).toBe("/usr/sbin/bgpctl");
    expect(bgplgd.user).toBe("www");
    expect(bgplgd.foreground).toBe(true);
    await shot(page, "gateway-extra-bgplgd");

    // Disable radiusd and clear rules, then delete client and module.
    await page.goto("/services/radiusd");
    await expect(page.locator('form[action="/services/radiusd/settings"]')).toBeVisible();
    await page.locator('form[action="/services/radiusd/settings"] input[name="enabled"]').uncheck();
    await page.locator("#radiusd-authenticate").fill("");
    await page.locator("#radiusd-authentication-filters").fill("");
    await page.locator("#radiusd-accounting").fill("");
    await page
      .locator('form[action="/services/radiusd/settings"]')
      .getByRole("button", { name: "Save settings" })
      .click();
    await expectFlash(page, "RADIUS server settings saved.");

    await acceptDialogs(page);
    await page.locator('form[action="/services/radiusd/clients/0/delete"] button').click();
    await page.waitForLoadState("domcontentloaded");
    await expectFlash(page, "RADIUS client deleted.");
    await page.locator('form[action="/services/radiusd/modules/0/delete"] button').click();
    await page.waitForLoadState("domcontentloaded");
    await expectFlash(page, "RADIUS module deleted.");

    const after = await (await page.request.get("/api/v1/radiusd")).json();
    expect(after.data.clients).toHaveLength(0);
    expect(after.data.modules).toHaveLength(0);
    expect(after.data.enabled).toBe(false);
  });
});

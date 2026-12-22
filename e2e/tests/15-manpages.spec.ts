import { test, expect } from "@playwright/test";
import { csrfToken, expectPageChrome, login, shot } from "./helpers";

test.describe("Per-page man page documentation", () => {
  test("plugin manpage metadata and every enabled plugin page render the docs controls", async ({ page }) => {
    await login(page);
    const resp = await page.request.get("/api/v1/plugins");
    expect(resp.status()).toBe(200);
    const body = await resp.json();
    const plugins: any[] = body.data;
    expect(plugins.length).toBeGreaterThan(30);

    for (const plugin of plugins) {
      expect(Array.isArray(plugin.manpages), `${plugin.id} manpages array`).toBe(true);
      expect(plugin.manpages.length, `${plugin.id} declares man pages`).toBeGreaterThan(0);
      for (const manpage of plugin.manpages) {
        expect(typeof manpage.name, `${plugin.id} manpage name`).toBe("string");
        expect(manpage.name.length, `${plugin.id} manpage name`).toBeGreaterThan(0);
        expect(Number.isInteger(manpage.section), `${plugin.id} manpage section`).toBe(true);
        expect(["internal", "external"], `${plugin.id} manpage source`).toContain(manpage.source);
      }
    }

    const network = plugins.find((plugin) => plugin.id === "network");
    expect(network).toBeTruthy();
    expect(network.manpages).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "trunk", section: 4, source: "internal" }),
      ]),
    );

    const squid = plugins.find((plugin) => plugin.id === "squid");
    expect(squid).toBeTruthy();
    expect(
      squid.manpages.some(
        (manpage: any) =>
          manpage.source === "external" &&
          typeof manpage.url === "string" &&
          manpage.url.startsWith("https://"),
      ),
    ).toBe(true);

    const enabled = plugins.filter((plugin) => plugin.enabled === true);
    expect(enabled.length).toBeGreaterThan(0);
    for (const plugin of enabled) {
      for (const item of plugin.menu) {
        const pageResp = await page.request.get(item.path);
        expect(pageResp.status(), `${plugin.id} page ${item.path}`).toBe(200);
        const html = await pageResp.text();
        expect(html, `${plugin.id} page ${item.path} docs trigger`).toContain("data-docs-open");
        expect(html, `${plugin.id} page ${item.path} docs drawer`).toContain('id="docs-drawer"');
      }
    }
  });

  test("trunk page docs drawer renders local man pages and closes on Escape", async ({ page }) => {
    await login(page);
    await page.goto("/interfaces/trunks");
    await expectPageChrome(page, { title: "Trunks", activePath: "/interfaces/trunks" });

    const trigger = page.locator("[data-docs-open]");
    await expect(trigger).toBeVisible();
    await trigger.click();

    const drawer = page.locator("#docs-drawer");
    await expect(drawer).toBeVisible();
    await expect(drawer).toHaveAttribute("aria-hidden", "false");

    const tabs = page.locator("button[data-doc-tab]");
    await expect(tabs).toHaveCount(3);
    await expect(tabs.nth(0)).toHaveAttribute("data-doc-label", "trunk(4)");
    await expect(tabs.nth(1)).toHaveAttribute("data-doc-label", "ifconfig(8)");
    await expect(tabs.nth(2)).toHaveAttribute("data-doc-label", "hostname.if(5)");

    const trunkTab = page.locator('button[data-doc-tab][data-doc-label="trunk(4)"]');
    await expect(trunkTab).toHaveClass(/is-active/);
    await expect(trunkTab).toHaveAttribute("aria-selected", "true");
    await expect(trunkTab).toHaveAttribute("data-doc-source", "internal");
    await expect(trunkTab).toHaveAttribute("data-doc-endpoint", "/help/man/network/trunk/4");

    const prose = page.locator("#docs-viewer .docs-prose");
    await expect(prose).toContainText("Simulation mode");
    await expect(prose.locator("h1#NAME")).toHaveCount(1);

    const chips = page.locator(".docs-section-chip[data-doc-section]");
    expect(await chips.count()).toBeGreaterThan(1);
    await page.locator('.docs-section-chip[data-doc-section="EXAMPLES"]').click();

    await expect(page.locator("[data-docs-external]")).toHaveAttribute(
      "href",
      /^https:\/\/man\.openbsd\.org\//,
    );

    const ifconfigTab = page.locator('button[data-doc-tab][data-doc-label="ifconfig(8)"]');
    await ifconfigTab.click();
    await expect(ifconfigTab).toHaveClass(/is-active/);
    await expect(ifconfigTab).toHaveAttribute("aria-selected", "true");
    await expect(prose).toContainText("ifconfig(8)");

    await expect(page.locator(".docs-backdrop, .modal-backdrop")).toHaveCount(0);
    const backdropBlocksPage = await page.evaluate(() => {
      const el = document.elementFromPoint(24, Math.floor(window.innerHeight / 2));
      return el ? el.closest(".docs-backdrop, .modal-backdrop, [aria-modal='true']") !== null : false;
    });
    expect(backdropBlocksPage).toBe(false);

    await shot(page, "manpage-drawer-trunk");

    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(drawer).toHaveAttribute("aria-hidden", "true");
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
  });

  test("external docs tab shows a safe external link card for squid", async ({ page }) => {
    await login(page);
    const csrf = await csrfToken(page);
    const enabledResp = await page.request.post("/api/v1/plugins/squid/enable", {
      headers: { "X-CSRF-Token": csrf },
    });
    expect(enabledResp.status()).toBe(200);

    await page.goto("/services/squid");
    await expectPageChrome(page, { title: "Squid Proxy", activePath: "/services/squid" });
    await page.locator("[data-docs-open]").click();

    const drawer = page.locator("#docs-drawer");
    await expect(drawer).toBeVisible();

    const externalTab = page.locator('[data-doc-tab][data-doc-source="external"]').first();
    await expect(externalTab).toBeVisible();
    await externalTab.click();
    await expect(externalTab).toHaveClass(/is-active/);
    await expect(externalTab).toHaveAttribute("aria-selected", "true");

    const card = page.locator("#docs-viewer .docs-external-card");
    await expect(card).toBeVisible();
    await expect(card).toContainText("squid(8)");

    const link = card.locator('a[target="_blank"]').first();
    await expect(link).toBeVisible();
    const rel = (await link.getAttribute("rel")) ?? "";
    expect(rel.split(/\s+/)).toContain("noopener");
    const href = await link.getAttribute("href");
    expect(href ?? "").toMatch(/^https:\/\//);

    await shot(page, "manpage-drawer-external");
  });

  test("docs drawer fits a mobile viewport and closes with its close button", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await login(page);
    await page.goto("/interfaces/trunks");

    const trigger = page.locator("[data-docs-open]");
    await expect(trigger).toBeVisible();
    await trigger.click();

    const drawer = page.locator("#docs-drawer");
    await expect(drawer).toBeVisible();
    const box = await drawer.boundingBox();
    expect(box).not.toBeNull();
    expect(box!.width).toBeGreaterThan(0);
    expect(box!.height).toBeGreaterThan(0);
    expect(box!.width).toBeLessThanOrEqual(390 + 2);
    expect(box!.height).toBeLessThanOrEqual(844 + 2);

    const closeButton = drawer
      .locator('button[data-docs-close], button[aria-label*="close" i]')
      .first();
    await expect(closeButton).toBeVisible();
    await closeButton.click();
    await expect(drawer).toBeHidden();
  });
});

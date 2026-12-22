import { test, expect, type Page } from "@playwright/test";
import { login, openAccountMenu, shot } from "./helpers";

async function computed(page: Page, property: string): Promise<string> {
  return page.evaluate((name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim(), property);
}

async function contrastRatio(page: Page, foreground: string, background: string): Promise<number> {
  return page.evaluate(([fg, bg]) => {
    function parse(value: string): number[] {
      const probe = document.createElement("span");
      probe.style.color = value;
      probe.style.display = "none";
      document.body.appendChild(probe);
      const computed = getComputedStyle(probe).color;
      probe.remove();
      const match = computed.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
      if (!match) throw new Error(`Cannot parse colour ${value}: ${computed}`);
      return [Number(match[1]), Number(match[2]), Number(match[3])];
    }
    function luminance(rgb: number[]): number {
      const channel = (raw: number) => {
        const value = raw / 255;
        return value <= 0.03928 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
      };
      return 0.2126 * channel(rgb[0]) + 0.7152 * channel(rgb[1]) + 0.0722 * channel(rgb[2]);
    }
    const l1 = luminance(parse(fg));
    const l2 = luminance(parse(bg));
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  }, [foreground, background] as const);
}

test.describe("Account menu: theme, primary colour and compact interface", () => {
  test("account popover opens, closes on outside click and contains appearance controls", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await login(page);
    const toggle = page.locator("#account-toggle");
    const menu = page.locator("#account-menu");
    await expect(toggle).toContainText("admin@fw01.home.arpa");
    await expect(toggle.locator(".role-badge")).toHaveText("admin");
    await expect(menu).toBeHidden();
    await expect(toggle).toHaveAttribute("aria-expanded", "false");

    await openAccountMenu(page);
    await expect(menu).toContainText("Theme");
    await expect(menu).toContainText("Primary colour");
    await expect(menu).toContainText("Interface size");
    await expect(menu.locator('form[action="/logout"] button[type="submit"]')).toBeVisible();
    await expect(menu.locator('[data-theme-option]')).toHaveCount(3);
    await expect(menu.locator("[data-accent]")).toHaveCount(6);
    await expect(menu.locator("#density-compact")).not.toBeChecked();
    await shot(page, "account-menu-open");

    // Clicking elsewhere closes the menu.
    await page.locator(".page-content-head h1").click();
    await expect(menu).toBeHidden();
    await expect(toggle).toHaveAttribute("aria-expanded", "false");

    // Keyboard: navigate into the menu, Escape closes and restores focus.
    await toggle.focus();
    await page.keyboard.press("Enter");
    await expect(menu).toBeVisible();
    await page.keyboard.press("Tab");
    await expect(page.locator('[data-theme-option="opnsense"]')).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(menu).toBeHidden();
    await expect(toggle).toBeFocused();
  });

  test("theme Light, Dark and System resolve and follow the OS colour scheme", async ({ page }) => {
    await page.emulateMedia({ colorScheme: "light" });
    await login(page);
    const html = page.locator("html");
    await openAccountMenu(page);

    await page.locator('[data-theme-option="opnsense-dark"]').click();
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");
    await expect(html).toHaveAttribute("data-theme-preference", "opnsense-dark");
    await expect(page.locator('[data-theme-option="opnsense-dark"]')).toHaveAttribute("aria-checked", "true");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.theme"))).toBe("opnsense-dark");

    await page.locator('[data-theme-option="system"]').click();
    await expect(html).toHaveAttribute("data-theme-preference", "system");
    await expect(html).toHaveAttribute("data-theme", "opnsense");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.theme"))).toBe("system");

    // OS switches to dark while System is selected: repaint without reload.
    await page.emulateMedia({ colorScheme: "dark" });
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");
    await expect(html).toHaveAttribute("data-theme-preference", "system");
    await page.emulateMedia({ colorScheme: "light" });
    await expect(html).toHaveAttribute("data-theme", "opnsense");

    await page.emulateMedia({ colorScheme: "dark" });
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");
    await page.reload();
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");
    await expect(html).toHaveAttribute("data-theme-preference", "system");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.theme"))).toBe("system");

    await openAccountMenu(page);
    await expect(page.locator('[data-theme-option="system"]')).toHaveAttribute("aria-checked", "true");
    await page.locator('[data-theme-option="opnsense"]').click();
    await expect(html).toHaveAttribute("data-theme", "opnsense");
    await expect(html).toHaveAttribute("data-theme-preference", "opnsense");
  });

  test("primary colour presets, custom colour and reset persist and stay readable", async ({ page }) => {
    await page.emulateMedia({ colorScheme: "light" });
    await login(page);
    const html = page.locator("html");
    await openAccountMenu(page);

    const defaultPrimary = await computed(page, "--opn-primary");
    expect(defaultPrimary.toLowerCase()).toBe("#c03e14");
    await expect(page.locator("#accent-reset")).toBeDisabled();
    await expect(page.locator('[data-accent="#C03E14"]')).toHaveAttribute("aria-checked", "true");

    // Preset with derived tokens.
    await page.locator('[data-accent="#1F6FB2"]').click();
    await expect.poll(() => computed(page, "--opn-primary")).toBe("#1F6FB2");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.accent"))).toBe("#1F6FB2");
    await expect(page.locator('[data-accent="#1F6FB2"]')).toHaveAttribute("aria-checked", "true");
    await expect(page.locator("#accent-reset")).toBeEnabled();
    const hover = await computed(page, "--opn-primary-hover");
    const link = await computed(page, "--opn-link");
    const soft = await computed(page, "--opn-primary-soft");
    expect(hover.toLowerCase()).not.toBe("#1f6fb2");
    expect(link.toLowerCase()).not.toBe("#1f6fb2");
    expect(soft.toLowerCase()).not.toBe("#fbfbfb");
    expect(await contrastRatio(page, link, "#F7F7F7")).toBeGreaterThanOrEqual(4.5);
    expect(await contrastRatio(page, await computed(page, "--opn-primary-contrast"), await computed(page, "--opn-primary"))).toBeGreaterThanOrEqual(4.5);
    await expect(page.locator("#account-accent-value")).toHaveText("Ocean Blue");

    // Persists across navigation and reload before paint.
    await page.keyboard.press("Escape");
    await page.goto("/system/general");
    await page.reload();
    await expect.poll(() => computed(page, "--opn-primary")).toBe("#1F6FB2");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.accent"))).toBe("#1F6FB2");

    // Custom colour.
    await openAccountMenu(page);
    await page.locator("#accent-custom").fill("#7a1fa2");
    await expect.poll(() => computed(page, "--opn-primary")).toBe("#7A1FA2");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.accent"))).toBe("#7A1FA2");
    await expect(page.locator("#account-accent-value")).toContainText("#7A1FA2");
    await expect(page.locator("[data-accent][aria-checked='true']")).toHaveCount(0);

    // Dark theme re-derives link and focus tokens for readability on dark surfaces.
    await page.locator('[data-theme-option="opnsense-dark"]').click();
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");
    const darkLink = await computed(page, "--opn-link");
    const darkBrand = await computed(page, "--opn-brand-accent");
    expect(darkLink.toLowerCase()).not.toBe("#7a1fa2");
    expect(await contrastRatio(page, darkLink, "#22272D")).toBeGreaterThanOrEqual(4.5);
    expect(await contrastRatio(page, darkBrand, "#22272D")).toBeGreaterThanOrEqual(4.5);
    await expect.poll(() => computed(page, "--opn-primary")).not.toBe("#7A1FA2");

    await page.locator('[data-theme-option="opnsense"]').click();
    await expect.poll(() => computed(page, "--opn-primary")).toBe("#7A1FA2");

    // Reset clears the stored override and tokens.
    await page.locator("#accent-reset").click();
    await expect.poll(() => computed(page, "--opn-primary")).toBe("#C03E14");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.accent"))).toBeNull();
    await expect(page.locator('[data-accent="#C03E14"]')).toHaveAttribute("aria-checked", "true");
    await expect(page.locator("#accent-reset")).toBeDisabled();
    expect(await page.evaluate(() => document.documentElement.getAttribute("style") || "")).toBe("");
  });

  test("light and mid-tone custom colours get readable button text and links", async ({ page }) => {
    await page.emulateMedia({ colorScheme: "light" });
    await login(page);
    await openAccountMenu(page);
    for (const colour of ["#facc15", "#767676"]) {
      await page.locator("#accent-custom").fill(colour);
      await expect.poll(() => computed(page, "--opn-primary")).not.toBe("#C03E14");
      const buttonBg = await computed(page, "--opn-primary");
      const buttonFg = await computed(page, "--opn-primary-contrast");
      expect(await contrastRatio(page, buttonFg, buttonBg)).toBeGreaterThanOrEqual(4.5);
      expect(await contrastRatio(page, await computed(page, "--opn-link"), "#F7F7F7")).toBeGreaterThanOrEqual(4.5);
    }
  });

  test("compact density shrinks typography and controls, persists and resets", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await login(page);
    await page.goto("/system/users");
    const html = page.locator("html");
    const input = page.locator("#username");
    const submit = page.locator('form[action="/system/users"] button[type="submit"]');
    const cell = page.locator(".table th, .table td").first();
    const standard = {
      bodyFont: await page.evaluate(() => getComputedStyle(document.body).fontSize),
      inputHeight: await input.evaluate((el) => getComputedStyle(el).height),
      buttonHeight: await submit.evaluate((el) => getComputedStyle(el).minHeight),
      cellPadding: await cell.evaluate((el) => getComputedStyle(el).paddingTop),
    };
    expect(standard.bodyFont).toBe("14px");
    await expect(html).toHaveAttribute("data-density", "standard");

    await openAccountMenu(page);
    const density = page.locator("#density-compact");
    await expect(density).not.toBeChecked();
    await density.check();
    await expect(html).toHaveAttribute("data-density", "compact");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.density"))).toBe("compact");
    await expect(density).toBeChecked();
    await page.keyboard.press("Escape");

    const compact = {
      bodyFont: await page.evaluate(() => getComputedStyle(document.body).fontSize),
      inputHeight: await input.evaluate((el) => getComputedStyle(el).height),
      buttonHeight: await submit.evaluate((el) => getComputedStyle(el).minHeight),
      cellPadding: await cell.evaluate((el) => getComputedStyle(el).paddingTop),
    };
    expect(parseFloat(compact.bodyFont)).toBeLessThan(parseFloat(standard.bodyFont));
    expect(parseFloat(compact.bodyFont)).toBeGreaterThanOrEqual(12.5);
    expect(parseFloat(compact.inputHeight)).toBeLessThan(parseFloat(standard.inputHeight));
    expect(parseFloat(compact.buttonHeight)).toBeLessThan(parseFloat(standard.buttonHeight));
    expect(parseFloat(compact.cellPadding)).toBeLessThan(parseFloat(standard.cellPadding));
    await shot(page, "account-menu-compact");

    await page.goto("/system/users");
    await page.reload();
    await expect(html).toHaveAttribute("data-density", "compact");
    expect(parseFloat(await page.evaluate(() => getComputedStyle(document.body).fontSize))).toBeLessThan(14);

    await openAccountMenu(page);
    await expect(page.locator("#density-compact")).toBeChecked();
    await page.locator("#density-compact").uncheck();
    await expect(html).toHaveAttribute("data-density", "standard");
    expect(await page.evaluate(() => localStorage.getItem("opnrs.density"))).toBeNull();
    await expect.poll(() => page.evaluate(() => getComputedStyle(document.body).fontSize)).toBe("14px");
  });

  test("invalid stored preferences fall back to defaults", async ({ page }) => {
    await page.goto("/login");
    await page.evaluate(() => {
      localStorage.setItem("opnrs.theme", "not-a-theme");
      localStorage.setItem("opnrs.accent", "not-a-colour");
      localStorage.setItem("opnrs.density", "enormous");
    });
    await page.reload();
    const html = page.locator("html");
    await expect(html).toHaveAttribute("data-theme", "opnsense");
    await expect(html).toHaveAttribute("data-theme-preference", "opnsense");
    await expect(html).toHaveAttribute("data-density", "standard");
    expect(await computed(page, "--opn-primary")).toBe("#C03E14");
    await login(page);
    await openAccountMenu(page);
    await expect(page.locator('[data-theme-option="opnsense"]')).toHaveAttribute("aria-checked", "true");
    await expect(page.locator('[data-accent="#C03E14"]')).toHaveAttribute("aria-checked", "true");
    await expect(page.locator("#density-compact")).not.toBeChecked();
  });

  test("unavailable localStorage still applies preferences for the current page", async ({ browser }) => {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.addInitScript(() => {
      Object.defineProperty(window, "localStorage", {
        configurable: true,
        get() {
          throw new Error("storage blocked");
        },
      });
    });
    await login(page);
    const html = page.locator("html");
    await expect(html).toHaveAttribute("data-theme", "opnsense");
    await openAccountMenu(page);
    await page.locator('[data-theme-option="opnsense-dark"]').click();
    await expect(html).toHaveAttribute("data-theme", "opnsense-dark");
    await page.locator('[data-accent="#1F6FB2"]').click();
    await expect.poll(() => computed(page, "--opn-primary")).not.toBe("#C03E14");
    expect(await contrastRatio(page, await computed(page, "--opn-link"), "#22272D")).toBeGreaterThanOrEqual(4.5);
    await page.locator("#density-compact").check();
    await expect(html).toHaveAttribute("data-density", "compact");
    await context.close();
  });

  test("mobile account popover stays inside a narrow viewport and keeps usable controls", async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 812 });
    await login(page);
    const toggle = page.locator("#account-toggle");
    const menu = page.locator("#account-menu");
    await expect(toggle).toBeVisible();
    await expect(toggle.locator(".navbar-user")).toBeHidden();
    await expect(toggle.locator(".role-badge")).toBeVisible();
    await openAccountMenu(page);

    const bounds = await menu.boundingBox();
    expect(bounds).not.toBeNull();
    expect(bounds!.x).toBeGreaterThanOrEqual(0);
    expect(bounds!.y).toBeGreaterThanOrEqual(0);
    expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(375);
    expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(812);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

    // Controls stay touch-friendly on mobile in compact mode too.
    await page.locator('[data-accent="#2E7D4F"]').click();
    await page.locator("#density-compact").check();
    await expect(page.locator("html")).toHaveAttribute("data-density", "compact");
    const inputBox = await page.locator("#density-compact").locator("..").boundingBox();
    expect(inputBox).not.toBeNull();
    expect(inputBox!.height).toBeGreaterThanOrEqual(36);
    const boundsAfter = await menu.boundingBox();
    expect(boundsAfter!.x + boundsAfter!.width).toBeLessThanOrEqual(375);
    expect(boundsAfter!.y + boundsAfter!.height).toBeLessThanOrEqual(812);
    await shot(page, "account-menu-mobile");
    await expect.poll(async () => {
      const primary = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--opn-primary").trim());
      return primary.toLowerCase();
    }).toBe("#2e7d4f");
    await expect(page.locator(".navbar")).toBeVisible();
    await expect(page.locator("#nav-toggle")).toBeVisible();

    // The page still fits and the drawer still opens after compact mode is on.
    await page.keyboard.press("Escape");
    await page.locator("#nav-toggle").click();
    await expect(page.locator("body")).toHaveClass(/nav-open/);
  });
});

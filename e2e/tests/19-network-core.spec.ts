import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import {
  E2E_ROOT,
  expectFlash,
  expectPageChrome,
  login,
  postForm,
  shot,
} from "./helpers";

function interfaceForm(
  name: string,
  description: string,
  rdomain = "",
  mpls = "",
  mode: "none" | "static" = "none",
  address = "",
): Record<string, string> {
  return {
    name,
    description,
    enabled: "1",
    ipv4_mode: mode,
    ipv4_address: address,
    ipv4_subnet_bits: "24",
    ipv6_mode: "none",
    ipv6_address: "",
    ipv6_prefix_len: "64",
    mtu: "",
    rdomain,
    mpls,
  };
}

test.describe("Network core features: routing domains, aggr, MPLS and routing tables", () => {
  test("rdomains, LACP aggregation, MPLS pseudowire and rtable rendering", async ({ page }) => {
    test.setTimeout(120_000);
    await login(page);

    // New and existing network pages render with chrome and forms.
    for (const [url, title] of [
      ["/interfaces/rdomains", "Routing Domains"],
      ["/interfaces/aggr", "Link Aggregation (LACP)"],
      ["/interfaces/mpls", "MPLS"],
      ["/interfaces/vlans", "VLANs"],
      ["/interfaces/trunks", "Trunks"],
      ["/interfaces/assignments", "Interfaces"],
    ] as Array<[string, string]>) {
      const resp = await page.goto(url);
      expect(resp?.status(), url).toBe(200);
      await expectPageChrome(page, { title, activePath: url });
      await expect(page.locator("form input[name=_csrf]").first()).toBeAttached();
    }
    await page.goto("/interfaces/rdomains");
    await expect(page.locator("body")).toContainText("on rdomain");
    await expect(page.locator("body")).toContainText("route -T");
    await shot(page, "network-rdomains");

    // Routing domain 1.
    await page.locator("#rdomain_id").fill("1");
    await page.locator("#rdomain_name").fill("guest");
    await page.locator("#rdomain_description").fill("Guest routing domain");
    await page.getByRole("button", { name: "Add routing domain" }).click();
    await expectFlash(page, "Routing domain `guest` added.");
    const rdomainList = await (await page.request.get("/api/v1/rdomains")).json();
    expect(rdomainList.data).toEqual(
      expect.arrayContaining([expect.objectContaining({ id: 1, name: "guest", enabled: true })]),
    );

    // Physical interfaces with rdomain/mpls on em0.
    let resp = await postForm(
      page,
      "/interfaces/assignments",
      interfaceForm("em0", "LAN", "1", "1", "static", "192.168.1.1"),
    );
    expect(resp.status(), await resp.text()).toBe(303);
    for (const [name, desc] of [
      ["em1", "WAN"],
      ["em2", "member1"],
      ["em3", "member2"],
    ] as Array<[string, string]>) {
      resp = await postForm(page, "/interfaces/assignments", interfaceForm(name, desc));
      expect(resp.status(), await resp.text()).toBe(303);
    }
    const em0 = await (await page.request.get("/api/v1/interfaces/em0")).json();
    expect(em0.data.rdomain).toBe(1);
    expect(em0.data.mpls).toBe(true);

    // svlan with rxprio, txprio and rdomain.
    resp = await postForm(page, "/interfaces/vlans", {
      device: "svlan100",
      parent: "em0",
      tag: "100",
      description: "QinQ guest",
      rxprio: "outer",
      txprio: "2",
      rdomain: "1",
      ipv4_mode: "none",
      ipv4_address: "",
      ipv4_subnet_bits: "24",
      ipv6_mode: "none",
      ipv6_address: "",
      ipv6_prefix_len: "64",
      mtu: "",
      enabled: "1",
    });
    expect(resp.status(), await resp.text()).toBe(303);
    const vlans = await (await page.request.get("/api/v1/vlans")).json();
    const svlan = vlans.data.find((v: any) => v.device === "svlan100");
    expect(svlan.device).toBe("svlan100");
    expect(svlan.rxprio).toBe("outer");
    expect(svlan.txprio).toBe(2);
    expect(svlan.rdomain).toBe(1);
    await page.goto("/interfaces/vlans");
    const svlanRow = page.locator("table.table tbody tr", { hasText: "svlan100" });
    await expect(svlanRow).toContainText("svlan 100 on em0");
    await expect(svlanRow).toContainText("rxprio outer");
    await expect(svlanRow).toContainText("txprio 2");
    await expect(svlanRow).toContainText("rdomain 1");

    // Link aggregation (LACP) interface in rdomain 1.
    await page.goto("/interfaces/aggr");
    await page.locator("#aggr_device").fill("aggr0");
    await page.locator("#aggr_members").selectOption(["em2", "em3"]);
    await page.locator("#aggr_lacpmode").selectOption("active");
    await page.locator("#aggr_lacptimeout").selectOption("fast");
    await page.locator("#aggr_rdomain").selectOption("1");
    await page.locator("#aggr_description").fill("Core LACP bundle");
    await page.getByRole("button", { name: "Add aggregation interface" }).click();
    await expectFlash(page, "Link aggregation interface `aggr0` added.");
    const aggrList = await (await page.request.get("/api/v1/aggr")).json();
    expect(aggrList.data).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          device: "aggr0",
          members: ["em2", "em3"],
          lacpmode: "active",
          lacptimeout: "fast",
          rdomain: 1,
        }),
      ]),
    );
    await page.goto("/interfaces/aggr");
    await expect(page.locator("table.table tbody tr", { hasText: "aggr0" })).toContainText("active");
    await expect(page.locator("table.table tbody tr", { hasText: "aggr0" })).toContainText("fast");
    await shot(page, "network-aggr");

    // MPLS mpw pseudowire in rdomain 1 with label, neighbor and pwecw.
    await page.goto("/interfaces/mpls");
    await page.locator("#mpls_kind").selectOption("mpw");
    await page.locator("#mpls_device").fill("mpw0");
    await page.locator("#mpls_description").fill("MPLS pseudowire");
    await page.locator("#mpls_label").fill("100");
    await page.locator("#mpls_pweneighbor_label").fill("200");
    await page.locator("#mpls_pweneighbor_neighbor").fill("192.0.2.2");
    await page.locator("#mpls_pwecw").check();
    await page.locator("#mpls_rdomain").selectOption("1");
    await page.getByRole("button", { name: "Add MPLS interface" }).click();
    await expectFlash(page, "MPLS interface `mpw0` added.");
    const mplsList = await (await page.request.get("/api/v1/mpls")).json();
    expect(mplsList.data).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          device: "mpw0",
          kind: "mpw",
          mplslabel: 100,
          pwecw: true,
          rdomain: 1,
          pweneighbor: { label: 200, neighbor: "192.0.2.2" },
        }),
      ]),
    );
    await page.goto("/interfaces/mpls");
    const mplsRow = page.locator("table.table tbody tr", { hasText: "mpw0" });
    await expect(mplsRow).toContainText("mpw");
    await expect(mplsRow).toContainText("100");
    await expect(mplsRow).toContainText("pwecw");
    await expect(mplsRow).toContainText("rdomain 1");
    await shot(page, "network-mpls");

    // Gateway and static route with explicit routing table 1.
    await page.goto("/interfaces/gateways");
    await page.locator("#name").fill("WAN_GW");
    await page.locator("#interface").selectOption("em1");
    await page.locator("#family").selectOption("inet");
    await page.locator("#address").fill("203.0.113.1");
    await page.locator("#rtable").selectOption("1");
    await page.locator("#description").fill("WAN upstream");
    await page.locator('input[name="default_gateway"]').check();
    await page.getByRole("button", { name: "Add gateway" }).click();
    await expectFlash(page, "Gateway `WAN_GW` added.");
    await page.goto("/interfaces/gateways");
    await expect(page.locator("table.table tbody tr", { hasText: "WAN_GW" })).toContainText("rtable 1");

    await page.goto("/interfaces/routes");
    await page.locator("#network").fill("10.99.0.0/24");
    await page.locator("#gateway").selectOption("WAN_GW");
    await page.locator("#rtable").selectOption("1");
    await page.locator("#description").fill("Lab route");
    await page.getByRole("button", { name: "Add route" }).click();
    await expectFlash(page, "Static route added.");
    await page.goto("/interfaces/routes");
    await expect(page.locator("table.table tbody tr", { hasText: "10.99.0.0/24" })).toContainText(
      "rtable 1",
    );

    // Map rc.d service unbound to routing domain 1.
    await page.goto("/interfaces/rdomains");
    await page.locator("#service_name").fill("unbound");
    await page.locator("#service_rtable").selectOption("1");
    await page.getByRole("button", { name: "Add service mapping" }).click();
    await expectFlash(page, "Service `unbound` mapped to routing domain 1.");
    const config = await (await page.request.get("/api/v1/config")).json();
    expect(config.data.service_rtables.unbound).toBe(1);
    await expect(page.locator("body")).toContainText("unbound_rtable=1");

    // Config plan lists the rendered network artifacts and rtable route command.
    const plan = await (await page.request.get("/api/v1/config/plan")).json();
    const artifactPaths = plan.data.artifacts.map((artifact: any) => artifact.path);
    for (const expected of [
      "etc/hostname.em0",
      "etc/hostname.svlan100",
      "etc/hostname.aggr0",
      "etc/hostname.mpw0",
      "etc/rc.conf.local",
    ]) {
      expect(artifactPaths).toContain(expected);
    }
    const reloadText = JSON.stringify(plan.data.reloads);
    expect(reloadText).toContain("route");
    expect(reloadText).toContain("-T 1");

    // Apply writes hostname files and rc.conf.local with the expected tokens.
    const applied = await postForm(page, "/apply", {});
    expect(applied.status(), await applied.text()).toBe(303);
    expect(applied.headers()["location"] || "").toContain("kind=success");

    const em0File = fs.readFileSync(path.join(E2E_ROOT, "etc/hostname.em0"), "utf8");
    expect(em0File).toContain("rdomain 1");
    expect(em0File).toContain("mpls");
    const svlanFile = fs.readFileSync(path.join(E2E_ROOT, "etc/hostname.svlan100"), "utf8");
    expect(svlanFile).toContain("rxprio outer");
    expect(svlanFile).toContain("txprio 2");
    expect(svlanFile).toContain("rdomain 1");
    const aggrFile = fs.readFileSync(path.join(E2E_ROOT, "etc/hostname.aggr0"), "utf8");
    expect(aggrFile).toContain("trunkport em2");
    expect(aggrFile).toContain("trunkport em3");
    expect(aggrFile).toContain("lacpmode active");
    expect(aggrFile).toContain("lacptimeout fast");
    expect(aggrFile).toContain("rdomain 1");
    const mplsFile = fs.readFileSync(path.join(E2E_ROOT, "etc/hostname.mpw0"), "utf8");
    expect(mplsFile).toContain("mplslabel 100");
    expect(mplsFile).toContain("pweneighbor 200 192.0.2.2");
    expect(mplsFile).toContain("pwecw");
    expect(mplsFile).toContain("rdomain 1");
    const rcFile = fs.readFileSync(path.join(E2E_ROOT, "etc/rc.conf.local"), "utf8");
    expect(rcFile).toContain("unbound_rtable=1");
  });
});

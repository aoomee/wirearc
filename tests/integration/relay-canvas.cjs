// Launched by TestRelayCanvasBrowser with a disposable database and TLS session.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const url = process.argv[2];
assert.match(url, /^https:\/\/127\.0\.0\.1:\d+$/);
(async () => {
  const browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" },
  );
  try {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: url });
    const page = await ctx.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on("pageerror", (err) => errors.push(err.message));
    const anon = await ctx.request.get("/relays", { maxRedirects: 0 });
    assert.equal(anon.status(), 302);
    await ctx.addCookies([
      {
        name: "wirearc_token",
        value: require("fs").readFileSync(0, "utf8"),
        url,
        httpOnly: true,
        secure: true,
      },
    ]);
    await page.goto("/relays");
    const click = (sel) => page.click(sel);
    const read = async () => (await ctx.request.get("/api/forwards")).json();
    const apply = async (status) => {
      await click("#save");
      const response = page.waitForResponse((r) => r.url() === url + "/api/relay-canvas");
      await click("#ok");
      const res = await response;
      assert.equal(res.status(), status, await res.text());
      if (status === 200) await page.waitForSelector("#dialog", { state: "hidden" });
    };
    await click("#create");
    await click('[data-peer="pf-land-1"]');
    assert.equal(await page.locator("path.hit").count(), 1);
    assert.equal(await page.inputValue("#propPort"), "18444");
    await page.fill("#draftName", "联调线路");
    await click("#add");
    await click('[data-peer="pf-land-2"]');
    assert.match(await page.innerText("#fields"), /公网 TCP/);
    await click("#cancel");
    assert.equal(await page.locator(".node.to").count(), 1);
    await click('[data-peer="pf-land-2"]');
    await click("#ok");
    await page.waitForSelector("#dialog", { state: "hidden" });
    assert.equal(await page.inputValue("#propPort"), "18445");
    assert.equal(await page.locator("path.hit").count(), 2);
    // Simulate a stale client submitting WG on the unbound second peer.
    await page.route("**/api/relay-canvas", async (route) => {
      const body = route.request().postDataJSON();
      assert.equal(body.changes[1].entries[0].mode, "public");
      body.changes[1].entries[0].mode = "wireguard";
      await route.continue({ postData: JSON.stringify(body) });
    }, { times: 1 });
    await apply(409);
    await page.waitForSelector("#error:not(:empty)");
    const rollback = await read();
    assert.equal(rollback.groups.length, 0);
    assert.equal(rollback.routes.length, 0);
    await click("#cancel");
    await apply(200);
    assert.match(await page.innerText("#note"), /等待 Agent 确认/);
    const saved = await read();
    assert.equal(saved.groups.length, 2);
    assert.equal(new Set(saved.groups.map((g) => g.canvas_id)).size, 1);
    assert.ok(saved.groups.every((g) => g.canvas_version && g.canvas_name === "联调线路"));
    assert.deepEqual(saved.routes.map((r) => r.mode).sort(), ["public", "wireguard"]);
    await page.reload();
    await click(".libToggle");
    assert.equal(await page.locator(".branchItem").count(), 2);
    await click('.branchItem[data-branch="1"]');
    assert.equal(await page.locator(".node.to.selected").getAttribute("data-key"), "d1");
    assert.equal(await page.locator(".node.to").count(), 2);
    assert.equal(await page.locator(".packet").count(), 0);
    await click("#remove");
    await click("#ok");
    await click("#save");
    assert.match(await page.innerText("#fields"), /中断对应连接/);
    await click("#cancel");
    await apply(200);
    assert.equal((await read()).groups.length, 1);
    assert.equal(await page.locator(".node.to").count(), 1);
    await click("#back");
    assert.equal(await page.locator(".librow").count(), 1, "cleanup should not create a second line");
    await click("#cleanup");
    await page.waitForSelector("#pfRows .pf-row, #pfRows button");
    assert.match(await page.innerText("#pfRows"), /清理/);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});

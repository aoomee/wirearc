// Exercise the shipped studio against the panel's public DTO shapes. No live Agent or DNS writes.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs"),
  path = require("node:path");
const template = (file) => fs.readFileSync(path.join(__dirname, "../templates", file), "utf8");
const html = template("relays.html").replace('{{template "port_forward_modal.html" .}}', () =>
  template("components/port_forward_modal.html").replace(/\{\{(define[^}]*|end)\}\}/g, ""),
);
const nodes = [
  "深圳电信",
  "广州联通",
  "香港 01",
  "东京 01",
  "长名称".repeat(30) + "<img onerror=alert(1)>",
].map((name, i) => ({
  uuid: "u" + i,
  name,
  role: i < 2 ? 1 : 2,
  ipv4: "198.51.100." + (i + 1),
  can_enter: true,
  can_public: true,
  protocols: ["reality", "grpc"],
  binding_status: "bound",
}));
function group(i, inputs) {
  const g = {
    id: "g" + i,
    name: nodes[i + 2].name + " 调度组",
    peer_name: nodes[i + 2].name,
    healthy_count: inputs.length,
    total_count: inputs.length,
    canvas_id: "line",
    canvas_version: "v1",
    canvas_name: "华南专线",
    protocol: "reality",
    peer_uuid: "u" + (i + 2),
    entry_port: 18443 + i,
    strategy: "failover",
  };
  g.members = inputs.map((entry, j) => ({
    id: g.id + j,
    group_id: g.id,
    entry_uuid: "u" + entry,
    entry_name: nodes[entry].name,
    peer_uuid: g.peer_uuid,
    protocol: g.protocol,
    entry_port: g.entry_port,
    enabled: true,
    healthy: true,
    status: "TCP 可达",
    priority: 10 + j,
    mode: "wireguard",
    is_group_active: j === 0,
    latency_ms: 18 + j * 10,
    throughput_bps: j === 0 ? 54000000 : 0,
    sampled_at: Date.now(),
  }));
  return g;
}
(async () => {
  const browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" },
  );
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    page.setDefaultTimeout(4500);
    const errors = [],
      writes = [],
      groups = [group(0, [0, 1]), group(1, [0])];
    groups[0].ddns_enabled = true;
    groups[0].ddns_domain = "entry.example.org";
    groups[0].ddns_provider = "cloudflare";
    const providers = [{ id: "dns-1", name: "主力 CF", provider: "cloudflare", secret_configured: true, in_use_count: 1 }];
    page.on("pageerror", (err) => errors.push(err.message));
    let reject = true,
      offline = false;
    await page.route("**/*", (route) => {
      const r = route.request(),
        url = new URL(r.url());
      if (url.pathname === "/relays") return route.fulfill({ contentType: "text/html", body: html });
      if (url.pathname === "/api/forwards")
        return offline
          ? route.abort()
          : route.fulfill({
              json: {
                nodes,
                groups,
                routes: groups.flatMap((g) => g.members),
                dns_providers: providers,
                global_cf_configured: false,
              },
            });
      if (r.method() === "POST") {
        assert.equal(r.headers()["x-wirearc-wg"], "1");
        const body = r.postDataJSON();
        writes.push({ url: url.pathname, body });
        if (url.pathname === "/api/forward-groups/switch") {
          const g = groups.find((g) => g.id === body.group_id);
          g.members.forEach((m) => (m.is_group_active = m.id === body.route_id));
          return route.fulfill({ json: { switched: true } });
        }
        if (url.pathname === "/api/forward-groups/update") {
          const g = groups.find((g) => g.id === body.id);
          Object.assign(g, body);
          return route.fulfill({ json: { updated: true, group: g } });
        }
        if (url.pathname === "/api/forwards/reorder") {
          const g = groups.find((g) => g.id === body.group_id);
          g.members.forEach((m) => (m.priority = (body.ids.indexOf(m.id) + 1) * 10));
          g.members.sort((a, b) => a.priority - b.priority);
          return route.fulfill({ json: { updated: true } });
        }
        if (url.pathname === "/api/forwards/update") {
          for (const g of groups) {
            const m = g.members.find((item) => item.id === body.id);
            if (m) {
              if (body.priority !== undefined) m.priority = body.priority;
              if (body.weight !== undefined) m.weight = body.weight;
              if (body.enabled !== undefined) m.enabled = body.enabled;
              g.members.sort((a, b) => a.priority - b.priority);
            }
          }
          return route.fulfill({ json: { updated: true } });
        }
        if (url.pathname === "/api/relay-canvas/rename") {
          for (const g of groups) {
            if ((g.canvas_id || g.id) === body.id) {
              g.canvas_id = body.id;
              g.canvas_name = body.name;
              g.name = body.name;
            }
          }
          return route.fulfill({ json: { renamed: true } });
        }
        if (url.pathname === "/api/forward-groups/delete") {
          const idx = groups.findIndex((g) => g.id === body.id);
          if (idx >= 0) groups.splice(idx, 1);
          return route.fulfill({ json: { deleted: true } });
        }
        if (url.pathname === "/api/relay-canvas") {
          if (reject) return route.fulfill({ status: 409, json: { message: "端口冲突 <img src=x>" } });
          groups[1] = group(1, [0, 1]);
          return route.fulfill({ json: { canvas_id: "line" } });
        }
      }
      return route.abort();
    });
    const click = (s) => page.click(s),
      text = (s) => page.innerText(s);
    async function resize(width, height = 900) {
      await page.setViewportSize({ width, height });
      // The studio redraws on resize. Measure the new DOM after layout has settled.
      await page.evaluate(
        () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))),
      );
    }
    async function checkToolbar(group, labels) {
      const toolbar = page.getByRole("group", { name: group });
      const actions = await toolbar.locator("button").evaluateAll((buttons) =>
        buttons.map((btn) => [
          btn.getAttribute("aria-label"), btn.title, btn.offsetHeight, !!btn.querySelector('svg[aria-hidden="true"]'),
        ]),
      );
      assert.deepEqual(actions, labels.map((label) => [label, label, 30, true]));
    }
    async function responsive(label) {
      for (const width of [1280, 960, 728, 375, 320]) {
        await resize(width);
        const overflow = await page.evaluate(() =>
          [
            document.documentElement,
            ...document.querySelectorAll(
              "#library > header,#studio > header,.filters,.dock,.workspace,#telemetry,.controls,.cap,.librow,.libHead,.branchItem,.node .reading,dialog[open],#props",
            ),
          ]
            .filter((el) => el.scrollWidth > el.clientWidth + 1)
            .map((el) => el.className + " " + el.scrollWidth + "/" + el.clientWidth),
        );
        assert.deepEqual(overflow, [], label + " at " + width);
        const header = page.locator("main > section:visible > header");
        const wrapped = await header.evaluate((el) => {
          const { top, height } = el.getBoundingClientRect();
          return [...el.querySelectorAll("button, select, a, h2")].some((item) => {
            const box = item.getBoundingClientRect();
            return box.height && Math.abs(box.top + box.height / 2 - top - height / 2) > 1;
          });
        });
        assert.equal(wrapped, false, label + " header wrapped at " + width);
        if (label === "editor" || label === "draft") {
          const fits = await page.locator("#routes").evaluate((el) => {
            const style = getComputedStyle(el);
            const ctx = document.createElement("canvas").getContext("2d");
            ctx.font = style.font;
            const available = el.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
            return ctx.measureText(el.selectedOptions[0].text).width <= available;
          });
          assert.ok(fits, label + " route name truncated at " + width);
        }
        if (label === "library" || label === "branch") {
          const isLibrary = label === "library";
          const buttons = page.locator(isLibrary ? ".libHead button" : "#dialog .buttons button");
          const sizes = await buttons.evaluateAll((els) =>
            els.map((el) => [el.offsetHeight, getComputedStyle(el).borderRadius]),
          );
          assert.deepEqual(sizes, Array(2).fill(isLibrary ? [30, "9px"] : [34, "10px"]));
        }
        if (label === "dense") {
          const clips = await page
            .locator("#props .choice")
            .evaluateAll((els) => els.filter((el) => el.scrollHeight > el.clientHeight + 1).length);
          assert.equal(clips, 0, "entry readings clipped at " + width);
          const overlap = await page.locator(".node").evaluateAll((els) => {
            const boxes = els.map((el) => el.getBoundingClientRect());
            return boxes.some((a, i) =>
              boxes
                .slice(i + 1)
                .some((b) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top),
            );
          });
          assert.equal(overlap, false, "node overlap at " + width);
        }
        if (process.env.CANVAS_SHOTS)
          await page.screenshot({
            path: path.join(process.env.CANVAS_SHOTS, label + width + ".png"),
            animations: "disabled",
            fullPage: true,
          });
      }
      await resize(1280);
    }
    await page.goto("https://panel.test/relays");
    await page.waitForSelector(".nodeMap");
    await responsive("library");
    assert.equal(await page.getByRole("button", { name: "新建线路" }).isEnabled(), true);
    await checkToolbar("线路操作", ["DNS 与运维", "新建线路"]);
    await page.focus("#pfOpen");
    await page.keyboard.press("Tab");
    assert.equal(await page.evaluate(() => document.activeElement.id), "create");
    assert.equal(await page.locator(".mode button").count(), 4);
    assert.equal(await page.isVisible("#query"), false);
    // Inspect the indicator between press and release without sampling a running transition.
    await page.emulateMedia({ reducedMotion: "reduce" });
    const indicatorSlot = () => page.locator(".mode").evaluate((dock) => {
      const style = getComputedStyle(dock, "::before");
      return new DOMMatrix(style.transform).m41 / parseFloat(style.width);
    });
    await click("#toggleQuery");
    await page.hover('[data-filter="ready"]');
    await page.mouse.down();
    assert.equal(await indicatorSlot(), 1, "pressing a filter must not flash back to All");
    await page.mouse.up();
    assert.equal(await indicatorSlot(), 2);
    assert.ok(await page.locator('[data-filter="ready"]:focus').count());
    await page.emulateMedia({ reducedMotion: "no-preference" });
    assert.equal(await text("#scope"), "已配置");
    await click("#toggleQuery");
    assert.equal(await page.evaluate(() => document.activeElement.id), "query");
    await page.fill("#query", "东京");
    await responsive("search");
    assert.equal(await page.locator(".librow").count(), 1);
    await click('[data-filter="dirty"]');
    assert.equal(await page.inputValue("#query"), "东京");
    assert.equal(await text("#scope"), "待应用");
    assert.equal(await page.locator(".librow").count(), 0);
    await click("#clear");
    assert.equal(await page.isVisible("#query"), false);
    assert.equal(await text("#scope"), "全部线路");
    await click("#toggleQuery");
    await page.fill("#query", "18443");
    await page.press("#query", "Escape");
    assert.equal(await page.getAttribute("#toggleQuery", "aria-expanded"), "false");
    assert.equal(await page.inputValue("#query"), "");
    assert.equal(await page.evaluate(() => document.activeElement.id), "toggleQuery");
    // Finish a telemetry refresh with the mouse held on a control that would be rebuilt.
    const refresh = () => page.evaluate(() => document.getElementById("reload").onclick());
    async function clickDuringRefresh(selector) {
      await page.hover(selector);
      await page.mouse.down();
      groups[1].members[0].latency_ms++;
      await refresh();
      await page.mouse.up();
    }
    await clickDuringRefresh(".nodeMap");
    assert.ok(await page.isVisible("#studio"), "refresh swallowed the open-canvas click");
    await responsive("editor");
    assert.equal(await page.isDisabled("#save"), true);
    assert.equal(await page.isVisible("#changeCount"), false);
    await checkToolbar("画布操作", ["撤销", "重做", "检查变更"]);
    await checkToolbar("落地操作", ["编辑入口", "移除分支"]);
    const currentNode = '.poolNode[aria-current="true"] span';
    assert.equal(await text(currentNode), "香港 01");
    // Restoring a saved entry in the pool must cancel its draft removal,
    // including the original public transport and position in the group.
    const savedEntry = groups[0].members[1];
    Object.assign(savedEntry, { priority: 5, mode: "public" });
    await refresh();
    await click('[data-disconnect="0"]');
    await click('[data-pool="1"]');
    assert.equal(await page.isDisabled("#save"), true, "restoring an entry left a phantom change");
    assert.match(await page.locator("#props .choice").first().innerText(), /广州联通.*公网 TCP/s);
    // Adding another branch cannot implicitly restart a paused or retiring member.
    for (const state of [{ enabled: false }, { enabled: true, removing: true }]) {
      Object.assign(savedEntry, state);
      await refresh();
      await click("#add");
      await click('[data-peer="u4"]');
      assert.equal(await page.getAttribute('[data-pool="1"]', "aria-pressed"), "false");
      assert.equal(await page.getAttribute('[data-pool="0"]', "aria-pressed"), "true");
      await click("#undo");
    }
    Object.assign(savedEntry, { priority: 11, mode: "wireguard", removing: false });
    await refresh();
    assert.equal(writes.length, 0);
    await clickDuringRefresh('[data-pool="0"]');
    assert.equal(await text(currentNode), "深圳电信");
    groups[0].canvas_version = "v1a";
    await refresh();
    assert.equal(await text("#props .props-title"), "深圳电信");
    await clickDuringRefresh('[data-focus="1"]');
    assert.equal(await text(currentNode), "东京 01");
    // Keep the selected branch both across a config update and across port reordering.
    groups[0].canvas_version = "v1";
    await refresh();
    assert.equal(await text(currentNode), "东京 01");
    for (const port of [18445, 18443]) {
      groups[0].entry_port = port;
      await refresh();
      assert.equal(await text(currentNode), "东京 01");
    }
    await click('[data-pool="2"]');
    assert.equal(await text(currentNode), "香港 01");
    for (let i = 0; i < 4; i++) await click("#minus");
    assert.equal(await text("#size"), "60%");
    assert.equal(await page.isDisabled("#minus"), true);
    await click("#size");
    assert.equal(await text("#size"), "100%");
    assert.equal(await page.isEnabled("#minus"), true);
    await click("#plus");
    assert.equal(await text("#size"), "110%");
    await click("#fit");
    assert.equal(await text("#size"), "100%");
    assert.equal(writes.length, 0);
    assert.equal(await text("#liveTotal"), "108 Mbps");
    assert.equal(await text("#latency"), "18");
    assert.equal(await page.locator(".packet").count(), 2);
    assert.equal(await page.locator("#pool img").count(), 0);
    assert.equal(await page.locator("#speedGraph circle").count(), 1);
    assert.equal(await page.isVisible("#speedGraph"), false);
    groups[0].members[0].sampled_at += 10000;
    groups[0].members[0].latency_ms = 171;
    await click("#reload");
    await page.waitForSelector("#latency.highLag");
    assert.equal(await text("#latency"), "171");
    assert.equal(await page.isVisible("#speedGraph"), true);
    assert.match(await page.locator("#latencyGraph path").last().getAttribute("d"), /^M[0-9.]+ [0-9.]+L118/);
    // Strategy & DDNS live inline inside the canvas inspector (collapsed by default).
    assert.equal(await page.locator("#branchPolicy").evaluate((el) => el.open), false);
    await click("#branchPolicy summary");
    await page.selectOption("#propStrategy", "lowest_latency");
    await refresh();
    assert.equal(await page.inputValue("#propStrategy"), "lowest_latency", "open policy panel must survive polling");
    await page.fill("#propDDNSDomain", "draft.example.org");
    await resize(375);
    await resize(1280);
    assert.equal(await page.inputValue("#propDDNSDomain"), "draft.example.org");
    assert.equal(await page.inputValue("#propStrategy"), "lowest_latency");
    await page.route("**/api/dns-providers", (route) => {
      providers.push({ id: "dns-2", name: "备用 CF", provider: "cloudflare", secret_configured: true });
      return route.fulfill({ json: { saved: true } });
    });
    await click("#propManageDNS");
    await click("#pfNewBtn");
    await page.fill("#pfDNSName", "备用 CF");
    await page.fill("#pfDNSKeySecret", "fixture");
    await click("#pfDNSSubmit");
    await page.waitForSelector('#pfDNSList :text("备用 CF")');
    await click("#pfClose");
    await page.waitForSelector('#propDDNSProvider option[value="id:dns-2"]', { state: "attached" });
    assert.equal(await page.inputValue("#propDDNSDomain"), "draft.example.org");
    assert.equal(await page.inputValue("#propDDNSProvider"), "legacy:cloudflare");
    await page.selectOption("#propDDNSProvider", "id:dns-2");
    await click("#propPolicySave");
    await page.waitForFunction(() => document.querySelector("#props .specChips")?.textContent.includes("最低延迟优先"));
    assert.equal(writes.at(-1).body.ddns_provider_id, "dns-2");
    assert.equal(writes.pop().url, "/api/forward-groups/update");
    // Weighted strategy exposes inline per-entry weight controls inside the inspector.
    await page.selectOption("#propStrategy", "weighted");
    await click("#propPolicySave");
    await page.waitForSelector('[data-weight-id="g00"]');
    await page.fill('[data-weight-id="g00"]', "5");
    await page.locator('[data-weight-id="g00"]').dispatchEvent("change");
    await page.waitForFunction(() => document.querySelector('[data-weight-id="g00"]')?.value === "5");
    assert.deepEqual(writes.pop(), { url: "/api/forwards/update", body: { id: "g00", weight: 5 } });
    // Restore failover strategy for subsequent assertions.
    await page.selectOption("#propStrategy", "failover");
    await click("#propPolicySave");
    await page.waitForFunction(() => !document.querySelector('[data-weight-id="g00"]'));
    writes.splice(0);
    // Rename saved line directly from studio bar.
    await click("#renameLine");
    await page.fill("#renameInput", "粤港专线");
    await click("#ok");
    await page.waitForFunction(() => document.querySelector("#routes")?.selectedOptions[0]?.text === "粤港专线");
    assert.deepEqual(writes.pop(), { url: "/api/relay-canvas/rename", body: { id: "line", name: "粤港专线" } });
    // Restore original name.
    await click("#renameLine");
    await page.fill("#renameInput", "华南专线");
    await click("#ok");
    await page.waitForFunction(() => document.querySelector("#routes")?.selectedOptions[0]?.text === "华南专线");
    writes.splice(0);
    // Priority reorder ↑/↓ directly inside canvas inspector.
    await page.locator('#props .choice').nth(1).locator('button[data-move="-1"]').click();
    await page.waitForFunction(() => document.querySelector("#props .choice .name")?.textContent.includes("广州联通"));
    assert.deepEqual(writes.splice(0), [{
      url: "/api/forwards/reorder", body: { group_id: "g0", version: "v1", ids: ["g01", "g00"] },
    }]);
    await page.locator('#props .choice').nth(1).locator('button[data-move="-1"]').click();
    await page.waitForFunction(() => document.querySelector("#props .choice .name")?.textContent.includes("深圳电信"));
    writes.splice(0);
    await click("#pause");
    assert.equal(await page.getAttribute("#pause", "aria-pressed"), "true");
    assert.equal(await page.getAttribute("#pause", "title"), "恢复动画");
    assert.equal(await page.locator(".packet").count(), 0);
    await click("#pause");
    assert.equal(await page.getAttribute("#pause", "aria-pressed"), "false");
    assert.equal(await page.locator(".packet").count(), 2);
    await click("[data-switch]");
    assert.match(await text("#fields"), /立即/);
    assert.match(await text("#fields"), /DDNS/);
    await click("#cancel");
    assert.equal(writes.length, 0);
    await click("[data-switch]");
    await click("#ok");
    await page.waitForSelector("#dialog", { state: "hidden" });
    assert.deepEqual(writes[0], {
      url: "/api/forward-groups/switch",
      body: { group_id: "g0", route_id: "g01" },
    });
    assert.equal(await text("#latency"), "28");
    assert.equal(await text("#speed"), "0");
    const from = await page.locator("[data-key=e1] .jack").boundingBox(),
      to = await page.locator("[data-key=d1]").boundingBox();
    await page.mouse.move(from.x + 12, from.y + 12);
    await page.mouse.down();
    await page.mouse.move(to.x + 30, to.y + 30, { steps: 8 });
    await page.mouse.up();
    // Dropping a wire onto a landing connects immediately without popping a blocking form.
    assert.equal(await page.isVisible("#dialog[open]"), false);
    assert.equal(await page.locator("path.hit").count(), 4);
    assert.equal(await page.isVisible("#applyBar"), true, "editing a saved line must show inline Apply CTA");
    assert.match(await text("#applyBar"), /应用变更（1）/);
    await click("#undo");
    assert.equal(await page.locator("path.hit").count(), 3);
    assert.equal(await page.isVisible("#applyBar"), false);
    await click("#redo");
    await click("#applyBar");
    await page.waitForSelector("#dialog[open] .change");
    await responsive("branch");
    assert.equal(await page.locator(".change").count(), 1);
    await click("#cancel");
    await page.reload();
    await click(".nodeMap");
    await click('[data-pool="3"]');
    await click("#save");
    await click("#ok");
    await page.waitForSelector("#error:not(:empty)");
    assert.equal(await page.locator("#dialog img").count(), 0);
    assert.deepEqual(writes.at(-1).body.changes, [
      {
        id: "g1",
        version: "v1",
        peer_uuid: "u3",
        protocol: "reality",
        port: 18444,
        entries: [
          { uuid: "u0", mode: "wireguard" },
          { uuid: "u1", mode: "wireguard" },
        ],
        delete: false,
      },
    ]);
    reject = false;
    await click("#ok");
    await page.waitForSelector("#save:disabled");
    assert.equal(await text(currentNode), "东京 01", "applying changes reset the selected branch");
    await click('[data-pool="2"]');
    delete groups[0].members[1].throughput_bps;
    await click("#reload");
    await page.waitForFunction(() => document.getElementById("speed").textContent === "—");
    assert.equal(await text("#latency"), "28");
    offline = true;
    await clickDuringRefresh('[data-pool="0"]');
    assert.ok(await page.isVisible("#note.error"), "a held press must not hide refresh failures");
    assert.equal(await text(currentNode), "深圳电信");
    await click('[data-pool="2"]');
    await click("#reload");
    await page.waitForSelector("#note.error");
    assert.equal(await page.locator(".packet").count(), 0);
    offline = false;
    await click("#reload");
    await page.waitForSelector("#note", { state: "hidden" });
    await click("[data-manage-entries]");
    assert.match(await text('.opt[data-entry-uuid="u2"] small'), /当前落地/);
    await click("#cancel");
    await click("[data-edit]");
    await page.uncheck('.opt input[value="0"]');
    await click("#ok");
    groups[0].canvas_version = "v2";
    await click("#reload");
    await page.waitForFunction(() => document.getElementById("state").textContent === "配置已变更");
    await click("#save");
    assert.match(await text("#note"), /服务器配置已变更/);
    assert.equal(await page.isVisible("#dialog"), false);
    await click("#discard");
    await click("#ok");
    await click("#back");
    // Only one destination picker, with no preliminary configuration form.
    await page.press("#create", "Enter");
    await page.waitForSelector("#studio.start #pool");
    assert.equal(await page.isVisible("#dialog[open]"), false);
    assert.equal(await page.isVisible("#add"), false);
    assert.equal(await page.locator("[data-peer]").count(), nodes.length);
    await responsive("choose");
    await resize(320);
    await click('[data-peer="u2"]');
    assert.equal(await page.isVisible('#pool [data-pool="0"]'), true);
    assert.equal(await page.isDisabled("#save"), true);
    assert.equal(await page.locator('[data-pool="2"]').count(), 0);
    await click('[data-pool="0"]');
    await click('[data-pool="1"]');
    assert.equal(await page.locator('[aria-pressed="true"][data-pool]').count(), 2);
    assert.match(await text('[data-pool="1"]'), /备用/);
    await click("#reviewDraft");
    assert.match(await text("#fields"), /主用 · 深圳电信.*备用 1 · 广州联通/);
    await click("#cancel");
    await page.focus("#draftName");
    await resize(320, 540);
    assert.equal(await page.evaluate(() => document.activeElement.id), "draftName", "keyboard resize lost focus");
    await resize(320);
    await click('[data-promote="1"]');
    assert.match(await text('[data-pool="1"]'), /主用/);
    await click("#replacePeer");
    assert.equal(await page.isDisabled("#save"), true);
    await page.keyboard.press("Escape");
    assert.equal(await text("#currentPeer"), "香港 01");
    await click("#replacePeer");
    await click('[data-peer="u3"]');
    assert.equal(await text("#currentPeer"), "东京 01");
    assert.equal(await page.locator("path.hit").count(), 2);
    assert.match(await text('[data-pool="1"]'), /主用/);
    await click("#undo");
    assert.equal(await text("#currentPeer"), "香港 01");
    assert.equal(await page.inputValue("#draftName"), "香港 01 专线");
    await click("#undo");
    assert.match(await text('[data-pool="0"]'), /主用/);
    await resize(1280);
    await click('[data-pool="0"]');
    assert.match(await text('[data-pool="1"]'), /主用/);
    await click('[data-pool="1"]');
    await click('[data-pool="1"]');
    assert.equal(await page.locator("path.hit").count(), 1);
    await page.fill("#draftName", "香港专线");
    assert.equal(await page.isVisible("#propPort"), false);
    await click("#draftSettings summary");
    await page.fill("#propPort", "18443");
    await page.locator("#propPort").dispatchEvent("change");
    assert.match(await text("#note"), /占用/);
    await page.fill("#propPort", "24443");
    await click('[data-toggle-mode="0"]');
    assert.match(await text('[data-toggle-mode="0"]'), /公网 TCP/);
    assert.equal(await page.inputValue("#propPort"), "24443");
    await click("#add");
    await click("#cancelPick");
    assert.equal(await page.locator(".node.to").count(), 1);
    await click("#add");
    await click('[data-peer="u4"]');
    assert.equal(await page.isVisible("#dialog[open]"), false);
    assert.equal(await page.locator("path.hit").count(), 2);
    assert.match(await text('[data-pool="1"]'), /主用/);
    assert.match(await text('[data-toggle-mode="0"]'), /WireGuard/);
    assert.equal(await page.inputValue("#draftName"), "香港专线");
    await responsive("draft");
    assert.equal(await page.isVisible("#warning.pending"), true);
    assert.equal(await page.isEnabled("#save"), true);
    await checkToolbar("画布操作", ["撤销", "重做", "检查变更（2 项）"]);
    assert.equal(await text("#changeCount"), "2");
    const draftID = await page.inputValue("#routes");
    await page.selectOption("#routes", "line");
    assert.equal(await text("#state"), "已配置");
    assert.equal(await page.locator(".packet").count(), 2);
    await page.selectOption("#routes", draftID);
    assert.equal(await text("#state"), "待应用");
    assert.equal(await page.locator(".packet").count(), 0);
    await click("#save");
    assert.equal(await page.locator(".change").count(), 2);
    await click("#cancel");
    await click("#discard");
    await click("#ok");
    await page.waitForSelector("#library");
    // A busy installation with six entries feeding six destinations on a second canvas.
    for (let i = 5; i < 17; i++)
      nodes.push({ ...nodes[0], uuid: "u" + i, name: "跨区域长名称".repeat(9) + i, role: i < 11 ? 1 : 2 });
    const longName = "华南多落地线路".repeat(8) + '"><img src=x onerror=alert(1)>';
    for (let i = 9; i < 15; i++) {
      const g = group(i, [5, 6, 7, 8, 9, 10]);
      g.canvas_id = "large";
      g.canvas_name = longName;
      g.name = "调度组 " + i;
      groups.push(g);
    }
    await click("#reload");
    await page.waitForSelector(".librow:nth-child(2)");
    assert.equal(await page.locator(".branchItem").count(), 0);
    await page.hover(".librow:nth-child(2) h3");
    await page.waitForSelector("#tip");
    assert.equal(await text("#tip"), longName);
    assert.equal(await page.locator("main img").count(), 0);
    await click(".libToggle");
    await click(".librow:nth-child(2) .libToggle");
    assert.equal(await page.locator(".branchItem").count(), 8);
    await responsive("expanded");
    for (const width of [1280, 960, 728]) {
      await resize(width);
      const positions = await page
        .locator(".pillPrimary")
        .evaluateAll((els) => els.map((el) => el.getBoundingClientRect().left));
      assert.ok(Math.max(...positions) - Math.min(...positions) < 1, "unaligned primary column");
    }
    groups.at(-1).members[0].latency_ms = 201;
    await click("#reload");
    await page.waitForSelector(".branchLag.highLag");
    assert.equal(await page.locator('.libToggle[aria-expanded="true"]').count(), 2);
    await click('.librow:nth-child(2) [data-branch="5"]');
    assert.equal(await page.inputValue("#routes"), "large");
    assert.equal(await page.locator(".node.to.selected").getAttribute("data-key"), "d5");
    assert.equal(await page.locator("path.hit").count(), 36);
    await responsive("dense");
    const scroll = await page.locator("#props .branchDetail").evaluate((el) => {
      el.scrollTop = el.scrollHeight;
      return el.scrollTop;
    });
    assert.ok(scroll > 0);
    groups.at(-1).members[0].latency_ms = 217;
    await click("#reload");
    await page.waitForFunction(() => document.getElementById("latency").textContent === "217");
    assert.equal(await page.locator("#props .branchDetail").evaluate((el) => el.scrollTop), scroll);
    await click("#back");
    await click("#pfOpen");
    await page.waitForSelector(".pf-dns-card");
    for (const width of [1280, 375, 320]) {
      await resize(width, 760);
      if (process.env.CANVAS_SHOTS)
        await page.screenshot({
          path: path.join(process.env.CANVAS_SHOTS, "advanced" + width + ".png"),
          animations: "disabled",
        });
      const overflow = await page.evaluate(() => {
        const card = document.querySelector(".pf-modal-card");
        return card.scrollWidth - card.clientWidth;
      });
      assert.ok(overflow <= 1, "DNS & ops modal overflowed at " + width);
    }
    await click("#pfClose");

    // Onboarding readiness checklist, aligned #note banner, flexible same-group roles, non-VLESS TCP protocols, and ?node= deep-link.
    groups.length = 0;
    nodes.length = 0;
    nodes.push({ uuid: "solo", name: "香港 01", role: 1, protocols: [], binding_status: "bound" });
    await click("#reload");
    await page.waitForSelector(".readyList");
    assert.equal(await page.isDisabled("#create"), true, "create must stay disabled when prerequisites are unmet");
    assert.equal(await page.locator(".readyItem").count(), 2);
    assert.equal(await page.locator(".readyItem.isDone").count(), 0);
    assert.equal(await page.locator(".emptyAction").getAttribute("href"), "/");
    // Error notice must align with the 1120px library container instead of spanning full viewport.
    offline = true;
    await click("#reload");
    await page.waitForSelector("#note.error");
    await resize(1280);
    const aligned = await page.evaluate(() => {
      const note = document.getElementById("note").getBoundingClientRect();
      const lib = document.getElementById("library").getBoundingClientRect();
      return Math.abs(note.left - lib.left) <= 1 && Math.abs(note.right - lib.right) <= 1;
    });
    assert.equal(aligned, true, "#note banner must align with #library width");
    offline = false;
    await click("#reload");
    await page.waitForSelector("#note", { state: "hidden" });
    for (const width of [1280, 375, 320]) {
      await resize(width);
      const ov = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(ov <= 1, "readiness checklist overflowed at " + width);
      if (process.env.CANVAS_SHOTS && (width === 1280 || width === 375))
        await page.screenshot({
          path: path.join(process.env.CANVAS_SHOTS, "readiness" + width + ".png"),
          animations: "disabled",
          fullPage: true,
        });
    }
    await resize(1280);

    // Only eligible pairs unlock creation. No silent fallback to public mode.
    nodes.splice(0, nodes.length,
      { uuid: "a", name: "甲", role: 2, protocols: ["ss"], binding_status: "unbound", can_enter: false, can_public: true, ipv4: "198.51.100.1" },
      { uuid: "b", name: "乙", role: 2, protocols: [], binding_status: "unbound", can_enter: false, can_public: true, ipv4: "198.51.100.2" },
    );
    await page.reload();
    await page.waitForSelector(".readyList");
    assert.equal(await page.isDisabled("#create"), true);
    nodes[1].binding_status = "bound";
    nodes[1].can_enter = true;
    nodes[0].ipv4 = nodes[1].ipv4;
    await page.reload();
    await page.waitForSelector(".readyList");
    assert.equal(await page.isDisabled("#create"), true);
    nodes[0].ipv4 = "198.51.100.1";
    await page.reload();
    await click("#create");
    await click('[data-pool="0"]');
    assert.match(await text("#fields"), /公网 TCP/);
    await click("#cancel");
    assert.equal(await page.locator(".node.to").count(), 0);
    await click('[data-pool="0"]');
    await click("#ok");
    assert.equal(await page.locator("path.hit").count(), 1);
    assert.match(await text("#props"), /公网 TCP/);
    await click("#discard");
    await click("#ok");
    for (const role of [1, 2]) {
      nodes.forEach((n) => Object.assign(n, { role, can_enter: true, binding_status: "bound" }));
      nodes[1].protocols = role === 2 ? ["ss"] : [];
      await page.reload();
      await click("#create");
      await click('[data-pool="0"]');
      assert.equal(await text("#summary"), "1 入 · 1 落");
      assert.equal(await page.getAttribute('[data-pool="1"]', "aria-pressed"), "true");
      await click('[data-pool="1"]');
      assert.equal(await page.isDisabled("#save"), true);
      await click('[data-pool="1"]');
      assert.equal(await page.locator("path.hit").count(), 1);
      await click("#discard");
      await click("#ok");
    }

    // A long, filtered list must clear the search when switching from destinations to entries.
    for (let i = 2; i <= 9; i++)
      nodes.push({ ...nodes[0], uuid: "extra" + i, name: "测试 " + i, reserved_ports: [18443, 18444] });
    await page.reload();
    await click("#create");
    await page.fill("#search", "测试 9");
    assert.equal(await page.locator("[data-peer]").count(), 1);
    await click('[data-peer="extra9"]');
    assert.equal(await page.inputValue("#search"), "");
    await page.fill("#search", "测试 8");
    await click('[data-pool="8"]');
    assert.equal(await page.inputValue("#propPort"), "18445");
    await click("#replacePeer");
    assert.equal(await page.inputValue("#search"), "");
    await click('[data-peer="extra7"]');
    assert.equal(await page.inputValue("#propPort"), "18445");
    assert.equal(await page.getAttribute('[data-pool="8"]', "aria-pressed"), "true");
    await click("#discard");
    await click("#ok");

    // Two direct-group (role: 1) nodes with non-VLESS TCP protocols can connect directly via ?node= deep-link.
    nodes.length = 0;
    nodes.push(
      { uuid: "direct-a", name: "深圳入口", can_enter: true, role: 1, protocols: [], binding_status: "bound" },
      { uuid: "direct-b", name: "日本节点", can_enter: true, role: 1, protocols: ["trojan", "ss", "vmess_ws"], binding_status: "bound" },
    );
    await page.goto("https://panel.test/relays?node=direct-a");
    await page.waitForSelector("#studio:not([hidden])");
    assert.equal(await page.locator('.node.from').count(), 1, "?node= must pre-stage the node on a new canvas");
    assert.equal(await page.locator('[data-peer="direct-b"]').count(), 1, "role:1 node with TCP protocols must appear in quick picks");
    // Clicking the second role:1 node in #pool wires direct-a -> direct-b automatically.
    await click('[data-pool="1"]');
    assert.equal(await page.locator("path.hit").count(), 1, "two role:1 nodes must wire in two clicks");
    await click("#draftSettings summary");
    assert.equal(await page.inputValue("#propProto"), "trojan");
    await page.selectOption("#propProto", "ss");
    assert.equal(await page.inputValue("#propProto"), "ss");
    if (process.env.CANVAS_SHOTS)
      await page.screenshot({
        path: path.join(process.env.CANVAS_SHOTS, "flexible-canvas1280.png"),
        animations: "disabled",
        fullPage: true,
      });
    assert.equal(await page.locator('[data-pool="1"]').count(), 0, "landing cannot be its own entry");
    assert.equal(await page.getAttribute('[data-pool="0"]', "aria-pressed"), "true");
    await click("#discard");
    await click("#ok");

    // Deep-link ?node= on a direct-group (role: 1) node that ALSO has TCP protocols must still stage it as entry, not landing.
    nodes[0].protocols = ["reality"];
    await page.goto("https://panel.test/relays?node=direct-a");
    await page.waitForSelector("#studio.start #pool");
    assert.match(await text("#poolHint"), /入口 · 深圳入口/);
    assert.equal(await page.locator('[data-peer="direct-b"]').count(), 1);
    assert.equal(await page.locator('[data-peer="direct-a"]').count(), 0);
    await click("#back");

    // Newly applied syncing routes ("等待 Agent 确认") must render amber pending status instead of alarming red errors.
    groups.length = 0;
    groups.push({
      id: "g-sync",
      name: "日本节点 调度组",
      peer_name: "日本节点",
      healthy_count: 0,
      total_count: 1,
      canvas_id: "sync-line",
      canvas_version: "v1",
      canvas_name: "日本专线",
      protocol: "ss",
      peer_uuid: "direct-b",
      entry_port: 18443,
      strategy: "failover",
      members: [
        {
          id: "g-sync-0",
          group_id: "g-sync",
          entry_uuid: "direct-a",
          entry_name: "深圳入口",
          peer_uuid: "direct-b",
          protocol: "ss",
          entry_port: 18443,
          enabled: true,
          healthy: false,
          status: "等待 Agent 确认",
          priority: 10,
          mode: "wireguard",
          is_group_active: false,
          latency_ms: 0,
          sampled_at: 0,
        },
      ],
    });
    await page.goto("https://panel.test/relays");
    await page.waitForSelector(".librow");
    assert.match(await text(".librow .badge"), /同步中/);
    assert.equal(await page.locator(".librow .badge.wait").count(), 1);
    assert.equal(await page.locator(".librow .badge.down").count(), 0);
    await click(".nodeMap");
    await page.waitForSelector("#studio:not([hidden])");
    assert.equal(await page.isVisible("#warning.pending"), true, "syncing branch must show amber pending banner, not red error");
    assert.match(await text("#warning"), /正在下发配置/);
    assert.equal(await page.locator('.node.from[data-health="pending"]').count(), 1);
    assert.equal(await page.locator('.node.from .rolePill.isNew').count(), 1);
    assert.equal(await page.locator('.node.from .rolePill.isDown').count(), 0);
    if (process.env.CANVAS_SHOTS)
      await page.screenshot({
        path: path.join(process.env.CANVAS_SHOTS, "syncing1280.png"),
        animations: "disabled",
        fullPage: true,
      });
    // Single-branch saved line exposes a direct delete action on the toolbar.
    assert.equal(await page.getAttribute("#remove", "aria-label"), "删除线路");
    await click("#remove");
    await page.waitForSelector("#dialog[open]");
    await click("#ok");
    await page.waitForSelector("#library:not([hidden])");
    assert.equal(writes.at(-1).url, "/api/forward-groups/delete");

    assert.deepEqual(errors, []);
    console.log(
      "PASS: live telemetry, switch confirmation, canvas editing, atomic payload, drafts and responsive layouts",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

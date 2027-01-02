// Exercise the assembled dashboard with local assets and synthetic data only.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const read = name => fs.readFileSync(path.join(__dirname, "../templates", name), "utf8");
const nodes = ["深圳电信", "上海联通", "香港 01", "东京 01", "新加坡 02"].map((name, i) => ({
  name, install_id: "mock-install-" + i, uuid: "node-" + i, routing_type: i < 2 ? 1 : 2, ipv4: "192.0.2." + (i + 1),
  links: { reality: "vless://test@192.0.2.1:443", ...(i % 2 ? { hy2: "hy2://test@192.0.2.1" } : {}) },
  link_ports: { reality: 443 }, disabled_links: [],
}));
const landing = nodes.slice(2);
const points = [2,5,4,8,3,7,10,6,9,5,4,7].map((n,i) => ({
  label: String(i + 1).padStart(2,"0") + ":00", up_bytes:n*2e8, down_bytes:n*3e8, total_bytes:n*5e8,
}));
const boot = {
  nodes: { direct_nodes: nodes.slice(0,2), land_nodes: landing, wg_pairs:{} },
  traffic: {
    landing_nodes: landing, selected_node_uuid: landing[0].uuid, bar_points: points, line_points: points,
    rank: {items: landing.map((n,i) => ({...n, traffic_up: (3-i)*4e9, traffic_down: (3-i)*5e9, total_bytes: (3-i)*9e9}))},
  },
};
const values = {Title:"WireArc", Version:"v1.0.0", "Stats.Direct":2, "Stats.Total":5, "Stats.Landing":3, "Stats.Blocked":0};
const renderComponents = name => read(name)
  .replace(/{{template\s+"([^"]+)" .}}/g, (_, name) => renderComponents("components/" + name)
    .replace(/{{define[^}]+}}/, "").replace(/{{end}}\s*$/, "").replace("{{.Protocols}}", '["reality","hy2","ss"]'));
const dashboard = renderComponents("index.html")
  .replace(/{{if .BootstrapJSON}}.*?{{end}}/, () => JSON.stringify(boot))
  .replace(/{{if .ProtoStats}}([\s\S]*?){{else}}[\s\S]*?{{end}}/, "$1")
  .replace(/{{range .ProtoStats}}([\s\S]*?){{end}}/, (_, item) =>
    [["Reality",5],["Hy2",2]].map(([name,n]) => item.replace("{{.Name}}",name).replace("{{.Count}}",n)).join(""))
  .replace(/{{\.([\w.]+)}}/g, (_, key) => values[key]);
// A long unbroken name and multiple link types must leave node actions accessible.
const dense = structuredClone(boot);
const longName = "Hong-Kong-Premium-".repeat(6);
dense.traffic.rank.items[0].name = longName;
dense.traffic.landing_nodes[0].name = longName;
dense.nodes.land_nodes[0].links = {reality:"test", hy2:"test", shadowsocks:"test", tuic:"test", vmess:"test"};
dense.nodes.land_nodes[0].ipv6 = "2001:db8::1";
const denseDashboard = dashboard.replace(JSON.stringify(boot), () => JSON.stringify(dense));
const login = renderComponents("login.html").replace(/{{if .Error}}[\s\S]*?{{end}}/,"");
(async () => {
  const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {channel:"chrome"});
  try {
    let page = await browser.newPage({reducedMotion:"reduce"});
    const errors = [];
    let liveSocket;
    async function setup(page) {
      page.setDefaultTimeout(4000);
      page.on("pageerror", e => errors.push(e.message));
      await page.addInitScript(() => {
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            queueMicrotask(() => this.dispatchEvent(new MessageEvent("logs", {
              data:JSON.stringify({status:"success", logs:[]}),
            })));
          }
          close() {}
        };
      });
      await page.routeWebSocket("**/api/traffic/live", ws => { liveSocket = ws; });
      await page.route("**/*", route => {
        const {pathname, origin} = new URL(route.request().url());
        if (origin !== "https://panel.test") return route.abort();
        if (pathname === "/dense") return route.fulfill({contentType:"text/html",body:denseDashboard});
        if (pathname === "/" || pathname === "/login")
          return route.fulfill({contentType:"text/html", body:pathname === "/" ? dashboard : login});
        if (pathname.startsWith("/assets/vendor/"))
          return route.fulfill({path:path.join(__dirname,"../internal/webassets/vendor",path.basename(pathname)),contentType:"text/javascript"});
        if (pathname === "/api/node/agent/enrollment") return route.fulfill({json:{token:"mock-token"}});
        if (pathname === "/api/get-settings") return route.fulfill({json:{status:"success", data:{
            sub_token:"test-only", sub_custom_name:"WireArc", panel_url:"https://panel.test",
        }}});
        if (pathname === "/api/node/wg/options") return route.fulfill({json:{status:"success", data:{
            ready:true, pair:null, peers:[], readiness:{ready:true,bound:true,checks:[],role:"entry"},
        }}});
        if (pathname === "/api/traffic/consumption-rank") {
          const date = new URL(route.request().url()).searchParams.get("date");
          return route.fulfill({json:{status:"success", rank:{generated_at:date, items:[
            {...landing[0], traffic_up:1e9, traffic_down:0, total_bytes:1e9},
          ]}}});
        }
        if (pathname === "/api/custom-rules/get") return route.fulfill({json:{status:"success",data:{
          proxy:[{id:"a", name:"策略 A", content:""}, {id:"b", name:"策略 B", content:""}],
        }}});
        if (pathname === "/api/get-nodes") return route.fulfill({json:{status:"success",data:boot.nodes}});
        return route.fulfill({json:{status:"success",data:{},nodes:[],groups:[],routes:[],items:[],points:[]}});
      });
    }
    await setup(page);
    const capture = async (view, width, fullPage = false) => {
      await page.mouse.move(0,0);
      await page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))));
      await page.evaluate(() => Promise.all(document.getAnimations()
        .filter(a => a.effect.getTiming().iterations === 1).map(a => a.finished.catch(() => {}))));
      if (process.env.PANEL_SHOTS) await page.screenshot({
        path:path.join(process.env.PANEL_SHOTS, view + width + ".png"), fullPage, animations:"disabled",
      });
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      assert.ok(overflow <= 1, view + width + " overflow: " + overflow);
    };
    async function checkBrandAlignment(width) {
      const [mark, heading, tabs] = await Promise.all([
        page.locator(".wa-brand svg").boundingBox(),
        page.locator(".wa-overview-card .card-title").boundingBox(),
        page.locator(".wa-top-tabs").boundingBox(),
      ]);
      assert.ok(Math.abs(mark.x - heading.x) < 1, "logo aligns with overview heading at " + width);
      assert.ok(Math.abs(mark.y + mark.height / 2 - tabs.y - tabs.height / 2) < 1, "logo vertically centered at " + width);
      assert.ok(mark.x + mark.width + 4 <= tabs.x, "logo separated from navigation at " + width);
    }
    // Check tablet breakpoints with both icon-only and full text navigation.
    await page.goto("https://panel.test/");
    for (const width of [521,769,800,801,961,1181]) {
      await page.setViewportSize({width,height:900});
      await checkBrandAlignment(width);
      await page.click(".user-btn");
      const right = await page.locator(".dropdown-content").evaluate(el => el.getBoundingClientRect().right);
      assert.ok(right <= width + 1, "account menu "+width);
      assert.ok(await page.locator(".top-navbar-inner").evaluate(e=>e.scrollWidth<=e.clientWidth+1), "navbar "+width);
    }
    for (const width of [1280,375,320]) {
      if (width === 375) {
        await page.close();
        page = await browser.newPage({reducedMotion:"reduce", hasTouch:true});
        await setup(page);
      }
      await page.setViewportSize({width,height:900});
      await page.goto("https://panel.test/");
      await page.waitForSelector(".node-item");
      await capture("panel",width,true);
      await checkBrandAlignment(width);
      const brand = page.getByRole("link", {name:"WireArc 首页"});
      assert.equal(await brand.getAttribute("href"), "/");
      const mark = brand.locator("svg");
      assert.ok(await mark.isVisible());
      const icon = await page.locator('link[rel="icon"]').getAttribute("href");
      assert.match(icon, /^data:image\/svg\+xml,/);
      // All three uses share the original image, framing and display contrast.
      const logoShape = svg => {
        const image = svg.querySelector("image");
        return [svg.getAttribute("viewBox"), image.getAttribute("href"), image.getAttribute("style")];
      };
      const shape = await mark.evaluate(logoShape);
      assert.equal(shape[0], "24 17 182 182");
      assert.ok(shape[1].startsWith("data:image/png;base64,iVBOR"));
      const faviconShape = await page.evaluate(async () => {
        const url = document.querySelector('link[rel="icon"]').href;
        const img = new Image();
        img.src = url;
        await img.decode();
        const canvas = document.createElement("canvas");
        canvas.width = canvas.height = 16;
        const ctx = canvas.getContext("2d");
        ctx.fillStyle = "#fff";
        ctx.fillRect(0, 0, 16, 16);
        ctx.drawImage(img, 0, 0, 16, 16);
        const pixels = ctx.getImageData(0, 0, 16, 16).data;
        if (!pixels.some((value,i)=>i%4===0 && value < 150)) throw Error("Blank favicon");
        const xml = decodeURIComponent(url.slice(url.indexOf(",") + 1));
        const svg = new DOMParser().parseFromString(xml, "image/svg+xml").documentElement;
        const image = svg.querySelector("image");
        return [svg.getAttribute("viewBox"), image.getAttribute("href"), image.getAttribute("style")];
      });
      assert.deepEqual(faviconShape, shape);
      assert.equal(await page.locator(".wa-top-pill-tab").count(),4);
      assert.equal(await page.locator(".wa-top-tabs a").getAttribute("href"),"/relays");
      assert.equal(await page.locator("#pfOpen").getAttribute("href"),"/relays");
      assert.equal(await page.locator('a[href="/relays"]').count(), 1);
      assert.equal(await page.locator('[onclick="openAddNodeModal()"]').count(), 1);
      assert.equal(await page.locator('[onclick="openSubLinksModal()"]').count(), 1);
      assert.equal(await page.locator("#waOnline").textContent(),"3");
      assert.equal(await page.locator("#waToday").textContent(),"50.3 GB");
      assert.equal(await page.locator("#waAlerts").textContent(),"0");
      assert.equal(await page.locator(".ts-selected-node.offline").count(),0);
      assert.equal(await page.locator(".node-status-label").first().textContent(),"待上报");
      assert.equal(await page.locator(".ts-live-rate span").count(),0);
      assert.ok(await page.locator(".ts-rank-bar").first().evaluate(e=>e.offsetHeight<=5 && !e.textContent.trim()));
      assert.equal(await page.locator(".ts-bar-hit").count(),points.length);
      assert.ok(await page.locator(".ip-tag").first().isVisible());
      for (const section of ["nodes","traffic","overview"]) {
        await page.click("[data-nav="+section+"]");
        assert.equal(await page.locator('.wa-top-pill-tab[aria-current="location"]').getAttribute("data-nav"),section);
      }
      assert.ok(await page.locator(".top-navbar-inner").evaluate(e=>e.scrollWidth<=e.clientWidth+1), "navbar "+width);
      const size = e => [e.offsetHeight,getComputedStyle(e).borderRadius];
      for (const action of await page.locator("#quickActionsCard .card-header a").all()) {
        assert.deepEqual(await action.evaluate(size),[30,"9px"]);
      }
      const firstRow = page.locator(".node-item").first();
      await page.mouse.move(0,0);
      assert.equal(await firstRow.locator(".wa-act-trash").isVisible(),false);
      if (width === 1280) {
        await firstRow.hover();
        assert.equal(await firstRow.locator(".wa-act-edit").isVisible(),true);
        await page.mouse.move(0,0);
      }
      await firstRow.locator(".node-actions-toggle").focus();
      await page.keyboard.press("Enter");
      await page.keyboard.press("Tab");
      assert.equal(await firstRow.locator(".wa-act-download").evaluate(e=>document.activeElement===e),true);
      await page.keyboard.press("Escape");
      assert.equal(await firstRow.locator(".wa-act-download").isVisible(),false);
      const modals = [
        ["password", "button.dropdown-item", "pwdModal", "closePwdModal"],
        ["script", ".wa-act-download", "installScriptModal", "closeScriptModal"],
        ["delete", ".wa-act-trash", "deleteModal", "closeDeleteModal"],
        ["add", ".wa-top-add-btn", "addNodeModal", "closeAddNodeModal"],
        ["edit", ".wa-act-edit", "editNodeModal", "closeEditModal"],
        ["settings", "#sysSettingsTriggerBtn", "systemSettingsModal", "closeSystemSettingsModal"],
        ["links", ".wa-btn-link", "subLinksModal", "closeSubLinksModal"],
        ["logs", "#mailLogBtn", "logViewerModal", "closeLogViewerModal"],
        ["rules", ".wa-tile-bolt", "customRulesModal", "closeCustomRulesModal"],
        ["global", ".wa-tile-cube", "globalSettingsModal", "closeGlobalSettingsModal"],
        ["airport", ".wa-tile-plane", "airportModal", "closeAirModal"],
        ["clash", ".wa-tile-sliders", "clashTemplateModal", "closeClashModal"],
        ["cf", ".wa-tile-cloud", "cfTunnelModal", "closeCFTunnelModal"],
        ["custom", '[data-modal-id="customNodesModal"]', "customNodesModal", "closeCustomNodesModal"],
      ];
      for (const [view, trigger, id, close] of modals) {
        if (view === "password") await page.click(".user-btn");
        if (["script","edit","delete"].includes(view)) {
          const toggle = firstRow.locator(".node-actions-toggle");
          if (width < 768) await toggle.tap();
          else await toggle.click();
        }
        await page.locator(trigger).first().click();
        const modal = page.locator("#" + id);
        await modal.waitFor({state:"visible"});
        const menu = {settings:".sys-nav-card",cf:".cft-nav-card",global:".proto-nav-card"}[view];
        if (menu && width <= 768) {
          if (!await modal.locator(menu+".mobile-expanded").count()) await modal.locator(menu).first().click();
          await modal.locator(menu+".mobile-expanded").waitFor();
        }
        if (view === "edit") assert.equal(await modal.locator(".protocol-card.expanded").count(),0);
        for (const button of await modal.locator('[class$="-footer"] > button:visible, .delete-modal-actions > button').all()) {
          assert.deepEqual(await button.evaluate(size),[34,"10px"],view+width);
        }
        if (view === "links") await page.waitForSelector("#currentSubLinkText", {state:"attached"});
        await capture(view,width);
        if (view === "rules") {
          await modal.locator("#rule_item_a .cr-rule-edit").click();
          await modal.locator("#name_input_a").fill("新名称");
          await modal.locator("#rule_item_b .cr-group-name-text").click();
          assert.equal(await modal.locator(".cr-rule-item.active").getAttribute("id"), "rule_item_b");
          assert.equal(await modal.locator("#name_disp_a .cr-group-name-text").innerText(), "新名称");
        }
        if (view === "settings") {
          const warning = modal.locator("#sysHttpWarning");
          for (const checked of [false,true,false]) {
            await modal.locator("#sys_force_http").evaluate((e, value)=>e.checked=value, checked);
            assert.equal(await warning.evaluate(e=>getComputedStyle(e).display !== "none"), checked);
          }
        }
        const overflow = await modal.evaluate(el =>
          [...el.querySelectorAll('[class$="-header"],[class$="-footer"],[class$="-body"],[class*="-modal-card"],[class*="mobile-inline-form"]')]
            .filter(x=>x.clientWidth && x.scrollWidth > x.clientWidth + 1)
            .map(x=>x.className+" "+x.scrollWidth+"/"+x.clientWidth));
        assert.deepEqual(overflow,[],view+width);
        assert.equal(await page.locator(".wa-dialog-overlay.is-open").count(),0,view+width);
        await page.evaluate(fn => window[fn](),close);
        await modal.waitFor({state:"hidden"});
      }
      if (width === 1280) {
        const sample = {node_uuid:"node-2", offline:false, tx_rate_bps:10240, total_tx_bytes:100e9, total_rx_bytes:50e9};
        liveSocket.send(JSON.stringify(sample));
        await page.waitForSelector(".ts-live-rate .tx");
        assert.equal(await page.locator(".ts-live-rate span").count(),1);
        assert.equal(await page.locator("#waToday").textContent(),"50.3 GB");
        liveSocket.send(JSON.stringify({...sample,total_tx_bytes:101e9}));
        await page.waitForFunction(()=>document.querySelector("#waToday").textContent==="51.2 GB");
        liveSocket.send(JSON.stringify({node_uuid:"node-0", offline:true}));
        await page.waitForFunction(()=>document.querySelector("#waAlerts").textContent==="1");
        await page.locator("#ts-rank-date-picker").evaluate(e => {
          e.value = "2020-01-01";
          e.dispatchEvent(new Event("change"));
        });
        await page.waitForFunction(()=>document.querySelector(".ts-rank-total").textContent==="0.93 GB");
        liveSocket.send(JSON.stringify({...sample,total_tx_bytes:102e9}));
        await page.waitForFunction(()=>document.querySelector("#waToday").textContent==="52.2 GB");
        assert.equal(await page.locator(".ts-rank-total").first().textContent(),"0.93 GB");
        const fixture = structuredClone(boot.nodes);
        fixture.direct_nodes[0].is_blocked = true;
        fixture.wg_pairs = {"node-1":{role:"entry",status:"failed"}, "node-2":{role:"landing",status:"failed"}};
        await page.evaluate(data=>applyNodesPayload(data),fixture);
        assert.equal(await page.locator("#waAlerts").textContent(),"2");
        await page.evaluate(()=>applyNodesPayload({direct_nodes:[], land_nodes:[]}));
        assert.equal(await page.locator("#waOnline").textContent(),"0");
      }
      await page.goto("https://panel.test/dense");
      const row = page.locator('.node-item[data-uuid="node-2"]');
      await row.waitFor();
      assert.equal(await row.locator(".proto-tag").count(),5);
      assert.equal(await row.locator(".ip-tag").count(),2);
      assert.equal(await page.locator("#ts-selected-node").getAttribute("title"),longName);
      for (const container of [row, page.locator(".ts-panel-header").first(),page.locator("#ts-selected-node")]) {
        assert.ok(await container.evaluate(el => el.scrollWidth <= el.clientWidth + 1),"dense layout "+width);
      }
      await row.locator(".node-actions-toggle").click();
      assert.ok(await row.locator(".wa-act-edit").isVisible());
      assert.equal(await row.locator(".wa-act-relay").getAttribute("href"), "/relays?node=node-2");
      assert.ok(await row.evaluate(el => el.scrollWidth <= el.clientWidth + 1), "node actions overflow " + width);
      await page.goto("https://panel.test/login");
      await capture("login",width);
      assert.equal(await page.locator(".input-group label:visible").count(), 2);
      assert.equal(await page.locator(".btn-submit").evaluate(e=>getComputedStyle(e).backgroundColor),"rgb(45, 45, 45)");
      assert.equal(await page.locator('link[rel="icon"]').getAttribute("href"), icon);
      assert.ok(await page.locator(".brand-logo svg").isVisible());
      assert.deepEqual(await page.locator(".brand-logo svg").evaluate(logoShape), shape);
    }
    assert.deepEqual(errors,[]);
    console.log("PASS: panel and login");
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exit(1)});

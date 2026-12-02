// Verify the upgraded port-forward / ForwardGroup DDNS modal UI layout, responsiveness,
// centered empty/loading states, AGENTS.md button geometry, default-collapsed drawers,
// plain-text error safety, and create/member/remove flows.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');

const root = path.resolve(__dirname, '..');
const rawIndex = fs.readFileSync(path.join(root, 'templates/index.html'), 'utf8');
const indexStyle = rawIndex.match(/<style>[\s\S]*?<\/style>/)[0];
const quickCardStart = rawIndex.indexOf('<div class="sub-card wa-tools-card" id="quickActionsCard">');
const quickCardEnd = rawIndex.indexOf('<div class="sub-card" id="node-manager-card">');
assert.ok(quickCardStart > 0 && quickCardEnd > quickCardStart, 'quickActionsCard markup must exist in index.html');
const quickCardMarkup = rawIndex.slice(quickCardStart, quickCardEnd).replace(/<\/div>\s*$/, '');
const rawModal = fs.readFileSync(path.join(root, 'templates/components/port_forward_modal.html'), 'utf8')
  .replace(/\{\{define[^}]*\}\}/g, '')
  .replace(/\{\{end\}\}/g, '');

const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
${indexStyle}
</head>
<body>
<main class="main-content">
  <div class="top-section-grid">
    <div class="sub-card"><div class="stats-grid"><div class="stat-item"><div class="stat-num">4</div><div class="stat-label">可用总数</div></div></div></div>
    ${quickCardMarkup}
  </div>
</main>
${rawModal}
<script>
window.__waConfirmCalls = [];
window.waConfirm = async (msg, opts) => {
  window.__waConfirmCalls.push({ msg, opts });
  return true;
};
</script>
</body>
</html>`;

(async () => {
  const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' });
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
    const pageErrors = [];
    page.on('pageerror', err => pageErrors.push(err.message));

    let groups = [];
    let routes = [];
    const nodes = [
      { uuid: 'entry-1', name: '香港前置 A', role: 1, ipv4: '198.51.100.1', protocols: ['reality'], binding_status: 'bound' },
      { uuid: 'entry-2', name: '新加坡前置 B', role: 1, ipv4: '198.51.100.3', protocols: ['reality'], binding_status: 'bound' },
      { uuid: 'land-1', name: '日本落地 L', role: 2, ipv4: '198.51.100.2', protocols: ['reality'], binding_status: 'bound' }
    ];
    let failNextCreate = false;

    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      if (url.pathname === '/') {
        return route.fulfill({ contentType: 'text/html', body: html });
      }
      if (url.pathname === '/api/forwards' && route.request().method() === 'GET') {
        return route.fulfill({ status: 200, json: { routes, groups, nodes } });
      }
      if (url.pathname === '/api/forward-groups' && route.request().method() === 'POST') {
        if (failNextCreate) {
          failNextCreate = false;
          return route.fulfill({ status: 409, json: { status: 'error', message: '域名无效 <img src=x onerror=alert(1)>' } });
        }
        const body = route.request().postDataJSON();
        groups = [{
          id: 'grp-1',
          name: body.name,
          peer_uuid: body.peer_uuid,
          peer_name: '日本落地 L',
          protocol: body.protocol,
          entry_port: body.entry_port,
          strategy: body.strategy,
          switchback: body.switchback,
          cooldown_sec: body.cooldown_sec,
          ddns_enabled: body.ddns_enabled,
          ddns_provider: body.ddns_provider,
          ddns_domain: body.ddns_domain,
          ddns_ttl: body.ddns_ttl,
          active_route_id: 'pf-1',
          active_ip: '198.51.100.1',
          last_switch_reason: '按重置周期切换至 香港前置 A（距重置 3 天）',
          healthy_count: 1,
          total_count: 1,
          members: [{
            id: 'pf-1',
            group_id: 'grp-1',
            entry_uuid: 'entry-1',
            entry_name: '香港前置 A',
            entry_ip: '198.51.100.1',
            peer_uuid: 'land-1',
            entry_port: body.entry_port,
            mode: 'wireguard',
            protocol: 'reality',
            priority: 10,
            weight: 1,
            enabled: true,
            healthy: true,
            is_group_active: true,
            status: 'TCP 可达',
            latency_ms: 24,
            active_conns: 3,
            has_traffic_limit: true,
            used_percent: 38,
            days_until_reset: 3,
            wg_port: 60012
          }]
        }];
        return route.fulfill({ status: 201, json: { saved: true, group: groups[0] } });
      }
      if (url.pathname === '/api/forward-groups/delete' && route.request().method() === 'POST') {
        groups = [];
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
      return route.abort();
    });

    await page.goto('https://portforward.test/');
    // Wait for entrance animations to settle before checking single-row desktop layout for all 7 quick-action tiles.
    await page.evaluate(() => Promise.all(
      document.getAnimations()
        .filter(a => a.effect && a.effect.getComputedTiming && a.effect.getComputedTiming().iterations !== Infinity)
        .map(a => a.finished.catch(() => {}))
    ));
    for (const width of [1280, 900]) {
      await page.setViewportSize({ width, height: 800 });
      const rowCheck = await page.evaluate(() => {
        const tiles = Array.from(document.querySelectorAll('#quickActionsCard .rule-actions .btn-edit-rule'));
        const grid = document.querySelector('#quickActionsCard .rule-actions');
        return {
          count: tiles.length,
          tops: tiles.map(t => Math.round(t.getBoundingClientRect().top)),
          gridOverflow: grid.scrollWidth - grid.clientWidth,
          docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
        };
      });
      assert.equal(rowCheck.count, 7, 'quick-actions must render all 7 tiles');
      assert.equal(new Set(rowCheck.tops).size, 1, `all 7 quick-action tiles must stay on one row at ${width}px: ${rowCheck.tops.join(',')}`);
      assert.ok(rowCheck.gridOverflow <= 1, `quick-actions grid overflow at ${width}px: ${rowCheck.gridOverflow}`);
      assert.ok(rowCheck.docOverflow <= 1, `document overflow at ${width}px: ${rowCheck.docOverflow}`);
    }
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.click('#pfOpen');
    await page.waitForSelector('#portForwardModal.active');
    await page.waitForSelector('.pf-state-center');
    // Wait for modal spring animation (scale 0.975 -> 1) to settle before measuring layout geometry.
    await page.evaluate(() => Promise.all(
      document.getAnimations()
        .filter(a => a.effect && a.effect.getComputedTiming && a.effect.getComputedTiming().iterations !== Infinity)
        .map(a => a.finished.catch(() => {}))
    ));

    // Verify collapsible drawers start collapsed on open, centered empty state, and AGENTS.md button dimensions.
    const metrics = await page.evaluate(() => {
      const headBtn = document.getElementById('pfRefresh').getBoundingClientRect();
      const footBtn = document.getElementById('pfClose').getBoundingClientRect();
      const empty = document.querySelector('.pf-state-center');
      const emptyStyle = getComputedStyle(empty);
      return {
        groupDrawerHidden: document.getElementById('pfGroupDrawer').hidden,
        routeDrawerHidden: document.getElementById('pfRouteDrawer').hidden,
        modalRadius: getComputedStyle(document.querySelector('.pf-modal-card')).borderRadius,
        tabsRadius: getComputedStyle(document.querySelector('.pf-tabs')).borderRadius,
        hasFooterHint: !!document.querySelector('.pf-footer-hint'),
        hasEmptyCta: !!document.querySelector('.pf-empty-cta'),
        headH: Math.round(headBtn.height),
        headR: getComputedStyle(document.getElementById('pfRefresh')).borderRadius,
        footH: Math.round(footBtn.height),
        footR: getComputedStyle(document.getElementById('pfClose')).borderRadius,
        alignItems: emptyStyle.alignItems,
        justifyContent: emptyStyle.justifyContent
      };
    });
    assert.equal(metrics.groupDrawerHidden, true, 'create group drawer must start collapsed');
    assert.equal(metrics.routeDrawerHidden, true, 'create route drawer must start collapsed');
    assert.equal(metrics.modalRadius, '26px', 'modal card must use WireArc 26px rounded corners');
    assert.equal(metrics.tabsRadius, '999px', 'segmented tabs must use pill corners');
    assert.equal(metrics.hasFooterHint, false, 'footer must stay clean without redundant hint text');
    assert.equal(metrics.hasEmptyCta, true, 'empty state must provide a direct action button');
    assert.equal(metrics.headH, 30, 'header action button must be 30px tall');
    assert.equal(metrics.headR, '9px', 'header action button must have 9px radius');
    assert.equal(metrics.footH, 34, 'footer button must be 34px tall');
    assert.equal(metrics.footR, '10px', 'footer button must have 10px radius');
    assert.equal(metrics.alignItems, 'center');
    assert.equal(metrics.justifyContent, 'center');

    // Open group drawer, verify plain-text XSS-safe error handling.
    await page.click('#pfNewBtn');
    await page.waitForSelector('#pfGroupDrawer:not([hidden])');
    failNextCreate = true;
    await page.fill('#pfGroupName', '香港主力中转');
    await page.fill('#pfGroupPort', '18443');
    await page.selectOption('#pfGroupStrategy', 'reset_cycle');
    await page.check('#pfGroupDDNSEnabled');
    await page.waitForSelector('#pfDDNSFields:not([hidden])');
    await page.fill('#pfDDNSDomain', 'hk-relay.example.com');
    await page.click('#pfGroupSubmit');
    await page.waitForFunction(() => document.getElementById('pfMsg').textContent.includes('域名无效'));
    assert.equal(await page.locator('#pfMsg img').count(), 0);

    // Submit valid DDNS ForwardGroup and verify topology card renders latency, conns, reset days, and active pill.
    await page.click('#pfGroupSubmit');
    await page.waitForSelector('.pf-group-card');
    const cardText = await page.locator('.pf-group-card').innerText();
    assert.match(cardText, /香港主力中转/);
    assert.match(cardText, /按重置周期/);
    assert.match(cardText, /hk-relay\.example\.com → 198\.51\.100\.1/);
    assert.match(cardText, /主用中/);
    assert.match(cardText, /延迟 24ms/);
    assert.match(cardText, /距重置 3 天/);

    // Verify inline add-member form stays open without flicker and unchanged refreshes reuse DOM nodes.
    await page.click('.pf-group-head .pf-mini-btn-accent');
    await page.waitForSelector('.pf-inline-add:not([hidden])');
    await page.evaluate(() => { window.__pfCardRef = document.querySelector('.pf-group-card'); });
    const prioInput = page.locator('.pf-inline-add input[type="number"]').first();
    await prioInput.fill('33');
    await page.click('#pfRefresh');
    await page.waitForFunction(() => !document.getElementById('pfRefresh').disabled);
    assert.equal(await page.evaluate(() => document.querySelector('.pf-group-card') === window.__pfCardRef), true, 'unchanged refresh must reuse group card DOM node without flicker');
    assert.equal(await prioInput.inputValue(), '33', 'unchanged refresh must preserve in-progress inline form input');
    await page.click('.pf-group-head .pf-mini-btn-accent');
    await page.waitForSelector('.pf-inline-add[hidden]', { state: 'attached' });

    // Verify zero horizontal overflow across 1280px, 375px, and 320px viewports.
    for (const width of [1280, 375, 320]) {
      await page.setViewportSize({ width, height: 760 });
      const overflow = await page.evaluate(() => {
        const card = document.querySelector('.pf-modal-card');
        return {
          docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          cardOverflow: card.scrollWidth - card.clientWidth
        };
      });
      assert.ok(overflow.docOverflow <= 1, `document overflow at ${width}px: ${overflow.docOverflow}`);
      assert.ok(overflow.cardOverflow <= 1, `modal card overflow at ${width}px: ${overflow.cardOverflow}`);
    }

    // Delete group uses waConfirm (never native confirm).
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.click('.pf-group-head .pf-mini-btn-danger');
    await page.waitForSelector('.pf-state-center');
    const confirmCalls = await page.evaluate(() => window.__waConfirmCalls.length);
    assert.equal(confirmCalls, 1, 'must use window.waConfirm for group deletion');

    // Escape closes modal cleanly.
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('portForwardModal').classList.contains('active'));

    assert.deepEqual(pageErrors, []);
    console.log('PASS: smart relay group + DDNS modal UI meets layout, responsive overflow, button geometry, XSS safety, and CRUD requirements.');
  } finally {
    await browser.close();
  }
})().catch(err => {
  console.error(err);
  process.exit(1);
});

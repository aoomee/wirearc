// Verify the unified smart-relay DNS & ops modal + quick-actions tile layout:
// single-row 6-tile quick actions, rounded geometry, AGENTS.md button sizes,
// default-collapsed drawers, global DNS provider CRUD, secret isolation,
// rotation cleanup confirmation for grouped + standalone routes, WG recovery,
// and responsive zero overflow across 1280px, 375px, and 320px.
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
${rawIndex.match(/<a href="\/relays" id="pfOpen"[\s\S]*?<\/a>/)[0]}
<main class="main-content">
  <div class="top-section-grid">
    <div class="sub-card"><div class="stats-grid"><div class="stat-item"><div class="stat-num">4</div><div class="stat-label">可用总数</div></div></div></div>
    ${quickCardMarkup}
  </div>
</main>
</body></html>`;
const studio = fs.readFileSync(path.join(root, 'templates/relays.html'), 'utf8')
  .replace('{{template "port_forward_modal.html" .}}', () => rawModal) + `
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
    const cleanupCalls = [];
    const recoveries = [];
    let dnsProviders = [];
    const nodes = [
      { uuid: 'entry-1', name: '香港前置 A', role: 1, ipv4: '198.51.100.1', protocols: ['reality'], binding_status: 'bound' },
      { uuid: 'entry-2', name: '新加坡前置 B', role: 1, ipv4: '198.51.100.3', protocols: ['reality'], binding_status: 'bound' },
      { uuid: 'land-1', name: '日本落地 L', role: 2, ipv4: '198.51.100.2', protocols: ['reality'], binding_status: 'bound' }
    ];
    let failNextDNS = false;

    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      if (url.pathname === '/relays') return route.fulfill({ contentType: 'text/html', body: studio });
      if (url.pathname === '/') return route.fulfill({ contentType: 'text/html', body: html });
      if (url.pathname === '/api/forwards' && route.request().method() === 'GET') {
        return route.fulfill({
          status: 200,
          json: { routes, groups, nodes, dns_providers: dnsProviders, global_cf_configured: false }
        });
      }
      if (url.pathname === '/api/forwards/recover/scan') {
        return route.fulfill({
          status: 200,
          json: {
            scanned: 2,
            skipped: ['离线节点（离线或未绑定）'],
            records: [{
              entry_uuid: 'entry-1',
              entry_name: '香港前置 A',
              peer_uuid: 'land-1',
              peer_name: '日本落地 L',
              entry_port: 19443,
              id: 'e'.repeat(32),
              entry: true,
              peer: true,
              confirmation: 'scan-proof'
            }]
          }
        });
      }
      if (url.pathname === '/api/forwards/recover') {
        const body = route.request().postDataJSON();
        recoveries.push(body);
        return route.fulfill({
          status: 200,
          json: body.confirmation
            ? { removed: true }
            : { records: [{ id: 'd'.repeat(32), entry: true, peer: true, confirmation: 'recovery-proof' }] }
        });
      }
      if (url.pathname === '/api/forwards/confirm-cleanup' && route.request().method() === 'POST') {
        cleanupCalls.push(route.request().postDataJSON());
        for (const item of [...groups.flatMap(g => g.members), ...routes]) {
          if (item.id === cleanupCalls.at(-1).id) delete item.cleanup_confirmation;
        }
        return route.fulfill({ status: 200, json: { removing: true } });
      }
      if (url.pathname === '/api/dns-providers' && route.request().method() === 'POST') {
        if (failNextDNS) {
          failNextDNS = false;
          return route.fulfill({ status: 409, json: { status: 'error', message: '名称重复 <img src=x onerror=alert(1)>' } });
        }
        const body = route.request().postDataJSON();
        const created = {
          id: 'dns-1',
          name: body.name,
          provider: body.provider,
          key_id_hint: body.key_id ? 'zon***123' : '',
          secret_configured: true,
          in_use_count: 0
        };
        dnsProviders = [created];
        return route.fulfill({ status: 201, json: { saved: true, provider: created } });
      }
      if (url.pathname === '/api/dns-providers/delete' && route.request().method() === 'POST') {
        dnsProviders = [];
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
      return route.abort();
    });

    await page.goto('https://portforward.test/');
    const waitFiniteAnimations = () => page.evaluate(() => Promise.all(
      document.getAnimations()
        .filter(a => a.effect && a.effect.getComputedTiming && a.effect.getComputedTiming().iterations !== Infinity)
        .map(a => a.finished.catch(() => {}))
    ));
    await waitFiniteAnimations();

    // Verify all 6 quick-action tiles stay on one single desktop row with zero overflow.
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
      assert.equal(rowCheck.count, 6, 'quick-actions must render all 6 tiles');
      assert.equal(new Set(rowCheck.tops).size, 1, `all 6 quick-action tiles must stay on one row at ${width}px: ${rowCheck.tops.join(',')}`);
      assert.ok(rowCheck.gridOverflow <= 1, `quick-actions grid overflow at ${width}px: ${rowCheck.gridOverflow}`);
      assert.ok(rowCheck.docOverflow <= 1, `document overflow at ${width}px: ${rowCheck.docOverflow}`);
    }

    await page.setViewportSize({ width: 1280, height: 800 });
    await page.click('#pfOpen');
    await page.waitForURL('**/relays');
    await page.click('#pfOpen');
    await page.waitForSelector('#portForwardModal.active');
    await page.waitForSelector('#pfDNSList .pf-state-center');
    await waitFiniteAnimations();

    // Verify default-collapsed drawers, rounded corners, clean footer, and AGENTS.md button geometry.
    const metrics = await page.evaluate(() => {
      const headBtn = document.getElementById('pfRefresh').getBoundingClientRect();
      const footBtn = document.getElementById('pfClose').getBoundingClientRect();
      const empty = document.querySelector('#pfDNSList .pf-state-center');
      const emptyStyle = getComputedStyle(empty);
      return {
        dnsDrawerHidden: document.getElementById('pfDNSDrawer').hidden,
        recoveryOpen: document.getElementById('pfRecovery').open,
        modalRadius: getComputedStyle(document.querySelector('.pf-modal-card')).borderRadius,
        tabsRadius: getComputedStyle(document.querySelector('.pf-tabs')).borderRadius,
        activeTab: getComputedStyle(document.querySelector('.pf-tab-btn.active')).backgroundColor,
        newButton: getComputedStyle(document.getElementById('pfNewBtn')).backgroundColor,
        hasEmptyCta: !!document.querySelector('#pfDNSList .pf-empty-cta'),
        headH: Math.round(headBtn.height),
        headR: getComputedStyle(document.getElementById('pfRefresh')).borderRadius,
        footH: Math.round(footBtn.height),
        footR: getComputedStyle(document.getElementById('pfClose')).borderRadius,
        alignItems: emptyStyle.alignItems,
        justifyContent: emptyStyle.justifyContent
      };
    });
    assert.equal(metrics.dnsDrawerHidden, true, 'DNS drawer must start collapsed');
    assert.equal(metrics.recoveryOpen, false, 'WG recovery details must start collapsed');
    assert.equal(metrics.modalRadius, '26px', 'modal card must use WireArc 26px rounded corners');
    assert.equal(metrics.tabsRadius, '999px', 'segmented tabs must use pill corners');
    assert.equal(metrics.activeTab, 'rgb(234, 234, 234)', 'selected tab uses the relay toolbar highlight');
    assert.equal(metrics.newButton, metrics.activeTab, 'primary and selected states share the same surface');
    assert.equal(metrics.hasEmptyCta, true, 'empty state must provide a direct action button');
    assert.equal(metrics.headH, 30, 'header action button must be 30px tall');
    assert.equal(metrics.headR, '9px', 'header action button must have 9px radius');
    assert.equal(metrics.footH, 34, 'footer button must be 34px tall');
    assert.equal(metrics.footR, '10px', 'footer button must have 10px radius');
    assert.equal(metrics.alignItems, 'center');
    assert.equal(metrics.justifyContent, 'center');

    // Add a global DNS provider, test XSS-safe error, no-flicker DOM reuse, and secret isolation.
    await page.click('#pfDNSList .pf-empty-cta');
    await page.waitForSelector('#pfDNSDrawer:not([hidden])');
    assert.equal(await page.locator('#pfDNSList').isHidden(), true, 'empty DNS state must hide while drawer is open');
    const selectStyle = await page.evaluate(() => {
      const sel = document.getElementById('pfDNSVendor');
      const cs = getComputedStyle(sel);
      return {
        appearance: cs.appearance,
        borderRadius: cs.borderRadius,
        height: Math.round(sel.getBoundingClientRect().height)
      };
    });
    assert.equal(selectStyle.appearance, 'none', 'compact dropdowns must suppress native select chrome');
    assert.equal(selectStyle.borderRadius, '10px', 'compact dropdowns must use 10px radius');
    assert.equal(selectStyle.height, 32, 'compact dropdowns must use 32px height');

    failNextDNS = true;
    await page.fill('#pfDNSName', '我的 CF');
    await page.selectOption('#pfDNSVendor', 'cloudflare');
    await page.fill('#pfDNSKeySecret', 'secret-cf-token-value');
    await page.click('#pfDNSSubmit');
    await page.waitForFunction(() => document.getElementById('pfMsg').textContent.includes('名称重复'));
    assert.equal(await page.locator('#pfMsg img').count(), 0);

    await page.click('#pfDNSSubmit');
    await page.waitForSelector('.pf-dns-card');
    const dnsCardText = await page.locator('.pf-dns-card').innerText();
    assert.match(dnsCardText, /我的 CF/);
    assert.match(dnsCardText, /Cloudflare/);
    assert.ok(!dnsCardText.includes('secret-cf-token-value'), 'DNS provider card must never render raw secrets');

    await page.evaluate(() => { window.__pfDNSRef = document.querySelector('.pf-dns-card'); });
    await page.click('#pfRefresh');
    await page.waitForFunction(() => !document.getElementById('pfRefresh').disabled);
    assert.equal(await page.evaluate(() => document.querySelector('.pf-dns-card') === window.__pfDNSRef), true, 'unchanged refresh must reuse DNS card DOM node without flicker');

    // Rotation never silently authorizes a new binding. Both grouped and standalone
    // routes surface in Ops tab with explicit confirmation prompts.
    const pendingMember = {
      id: 'pf-1', group_id: 'grp-1', entry_uuid: 'entry-1', entry_name: '香港前置 A',
      entry_ip: '198.51.100.1', peer_uuid: 'land-1', entry_port: 18443, mode: 'wireguard',
      protocol: 'reality', priority: 10, weight: 1, enabled: true, healthy: false,
      removing: true, status: 'Agent 已换绑，请确认清理', cleanup_confirmation: 'group-proof'
    };
    groups = [{ id: 'grp-1', name: '香港主力中转', peer_uuid: 'land-1', members: [pendingMember] }];
    routes = [{ ...pendingMember, id: 'solo', group_id: '', cleanup_confirmation: 'solo-proof' }];
    await page.click('#pfRefresh');
    await page.waitForFunction(() => document.getElementById('pfOpsBadge').textContent === '2');

    await page.click('#pfTabOps');
    await page.waitForSelector('#pfPendingCleanup button:text-is("确认清理")');
    assert.equal(await page.locator('#pfNewBtn').isHidden(), true, 'ops tab must hide the add-DNS header CTA');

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

    await page.evaluate(() => { window.origConfirm = window.waConfirm; window.waConfirm = async () => false; });
    await page.click('#pfPendingCleanup button:text-is("确认清理")');
    assert.equal(cleanupCalls.length, 0);
    await page.evaluate(() => { window.waConfirm = window.origConfirm; });
    await page.click('#pfPendingCleanup button:text-is("确认清理")');
    await page.waitForSelector('#pfPendingCleanup[hidden]', { state: 'attached' });
    await page.click('#pfRows button:text-is("确认清理")');
    await page.waitForSelector('#pfRows button:disabled:text-is("清理中")');
    assert.deepEqual(cleanupCalls, [{ id: 'pf-1', confirmation: 'group-proof' }, { id: 'solo', confirmation: 'solo-proof' }]);
    const prompts = await page.evaluate(() => window.__waConfirmCalls.splice(0));
    assert.equal(prompts.length, 2);
    assert.ok(prompts.every(c => c.msg.includes('不会恢复转发')));

    // One-click auto-scan discovers residuals without manual node/port selection.
    await page.click('#pfAutoScan');
    await page.waitForSelector('#pfScanResult button');
    assert.match(await page.locator('#pfScanResult').innerText(), /19443/);
    assert.match(await page.locator('#pfScanResult').innerText(), /未参与检测：离线节点/);
    await page.click('#pfScanResult button');
    await page.waitForSelector('#pfScanResult:text-is("已清理所选残留记录")');
    assert.deepEqual(recoveries.at(-1), {
      entry_uuid: 'entry-1', peer_uuid: 'land-1', entry_port: 19443, id: 'e'.repeat(32), confirmation: 'scan-proof'
    });
    const scanPrompt = await page.evaluate(() => window.__waConfirmCalls.splice(0)[0].msg);
    assert.ok(scanPrompt.includes('19443') && scanPrompt.includes('日本落地'));

    await page.click('#pfRecovery summary');
    await page.selectOption('#pfRecoveryEntry', 'entry-1');
    await page.selectOption('#pfRecoveryPeer', 'land-1');
    await page.fill('#pfRecoveryPort', '18443');
    await page.click('#pfInspect');
    await page.waitForSelector('#pfRecoveryResult button');
    for (const width of [320, 375, 1280]) {
      await page.setViewportSize({ width, height: 800 });
      assert.ok(await page.locator('#pfRecovery').evaluate(x => x.scrollWidth <= x.clientWidth + 1));
      assert.ok(await page.locator('#pfScanCard').evaluate(x => x.scrollWidth <= x.clientWidth + 1));
    }
    const beforeCancel = recoveries.length;
    await page.evaluate(() => { window.waConfirm = async () => false; });
    await page.click('#pfRecoveryResult button');
    assert.equal(recoveries.length, beforeCancel);
    await page.fill('#pfRecoveryPort', '18444');
    assert.equal(await page.locator('#pfRecoveryResult button').count(), 0);
    await page.evaluate(() => { window.waConfirm = window.origConfirm; });
    await page.click('#pfInspect');
    await page.click('#pfRecoveryResult button');
    await page.waitForSelector('#pfRecoveryResult:text-is("已清理所选残留记录")');
    assert.deepEqual(recoveries.at(-1), { entry_uuid: 'entry-1', peer_uuid: 'land-1', entry_port: 18444, id: 'd'.repeat(32), confirmation: 'recovery-proof' });
    const recoveryPrompt = await page.evaluate(() => window.__waConfirmCalls.splice(0)[0].msg);
    assert.ok(recoveryPrompt.includes('18444') && recoveryPrompt.includes('日本落地'));

    // Delete DNS provider uses waConfirm (never native confirm).
    await page.click('#pfTabDNS');
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.click('.pf-dns-card .pf-mini-btn-danger');
    await page.waitForSelector('#pfDNSList .pf-state-center');
    const confirmCalls = await page.evaluate(() => window.__waConfirmCalls.length);
    assert.equal(confirmCalls, 1, 'must use window.waConfirm for DNS provider deletion');

    // Escape closes modal cleanly.
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('portForwardModal').classList.contains('active'));

    assert.deepEqual(pageErrors, []);
    console.log('PASS: unified relay DNS & ops modal meets rounded UI, responsive overflow, secret isolation, no-flicker, and fail-closed cleanup requirements.');
  } finally {
    await browser.close();
  }
})().catch(err => {
  console.error(err);
  process.exit(1);
});

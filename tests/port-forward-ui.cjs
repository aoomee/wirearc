// Verify the port-forward modal UI layout, responsiveness, centered empty/loading states,
// AGENTS.md button geometry, plain-text error safety, and create/remove flows.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');

const root = path.resolve(__dirname, '..');
const rawModal = fs.readFileSync(path.join(root, 'templates/components/port_forward_modal.html'), 'utf8')
  .replace(/\{\{define[^}]*\}\}/g, '')
  .replace(/\{\{end\}\}/g, '');

const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;}</style>
</head>
<body>
<button type="button" id="pfOpen">端口转发</button>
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

    let routes = [];
    const nodes = [
      { uuid: 'entry-1', name: '香港前置 A', role: 1, ipv4: '198.51.100.1', protocols: ['reality'], binding_status: 'bound' },
      { uuid: 'land-1', name: '日本落地 L', role: 2, ipv4: '198.51.100.2', protocols: ['reality'], binding_status: 'bound' },
      { uuid: 'entry-2', name: '未绑定前置', role: 1, ipv4: '198.51.100.3', protocols: [], binding_status: 'unbound' }
    ];
    let failNextCreate = false;

    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      if (url.pathname === '/') {
        return route.fulfill({ contentType: 'text/html', body: html });
      }
      if (url.pathname === '/api/forwards' && route.request().method() === 'GET') {
        return route.fulfill({ status: 200, json: { routes, nodes } });
      }
      if (url.pathname === '/api/forwards' && route.request().method() === 'POST') {
        if (failNextCreate) {
          failNextCreate = false;
          return route.fulfill({ status: 409, json: { status: 'error', message: '端口冲突 <img src=x onerror=alert(1)>' } });
        }
        const body = route.request().postDataJSON();
        routes = [{
          id: 'pf-1',
          entry_uuid: body.entry_uuid,
          peer_uuid: body.peer_uuid,
          entry_port: body.entry_port,
          mode: body.mode,
          protocol: body.protocol,
          status: 'TCP 可达',
          healthy: true,
          wg_port: body.mode === 'wireguard' ? 60012 : 0,
          wg_target: body.mode === 'wireguard' ? '10.210.0.25' : '',
          removing: false
        }];
        return route.fulfill({ status: 201, json: { saved: true } });
      }
      if (url.pathname === '/api/forwards/remove' && route.request().method() === 'POST') {
        routes = routes.map(r => ({ ...r, removing: true, status: '等待 Agent 清理', healthy: false }));
        return route.fulfill({ status: 200, json: { removing: true } });
      }
      return route.abort();
    });

    await page.goto('https://portforward.test/');
    await page.click('#pfOpen');
    await page.waitForSelector('#portForwardModal.active');
    await page.waitForSelector('.pf-state-center');

    // Verify centered empty state + AGENTS.md button dimensions (30px header, 34px footer).
    const metrics = await page.evaluate(() => {
      const headBtn = document.getElementById('pfRefresh').getBoundingClientRect();
      const footBtn = document.getElementById('pfClose').getBoundingClientRect();
      const empty = document.querySelector('.pf-state-center');
      const emptyStyle = getComputedStyle(empty);
      return {
        headH: Math.round(headBtn.height),
        headR: getComputedStyle(document.getElementById('pfRefresh')).borderRadius,
        footH: Math.round(footBtn.height),
        footR: getComputedStyle(document.getElementById('pfClose')).borderRadius,
        alignItems: emptyStyle.alignItems,
        justifyContent: emptyStyle.justifyContent
      };
    });
    assert.equal(metrics.headH, 30, 'header action button must be 30px tall');
    assert.equal(metrics.headR, '9px', 'header action button must have 9px radius');
    assert.equal(metrics.footH, 34, 'footer button must be 34px tall');
    assert.equal(metrics.footR, '10px', 'footer button must have 10px radius');
    assert.equal(metrics.alignItems, 'center');
    assert.equal(metrics.justifyContent, 'center');

    // Error rendering must stay plain text (no HTML injection).
    failNextCreate = true;
    await page.fill('#pfPort', '8443');
    await page.click('#pfSubmit');
    await page.waitForFunction(() => document.getElementById('pfMsg').textContent.includes('端口冲突'));
    assert.equal(await page.locator('#pfMsg img').count(), 0);

    // Create a WireGuard port-forward route and verify status pills render cleanly.
    await page.selectOption('#pfMode', 'wireguard');
    await page.fill('#pfPort', '18443');
    await page.click('#pfSubmit');
    await page.waitForSelector('.pf-row');
    const rowText = await page.locator('.pf-row').innerText();
    assert.match(rowText, /香港前置 A : 18443 → 日本落地 L/);
    assert.match(rowText, /WireGuard/);
    assert.match(rowText, /TCP 可达/);
    assert.match(rowText, /60012/);

    // Verify no horizontal overflow across 1280px, 375px, and 320px viewports.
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

    // Remove route using waConfirm (never native confirm).
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.click('.pf-remove-btn');
    await page.waitForFunction(() => document.querySelector('.pf-remove-btn')?.disabled === true);
    const confirmCalls = await page.evaluate(() => window.__waConfirmCalls.length);
    assert.equal(confirmCalls, 1, 'must use window.waConfirm for route removal');

    // Escape closes modal cleanly.
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('portForwardModal').classList.contains('active'));

    assert.deepEqual(pageErrors, []);
    console.log('PASS: port-forward modal UI meets layout, responsive overflow, button geometry, XSS safety, and CRUD requirements.');
  } finally {
    await browser.close();
  }
})().catch(err => {
  console.error(err);
  process.exit(1);
});

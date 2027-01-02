// Verify multi-client subscription modal selection, import URLs, Surge mode toggle, and mobile layout.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');

const root = path.resolve(__dirname, '..');
const rawTpl = fs.readFileSync(path.join(root, 'templates/components/sub_links_modal.html'), 'utf8');
const body = rawTpl
  .replace(/^\{\{define "sub_links_modal\.html"\}\}/, '')
  .replace(/\{\{end\}\}\s*$/, '')
  .replace(/<script src="\/assets\/vendor\/qrcode-[^"]+"[^>]*><\/script>/, '<script>window.QRCode = function(el, opts){ el.dataset.qr = opts.text; }; window.QRCode.CorrectLevel = { M: 0 };</script>');

const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="margin:0;padding:0;">${body}</body></html>`;

(async () => {
  const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' });
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));

    let token = 'tok-demo';
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url());
      if (url.pathname === '/') return route.fulfill({ contentType: 'text/html', body: html });
      if (url.pathname === '/api/get-settings') {
        return route.fulfill({
          json: {
            status: 'success',
            data: { sub_token: token, panel_url: 'https://panel.example.org', sub_custom_name: 'MyPool' }
          }
        });
      }
      if (url.pathname === '/api/sub/visibility' || url.pathname === '/api/node/rename') {
        return route.fulfill({ json: { status: 'success' } });
      }
      if (url.pathname === '/api/sub/nodes') {
        return route.fulfill({
          json: {
            status: 'success',
            data: {
              v2ray_include_landing: false,
              node_overrides: {},
              nodes: [{ uuid: 'n1', name: 'HK-1', region: 'HK', routing_type: 1 }]
            }
          }
        });
      }
      return route.abort();
    });

    await page.goto('https://sub-modal.test/');
    await page.evaluate(() => openSubLinksModal());
    await page.waitForSelector('#currentSubLinkText');

    await page.click('#wrap_nodes .sub-format-card');
    const visible = page.locator('.sub-node-check');
    await page.click('.sub-node-edit-btn');
    await visible.click();
    assert.equal(await visible.isChecked(), false, 'unchanged rename swallowed the checkbox click');
    await page.click('.sub-node-edit-btn');
    await page.fill('.sub-node-rename-input', 'HK-2');
    await visible.hover();
    await page.mouse.down();
    await page.waitForFunction(() => document.querySelector('.sub-node-name')?.textContent === 'HK-2');
    await page.mouse.up();
    assert.equal(await visible.isChecked(), true, 'rename response swallowed the checkbox click');

    const expectedClients = [
      { key: 'clash', linkPart: '/sub/clash?token=tok-demo', importPrefix: 'clash://install-config?' },
      { key: 'stash', linkPart: '/sub/clash?token=tok-demo', importPrefix: 'stash://install-config?' },
      { key: 'v2ray', linkPart: '/sub/v2ray?token=tok-demo', importPrefix: 'shadowrocket://add/sub://' },
      { key: 'surge', linkPart: '/sub/surge?token=tok-demo', importPrefix: 'surge:///install-config?' },
      { key: 'surfboard', linkPart: '/sub/surge?token=tok-demo&target=surfboard', importPrefix: 'surfboard:///install-config?' },
      { key: 'loon', linkPart: '/sub/loon?token=tok-demo', importPrefix: 'loon://import?nodelist=' },
      { key: 'qx', linkPart: '/sub/qx?token=tok-demo', importPrefix: 'quantumult-x:///update-configuration?' },
      { key: 'egern', linkPart: '/sub/clash?token=tok-demo', importPrefix: 'egern:/subscriptions/new?' },
      { key: 'singbox', linkPart: '/sub/singbox?token=tok-demo', importPrefix: 'sing-box://import-remote-profile?' }
    ];

    for (const c of expectedClients) {
      await page.click(`#wrap_${c.key} .sub-format-card`);
      const linkVal = await page.locator('#currentSubLinkText').inputValue();
      assert.equal(linkVal, `https://panel.example.org${c.linkPart}`, `link mismatch for ${c.key}`);
      const href = await page.locator('#btnImportSubClient').getAttribute('href');
      assert.ok(href && href.startsWith(c.importPrefix), `import href mismatch for ${c.key}: ${href}`);
    }

    // Verify Surge mode switch toggles between full config and policy-path list
    await page.click('#wrap_surge .sub-format-card');
    await page.click('.sub-mode-btn:nth-child(2)');
    assert.equal(await page.locator('#currentSubLinkText').inputValue(), 'https://panel.example.org/sub/surge/list?token=tok-demo');
    assert.equal(await page.locator('#btnImportSubClient').count(), 0);
    await page.click('.sub-mode-btn:nth-child(1)');
    assert.equal(await page.locator('#currentSubLinkText').inputValue(), 'https://panel.example.org/sub/surge?token=tok-demo');
    assert.equal(await page.locator('#btnImportSubClient').count(), 1);

    token = 'local+one&tag=#%/测试';
    await page.reload();
    await page.evaluate(() => openSubLinksModal());
    for (const c of expectedClients) {
      await page.click(`#wrap_${c.key} .sub-format-card`);
      const link = new URL(await page.locator('#currentSubLinkText').inputValue());
      assert.equal(link.searchParams.get('token'), token, c.key);
      if (c.key === 'surfboard') assert.equal(link.searchParams.get('target'), 'surfboard');
    }

    // Check zero horizontal overflow across 1280px, 375px, 320px viewports
    for (const width of [1280, 375, 320]) {
      await page.setViewportSize({ width, height: 800 });
      await page.waitForTimeout(50);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.ok(overflow <= 1, `horizontal overflow at ${width}px: ${overflow}`);
    }

    assert.deepEqual(errors, []);
    console.log('PASS: multi-client subscription modal renders all 9 clients, Surge config/list toggle, import links, and responsive layout cleanly.');
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});

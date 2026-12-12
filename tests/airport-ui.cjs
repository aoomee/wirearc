// Exercise the actual modal with deterministic HTTP 200 success/error responses.
const { chromium } = require('playwright');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

const body = fs.readFileSync(path.resolve(__dirname, '../templates/components/airport_sub_modal.html'), 'utf8')
  .replace(/^\{\{define "airport_sub_modal\.html"\}\}/, '')
  .replace(/\{\{end\}\}\s*$/, '');

(async () => {
  const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' });
  try {
    for (const width of [1280, 375, 320]) {
      const page = await browser.newPage({ viewport: { width, height: 800 } });
      const errors = [];
      page.on('pageerror', e => errors.push(e.message));
      await page.setContent('<!doctype html><style>body{margin:0}*{box-sizing:border-box}</style><body>' + body + '</body>');
      await page.evaluate(async () => {
        document.getElementById('airportModal').classList.add('active');
        airState.subs = [
          { id: 'a', name: "Ann's <HK>", url: 'https://example.org/a' },
          { id: 'b', name: 'JP', url: 'https://example.org/b' }
        ];
        let route = 1;
        window.saveOK = false;
        window.fetch = async (url, options) => {
          const { pathname, searchParams } = new URL(url, 'https://example.org');
          const id = searchParams.get('id');
          const ok = { status: 'success' };
          if (pathname === '/api/airport/list') return Response.json({ ...ok, data: airState.subs });
          if (pathname === '/api/airport/nodes') {
            return Response.json({ ...ok, nodes: [{ id: 'node-' + id, name: id, protocol: 'ss', routing_type: route }] });
          }
          if (pathname === '/api/airport/add') return Response.json({ ...ok, synced: false });
          if (!window.saveOK) return Response.json({ status: 'error', message: '保存失败' });
          if (pathname === '/api/airport/node/routing') route = JSON.parse(options.body).routing_type;
          return Response.json(ok);
        };
        renderAirSubs();
        await selectAirSub('a');
        window.refreshA = () => updateAirSub('a', document.querySelector('#sub-card-a [title="更新"]'), new Event('click'));
        window.disableA = () => setAirNodeRouting('node-a', 0, new Event('click'));
      });
      const currentRoute = page.locator('#dropdown-node-a .air-capsule-item.active');
      const status = page.locator('#airStatusIndicator');
      assert.equal(await page.locator('#sub-card-a .air-sub-name').textContent(), "Ann's <HK>");
      await page.evaluate(() => window.disableA());
      assert.match(await status.textContent(), /保存失败/);
      assert.equal(await currentRoute.getAttribute('data-val'), '1');
      await page.evaluate(() => window.refreshA());
      assert.match(await status.textContent(), /保存失败/);
      await page.evaluate(async () => {
        window.saveOK = true;
        await window.disableA();
      });
      assert.equal(await currentRoute.getAttribute('data-val'), '0');
      await page.evaluate(() => window.refreshA());
      assert.match(await status.textContent(), /更新成功/);
      assert.equal(await currentRoute.getAttribute('data-val'), '0');
      assert.equal(await page.evaluate(() => airState.currentSubId), 'a');

      // A slow response from a previously selected subscription must not replace B.
      await page.evaluate(async () => {
        const immediate = window.fetch;
        let finish;
        window.fetch = (url, opts) => url.endsWith('id=a')
          ? new Promise(resolve => { finish = () => resolve(immediate(url, opts)); })
          : immediate(url, opts);
        const first = selectAirSub('a', false);
        await selectAirSub('b', false);
        finish();
        await first;
        window.fetch = immediate;
        renderAirSubs();
      });
      assert.equal(await page.evaluate(() => airState.nodes[0].id), 'node-b');
      assert.equal(await page.locator('#dropdown-node-b').count(), 1);
      assert.equal(await page.locator('#dropdown-node-a').count(), 0);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
      await page.evaluate(async () => {
        document.getElementById('airNewLink').value = 'https://example.org/c';
        await submitSub();
      });
      assert.match(await status.textContent(), /首次同步失败/);
      if (width === 1280) {
        await page.evaluate(async () => {
          airState.nodes = ['x', 'y', 'z'].map(id => ({ id, name: 'HK', routing_type: 1 }));
          window.fetch = async () => Response.json({ status: 'success', results: [
            { node_id: 'x', node_name: 'HK', result_type: 'ping', result_text: '15 ms' },
            { node_id: 'y', node_name: 'HK', result_type: 'ping', result_text: '86 ms' }
          ] });
          await viewAirSpeedHistoryResult('history');
        });
        assert.equal(await page.locator('#speed-tags-x').textContent(), '15 ms');
        assert.equal(await page.locator('#speed-tags-y').textContent(), '86 ms');
        assert.equal(await page.locator('#speed-tags-z').textContent(), '未测试');
      }
      assert.deepEqual(errors, []);
      await page.close();
    }
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err); process.exitCode = 1; });

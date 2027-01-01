// Run with Node + Playwright. All HTTP calls are mocked; no VPS is contacted.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');
(async () => {
 const root = path.resolve(__dirname, '..');
 const component = fs.readFileSync(path.join(root, 'templates/components/traffic_stats_panel_v2.html'), 'utf8').replace(/\{\{define[^}]+\}\}/, '').replace(/\{\{end\}\}\s*$/, '');
 const globalStyles = fs.readFileSync(path.join(root, 'templates/index.html'), 'utf8').match(/<style>[\s\S]*?<\/style>/)[0];
 const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' });
 try {
  for (const width of [1280, 375, 320]) {
   const page = await browser.newPage({ viewport: { width, height: 1000 } });
   const errors = [], dates = [];
   page.on('pageerror', e => errors.push(e.message));
   await page.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.pathname === '/') return route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">${globalStyles}${component}` });
    let body;
    if (url.pathname === '/api/traffic/landing-nodes') body = { status: 'success', nodes: [] };
    else if (url.pathname === '/api/traffic/consumption-rank') {
     const date = url.searchParams.get('date'); dates.push(date);
     body = { status: 'success', rank: { generated_at: date, items: [] } };
    } else if (url.pathname === '/api/traffic/series') body = { status: 'success', points: [] };
    else return route.abort();
    return route.fulfill({ contentType: 'application/json', body: JSON.stringify(body) });
   });
   await page.routeWebSocket('**/*', () => {});
   await page.goto('http://calendar.test/');
   await page.waitForFunction(() => document.getElementById('ts-status').textContent !== '加载中...');
   assert.equal(await page.locator('#ts-status').textContent(), '', `Initialization failed: ${errors.join('; ')}`);
   for (const selector of ['#ts-trend-switch [data-mode="total"]', '#ts-dist-switch [data-interval="2"]']) {
    await page.locator(selector).click();
    await page.locator(selector + '.active').waitFor({ timeout: 3000 });
   }
   for (const chart of await page.locator('.ts-panel, .ts-svg').all()) {
    assert.equal(await chart.evaluate(el => getComputedStyle(el).transform), 'none', 'charts stay upright at ' + width);
   }
   const trigger = page.locator('#ts-rank-date-trigger');
   const popover = page.locator('#ts-custom-cal-popover');
   await trigger.click();
   await popover.waitFor({ state: 'visible' });
   const title = await page.locator('#ts-cal-month-title').textContent();
   await page.locator('#ts-cal-prev').click();
   assert.notEqual(await page.locator('#ts-cal-month-title').textContent(), title);
   await page.locator('#ts-cal-next').click();
   assert.equal(await page.locator('#ts-cal-month-title').textContent(), title);
   const box = await popover.boundingBox();
   assert.ok(box.x >= 0 && box.x + box.width <= width + 1, `Calendar overflows ${width}px viewport: ${JSON.stringify(box)}`);
   const day = page.locator('.ts-cal-day[data-date]').first();
   const picked = await day.getAttribute('data-date');
   await Promise.all([
    page.waitForResponse(r => r.url().includes('consumption-rank') && new URL(r.url()).searchParams.get('date') === picked),
    day.click()
   ]);
   await popover.waitFor({ state: 'hidden' });
   await page.waitForFunction(date => document.getElementById('ts-rank-date-label').textContent === date.replace(/-/g, ' / '), picked);
   assert.equal(await page.locator('#ts-rank-date-picker').inputValue(), picked);
   assert.ok(dates.includes(picked));
   await trigger.click();
   await page.locator('#ts-cal-today').click();
   await popover.waitFor({ state: 'hidden' });
   const today = await page.evaluate(() => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`; });
   assert.equal(await page.locator('#ts-rank-date-picker').inputValue(), today);
   await trigger.click();
   await page.locator('body').click({ position: { x: 1, y: 1 } });
   await popover.waitFor({ state: 'hidden' });
   assert.deepEqual(errors, []);
   await page.close();
  }

  // Race-condition regressions:
  // 1. Out-of-order date switches must keep the latest selected date, rank, and series.
  // 2. Overlapping bar + line refreshes (and joint refresh + single-chart switch) must clear both spinners and render latest data.
  {
   const page = await browser.newPage({ viewport: { width: 1280, height: 1000 } });
   const errors = [];
   page.on('pageerror', e => errors.push(e.message));
   const pendingRank = new Map();
   const pendingSeries = [];
   const seenSeriesDates = [];

   const makeRank = (date, name, bytes) => ({
    status: 'success',
    rank: {
     generated_at: date,
     total_up: bytes / 2,
     total_down: bytes / 2,
     total_bytes: bytes,
     items: [{ uuid: 'node-1', name, region: 'HK', traffic_up: bytes / 2, traffic_down: bytes / 2, total_bytes: bytes }]
    }
   });
   const makePoints = (tag, mult) => ([
    { label: '00:00', up_bytes: 100 * mult, down_bytes: 200 * mult, total_bytes: 300 * mult, tag },
    { label: '02:00', up_bytes: 200 * mult, down_bytes: 300 * mult, total_bytes: 500 * mult, tag }
   ]);

   let deferRank = false;
   let deferSeries = false;
   await page.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.pathname === '/') return route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">${globalStyles}${component}` });
    if (url.pathname === '/api/traffic/landing-nodes') {
     return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ status: 'success', nodes: [{ uuid: 'node-1', name: '初始节点', region: 'HK' }] }) });
    }
    if (url.pathname === '/api/traffic/consumption-rank') {
     const date = url.searchParams.get('date') || '';
     if (deferRank) {
      await new Promise(resolve => pendingRank.set(date, resolve));
     }
     const payload = date === '2026-12-01' ? makeRank(date, '一日节点', 1e9) : makeRank(date, '二日节点', 2e9);
     return route.fulfill({ contentType: 'application/json', body: JSON.stringify(payload) });
    }
    if (url.pathname === '/api/traffic/series') {
     const mode = url.searchParams.get('mode') || 'increment';
     const interval = url.searchParams.get('interval_hours') || '1';
     const date = url.searchParams.get('date') || '';
     seenSeriesDates.push(date);
     if (deferSeries) {
      await new Promise(resolve => pendingSeries.push({ mode, interval, resolve }));
     }
     const mult = mode === 'total' ? 5 : Number(interval) || 1;
     return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ status: 'success', points: makePoints(`${mode}-${interval}`, mult) }) });
    }
    return route.abort();
   });
   await page.routeWebSocket('**/*', () => {});
   await page.goto('http://calendar.test/');
   await page.waitForSelector('.ts-rank-item');

   const waitUntil = async (fn, label, timeoutMs = 3000) => {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
     if (fn()) return;
     await new Promise(r => setTimeout(r, 15));
    }
    throw new Error(`Timed out waiting for: ${label}`);
   };

   // Case 1: Select 2026-12-01 then immediately 2026-12-02; resolve 2026-12-02 FIRST, 2026-12-01 SECOND.
   deferRank = true;
   seenSeriesDates.length = 0;
   await page.evaluate(() => {
    const el = document.getElementById('ts-rank-date-picker');
    el.value = '2026-12-01';
    el.dispatchEvent(new Event('change'));
    el.value = '2026-12-02';
    el.dispatchEvent(new Event('change'));
   });
   await waitUntil(() => pendingRank.has('2026-12-01') && pendingRank.has('2026-12-02'), 'both rank requests in flight');
   pendingRank.get('2026-12-02')();
   pendingRank.delete('2026-12-02');
   await page.waitForFunction(() => document.querySelector('.ts-rank-name-text')?.textContent === '二日节点');
   // Now resolve stale 2026-12-01 response: date, rank, and series must NOT revert to 2026-12-01.
   pendingRank.get('2026-12-01')();
   pendingRank.delete('2026-12-01');
   await new Promise(r => setTimeout(r, 120));
   assert.equal(await page.locator('#ts-rank-date-picker').inputValue(), '2026-12-02');
   assert.equal(await page.locator('#ts-rank-date-label').textContent(), '2026 / 12 / 02');
   assert.equal(await page.locator('.ts-rank-name-text').first().textContent(), '二日节点');
   assert.ok(seenSeriesDates.length > 0 && seenSeriesDates.every(d => d === '2026-12-02'), `unexpected series dates: ${seenSeriesDates}`);
   deferRank = false;

   // Case 2: Overlapping bar switch + line switch (bar finishes first, then reversed).
   deferSeries = true;
   pendingSeries.length = 0;
   await page.locator('#ts-dist-switch button[data-interval="2"]').click();
   await page.locator('#ts-trend-switch button[data-mode="total"]').click();
   await waitUntil(() => pendingSeries.length === 2, 'bar + line requests in flight');
   pendingSeries.shift().resolve();
   pendingSeries.shift().resolve();
   await page.waitForFunction(() =>
    document.getElementById('ts-bar-loading').classList.contains('is-hidden') &&
    document.getElementById('ts-line-loading').classList.contains('is-hidden')
   );

   pendingSeries.length = 0;
   await page.locator('#ts-dist-switch button[data-interval="1"]').click();
   await page.locator('#ts-trend-switch button[data-mode="increment"]').click();
   await waitUntil(() => pendingSeries.length === 2, 'reversed bar + line requests in flight');
   pendingSeries.pop().resolve();
   pendingSeries.pop().resolve();
   await page.waitForFunction(() =>
    document.getElementById('ts-bar-loading').classList.contains('is-hidden') &&
    document.getElementById('ts-line-loading').classList.contains('is-hidden')
   );

   // Case 3: Joint refresh while switching only line chart mid-flight.
   pendingSeries.length = 0;
   const refreshPromise = page.evaluate(() => window.trafficStatsRefresh());
   await waitUntil(() => pendingSeries.length === 2, 'joint refresh bar + line in flight');
   await page.locator('#ts-trend-switch button[data-mode="total"]').click();
   await waitUntil(() => pendingSeries.length === 3, 'single-chart switch adds 3rd request');
   while (pendingSeries.length) pendingSeries.shift().resolve();
   await refreshPromise;
   await page.waitForFunction(() =>
    document.getElementById('ts-bar-loading').classList.contains('is-hidden') &&
    document.getElementById('ts-line-loading').classList.contains('is-hidden')
   );

   assert.deepEqual(errors, []);
   await page.close();
  }
  console.log('Traffic calendar: month navigation, date selection, today, outside close, mobile bounds, race guards and JavaScript errors passed.');
 } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exit(1); });

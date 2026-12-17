// Disposable dashboard check. The fixture supplies a private input file, never credentials on argv.
const assert = require('node:assert/strict');
const path = require('node:path');
const { chromium } = require('playwright');
const { readInput } = require('./input.cjs');
assert.equal(require('playwright/package.json').version, require('./package.json').devDependencies.playwright);

// Check composited pixels, not Grafana's internal layer classes or canvas type.
async function maps(page, signoz = false) {
  const plotted = [];
  for (const [index, title] of ['Requests by country', 'GeoIP blocks by country'].entries()) {
    const heading = page.getByText(title, {exact: true});
    await heading.scrollIntoViewIfNeeded();
    const deadline = Date.now() + 20000;
    while (true) {
      const {x, y} = await heading.boundingBox();
      const {width} = page.viewportSize();
      // Leave out the title, legend and zoom controls. The smoke uses the dashboard's fixed grid.
      const area = {x: x + 24, y: y + 36, width: (width > 800 ? width / 2 : width) - (signoz ? 130 : 78), height: 314};
      const png = await page.screenshot({clip: area});
      const {dots, land} = await page.evaluate(async ({png, index, signoz}) => {
        const bytes = Uint8Array.from(atob(png), c => c.charCodeAt(0));
        const bitmap = await createImageBitmap(new Blob([bytes], {type: 'image/png'}));
        const ctx = new OffscreenCanvas(bitmap.width, bitmap.height).getContext('2d');
        ctx.drawImage(bitmap, 0, 0);
        const {data} = ctx.getImageData(0, 0, bitmap.width, bitmap.height);
        bitmap.close();
        let dots = 0, land = 0;
        for (let i = 0; i < data.length; i += 4) {
          const [r, g, b] = [data[i], data[i + 1], data[i + 2]];
          if (signoz) {
            if (Math.max(r, g, b) - Math.min(r, g, b) > 60) dots++;
            if (b > r + 5 && b > 34 && b < 65) land++;
          } else {
            if (index ? r > g + 55 && r > b + 75 : g > r + 65 && b > r + 50) dots++;
            if (b > r + 5 && b - r < 50 && b > 60 && b < 180) land++;
          }
        }
        return {dots, land};
      }, {png: png.toString('base64'), index, signoz});
      if (dots > (signoz ? 1500 : 150) && land > 2000) {
        plotted.push(dots);
        break;
      }
      assert(Date.now() < deadline, 'missing map markers or land');
      await page.waitForTimeout(300);
    }
  }
  // Allowed US and BR add substantial shaded area to the first map only.
  if (signoz) assert(plotted[0] > plotted[1] + 1500);
}

(async () => {
  const input = readInput();
  for (const port of [input.grafana, input.signoz].filter(Boolean)) {
    assert(Number.isInteger(port) && port > 0 && port < 65536);
  }
  const browser = await chromium.launch({headless: true});
  const page = await browser.newPage({viewport: {width: 1480, height: 980}});
  const remoteMaps = new Set();
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.hostname === '127.0.0.1' && [input.grafana, input.signoz].includes(Number(url.port))) {
      return route.continue();
    }
    if (['image', 'xhr', 'fetch'].includes(route.request().resourceType())) remoteMaps.add(url.hostname);
    return route.abort();
  });
  let dashboard = false;
  try {
    await page.goto(`http://127.0.0.1:${input.grafana}/login`);
    await page.getByLabel('Email or username').fill('fluxheim');
    await page.getByLabel('Password', {exact: true}).fill(input.password);
    await page.getByRole('button', {name: 'Log in', exact: true}).click();
    await page.waitForURL(url => !url.pathname.startsWith('/login'));
    dashboard = true;
    const filters = new URLSearchParams({from: 'now-5m', to: 'now', 'var-job': 'fluxheim-otlp',
      'var-vhost': 'geo', kiosk: 'true', theme: 'dark'});
    await page.goto(`http://127.0.0.1:${input.grafana}/d/fluxheim-geoip-v1?${filters}`);
    await page.getByText('Requests by country', {exact: true}).waitFor();
    await maps(page);
    await page.screenshot({path: path.join(input.output, 'grafana-geoip.png')});
    await page.setViewportSize({width: 412, height: 915});
    await page.reload();
    await maps(page);
    await page.screenshot({path: path.join(input.output, 'grafana-geoip-mobile.png')});
    await page.setViewportSize({width: 1480, height: 980});
    assert.equal(remoteMaps.size, 0, 'Grafana attempted an external map or asset request');
    dashboard = false;
    if (input.signoz) {
      await page.goto(`http://127.0.0.1:${input.signoz}/login`);
      await page.getByTestId('email').fill('fluxheim@example.test');
      await page.getByRole('button', {name: 'Next', exact: true}).click();
      await page.getByTestId('password').fill(input.password);
      await page.getByRole('button', {name: 'Sign in with Password', exact: true}).click();
      await page.waitForURL(url => !url.pathname.startsWith('/login'));
      dashboard = true;
      assert(/^[a-zA-Z0-9-]+$/.test(input.dashboard));
      await page.goto(`http://127.0.0.1:${input.signoz}/dashboard/${input.dashboard}?relativeTime=5m`);
      await page.getByText(input.geomap ? 'Requests by country' : 'Top countries by request rate', {exact: true}).waitFor();
      if (input.geomap) await maps(page, true);
      await page.waitForFunction(() => Array.from(document.querySelectorAll('canvas')).some(canvas => {
        if (canvas.width < 100 || canvas.height < 100) return false;
        const ctx = canvas.getContext('2d');
        if (!ctx) return false;
        const {data} = ctx.getImageData(0, 0, canvas.width, canvas.height);
        let colored = 0;
        for (let i = 0; i < data.length; i += 4) {
          if (data[i + 3] && Math.abs(data[i] - data[i + 2]) > 50) colored++;
        }
        return colored > 50;
      }));
      await page.screenshot({path: path.join(input.output, 'signoz-geoip.png')});
    }
  } catch (error) {
    if (dashboard) await page.screenshot({path: path.join(input.output, 'dashboard-failure.private.png')});
    throw error;
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error.name, error.stack.split('\n').filter(line => line.includes('geoip.cjs')).join('\n'));
  process.exitCode = 1;
});

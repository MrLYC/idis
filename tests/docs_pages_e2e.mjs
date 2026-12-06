/**
 * Real Chromium Playwright E2E for GitHub Pages (`docs/index.html`).
 *
 * Verifies the Left-UI / Right-Live-Stage Split Workbench in real headless Chromium:
 *   1. Zero console errors, zero pageerrors, zero external network requests.
 *   2. Desktop (1280x860) side-by-side layout geometry & zero horizontal overflow.
 *   3. All 5 guided missions & live cross-pane synchronization:
 *      - Connect & approval & 404 port isolation
 *      - Single-window privacy isolation & close-window guard
 *      - Weak Wi-Fi -> Self-check causal graph -> 1-click tuning convergence
 *      - Host lock-screen curtain & low-power pause
 *      - Viewer HUD control vs pinch-zoom mutual exclusion, movable soft keyboard & iPad bezel gestures
 *   4. Mobile (390x844) sticky stage layout, zero overflow & collapsible stage toggle.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const htmlPath = path.join(repoRoot, 'docs', 'index.html');
const require = createRequire(path.join(repoRoot, 'web-ui', 'package.json'));
const { chromium } = require('playwright-core');

function startStaticServer() {
  const html = fs.readFileSync(htmlPath, 'utf8');
  return new Promise((resolve, reject) => {
    const srv = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
    });
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}/`,
        close: () => new Promise((r) => srv.close(r)),
      });
    });
  });
}

async function main() {
  const srv = await startStaticServer();
  let browser;
  try {
    browser = await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });

    // 1. Desktop (1280x860) layout, zero network leaks & full 5-mission interactive E2E
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    const page = await ctx.newPage();
    const pageErrors = [];
    const consoleErrors = [];
    const externalReqs = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));
    page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
    await page.route('**/*', async (route) => {
      const u = route.request().url();
      if (u.startsWith(srv.url) || u.startsWith('data:')) {
        await route.continue();
      } else {
        externalReqs.push(u);
        await route.abort();
      }
    });

    await page.goto(srv.url, { waitUntil: 'networkidle' });

    const desktopLayout = await page.evaluate(() => {
      const left = document.getElementById('leftPanel').getBoundingClientRect();
      const right = document.getElementById('rightStage').getBoundingClientRect();
      return {
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        leftRight: left.right,
        rightLeft: right.left,
        sameRow: Math.abs(left.top - right.top) < 20,
      };
    });
    assert.equal(desktopLayout.overflow, false, 'desktop 1280px must have 0 horizontal overflow');
    assert.ok(desktopLayout.sameRow && desktopLayout.leftRight <= desktopLayout.rightLeft + 2, `desktop Left & Right panels must sit side-by-side without overlap: ${JSON.stringify(desktopLayout)}`);
    console.log('PASS [Docs E2E 1/6]: Desktop side-by-side split layout & zero overflow verified');

    // Mission 1: Scan -> Pending Approval -> Approve -> Port Isolation Probe
    await page.locator('#btnSimulateScan').click();
    await page.locator('#simPendingBanner.show').waitFor({ state: 'visible', timeout: 2000 });
    assert.ok((await page.locator('#webCurtainTitle').innerText()).includes('等待管理员审批'));
    await page.locator('#btnApproveTrust').click();
    await page.locator('#webPrivacyCurtain').waitFor({ state: 'hidden', timeout: 2000 });
    await page.locator('#btnProbePortIsolation').click();
    assert.ok((await page.locator('#webCurtainTitle').innerText()).includes('404'));
    console.log('PASS [Docs E2E 2/6]: Mission 1 (scan, approval banner & 404 port isolation) synced live');

    // Mission 2: Single-Window Privacy Share -> Chat Toast Isolated -> Close-Window Privacy Guard
    await page.locator('#mission-window').click();
    await page.locator('#macChatToast.show').waitFor({ state: 'visible', timeout: 2000 });
    assert.ok((await page.locator('#viewerPrivacyBadge').innerText()).includes('已隔离私聊弹窗'));
    await page.locator('#btnCloseSharedWindow').click();
    await page.locator('#webPrivacyCurtain.show').waitFor({ state: 'visible', timeout: 2000 });
    assert.ok((await page.locator('#webCurtainTitle').innerText()).includes('原共享窗口已关闭'));
    console.log('PASS [Docs E2E 3/6]: Mission 2 (single-window chat isolation & close-window guard) synced live');

    // Mission 3: Weak Wi-Fi -> Self-Check Causal Graph -> 1-Click Tuning Apply -> Healthy Convergence
    await page.locator('#mission-diag').click();
    await page.locator('#btnSimQuickDiag').click();
    await page.locator('#simTuningBox').waitFor({ state: 'visible', timeout: 2000 });
    assert.ok((await page.locator('#diagOverallPill').innerText()).includes('根因异常'));
    await page.locator('#btnSimApplyTuning').click();
    await page.locator('#simTuningBox').waitFor({ state: 'hidden', timeout: 2000 });
    assert.equal(await page.locator('#diagOverallPill').innerText(), '运行健康');
    // Keyboard activation on SVG causal graph node
    await page.locator('#dgNode-network').focus();
    await page.keyboard.press('Enter');
    console.log('PASS [Docs E2E 4/6]: Mission 3 (weak Wi-Fi -> causal self-check -> 1-click tuning convergence) synced live');

    // Mission 4 & 5: Lock Screen + Low Power, then Viewer HUD Control/Zoom Mutual Exclusion + Movable Kbd + iPad Gesture
    await page.locator('#mission-lock').click();
    await page.locator('#btnToggleHostLock').click();
    await page.locator('#macLockCurtain.show').waitFor({ state: 'visible', timeout: 2000 });
    await page.locator('#ipadPrivacyCurtain.show').waitFor({ state: 'visible', timeout: 2000 });
    await page.locator('#btnSimToggleLowPower').click();
    await page.locator('#tabBtn-overview').click();
    assert.equal(await page.locator('#webPortStateBadge').innerText(), '省电已暂停');

    await page.locator('#mission-gesture').click();
    assert.equal(await page.locator('#viewerZoomBadge').innerText(), '缩放 150%');
    await page.locator('#btnViewerToggleCtrl').click();
    assert.equal(await page.locator('#viewerZoomBadge').innerText(), '缩放 100%');
    assert.equal(await page.locator('#btnViewerZoomIn').isDisabled(), true, 'remote control must disable zoom buttons');
    await page.locator('#btnViewerToggleKbd').click();
    await page.locator('#simKbdDock.show').waitFor({ state: 'visible', timeout: 2000 });
    await page.locator('#btnViewerMoveKbd').click();
    assert.ok(await page.locator('#simKbdDock').evaluate((el) => el.classList.contains('dock-top')));
    await page.locator('[data-trigger-zone="rt"]').click();
    await page.locator('#ipadPrivacyCurtain.show').waitFor({ state: 'visible', timeout: 2000 });
    console.log('PASS [Docs E2E 5/6]: Missions 4 & 5 (lock/low-power, control-zoom mutual exclusion, movable kbd & iPad gesture) verified');

    assert.deepEqual(externalReqs, [], `docs/index.html must make 0 external requests, saw: ${externalReqs.join(', ')}`);
    assert.deepEqual(pageErrors, [], `unexpected pageerrors: ${pageErrors.join('; ')}`);
    assert.deepEqual(consoleErrors, [], `unexpected console.errors: ${consoleErrors.join('; ')}`);
    await ctx.close();

    // 2. Mobile 390x844 viewport: 0 overflow, sticky stage above controls & collapse toggle
    const mCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const mPage = await mCtx.newPage();
    await mPage.goto(srv.url, { waitUntil: 'networkidle' });
    const mobLayout = await mPage.evaluate(() => {
      const left = document.getElementById('leftPanel').getBoundingClientRect();
      const right = document.getElementById('rightStage').getBoundingClientRect();
      return {
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        stageAboveControls: right.top < left.top,
      };
    });
    assert.equal(mobLayout.overflow, false, 'mobile 390px must have 0 horizontal overflow');
    assert.equal(mobLayout.stageAboveControls, true, 'mobile stage must sit above controls');
    await mPage.locator('#btnMobileStageToggle').click();
    assert.ok(await mPage.locator('#rightStage').evaluate((el) => el.classList.contains('mobile-collapsed')));
    await mPage.locator('#btnMobileStageToggle').click();
    assert.ok(await mPage.locator('#rightStage').evaluate((el) => !el.classList.contains('mobile-collapsed')));
    await mCtx.close();
    console.log('PASS [Docs E2E 6/6]: Mobile 390px layout (0 overflow, sticky collapsible stage) verified');
  } finally {
    if (browser) await browser.close();
    await srv.close();
  }
}

main().catch((err) => {
  console.error('DOCS E2E FAILED:', err);
  process.exit(1);
});

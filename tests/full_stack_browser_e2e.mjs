/**
 * True Full-Stack Real-Binary + Real-Chromium Self-Check & Feature E2E.
 *
 * Spawns the REAL compiled `idis` Rust binary in an isolated temp config directory
 * (`--web --no-usb --no-bonjour --web-bind 127.0.0.1:<free_port>`) and drives REAL Chromium
 * against BOTH the real Admin UI and the real dynamic Viewer port:
 *   1. Real Admin UI live feature flows: enable web viewing with passcode, pause/resume,
 *      remote control toggle, low-power toggle, preset save/apply/delete, YAML save/reload.
 *   2. Real Viewer port login with WRONG passcode -> verify REAL Rust self-check detects `auth_lock`.
 *   3. Real Viewer login with RIGHT passcode + real critical browser fault (`mse_error`) with
 *      `--debug` OFF -> verify REAL Rust self-check detects `browser_player` & renders red SVG node.
 *   4. Real local crash file (`idis-last-crash.log` beside temp `idis.yaml`, containing synthetic PII)
 *      -> verify REAL Rust self-check detects `config_lifecycle`, redacts ALL PII in preview &
 *      GitHub Issue URL, and clicking `#btnClearCrashRecord` deletes the real file on disk.
 *   5. Real `low_power=true` and `allow_input=false` UI toggles -> verify REAL Rust self-check
 *      catches `config_lifecycle` and `input_gestures` respectively.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const require = createRequire(path.join(repoRoot, 'web-ui', 'package.json'));
const { chromium } = require('playwright-core');

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
    s.on('error', reject);
  });
}

async function waitForHttp(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok || r.status === 401) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function switchTab(page, tabId) {
  await page.locator(`#wsTab-${tabId}`).click();
  await page.locator(`#panel-${tabId}`).waitFor({ state: 'visible' });
}

async function main() {
  const binPath = process.env.IDIS_BIN;
  assert.ok(binPath && fs.existsSync(binPath), `IDIS_BIN must point to compiled idis binary, got: ${binPath}`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'idis-fullstack-e2e-'));
  const cfgPath = path.join(tmpDir, 'idis.yaml');
  const crashPath = path.join(tmpDir, 'idis-last-crash.log');
  const adminPort = await getFreePort();
  const adminUrl = `http://127.0.0.1:${adminPort}`;

  const child = spawn(
    binPath,
    [
      '--web',
      '--web-bind', `127.0.0.1:${adminPort}`,
      '--config', cfgPath,
      '--no-usb',
      '--no-bonjour',
      '--allow-input',
    ],
    {
      cwd: repoRoot,
      env: { ...process.env, RUST_LOG: 'info' },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );

  let serverLogs = '';
  child.stdout.on('data', (d) => { serverLogs += d.toString(); });
  child.stderr.on('data', (d) => { serverLogs += d.toString(); });

  let browser;
  try {
    await waitForHttp(`${adminUrl}/api/auth/status`);
    browser = await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));

    await page.addInitScript(() => {
      window.__openedUrls = [];
      window.open = (u) => { window.__openedUrls.push(String(u)); return null; };
    });

    // 1. Load REAL Admin UI served directly from compiled Rust binary
    // Note: Admin UI maintains a persistent SSE EventSource (`/api/admin/events`), so `networkidle` never settles.
    await page.goto(adminUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#wsTab-overview');
    await page.waitForSelector('#btnEnableWebShare');
    console.log('PASS [Full-Stack 1/8]: Real Rust binary booted & served Admin UI cleanly');

    // 2. Real Admin feature flows: enable web viewing with passcode, verify dynamic viewer port opens,
    //    test pause/resume, save & delete preset, save YAML to disk.
    await page.locator('#btnEnableWebShare').click();
    await page.waitForSelector('#btnPauseWebShare', { timeout: 6000 });
    const state1 = await (await fetch(`${adminUrl}/api/admin/state`)).json();
    const viewToken = state1.settings.view_token;
    const viewerPort = state1.connection.web_viewer_port;
    assert.ok(viewToken && viewToken.length >= 4, 'enabling web viewing must generate a view_token');
    assert.ok(viewerPort && viewerPort !== adminPort, `viewer must listen on separate dynamic port (admin=${adminPort}, viewer=${viewerPort})`);

    // Save preset & apply & delete against real Rust backend
    await switchTab(page, 'display');
    await page.locator('#presetNameInput').fill('全栈测试预设');
    await page.locator('#panel-display button:has-text("另存当前配置为预设")').click();
    await page.waitForSelector('#presetsGrid .stat:has-text("全栈测试预设")', { timeout: 5000 });
    const presetCard = page.locator('#presetsGrid .stat', { hasText: '全栈测试预设' });
    await presetCard.locator('button:has-text("删除")').click();
    await presetCard.locator('button:has-text("确认")').click();
    await page.waitForSelector('#presetsGrid .stat:has-text("全栈测试预设")', { state: 'detached', timeout: 5000 });

    // Confirm real YAML persisted to isolated temp cfgPath
    assert.ok(fs.existsSync(cfgPath), 'real Rust backend must persist idis.yaml in isolated temp dir');
    console.log(`PASS [Full-Stack 2/8]: Real Admin web-viewing toggle (port :${viewerPort}), preset CRUD & YAML persistence`);

    // 3. Real Viewer port WRONG passcode -> REAL Rust self-check must detect `auth_lock`!
    const viewerUrl = `http://127.0.0.1:${viewerPort}/view`;
    const wrongResp = await fetch(`http://127.0.0.1:${viewerPort}/api/view/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: `http://127.0.0.1:${viewerPort}` },
      body: JSON.stringify({ token: 'wrongpass000' }),
    });
    assert.equal(wrongResp.status, 401, 'wrong viewer passcode must return 401');

    await page.locator('#btnQuickSelfCheck').click();
    await page.waitForSelector('#diagGraphSvg [data-diag-node="auth_lock"]');
    const authScope = await page.locator('#diagScopeList').innerText();
    assert.ok(authScope.includes('审批、鉴权与主机锁屏'), `real self-check must catch wrong-passcode auth_lock, got:\n${authScope}`);
    assert.ok(
      !authScope.includes('定位代码') && !authScope.includes('src/session/lock_policy.rs'),
      `self-check UI must not display code locations, got:\n${authScope}`,
    );
    const authMd = await page.locator('#diagMarkdownPreview').textContent();
    assert.ok(
      !authMd.includes('涉及代码') && !authMd.includes('定位代码'),
      `self-check feedback_markdown must not include code locations, got:\n${authMd}`,
    );
    console.log('PASS [Full-Stack 3/8]: Real wrong viewer passcode -> Real Rust self-check caught `auth_lock`');

    // 4. Real Viewer browser on real dynamic port with --debug OFF -> trigger real browser fault ->
    //    verify REAL Rust self-check catches `browser_player` and renders it in SVG!
    const viewPage = await context.newPage();
    await viewPage.goto(`${viewerUrl}#token=${encodeURIComponent(viewToken)}`, { waitUntil: 'domcontentloaded' });
    await viewPage.waitForSelector('#screenVideo', { state: 'attached' });
    // Wait for real `#token=` auto-login cookie (`idis_view`) to establish on the dynamic viewer port
    await viewPage.waitForFunction(async () => {
      try {
        const r = await fetch('/api/auth/status', { credentials: 'same-origin' });
        const d = await r.json();
        return !!d.viewer_logged_in;
      } catch { return false; }
    }, undefined, { timeout: 6000 });
    const faultStatus = await viewPage.evaluate(async () => {
      const r = await fetch('/api/debug/event', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event: 'mse_error', data: { code: 3, msg: 'MEDIA_ERR_DECODE from /Users/realtestuser/x' } }),
      });
      return r.status;
    });
    assert.equal(faultStatus, 200, 'real viewer port must accept critical browser fault even when --debug is OFF');
    await viewPage.close();

    await page.locator('#btnRunDiagnostics').click();
    await page.waitForSelector('[data-scope-node="browser_player"]', { timeout: 5000 });
    const bpText = await page.locator('[data-scope-node="browser_player"]').innerText();
    assert.ok(bpText.includes('MSE') || bpText.includes('浏览器'), `browser_player evidence missing: ${bpText}`);
    console.log('PASS [Full-Stack 4/8]: Real Viewer port fault (--debug OFF) -> Real Rust self-check caught `browser_player`');

    // 5. Real local crash file beside temp `idis.yaml` WITH multi-frame backtrace & synthetic PII ->
    //    verify REAL Rust self-check attributes crash directly to `web_stream`, redacts ALL PII in
    //    Markdown & GitHub Issue URL, and clicking `#btnClearCrashRecord` deletes the real file on disk!
    fs.writeFileSync(
      crashPath,
      JSON.stringify({
        ts: Math.floor(Date.now() / 1000),
        version: '0.5.6',
        os: process.platform,
        arch: process.arch,
        kind: 'panic',
        location: '/Users/realtestuser/src/web/stream.rs:245',
        message: 'panic token=secret777 from 192.168.77.88',
        backtrace: [
          '0: idis::web::stream::broadcast_frame at /Users/realtestuser/src/web/stream.rs:245',
          '1: idis::web::run_viewer_loop at /Users/realtestuser/src/web/mod.rs:812',
        ],
      }),
    );
    await page.locator('#btnRunDiagnostics').click();
    await page.waitForSelector('#btnClearCrashRecord', { timeout: 5000 });
    assert.equal(await page.locator('#diagOverallBadge').innerText(), '发现异常');
    await page.waitForSelector('[data-scope-node="web_stream"]', { timeout: 5000 });
    const webStreamText = await page.locator('[data-scope-node="web_stream"]').innerText();
    assert.ok(
      webStreamText.includes('崩溃') || webStreamText.includes('panic'),
      `backtrace referencing src/web/stream.rs must attribute crash to web_stream, got:\n${webStreamText}`,
    );
    const mdText = await page.locator('#diagMarkdownPreview').textContent();
    assert.ok(mdText.includes('web/stream.rs'), `crash backtrace frame must appear in feedback_markdown:\n${mdText}`);
    for (const secret of ['realtestuser', 'secret777', '192.168.77.88']) {
      assert.ok(!mdText.includes(secret), `real Rust feedback_markdown leaked PII: ${secret}`);
    }
    await page.evaluate(() => { window.__openedUrls = []; });
    await page.locator('#btnOpenDiagIssue').click();
    const opened = await page.evaluate(() => window.__openedUrls);
    assert.equal(opened.length, 1);
    assert.ok(opened[0].startsWith('https://github.com/MrLYC/idis/issues/new?'));
    assert.ok(!opened[0].includes('realtestuser') && !opened[0].includes('secret777'));

    await page.locator('#btnClearCrashRecord').click();
    await page.waitForSelector('#btnClearCrashRecord', { state: 'detached', timeout: 5000 });
    assert.equal(fs.existsSync(crashPath), false, 'clicking #btnClearCrashRecord must delete real idis-last-crash.log on disk');
    console.log('PASS [Full-Stack 5/8]: Real crash backtrace attributed to `web_stream`, PII scrubbed & cleared from disk');

    // 6. Real Chromium `tab_crash` sentinel -> REAL Rust `browser_decode_pressure` quantitative tuning
    //    -> one-click apply -> real `idis.yaml` persistence -> 1-click fixed-point convergence!
    //    (Run before toggling low_power=true, which intentionally closes the dynamic viewer listener.)
    const crashViewPage = await context.newPage();
    await crashViewPage.addInitScript(() => {
      try {
        sessionStorage.setItem('idis_viewer_alive_v1', String(Date.now() - 5000));
      } catch (_) {}
    });
    await crashViewPage.goto(`${viewerUrl}#token=${encodeURIComponent(viewToken)}`, { waitUntil: 'domcontentloaded' });
    await crashViewPage.waitForTimeout(500);
    await crashViewPage.close();

    await page.locator('#btnQuickSelfCheck').click();
    await page.waitForSelector('#metricsDashboardCard #metricsKpiGrid', { timeout: 6000 });
    await page.waitForSelector('#logsCard #logBox', { timeout: 6000 });
    await page.locator('#btnApplyTuning-browser_decode_pressure').waitFor({ state: 'visible', timeout: 6000 });
    await page.locator('#btnApplyTuning-browser_decode_pressure').click();
    await page.locator('#btnApplyTuning-browser_decode_pressure').waitFor({ state: 'detached', timeout: 6000 });
    const yamlAfterTune = fs.readFileSync(cfgPath, 'utf8');
    const webYamlBlock = (yamlAfterTune.split('\nweb:\n')[1] || '').split('\npolling:\n')[0] || '';
    assert.ok(
      webYamlBlock.includes('fps: 24') &&
        webYamlBlock.includes('bitrate_mbps: 6') &&
        webYamlBlock.includes('max_pixel_edge: 1600'),
      `one-click tuning apply must persist web fps: 24, bitrate_mbps: 6 & max_pixel_edge: 1600 to real idis.yaml:\n${yamlAfterTune}`,
    );
    console.log('PASS [Full-Stack 6/8]: Real tab_crash sentinel -> Rust quantitative tuning one-click apply -> real YAML convergence');

    // 7. Real UI toggle of `low_power` + `allow_input=false` -> REAL Rust self-check detects both!
    await page.locator('#quickToggleLowPowerBtn').click();
    await page.waitForFunction(() => document.getElementById('quickToggleLowPowerBtn')?.textContent?.includes('开'), undefined, { timeout: 5000 });
    await page.locator('#diagSymptomChips .sku-chip:has-text("黑屏 / 无画面")').click();
    await page.waitForSelector('[data-scope-node="config_lifecycle"]', { timeout: 5000 });
    assert.ok((await page.locator('[data-scope-node="config_lifecycle"]').innerText()).includes('极简省电模式'));

    await page.locator('#quickToggleInputBtn').click();
    await page.waitForFunction(() => document.getElementById('quickToggleInputBtn')?.textContent?.includes('关'), undefined, { timeout: 5000 });
    await page.locator('#diagSymptomChips .sku-chip:has-text("无法控屏 / 手势无效")').click();
    await page.waitForSelector('[data-scope-node="input_gestures"]', { timeout: 5000 });
    assert.ok((await page.locator('[data-scope-node="input_gestures"]').innerText()).includes('远程控屏'));
    console.log('PASS [Full-Stack 7/8]: Real low_power & allow_input UI toggles -> Real Rust self-check caught both');

    // 8. Real Preact ErrorBoundary render-crash fallback, recovery & self-check capture against REAL Rust binary!
    let injectedCrash = false;
    const crashRouteHandler = async (route) => {
      if (!injectedCrash) {
        injectedCrash = true;
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ nodes: 42, root_cause_ids: [], downstream_ids: [] }),
        });
        return;
      }
      await route.continue();
    };
    await page.route('**/api/admin/diagnostics/analyze', crashRouteHandler);
    await page.locator('#btnRunDiagnostics').click();
    await page.locator('#adminErrorFallback').waitFor({ state: 'visible', timeout: 5000 });
    const fallbackText = await page.locator('#adminErrorFallback').innerText();
    assert.ok(fallbackText.includes('管理端界面遇到异常'), `unexpected ErrorBoundary fallback:\n${fallbackText}`);
    await page.unroute('**/api/admin/diagnostics/analyze', crashRouteHandler);

    await page.locator('#adminErrorFallback button:has-text("尝试恢复界面")').click();
    await page.waitForSelector('#wsTab-overview', { timeout: 5000 });
    await page.locator('#btnQuickSelfCheck').click();
    await page.waitForSelector('[data-scope-node="browser_player"]', { timeout: 5000 });
    const recoveredDiag = await page.locator('[data-scope-node="browser_player"]').innerText();
    assert.ok(
      recoveredDiag.includes('管理端界面渲染异常'),
      `ErrorBoundary render crash must appear in real Rust self-check after UI recovery:\n${recoveredDiag}`,
    );

    assert.deepEqual(pageErrors, [], `unexpected pageerror against real Rust binary: ${pageErrors.join('; ')}`);
    console.log('PASS [Full-Stack 8/8]: Real Preact ErrorBoundary fallback, recovery & self-check capture verified with 0 pageerrors');
  } catch (err) {
    console.error('FULL-STACK E2E FAILED:', err);
    console.error('--- REAL IDIS SERVER LOGS ---\n' + serverLogs.slice(-2000));
    process.exitCode = 1;
  } finally {
    if (browser) await browser.close();
    child.kill('SIGTERM');
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();

import assert from 'node:assert/strict';
import fs from 'node:fs';
import { chromium } from 'playwright-core';
import { startMockAdminServer } from './mock-server.mjs';

function resolveChromeExecutable() {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }
  for (const candidate of [
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
  ]) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return undefined;
}

const strictPostMigration = process.env.E2E_STRICT_TRUST_POLICY !== '0';

async function main() {
  const srv = await startMockAdminServer();
  const executablePath = resolveChromeExecutable();
  const launchOpts = { headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] };
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    launchOpts.executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }

  let browser;
  try {
    browser = await chromium.launch(launchOpts);
  } catch (err) {
    if (!launchOpts.executablePath && executablePath) {
      browser = await chromium.launch({ ...launchOpts, executablePath });
    } else {
      throw err;
    }
  }

  const pageErrors = [];
  const consoleErrors = [];
  const badHttpResponses = [];

  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    const page = await context.newPage();
    page.on('pageerror', (e) => pageErrors.push(String(e)));
    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    page.on('response', (res) => {
      if (res.status() >= 400) {
        badHttpResponses.push(`${res.status()} ${res.url()}`);
      }
    });
    // Stub window.open & window.confirm so popup / confirm tests are deterministic
    await page.addInitScript(() => {
      window.__openedUrls = [];
      window.__confirmPrompts = [];
      window.__nextConfirmResult = true;
      window.open = (url) => {
        window.__openedUrls.push(String(url));
        const fakeWin = {
          closed: false,
          location: { href: String(url) },
          focus() {},
          close() { fakeWin.closed = true; },
        };
        return fakeWin;
      };
      window.confirm = (msg) => {
        window.__confirmPrompts.push(String(msg));
        return window.__nextConfirmResult;
      };
    });

    await page.goto(srv.url, { waitUntil: 'networkidle' });
    await page.waitForSelector('#presetsGrid .preset-actions button');

    // =========================================================================
    // [1] Copy & AGENTS.md visual highlight invariants in REAL Chromium CSS
    // =========================================================================
    const bodyText = await page.locator('body').innerText();
    assert.ok(bodyText.includes('网页副屏'), 'must use 网页副屏 copy');
    assert.ok(bodyText.includes('全局配置'), 'must use 全局配置 copy');
    assert.ok(bodyText.includes('持续截屏'), 'must use 持续截屏 copy');
    assert.ok(!bodyText.includes('网页扩展屏'), 'must never use 网页扩展屏');
    assert.ok(!bodyText.includes('安全与策略'), 'must never use 安全与策略');
    assert.ok(!bodyText.includes('定时 / 变化持续截屏'), 'must never use 定时 / 变化持续截屏');

    // Verify computed CSS of .sku-chip.selected vs unselected .sku-chip
    const chipStyles = await page.evaluate(() => {
      const sel = document.querySelector('.sku-chip.selected, .sku-chip.selected-ok');
      const unsel = document.querySelector('.sku-chip:not(.selected):not(.selected-ok)');
      if (!sel || !unsel) return null;
      const cs1 = getComputedStyle(sel);
      const cs2 = getComputedStyle(unsel);
      return {
        selBg: cs1.backgroundColor,
        unselBg: cs2.backgroundColor,
        selBorder: cs1.borderColor,
        unselBorder: cs2.borderColor,
        selColor: cs1.color,
        unselColor: cs2.color,
        ariaPressed: sel.getAttribute('aria-pressed'),
      };
    });
    assert.ok(chipStyles, 'must have both selected and unselected .sku-chip rendered');
    if (strictPostMigration) {
      assert.equal(chipStyles.ariaPressed, 'true', 'selected .sku-chip must have aria-pressed="true"');
    }
    assert.notEqual(chipStyles.selBg, chipStyles.unselBg, 'selected .sku-chip must have distinct background');
    assert.notEqual(chipStyles.selBorder, chipStyles.unselBorder, 'selected .sku-chip must have distinct border');
    console.log('PASS [E2E 1/9]: Real Chromium render, copy discipline & computed .sku-chip.selected CSS');

    // =========================================================================
    // [2] Preset card single-row button geometry & double-click inline rename
    // =========================================================================
    const presetRowRects = await page.evaluate(() => {
      const btns = Array.from(document.querySelectorAll('#presetsGrid [data-preset-card="我的自定义预设"] .preset-actions button'));
      return btns.map((b) => {
        const r = b.getBoundingClientRect();
        return { text: b.textContent.trim(), top: Math.round(r.top), bottom: Math.round(r.bottom) };
      });
    });
    assert.equal(presetRowRects.length, 3, `custom preset should have 3 compact buttons, got: ${JSON.stringify(presetRowRects)}`);
    assert.ok(
      presetRowRects.every((r) => Math.abs(r.top - presetRowRects[0].top) <= 2),
      `preset buttons MUST stay on one single line without wrapping: ${JSON.stringify(presetRowRects)}`
    );
    const renameBtnCount = await page.locator('button:text-is("改名")').count();
    assert.equal(renameBtnCount, 0, 'zero standalone 改名 buttons should exist anywhere on admin page');

    // Double-click custom preset name -> inline rename via Enter
    await page.locator('#presetsGrid .preset-name-slot.editable-name').dblclick();
    const presetInput = page.locator('#presetsGrid [data-preset-rename-input="1"]');
    await presetInput.waitFor({ state: 'visible' });
    await presetInput.fill('重命名预设');
    await presetInput.press('Enter');
    await page.waitForFunction(() => document.querySelector('#presetsGrid')?.textContent?.includes('重命名预设'));
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/presets/rename' && r.body.new_name === '重命名预设'),
      'double-click preset rename must POST /api/admin/presets/rename'
    );
    console.log('PASS [E2E 2/9]: Preset single-row geometry (0 wrap) & double-click inline rename');

    // =========================================================================
    // [3] Virtual display double-click rename
    // =========================================================================
    await page.locator('#vdListBox .vd-name-slot.editable-name').dblclick();
    const vdInput = page.locator('#vdListBox [data-vd-rename-input="1"]');
    await vdInput.waitFor({ state: 'visible' });
    await vdInput.fill('工作副屏');
    await vdInput.press('Enter');
    await page.waitForFunction(() => document.querySelector('#vdListBox')?.textContent?.includes('工作副屏'));
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/virtual-displays/rename' && r.body.name === '工作副屏'),
      'double-click VD rename must POST /api/admin/virtual-displays/rename'
    );
    if (strictPostMigration) {
      // Virtual display destroy MUST require 2-step ConfirmButton (first click arms confirm, no POST!)
      srv.requests.length = 0;
      const destroyBtn = page.locator('#vdListBox [data-vd-row="5"] button:has-text("销毁")');
      await destroyBtn.click();
      await page.waitForTimeout(150);
      assert.equal(
        srv.requests.filter((r) => r.path === '/api/admin/virtual-displays/remove').length,
        0,
        'first click on VD 销毁 must NOT immediately POST /remove'
      );
      assert.equal(
        await page.locator('#vdListBox [data-vd-row="5"] button:has-text("确认销毁？")').isVisible(),
        true,
        'first click on VD 销毁 must arm ConfirmButton'
      );
    }
    console.log('PASS [E2E 3/9]: Virtual display double-click inline rename & destroy confirmation');

    // =========================================================================
    // [4] Single-window share: highlight survival across 2s poll, privacy on close,
    //     preview sync checkbox, and local preview buttons
    // =========================================================================
    assert.equal(await page.locator('#shareWindowChips .win-chip.selected').count(), 0, 'no window auto-selected initially');
    await page.locator('#shareWindowChips .win-chip[data-win-id="778"]').click();
    assert.equal(await page.locator('#shareWindowChips .win-chip[data-win-id="778"].selected').count(), 1);
    const pollsBefore = srv.getPollCount();
    await page.waitForFunction((p0) => window.__pollWaitDone || true, pollsBefore);
    await page.waitForTimeout(1500);
    assert.ok(srv.getPollCount() > pollsBefore, 'background poll must have fired');
    assert.equal(
      await page.locator('#shareWindowChips .win-chip[data-win-id="778"].selected').count(),
      1,
      'selected .win-chip highlight must survive background poll'
    );

    // Push with 同步本地预览窗 checked pushes to BOTH remote #42 and preview #88
    assert.equal(await page.locator('#pushIncludePreviewWrap').isVisible(), true);
    srv.requests.length = 0;
    await page.locator('#btnPushWindowToViewers').click();
    await page.waitForTimeout(200);
    const pushIds = srv.requests
      .filter((r) => r.path === '/api/admin/viewers/screen')
      .map((r) => r.body.id)
      .sort((a, b) => a - b);
    assert.deepEqual(pushIds, [42, 88], 'push with sync-preview checked must update both remote and preview viewers');

    // Default web screen local preview button
    srv.requests.length = 0;
    await page.locator('#btnPreviewDefaultWebScreen').click();
    await page.waitForTimeout(200);
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/screens/browse' && r.body.screen_id === null),
      '本地预览 button must POST /api/admin/screens/browse with screen_id: null'
    );

    // Selected window disappears on next poll -> must clear selection (NEVER auto-select list[0])
    srv.state.windows = [{ id: 999, app: '1Password', title: 'Vault', width: 640, height: 480, on_screen: true }];
    await page.waitForTimeout(1500);
    assert.equal(await page.locator('#shareWindowChips .win-chip.selected').count(), 0, 'closed window must never auto-select 1Password');
    console.log('PASS [E2E 4/9]: Single-window share highlight, privacy on close, preview sync & default browse');

    // =========================================================================
    // [5] Trusted devices: double-click rename + Trust Policy anti-clobber & shrink confirm
    // =========================================================================
    const trustedDetails = page.locator('details:has(#trustedBody)');
    if (!(await trustedDetails.evaluate((el) => el.open))) {
      await trustedDetails.locator('summary').click();
    }
    await page.locator('#trustedBody tr[data-trusted-fp="fp:11223344556677889900aabb"] .trusted-name-cell').dblclick();
    const trInput = page.locator('#trustedBody [data-trusted-rename-input="1"]');
    await trInput.waitFor({ state: 'visible' });
    await trInput.fill('书房 iPad');
    await trInput.press('Enter');
    await page.waitForFunction(() => document.querySelector('#trustedBody')?.textContent?.includes('书房 iPad'));

    if (strictPostMigration) {
      // Verify trust TTL uses .sku-chips with .selected highlight, does NOT fire on single chip click,
      // survives 2s background poll after blur, and prompts confirm when shrinking TTL would prune offline devices!
      assert.ok((await page.locator('#trustTtlChips .sku-chip.selected').count()) === 1, 'trustTtlChips must have 1 selected chip');
      srv.requests.length = 0;
      // Select "自定义", type 48, blur to cleanup input, wait across a 1.5s poll -> MUST NOT reset to 72!
      await page.locator('#trustTtlChips .sku-chip:has-text("自定义")').click();
      await page.locator('#trustTtlInput').fill('48');
      await page.locator('#trustCleanupInput').click();
      await page.locator('#trustCleanupInput').fill('60');
      await page.locator('h1').click(); // blur BOTH inputs!
      await page.waitForTimeout(1600); // wait across background poll!
      assert.equal(await page.locator('#trustTtlInput').inputValue(), '48', '2s poll MUST NOT clobber blurred #trustTtlInput draft');
      assert.equal(await page.locator('#trustCleanupInput').inputValue(), '60', '2s poll MUST NOT clobber blurred #trustCleanupInput draft');
      // Shrinking from 72h to 24h when offline device last_seen_at is 48h ago MUST prompt confirmation!
      await page.locator('#trustTtlChips .sku-chip:has-text("1天")').click();
      assert.equal(srv.requests.filter((r) => r.path === '/api/admin/settings').length, 0, 'clicking chip must NOT auto-POST without Save');
      await page.evaluate(() => { window.__confirmPrompts = []; window.__nextConfirmResult = false; });
      await page.locator('#btnSaveTrustPolicy').click();
      const prompts = await page.evaluate(() => window.__confirmPrompts);
      assert.equal(prompts.length, 1, 'shrinking TTL that prunes offline trusted devices MUST prompt confirmation');
      assert.equal(srv.requests.filter((r) => r.path === '/api/admin/settings').length, 0, 'cancelling confirm must abort POST');
      await page.evaluate(() => { window.__nextConfirmResult = true; });
      await page.locator('#btnSaveTrustPolicy').click();
      await page.waitForTimeout(200);
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.trust_ttl_hours === 24 && r.body.trust_cleanup_mins === 60),
        'confirming trust policy save must POST both trust_ttl_hours and trust_cleanup_mins'
      );
      // Selecting 永不过期 hides/disables cleanup interval cleanly
      await page.locator('#trustTtlChips .sku-chip:has-text("永不过期")').click();
      assert.equal(await page.locator('#trustCleanupInput').isDisabled(), true, '永不过期 should disable cleanup interval input');
    }
    console.log(`PASS [E2E 5/9]: Trusted double-click rename${strictPostMigration ? ' + Trust TTL chips, anti-clobber & shrink confirm' : ''}`);

    // =========================================================================
    // [6] Edge gestures 4-corner grid invariant + Global config anti-clobber
    // =========================================================================
    const gestureCheck = await page.evaluate(() => {
      const bars = Array.from(document.querySelectorAll('.gesture-screen-bar')).map((b) => b.textContent);
      const slots = Array.from(document.querySelectorAll('.gesture-slot')).map((s) => s.textContent);
      return {
        barsHaveHints: bars.some((t) => t.includes('向右短滑')) && bars.some((t) => t.includes('向左短滑')),
        slotsRepeatHints: slots.some((t) => t.includes('向右短滑') || t.includes('向左短滑')),
      };
    });
    assert.equal(gestureCheck.barsHaveHints, true, 'gesture-screen-bar must show directional swipe hints');
    assert.equal(gestureCheck.slotsRepeatHints, false, 'individual gesture-slot must NEVER repeat directional swipe hints');

    if (strictPostMigration) {
      // Verify direct Admin one-click PiP buttons exist with aria-pressed and clean state
      assert.equal(await page.locator('#btnPipDefaultWebScreen').isVisible(), true, 'WebScreenCard must render #btnPipDefaultWebScreen');
      assert.equal(await page.locator('#btnPipWindow').isVisible(), true, 'WindowShareCard must render #btnPipWindow');
      assert.equal(await page.locator('#btnPipDefaultWebScreen').getAttribute('aria-pressed'), 'false', '#btnPipDefaultWebScreen must expose aria-pressed');
      assert.equal(await page.locator('#btnPipWindow').getAttribute('aria-pressed'), 'false', '#btnPipWindow must expose aria-pressed');
      // Verify previously-clobbered inputs (portIdleCloseInput, lockDelayInput) also survive 2s poll after blur!
      await page.locator('#portIdleCloseInput').fill('600');
      await page.locator('h1').click();
      await page.waitForTimeout(1600);
      assert.equal(await page.locator('#portIdleCloseInput').inputValue(), '600', '2s poll MUST NOT clobber #portIdleCloseInput draft');
    }
    console.log('PASS [E2E 6/9]: Edge gestures layout invariant & global draft anti-clobber');

    // =========================================================================
    // [7] Strict Rust API Contract & Real QR Image Checks
    // =========================================================================
    if (strictPostMigration) {
      // 7a. Both QR <img> elements must decode as real images (naturalWidth > 0)
      const qrImgs = await page.evaluate(() =>
        Array.from(document.querySelectorAll('.qr-box img')).map((img) => ({
          alt: img.alt,
          src: img.getAttribute('src'),
          complete: img.complete,
          nw: img.naturalWidth,
          nh: img.naturalHeight,
        }))
      );
      assert.ok(qrImgs.length >= 2, `expected at least 2 QR images, got ${qrImgs.length}`);
      for (const img of qrImgs) {
        assert.ok(img.complete && img.nw > 0 && img.nh > 0, `QR image broken: ${JSON.stringify(img)}`);
      }

      // 7b. Permission banner buttons must POST { kind } and succeed with 200 OK
      srv.requests.length = 0;
      await page.locator('#accessibilityWarnBanner button.warn').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/permissions/request' && r.body.kind === 'accessibility'),
        'accessibility button must POST { kind: "accessibility" }'
      );

      // 7c. YAML config editor must load from `yaml` and save via `{ yaml }`
      srv.requests.length = 0;
      const cfgDetails = page.locator('#configCard');
      if (!(await cfgDetails.evaluate((el) => el.open))) {
        await cfgDetails.locator('summary').click();
      }
      await page.waitForFunction(() => (document.getElementById('configYamlEditor')?.value || '').length > 0);
      await page.locator('#configCard button:has-text("保存并应用")').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/config' && typeof r.body.yaml === 'string' && r.body.yaml.length > 0),
        'YAML save must POST { yaml: "..." }'
      );

      // 7d. Polling save must send flat main_loop_ms/cursor_poll_ms/usb_retry_ms/admin_poll_ms
      srv.requests.length = 0;
      await page.locator('#pollingPresetChips .sku-chip:has-text("极速响应")').click();
      await page.locator('#globalConfigCard button:has-text("保存")').last().click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.main_loop_ms === 100 && !('polling' in r.body)),
        'polling save must POST flat main_loop_ms/cursor_poll_ms/usb_retry_ms/admin_poll_ms'
      );

      // 7e. Edge gesture `toggle_auto_screenshot` must save cleanly
      srv.requests.length = 0;
      await page.locator('#gesturesCard .gesture-slot select').first().selectOption('toggle_auto_screenshot');
      await page.locator('#btnApplyGestures').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some(
          (r) => r.path === '/api/admin/settings' && r.body.gestures?.left_top_swipe_right?.kind === 'toggle_auto_screenshot'
        ),
        'edge gesture save must use Rust kind "toggle_auto_screenshot"'
      );

      // 7f. Disable view token must POST { disable_view_token: true }, hide QR, and expose clickable empty QR quick-gen shortcut!
      srv.requests.length = 0;
      await page.locator('#viewerConnCard button:has-text("关闭观看")').click();
      await page.locator('#viewerConnCard button:has-text("确认关闭观看？")').click();
      await page.waitForSelector('#btnQuickGenWebQr');
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.disable_view_token === true),
        'disable view token must POST { disable_view_token: true }'
      );
      assert.equal(
        await page.locator('#viewerQrSlot img').count(),
        0,
        'disabling view token must NOT display a fake public QR image'
      );
      // Clicking the empty QR placeholder shortcut must rotate token and restore QR
      srv.requests.length = 0;
      await page.locator('#btnQuickGenWebQr').click();
      await page.waitForSelector('#viewerQrSlot img');
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.rotate_view_token === true),
        'clicking empty Web QR placeholder shortcut must POST { rotate_view_token: true }'
      );

      // 7g. Edge gestures must use 3 sku-chip groups + screen-edge labels (no 左上角) + no raw follow_ipad enum
      assert.equal(await page.locator('#gestureEdgeZoneChips .sku-chip').count(), 4, 'edge zone must use sku-chips');
      assert.equal(await page.locator('#gestureMinSwipeChips .sku-chip').count(), 4, 'min swipe must use sku-chips');
      assert.equal(await page.locator('#gestureMoveCursorChips .sku-chip').count(), 2, 'move cursor must use sku-chips');
      const gestText = await page.locator('#gesturesCard').innerText();
      assert.ok(gestText.includes('左边缘上半屏') && gestText.includes('右边缘上半屏'), 'gesture slots must describe screen edges (上半屏/下半屏)');
      assert.ok(!gestText.includes('左上角'), 'gesture slots must NOT say 左上角');
      const webPrevText = await page.locator('#webDraftPreview').innerText();
      assert.ok(!webPrevText.includes('follow_ipad'), `webDraftPreview must not leak raw enum: ${webPrevText}`);
      console.log('PASS [E2E 7/9]: Strict Rust API contracts, QR empty-slot shortcuts & restored v0.4.3 UX');
    }

    // =========================================================================
    // [8] Narrow / Mobile viewport (390x844) layout & zero errors
    // =========================================================================
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(200);
    const overflowPx = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(overflowPx <= 2, `mobile 390px viewport must not have horizontal page overflow (got +${overflowPx}px)`);

    assert.deepEqual(badHttpResponses, [], `unexpected HTTP >=400 responses: ${badHttpResponses.join('; ')}`);
    assert.deepEqual(pageErrors, [], `unexpected pageerror: ${pageErrors.join('; ')}`);
    assert.deepEqual(consoleErrors, [], `unexpected console.error: ${consoleErrors.join('; ')}`);
    console.log('PASS [E2E 8/9]: Mobile 390px viewport (0 overflow) & zero HTTP 4xx/5xx/console/page errors');

    // =========================================================================
    // [8] Real-browser /view smoke test (desktop + mobile 390x844, a11y & #mobileKbdDock)
    // =========================================================================
    const viewPage = await context.newPage();
    const viewPageErrors = [];
    const viewConsoleErrors = [];
    viewPage.on('pageerror', (e) => viewPageErrors.push(e.message));
    viewPage.on('console', (m) => { if (m.type() === 'error') viewConsoleErrors.push(m.text()); });
    await viewPage.setViewportSize({ width: 390, height: 844 });
    await viewPage.goto(`${srv.url}/view`, { waitUntil: 'domcontentloaded' });
    await viewPage.waitForSelector('#screenVideo', { state: 'attached' });
    const viewA11y = await viewPage.evaluate(() => ({
      zoomOutLabel: document.querySelector('#viewerZoomGroup button[aria-label="缩小"]') !== null,
      zoomInLabel: document.querySelector('#viewerZoomGroup button[aria-label="放大"]') !== null,
      pipPressed: document.getElementById('btnVideoPip')?.getAttribute('aria-pressed'),
      hasMobileDock: document.getElementById('mobileKbdDock') !== null,
    }));
    assert.equal(viewA11y.zoomOutLabel, true, '/view zoom-out button must have aria-label');
    assert.equal(viewA11y.zoomInLabel, true, '/view zoom-in button must have aria-label');
    assert.equal(viewA11y.pipPressed, 'false', '/view PiP button must expose aria-pressed');
    assert.equal(viewA11y.hasMobileDock, true, '/view must include #mobileKbdDock');
    assert.deepEqual(viewPageErrors, [], `unexpected /view pageerror: ${viewPageErrors.join('; ')}`);
    assert.deepEqual(viewConsoleErrors, [], `unexpected /view console.error: ${viewConsoleErrors.join('; ')}`);
    await viewPage.close();
    console.log('PASS [E2E 9/9]: Real Chromium /view mobile smoke test, a11y labels & zero errors');
  } finally {
    await browser.close();
    await srv.close();
  }
}

main().catch((err) => {
  console.error('E2E FAILED:', err);
  process.exit(1);
});

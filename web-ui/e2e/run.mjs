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

async function switchTab(page, tabId) {
  await page.locator(`#wsTab-${tabId}`).click();
  await page.locator(`#panel-${tabId}`).waitFor({ state: 'visible' });
}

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
    await page.waitForSelector('#workspaceTabs #wsTab-overview');

    // =========================================================================
    // [1] Workspace Tabs, Copy Discipline & AGENTS.md Computed CSS Invariants
    // =========================================================================
    const tabCount = await page.locator('#workspaceTabs [role="tab"]').count();
    assert.equal(tabCount, 5, 'must render 5 task-oriented workspace tabs (including status)');

    // Inspect copy across all 5 tabs & verify ZERO emojis in any visible Admin <button>
    let allTabText = '';
    const emojiButtons = [];
    for (const t of ['overview', 'screens', 'display', 'status', 'system']) {
      await switchTab(page, t);
      allTabText += '\n' + (await page.locator('body').innerText());
      const badBtns = await page.evaluate(() => {
        const re = /[\p{Extended_Pictographic}\u2715]/u;
        return Array.from(document.querySelectorAll('button'))
          .filter((b) => {
            const style = getComputedStyle(b);
            return style.display !== 'none' && style.visibility !== 'hidden' && b.offsetParent !== null;
          })
          .map((b) => (b.textContent || '').trim())
          .filter((txt) => re.test(txt));
      });
      emojiButtons.push(...badBtns.map((txt) => `${t}:${txt}`));
    }
    assert.deepEqual(emojiButtons, [], `Admin <button> elements must contain ZERO emojis, found: ${JSON.stringify(emojiButtons)}`);
    assert.ok(allTabText.includes('实时中控'), 'must include 4-char 实时中控 tab');
    assert.ok(allTabText.includes('屏幕管理'), 'must include 4-char 屏幕管理 tab');
    assert.ok(allTabText.includes('操控手势'), 'must include 4-char 操控手势 tab');
    assert.ok(allTabText.includes('系统状态'), 'must include 4-char 系统状态 tab');
    assert.ok(allTabText.includes('屏幕涂鸦'), 'overview tab must render 屏幕涂鸦');
    assert.ok(!allTabText.includes('屏幕双向涂鸦标记'), 'must use concise 屏幕涂鸦 title');
    assert.equal(await page.locator('#btnGotoHotkeysManager').count(), 0, 'must not render standalone hotkey jump inside 屏幕涂鸦');
    assert.ok(allTabText.includes('系统概览'), 'status tab must render 系统概览');
    assert.ok(!allTabText.includes('系统概览与实时仪表盘'), 'status tab must use concise 系统概览 title');
    assert.ok(!allTabText.includes('实时直方图解析'), 'histogram heading must omit parenthetical note');
    assert.ok(allTabText.includes('应用窗口'), 'screens tab must render 应用窗口');
    assert.ok(!allTabText.includes('仅 macOS · 仅观看'), 'App Window card must omit 仅 macOS badge');
    assert.ok(!allTabText.includes('GitHub Releases RSS'), 'release notes must not emphasize GitHub Releases RSS');
    assert.ok(allTabText.includes('连接入口'), 'overview tab must render 连接入口');
    assert.ok(!allTabText.includes('设备连接与二维码'), 'overview tab must use concise 连接入口 title');
    assert.ok(allTabText.includes('无线设备'), 'overview tab must render 无线设备');
    assert.ok(!allTabText.includes('iPad 无线连接（Wi-Fi）'), 'overview tab must use concise 无线设备 title');
    assert.ok(!allTabText.includes('浏览器观看（网页副屏）'), 'overview tab must use concise 网页副屏 title');
    assert.ok(allTabText.includes('网页副屏'), 'must use 网页副屏 copy');
    assert.ok(allTabText.includes('全局配置'), 'must use 全局配置 copy');
    assert.ok(allTabText.includes('持续截屏'), 'must use 持续截屏 copy');
    assert.ok(!allTabText.includes('网页扩展屏'), 'must never use 网页扩展屏');
    assert.ok(!allTabText.includes('安全与策略'), 'must never use 安全与策略');
    assert.ok(!allTabText.includes('定时 / 变化持续截屏'), 'must never use 定时 / 变化持续截屏');

    // Verify duplicate Admin /view shortcut row is removed from overview PortsAndQrCard
    // while header #tabView continues to serve as the single unified /view shortcut.
    await switchTab(page, 'overview');
    assert.equal(await page.locator('#linkAdminScreenDirect').count(), 0, 'duplicate #linkAdminScreenDirect must be removed from PortsAndQrCard');
    assert.equal(await page.locator('#adminScreenShortcutRow').count(), 0, 'duplicate #adminScreenShortcutRow must be removed from PortsAndQrCard');
    assert.equal(await page.locator('#tabView').getAttribute('href'), '/view', 'header #tabView must unify 本机预览 with /view');
    assert.equal((await page.locator('#tabView').innerText()).trim(), '本机预览', 'header #tabView must render clean 本机预览 label');

    // Verify computed CSS of .sku-chip.selected vs unselected .sku-chip on display tab
    await switchTab(page, 'display');
    const chipStyles = await page.evaluate(() => {
      const sel = document.querySelector('#panel-display .sku-chip.selected, #panel-display .sku-chip.selected-ok');
      const unsel = document.querySelector('#panel-display .sku-chip:not(.selected):not(.selected-ok)');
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
    console.log('PASS [E2E 1/11]: 5-tab workspace, copy discipline & computed .sku-chip.selected CSS');

    // =========================================================================
    // [2] Preset card single-row button geometry & double-click inline rename
    // =========================================================================
    await switchTab(page, 'screens');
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

    // Default web screen preview + PiP button check on display tab
    assert.equal(await page.locator('#btnPipDefaultWebScreen').isVisible(), true, 'WebScreenCard must render #btnPipDefaultWebScreen');
    assert.equal(await page.locator('#btnPipDefaultWebScreen').getAttribute('aria-pressed'), 'false', '#btnPipDefaultWebScreen must expose aria-pressed');
    srv.requests.length = 0;
    await page.locator('#btnPreviewDefaultWebScreen').click();
    await page.waitForTimeout(200);
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/screens/browse' && r.body.screen_id === null),
      '本地预览 button must POST /api/admin/screens/browse with screen_id: null'
    );
    console.log('PASS [E2E 2/11]: Preset single-row geometry (0 wrap), inline rename & WebScreenCard browse/PiP');

    // =========================================================================
    // [3] Screens tab: Virtual display rename + 2-step destroy
    // =========================================================================
    await switchTab(page, 'screens');
    const webPrevText = await page.locator('#webDraftPreview').innerText();
    assert.ok(!webPrevText.includes('follow_ipad'), `webDraftPreview must not leak raw enum: ${webPrevText}`);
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
      // Deactivate -> verify badge, disabled preview/PiP, toggle label -> Re-activate
      srv.requests.length = 0;
      const toggleBtn = page.locator('#vdListBox [data-vd-row="5"] [data-vd-toggle="5"]');
      assert.equal(await toggleBtn.innerText(), '停用');
      await toggleBtn.click();
      await page.waitForFunction(() => document.querySelector('#vdListBox [data-vd-row="5"]')?.getAttribute('data-vd-active') === '0');
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/virtual-displays/toggle' && r.body.id === 5 && r.body.active === false),
        'clicking 停用 must POST /api/admin/virtual-displays/toggle {id:5, active:false}'
      );
      assert.equal(await toggleBtn.innerText(), '激活');
      assert.equal(await page.locator('#vdListBox [data-vd-row="5"] button:has-text("预览窗")').isDisabled(), true);
      await toggleBtn.click();
      await page.waitForFunction(() => document.querySelector('#vdListBox [data-vd-row="5"]')?.getAttribute('data-vd-active') === '1');
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/virtual-displays/toggle' && r.body.id === 5 && r.body.active === true),
        'clicking 激活 must POST /api/admin/virtual-displays/toggle {id:5, active:true}'
      );
      assert.equal(await page.locator('#vdListBox [data-vd-row="5"] button:has-text("预览窗")').isDisabled(), false);

      srv.requests.length = 0;
      const destroyBtn = page.locator('#vdListBox [data-vd-row="5"] button:has-text("销毁")');
      await destroyBtn.click();
      await page.waitForTimeout(150);
      assert.equal(
        srv.requests.filter((r) => r.path === '/api/admin/virtual-displays/remove').length,
        0,
        'first click on VD 销毁 must NOT immediately POST /remove'
      );
      const armedDestroy = page.locator('#vdListBox [data-vd-row="5"] button:has-text("确认销毁？")');
      assert.equal(await armedDestroy.isVisible(), true, 'first click on VD 销毁 must arm ConfirmButton');
      const armedClass = await armedDestroy.getAttribute('class');
      assert.ok(armedClass && armedClass.includes('danger'), `armed danger button must stay danger red, got: ${armedClass}`);
    }
    console.log('PASS [E2E 3/11]: Virtual display double-click inline rename & red-escalated destroy confirmation');

    // =========================================================================
    // [4] Single-window share: highlight survival across 2s poll, privacy on close,
    //     preview sync checkbox, 2-step ConfirmButton push (no window.confirm!)
    // =========================================================================
    assert.equal(await page.locator('#btnPipWindow').isVisible(), true, 'WindowShareCard must render #btnPipWindow');
    assert.equal(await page.locator('#btnPipWindow').getAttribute('aria-pressed'), 'false', '#btnPipWindow must expose aria-pressed');
    assert.equal(await page.locator('#shareWindowChips .win-chip.selected').count(), 0, 'no window auto-selected initially');
    await page.locator('#shareWindowChips .win-chip[data-win-id="778"]').click();
    assert.equal(await page.locator('#shareWindowChips .win-chip[data-win-id="778"].selected').count(), 1);
    // Activate off-screen window (e.g. docked in macOS Stage Manager) -> POST /api/admin/windows/activate
    assert.equal(await page.locator('#windowActivateScreenSelect').isVisible(), true);
    assert.equal(await page.locator('#windowActivateScreenSelect').inputValue(), 'current');
    assert.equal(await page.locator('#btnActivateWindow').isVisible(), true);
    await page.locator('#btnActivateWindow').click();
    await page.waitForTimeout(150);
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/windows/activate' && r.body.window_id === 778 && !r.body.target_screen),
      'clicking #btnActivateWindow with default current screen must POST /api/admin/windows/activate without target_screen'
    );
    await page.locator('#windowActivateScreenSelect').selectOption('vd:5');
    await page.locator('#btnActivateWindow').click();
    await page.waitForTimeout(150);
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/windows/activate' && r.body.window_id === 778 && r.body.target_screen === 'vd:5'),
      'clicking #btnActivateWindow after picking vd:5 must POST target_screen=vd:5'
    );
    // Phase 2: Identify Displays & Single-Window Frosted Privacy Blur hard-block UI check
    srv.requests.length = 0;
    await page.locator('#btnIdentifyDisplays').click();
    await page.waitForTimeout(120);
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/displays/identify'),
      'clicking #btnIdentifyDisplays must POST /api/admin/displays/identify'
    );
    srv.requests.length = 0;
    await page.locator('#btnToggleWindowPrivacyBlur').click();
    await page.waitForTimeout(150);
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/windows/privacy-blur' && r.body.window_id === 778 && r.body.blurred === true),
      'clicking #btnToggleWindowPrivacyBlur must POST window_id=778 blurred=true'
    );
    assert.equal(await page.locator('#shareWindowChips .win-chip[data-win-id="778"][data-privacy-blurred="1"]').count(), 1, 'blurred window chip must show data-privacy-blurred="1"');
    assert.equal(await page.locator('#btnPipWindow').isDisabled(), true, 'privacy-blurred window must hard-disable #btnPipWindow');
    assert.equal(await page.locator('#btnBrowseWindow').isDisabled(), true, 'privacy-blurred window must hard-disable #btnBrowseWindow');
    assert.equal(await page.locator('#btnPushWindowToViewers').isDisabled(), true, 'privacy-blurred window must hard-disable #btnPushWindowToViewers');
    await page.locator('#btnToggleWindowPrivacyBlur').click();
    await page.waitForTimeout(150);
    assert.equal(await page.locator('#btnPushWindowToViewers').isDisabled(), false, 'removing privacy blur must re-enable #btnPushWindowToViewers');

    // Window Mask appearance (style chips + color swatches) + persistent multi-window mask groups
    // Manual custom mask label input is removed since masked windows auto-display their own window name.
    assert.equal(await page.locator('#windowMaskLabelInput').count(), 0, 'manual #windowMaskLabelInput must be removed');
    assert.equal(await page.locator('#btnSaveWindowMaskLabel').count(), 0, 'manual #btnSaveWindowMaskLabel must be removed');
    assert.equal(
      await page.locator('#windowMaskStyleChips .sku-chip.selected').innerText(),
      '标准磨砂',
      'default #windowMaskStyleChips selection must be 标准磨砂',
    );
    srv.requests.length = 0;
    await page.locator('#windowMaskStyleChips .sku-chip:has-text("纯色遮挡")').click();
    await page.waitForFunction(() => {
      const sel = document.querySelector('#windowMaskStyleChips .sku-chip.selected');
      return !!sel && sel.textContent?.trim() === '纯色遮挡';
    }, undefined, { timeout: 3000 });
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/windows/privacy-blur' && r.body.style === 'solid'),
      'clicking 纯色遮挡 chip must POST { style: "solid" } to /api/admin/windows/privacy-blur',
    );
    srv.requests.length = 0;
    await page.locator('#windowMaskColorSwatches button[data-mask-color="#1B3A4B"]').click();
    await page.waitForFunction(() => {
      const btn = document.querySelector('#windowMaskColorSwatches button[data-mask-color="#1B3A4B"]');
      return btn?.getAttribute('aria-pressed') === 'true';
    }, undefined, { timeout: 3000 });
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/windows/privacy-blur' && r.body.color === '#1B3A4B'),
      'clicking 黛青 color swatch must POST { color: "#1B3A4B" } to /api/admin/windows/privacy-blur',
    );
    srv.requests.length = 0;
    await page.locator('#btnNewWindowMaskGroup').click();
    await page.locator('#windowMaskGroupEditor').waitFor({ state: 'visible' });
    assert.equal(await page.locator('#maskGroupLabelInput').count(), 0, 'manual #maskGroupLabelInput must be removed from group editor');
    await page.locator('#maskGroupNameInput').fill('办公隐私');
    await page.locator('#windowMaskGroupEditor input[data-mask-win-id="777"]').check();
    await page.locator('#windowMaskGroupEditor input[data-mask-win-id="778"]').check();
    await page.locator('#btnSaveMaskGroup').click();
    await page.waitForTimeout(150);
    assert.ok(
      srv.requests.some(
        (r) =>
          r.path === '/api/admin/windows/privacy-blur' &&
          Array.isArray(r.body.groups) &&
          r.body.groups.length === 1 &&
          r.body.groups[0].name === '办公隐私' &&
          r.body.groups[0].targets.length === 2
      ),
      'saving new window mask group must POST persistent groups with 2 targets'
    );
    assert.equal(
      await page.locator('#shareWindowChips .win-chip[data-win-id="777"][data-privacy-blurred="1"]').count(),
      1,
      'enabled mask group must mark target window 777 as masked'
    );
    srv.requests.length = 0;
    await page.locator('#windowMaskGroupsSection [data-mask-group-toggle]').first().click();
    await page.waitForTimeout(150);
    assert.ok(
      srv.requests.some(
        (r) => r.path === '/api/admin/windows/privacy-blur' && typeof r.body.toggle_group_id === 'string' && r.body.group_enabled === false
      ),
      'toggling mask group off must POST toggle_group_id + group_enabled=false'
    );
    const pollsBefore = srv.getPollCount();
    await page.waitForTimeout(1500);
    assert.ok(srv.getPollCount() > pollsBefore, 'background poll must have fired');
    assert.equal(
      await page.locator('#shareWindowChips .win-chip[data-win-id="778"].selected').count(),
      1,
      'selected .win-chip highlight must survive background poll'
    );

    // Push with 同步本地预览窗 checked uses inline 2-step ConfirmButton (zero native window.confirm!)
    assert.equal(await page.locator('#pushIncludePreviewWrap').isVisible(), true);
    srv.requests.length = 0;
    await page.evaluate(() => { window.__confirmPrompts = []; });
    await page.locator('#btnPushWindowToViewers').click(); // arm confirm
    await page.waitForTimeout(100);
    assert.equal(srv.requests.filter((r) => r.path === '/api/admin/viewers/screen').length, 0, 'first click must arm ConfirmButton');
    await page.locator('#btnPushWindowToViewers').click(); // confirm push
    await page.waitForTimeout(200);
    assert.equal((await page.evaluate(() => window.__confirmPrompts)).length, 0, 'window push must use inline ConfirmButton instead of window.confirm');
    const pushIds = srv.requests
      .filter((r) => r.path === '/api/admin/viewers/screen')
      .map((r) => r.body.id)
      .sort((a, b) => a - b);
    assert.deepEqual(pushIds, [42, 88], 'push with sync-preview checked must update both remote and preview viewers');

    // Selected window disappears on next poll -> must clear selection (NEVER auto-select list[0])
    srv.state.windows = [{ id: 999, app: '1Password', title: 'Vault', width: 640, height: 480, on_screen: true }];
    await page.waitForTimeout(1500);
    assert.equal(await page.locator('#shareWindowChips .win-chip.selected').count(), 0, 'closed window must never auto-select 1Password');
    console.log('PASS [E2E 4/11]: Single-window share highlight, privacy on close, 2-step push & preview sync');

    // =========================================================================
    // [5] Global Config & System tab: All cards default open + Trusted devices table & rename
    // =========================================================================
    await switchTab(page, 'system');
    const trustedDetails = page.locator('details:has(#trustedBody)');
    assert.equal(await trustedDetails.evaluate((el) => el.open), true, 'TrustedDevicesCard must be expanded by default');
    assert.equal(await page.locator('#configCard').evaluate((el) => el.open), true, 'Config YAML card must be expanded by default');
    const trustedHeaders = await page.locator('.trusted-table thead th').allInnerTexts();
    assert.ok(!trustedHeaders.includes('设备指纹'), 'Trusted devices table must omit 设备指纹 column');
    const firstNameTitle = await page.locator('#trustedBody tr[data-trusted-fp="fp:11223344556677889900aabb"] .trusted-name-cell').getAttribute('title');
    assert.ok(firstNameTitle && firstNameTitle.includes('fp:11223344556677889900aabb'), 'Trusted device name cell must expose fingerprint on hover');
    await page.locator('#trustedBody tr[data-trusted-fp="fp:11223344556677889900aabb"] .trusted-name-cell').dblclick();
    const trInput = page.locator('#trustedBody [data-trusted-rename-input="1"]');
    await trInput.waitFor({ state: 'visible' });
    await trInput.fill('书房 iPad');
    await trInput.press('Enter');
    await page.waitForFunction(() => document.querySelector('#trustedBody')?.textContent?.includes('书房 iPad'));

    // RowActionMenu on Trusted Device row: 移除授信 -> 1st click arms 确认移除？ while staying open -> Escape closes menu
    srv.requests.length = 0;
    const trustedRow = page.locator('#trustedBody tr[data-trusted-fp="fp:11223344556677889900aabb"]');
    await trustedRow.locator('.row-menu-trigger').click();
    const trustedMenu = trustedRow.locator('.row-menu-popup');
    await trustedMenu.waitFor({ state: 'visible', timeout: 3000 });
    const revokeItem = trustedMenu.locator('button[data-action-id="revoke"]');
    assert.equal((await revokeItem.innerText()).trim(), '移除授信');
    await revokeItem.click();
    assert.equal(await trustedMenu.isVisible(), true, 'first click on 移除授信 must keep RowActionMenu open');
    assert.equal(await revokeItem.getAttribute('data-armed'), '1', 'first click on 移除授信 must arm confirm state');
    assert.equal((await revokeItem.innerText()).trim(), '确认移除？', 'armed revoke item must display 确认移除？');
    assert.equal(
      srv.requests.filter((r) => r.path === '/api/admin/trusted/revoke').length,
      0,
      'first click on 移除授信 must NOT immediately POST /api/admin/trusted/revoke',
    );
    await page.keyboard.press('Escape');
    await trustedMenu.waitFor({ state: 'detached', timeout: 3000 });

    if (strictPostMigration) {
      assert.ok((await page.locator('#trustTtlChips .sku-chip.selected').count()) === 1, 'trustTtlChips must have 1 selected chip');
      srv.requests.length = 0;
      await page.locator('#trustTtlChips .sku-chip:has-text("自定义")').click();
      await page.locator('#trustTtlInput').fill('48');
      await page.locator('#trustCleanupInput').click();
      await page.locator('#trustCleanupInput').fill('60');
      await page.locator('h1').click();
      await page.waitForTimeout(1600);
      assert.equal(await page.locator('#trustTtlInput').inputValue(), '48', '2s poll MUST NOT clobber blurred #trustTtlInput draft');
      assert.equal(await page.locator('#trustCleanupInput').inputValue(), '60', '2s poll MUST NOT clobber blurred #trustCleanupInput draft');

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
      await page.locator('#trustTtlChips .sku-chip:has-text("永不过期")').click();
      assert.equal(await page.locator('#trustCleanupInput').isDisabled(), true, '永不过期 should disable cleanup interval input');

      // Unified GlobalConfigCard anti-clobber (#portIdleCloseInput) + collapsible polling save
      await page.locator('#portIdleCloseInput').fill('600');
      await page.locator('h1').click();
      await page.waitForTimeout(1600);
      assert.equal(await page.locator('#portIdleCloseInput').inputValue(), '600', '2s poll MUST NOT clobber #portIdleCloseInput draft');

      srv.requests.length = 0;
      assert.equal(await page.locator('#globalAdvSection').count(), 0, 'GlobalConfigCard must not render collapsed Advanced section');
      assert.equal(await page.locator('#pollingPresetChips').isVisible(), true, 'polling presets must be directly visible in scenario group');
      assert.equal(await page.locator('#dynamicPortMinInput').inputValue(), '53434', 'default dynamic port min must be 53434');
      assert.equal(await page.locator('#dynamicPortMaxInput').inputValue(), '59898', 'default dynamic port max must be 59898');
      await page.locator('#dynamicPortMinInput').fill('54000');
      await page.locator('#dynamicPortMaxInput').fill('54500');
      await page.locator('#adminCookieTtlChips .sku-chip:has-text("7 天")').click();
      assert.equal(await page.locator('#adminCookieTtlInput').inputValue(), '168', 'clicking 7 天 chip must sync #adminCookieTtlInput to 168');
      await page.locator('#wifiSendTimeoutChips .sku-chip:has-text("12 秒")').click();
      assert.equal(await page.locator('#wifiSendTimeoutInput').inputValue(), '12', 'clicking 12 秒 chip must sync #wifiSendTimeoutInput to 12');
      await page.locator('#pollingPresetChips .sku-chip:has-text("极速响应")').click();
      await page.locator('#btnSaveGlobalConfig').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.main_loop_ms === 100 && r.body.port_idle_close_secs === 600 && r.body.dynamic_port_min === 54000 && r.body.dynamic_port_max === 54500 && r.body.admin_cookie_ttl_hours === 168 && r.body.wifi_send_timeout_secs === 12 && !('polling' in r.body)),
        'unified GlobalConfig save must POST port_idle_close_secs, dynamic_port_min/max, admin_cookie_ttl_hours, wifi_send_timeout_secs, and flat main_loop_ms in one request'
      );
      // Phase 2: Host HUD preferences section prominently placed at TOP of GlobalConfigCard
      assert.equal(await page.locator('#hostHudSection').isVisible(), true, 'GlobalConfigCard must render #hostHudSection');
      const hudAboveGrid = await page.evaluate(() => {
        const hud = document.getElementById('hostHudSection');
        const grid = document.querySelector('#globalConfigCard .grid');
        if (!hud || !grid) return false;
        return hud.getBoundingClientRect().top < grid.getBoundingClientRect().top;
      });
      assert.equal(hudAboveGrid, true, '#hostHudSection must be placed prominently at the top of GlobalConfigCard above .grid');
      srv.requests.length = 0;
      await page.locator('#hostHudClickRipplesChk').click();
      await page.locator('#btnSaveGlobalConfig').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.host_hud?.show_click_ripples === false),
        'saving #hostHudClickRipplesChk must POST host_hud.show_click_ripples=false'
      );

      // Power policy switches: enabling auto-checks both iPad & Web, and each port can be toggled independently
      srv.requests.length = 0;
      await page.locator('#powerPolicyEnabledChk').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some(
          (r) =>
            r.path === '/api/admin/settings' &&
            r.body.power_policy?.enabled === true &&
            r.body.power_policy?.toggle_ipad_wifi === true &&
            r.body.power_policy?.toggle_web_sharing === true
        ),
        'enabling #powerPolicyEnabledChk when both sub-switches are off must enable both iPad and Web toggles'
      );
      srv.requests.length = 0;
      await page.locator('#powerPolicyWebChk').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some(
          (r) =>
            r.path === '/api/admin/settings' &&
            r.body.power_policy?.enabled === true &&
            r.body.power_policy?.toggle_ipad_wifi === true &&
            r.body.power_policy?.toggle_web_sharing === false
        ),
        'unchecking #powerPolicyWebChk must independently disable web sharing power toggle while keeping iPad Wi-Fi enabled'
      );
    }
    console.log('PASS [E2E 5/11]: Trusted policy anti-clobber & shrink confirm + unified GlobalConfig save');

    // =========================================================================
    // [6] Edge gestures 4-corner grid invariant & instant top switch
    // =========================================================================
    await switchTab(page, 'display');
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
      assert.equal(await page.locator('#gestureEdgeZoneChips .sku-chip').count(), 4, 'edge zone must use sku-chips');
      assert.equal(await page.locator('#gestureMinSwipeChips .sku-chip').count(), 4, 'min swipe must use sku-chips');
      assert.equal(await page.locator('#gestureMoveCursorChips .sku-chip').count(), 2, 'move cursor must use sku-chips');
      const slotHeads = await page.locator('#gesturesCard .gesture-slot-head').allInnerTexts();
      assert.deepEqual(
        slotHeads.map((s) => s.trim()),
        ['左上', '右上', '左下', '右下'],
        `gesture slot headers must be concise without redundant repetition, got: ${JSON.stringify(slotHeads)}`
      );
      const gestText = await page.locator('#gesturesCard').innerText();
      assert.ok(!gestText.includes('左上角'), 'gesture slots must NOT say 左上角');
      // Verify compact 90-degree bend ("边缘折滑") panel expands cleanly and HotkeysCard exposes builtin hotkeys
      const bendToggle = page.locator('#gesturesCard .gesture-bent-toggle').first();
      await bendToggle.click();
      assert.ok(await page.locator('#gesturesCard .gesture-bent-panel [data-gesture-slot]').count() >= 2, 'expanding bend toggle must reveal up/down bend rows');
      assert.equal(await page.locator('#builtinHotkeysSection').isVisible(), true, 'HotkeysCard must render builtin interaction hotkeys section');
      assert.equal(await page.locator('#hotkeyRecordCancelInput').inputValue(), 'esc', '#hotkeyRecordCancelInput must default to esc');
      // Record F1 into webControlToggle
      await page.locator('#btnRecordWebControlHotkey').click();
      assert.equal(await page.locator('#btnRecordWebControlHotkey').innerText(), '取消录入', 'clicking record must enter recording mode immediately');
      await page.keyboard.press('F1');
      assert.equal(await page.locator('#webControlHotkeyInput').inputValue(), 'f1', 'recording F1 on builtin webControlToggle must capture "f1"');
      // Record F12 as custom stop-recording key
      await page.locator('#btnRecordCancelHotkey').click();
      await page.keyboard.press('F12');
      assert.equal(await page.locator('#hotkeyRecordCancelInput').inputValue(), 'f12', 'recording F12 on stop-recording key must capture "f12"');
      // Custom stop-recording key (f12) must stop builtin hotkey recording without overwriting value
      await page.locator('#btnRecordWebControlHotkey').click();
      const webRecPlaceholder = await page.locator('#webControlHotkeyInput').getAttribute('placeholder');
      assert.ok((webRecPlaceholder || '').includes('f12停止'), `builtin recorder placeholder must advertise custom stop key, got: ${webRecPlaceholder}`);
      await page.keyboard.press('F12');
      assert.equal(await page.locator('#webControlHotkeyInput').inputValue(), 'f1', 'pressing custom stop key (F12) must cancel builtin recording without changing value');
      assert.equal(await page.locator('#btnRecordWebControlHotkey').innerText(), '录制', 'pressing F12 must exit builtin recording state');
      // With stop key changed to f12, recording F2 then Escape on exitAnnotation proves Escape records instead of cancelling
      if (await page.locator('#btnRecordExitAnnotationHotkey').count() > 0) {
        await page.locator('#btnRecordExitAnnotationHotkey').click();
        await page.keyboard.press('F2');
        assert.equal(await page.locator('#exitAnnotationHotkeyInput').inputValue(), 'f2', 'exitAnnotation recorder must accept F2');
        await page.locator('#btnRecordExitAnnotationHotkey').click();
        await page.keyboard.press('Escape');
        assert.equal(await page.locator('#exitAnnotationHotkeyInput').inputValue(), 'esc', 'Escape must be recordable when stop-recording key is changed to f12');
        await page.locator('#btnRecordExitAnnotationHotkey').click();
        await page.keyboard.press('F12');
        assert.equal(await page.locator('#btnRecordExitAnnotationHotkey').innerText(), '录制', 'pressing custom stop key F12 must stop exitAnnotation recording');
      }
      // Global hotkey recorder must also accept standalone F1 and stop on custom F12
      const firstGlobalRecBtn = page.locator('#hotkeysTableBody tr').first().locator('button', { hasText: '录制' });
      if (await firstGlobalRecBtn.count() > 0) {
        const firstGlobalInput = page.locator('#hotkeysTableBody tr').first().locator('input[type="text"]').first();
        await firstGlobalRecBtn.click();
        await page.keyboard.press('F1');
        assert.equal(await firstGlobalInput.inputValue(), 'f1', 'global hotkey recorder must accept standalone F1');
        await page.locator('#hotkeysTableBody tr').first().locator('button', { hasText: '录制' }).click();
        await page.keyboard.press('F12');
        assert.equal(await firstGlobalInput.inputValue(), 'f1', 'custom stop key F12 must cancel global hotkey recording without overwriting f1');
      }
      srv.requests.length = 0;
      await page.locator('#btnSaveBuiltinHotkeys').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some(
          (r) =>
            r.path === '/api/admin/settings' &&
            r.body.hotkey_record_cancel_key === 'f12' &&
            r.body.web_control_toggle_hotkey === 'f1'
        ),
        'saving builtin hotkeys must POST web_control_toggle_hotkey="f1" and hotkey_record_cancel_key="f12"'
      );
    }
    console.log('PASS [E2E 6/11]: Edge gestures layout invariant, toggle_auto_screenshot & clean preview copy');

    // =========================================================================
    // [7] Strict Rust API Contracts: Real QR, Unified Web Sharing Pause/Resume/Clear,
    //     Permissions & YAML Config
    // =========================================================================
    if (strictPostMigration) {
      await switchTab(page, 'overview');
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
      const viewerCardText = await page.locator('#viewerConnCard').innerText();
      assert.ok(!viewerCardText.includes('端口 :'), `Web viewer card must not show port badge, got: ${viewerCardText}`);
      if (await page.locator('#viewerLinksBox select').count() > 0) {
        assert.equal(
          await page.locator('#viewerLinksBox code').count(),
          0,
          'when network selector dropdown is shown, #viewerLinksBox must not repeat the URL in <code>'
        );
      }

      // 7b. Permission banner buttons must POST { kind } and succeed with 200 OK
      srv.requests.length = 0;
      await page.locator('#accessibilityWarnBanner button.warn').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/permissions/request' && r.body.kind === 'accessibility'),
        'accessibility button must POST { kind: "accessibility" }'
      );

      // 7c. Unified Browser Sharing Pause -> Resume (keeps token!)
      srv.requests.length = 0;
      await page.locator('#btnPauseWebShare').click();
      await page.locator('#viewerConnCard button:has-text("确认暂停观看？")').click();
      await page.waitForSelector('#btnEnableWebShare');
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.pause_web_viewers === true),
        'pausing web share must POST { pause_web_viewers: true } preserving token & baseline'
      );
      assert.equal(await page.locator('#viewerQrSlot img').count(), 0, 'paused web share must hide QR image');

      srv.requests.length = 0;
      await page.locator('#btnQuickGenWebQr').click();
      await page.waitForSelector('#viewerQrSlot img');
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.auto_open_web_viewers === true && !('rotate_view_token' in r.body)),
        'clicking QR placeholder to resume paused web share must POST { auto_open_web_viewers: true } without rotating preserved token'
      );

      // 7d. Clear token (`清空口令`) -> POST { disable_view_token: true }, hide QR, then clicking QR placeholder rotates token!
      srv.requests.length = 0;
      await page.locator('#btnClearWebToken').click();
      await page.locator('#viewerConnCard button:has-text("确认清空口令？")').click();
      await page.waitForSelector('#btnQuickGenWebQr');
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.disable_view_token === true),
        'clearing view token must POST { disable_view_token: true }'
      );
      assert.equal(await page.locator('#viewerQrSlot img').count(), 0, 'cleared view token must hide QR');

      srv.requests.length = 0;
      await page.locator('#btnQuickGenWebQr').click();
      await page.waitForSelector('#viewerQrSlot img');
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.rotate_view_token === true),
        'clicking QR placeholder after token clear must POST { rotate_view_token: true }'
      );

      // 7d2. Wi-Fi QR placeholder click-to-enable parity
      if (await page.locator('#btnDisableWifi').count()) {
        await page.locator('#btnDisableWifi').click();
        await page.locator('#wifiConnCard button:has-text("确认关闭 Wi-Fi？")').click();
        await page.waitForSelector('#btnQuickEnableWifiQr');
        srv.requests.length = 0;
        await page.locator('#btnQuickEnableWifiQr').click();
        await page.waitForSelector('#wifiQrSlot img');
        assert.ok(
          srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.wifi_enabled === true),
          'clicking Wi-Fi QR placeholder must POST { wifi_enabled: true } and render Wi-Fi QR'
        );
      }

      // 7d3. Multi-IP click-to-cycle on both Web and Wi-Fi QR boxes
      const prevLanIps = [...srv.state.connection.lan_ips];
      const prevWebUrls = [...srv.state.connection.web_urls];
      srv.state.connection.lan_ips = ['192.0.2.10', '198.51.100.20'];
      srv.state.connection.web_urls = ['http://192.0.2.10:8788/view', 'http://198.51.100.20:8788/view'];
      await page.locator('#slimStatusBar button:has-text("刷新")').click();
      await page.waitForSelector('#btnCycleWebQr');
      await page.waitForSelector('#btnCycleWifiQr');
      assert.equal(await page.locator('#viewerLinksBox select').inputValue(), '0');
      await page.locator('#btnCycleWebQr').click();
      assert.equal(await page.locator('#viewerLinksBox select').inputValue(), '1', 'clicking Web QR must cycle to next IP');
      assert.equal(await page.locator('#wifiConnCard select').inputValue(), '0');
      await page.locator('#btnCycleWifiQr').click();
      assert.equal(await page.locator('#wifiConnCard select').inputValue(), '1', 'clicking Wi-Fi QR must cycle to next IP');
      srv.state.connection.lan_ips = prevLanIps;
      srv.state.connection.web_urls = prevWebUrls;
      await page.locator('#slimStatusBar button:has-text("刷新")').click();

      // 7e. YAML config editor on system tab
      await switchTab(page, 'system');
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

      // 7f. System Status tab: Real-time Metrics Dashboard + Self-Check causal graph + Live Logs filter
      await switchTab(page, 'overview');
      srv.requests.length = 0;
      await page.locator('#btnQuickSelfCheck').click();
      assert.equal(
        await page.locator('#wsTab-status').getAttribute('aria-selected'),
        'true',
        'clicking 异常自检 must switch to the 系统状态 (status) tab'
      );
      await page.waitForSelector('#metricsDashboardCard #metricsKpiGrid', { timeout: 4000 });
      const featText = await page.locator('#metricsFeaturesPanel').innerText();
      assert.ok(
        featText.includes('屏幕涂鸦笔迹 / 累计') &&
          featText.includes('窗口遮罩组 / 拦截') &&
          featText.includes('全局快捷键已注册 / 触发') &&
          featText.includes('边缘直滑 / 折滑触发'),
        `metrics features panel must render self-monitoring counters, got:\n${featText}`
      );
      const rssText = await page.locator('#metricKpiRss').innerText();
      assert.ok(rssText.includes('MiB') && rssText.includes('FD 42'), `metrics dashboard must parse RSS & FDs from /metrics, got:\n${rssText}`);
      assert.equal(
        await page.locator('#metricsHistogramTable tbody tr').count(),
        6,
        'metrics dashboard must render all 6 latency/interval histogram rows'
      );
      // Verify interactive hover tooltips on Sparkline AND Histogram bars appear immediately
      const rssSparkWrap = page.locator('#metricKpiRss .metrics-sparkline-wrap');
      await rssSparkWrap.hover();
      const sparkTip = page.locator('#metricKpiRss .metrics-hover-tip');
      await sparkTip.waitFor({ state: 'visible', timeout: 1500 });
      const sparkTipText = (await sparkTip.innerText()).trim();
      assert.ok(
        sparkTipText.includes('进程内存') && /\d+\.\d+\s+(MiB|GiB)/.test(sparkTipText),
        `sparkline hover tooltip must display exact RSS value, got:\n${sparkTipText}`
      );
      const firstHistSlot = page.locator('#metricsHistogramTable tbody tr').first().locator('.hist-bar-slot').first();
      await firstHistSlot.hover();
      const histTip = page.locator('#metricsHistogramTable .metrics-hover-tip').first();
      await histTip.waitFor({ state: 'visible', timeout: 1500 });
      const histTipText = (await histTip.innerText()).trim();
      assert.ok(
        histTipText.includes('次') && histTipText.includes('%') && /P\d+\.\d+/.test(histTipText),
        `histogram bar hover tooltip must display exact count, share and percentile, got:\n${histTipText}`
      );
      const wifiStallText = await page.locator('#metricsWifiStallRow').innerText();
      assert.ok(
        wifiStallText.includes('Wi-Fi 卡顿自愈') && wifiStallText.includes('0 / 0 / 0'),
        `metrics dashboard must surface Wi-Fi stall auto-recovery counter, got:\n${wifiStallText}`
      );
      const authTableText = await page.locator('#metricsAuthTable').innerText();
      assert.ok(authTableText.includes('127.0.0.1'), `metrics auth table must render listen_ip series, got:\n${authTableText}`);
      const usbPanelText = await page.locator('#metricsUsbPanel').innerText();
      assert.ok(
        usbPanelText.includes('usbmuxd 在线') && usbPanelText.includes('1 / 2 / 1'),
        `metrics USB panel must render usbmuxd health and attach/detach counts, got:\n${usbPanelText}`
      );
      const usbBadgeText = await page.locator('#metricsUsbStatusBadge').innerText();
      assert.ok(usbBadgeText.includes('USB：在线'), `USB status badge mismatch: ${usbBadgeText}`);
      assert.ok(
        (await page.locator('#metricsFirewallStatusBadge').innerText()).includes('防火墙：正常'),
        'firewall badge must report 正常 when unblocked'
      );
      assert.ok(
        (await page.locator('#metricsWifiStatusBadge').innerText()).includes('Wi-Fi：监听中'),
        'Wi-Fi listener badge must reflect idis_wifi_enabled=1'
      );
      assert.ok(
        (await page.locator('#metricsWebListenerBadge').innerText()).includes('网页副屏：监听中'),
        'Web viewer listener badge must reflect idis_web_viewer_listening=1'
      );
      assert.equal(await page.locator('#metricsFirewallAlert').count(), 0);
      // Inject firewall block + degraded capture via mock server and refresh metrics
      srv.state.hostFirewallBlocked = true;
      srv.state.captureDegraded = true;
      await page.waitForTimeout(300);
      await page.locator('#btnRefreshMetrics').click();
      await page.waitForSelector('#metricsFirewallAlert', { timeout: 3000 });
      assert.ok(
        (await page.locator('#metricsFirewallStatusBadge').innerText()).includes('防火墙：已拦截'),
        'firewall badge must escalate to 已拦截 when idis_host_firewall_blocked=1'
      );
      assert.ok(
        (await page.locator('#metricsCaptureStatusBadge').innerText()).includes('降级'),
        'capture badge must reflect idis_capture_degraded=1'
      );
      srv.state.hostFirewallBlocked = false;
      srv.state.captureDegraded = false;
      await page.locator('#btnRefreshMetrics').click();
      await page.waitForFunction(() => !document.getElementById('metricsFirewallAlert'), undefined, { timeout: 3000 });
      await page.waitForFunction(() => {
        const el = document.getElementById('metricKpiIpadStream');
        return !!el && /\d+\.\d+\s+fps/.test(el.textContent || '');
      }, undefined, { timeout: 3000 });

      // Live Logs card inside 系统状态 tab: level chip filter + keyword search
      await page.waitForSelector('#logsCard #logBox');
      assert.ok((await page.locator('#logBox').innerText()).includes('Mock server ready'));
      await page.locator('#logLevelChips .sku-chip:has-text("WARN")').click();
      const warnLogText = await page.locator('#logBox').innerText();
      assert.ok(warnLogText.includes('Wi-Fi RTT jitter') && !warnLogText.includes('Mock server ready'), `WARN filter must isolate WARN logs, got:\n${warnLogText}`);
      await page.locator('#logLevelChips .sku-chip:has-text("全部")').click();
      await page.locator('#logSearchInput').fill('Transient frame');
      const searchLogText = await page.locator('#logBox').innerText();
      assert.ok(searchLogText.includes('Transient frame') && !searchLogText.includes('Mock server ready'), `log keyword filter failed:\n${searchLogText}`);
      await page.locator('#logSearchInput').fill('');

      await page.waitForSelector('#diagGraphSvg [data-diag-node="permissions"]');
      assert.equal(
        await page.locator('#diagGraphSvg [data-diag-node]').count(),
        12,
        'diagnostics causal graph on macOS must render all 12 applicable subsystem nodes (hiding healthy capture_ffmpeg)'
      );
      assert.equal(
        await page.locator('#diagGraphSvg [data-diag-node="capture_macos"]').count(),
        1,
        'diagnostics causal graph on macOS must display capture_macos'
      );
      assert.equal(
        await page.locator('#diagGraphSvg [data-diag-node="capture_ffmpeg"]').count(),
        0,
        'diagnostics causal graph on macOS must hide healthy capture_ffmpeg'
      );
      const scopeText = await page.locator('#diagScopeList').innerText();
      assert.ok(
        !scopeText.includes('定位代码') && !scopeText.includes('src/platform/macos.rs'),
        `diagnostics scope list must not show source code locations, got:\n${scopeText}`
      );
      assert.ok(
        srv.requests.some(
          (r) => r.path === '/api/admin/diagnostics/analyze'
            && r.body.symptom === 'auto'
            && Array.isArray(r.body.client_events)
        ),
        'clicking 🩺 异常自检 must switch to status tab and POST /api/admin/diagnostics/analyze with client_events'
      );
      srv.requests.length = 0;
      await page.locator('#diagSymptomChips .sku-chip:has-text("黑屏 / 无画面")').click();
      await page.waitForTimeout(150);
      assert.ok(
        srv.requests.some((r) => r.path === '/api/admin/diagnostics/analyze' && r.body.symptom === 'black_screen'),
        'clicking symptom chip must re-run diagnostics with selected symptom'
      );
      await page.evaluate(() => { window.__openedUrls = []; });
      await page.locator('#btnOpenDiagIssue').click();
      const openedIssueUrls = await page.evaluate(() => window.__openedUrls);
      assert.equal(openedIssueUrls.length, 1, 'one-click GitHub Issue button must open pre-filled issue URL');
      assert.ok(
        openedIssueUrls[0].startsWith('https://github.com/MrLYC/idis/issues/new?'),
        `unexpected GitHub Issue URL: ${openedIssueUrls[0]}`
      );
      console.log('PASS [E2E 7/11]: Strict Rust API contracts, unified QR flow, YAML editor & causal self-check + GitHub Issue');
    }

    // =========================================================================
    // [8] Narrow / Mobile viewport (390x844) layout & zero errors across all tabs
    // =========================================================================
    await page.setViewportSize({ width: 390, height: 844 });
    for (const t of ['overview', 'screens', 'display', 'status', 'system']) {
      await switchTab(page, t);
      await page.waitForTimeout(100);
      const overflowPx = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      assert.ok(overflowPx <= 2, `mobile 390px viewport tab=${t} must not have horizontal overflow (got +${overflowPx}px)`);
    }

    assert.deepEqual(badHttpResponses, [], `unexpected HTTP >=400 responses: ${badHttpResponses.join('; ')}`);
    assert.deepEqual(pageErrors, [], `unexpected pageerror: ${pageErrors.join('; ')}`);
    assert.deepEqual(consoleErrors, [], `unexpected console.error: ${consoleErrors.join('; ')}`);
    console.log('PASS [E2E 8/11]: Mobile 390px viewport (0 overflow across all 5 tabs) & zero HTTP/console/page errors');

    // =========================================================================
    // [9] Real-browser /view smoke test (desktop + mobile 390x844, a11y & #mobileKbdDock)
    // =========================================================================
    const viewPage = await context.newPage();
    const viewPageErrors = [];
    const viewConsoleErrors = [];
    viewPage.on('pageerror', (e) => viewPageErrors.push(e.message));
    viewPage.on('console', (m) => { if (m.type() === 'error') viewConsoleErrors.push(m.text()); });
    await viewPage.setViewportSize({ width: 390, height: 844 });
    await viewPage.goto(`${srv.url}/view`, { waitUntil: 'domcontentloaded' });
    await viewPage.waitForSelector('#screenVideo', { state: 'attached' });
    const viewA11y = await viewPage.evaluate(() => {
      const emojiOrDingbat = /[\p{Extended_Pictographic}⤢⤡⧉↻↩✕⋮⋯⌫⏎⬆⬇←↑↓→]/u;
      const badBtns = Array.from(document.querySelectorAll('button'))
        .map((b) => (b.textContent || '').trim())
        .filter((txt) => emojiOrDingbat.test(txt));
      const metaViewport = document.querySelector('meta[name="viewport"]')?.getAttribute('content') || '';
      const annotBar = document.getElementById('annotBar');
      const toolbar = document.getElementById('viewerToolbar');
      return {
        zoomOutLabel: document.querySelector('#viewerZoomGroup button[aria-label="缩小"]') !== null,
        zoomInLabel: document.querySelector('#viewerZoomGroup button[aria-label="放大"]') !== null,
        pipPressed: document.getElementById('btnVideoPip')?.getAttribute('aria-pressed'),
        hasMobileDock: document.getElementById('mobileKbdDock') !== null,
        hasViewportFitCover: metaViewport.includes('viewport-fit=cover'),
        badBtns,
        overflowPx: document.documentElement.scrollWidth - window.innerWidth,
        annotInToolbar: !!annotBar && !!toolbar && annotBar.parentElement === toolbar,
      };
    });
    assert.equal(viewA11y.zoomOutLabel, true, '/view zoom-out button must have aria-label');
    assert.equal(viewA11y.zoomInLabel, true, '/view zoom-in button must have aria-label');
    assert.equal(viewA11y.pipPressed, 'false', '/view PiP button must expose aria-pressed');
    assert.equal(viewA11y.hasMobileDock, true, '/view must include #mobileKbdDock');
    assert.equal(viewA11y.hasViewportFitCover, true, '/view must set viewport-fit=cover');
    assert.deepEqual(viewA11y.badBtns, [], `/view buttons must have zero emojis/dingbats, got: ${JSON.stringify(viewA11y.badBtns)}`);
    assert.ok(viewA11y.overflowPx <= 1, `/view mobile 390px must have 0 horizontal overflow, got ${viewA11y.overflowPx}px`);
    assert.equal(viewA11y.annotInToolbar, true, '/view normal mode must host #annotBar inside #viewerToolbar');

    // Mobile fullscreen: #annotBar moves into unified #fsHud, #fsBtnMore toggles #fsMoreMenu, zero overflow
    await viewPage.locator('#btnFullscreen').click();
    await viewPage.waitForFunction(() => document.body.classList.contains('page-fullscreen'), undefined, { timeout: 3000 });
    await viewPage.locator('#fsBtnMore').click();
    const mobileFsCheck = await viewPage.evaluate(() => {
      const annotBar = document.getElementById('annotBar');
      const fsHud = document.getElementById('fsHud');
      const moreMenu = document.getElementById('fsMoreMenu');
      return {
        annotInFsHud: !!annotBar && !!fsHud && annotBar.parentElement === fsHud,
        moreMenuVisible: !!moreMenu && !moreMenu.classList.contains('hidden'),
        overflowPx: document.documentElement.scrollWidth - window.innerWidth,
      };
    });
    assert.equal(mobileFsCheck.annotInFsHud, true, '/view fullscreen mode must move #annotBar inside #fsHud');
    assert.equal(mobileFsCheck.moreMenuVisible, true, '/view mobile fullscreen #fsBtnMore must open #fsMoreMenu');
    assert.ok(mobileFsCheck.overflowPx <= 1, `/view mobile fullscreen must have 0 horizontal overflow, got ${mobileFsCheck.overflowPx}px`);
    // Close #fsMoreMenu and verify fullscreen annotation mode edge-snap auto-hide & mid-canvas touch guard
    await viewPage.locator('#fsBtnMore').click();
    await viewPage.waitForFunction(() => {
      const v = document.getElementById('screenVideo');
      return !!v && v.readyState >= 1;
    }, undefined, { timeout: 6000 });
    srv.pushControlHotkeyToViewers(null);
    await viewPage.waitForFunction(() => {
      const btn = document.getElementById('fsBtnAnnotate');
      return !!btn && !btn.classList.contains('hidden');
    }, undefined, { timeout: 3000 });
    await viewPage.evaluate(() => window.wakeFsHud(true));
    await viewPage.locator('#fsBtnAnnotate').click();
    await viewPage.waitForFunction(() => document.body.classList.contains('annotate-active'), undefined, { timeout: 3000 });
    // Collapsing #fsHud in fullscreen annotate mode tucks to edge-snapped #fsHudPull with live brush dot
    await viewPage.locator('#btnAnnotCollapse').click();
    await viewPage.waitForFunction(() => {
      const hud = document.getElementById('fsHud');
      const pull = document.getElementById('fsHudPull');
      const dot = document.getElementById('fsPullAnnotDot');
      return !!hud && hud.classList.contains('idle')
        && !!pull && getComputedStyle(pull).display !== 'none'
        && !!dot && getComputedStyle(dot).display !== 'none';
    }, undefined, { timeout: 3000 });
    // Mid-canvas touch / pointermove while annotating MUST NOT pop #fsHud back open
    const midCanvasResult = await viewPage.evaluate(() => {
      window.wakeFsHud({ clientX: 195, clientY: 420 });
      window.wakeFsHud({ touches: [{ clientX: 195, clientY: 420 }] });
      return document.getElementById('fsHud')?.classList.contains('idle') === true;
    });
    assert.equal(midCanvasResult, true, 'mid-canvas touch in fullscreen annotate mode must NOT wake collapsed #fsHud');
    // Tapping #fsHudPull restores #fsHud cleanly; starting a stroke on #annotCanvas tucks it back immediately
    await viewPage.locator('#fsHudPull').click();
    await viewPage.waitForFunction(() => !document.getElementById('fsHud')?.classList.contains('idle'), undefined, { timeout: 3000 });
    const canvasBox = await viewPage.locator('#annotCanvas').boundingBox();
    assert.ok(canvasBox && canvasBox.width >= 10 && canvasBox.height >= 10, `annotCanvas must be laid out in fullscreen annotate mode, got ${JSON.stringify(canvasBox)}`);
    await viewPage.mouse.move(canvasBox.x + canvasBox.width / 2, canvasBox.y + canvasBox.height / 2);
    await viewPage.mouse.down();
    await viewPage.mouse.move(canvasBox.x + canvasBox.width / 2 + 24, canvasBox.y + canvasBox.height / 2 + 12, { steps: 3 });
    await viewPage.mouse.up();
    await viewPage.waitForFunction(() => document.getElementById('fsHud')?.classList.contains('idle') === true, undefined, { timeout: 3000 });
    // Restore #fsHud via #fsHudPull and exit annotate + fullscreen cleanly
    await viewPage.locator('#fsHudPull').click();
    await viewPage.waitForFunction(() => !document.getElementById('fsHud')?.classList.contains('idle'), undefined, { timeout: 3000 });
    await viewPage.locator('#fsBtnAnnotate').click();
    await viewPage.waitForFunction(() => !document.body.classList.contains('annotate-active'), undefined, { timeout: 3000 });
    await viewPage.locator('#fsBtnFullscreen').click();
    await viewPage.waitForFunction(() => !document.body.classList.contains('page-fullscreen'), undefined, { timeout: 3000 });
    // Desktop 1280x800 fullscreen #fsHud: #fsStreamSourceBadge must stay single-line (never vertical wrap)
    // and #fsBtnFullscreen must never be clipped past #fsHud's right edge when all badges + Ctrl+Alt+Del are visible!
    await viewPage.setViewportSize({ width: 1280, height: 800 });
    await viewPage.evaluate(() => {
      document.body.classList.add('page-fullscreen');
      const hud = document.getElementById('fsHud');
      if (hud) hud.classList.remove('idle');
      const src = document.getElementById('fsStreamSourceBadge');
      if (src) { src.textContent = '电脑主屏幕'; src.className = 'badge ok'; }
      const meta = document.getElementById('fsStreamMeta');
      if (meta) meta.textContent = '1280×720 @ 30fps (avc1.4d4029)';
      for (const id of ['fsBtnToggleControl', 'fsControlHotkeyBadge', 'fsBtnMobileKeyboard', 'fsBtnClipboardSync', 'fsBtnToggleLocalCursor', 'fsBtnSendSas']) {
        document.getElementById(id)?.classList.remove('hidden');
      }
    });
    const desktopFsGeom = await viewPage.evaluate(() => {
      const hud = document.getElementById('fsHud');
      const src = document.getElementById('fsStreamSourceBadge');
      const exitBtn = document.getElementById('fsBtnFullscreen');
      const hudRect = hud.getBoundingClientRect();
      const srcRect = src.getBoundingClientRect();
      const exitRect = exitBtn.getBoundingClientRect();
      return {
        hudH: hudRect.height,
        srcH: srcRect.height,
        hudRight: hudRect.right,
        exitRight: exitRect.right,
        hudScrollOverflow: hud.querySelector('.fs-hud-main').scrollWidth - hud.querySelector('.fs-hud-main').clientWidth,
      };
    });
    assert.ok(desktopFsGeom.srcH <= 28, `desktop #fsStreamSourceBadge must stay single-line (<=28px), got ${JSON.stringify(desktopFsGeom)}`);
    assert.ok(desktopFsGeom.hudH <= 54, `desktop single-row #fsHud must stay compact (<=54px), got ${JSON.stringify(desktopFsGeom)}`);
    assert.ok(desktopFsGeom.exitRight <= desktopFsGeom.hudRight + 1, `desktop #fsBtnFullscreen must not be clipped at right edge: ${JSON.stringify(desktopFsGeom)}`);
    assert.ok(desktopFsGeom.hudScrollOverflow <= 1, `desktop 1280px #fsHud must not clip horizontally: ${JSON.stringify(desktopFsGeom)}`);
    assert.deepEqual(viewPageErrors, [], `unexpected /view pageerror: ${viewPageErrors.join('; ')}`);
    assert.deepEqual(viewConsoleErrors, [], `unexpected /view console.error: ${viewConsoleErrors.join('; ')}`);
    await viewPage.close();
    console.log('PASS [E2E 9/11]: Real Chromium /view mobile 390px (0 overflow, unified dock, zero-emoji SVG, a11y)');

    // =========================================================================
    // [10] Real-Chromium H.264 fMP4 MSE decoding + Real PiP cross-profile/cross-res
    //      switching, rapid toggle spam stress & /view mid-PiP WS drop recovery
    // =========================================================================
    // Restore mock windows & virtual display mutated by E2E [3] & [4]
    srv.state.windows = [
      { id: 777, app: 'Safari', title: 'Docs', width: 800, height: 600, on_screen: true },
      { id: 778, app: 'Notes', title: 'Memo', width: 420, height: 320, on_screen: true },
    ];
    srv.state.virtual_displays = [
      { id: 5, name: '隐藏屏A', width: 800, height: 600, display_id: 501 },
    ];
    srv.state.settings.low_power = false;
    srv.state.settings.max_web_viewers = 4;
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.locator('#btnQuickSelfCheck ~ button:has-text("刷新")').click();
    await page.waitForTimeout(200);
    await switchTab(page, 'screens');
    await page.locator('#btnPipDefaultWebScreen').click();
    await page.waitForFunction(() => {
      const v = document.getElementById('adminDirectPipVideo');
      return document.pictureInPictureElement === v && v.videoWidth === 320 && v.videoHeight === 180 && !v.error;
    }, undefined, { timeout: 6000 });
    assert.equal(srv.getOpenWsCount('/api/admin/screens/ws'), 1, 'Admin PiP must open exactly 1 WS stream');

    // Switch mid-PiP across 3 different H.264 profiles & resolutions without closing PiP:
    // Baseline 320x180 -> High 480x270 (window:777) -> High 640x360 (window:778) -> Main 400x240 (vd:5)
    await switchTab(page, 'screens');
    await page.locator('#shareWindowChips .win-chip[data-win-id="777"]').click();
    await page.locator('#btnPipWindow').click();
    await page.waitForFunction(() => {
      const v = document.getElementById('adminDirectPipVideo');
      return document.pictureInPictureElement === v && v.videoWidth === 480 && v.videoHeight === 270 && !v.error;
    }, undefined, { timeout: 6000 });

    await page.locator('#shareWindowChips .win-chip[data-win-id="778"]').click();
    await page.locator('#btnPipWindow').click();
    await page.waitForFunction(() => {
      const v = document.getElementById('adminDirectPipVideo');
      return document.pictureInPictureElement === v && v.videoWidth === 640 && v.videoHeight === 360 && !v.error;
    }, undefined, { timeout: 6000 });

    await page.locator('#virtualDisplayCard button:has-text("画中画")').first().click();
    await page.waitForFunction(() => {
      const v = document.getElementById('adminDirectPipVideo');
      return document.pictureInPictureElement === v && v.videoWidth === 400 && v.videoHeight === 240 && !v.error;
    }, undefined, { timeout: 6000 });

    // Rapid 12x mid-PiP switch stress (catches SourceBuffer.updating / MediaSource teardown races)
    for (let i = 0; i < 6; i++) {
      const winId = i % 2 === 0 ? '777' : '778';
      await page.locator(`#shareWindowChips .win-chip[data-win-id="${winId}"]`).click();
      await page.locator('#btnPipWindow').click();
      await page.waitForTimeout(100);
      await page.locator('#virtualDisplayCard button:has-text("画中画")').first().click();
      await page.waitForTimeout(100);
    }
    await page.waitForFunction(() => {
      const v = document.getElementById('adminDirectPipVideo');
      return document.pictureInPictureElement === v && v.videoWidth > 0 && !v.error;
    }, undefined, { timeout: 6000 });

    // 3x open/close lifecycle & zero WS leak check
    for (let i = 0; i < 3; i++) {
      const closeBtn = page.locator('#panel-screens button:has-text("关闭画中画")').first();
      if (await closeBtn.isVisible()) {
        await closeBtn.click();
        await page.waitForTimeout(150);
      }
      await page.locator('#virtualDisplayCard button:has-text("画中画")').first().click();
      await page.waitForFunction(() => {
        const v = document.getElementById('adminDirectPipVideo');
        return document.pictureInPictureElement === v && v.videoWidth === 400 && !v.error;
      }, undefined, { timeout: 6000 });
    }
    await page.locator('#virtualDisplayCard button:has-text("关闭画中画")').first().click();
    await page.waitForFunction(() => document.pictureInPictureElement === null, undefined, { timeout: 3000 });
    await page.waitForTimeout(200);
    assert.equal(srv.getOpenWsCount('/api/admin/screens/ws'), 0, 'closing Admin PiP must close WS with zero leaks');

    // Global top-bar PiP close button works even after switching away to another workspace tab,
    // and adminDirectPipVideo is never occluded at z-index:-1.
    await page.locator('#virtualDisplayCard button:has-text("画中画")').first().click();
    await page.waitForFunction(() => {
      const v = document.getElementById('adminDirectPipVideo');
      return document.pictureInPictureElement === v && v.videoWidth === 400 && !v.error;
    }, undefined, { timeout: 6000 });
    const pipStyleOk = await page.evaluate(() => {
      const v = document.getElementById('adminDirectPipVideo');
      const cs = v ? getComputedStyle(v) : null;
      return !!cs && cs.zIndex !== '-1' && parseFloat(cs.width) >= 16 && parseFloat(cs.height) >= 16;
    });
    assert.equal(pipStyleOk, true, 'adminDirectPipVideo must not be occluded at z-index:-1 or 2x2');
    await switchTab(page, 'overview');
    await page.locator('#btnGlobalClosePip').waitFor({ state: 'visible', timeout: 3000 });
    await page.locator('#btnGlobalClosePip').click();
    await page.waitForFunction(() => document.pictureInPictureElement === null, undefined, { timeout: 3000 });
    await page.locator('#btnGlobalClosePip').waitFor({ state: 'detached', timeout: 3000 });
    await page.waitForTimeout(200);
    assert.equal(srv.getOpenWsCount('/api/admin/screens/ws'), 0, 'closing via global PiP button must close WS cleanly');
    await switchTab(page, 'screens');

    // /view real H.264 MSE decoding + real PiP + mid-PiP cross-profile switches + WS drop recovery
    const pipViewPage = await context.newPage();
    const pipViewPageErrors = [];
    const pipViewConsoleErrors = [];
    pipViewPage.on('pageerror', (e) => pipViewPageErrors.push(e.message));
    pipViewPage.on('console', (m) => { if (m.type() === 'error') pipViewConsoleErrors.push(m.text()); });
    await pipViewPage.setViewportSize({ width: 1280, height: 900 });
    await pipViewPage.goto(`${srv.url}/view`, { waitUntil: 'domcontentloaded' });
    await pipViewPage.waitForFunction(() => {
      const v = document.getElementById('screenVideo');
      return v && v.videoWidth === 320 && v.videoHeight === 180 && v.readyState >= 2 && !v.error;
    }, undefined, { timeout: 6000 });

    await pipViewPage.locator('#btnVideoPip').click();
    await pipViewPage.waitForFunction(() => document.pictureInPictureElement?.id === 'screenVideo', undefined, { timeout: 4000 });

    srv.pushScreenSwitchToViewers('window:777');
    await pipViewPage.waitForFunction(() => {
      const v = document.getElementById('screenVideo');
      return document.pictureInPictureElement === v && v.videoWidth === 480 && v.videoHeight === 270 && !v.error;
    }, undefined, { timeout: 6000 });

    srv.pushScreenSwitchToViewers('vd:5');
    await pipViewPage.waitForFunction(() => {
      const v = document.getElementById('screenVideo');
      return document.pictureInPictureElement === v && v.videoWidth === 400 && v.videoHeight === 240 && !v.error;
    }, undefined, { timeout: 6000 });

    // Drop viewer WS mid-PiP and assert clean auto-reconnect recovery without losing PiP or crashing
    srv.dropViewerSockets();
    await pipViewPage.waitForFunction(() => {
      const v = document.getElementById('screenVideo');
      return document.pictureInPictureElement === v && v.videoWidth === 320 && v.readyState >= 2 && !v.error;
    }, undefined, { timeout: 8000 });

    await pipViewPage.locator('#btnVideoPip').click();
    await pipViewPage.waitForFunction(() => document.pictureInPictureElement === null, undefined, { timeout: 3000 });

    // Fullscreen non-controller HUD drag + configurable control/view toggle hotkey verification
    await pipViewPage.locator('#btnFullscreen').click();
    await pipViewPage.waitForFunction(() => document.body.classList.contains('page-fullscreen'), undefined, { timeout: 3000 });
    const vpSize = pipViewPage.viewportSize() || { width: 1280, height: 800 };
    const hudBefore = await pipViewPage.locator('#fsHud').boundingBox();
    const handleBox = await pipViewPage.locator('#fsHudDragHandle').boundingBox();
    assert.ok(hudBefore && handleBox && handleBox.width > 4, 'fullscreen HUD drag handle must be visible in non-controller mode');
    assert.ok(
      hudBefore.x + hudBefore.width >= vpSize.width - 28 && hudBefore.y >= 48,
      `fullscreen HUD must default to right edge below top notch area, got ${JSON.stringify(hudBefore)}`
    );
    await pipViewPage.mouse.move(handleBox.x + handleBox.width / 2, handleBox.y + handleBox.height / 2);
    await pipViewPage.mouse.down();
    await pipViewPage.mouse.move(160, hudBefore.y + 140, { steps: 8 });
    await pipViewPage.mouse.up();
    await pipViewPage.waitForTimeout(260);
    const hudAfter = await pipViewPage.locator('#fsHud').boundingBox();
    assert.ok(
      hudAfter && hudAfter.x <= 24 && Math.abs(hudAfter.y - hudBefore.y) > 60,
      `dragging #fsHudDragHandle to left half must snap #fsHud to left edge: before=${JSON.stringify(hudBefore)} after=${JSON.stringify(hudAfter)}`
    );

    // Grant remote control -> HUD drag handle MUST remain visible & draggable (never locks out HUD),
    // dragging across midline snaps to right edge, Ctrl+Shift+M toggles view-only <-> remote control,
    // and changing shortcut to F8 works seamlessly!
    srv.pushControlGrantToViewers(true);
    await pipViewPage.waitForFunction(() => document.body.classList.contains('remote-control-active'), undefined, { timeout: 3000 });
    assert.equal(await pipViewPage.locator('#fsHudDragHandle').isVisible(), true, 'HUD drag handle must remain visible during remote control');
    const hudCtrlBefore = await pipViewPage.locator('#fsHud').boundingBox();
    const hdlCtrlBox = await pipViewPage.locator('#fsHudDragHandle').boundingBox();
    assert.ok(hudCtrlBefore && hdlCtrlBox && hdlCtrlBox.width > 4, 'HUD drag handle must have valid box during remote control');
    await pipViewPage.mouse.move(hdlCtrlBox.x + hdlCtrlBox.width / 2, hdlCtrlBox.y + hdlCtrlBox.height / 2);
    await pipViewPage.mouse.down();
    await pipViewPage.mouse.move(vpSize.width - 180, hdlCtrlBox.y + 80, { steps: 8 });
    await pipViewPage.mouse.up();
    await pipViewPage.waitForTimeout(260);
    const hudCtrlAfter = await pipViewPage.locator('#fsHud').boundingBox();
    assert.ok(
      hudCtrlAfter && (hudCtrlAfter.x + hudCtrlAfter.width) >= vpSize.width - 28 && Math.abs(hudCtrlAfter.y - hudCtrlBefore.y) > 40,
      `dragging #fsHudDragHandle to right half during remote control must snap #fsHud to right edge: before=${JSON.stringify(hudCtrlBefore)} after=${JSON.stringify(hudCtrlAfter)}`
    );
    // Default host-managed shortcut Ctrl+Esc exits keyboard/mouse mode cleanly without leaving fullscreen,
    // and host pushing a new shortcut (F8) updates the read-only badge & toggles seamlessly!
    await pipViewPage.keyboard.press('Control+Escape');
    await pipViewPage.waitForFunction(() => !document.body.classList.contains('remote-control-active'), undefined, { timeout: 3000 });
    assert.equal(await pipViewPage.locator('#fsHudDragHandle').isVisible(), true, 'HUD drag handle must remain visible in view-only mode');
    assert.ok(
      ((await pipViewPage.locator('#fsControlHotkeyBadge').textContent()) || '').includes('Ctrl+Esc'),
      'read-only #fsControlHotkeyBadge must display default Ctrl+Esc shortcut'
    );
    srv.pushControlHotkeyToViewers('f8');
    await pipViewPage.waitForFunction(
      () => ((document.getElementById('fsControlHotkeyBadge')?.textContent) || '').includes('F8'),
      undefined,
      { timeout: 3000 },
    );
    await pipViewPage.keyboard.press('F8');
    await pipViewPage.waitForFunction(() => document.body.classList.contains('remote-control-active'), undefined, { timeout: 3000 });
    await pipViewPage.keyboard.press('F8');
    await pipViewPage.waitForFunction(() => !document.body.classList.contains('remote-control-active'), undefined, { timeout: 3000 });

    // Fit vs Fill toggle in fullscreen: 320x240 (4:3) in 1280x800 (16:10) zooms to 120% cover scale
    // and supports mouse dragging/panning across the enlarged video, then resets cleanly to 100%.
    await pipViewPage.locator('#fsBtnToggleFit').click();
    await pipViewPage.waitForFunction(() => {
      const st = document.getElementById('viewerStage');
      return !!st && st.classList.contains('fill') && st.classList.contains('zoomed');
    }, undefined, { timeout: 3000 });
    const fillZoomText = (await pipViewPage.locator('#fsBtnZoomReset').textContent() || '').trim();
    assert.ok(
      parseInt(fillZoomText, 10) > 105,
      `fill mode must zoom above 100% to cover stage, got ${JSON.stringify(fillZoomText)}`
    );
    const fillTransformBeforePan = await pipViewPage.evaluate(() => document.getElementById('screenVideo')?.style.transform || '');
    await pipViewPage.mouse.move(vpSize.width / 2, vpSize.height / 2);
    await pipViewPage.mouse.down();
    await pipViewPage.mouse.move(vpSize.width / 2 - 90, vpSize.height / 2 - 70, { steps: 6 });
    await pipViewPage.mouse.up();
    await pipViewPage.waitForTimeout(80);
    const fillTransformAfterPan = await pipViewPage.evaluate(() => document.getElementById('screenVideo')?.style.transform || '');
    assert.notEqual(
      fillTransformAfterPan,
      fillTransformBeforePan,
      `fill mode must allow dragging/panning video: before=${fillTransformBeforePan} after=${fillTransformAfterPan}`
    );
    await pipViewPage.locator('#fsBtnToggleFit').click();
    await pipViewPage.waitForFunction(() => {
      const st = document.getElementById('viewerStage');
      return !!st && !st.classList.contains('fill') && !st.classList.contains('zoomed');
    }, undefined, { timeout: 3000 });

    // Zoom in (viewScale > 1.5), collapse HUD to icon-only #fsHudPull, verify it has NO "控制栏" text,
    // is minimal width, snaps to nearest left/right edge when dragged without prematurely expanding #fsHud,
    // and tap expands #fsHud!
    await pipViewPage.evaluate(() => {
      window.stepViewZoom(0.75);
      document.getElementById('fsHud').classList.add('idle');
      window.syncFsHudCustomPosition();
    });
    await pipViewPage.waitForFunction(() => {
      const pull = document.getElementById('fsHudPull');
      return !!pull && getComputedStyle(pull).display !== 'none';
    }, undefined, { timeout: 3000 });
    const pullText = (await pipViewPage.locator('#fsHudPull').textContent() || '').trim();
    assert.equal(pullText, '', `collapsed #fsHudPull must be pure SVG icon-only with no text, got ${JSON.stringify(pullText)}`);
    assert.equal(await pipViewPage.locator('#fsHudPull svg').count(), 1, 'collapsed #fsHudPull must render inline SVG icon');
    const pullBefore = await pipViewPage.locator('#fsHudPull').boundingBox();
    assert.ok(pullBefore && pullBefore.width <= 36, `collapsed #fsHudPull must be minimal width, got ${JSON.stringify(pullBefore)}`);
    assert.ok(
      pullBefore.x + pullBefore.width >= vpSize.width - 28,
      `collapsed #fsHudPull must inherit right-edge dock, got ${JSON.stringify(pullBefore)}`
    );
    await pipViewPage.mouse.move(pullBefore.x + pullBefore.width / 2, pullBefore.y + pullBefore.height / 2);
    await pipViewPage.mouse.down();
    await pipViewPage.mouse.move(180, pullBefore.y + 110, { steps: 8 });
    await pipViewPage.mouse.up();
    await pipViewPage.waitForTimeout(260);
    const pullAfter = await pipViewPage.locator('#fsHudPull').boundingBox();
    assert.ok(
      pullAfter && pullAfter.x <= 24 && Math.abs(pullAfter.y - pullBefore.y) > 50,
      `dragging collapsed #fsHudPull to left half while zoomed must snap to left edge: before=${JSON.stringify(pullBefore)} after=${JSON.stringify(pullAfter)}`
    );
    assert.equal(
      await pipViewPage.evaluate(() => document.getElementById('fsHud').classList.contains('idle')),
      true,
      'dragging #fsHudPull must NOT prematurely expand #fsHud'
    );
    // Tap #fsHudPull without dragging -> expands #fsHud cleanly
    await pipViewPage.mouse.click(pullAfter.x + pullAfter.width / 2, pullAfter.y + pullAfter.height / 2);
    await pipViewPage.waitForFunction(() => !document.getElementById('fsHud').classList.contains('idle'), undefined, { timeout: 3000 });
    await pipViewPage.locator('#fsBtnFullscreen').click();

    assert.deepEqual(pipViewPageErrors, [], `unexpected /view PiP pageerror: ${pipViewPageErrors.join('; ')}`);
    assert.deepEqual(pipViewConsoleErrors, [], `unexpected /view PiP console.error: ${pipViewConsoleErrors.join('; ')}`);
    await pipViewPage.close();

    assert.deepEqual(badHttpResponses, [], `unexpected HTTP >=400 responses after PiP stress: ${badHttpResponses.join('; ')}`);
    assert.deepEqual(pageErrors, [], `unexpected pageerror after PiP stress: ${pageErrors.join('; ')}`);
    assert.deepEqual(consoleErrors, [], `unexpected console.error after PiP stress: ${consoleErrors.join('; ')}`);
    console.log('PASS [E2E 10/11]: Real Chromium H.264 MSE + Admin/Viewer PiP cross-profile switch, 12x spam stress & WS drop recovery');

    // =========================================================================
    // [11] Fault-Injection Self-Check Loop (api_error + pip_error + viewer codec_unsupported
    //      with --debug OFF + crash record clear button)
    // =========================================================================
    srv.browserFaults.length = 0;
    srv.state.hasCrashRecord = true;

    // 11a. Inject real Admin API 500 -> verify clientDiagnostics captures `api_error`
    srv.injectNextApiError('/api/admin/settings');
    await switchTab(page, 'screens');
    await page.locator('#webViewerLimitChips .sku-chip:has-text("8 人")').click();
    await page.locator('#btnApplyWeb').click();
    await page.waitForTimeout(150);

    // 11b. Inject real Admin PiP WS failure -> verify directPip.ts captures `pip_error` (kind='warn' fix!)
    srv.failNextPipWs();
    await page.locator('#btnPipDefaultWebScreen').click();
    await page.waitForTimeout(500);

    // 11c. Open /view with debug_enabled=false & inject unsupported codec -> verify viewer.html
    //      reports `codec_unsupported` to /api/debug/event even when --debug is OFF!
    const faultView = await context.newPage();
    await faultView.goto(`${srv.url}/view`, { waitUntil: 'domcontentloaded' });
    await faultView.waitForFunction(() => {
      const v = document.getElementById('screenVideo');
      return v && v.videoWidth === 320 && v.readyState >= 2;
    }, undefined, { timeout: 6000 });
    srv.pushUnsupportedCodecToViewers();
    await faultView.waitForTimeout(400);
    await faultView.close();
    assert.ok(
      srv.browserFaults.some((f) => f.event === 'codec_unsupported'),
      `viewer.html must report codec_unsupported even with --debug OFF, got: ${JSON.stringify(srv.browserFaults)}`
    );

    // 11d. Reload Admin page BEFORE running self-check to prove sessionStorage preserves
    //      frontend fault evidence across refreshes, then click 🩺 异常自检!
    await page.reload({ waitUntil: 'networkidle' });
    await page.waitForSelector('#btnQuickSelfCheck', { timeout: 6000 });
    srv.requests.length = 0;
    await page.locator('#btnQuickSelfCheck').click();
    await page.waitForSelector('#btnClearCrashRecord');
    const diagReq = srv.requests.find((r) => r.path === '/api/admin/diagnostics/analyze');
    assert.ok(diagReq && Array.isArray(diagReq.body.client_events), 'analyze request must carry client_events');
    const ceKinds = new Set(diagReq.body.client_events.map((e) => e.kind));
    assert.ok(ceKinds.has('api_error'), `client_events must preserve api_error across reload, got: ${JSON.stringify([...ceKinds])}`);
    assert.ok(ceKinds.has('pip_error'), `client_events must preserve pip_error across reload, got: ${JSON.stringify([...ceKinds])}`);
    assert.equal(await page.locator('#diagOverallBadge').innerText(), '发现异常');
    assert.ok(
      (await page.locator('[data-scope-node="browser_player"]').innerText()).includes('根因嫌疑'),
      'browser_player scope item must be highlighted as 根因嫌疑'
    );

    // Verify #hdrTlsBadge & #toggleTlsAllowHttpBtn render dynamically when Tailscale HTTPS is active
    srv.state.connection.tls_enabled = true;
    srv.state.connection.tls_mode = 'tailscale';
    srv.state.connection.tls_dns_name = 'demo-host.tail1234.ts.net';
    srv.state.settings.tls_allow_http = false;
    await page.locator('#slimStatusBar button:has-text("刷新")').click();
    await page.locator('#hdrTlsBadge').waitFor({ state: 'visible', timeout: 3000 });
    assert.equal(await page.locator('#hdrTlsBadge').innerText(), 'HTTPS · Tailscale');
    await switchTab(page, 'system');
    await page.locator('#toggleTlsAllowHttpBtn').waitFor({ state: 'visible', timeout: 3000 });
    assert.equal(await page.locator('#tlsAllowHttpBadge').innerText(), '仅 HTTPS');
    srv.requests.length = 0;
    await page.locator('#toggleTlsAllowHttpBtn').click();
    await page.waitForFunction(
      () => document.querySelector('#tlsAllowHttpBadge')?.textContent?.trim() === '已允许',
      { timeout: 3000 }
    );
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/settings' && r.body.tls_allow_http === true),
      'clicking #toggleTlsAllowHttpBtn must POST tls_allow_http: true'
    );
    srv.state.connection.tls_enabled = false;
    srv.state.connection.tls_mode = 'none';
    srv.state.connection.tls_dns_name = null;
    srv.state.settings.tls_allow_http = false;

    // Clear crash marker via UI button on 系统状态 tab -> verify button disappears after re-analysis
    await switchTab(page, 'status');
    await page.locator('#btnClearCrashRecord').click();
    await page.waitForSelector('#btnClearCrashRecord', { state: 'detached', timeout: 4000 });
    assert.equal(srv.state.hasCrashRecord, false, 'clicking #btnClearCrashRecord must clear server crash record');

    // Verify AutoScreenshot visual change threshold chips & API contract (now on 操控手势 display tab)
    await switchTab(page, 'display');
    await page.locator('#autoShotThresholdChips').waitFor({ state: 'visible', timeout: 3000 });
    await page.locator('#autoShotModeChips .sku-chip:has-text("固定定时保存")').click();
    assert.equal(await page.locator('#autoShotThresholdChips').count(), 0, 'threshold chips should hide in fixed interval mode');
    await page.locator('#autoShotModeChips .sku-chip:has-text("画面变化时保存")').click();
    await page.locator('#autoShotThresholdChips .sku-chip:has-text("5% · 明显变化")').click();
    srv.requests.length = 0;
    await page.locator('#btnStartAutoShot').click();
    await page.locator('#btnStopAutoShot').waitFor({ state: 'visible', timeout: 3000 });
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/auto-screenshot/start' && r.body.min_change_percent === 5),
      'starting continuous screenshot must POST selected min_change_percent=5'
    );
    await page.locator('#btnStopAutoShot').click();
    await page.locator('#btnStartAutoShot').waitFor({ state: 'visible', timeout: 3000 });

    console.log('PASS [E2E 11/12]: Fault-injection self-check loop + TLS badge + AutoScreenshot threshold');

    // 12. System status checks + System lifecycle UI (now inside 全局配置 tab): Check update, two-step upgrade,
    //     daemon restart, diagnostic JSON export inside DiagnosticsCard & debug toggle inside LogsCard
    await switchTab(page, 'status');
    assert.equal(
      await page.locator('#metricsPollChips .sku-chip.selected').innerText(),
      '30 秒',
      'Metrics refresh interval must default to 30 秒',
    );
    await page.locator('#diagnosticsCard #btnDownloadDebugBundle').waitFor({ state: 'visible', timeout: 3000 });
    await page.locator('#logsCard #btnToggleDebug').waitFor({ state: 'visible', timeout: 3000 });
    await switchTab(page, 'system');
    await page.locator('#systemLifecycleCard #systemLifecycleBox').waitFor({ state: 'visible', timeout: 3000 });
    srv.requests.length = 0;
    await page.locator('#btnCheckUpdate').click();
    await page.waitForFunction(() => {
      const box = document.getElementById('systemLifecycleBox');
      return box && box.textContent && box.textContent.includes('发现新版本 v0.5.6');
    }, undefined, { timeout: 4000 });
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/system/check-update'),
      'clicking #btnCheckUpdate must POST /api/admin/system/check-update'
    );
    await page.locator('#releaseNotesPanel').waitFor({ state: 'visible', timeout: 3000 });
    assert.ok(
      ((await page.locator('#releaseNotesPanel').textContent()) || '').includes('优化 mise 精确版本更新'),
      'release notes panel must display RSS release notes after check-update'
    );

    // Two-step confirm for upgrade
    await page.locator('#btnRunUpdate').click();
    assert.equal(await page.locator('#btnRunUpdate').getAttribute('data-armed'), '1');
    await page.locator('#btnRunUpdate').click();
    await page.waitForFunction(() => {
      const m = document.getElementById('systemOpMsg');
      return m && m.textContent && m.textContent.includes('升级任务已受理');
    }, undefined, { timeout: 4000 });
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/system/update' && r.body.migrate === true && r.body.restart === true && r.body.version === '0.5.6'),
      'confirming #btnRunUpdate must POST /api/admin/system/update with migrate=true, restart=true & exact RSS version'
    );

    // Two-step confirm for daemon restart
    await page.locator('#btnRestartDaemon').click();
    assert.equal(await page.locator('#btnRestartDaemon').getAttribute('data-armed'), '1');
    await page.locator('#btnRestartDaemon').click();
    await page.waitForFunction(() => {
      const m = document.getElementById('systemOpMsg');
      return m && m.textContent && m.textContent.includes('守护进程重启');
    }, undefined, { timeout: 4000 });
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/daemon/restart'),
      'confirming #btnRestartDaemon must POST /api/admin/daemon/restart'
    );
    console.log('PASS [E2E 12/13]: System upgrade check, two-step self-update & daemon restart UI verified');

    // 13. Browser tab_crash sentinel + self-check quantitative tuning one-click apply closed-loop
    const crashView = await context.newPage();
    await crashView.addInitScript(() => {
      try {
        sessionStorage.setItem('idis_viewer_alive_v1', String(Date.now() - 4000));
      } catch (_) {}
    });
    await crashView.goto(`${srv.url}/view`, { waitUntil: 'domcontentloaded' });
    await crashView.waitForTimeout(400);
    await crashView.close();
    assert.ok(
      srv.browserFaults.some((f) => f.event === 'tab_crash'),
      `leftover sessionStorage sentinel must trigger viewer tab_crash report, got: ${JSON.stringify(srv.browserFaults)}`
    );

    srv.requests.length = 0;
    await page.locator('#btnQuickSelfCheck').click();
    await page.locator('#btnApplyTuning-browser_decode_pressure').waitFor({ state: 'visible', timeout: 4000 });
    await page.locator('#btnApplyTuning-browser_decode_pressure').click();
    await page.locator('#btnApplyTuning-browser_decode_pressure').waitFor({ state: 'detached', timeout: 4000 });
    assert.ok(
      srv.requests.some(
        (r) =>
          r.path === '/api/admin/settings' &&
          r.body.web_bitrate_mbps === 8 &&
          r.body.web_max_pixel_edge === 1600 &&
          r.body.tuning_action === 'apply' &&
          r.body.tuning_category === 'browser_decode_pressure'
      ),
      'clicking #btnApplyTuning-browser_decode_pressure must POST recommended settings_patch to /api/admin/settings'
    );
    // Verify before/after feedback bar + one-click undo restores original settings!
    await page.locator('#diagTuningUndoBar').waitFor({ state: 'visible', timeout: 4000 });
    srv.requests.length = 0;
    await page.locator('#btnUndoTuning').click();
    await page.locator('#diagTuningUndoBar').waitFor({ state: 'detached', timeout: 4000 });
    assert.ok(
      srv.requests.some(
        (r) =>
          r.path === '/api/admin/settings' &&
          r.body.web_max_pixel_edge === 1920 &&
          r.body.tuning_action === 'undo' &&
          r.body.tuning_category === 'browser_decode_pressure'
      ),
      'clicking #btnUndoTuning must restore prior web_max_pixel_edge=1920 via /api/admin/settings'
    );
    console.log('PASS [E2E 13/14]: Browser tab_crash sentinel, quantitative tuning apply & one-click undo verified');

    // 14. Screen annotation UI polish: crisp color swatch tooltips, 2-mode chips, simplified buttons,
    //     overview auto-screenshot status card, and top-level #pendingAnnotCard approval banner across all tabs
    await switchTab(page, 'overview');
    await page.locator('#overviewAutoScreenshotCard').waitFor({ state: 'visible', timeout: 3000 });
    assert.ok(
      (await page.locator('#overviewAutoScreenshotCard').innerText()).includes('持续截屏'),
      'overview tab must render continuous screenshot status card (#overviewAutoScreenshotCard)',
    );
    await page.locator('#overviewWindowMaskCard').waitFor({ state: 'visible', timeout: 3000 });
    const overviewMaskChip = page.locator('#overviewWindowMaskGroupsChips .sku-chip').first();
    assert.ok(
      (await overviewMaskChip.innerText()).includes('办公隐私'),
      'overview tab must render quick-toggle chip for saved window mask group',
    );
    srv.requests.length = 0;
    await overviewMaskChip.click();
    await page.waitForTimeout(150);
    assert.ok(
      srv.requests.some(
        (r) =>
          r.path === '/api/admin/windows/privacy-blur' &&
          typeof r.body.toggle_group_id === 'string' &&
          r.body.group_enabled === true,
      ),
      'clicking overview window mask group chip must POST toggle_group_id + group_enabled=true',
    );
    assert.equal(
      await overviewMaskChip.getAttribute('aria-pressed'),
      'true',
      'enabled overview window mask group chip must set aria-pressed=true',
    );
    const annotChipTexts = await page.locator('#annotModeChips .sku-chip').allInnerTexts();
    assert.deepEqual(annotChipTexts, ['需审批', '自由涂鸦'], 'annotModeChips must expose 2 clean modes');
    const firstSwatchTitle = await page.locator('#annotationControlSection button[aria-label="茜红"]').getAttribute('title');
    assert.equal(firstSwatchTitle, '茜红', 'Admin annotation color swatch tooltip must be crisp Chinese color name');
    assert.equal(await page.locator('#btnAnnotAdminUndo').innerText(), '撤销');
    assert.equal(await page.locator('#btnAnnotAdminClear').innerText(), '清屏');
    assert.equal(await page.locator('#btnAnnotAdminClearAll').innerText(), '退出');

    // Web Viewer RowActionMenu: 清除涂鸦 shows badge 2 & clicking POSTs { viewer_id: 42 } to /api/admin/annotations/clear
    srv.requests.length = 0;
    const viewerRow42 = page.locator('#viewersBody tr[data-viewer-id="42"]');
    await viewerRow42.locator('.row-menu-trigger').click();
    const viewerMenu42 = viewerRow42.locator('.row-menu-popup');
    await viewerMenu42.waitFor({ state: 'visible', timeout: 3000 });
    const clearAnnotItem = viewerMenu42.locator('button[data-action-id="clear-annot"]');
    assert.ok(
      (await clearAnnotItem.innerText()).includes('清除涂鸦') &&
        (await clearAnnotItem.locator('.row-menu-badge').innerText()).trim() === '2',
      'Web Viewer RowActionMenu must display 清除涂鸦 with badge 2',
    );
    await clearAnnotItem.click();
    await viewerMenu42.waitFor({ state: 'detached', timeout: 3000 });
    await page.waitForTimeout(150);
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/annotations/clear' && r.body.viewer_id === 42),
      'clicking 清除涂鸦 must POST { viewer_id: 42 } to /api/admin/annotations/clear',
    );

    // Live host brush color & laser pen updates POST immediately to /api/admin/annotations/host-draw
    srv.requests.length = 0;
    await page.locator('#annotationControlSection button[aria-label="霁蓝"]').click();
    await page.waitForFunction(
      () => document.querySelector('#annotationControlSection button[aria-label="霁蓝"]')?.getAttribute('aria-pressed') === 'true',
      undefined,
      { timeout: 3000 }
    );
    await page.locator('#annotHostLaserChk').check();
    await page.waitForFunction(
      () => Boolean(document.querySelector('#annotHostLaserChk')?.checked),
      undefined,
      { timeout: 3000 }
    );
    assert.ok(
      srv.requests.some(
        (r) =>
          r.path === '/api/admin/annotations/host-draw' &&
          r.body.enabled === undefined &&
          r.body.color === '#5286B8'
      ),
      'clicking host color swatch must immediately POST live brush color to /api/admin/annotations/host-draw'
    );
    assert.ok(
      srv.requests.some(
        (r) =>
          r.path === '/api/admin/annotations/host-draw' &&
          r.body.enabled === undefined &&
          r.body.laser === true
      ),
      'toggling host laser checkbox must immediately POST live laser flag to /api/admin/annotations/host-draw'
    );
    assert.equal(srv.state.annotations.host_brush_color, '#5286B8');
    assert.equal(srv.state.annotations.host_brush_laser, true);

    srv.requests.length = 0;
    await page.locator('#annotModeChips .sku-chip:has-text("需审批")').click();
    await page.waitForFunction(() => {
      const sel = document.querySelector('#annotModeChips .sku-chip.selected');
      return sel && sel.textContent?.trim() === '需审批';
    }, undefined, { timeout: 3000 });
    assert.ok(
      srv.requests.some(
        (r) =>
          r.path === '/api/admin/settings' &&
          r.body.allow_annotations === true &&
          r.body.annotation_require_approval === true
      ),
      'clicking 需审批 must POST allow_annotations=true, annotation_require_approval=true'
    );

    // Inject pending viewer annotation request and verify #pendingAnnotCard appears even on system tab
    srv.state.web_viewers[0].annotation_requested = true;
    srv.state.web_viewers[0].can_annotate = false;
    await switchTab(page, 'system');
    await page.reload({ waitUntil: 'networkidle' });
    await page.locator('#pendingAnnotCard').waitFor({ state: 'visible', timeout: 4000 });
    const pendingAnnotText = (await page.locator('#pendingAnnotCard').textContent()) || '';
    assert.ok(pendingAnnotText.includes('#42') && pendingAnnotText.includes('Safari / macOS'), 'pendingAnnotCard must list requesting viewer');
    srv.requests.length = 0;
    await page.locator('#pendingAnnotCard button.ok:has-text("允许")').click();
    await page.locator('#pendingAnnotCard').waitFor({ state: 'detached', timeout: 4000 });
    assert.ok(
      srv.requests.some((r) => r.path === '/api/admin/viewers/annotate' && r.body.id === 42 && r.body.action === 'grant'),
      'clicking 允许 on #pendingAnnotCard must POST { id: 42, action: "grant" } to /api/admin/viewers/annotate'
    );
    console.log('PASS [E2E 14/14]: Annotation tooltips, 2-mode chips, simplified buttons & cross-tab #pendingAnnotCard verified');
  } finally {
    await browser.close();
    await srv.close();
  }
}

main().catch((err) => {
  console.error('E2E FAILED:', err);
  process.exit(1);
});

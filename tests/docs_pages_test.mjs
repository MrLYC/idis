import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const htmlPath = path.join(repoRoot, 'docs', 'index.html');
const nojekyllPath = path.join(repoRoot, 'docs', '.nojekyll');
const cargoTomlPath = path.join(repoRoot, 'Cargo.toml');

assert.ok(fs.existsSync(htmlPath), 'docs/index.html must exist');
assert.ok(fs.existsSync(nojekyllPath), 'docs/.nojekyll must exist');

const html = fs.readFileSync(htmlPath, 'utf8');
const cargoToml = fs.readFileSync(cargoTomlPath, 'utf8');
const versionMatch = cargoToml.match(/^version\s*=\s*"([^"]+)"/m);
assert.ok(versionMatch, 'Cargo.toml must declare package version');
const pkgVersion = versionMatch[1];

function hexLuminance(hex) {
  const clean = hex.replace('#', '');
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  const toLin = (c) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
  return 0.2126 * toLin(r) + 0.7152 * toLin(g) + 0.0722 * toLin(b);
}

function contrastRatio(fgHex, bgHex) {
  const l1 = hexLuminance(fgHex);
  const l2 = hexLuminance(bgHex);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

// ---------------------------------------------------------------------------
// 1. Self-contained zero-CDN & zero runtime network call gate
// ---------------------------------------------------------------------------
{
  const forbiddenExternal = [
    /<script[^>]+src=["'](?:https?:)?\/\//i,
    /<link[^>]+href=["'](?:https?:)?\/\//i,
    /<img[^>]+src=["'](?:https?:)?\/\//i,
    /@import\s+url\(\s*["']?(?:https?:)?\/\//i,
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bnew\s+WebSocket\s*\(/,
  ];
  for (const rx of forbiddenExternal) {
    assert.ok(!rx.test(html), `docs/index.html must not contain external/network load matching ${rx}`);
  }
  console.log('PASS [1/8]: Zero external CDN dependencies and zero runtime network calls');
}

// ---------------------------------------------------------------------------
// 2. Strict light-mode-only CSS, explicit color-scheme & WCAG AA contrast
// ---------------------------------------------------------------------------
{
  assert.ok(!/prefers-color-scheme\s*:\s*dark/i.test(html), 'must NOT include dark mode media query');
  assert.ok(!/data-theme\s*=\s*["']dark/i.test(html), 'must NOT include dark theme attribute');
  assert.ok(!/color-scheme\s*:\s*dark/i.test(html), 'must NOT set dark color-scheme');
  assert.ok(/<meta\s+name="color-scheme"\s+content="light">/i.test(html), 'must declare <meta name="color-scheme" content="light">');
  assert.ok(/color-scheme\s*:\s*light\s*;/i.test(html), 'must declare color-scheme: light in CSS');

  const tokens = {};
  for (const name of ['--bg-canvas', '--surface', '--surface-muted', '--ink-primary', '--ink-secondary', '--ink-muted', '--accent', '--warm', '--ok', '--warn', '--danger']) {
    const m = html.match(new RegExp(`${name}\\s*:\\s*(#[0-9a-fA-F]{6})`));
    assert.ok(m, `missing CSS token ${name}`);
    tokens[name] = m[1];
  }
  for (const surf of ['--bg-canvas', '--surface', '--surface-muted']) {
    const lum = hexLuminance(tokens[surf]);
    assert.ok(lum >= 0.70, `${surf} (${tokens[surf]}) luminance ${lum.toFixed(3)} must be >= 0.70`);
  }
  for (const ink of ['--ink-primary', '--ink-secondary', '--ink-muted', '--accent', '--warm', '--ok', '--warn', '--danger']) {
    for (const surf of ['--surface', '--surface-muted']) {
      const cr = contrastRatio(tokens[ink], tokens[surf]);
      assert.ok(cr >= 4.5, `${ink} (${tokens[ink]}) on ${surf} (${tokens[surf]}) contrast ${cr.toFixed(2)} < 4.5`);
    }
  }
  assert.ok(!/fill="#78716C"/i.test(html), 'SVG text must not use low-contrast #78716C');
  for (const m of html.matchAll(/<text\b[^>]*fill="(#[0-9a-fA-F]{6})"[^>]*>/gi)) {
    const fg = m[1];
    if (fg.toUpperCase() === '#FFFFFF') continue; // white text on dark badge/circle
    const cr = contrastRatio(fg, tokens['--surface']);
    assert.ok(cr >= 4.5, `SVG <text> fill ${fg} fails WCAG AA contrast (${cr.toFixed(2)} < 4.5)`);
  }
  console.log('PASS [2/8]: Strict light-mode palette, color-scheme: light & WCAG AA contrast verified');
}

// ---------------------------------------------------------------------------
// 3. Non-developer readability, AGENTS.md copy discipline & zero jargon
// ---------------------------------------------------------------------------
{
  assert.ok(!html.includes('tech-drawer'), 'docs/index.html must not contain developer source-code drawers');
  assert.ok(!/github\.com\/MrLYC\/idis\/blob\/main\/src\//.test(html), 'docs/index.html must not link raw Rust source files');

  const mainWithoutCode = html
    .replace(/<style>[\s\S]*?<\/style>/gi, '')
    .replace(/<script>[\s\S]*?<\/script>/gi, '');
  const visibleText = mainWithoutCode.replace(/<[^>]+>/g, ' ');
  const parens = visibleText.match(/[（(][^）)\n]{1,40}[）)]/g) || [];
  assert.deepEqual(parens, [], `visible main prose must avoid parenthetical bloat, found: ${parens.join(', ')}`);

  const forbiddenJargon = [
    'ScreenCaptureKit',
    'VideoToolbox',
    'x11grab',
    'ddagrab',
    'gdigrab',
    'WakePipe',
    'libFuzzer',
    'SIGKILL',
    'logind',
    '0.0.0.0:',
    '127.0.0.1:8787',
    'CSRF',
    'fsync',
    '4002',
    '--fps 60',
  ];
  for (const term of forbiddenJargon) {
    assert.ok(!html.includes(term), `non-developer showcase must not expose raw engineering jargon: ${term}`);
  }

  // AGENTS.md copy invariants
  const bannedCopy = [
    /网页扩展屏/,
    /安全与策略/,
    /定时[^。\n]{0,8}变化[^。\n]{0,6}持续截屏/,
    /浏览器始终只读/,
  ];
  for (const rx of bannedCopy) {
    assert.ok(!rx.test(html), `docs/index.html violates AGENTS.md copy/fact invariant: ${rx}`);
  }
  // Gesture grid directional hints must NOT be repeated inside individual corner slots
  const slotBlock = html.match(/id="gestureSlotsGrid"[\s\S]*?<\/div>\s*<div class="chip-group" id="gestureActionChips"/);
  assert.ok(slotBlock, 'must include #gestureSlotsGrid');
  assert.ok(!/[→←]/.test(slotBlock[0].replace(/Ctrl\+←/g, '')), 'gesture corner slots must not repeat directional swipe arrows');
  console.log('PASS [3/8]: Non-developer prose, AGENTS.md copy discipline & zero jargon verified');
}

// ---------------------------------------------------------------------------
// 4. Interactive SVG keyboard accessibility & ARIA structure gate
// ---------------------------------------------------------------------------
{
  for (const m of html.matchAll(/<g\b([^>]*)>/gi)) {
    const attrs = m[1];
    if (/cursor\s*:\s*pointer/i.test(attrs)) {
      assert.ok(/tabindex="0"/.test(attrs), `clickable SVG <g> missing tabindex="0": <g${attrs}>`);
      assert.ok(/role="button"/.test(attrs), `clickable SVG <g> missing role="button": <g${attrs}>`);
      assert.ok(/aria-label="[^"]+"/.test(attrs), `clickable SVG <g> missing aria-label: <g${attrs}>`);
    }
  }
  for (const m of html.matchAll(/<svg\b([^>]*)>([\s\S]*?)<\/svg>/gi)) {
    const svgAttrs = m[1];
    const body = m[2];
    if (/role="button"/.test(body)) {
      assert.ok(!/role="img"/.test(svgAttrs), 'interactive <svg> with role="button" children must use role="group", not role="img"');
    }
  }
  console.log('PASS [4/8]: All interactive SVG controls are keyboard-accessible and properly grouped');
}

// ---------------------------------------------------------------------------
// 5. Pure Simulation Engine (IdisSim) Math, Geometry & Diagnostics Invariants
// ---------------------------------------------------------------------------
{
  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/gi)];
  assert.equal(scriptMatches.length, 1, 'expected exactly 1 bare inline <script> block');
  const scriptCode = scriptMatches[0][1];
  new vm.Script(scriptCode, { filename: 'docs/index.html' });

  const sandbox = {
    window: {},
    Math,
    Number,
    String,
    Array,
    Object,
    JSON,
  };
  vm.runInNewContext(scriptCode, sandbox);
  const sim = sandbox.window.IdisSim;
  assert.ok(sim, 'window.IdisSim must be exported');

  // ABR 5-tier monotonic bitrate & constant 100% scale invariant
  assert.equal(sim.ABR_LADDER.length, 5);
  for (let i = 0; i < sim.ABR_LADDER.length; i++) {
    assert.equal(sim.ABR_LADDER[i].scalePct, 100, 'ABR must always keep resolution at 100%');
    if (i > 0) assert.ok(sim.ABR_LADDER[i].bitratePct < sim.ABR_LADDER[i - 1].bitratePct);
  }
  assert.equal(sim.computeAbrStep(15, 0, false).tier, 0);
  assert.equal(sim.computeAbrStep(185, 0, true).tier, 0, 'PSM guard must prevent downgrade on 0% loss');
  assert.equal(sim.computeAbrStep(220, 8, false).tier, 4);

  // InFlight window bounds
  assert.equal(sim.computeInFlight(15, 0, true, false), 2);
  assert.equal(sim.computeInFlight(210, 8, false, false), 1);

  // P2P tree & collision-free layout across 1..8 viewers
  for (let n = 1; n <= 8; n++) {
    const t = sim.computeP2pTree(n, true);
    assert.equal(t.totalViewers, n);
    if (n > 1) {
      assert.equal(t.directViewers, 1);
      assert.equal(t.savedPct, Math.floor(((n - 1) * 100) / n));
    }
    const layout = sim.computeP2pLayout(t);
    const pts = Object.values(layout.positions);
    for (let a = 0; a < pts.length; a++) {
      for (let b = a + 1; b < pts.length; b++) {
        const dist = Math.hypot(pts[a].x - pts[b].x, pts[a].y - pts[b].y);
        assert.ok(dist >= pts[a].r + pts[b].r + 4, `P2P nodes collided for n=${n}: dist=${dist}`);
      }
    }
  }

  // Port isolation & diagnostics tuning convergence
  assert.equal(sim.checkPortIsolation('viewer', 'settings').allowed, false);
  assert.equal(sim.checkPortIsolation('admin', 'settings').allowed, true);
  const weakDiag = sim.evaluateDiagnostics({
    rttMs: 200,
    lossPct: 6,
    psmMode: false,
    viewerCount: 6,
    p2pEnabled: false,
    lowPower: false,
    hostLocked: false,
    oversampled: false,
    tabCrashDetected: false,
    allowInput: true,
    diagSymptom: 'lag',
  });
  assert.equal(weakDiag.overall, 'error');
  assert.ok(weakDiag.tuning && weakDiag.tuning.category === 'network_congestion');
  const healedDiag = sim.evaluateDiagnostics({
    rttMs: weakDiag.tuning.patch.rttMs,
    lossPct: weakDiag.tuning.patch.lossPct,
    psmMode: false,
    viewerCount: 6,
    p2pEnabled: weakDiag.tuning.patch.p2pEnabled,
    lowPower: false,
    hostLocked: false,
    oversampled: false,
    tabCrashDetected: false,
    allowInput: true,
    diagSymptom: 'lag',
  });
  assert.equal(healedDiag.overall, 'ok', 'applying network_congestion patch must converge to ok in 1 click');
  console.log('PASS [5/8]: IdisSim ABR/InFlight/P2P layout, port isolation & diagnostics convergence verified');
}

// ---------------------------------------------------------------------------
// 6. ABR SVG chart Y-axis gridlines aligned with curve coordinates
// ---------------------------------------------------------------------------
{
  assert.ok(html.includes('y1="30" x2="400" y2="30"'), 'ABR chart missing 100% gridline at y=30');
  assert.ok(html.includes('y1="80" x2="400" y2="80"'), 'ABR chart missing 60% gridline at y=80');
  assert.ok(html.includes('y1="130" x2="400" y2="130"'), 'ABR chart missing 20% gridline at y=130');
  assert.ok(html.includes('y1="155" x2="400" y2="155"'), 'ABR chart missing baseline at y=155');
  console.log('PASS [6/8]: ABR chart Y-axis gridlines mathematically aligned');
}

// ---------------------------------------------------------------------------
// 7. DOM ID uniqueness, anchor resolution & split-workbench core anchors
// ---------------------------------------------------------------------------
{
  const bodyOnly = html.replace(/<script>[\s\S]*?<\/script>/gi, '');
  const idCounts = new Map();
  for (const m of bodyOnly.matchAll(/\bid="([^"]+)"/g)) {
    const id = m[1];
    idCounts.set(id, (idCounts.get(id) || 0) + 1);
  }
  const dupIds = [...idCounts.entries()].filter(([, c]) => c > 1).map(([id]) => id);
  assert.deepEqual(dupIds, [], `duplicate static DOM IDs found: ${dupIds.join(', ')}`);

  for (const m of bodyOnly.matchAll(/\bhref="#([^"]+)"/g)) {
    const target = m[1];
    assert.ok(idCounts.has(target), `broken internal anchor href="#${target}"`);
  }

  for (const coreId of ['workbench', 'leftPanel', 'rightStage', 'missionBar', 'quickstart', 'engineering']) {
    assert.ok(idCounts.has(coreId), `missing core split-workbench anchor #${coreId}`);
  }
  console.log(`PASS [7/8]: DOM ID integrity verified (${idCounts.size} unique IDs, 0 broken anchors)`);
}

// ---------------------------------------------------------------------------
// 8. Zero PII, verified GitHub doc links & Cargo.toml version sync
// ---------------------------------------------------------------------------
{
  const piiPatterns = [/\/Users\//, /\/home\//, /\/media\//, /C:\\Users\\/];
  for (const rx of piiPatterns) {
    assert.ok(!rx.test(html), `PII/local path matched ${rx}`);
  }
  assert.ok(!/href="[^"]*\.md(?:#[^"]*)?"/i.test(html.replace(/https:\/\/github\.com\/MrLYC\/idis\/blob\/main\/[^"]+/g, '')), 'must not contain relative .md links');

  const docLinks = [...html.matchAll(/https:\/\/github\.com\/MrLYC\/idis\/blob\/main\/([^"'\s<]+)/g)].map((m) => m[1]);
  assert.ok(docLinks.length >= 2, 'must include at least 2 GitHub docs guide links');
  for (const rel of docLinks) {
    assert.ok(fs.existsSync(path.join(repoRoot, rel)), `GitHub doc link target missing in repo: ${rel}`);
  }
  assert.ok(html.includes(`v${pkgVersion}`), `docs/index.html must match Cargo.toml version v${pkgVersion}`);
  console.log(`PASS [8/8]: Zero PII, ${docLinks.length} verified guide links & version (v${pkgVersion}) synced`);
}

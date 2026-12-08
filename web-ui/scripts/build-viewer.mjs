import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const viewerDir = path.join(root, 'viewer');
const srcDir = path.join(viewerDir, 'src');
const templatePath = path.join(viewerDir, 'viewer.template.html');
const cssPath = path.join(viewerDir, 'viewer.css');
const targetPath = path.resolve(root, '..', 'src', 'web', 'viewer.html');

const template = fs.readFileSync(templatePath, 'utf8');
const css = fs.readFileSync(cssPath, 'utf8').trimEnd();

const moduleFiles = fs
  .readdirSync(srcDir)
  .filter((name) => name.endsWith('.ts') && !name.endsWith('.d.ts'))
  .sort();

if (moduleFiles.length === 0) {
  throw new Error('No viewer TypeScript modules found in web-ui/viewer/src');
}

const jsChunks = [];
for (const file of moduleFiles) {
  const fullPath = path.join(srcDir, file);
  const raw = fs.readFileSync(fullPath, 'utf8');
  const transpiled = ts.transpileModule(raw, {
    fileName: file,
    reportDiagnostics: true,
    compilerOptions: {
      target: ts.ScriptTarget.ES2020,
      module: ts.ModuleKind.None,
      removeComments: false,
      newLine: ts.NewLineKind.LineFeed,
    },
  });
  if (transpiled.diagnostics && transpiled.diagnostics.length > 0) {
    const msgs = transpiled.diagnostics
      .map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
      .join('\n');
    throw new Error(`TypeScript transpile error in ${file}:\n${msgs}`);
  }
  jsChunks.push(transpiled.outputText.trimEnd());
}

const combinedJs = jsChunks.join('\n');
const html = template
  .replace('/*__VIEWER_CSS__*/', () => css)
  .replace('/*__VIEWER_JS__*/', () => combinedJs);

// Zero-CDN & core invariant sanity gates before syncing into Rust embed path
if (/<script[^>]+src=["']https?:/i.test(html) || /<link[^>]+href=["']https?:/i.test(html)) {
  throw new Error('Refusing to sync viewer.html: external CDN reference detected');
}
for (const reqId of ['screenVideo', 'remoteCursorOverlay', 'mobileKbdDock', 'fsHudDragHandle', 'controlHotkeyPopover']) {
  if (!html.includes(`id="${reqId}"`)) {
    throw new Error(`Refusing to sync viewer.html: missing required element #${reqId}`);
  }
}

fs.writeFileSync(targetPath, html, 'utf8');
console.log(
  `Synced ${path.relative(process.cwd(), targetPath)} (${moduleFiles.length} modules, ${(Buffer.byteLength(html) / 1024).toFixed(1)} KiB)`
);

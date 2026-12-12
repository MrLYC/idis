import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import ts from 'typescript';
import { transformSync } from 'esbuild';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const viewerDir = path.join(root, 'viewer');
const srcDir = path.join(viewerDir, 'src');
const templatePath = path.join(viewerDir, 'viewer.template.html');
const cssPath = path.join(viewerDir, 'viewer.css');
const targetPath = path.resolve(root, '..', 'src', 'web', 'viewer.html');
const targetGzPath = `${targetPath}.gz`;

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
      removeComments: true,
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

// Minify whitespace & syntax while preserving top-level identifier names for inline HTML handlers.
const minifiedJs = transformSync(jsChunks.join('\n'), {
  loader: 'js',
  target: 'es2020',
  minifyWhitespace: true,
  minifySyntax: true,
  minifyIdentifiers: false,
}).code.trimEnd();

const html = template
  .replace('/*__VIEWER_CSS__*/', () => css)
  .replace('/*__VIEWER_JS__*/', () => minifiedJs);

// Zero-CDN & core invariant sanity gates before syncing into Rust embed path
if (/<script[^>]+src=["']https?:/i.test(html) || /<link[^>]+href=["']https?:/i.test(html)) {
  throw new Error('Refusing to sync viewer.html: external CDN reference detected');
}
for (const reqId of ['screenVideo', 'mobileKbdDock', 'fsHudDragHandle', 'controlHotkeyPopover']) {
  if (!html.includes(`id="${reqId}"`)) {
    throw new Error(`Refusing to sync viewer.html: missing required element #${reqId}`);
  }
}

const gz = zlib.gzipSync(Buffer.from(html, 'utf8'), { level: 9 });
fs.writeFileSync(targetPath, html, 'utf8');
fs.writeFileSync(targetGzPath, gz);
console.log(
  `Synced ${path.relative(process.cwd(), targetPath)} (${moduleFiles.length} modules, ${(Buffer.byteLength(html) / 1024).toFixed(1)} KiB, gzip ${(gz.length / 1024).toFixed(1)} KiB)`
);

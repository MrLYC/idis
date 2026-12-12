import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const builtPath = path.join(root, 'dist', 'index.html');
const targetPath = path.resolve(root, '..', 'src', 'web', 'admin.html');
const targetGzPath = `${targetPath}.gz`;

const html = fs.readFileSync(builtPath, 'utf8');
if (/<script[^>]+src=["']https?:/i.test(html) || /<link[^>]+href=["']https?:/i.test(html)) {
  throw new Error('Refusing to sync admin.html: external CDN reference detected');
}
if (!html.includes('<div id="app">')) {
  throw new Error('Refusing to sync admin.html: missing Preact mount root #app');
}
const gz = zlib.gzipSync(Buffer.from(html, 'utf8'), { level: 9 });
fs.writeFileSync(targetPath, html, 'utf8');
fs.writeFileSync(targetGzPath, gz);
console.log(
  `Synced ${path.relative(process.cwd(), targetPath)} (${(Buffer.byteLength(html) / 1024).toFixed(1)} KiB, gzip ${(gz.length / 1024).toFixed(1)} KiB)`
);

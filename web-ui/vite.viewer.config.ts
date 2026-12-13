import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const viewerDir = path.join(rootDir, 'viewer');
const viewerSrcDir = path.join(viewerDir, 'src');
const VIRTUAL_ENTRY_ID = '/@idis-viewer-entry.ts';
const RESOLVED_VIRTUAL_ENTRY_ID = path.join(viewerSrcDir, '__idis_viewer_entry.ts');

// Explicit allowlist of DOM inline-handler callbacks exposed on `window` so all other
// Viewer module state stays strictly scoped inside the ES module bundle.
const VIEWER_WINDOW_EXPORTS = [
  // DOM inline-handler callbacks
  'applyControlHotkeyPreset',
  'closeClipboardDock',
  'closeControlHotkeyPopover',
  'closeMobileKeyboard',
  'copyClipboardBoxToLocal',
  'onRemoteTextBeforeInput',
  'onRemoteTextKeydown',
  'onViewerScreenSelectChange',
  'pullHostClipboard',
  'pushHostClipboard',
  'reconnectStream',
  'requestViewerApproval',
  'requestViewerScreenList',
  'resetViewZoom',
  'sendHostSas',
  'sendQuickKeySpecial',
  'sendQuickKeyText',
  'sendRemoteTextInput',
  'stepViewZoom',
  'submitRemoteTextInputDedup',
  'toggleClipboardDock',
  'toggleControlHotkeyPopover',
  'toggleControlHotkeyRecording',
  'toggleControlLocalCursor',
  'toggleFit',
  'toggleAnnotateMode',
  'closeAnnotateMode',
  'toggleAnnotateLaser',
  'setAnnotateColor',
  'undoMyAnnotation',
  'clearAnnotations',
  'toggleMobileKeyboard',
  'toggleMobileKeyboardPosition',
  'togglePageFullscreen',
  'toggleRemoteControlActive',
  'toggleVideoPip',
  'viewerLogin',
  'viewerLogout',
  'wakeFsHud',
  // Deterministic VM test-harness hooks (`tests/web_frontend_test.mjs`)
  'checkAuth',
  'clientToNormalizedVideo',
  'enterPageFullscreen',
  'exitPageFullscreen',
  'handleStreamMeta',
  'isVideoPipActive',
  'isViewerHidden',
  'onNativeFullscreenChange',
  'onP2pDataMessage',
  'onViewerForegroundOrOnline',
  'resetFsHudPosition',
  'setFsHudPositionPx',
  'setMobileKeyboardCustomTop',
  'syncFsHudCustomPosition',
  'syncViewerVisibilityState',
  'tryRecoverMediaSource',
];

function idisViewerBundlePlugin(): Plugin {
  return {
    name: 'idis-viewer-esm-bundle',
    resolveId(id) {
      if (id === VIRTUAL_ENTRY_ID) {
        return RESOLVED_VIRTUAL_ENTRY_ID;
      }
      return null;
    },
    load(id) {
      if (id !== RESOLVED_VIRTUAL_ENTRY_ID) return null;
      const files = fs
        .readdirSync(viewerSrcDir)
        .filter((name) => name.endsWith('.ts') && !name.endsWith('.d.ts'))
        .sort();
      const chunks = files.map((file) => {
        const full = path.join(viewerSrcDir, file);
        this.addWatchFile(full);
        return fs.readFileSync(full, 'utf8');
      });
      const exportsGlue =
        `\nObject.assign(globalThis as Record<string, unknown>, {\n` +
        VIEWER_WINDOW_EXPORTS.map((fn) => `  ${fn},`).join('\n') +
        `\n});\n`;
      return chunks.join('\n') + exportsGlue;
    },
  };
}

export default defineConfig({
  root: viewerDir,
  plugins: [idisViewerBundlePlugin(), viteSingleFile()],
  esbuild: {
    target: 'es2020',
    minifyIdentifiers: false,
  },
  build: {
    target: 'es2020',
    outDir: path.join(rootDir, 'dist-viewer'),
    emptyOutDir: true,
    modulePreload: false,
    cssCodeSplit: false,
    assetsInlineLimit: 100_000_000,
    minify: 'esbuild',
  },
});

import type { ScreenOption, ShareableWindowInfo } from '../types';
import { formatWindowOptionLabel } from './format';

export interface SelectOptionItem {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface ScreenOptionGroup {
  label: string;
  options: SelectOptionItem[];
}

export type ScreenSelectMode =
  | 'ipad_session'
  | 'web_viewer'
  | 'ipad_mirror_default'
  | 'web_mirror_default'
  | 'preview_target'
  | 'screenshot_target';

export interface BuildScreenGroupsParams {
  mode: ScreenSelectMode;
  screens: ScreenOption[];
  windows?: ShareableWindowInfo[];
  supportsIndependent?: boolean;
  supportsVirtualDisplay?: boolean;
  excludeSelfIpadFp?: string;
  excludeSelfIpadName?: string;
}

export function formatScreenTargetLabel(sc: ScreenOption): string {
  const dims = sc.width && sc.height ? ` (${sc.width}×${sc.height})` : '';
  const name = sc.name || sc.id;
  if (sc.kind === 'main' || sc.id === 'main') return `电脑主屏幕${dims}`;
  if (sc.kind === 'display') return `外接屏 · ${name}${dims}`;
  if (sc.kind === 'virtual') return `虚拟屏 · ${name}${dims}`;
  if (sc.kind === 'ipad') return `iPad · ${name}${dims}`;
  if (sc.kind === 'web' || sc.id === 'independent') return `独立网页副屏${dims}`;
  return `${name}${dims}`;
}

interface PartitionedScreenOptions {
  indepScreen?: ScreenOption;
  physicalOpts: SelectOptionItem[];
  virtualAndDeviceOpts: SelectOptionItem[];
}

function shouldIncludeIpadScreen(
  sc: ScreenOption,
  mode: ScreenSelectMode,
  selfFp: string,
  selfName: string,
): boolean {
  if (mode === 'ipad_mirror_default') return false;
  if (mode !== 'ipad_session') return true;
  const scFp = (sc.device_fingerprint || '').trim().toLowerCase();
  if (selfFp && scFp && selfFp === scFp) return false;
  if (!selfFp && selfName && sc.id.toLowerCase() === `ipad:${selfName}`) return false;
  return true;
}

function partitionScreenOptions(
  safeScreens: ScreenOption[],
  mode: ScreenSelectMode,
  selfFp: string,
  selfName: string,
): PartitionedScreenOptions {
  const indepScreen = safeScreens.find((s) => s.id === 'independent' || s.kind === 'web');
  const physicalOpts: SelectOptionItem[] = [];
  const virtualAndDeviceOpts: SelectOptionItem[] = [];
  let hasMain = false;

  for (const sc of safeScreens) {
    if (sc.id === 'independent' || sc.kind === 'web') {
      // Handled explicitly below so "independent" is NEVER duplicated across groups.
      continue;
    }
    if (sc.kind === 'main' || sc.id === 'main') {
      hasMain = true;
      physicalOpts.push({ value: 'main', label: formatScreenTargetLabel(sc) });
    } else if (sc.kind === 'display') {
      physicalOpts.push({ value: sc.id, label: formatScreenTargetLabel(sc) });
    } else if (sc.kind === 'ipad' && !shouldIncludeIpadScreen(sc, mode, selfFp, selfName)) {
      continue;
    } else {
      virtualAndDeviceOpts.push({ value: sc.id, label: formatScreenTargetLabel(sc) });
    }
  }

  if (!hasMain) {
    physicalOpts.unshift({ value: 'main', label: '电脑主屏幕' });
  }

  // For modes where `independent` is a mirror source rather than the viewer's own extended mode
  if (
    indepScreen &&
    (mode === 'ipad_session' || mode === 'ipad_mirror_default' || mode === 'screenshot_target')
  ) {
    virtualAndDeviceOpts.push({ value: 'independent', label: formatScreenTargetLabel(indepScreen) });
  }

  return { indepScreen, physicalOpts, virtualAndDeviceOpts };
}

function pushNonEmptyGroup(
  groups: ScreenOptionGroup[],
  label: string,
  options: SelectOptionItem[],
): void {
  if (options.length > 0) groups.push({ label, options });
}

function buildIpadSessionGroups(
  supportsVirtualDisplay: boolean,
  physicalOpts: SelectOptionItem[],
  virtualAndDeviceOpts: SelectOptionItem[],
): ScreenOptionGroup[] {
  const groups: ScreenOptionGroup[] = [
    {
      label: '扩展屏',
      options: [
        { value: '', label: '默认（跟随全局 iPad 模式）' },
        { value: 'extend', label: '独立扩展屏', disabled: !supportsVirtualDisplay },
      ],
    },
  ];
  pushNonEmptyGroup(groups, '镜像物理屏幕', physicalOpts);
  pushNonEmptyGroup(groups, '镜像虚拟屏 / 设备屏', virtualAndDeviceOpts);
  return groups;
}

function buildWebOrPreviewGroups(
  mode: 'web_viewer' | 'preview_target',
  supportsIndependent: boolean,
  indepScreen: ScreenOption | undefined,
  physicalOpts: SelectOptionItem[],
  virtualAndDeviceOpts: SelectOptionItem[],
  safeWindows: ShareableWindowInfo[],
): ScreenOptionGroup[] {
  const defOpts: SelectOptionItem[] = [
    {
      value: '',
      label: mode === 'preview_target' ? '默认网页画面' : '默认（跟随全局网页模式）',
    },
  ];
  if (supportsIndependent || indepScreen) {
    defOpts.push({
      value: 'independent',
      label: indepScreen ? formatScreenTargetLabel(indepScreen) : '独立网页副屏',
    });
  }
  const groups: ScreenOptionGroup[] = [
    {
      label: mode === 'preview_target' ? '默认 / 扩展屏' : '全局默认 / 扩展屏',
      options: defOpts,
    },
  ];
  pushNonEmptyGroup(groups, '镜像物理屏幕', physicalOpts);
  pushNonEmptyGroup(groups, '镜像虚拟屏 / 设备屏', virtualAndDeviceOpts);
  if (safeWindows.length > 0) {
    groups.push({
      label: '单窗口共享（仅观看）',
      options: safeWindows.map((w) => ({
        value: `window:${w.id}`,
        label: `窗口 · ${formatWindowOptionLabel(w)}`,
      })),
    });
  }
  return groups;
}

export function buildGroupedScreenOptions({
  mode,
  screens,
  windows = [],
  supportsIndependent = false,
  supportsVirtualDisplay = true,
  excludeSelfIpadFp = '',
  excludeSelfIpadName = '',
}: BuildScreenGroupsParams): ScreenOptionGroup[] {
  const selfFp = excludeSelfIpadFp.trim().toLowerCase();
  const selfName = excludeSelfIpadName.trim().toLowerCase();
  const safeScreens = Array.isArray(screens) ? screens.filter((s) => s && s.id) : [];
  const safeWindows = Array.isArray(windows) ? windows.filter((w) => w && w.id) : [];

  const { indepScreen, physicalOpts, virtualAndDeviceOpts } = partitionScreenOptions(
    safeScreens,
    mode,
    selfFp,
    selfName,
  );

  if (mode === 'ipad_session') {
    return buildIpadSessionGroups(supportsVirtualDisplay, physicalOpts, virtualAndDeviceOpts);
  }
  if (mode === 'web_viewer' || mode === 'preview_target') {
    return buildWebOrPreviewGroups(
      mode,
      supportsIndependent,
      indepScreen,
      physicalOpts,
      virtualAndDeviceOpts,
      safeWindows,
    );
  }

  // `ipad_mirror_default` / `web_mirror_default` / `screenshot_target`
  const groups: ScreenOptionGroup[] = [];
  pushNonEmptyGroup(groups, '物理屏幕', physicalOpts);
  pushNonEmptyGroup(groups, '虚拟屏 / 设备屏', virtualAndDeviceOpts);
  return groups;
}

export function resolveScreenDims(
  screenId: string | null | undefined,
  screens: ScreenOption[],
  windows: ShareableWindowInfo[],
  fallbackW = 1280,
  fallbackH = 720,
): { width: number; height: number; label: string } {
  const sid = (screenId || '').trim();
  if (!sid) return { width: fallbackW, height: fallbackH, label: '网页副屏默认画面' };
  if (sid.startsWith('window:')) {
    const wid = Number(sid.slice('window:'.length));
    const win = windows.find((w) => w.id === wid);
    if (win) {
      return {
        width: win.width || fallbackW,
        height: win.height || fallbackH,
        label: formatWindowOptionLabel(win),
      };
    }
  }
  const sc = screens.find((s) => s.id === sid);
  if (sc) {
    return {
      width: sc.width || fallbackW,
      height: sc.height || fallbackH,
      label: formatScreenTargetLabel(sc),
    };
  }
  return { width: fallbackW, height: fallbackH, label: sid };
}
